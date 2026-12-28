//! Бюджет сети на программу (цель 4): `outbound`
//! ограничивает адреса, а здесь — объём. Захваченная программа не может
//! лить трафик на разрешённый адрес без предела и занимать канал соседей.
//!
//! Счёт один на программу манифеста, по имени, как у процессора
//! ([`super::cpu`]): экземпляры и поколения выпуска тратят его вместе,
//! перезапуск его не пополняет.
//!
//! - `outbound_kib_s` — байты, которые программа отправляет сама: TCP после
//!   `connect` и UDP;
//! - `response_kib_s` — ответы клиентам: канал входной точки и принятые
//!   соединения TCP;
//! - `outbound_conns` — исходящих соединений TCP сразу, вместе с теми, что
//!   ещё закрываются;
//! - `outbound_conns_min` — новых исходящих соединений в минуту.
//!
//! - `outbound_conns_to` — соединений сразу по одному правилу `outbound`, и
//!   внутри машины: у базы мест мало, одна программа не должна занять все.
//!
//! Остальное с этой же машиной (петля) не считается. Исчерпанная скорость —
//! ожидание: `EAGAIN`, а `epoll` сообщает о готовности после пополнения.
//! Сверх числа соединений — отказ `connect` (`EADDRNOTAVAIL`) до выделения
//! буферов: разрыв или долгое ожидание скрыли бы причину.

use super::neighbours::{self, Accepted, Seat};
use super::poll::Waiters;
use crate::sync::IrqMutex;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::net::IpAddr;
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use core::task::Waker;

/// Период пополнения, мкс.
const PERIOD_US: u64 = 100_000;
/// Сколько можно отправить, когда остаток положителен, но меньше: без этого
/// конец периода резал бы поток на сегменты по несколько байт. Перерасход —
/// долг следующих периодов.
const MIN_SEND: usize = 1460;
/// Заголовки датаграммы в счёте (IP и UDP): поток пустых датаграмм тоже
/// занимает канал.
pub const DATAGRAM_OVERHEAD: usize = 28;
const MINUTE_US: u64 = 60_000_000;

/// Скорость: остаток на период и ждущие пополнения.
pub struct Rate {
    /// Байт за период; 0 — без предела.
    quota: AtomicU64,
    left: AtomicI64,
    used: AtomicU64,
    /// Периодов, в которые скорость была исчерпана.
    throttled: AtomicU64,
    refill: Waiters,
}

impl Rate {
    const fn new() -> Self {
        Self {
            quota: AtomicU64::new(0),
            left: AtomicI64::new(0),
            used: AtomicU64::new(0),
            throttled: AtomicU64::new(0),
            refill: Waiters::new(),
        }
    }

    fn configure(&self, kib_s: u32) {
        let quota = u64::from(kib_s) * 1024 * PERIOD_US / 1_000_000;
        // Прежний предел был другим (или его не было): начать с полного
        // периода. Тот же — не трогать: перезапуск счёт не пополняет.
        if self.quota.swap(quota, Ordering::Relaxed) != quota {
            self.left.store(quota as i64, Ordering::Relaxed);
        }
    }

    /// Скорость на этот период исчерпана. `waker` будится при пополнении:
    /// сначала регистрация, потом проверка — пополнение между ними не
    /// теряется.
    pub fn exhausted(&self, waker: &Waker) -> bool {
        let empty =
            || self.quota.load(Ordering::Relaxed) != 0 && self.left.load(Ordering::Relaxed) <= 0;
        if !empty() {
            return false;
        }
        self.refill.register(waker);
        empty()
    }

    /// Сколько из `len` байт отправить сейчас; 0 — ждать. Взятое, но не
    /// отправленное возвращает [`Self::give_back`].
    pub fn take(&self, len: usize, whole: bool, waker: &Waker) -> usize {
        if len == 0 {
            return 0;
        }
        if self.quota.load(Ordering::Relaxed) == 0 {
            self.used.fetch_add(len as u64, Ordering::Relaxed);
            return len;
        }
        if self.exhausted(waker) {
            return 0;
        }
        let left = self.left.load(Ordering::Relaxed).max(0) as usize;
        let n = if whole {
            len
        } else {
            len.min(left.max(MIN_SEND))
        };
        self.left.fetch_sub(n as i64, Ordering::Relaxed);
        self.used.fetch_add(n as u64, Ordering::Relaxed);
        n
    }

    pub fn give_back(&self, n: usize) {
        self.used.fetch_sub(n as u64, Ordering::Relaxed);
        if self.quota.load(Ordering::Relaxed) != 0 {
            self.left.fetch_add(n as i64, Ordering::Relaxed);
        }
    }

    fn refill_once(&self) {
        let quota = self.quota.load(Ordering::Relaxed) as i64;
        let add = |l: i64| (l + quota).min(quota);
        let left = match self
            .left
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |l| Some(add(l)))
        {
            Ok(l) | Err(l) => {
                if quota != 0 && l <= 0 {
                    self.throttled.fetch_add(1, Ordering::Relaxed);
                    crate::metrics::USER_NET_THROTTLES.inc();
                }
                add(l)
            }
        };
        if quota == 0 || left > 0 {
            self.refill.wake_all();
        }
    }

    fn report(&self, what: &str, out: &mut String) {
        use core::fmt::Write;
        let quota = self.quota.load(Ordering::Relaxed);
        let _ = write!(out, " {what} ");
        if quota == 0 {
            out.push_str("no limit");
        } else {
            let _ = write!(
                out,
                "{} KiB/s",
                (quota * 1_000_000 / PERIOD_US).div_ceil(1024)
            );
        }
        let _ = write!(
            out,
            " used {} KiB throttled {} periods",
            self.used.load(Ordering::Relaxed) / 1024,
            self.throttled.load(Ordering::Relaxed)
        );
    }
}

/// Вопросов к DNS в минуту на программу, запас — столько же: и разрешённые
/// имена с выбором времени и порядка — канал наружу. Резолвер без кэша
/// столько не спрашивает.
pub const DNS_PER_MIN: u32 = 600;

/// Счёт событий в минуту: остаток и время последнего пополнения.
struct New {
    per_min: u32,
    left: u32,
    since_us: u64,
}

impl New {
    fn take(&mut self) -> bool {
        if self.per_min == 0 {
            return true;
        }
        let per_min = u64::from(self.per_min);
        let now = crate::time::uptime_us();
        let earned = now.saturating_sub(self.since_us).min(MINUTE_US) * per_min / MINUTE_US;
        if earned > 0 {
            self.left = (u64::from(self.left) + earned).min(per_min) as u32;
            // Остаток деления не теряется: время сдвигается на заработанное.
            self.since_us = (self.since_us + earned * MINUTE_US / per_min)
                .max(now.saturating_sub(MINUTE_US));
        }
        if self.left == 0 {
            return false;
        }
        self.left -= 1;
        true
    }
}

pub struct NetBudget {
    name: String,
    /// Номер счёта, не 0: чьи сокеты (`SocketSet::set_owner`).
    pub id: u32,
    /// Счёт программы или задания манифеста.
    listed: bool,
    pub outbound: Rate,
    pub response: Rate,
    /// Предел соединений сразу; 0 — нет.
    conns_max: AtomicU32,
    conns: AtomicU32,
    new: IrqMutex<New>,
    dns: IrqMutex<New>,
    denied: AtomicU64,
    /// Места по правилам (`outbound_conns_to`).
    slots: IrqMutex<Vec<Arc<Slot>>>,
}

/// Места по одному правилу `outbound`.
struct Slot {
    rule: wsos_manifest::Rule,
    /// 0 — предел снят новым выпуском.
    max: AtomicU32,
    used: AtomicU32,
}

/// Соединение в счёте; снимается, когда сокет удалён из сети.
#[derive(Default)]
pub struct Conn {
    /// Счёт `outbound_conns`: соединение с другой машиной.
    remote: Option<Arc<NetBudget>>,
    slots: Vec<Arc<Slot>>,
    /// Место на внутреннем порту: соединение с соседом.
    seat: Option<Seat>,
    /// Принятое от программы этой машины.
    pub accepted: Option<Accepted>,
}

impl Conn {
    /// Соединение, принятое от программы этой машины.
    pub fn from_neighbour(accepted: Accepted) -> Self {
        let mut conn = Self::default();
        conn.accepted = Some(accepted);
        conn
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        if let Some(b) = &self.remote {
            b.conns.fetch_sub(1, Ordering::Relaxed);
        }
        for s in &self.slots {
            s.used.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

static BUDGETS: IrqMutex<Vec<Arc<NetBudget>>> = IrqMutex::new("net budgets", Vec::new());
static STARTED: AtomicBool = AtomicBool::new(false);

/// Счёт программы `policy.name`; пределы — из политики последнего
/// запущенного процесса.
pub fn for_policy(policy: &crate::apps::Policy) -> Arc<NetBudget> {
    let known = crate::apps::known_names();
    let budget = {
        let mut all = BUDGETS.lock();
        // Ушедшие с выпуском имена, как у счетов процессора (`cpu.rs`).
        all.retain(|b| {
            !b.listed || Arc::strong_count(b) > 1 || known.contains(&b.name.as_str())
        });
        match all.iter().find(|b| b.name == policy.name) {
            Some(b) => b.clone(),
            None => {
                static LAST: AtomicU32 = AtomicU32::new(0);
                let b = Arc::new(NetBudget {
                    name: policy.name.clone(),
                    id: LAST.fetch_add(1, Ordering::Relaxed) + 1,
                    listed: policy.manifest.is_some() && !policy.is_http() && !policy.is_ssh(),
                    outbound: Rate::new(),
                    response: Rate::new(),
                    conns_max: AtomicU32::new(0),
                    conns: AtomicU32::new(0),
                    new: IrqMutex::new(
                        "new connections",
                        New {
                            per_min: 0,
                            left: 0,
                            since_us: 0,
                        },
                    ),
                    dns: IrqMutex::new(
                        "dns questions",
                        New {
                            per_min: DNS_PER_MIN,
                            left: DNS_PER_MIN,
                            since_us: crate::time::uptime_us(),
                        },
                    ),
                    denied: AtomicU64::new(0),
                    slots: IrqMutex::new("outbound slots", Vec::new()),
                });
                all.push(b.clone());
                b
            }
        }
    };
    let limits = &policy.budget;
    budget.outbound.configure(limits.outbound_kib_s);
    budget.response.configure(limits.response_kib_s);
    budget
        .conns_max
        .store(limits.outbound_conns, Ordering::Relaxed);
    {
        let mut new = budget.new.lock();
        if new.per_min != limits.outbound_conns_min {
            *new = New {
                per_min: limits.outbound_conns_min,
                left: limits.outbound_conns_min,
                since_us: crate::time::uptime_us(),
            };
        }
    }
    {
        let mut slots = budget.slots.lock();
        for s in slots.iter() {
            let max = policy.conns_to.iter().find(|(r, _)| *r == s.rule);
            s.max.store(max.map_or(0, |(_, n)| *n), Ordering::Relaxed);
        }
        for (rule, n) in &policy.conns_to {
            if !slots.iter().any(|s| s.rule == *rule) {
                slots.push(Arc::new(Slot {
                    rule: rule.clone(),
                    max: AtomicU32::new(*n),
                    used: AtomicU32::new(0),
                }));
            }
        }
    }
    if limits.outbound_kib_s | limits.response_kib_s != 0 && !STARTED.swap(true, Ordering::Relaxed)
    {
        crate::executor::spawn(refiller());
    }
    budget
}

async fn refiller() {
    loop {
        crate::timer::sleep_ms(PERIOD_US / 1000).await;
        let all: Vec<Arc<NetBudget>> = BUDGETS.lock().clone();
        for b in all {
            b.outbound.refill_once();
            b.response.refill_once();
        }
    }
}

impl NetBudget {
    /// Место для ещё одного исходящего соединения с `ip:port`, `remote` — на
    /// другой машине; `None` — предел.
    pub fn connect(self: &Arc<Self>, ip: IpAddr, port: u16, remote: bool) -> Option<Conn> {
        let mut conn = Conn::default();
        let slots = self.slots.lock().clone();
        let dns = if slots.is_empty() {
            Vec::new()
        } else {
            crate::net::dns_servers()
        };
        // Счёт увеличен сразу: два потока на разных ядрах не займут одно
        // последнее место. Отказ возвращает взятое вместе с `conn`.
        let mut full = false;
        for s in slots {
            let max = s.max.load(Ordering::Relaxed);
            if max != 0
                && crate::net::links::allows(
                    &s.rule,
                    ip,
                    port,
                    &dns,
                    &crate::net::names::resolves,
                )
            {
                full |= s.used.fetch_add(1, Ordering::Relaxed) >= max;
                conn.slots.push(s);
            }
        }
        let max = self.conns_max.load(Ordering::Relaxed);
        let why = if full {
            "outbound_conns_to"
        } else if !remote {
            return Some(conn);
        } else {
            let before = self.conns.fetch_add(1, Ordering::Relaxed);
            conn.remote = Some(self.clone());
            if max != 0 && before >= max {
                "outbound_conns"
            } else if !self.new.lock().take() {
                "outbound_conns_min"
            } else {
                return Some(conn);
            }
        };
        let n = self.denied.fetch_add(1, Ordering::Relaxed);
        crate::metrics::USER_OUTBOUND_CONNS_DENIED.inc();
        if n < 4 || n.is_power_of_two() {
            log!("user", "{}: connect refused: {why} is used up", self.name);
        }
        None
    }

    /// Соединение `conn` идёт с порта `from` на внутренний порт `port` этой
    /// машины. Раньше, чем уйдёт SYN. Процессы ядра не считаются. `false` —
    /// порт `from` ещё занят на той стороне.
    pub fn sit(&self, conn: &mut Conn, port: u16, from: u16) -> bool {
        if !self.listed {
            return true;
        }
        let Ok(seat) = neighbours::connect(port, from, &self.name) else {
            return false;
        };
        if seat.is_some() {
            crate::net::tcp::make_room(port);
        }
        conn.seat = seat;
        true
    }

    /// Ещё один вопрос к DNS.
    pub fn dns_question(&self) -> bool {
        self.dns.lock().take()
    }
}

/// Строки консоли (`ps`): программы, которые что-то отправляли или с пределом.
pub fn report(out: &mut String) {
    use core::fmt::Write;
    let all: Vec<Arc<NetBudget>> = BUDGETS.lock().clone();
    for b in all {
        let _ = write!(out, "net {}:", b.name);
        b.outbound.report("outbound", out);
        out.push(',');
        b.response.report("responses", out);
        let _ = write!(out, ", connections {}", b.conns.load(Ordering::Relaxed));
        match b.conns_max.load(Ordering::Relaxed) {
            0 => {}
            max => {
                let _ = write!(out, " of {max}");
            }
        }
        for s in b.slots.lock().iter() {
            let max = s.max.load(Ordering::Relaxed);
            if max != 0 {
                let used = s.used.load(Ordering::Relaxed);
                let _ = write!(out, ", {} {used} of {max}", s.rule);
            }
        }
        let _ = writeln!(out, ", refused {}", b.denied.load(Ordering::Relaxed));
    }
}
