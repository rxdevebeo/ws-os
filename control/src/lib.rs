//! Реактивный контур входной точки WS-OS (этап 4): сколько запросов пускать
//! к приложению и кому отказать, когда ёмкости не хватает.
//!
//! [`Controller`] решает по каждому запросу:
//!
//! - **предел конкурентности** — адаптивный ([`Gradient`]): сколько запросов
//!   одновременно в работе у приложения;
//! - **очередь** сверх предела — ограниченная по длине и по времени
//!   ожидания; полна или ожидание вышло — отказ (`503` с `Retry-After`);
//! - **справедливая доля** под нагрузкой: когда предел занят или очередь не
//!   пуста и есть другие активные адреса, адрес получает не больше
//!   `max(min_share, ⌈(предел + очередь) / активных адресов⌉)` запросов в
//!   работе и в очереди. Пока ёмкость есть или адрес один, доли нет: клиенты за общим
//!   NAT не наказываются;
//! - **вытеснение из очереди**: очередь полна, а пришёл адрес, у которого
//!   запросов меньше, чем у самого нагруженного в очереди (больше чем на
//!   один) — самый новый запрос того из очереди снимается. Иначе адрес,
//!   успевший занять очередь, оставил бы остальным только отказы;
//! - из очереди первым идёт запрос адреса, у которого меньше всего запросов
//!   в работе (при равенстве — самый давний): один адрес с длинной очередью
//!   не задерживает остальных;
//! - **автомат отключения** ([`Breaker`]): серия ошибок приложения —
//!   быстрый отказ, затем пробный запрос. При открытии вся очередь снимается
//!   с отказом ([`Wait::Refused`]): ждать ей нечего, а пробе она мешала бы.
//!
//! Время — в микросекундах от вызывающего (`now`), память — `Vec`, растущие
//! не больше `max + queue_len` записей. Ядро держит контроллер под
//! блокировкой и после каждой операции будит задачи по билетам из
//! [`Controller::take_woken`].

#![no_std]

extern crate alloc;

mod breaker;
pub mod forecast;
mod limit;
pub mod tuning;

#[cfg(feature = "check")]
pub mod check;

pub use breaker::{Breaker, BreakerConfig, State as BreakerState};
pub use limit::{Gradient, LimitConfig, isqrt};

use alloc::collections::VecDeque;
use alloc::vec::Vec;

#[derive(Debug, Clone, Copy)]
pub struct Config {
    pub limit: LimitConfig,
    /// Мест в очереди сверх предела.
    pub queue_len: usize,
    /// Сколько запрос ждёт в очереди, мкс.
    pub queue_wait_us: u64,
    /// Доля адреса под нагрузкой — не меньше.
    pub min_share: u32,
    /// Места очереди входят в долю (`⌈(предел + очередь) / адресов⌉`);
    /// `false` — прежнее правило `⌈предел / адресов⌉` (для сравнения).
    pub share_queue: bool,
    pub breaker: BreakerConfig,
}

impl Config {
    pub const DEFAULT: Self = Self {
        limit: LimitConfig::DEFAULT,
        queue_len: 64,
        queue_wait_us: 2_000_000,
        min_share: 2,
        share_queue: true,
        breaker: BreakerConfig::DEFAULT,
    };
}

/// Билет запроса: выдаётся при допуске, возвращается в [`Controller::finish`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ticket(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// Очередь полна.
    QueueFull,
    /// Адрес занял свою долю.
    Share,
    /// Автомат отключения открыт.
    Breaker,
    /// Запрос прождал в очереди дольше `queue_wait_us`.
    Expired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admit {
    /// Можно идти к приложению.
    Go(Ticket),
    /// Ждать в очереди: [`Controller::poll`] скажет, когда.
    Queued(Ticket),
    /// Отказ; повторить через `retry_after_s` секунд.
    Reject { reason: Reason, retry_after_s: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wait {
    Go,
    Pending,
    Expired,
    /// Снят из очереди: автомат отключения открылся.
    Refused {
        retry_after_s: u32,
    },
}

/// Чем кончился запрос к приложению.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Ответ получен: задержка от отправки запроса до заголовка ответа.
    Ok { rtt_us: u64 },
    /// Ошибка или тайм-аут приложения.
    Failed,
    /// Запрос не дошёл до приложения или клиент ушёл: о приложении ничего
    /// не известно.
    Ignore,
}

#[derive(Debug, Clone, Copy)]
struct Running<A> {
    ticket: Ticket,
    addr: A,
    probe: bool,
    /// Поколение автомата при пуске ([`Breaker::epoch`]).
    epoch: u64,
}

#[derive(Debug, Clone, Copy)]
struct Queued<A> {
    ticket: Ticket,
    addr: A,
    since: u64,
}

/// Запросы одного активного адреса: счётчики вместо обхода очереди и
/// работающих на каждую операцию (при сотнях ждущих обход стоил ~4 мкс на
/// запрос, этап 11а).
#[derive(Debug, Clone, Copy)]
struct Load<A> {
    addr: A,
    running: u32,
    queued: u32,
}

#[derive(Debug, Clone)]
pub struct Controller<A> {
    cfg: Config,
    limit: Gradient,
    breaker: Breaker,
    running: Vec<Running<A>>,
    /// В порядке прихода: билеты возрастают (поиск билета — двоичный), а
    /// время прихода не убывает (`now` у вызывающего монотонно) — первым
    /// истекает первый.
    queued: VecDeque<Queued<A>>,
    /// Активные адреса (есть запросы в работе или в очереди).
    loads: Vec<Load<A>>,
    next: u64,
    /// Адрес ошибок текущей серии и были ли в ней другие адреса (С9).
    fail_from: Option<A>,
    fail_multi: bool,
    /// Билеты, чьё состояние изменилось (пущены, сняты): их задачи надо
    /// разбудить; забирает [`Controller::take_woken`].
    woken: Vec<Ticket>,
    /// Снятые открытием автомата, о чём их задачи ещё не узнали (по
    /// возрастанию): билет уходит в [`Controller::poll`] или
    /// [`Controller::finish`].
    refused: Vec<Ticket>,
}

impl<A: Copy + Eq> Controller<A> {
    pub fn new(cfg: Config) -> Self {
        Self {
            cfg,
            limit: Gradient::new(cfg.limit),
            breaker: Breaker::new(cfg.breaker),
            running: Vec::new(),
            queued: VecDeque::new(),
            loads: Vec::new(),
            next: 1,
            fail_from: None,
            fail_multi: false,
            woken: Vec::new(),
            refused: Vec::new(),
        }
    }

    pub fn limit(&self) -> u32 {
        self.limit.limit()
    }

    /// Верхняя граница адаптивного предела (этап 8, `tuning`).
    pub fn set_limit_max(&mut self, max: u32) {
        self.cfg.limit.max = max.max(self.cfg.limit.min);
        self.limit.set_max(max);
    }

    /// Сколько запрос ждёт в очереди, мкс (этап 8, `tuning`). Уже ждущие
    /// снимаются по новому сроку при следующем `pump`. Если срок сократился,
    /// их задачи будятся: таймеры стоят на прежний, более поздний.
    pub fn set_queue_wait_us(&mut self, us: u64) {
        if us < self.cfg.queue_wait_us {
            self.woken.extend(self.queued.iter().map(|q| q.ticket));
        }
        self.cfg.queue_wait_us = us;
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// Простой процессора, % (ядро сообщает перед операциями).
    pub fn set_cpu_idle(&mut self, pct: u8) {
        self.limit.set_cpu_idle(pct);
    }

    pub fn gradient(&self) -> &Gradient {
        &self.limit
    }

    pub fn breaker(&self) -> BreakerState {
        self.breaker.state()
    }

    pub fn inflight(&self) -> usize {
        self.running.len()
    }

    pub fn queued(&self) -> usize {
        self.queued.len()
    }

    /// Предел занят или в очереди ждут.
    pub fn under_pressure(&self) -> bool {
        self.running.len() >= self.limit() as usize || !self.queued.is_empty()
    }

    /// Запросов адреса в работе и в очереди.
    pub fn held(&self, addr: A) -> u32 {
        self.load(addr).map_or(0, |l| l.running + l.queued)
    }

    fn load(&self, addr: A) -> Option<&Load<A>> {
        self.loads.iter().find(|l| l.addr == addr)
    }

    /// Счётчики адреса: `running` и `queued` меняются на `dr` и `dq`;
    /// адрес без запросов уходит из активных.
    fn count(&mut self, addr: A, dr: i32, dq: i32) {
        let i = match self.loads.iter().position(|l| l.addr == addr) {
            Some(i) => i,
            None => {
                self.loads.push(Load {
                    addr,
                    running: 0,
                    queued: 0,
                });
                self.loads.len() - 1
            }
        };
        let l = &mut self.loads[i];
        l.running = l.running.checked_add_signed(dr).expect("running count");
        l.queued = l.queued.checked_add_signed(dq).expect("queued count");
        if l.running == 0 && l.queued == 0 {
            self.loads.swap_remove(i);
        }
    }

    /// Активные адреса (в работе или в очереди) и `extra`, если его нет среди них.
    fn active(&self, extra: Option<A>) -> u32 {
        let n = self.loads.len();
        (n + usize::from(extra.is_some_and(|a| self.load(a).is_none()))) as u32
    }

    /// Доля адреса под нагрузкой, если активных адресов `active`: места в
    /// работе и в очереди поровну. Очередь в доле: иначе клиент с
    /// keep-alive соединениями сверх `⌈предел / адресов⌉` получал бы 503
    /// при свободной очереди, где nginx ждал бы (этап 11а). Справедливость
    /// внутри очереди — за порядком выдачи и вытеснением.
    fn share_for(&self, active: u32) -> u32 {
        let queue = if self.cfg.share_queue {
            u32::try_from(self.cfg.queue_len).unwrap_or(u32::MAX)
        } else {
            0
        };
        let places = self.limit().saturating_add(queue);
        places.div_ceil(active.max(1)).max(self.cfg.min_share)
    }

    /// Есть ли активные адреса, кроме `addr`.
    pub fn others_active(&self, addr: A) -> bool {
        self.loads.iter().any(|l| l.addr != addr)
    }

    /// Доля адреса под нагрузкой сейчас (с учётом самого `addr`).
    pub fn share(&self, addr: A) -> u32 {
        self.share_for(self.active(Some(addr)))
    }

    fn ticket(&mut self) -> Ticket {
        let t = Ticket(self.next);
        self.next += 1;
        t
    }

    /// Допуск запроса от `addr`.
    pub fn admit(&mut self, addr: A, now: u64) -> Admit {
        self.pump(now);
        let probe = match self.breaker.check(now) {
            Ok(p) => p,
            Err(wait_us) => {
                return Admit::Reject {
                    reason: Reason::Breaker,
                    retry_after_s: secs(wait_us),
                };
            }
        };
        if self.under_pressure() && self.others_active(addr) && self.held(addr) >= self.share(addr)
        {
            return Admit::Reject {
                reason: Reason::Share,
                retry_after_s: 1,
            };
        }
        let free = self.running.len() < self.limit() as usize && self.queued.is_empty();
        if probe {
            // Пробный запрос идёт сразу или не идёт: очереди за ним нет.
            if !free {
                return Admit::Reject {
                    reason: Reason::Breaker,
                    retry_after_s: 1,
                };
            }
            self.breaker.probe_started();
        }
        if free {
            let ticket = self.ticket();
            self.running.push(Running {
                ticket,
                addr,
                probe,
                epoch: self.breaker.epoch(),
            });
            self.count(addr, 1, 0);
            return Admit::Go(ticket);
        }
        if self.queued.len() >= self.cfg.queue_len && self.cfg.queue_len > 0 {
            self.displace(addr);
        }
        if self.queued.len() < self.cfg.queue_len {
            let ticket = self.ticket();
            self.queued.push_back(Queued {
                ticket,
                addr,
                since: now,
            });
            self.count(addr, 0, 1);
            return Admit::Queued(ticket);
        }
        Admit::Reject {
            reason: Reason::QueueFull,
            retry_after_s: 1,
        }
    }

    /// Очередь полна: снимает самый новый запрос самого нагруженного адреса
    /// в очереди, если у него запросов больше, чем у `addr`, больше чем на
    /// один. При равной нагрузке — адрес с самым новым запросом.
    fn displace(&mut self, addr: A) {
        let mine = self.held(addr);
        // Самый нагруженный из адресов в очереди; при равенстве — тот, чей
        // запрос в очереди новее.
        let Some(most) = self
            .loads
            .iter()
            .filter(|l| l.queued > 0)
            .map(|l| l.running + l.queued)
            .max()
        else {
            return;
        };
        if most <= mine + 1 {
            return;
        }
        let i = self
            .queued
            .iter()
            .rposition(|q| self.held(q.addr) == most)
            .expect("victim is queued");
        let q = self.queued.remove(i).expect("victim is queued");
        self.count(q.addr, 0, -1);
        self.woken.push(q.ticket);
    }

    /// Место билета в очереди.
    fn queued_at(&self, ticket: Ticket) -> Option<usize> {
        self.queued.binary_search_by_key(&ticket, |q| q.ticket).ok()
    }

    /// Состояние билета из очереди. `Expired` — запрос снят (дольше
    /// `queue_wait_us` или неизвестный билет), `Refused` — снят открытием
    /// автомата (сообщается один раз).
    pub fn poll(&mut self, ticket: Ticket, now: u64) -> Wait {
        self.pump(now);
        if self.forget_refused(ticket) {
            let wait_us = match self.breaker.state() {
                BreakerState::Open { until, .. } => until.saturating_sub(now),
                _ => 0,
            };
            return Wait::Refused {
                retry_after_s: secs(wait_us),
            };
        }
        if self.running.iter().any(|r| r.ticket == ticket) {
            Wait::Go
        } else if self.queued_at(ticket).is_some() {
            Wait::Pending
        } else {
            Wait::Expired
        }
    }

    /// Когда истекает ожидание самого давнего в очереди (для таймера).
    pub fn next_expiry(&self) -> Option<u64> {
        self.queued
            .front()
            .map(|q| q.since + self.cfg.queue_wait_us)
    }

    /// Билеты, чьё состояние изменилось с прошлого вызова (пущены из
    /// очереди, сняты по сроку или вытеснены): их задачи надо разбудить.
    /// Ядро забирает их после каждой операции.
    pub fn take_woken(&mut self) -> Vec<Ticket> {
        core::mem::take(&mut self.woken)
    }

    /// Автомат открылся: вся очередь — отказ. Пустить её в неисправное
    /// приложение нельзя, а оставшись, она не дала бы начать пробу.
    fn refuse_queued(&mut self) {
        while let Some(q) = self.queued.pop_front() {
            self.count(q.addr, 0, -1);
            self.woken.push(q.ticket);
            self.refused.push(q.ticket);
        }
    }

    /// Убирает билет из снятых автоматом; `true` — он там был.
    fn forget_refused(&mut self, ticket: Ticket) -> bool {
        match self.refused.binary_search(&ticket) {
            Ok(i) => {
                self.refused.remove(i);
                true
            }
            Err(_) => false,
        }
    }

    /// Снимает просроченные запросы очереди и пускает ждущих на свободные
    /// места (изменения — в [`Controller::take_woken`]).
    pub fn pump(&mut self, now: u64) {
        let wait = self.cfg.queue_wait_us;
        while let Some(q) = self.queued.front().copied() {
            if now.saturating_sub(q.since) <= wait {
                break;
            }
            self.queued.pop_front();
            self.count(q.addr, 0, -1);
            self.woken.push(q.ticket);
        }
        while self.running.len() < self.limit() as usize && !self.queued.is_empty() {
            // Меньше всего запросов в работе у адреса, при равенстве — давний
            // (порядок очереди — порядок прихода).
            let least = self
                .loads
                .iter()
                .filter(|l| l.queued > 0)
                .map(|l| l.running)
                .min()
                .expect("queue is not empty");
            let i = self
                .queued
                .iter()
                .position(|q| self.load(q.addr).is_some_and(|l| l.running == least))
                .expect("address with the least running is queued");
            let q = self.queued.remove(i).expect("queued index");
            self.running.push(Running {
                ticket: q.ticket,
                addr: q.addr,
                probe: false,
                epoch: self.breaker.epoch(),
            });
            self.count(q.addr, 1, -1);
            self.woken.push(q.ticket);
        }
    }

    /// Запрос завершён (или снят из очереди). Кого разбудить — в
    /// [`Controller::take_woken`].
    pub fn finish(&mut self, ticket: Ticket, now: u64, outcome: Outcome) {
        if let Some(i) = self.running.iter().position(|r| r.ticket == ticket) {
            let r = self.running.swap_remove(i);
            self.count(r.addr, -1, 0);
            let inflight = self.running.len() as u32 + 1;
            // Предел учит любой ответ, автомат — только своего поколения.
            let current = r.epoch == self.breaker.epoch();
            match outcome {
                Outcome::Ok { rtt_us } => {
                    self.limit.on_sample(rtt_us, inflight, now);
                    if current {
                        self.fail_from = None;
                        self.fail_multi = false;
                        self.breaker.record(r.epoch, now, true, true);
                    }
                }
                Outcome::Failed => {
                    self.limit.on_drop();
                    if current {
                        match self.fail_from {
                            None => self.fail_from = Some(r.addr),
                            Some(a) if a != r.addr => self.fail_multi = true,
                            Some(_) => {}
                        }
                        self.breaker.record(r.epoch, now, false, self.fail_multi);
                        if matches!(self.breaker.state(), BreakerState::Open { .. }) {
                            self.fail_from = None;
                            self.fail_multi = false;
                            self.refuse_queued();
                        }
                    }
                }
                Outcome::Ignore => {
                    if r.probe {
                        self.breaker.probe_abandoned();
                    }
                }
            }
        } else if let Some(i) = self.queued_at(ticket) {
            let q = self.queued.remove(i).expect("queued index");
            self.count(q.addr, 0, -1);
        } else {
            self.forget_refused(ticket);
        }
        self.pump(now);
    }
}

fn secs(us: u64) -> u32 {
    u32::try_from(us.div_ceil(1_000_000))
        .unwrap_or(u32::MAX)
        .max(1)
}
