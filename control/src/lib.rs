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
//! - **загрузки**: запрос, тело которого ещё идёт от клиента, ждёт клиента, а
//!   не приложение. Таких в счёт предела — не больше половины, от одного
//!   адреса — не больше четверти ([`Controller::admit_upload`]): иначе
//!   несколько клиентов, шлющих тело по капле, заняли бы весь предел. Тело
//!   пришло ([`Controller::received`]) — запрос обычный. Лишние загрузки
//!   ждут в своей очереди (`upload_wait_us`): она не признак нагрузки, и
//!   обычные запросы её не замечают;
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
pub mod seats;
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
    /// Сколько ждёт своей очереди загрузка: места держат тела чужих клиентов,
    /// а не приложение, и срок отказа ему не поможет.
    pub upload_wait_us: u64,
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
        upload_wait_us: 30_000_000,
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
    /// Тело ещё идёт от клиента.
    upload: bool,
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
    /// Из них загрузки.
    running_uploads: u32,
    queued_uploads: u32,
}

impl<A> Load<A> {
    /// Ждущих в очереди загрузок или обычных запросов.
    fn waiting(&self, upload: bool) -> u32 {
        match upload {
            true => self.queued_uploads,
            false => self.queued - self.queued_uploads,
        }
    }
}

/// Столько очередь стоит без единого ответа программы, прежде чем просевший
/// предел сделает шаг вверх ([`Gradient::recover`]). От наименьшего до
/// обычного начального — около полутора секунд, меньше срока в очереди.
const STALL_US: u64 = 100_000;

/// Сколько разных адресов должны получить ошибки, чтобы автомат закрыл
/// программу для всех: у тихой программы двоим хватило бы одного медленного
/// адреса страницы.
pub const WITNESSES: usize = 3;

/// Столько после паузы автомата пробу ждут от адреса с недавним успехом.
/// Иначе её каждый раз забирал бы тот, чьи запросы и вызывают ошибки, и два
/// таких адреса держали бы программу закрытой для всех.
const PROBE_WAIT_US: u64 = 500_000;
/// Адресов с недавним успехом.
const TRUSTED: usize = 8;

#[derive(Debug, Clone)]
pub struct Controller<A> {
    cfg: Config,
    limit: Gradient,
    /// Последний ответ программы или попытка вернуть предел.
    moved_us: u64,
    /// Последний запрос кончился ошибкой: предел без ответов не растёт.
    failing: bool,
    /// Кому из очереди сказано проснуться к следующему шагу.
    scout: Option<Ticket>,
    breaker: Breaker,
    running: Vec<Running<A>>,
    /// В порядке прихода: билеты возрастают (поиск билета — двоичный), а
    /// время прихода не убывает (`now` у вызывающего монотонно) — первым
    /// истекает первый.
    queued: VecDeque<Queued<A>>,
    /// То же для загрузок.
    queued_uploads: VecDeque<Queued<A>>,
    /// Активные адреса (есть запросы в работе или в очереди).
    loads: Vec<Load<A>>,
    /// Загрузок в работе.
    uploads: u32,
    next: u64,
    /// Разные адреса ошибок текущей серии, до [`WITNESSES`] (С9).
    fail_from: Vec<A>,
    /// Кому программа недавно ответила, последний — в конце; ошибка убирает.
    trusted: Vec<A>,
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
            moved_us: 0,
            failing: false,
            scout: None,
            breaker: Breaker::new(cfg.breaker),
            running: Vec::new(),
            queued: VecDeque::new(),
            queued_uploads: VecDeque::new(),
            loads: Vec::new(),
            uploads: 0,
            next: 1,
            fail_from: Vec::new(),
            trusted: Vec::new(),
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
        self.queued.len() + self.queued_uploads.len()
    }

    fn line(&mut self, upload: bool) -> &mut VecDeque<Queued<A>> {
        match upload {
            true => &mut self.queued_uploads,
            false => &mut self.queued,
        }
    }

    /// Предел занят или в очереди ждут (загрузки ждут своих мест, а не
    /// приложения).
    pub fn under_pressure(&self) -> bool {
        self.occupied() >= self.limit() || !self.queued.is_empty()
    }

    /// Загрузок в работе: всего и от одного адреса.
    pub fn upload_limits(&self) -> (u32, u32) {
        let all = (self.limit() / 2).max(1);
        (all, (all / 2).max(1))
    }

    /// Занято мест предела. Предел мог опуститься, когда загрузки уже шли:
    /// лишние места обычных запросов не занимают.
    pub fn occupied(&self) -> u32 {
        self.running.len() as u32 - self.uploads + self.uploads.min(self.upload_limits().0)
    }

    /// Есть ли место загрузке адреса, у которого их уже `own`.
    fn upload_room(&self, own: u32) -> bool {
        let (all, one) = self.upload_limits();
        self.uploads < all && own < one
    }

    /// Можно ли пустить запрос адреса сейчас.
    fn fits(&self, addr: A, upload: bool) -> bool {
        let own = || self.load(addr).map_or(0, |l| l.running_uploads);
        self.occupied() < self.limit() && (!upload || self.upload_room(own()))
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
    fn count(&mut self, addr: A, upload: bool, dr: i32, dq: i32) {
        let i = match self.loads.iter().position(|l| l.addr == addr) {
            Some(i) => i,
            None => {
                self.loads.push(Load {
                    addr,
                    running: 0,
                    queued: 0,
                    running_uploads: 0,
                    queued_uploads: 0,
                });
                self.loads.len() - 1
            }
        };
        let l = &mut self.loads[i];
        l.running = l.running.checked_add_signed(dr).expect("running count");
        l.queued = l.queued.checked_add_signed(dq).expect("queued count");
        if upload {
            let (r, q) = (&mut l.running_uploads, &mut l.queued_uploads);
            *r = r.checked_add_signed(dr).expect("running uploads");
            *q = q.checked_add_signed(dq).expect("queued uploads");
            self.uploads = self.uploads.checked_add_signed(dr).expect("uploads");
        }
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
        self.enter(addr, false, now)
    }

    /// Допуск запроса, тело которого ещё не пришло.
    pub fn admit_upload(&mut self, addr: A, now: u64) -> Admit {
        self.enter(addr, true, now)
    }

    /// Тело запроса пришло: дальше он ждёт только приложение. Места он не
    /// теряет, даже если предел уже занят.
    pub fn received(&mut self, ticket: Ticket, now: u64) {
        let found = self.running.iter_mut().find(|r| r.ticket == ticket);
        if let Some(r) = found.filter(|r| r.upload) {
            r.upload = false;
            let addr = r.addr;
            let l = self.loads.iter_mut().find(|l| l.addr == addr);
            l.expect("running address").running_uploads -= 1;
            self.uploads -= 1;
            self.pump(now);
        }
    }

    fn enter(&mut self, addr: A, upload: bool, now: u64) -> Admit {
        self.pump(now);
        if let BreakerState::Open { until, .. } = self.breaker.state()
            && (until..until + PROBE_WAIT_US).contains(&now)
            && !self.trusted.is_empty()
            && !self.trusted.contains(&addr)
        {
            return Admit::Reject {
                reason: Reason::Breaker,
                retry_after_s: 1,
            };
        }
        let probe = match self.breaker.check(now) {
            Ok(p) => p,
            // Пробой стала загрузка, и её тело ещё идёт: клиент по капле
            // держал бы программу закрытой для всех. Проба — этот запрос.
            Err(_) if !upload && self.fits(addr, false) && self.take_probe() => true,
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
        // После `pump` в очереди только те, кому места нет: загрузки сверх
        // своей доли обычному запросу не мешают.
        let free = self.fits(addr, upload);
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
                upload,
                probe,
                epoch: self.breaker.epoch(),
            });
            self.count(addr, upload, 1, 0);
            return Admit::Go(ticket);
        }
        let most = self.cfg.queue_len;
        if self.line(upload).len() >= most && most > 0 {
            self.displace(addr, upload);
        }
        if self.line(upload).len() < most {
            let ticket = self.ticket();
            self.line(upload).push_back(Queued {
                ticket,
                addr,
                since: now,
            });
            self.count(addr, upload, 0, 1);
            return Admit::Queued(ticket);
        }
        Admit::Reject {
            reason: Reason::QueueFull,
            retry_after_s: 1,
        }
    }

    /// Забирает пробу у загрузки, тело которой ещё идёт.
    fn take_probe(&mut self) -> bool {
        // Пробы прежних поколений автомат уже не ждёт.
        let epoch = self.breaker.epoch();
        let slow = self
            .running
            .iter_mut()
            .find(|r| r.probe && r.upload && r.epoch == epoch);
        slow.map(|r| r.probe = false).is_some()
    }

    /// Очередь полна: снимает самый новый запрос самого нагруженного адреса
    /// в очереди, если у него запросов больше, чем у `addr`, больше чем на
    /// один. При равной нагрузке — адрес с самым новым запросом.
    fn displace(&mut self, addr: A, upload: bool) {
        let mine = self.held(addr);
        // Самый нагруженный из адресов в очереди; при равенстве — тот, чей
        // запрос в очереди новее.
        let Some(most) = self
            .loads
            .iter()
            .filter(|l| l.waiting(upload) > 0)
            .map(|l| l.running + l.queued)
            .max()
        else {
            return;
        };
        if most <= mine + 1 {
            return;
        }
        let line = match upload {
            true => &self.queued_uploads,
            false => &self.queued,
        };
        let i = line
            .iter()
            .rposition(|q| self.held(q.addr) == most)
            .expect("victim is queued");
        let q = self.line(upload).remove(i).expect("victim is queued");
        self.count(q.addr, upload, 0, -1);
        self.woken.push(q.ticket);
    }

    /// Место билета в очереди: загрузок ли она и какое.
    fn queued_at(&self, ticket: Ticket) -> Option<(bool, usize)> {
        let at = |line: &VecDeque<Queued<A>>| line.binary_search_by_key(&ticket, |q| q.ticket);
        let normal = at(&self.queued).map(|i| (false, i));
        normal.or_else(|_| at(&self.queued_uploads).map(|i| (true, i))).ok()
    }

    fn wait_us(&self, upload: bool) -> u64 {
        match upload {
            true => self.cfg.upload_wait_us,
            false => self.cfg.queue_wait_us,
        }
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

    /// Когда стоящая очередь попробует поднять предел, если до того никто не
    /// закончит. Простой процессора смотрит сам шаг: он меняется без событий
    /// контура.
    fn next_step(&self) -> Option<u64> {
        let first = self.queued.front()?;
        let stalled = !self.failing && self.limit.is_low();
        stalled.then(|| first.since.max(self.moved_us) + STALL_US)
    }

    /// Когда опросить билет снова (для таймера): истекает ожидание самого
    /// давнего в очереди, а ему самому — ещё и к шагу предела.
    pub fn next_wake(&self, ticket: Ticket) -> Option<u64> {
        let step = self.next_step().filter(|_| self.scout == Some(ticket));
        self.next_expiry().into_iter().chain(step).min()
    }

    /// Когда истекает ожидание самого давнего в очереди.
    pub fn next_expiry(&self) -> Option<u64> {
        let normal = self.queued.front().map(|q| q.since + self.wait_us(false));
        let upload = self.queued_uploads.front();
        let upload = upload.map(|q| q.since + self.wait_us(true));
        normal.into_iter().chain(upload).min()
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
        for upload in [false, true] {
            while let Some(q) = self.line(upload).pop_front() {
                self.count(q.addr, upload, 0, -1);
                self.woken.push(q.ticket);
                self.refused.push(q.ticket);
            }
        }
        self.refused.sort_unstable();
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
        for upload in [false, true] {
            let wait = self.wait_us(upload);
            while let Some(q) = self.line(upload).front().copied() {
                if now.saturating_sub(q.since) <= wait {
                    break;
                }
                self.line(upload).pop_front();
                self.count(q.addr, upload, 0, -1);
                self.woken.push(q.ticket);
            }
        }
        if self.next_step().is_some_and(|at| now >= at) {
            self.limit.recover();
            self.moved_us = now;
        }
        while self.occupied() < self.limit() {
            // Меньше всего запросов в работе у адреса, при равенстве — давний
            // (порядок очереди — порядок прихода).
            let next = [false, true].into_iter().filter_map(|u| self.next_in(u));
            let Some((_, _, upload, i)) = next.min() else {
                break;
            };
            let q = self.line(upload).remove(i).expect("queued index");
            self.running.push(Running {
                ticket: q.ticket,
                addr: q.addr,
                upload,
                probe: false,
                epoch: self.breaker.epoch(),
            });
            self.count(q.addr, upload, 1, -1);
            self.woken.push(q.ticket);
        }
        // Первый в очереди ведёт счёт шагам: сменился — новому поставить таймер.
        let scout = self.next_step().and(self.queued.front()).map(|q| q.ticket);
        if scout != self.scout {
            self.scout = scout;
            self.woken.extend(scout);
        }
    }

    /// Кто первый в очереди: запросов его адреса в работе, билет, загрузок ли
    /// очередь и место в ней. Загрузки сверх своей доли ждут дальше.
    fn next_in(&self, upload: bool) -> Option<(u32, Ticket, bool, usize)> {
        let ready = |l: &Load<A>| !upload || self.upload_room(l.running_uploads);
        let waits = self.loads.iter().filter(|l| l.waiting(upload) > 0 && ready(l));
        let least = waits.map(|l| l.running).min()?;
        let line = match upload {
            true => &self.queued_uploads,
            false => &self.queued,
        };
        let i = line
            .iter()
            .position(|q| {
                self.load(q.addr)
                    .is_some_and(|l| l.running == least && ready(l))
            })
            .expect("address with the least running is queued");
        Some((least, line[i].ticket, upload, i))
    }

    /// Экземпляр апстрима поднялся заново и готов: открытый автомат
    /// закрывается, не дожидаясь паузы. Поздние ответы прежнего его не меняют.
    pub fn recovered(&mut self) -> bool {
        self.breaker.recovered()
    }

    /// Запрос завершён (или снят из очереди). Кого разбудить — в
    /// [`Controller::take_woken`].
    pub fn finish(&mut self, ticket: Ticket, now: u64, outcome: Outcome) {
        if let Some(i) = self.running.iter().position(|r| r.ticket == ticket) {
            let inflight = self.occupied();
            let r = self.running.swap_remove(i);
            self.count(r.addr, r.upload, -1, 0);
            // Предел учит любой ответ, автомат — только своего поколения.
            let current = r.epoch == self.breaker.epoch();
            match outcome {
                Outcome::Ok { rtt_us } => {
                    (self.moved_us, self.failing) = (now, false);
                    if self.trusted.last() != Some(&r.addr) {
                        self.trusted.retain(|a| *a != r.addr);
                        if self.trusted.len() == TRUSTED {
                            self.trusted.remove(0);
                        }
                        self.trusted.push(r.addr);
                    }
                    self.limit.on_sample(rtt_us, inflight, now);
                    if current {
                        self.fail_from.clear();
                        self.breaker.record(r.epoch, now, true, true);
                    }
                }
                Outcome::Failed => {
                    self.failing = true;
                    self.trusted.retain(|a| *a != r.addr);
                    self.limit.on_drop();
                    if current {
                        if self.fail_from.len() < WITNESSES && !self.fail_from.contains(&r.addr) {
                            self.fail_from.push(r.addr);
                        }
                        let corroborated = self.fail_from.len() >= WITNESSES;
                        self.breaker.record(r.epoch, now, false, corroborated);
                        if matches!(self.breaker.state(), BreakerState::Open { .. }) {
                            self.fail_from.clear();
                            self.refuse_queued();
                        }
                    }
                }
                Outcome::Ignore => {
                    if r.probe && current {
                        self.breaker.probe_abandoned();
                    }
                }
            }
        } else if let Some((upload, i)) = self.queued_at(ticket) {
            let q = self.line(upload).remove(i).expect("queued index");
            self.count(q.addr, upload, 0, -1);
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
