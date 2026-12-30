//! Входная точка (находки 7, 8, 10, 11): внешний порт программы обслуживает
//! WS-OS, программа слушает тот же порт только на 127.0.0.1.
//!
//! Когда программа открывает на прослушивание порт из списка внешних
//! (`config::PUBLIC_PORTS`), ядро создаёт пул на своём внешнем адресе и
//! принимает соединения. HTTP разбирает процесс в кольце 3 (`httpd/`,
//! [`ring3`]): чужие байты ядро не читает. Здесь — то, что решает ядро: сколько
//! соединений занято, пускать ли запрос (контур, лимит на адрес), какой
//! экземпляр программы его получит, места долгих ответов и туннелей.
//!
//! Защита та же, что у сервера ядра: лимит соединений на адрес считает и
//! обслуживаемые (сокеты ядра остаются в пуле), молчащий клиент уступает место
//! ждущим (вытеснение). Адрес клиента из PROXY protocol принимается только от
//! терминатора TLS этой машины или доверенного балансировщика; он же
//! становится адресом соединения в пуле (доля, вытеснение).

use crate::net::pipe;
use crate::net::tcp::{self, TcpConn};
use crate::request_trace::RequestTrace;
use crate::sync::IrqMutex;
use crate::{config, metrics, time};
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::poll_fn;
use core::net::IpAddr;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::Poll;
use embassy_futures::select::{Either, select};
use picoserve::io::Socket as _;
use smoltcp::iface::SocketHandle;
use wsos_control::{Admit, Controller, Outcome, Reason, Ticket, Wait};
use wsos_gateway::{Metric, Stop};
use wsos_web::admission::client_net;

/// Реактивный контур входной точки (крейт `control`): предел запросов к
/// программе, очередь, справедливая доля, автомат отключения. Свой у каждой
/// программы (по базовому порту): медленная программа одного домена не
/// занимает предел других (этап 14). Метрики `gw_limit`, `gw_inflight`,
/// `gw_queued` — суммы.
static CONTROL: IrqMutex<Vec<(u16, Controller<IpAddr>)>> =
    IrqMutex::new("gateway control", Vec::new());
/// Последние предел и ожидание от управляющего процесса: для контуров,
/// созданных позже.
static RECONFIGURED: IrqMutex<Option<(u32, u64)>> = IrqMutex::new("gateway reconfigured", None);
/// Задачи, ждущие в очереди контура: (программа, билет) → waker. Ждущих —
/// тысячи (очередь контура — по соединению пула): поиск, а не обход.
static QUEUE_WAKERS: IrqMutex<BTreeMap<(u16, Ticket), core::task::Waker>> =
    IrqMutex::new("gateway queue", BTreeMap::new());

/// Операция с контуром программы `port`; затем будит задачи, чьи билеты
/// сдвинулись.
fn control<R>(port: u16, f: impl FnOnce(&mut Controller<IpAddr>) -> R) -> R {
    let (r, woken) = {
        let mut all = CONTROL.lock();
        let i = match all.iter().position(|(p, _)| *p == port) {
            Some(i) => i,
            None => {
                let mut ctl = Controller::new(config::control());
                if let Some((limit_max, queue_wait_us)) = *RECONFIGURED.lock() {
                    ctl.set_limit_max(limit_max);
                    ctl.set_queue_wait_us(queue_wait_us);
                }
                all.push((port, ctl));
                all.len() - 1
            }
        };
        let ctl = &mut all[i].1;
        ctl.set_cpu_idle(u8::try_from(metrics::CPU_IDLE_PCT.get()).unwrap_or(100));
        let r = f(ctl);
        let woken = ctl.take_woken();
        let (mut limit, mut inflight, mut queued) = (0u64, 0u64, 0u64);
        for (_, c) in all.iter() {
            limit += u64::from(c.limit());
            inflight += c.inflight() as u64;
            queued += c.queued() as u64;
        }
        metrics::GW_LIMIT.set(limit);
        metrics::GW_INFLIGHT.set(inflight);
        metrics::GW_QUEUED.set(queued);
        (r, woken)
    };
    wake(port, woken);
    r
}

/// Будит задачи, чьи билеты сдвинулись (пущены или сняты из очереди).
fn wake(port: u16, tickets: Vec<Ticket>) {
    if tickets.is_empty() {
        return;
    }
    let wakers: Vec<core::task::Waker> = {
        let mut list = QUEUE_WAKERS.lock();
        tickets
            .iter()
            .filter_map(|&t| list.remove(&(port, t)))
            .collect()
    };
    for w in wakers {
        w.wake();
    }
}

/// Тело запроса пришло: место загрузки свободно для следующей.
fn received(port: u16, ticket: Ticket) {
    control(port, |c| c.received(ticket, time::uptime_us()));
}

/// Допуск запроса к программе `port`: сразу, после очереди или отказ `503`.
/// `upload` — тело запроса ещё идёт от клиента.
async fn acquire(port: u16, client: IpAddr, upload: bool) -> Result<Ticket, Stop> {
    // Ни один экземпляр не готов (`readiness.rs`): ответ сразу, без очереди
    // и без счёта ошибок — перезапуск тут не поможет.
    if nobody_ready(port) {
        metrics::GW_REJECTED_NOT_READY.inc();
        return Err(Stop::Error(
            503,
            "Service Unavailable",
            Some(NOT_READY_RETRY_S),
        ));
    }
    let addr = client_net(client);
    let reject = |reason: Reason, retry: u32| {
        match reason {
            // Свою долю превысил клиент, а не сервис болен: 429, а не 503
            // (RESILIENCE Т4) — балансировщик не выводит источник.
            Reason::Share => {
                metrics::GW_REJECTED_SHARE.inc();
                return Stop::Error(429, "Too Many Requests", Some(retry));
            }
            Reason::Breaker => metrics::GW_REJECTED_BREAKER.inc(),
            Reason::QueueFull | Reason::Expired => metrics::GW_REJECTED_QUEUE.inc(),
        }
        Stop::Error(503, "Service Unavailable", Some(retry))
    };
    let admitted = control(port, |c| match upload {
        true => c.admit_upload(addr, time::uptime_us()),
        false => c.admit(addr, time::uptime_us()),
    });
    let ticket = match admitted {
        Admit::Go(t) => return Ok(t),
        Admit::Queued(t) => t,
        Admit::Reject {
            reason,
            retry_after_s,
        } => return Err(reject(reason, retry_after_s)),
    };
    let mut guard = Pending(port, Some(ticket));
    loop {
        let expiry = control(port, |c| c.next_wake(ticket)).unwrap_or(time::uptime_us() + 1_000_000);
        let ready = poll_fn(|cx| {
            let (wait, next) = control(port, |c| {
                (c.poll(ticket, time::uptime_us()), c.next_wake(ticket))
            });
            // Срок ожидания сократили (`reconfigure`): таймер ниже стоит на
            // прежний — выйти и поставить его заново.
            if wait == Wait::Pending && next.is_none_or(|n| n >= expiry) {
                QUEUE_WAKERS
                    .lock()
                    .insert((port, ticket), cx.waker().clone());
                return Poll::Pending;
            }
            Poll::Ready(wait)
        });
        match select(ready, crate::timer::sleep_until(expiry + 1)).await {
            Either::First(Wait::Go) => {
                guard.1 = None;
                return Ok(ticket);
            }
            Either::First(Wait::Pending) => {}
            Either::First(Wait::Refused { retry_after_s }) => {
                guard.1 = None;
                return Err(reject(Reason::Breaker, retry_after_s));
            }
            Either::First(Wait::Expired) => {
                guard.1 = None;
                return Err(reject(Reason::Expired, 1));
            }
            // Срок ожидания чьего-то билета: `poll` снимет просроченные.
            Either::Second(()) => control(port, |c| c.pump(time::uptime_us())),
        }
    }
}

/// Билет в очереди программы: если задача ушла (клиент закрыл), билет
/// снимается.
struct Pending(u16, Option<Ticket>);

impl Drop for Pending {
    fn drop(&mut self) {
        if let Some(t) = self.1 {
            let port = self.0;
            QUEUE_WAKERS.lock().remove(&(port, t));
            control(port, |c| c.finish(t, time::uptime_us(), Outcome::Ignore));
        }
    }
}

/// Запрос к программе: при завершении отдаёт контуру итог (по умолчанию —
/// «ничего не известно»: клиент ушёл раньше ответа).
struct InFlight {
    port: u16,
    ticket: Ticket,
    outcome: Outcome,
}

impl Drop for InFlight {
    fn drop(&mut self) {
        let port = self.port;
        QUEUE_WAKERS.lock().remove(&(port, self.ticket));
        control(port, |c| {
            c.finish(self.ticket, time::uptime_us(), self.outcome)
        });
    }
}

/// Порты, для которых уже есть входная точка.
static STARTED: IrqMutex<Vec<(u16, Arc<Handlers>)>> = IrqMutex::new("gateway ports", Vec::new());
/// Обработчиков на всех портах вместе ([`conns`]).
static CONNS: AtomicUsize = AtomicUsize::new(0);

/// Соединений клиентов на всех портах входной точки, сколько их бывает сразу.
/// Процессы HTTP ведут все порты вместе, и пределы им — отсюда
/// ([`ring3::conns_each`]), а не из [`config::gateway_conns`] одного порта.
pub fn conns() -> usize {
    CONNS.load(Ordering::Relaxed)
}

fn handlers(port: u16) -> Option<Arc<Handlers>> {
    let started = STARTED.lock();
    started.iter().find(|(p, _)| *p == port).map(|(_, h)| h.clone())
}

/// Занято больше трёх четвертей обработчиков порта. Чужие порты не в счёт: их
/// соединения мест этого не занимают.
pub fn pressure(port: u16) -> bool {
    handlers(port).is_some_and(|h| h.busy.load(Ordering::Relaxed) * 4 > h.conns * 3)
}

/// Туннелей WebSocket и потоков событий на порт — не больше половины его
/// обработчиков (туннель держит обработчик, остальным запросам нужно место).
fn tunnels(port: u16) -> usize {
    handlers(port).map_or_else(config::gateway_conns, |h| h.conns) / 2
}

/// Соединений с одного адреса.
fn per_ip() -> usize {
    config::gateway_per_ip_override().unwrap_or_else(|| {
        crate::apps::get()
            .and_then(|m| m.gateway.conns_per_ip)
            .map_or_else(config::gateway_per_ip, |n| n as usize)
    })
}

/// Предел соединений с адреса — из нового манифеста.
pub fn set_per_ip(port: u16) {
    tcp::set_per_ip(port, per_ip());
}

/// Запускает входную точку порта (один раз; программа может перезапускаться).
pub fn ensure(port: u16) {
    count_sharers();
    let conns = config::gateway_conns();
    let handlers = Arc::new(Handlers {
        conns,
        busy: AtomicUsize::new(0),
        acceptor: IrqMutex::new("gateway acceptor", None),
    });
    {
        let mut started = STARTED.lock();
        if started.iter().any(|(p, _)| *p == port) {
            return;
        }
        started.push((port, handlers.clone()));
    }
    CONNS.fetch_add(conns, Ordering::Relaxed);
    ring3::widen();
    tcp::init_pool_with_limit(
        conns + config::GATEWAY_BACKLOG,
        port,
        config::GATEWAY_RX_BUFFER,
        config::GATEWAY_TX_BUFFER,
        per_ip(),
        tcp::Listen::Public,
    );
    pipe::listen_terminator(port);
    crate::executor::spawn(acceptor(port, handlers));
    if crate::domains::enabled() {
        let names: Vec<&str> = crate::apps::get().map_or(Vec::new(), |m| {
            m.servers.iter().map(|s| s.name.as_str()).collect()
        });
        log!(
            "gateway",
            "port {port}: {} slots, backlog {}, servers {}",
            conns,
            config::GATEWAY_BACKLOG,
            names.join(", ")
        );
        return;
    }
    let instances = crate::apps::instance_ports(port);
    log!(
        "gateway",
        "port {port}: {} slots, backlog {}, program on 127.0.0.1:{}{}",
        conns,
        config::GATEWAY_BACKLOG,
        instances.start,
        if instances.len() > 1 {
            alloc::format!("..{}", instances.end - 1)
        } else {
            alloc::string::String::new()
        }
    );
}

/// Обработчики порта: сколько заняты и задача приёма, ждущая свободного.
struct Handlers {
    conns: usize,
    busy: AtomicUsize,
    acceptor: IrqMutex<Option<core::task::Waker>>,
}

/// Приём соединений порта: пока занято меньше `conns` обработчиков, берёт
/// соединение из пула и порождает задачу на него. Задача обработчика (~12
/// КиБ) живёт, пока живо соединение, а не по одной на сокет пула (этап 11а).
/// Число свободных обработчиков пул знает (`tcp::set_free_handlers`): пока
/// они есть, keep-alive соединения не уступают и молчащие не вытесняются,
/// даже когда задача приёма ещё не успела забрать пришедшее соединение.
async fn acceptor(port: u16, handlers: Arc<Handlers>) {
    let conns = handlers.conns;
    tcp::set_free_handlers(port, conns);
    loop {
        poll_fn(|cx| {
            if handlers.busy.load(Ordering::Acquire) < conns {
                return Poll::Ready(());
            }
            *handlers.acceptor.lock() = Some(cx.waker().clone());
            // Обработчик мог освободиться до записи waker.
            if handlers.busy.load(Ordering::Acquire) < conns {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        // Клиент по TCP из пула или канал терминатора TLS (`net::pipe`):
        // обработчиков на порт — `conns` на оба вида вместе.
        let conn = select(TcpConn::accept_public(port), pipe::accept_terminator(port)).await;
        let busy = handlers.busy.fetch_add(1, Ordering::AcqRel) + 1;
        tcp::set_free_handlers(port, conns.saturating_sub(busy));
        let h = handlers.clone();
        crate::executor::spawn(async move {
            match conn {
                Either::First(conn) => handle_conn(conn, port).await,
                Either::Second(end) => handle_pipe(end, port).await,
            }
            let busy = h.busy.fetch_sub(1, Ordering::AcqRel) - 1;
            tcp::set_free_handlers(port, conns.saturating_sub(busy));
            if let Some(w) = h.acceptor.lock().take() {
                w.wake();
            }
        });
    }
}

/// Отказ разбора: 400 — сигнал по адресу клиента (этап 5, `net/filter.rs`).
fn signal_bad_request(client: IpAddr) {
    crate::net::filter::signal(client, crate::net::filter::Signal::BadRequest);
}

/// Соединение клиента от приёма до освобождения сокета.
async fn handle_conn(conn: TcpConn, port: u16) {
    metrics::GW_ACTIVE.inc();
    let handle = conn.handle();
    let peer = tcp::with_socket(handle, |s| {
        s.remote_endpoint().map(|e| IpAddr::from(e.addr))
    });
    if let Some(peer) = peer {
        // Строке PROXY верим только от сокета, который ядро отметило как
        // сокет терминатора (`tcp::from_proxy_sender`), а не от любого
        // соединения с этой машины (аудит 8 декабря 2026, находка 3).
        let from_terminator = tcp::is_local(peer) && tcp::from_proxy_sender(handle);
        let info = wsos_gateway::Conn {
            peer,
            port,
            from_terminator,
            from_proxy: !from_terminator && tcp::is_trusted_proxy(peer),
        };
        ring3::serve_tcp(handle, &info).await;
    }
    let timeouts = picoserve::Timeouts {
        start_read_request: picoserve::time::Duration::from_millis(config::HEADER_TIMEOUT_MS),
        persistent_start_read_request: picoserve::time::Duration::from_millis(
            config::HEADER_TIMEOUT_MS,
        ),
        read_request: picoserve::time::Duration::from_millis(config::HEADER_TIMEOUT_MS),
        write: picoserve::time::Duration::from_millis(config::WRITE_PROGRESS_TIMEOUT_MS),
    };
    let _ = conn.shutdown(&timeouts, &crate::timer::KernelTimer).await;
    conn.release();
    metrics::GW_ACTIVE.sub(1);
}

pub mod ring3;

/// Первый канал терминатора отмечается в журнале.
static PIPE_SEEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Канал терминатора TLS (`net::pipe`). Канал создаёт только `connect` процесса терминатора
/// (`user/socket.rs`); адрес в его PROXY сверяется с принятыми на порту TLS
/// соединениями (`tcp::client_connected`).
async fn handle_pipe(end: pipe::End, port: u16) {
    metrics::GW_ACTIVE.inc();
    if !PIPE_SEEN.swap(true, Ordering::Relaxed) {
        log!(
            "gateway",
            "port {port}: TLS terminator connects through kernel pipes"
        );
    }
    let peer = crate::net::primary().unwrap_or(crate::net::LOOPBACK.address().into());
    let info = wsos_gateway::Conn {
        peer,
        port,
        from_terminator: true,
        from_proxy: false,
    };
    // Ответ остаётся в канале и дочитывается терминатором после закрытия.
    ring3::serve_pipe(end, &info).await;
    metrics::GW_ACTIVE.sub(1);
}

/// Срок ответа программы из манифеста, мс (`gateway_deadline_ms`; 0 — без
/// срока); `None` — ключа нет.
fn set_deadline_ms() -> Option<u64> {
    crate::apps::get()
        .and_then(|m| m.gateway.deadline_ms)
        .map(u64::from)
}

/// Сколько программе самое большее разрешено готовить ответ, мс. Без срока
/// (0) — как с наибольшим значением ключа: зависшую программу надо увидеть.
pub fn longest_answer_ms() -> u64 {
    const MOST_MS: u64 = 600_000;
    let all = match set_deadline_ms() {
        Some(0) => return MOST_MS,
        // Блок такой срок только сокращает.
        Some(ms) => return ms.max(config::GATEWAY_DEADLINE_MS),
        None => config::GATEWAY_DEADLINE_MS,
    };
    all.max(longest_route_ms())
}

/// Наибольший `proxy_read_timeout` манифеста, мс; 0 — нет ни одного.
fn longest_route_ms() -> u64 {
    let routes = crate::apps::get()
        .iter()
        .flat_map(|m| &m.servers)
        .flat_map(|s| s.locations.iter().map(|l| &l.directives).chain([&s.directives]))
        .filter_map(|d| d.proxy_read_timeout_ms)
        .max();
    routes.unwrap_or(0).into()
}

fn counter(metric: Metric) -> &'static metrics::Counter {
    match metric {
        Metric::Requests => &metrics::GW_REQUESTS,
        Metric::H2Conns => &metrics::GW_H2_CONNS,
        Metric::ProxyRejected => &metrics::GW_PROXY_REJECTED,
        Metric::H2Streams => &metrics::GW_H2_STREAMS,
        Metric::RejectedHeap => &metrics::GW_REJECTED_HEAP,
        Metric::BodyTooLarge => &metrics::GW_BODY_TOO_LARGE,
        Metric::WebsocketRejected => &metrics::GW_WEBSOCKET_REJECTED,
        Metric::WebsocketTotal => &metrics::GW_WEBSOCKET_TOTAL,
        Metric::AbandonedQueued => &metrics::GW_ABANDONED_QUEUED,
        Metric::AbandonedUpstream => &metrics::GW_ABANDONED_UPSTREAM,
        Metric::SourceWithheld => &metrics::GW_SOURCE_WITHHELD,
        Metric::AbandonedResponse => &metrics::GW_ABANDONED_RESPONSE,
        Metric::Yielded => &metrics::GW_YIELDED,
        Metric::Upstream => &metrics::GW_UPSTREAM,
        Metric::UpstreamReused => &metrics::GW_UPSTREAM_REUSED,
        Metric::UpstreamRetried => &metrics::GW_UPSTREAM_RETRIED,
        Metric::StaleIfError => &metrics::GW_CACHE_STALE_IF_ERROR,
        Metric::Responses => &metrics::GW_RESPONSES,
        Metric::Responses5xx => &metrics::GW_RESPONSES_5XX,
        Metric::ConnSlow => &metrics::CONN_SLOW,
        Metric::DeadlineExceeded => &metrics::GW_DEADLINE_EXCEEDED,
        Metric::UpstreamErrors => &metrics::GW_UPSTREAM_ERRORS,
        Metric::Rejected => &metrics::GW_REJECTED,
        Metric::CacheHits => &metrics::GW_CACHE_HITS,
        Metric::CacheStale => &metrics::GW_CACHE_STALE,
        Metric::CacheMisses => &metrics::GW_CACHE_MISSES,
        Metric::CacheCoalesced => &metrics::GW_CACHE_COALESCED,
        Metric::CachePass => &metrics::GW_CACHE_PASS,
        Metric::CacheBypass => &metrics::GW_CACHE_BYPASS,
        Metric::CacheStored => &metrics::GW_CACHE_STORED,
        Metric::CacheRejected => &metrics::GW_CACHE_REJECTED,
        Metric::CacheUncacheable => &metrics::GW_CACHE_UNCACHEABLE,
        Metric::CacheRefreshes => &metrics::GW_CACHE_REFRESHES,
        Metric::CacheRefreshFailed => &metrics::GW_CACHE_REFRESH_FAILED,
        Metric::DomainUnknown => &metrics::GW_DOMAIN_UNKNOWN,
        Metric::DomainMisdirected => &metrics::GW_DOMAIN_MISDIRECTED,
        Metric::DomainForbidden => &metrics::GW_DOMAIN_FORBIDDEN,
        Metric::DomainLimited => &metrics::GW_DOMAIN_LIMITED,
        Metric::LimitOverflow => &metrics::RATE_TABLE_OVERFLOW,
        Metric::Files => &metrics::GW_FILES,
    }
}

/// Программ, которым запросы приходят через общий порт доменов; без доменов у
/// каждой программы порт свой, и здесь 1.
static SHARERS: AtomicUsize = AtomicUsize::new(1);

/// Пересчитывает [`SHARERS`] по нынешнему манифесту.
fn count_sharers() {
    let shared = crate::domains::enabled().then(crate::apps::get).flatten();
    let n = shared.map_or(1, |m| {
        let ports = m.programs.iter().filter(|p| !p.acme).filter_map(|p| p.port);
        ports.filter(|&port| crate::domains::serves(port)).count()
    });
    SHARERS.store(n, Ordering::Relaxed);
}

/// Занятые места: порт входной точки, порт программы, сколько.
static SEATS: IrqMutex<Vec<(u16, u16, usize)>> = IrqMutex::new("gateway seats", Vec::new());

/// Место порта `door`, занятое запросом к программе `program`: от выбора
/// программы до конца ответа, а у туннеля — до его конца. Порт у программы
/// свой — делить нечего, и место не считается (`program` 0).
struct Seat {
    door: u16,
    program: u16,
}

impl Seat {
    /// `None` — программа заняла всё, что можно, не отнимая мест у соседей
    /// (`wsos_gateway::seats`).
    fn take(door: u16, program: u16) -> Option<Self> {
        let programs = SHARERS.load(Ordering::Relaxed);
        if programs <= 1 {
            return Some(Self { door, program: 0 });
        }
        let total = handlers(door).map_or_else(config::gateway_conns, |h| h.conns);
        let mut seats = SEATS.lock();
        let of_door = seats.iter().filter(|s| s.0 == door);
        let busy = of_door.map(|s| s.2).sum();
        let mine = seats.iter().position(|s| (s.0, s.1) == (door, program));
        let own = mine.map_or(0, |i| seats[i].2);
        if !wsos_gateway::seats::admits(total, programs, busy, own) {
            return None;
        }
        match mine {
            Some(i) => seats[i].2 += 1,
            None => seats.push((door, program, 1)),
        }
        Some(Self { door, program })
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        if self.program == 0 {
            return;
        }
        let mut seats = SEATS.lock();
        let mine = seats.iter().position(|s| (s.0, s.1) == (self.door, self.program));
        if let Some(i) = mine {
            seats[i].2 -= 1;
            if seats[i].2 == 0 {
                seats.swap_remove(i);
            }
        }
    }
}

/// Место туннеля WebSocket (`gw_websockets`): номер записи в [`TUNNELS`] и
/// место порта, которое было у запроса.
struct WebSocketSlot {
    id: u64,
    _seat: Option<Seat>,
}

/// Туннель (или запрос, который им станет): клиент (`client_net`), последний байт,
/// вытеснен ли и кого будить при вытеснении.
struct Tunnel {
    id: u64,
    ip: IpAddr,
    /// Порт экземпляра программы.
    port: u16,
    /// Порт самой программы.
    program: u16,
    /// Порт входной точки, чей обработчик занят.
    door: u16,
    /// Доверенный шлюз: за адресом все клиенты.
    shared: bool,
    last_us: u64,
    evicted: bool,
    waker: Option<core::task::Waker>,
}

/// Туннели входной точки, на каждый порт — не больше [`tunnels`] живых (и
/// вытесненных, которые ещё не закрылись).
static TUNNELS: crate::sync::IrqMutex<Vec<Tunnel>> =
    crate::sync::IrqMutex::new("websockets", Vec::new());
static TUNNEL_IDS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

impl WebSocketSlot {
    /// Место для адреса `ip`, пришедшего на порт `door`, у экземпляра на
    /// `port`: мест у `door` — [`tunnels`], а у экземпляра — сколько позволяет его
    /// куча (`wsos_gateway::tunnels::room`). Все заняты — уступает туннель по
    /// `wsos_gateway::tunnels::victim`: дольше всех молчащий (не меньше
    /// `GATEWAY_WEBSOCKET_EVICT_IDLE_MS`), иначе — самый тихий у клиента с
    /// наибольшим числом туннелей. Иначе молчащие туннели держали бы места до
    /// 5 минут, а говорящие раз в полминуты — без срока, и новые получали 503.
    /// На общем порту программа берёт места по `wsos_gateway::seats`: сверх
    /// того новый туннель — только вместо её же туннеля.
    /// Отказ — код ответа: 503 (мест нет), 429 (у адреса своя доля).
    fn take(ip: IpAddr, door: u16, program: u16, port: u16, seat: Option<Seat>) -> Result<Self, u16> {
        let total = tunnels(door);
        let per_addr = (total / 8).max(4);
        let now = crate::time::uptime_us();
        // Доверенный шлюз (NAT QEMU, `WSOS_TRUST_GATEWAY`) — все клиенты с
        // одного адреса: доля на адрес к нему не применяется, как и другие
        // пределы на адрес.
        let trusted = crate::net::tcp::is_trusted(ip);
        let ip = client_net(ip);
        let (heap, fits) = pipe::tunnel_heap(port).unwrap_or((u64::MAX, true));
        let (own, own_per_addr) = wsos_gateway::tunnels::room(heap, pipe::START_HEAP);
        let mut t = TUNNELS.lock();
        let own_live = |x: &&Tunnel| !x.evicted && x.port == port;
        if !trusted && t.iter().filter(own_live).filter(|x| x.ip == ip).count() >= own_per_addr {
            return Err(429);
        }
        // Туннели с непрочитанными данными держат больше, чем заложено в число
        // мест: новый — вместо одного из них.
        let own_full = !fits || t.iter().filter(own_live).count() >= own;
        let live = |x: &&Tunnel| !x.evicted && x.door == door;
        if !trusted && t.iter().filter(live).filter(|x| x.ip == ip).count() >= per_addr {
            return Err(429);
        }
        let busy = t.iter().filter(live).count();
        let same = |x: &&Tunnel| live(x) && x.program == program;
        let programs = SHARERS.load(Ordering::Relaxed);
        let crowded = !wsos_gateway::seats::admits(total, programs, busy, t.iter().filter(same).count());
        let full = busy >= total;
        if own_full || crowded || full {
            let idle = config::GATEWAY_WEBSOCKET_EVICT_IDLE_MS * 1000;
            let (index, live): (Vec<usize>, Vec<wsos_gateway::tunnels::Live>) = t
                .iter()
                .enumerate()
                // Уступивший освобождает всё, чего не хватает: у экземпляра
                // бывают туннели и с другого порта.
                .filter(|(_, x)| {
                    (!own_full || own_live(x)) && (!crowded || same(x)) && (!full || live(x))
                })
                .map(|(i, x)| {
                    let live = wsos_gateway::tunnels::Live {
                        client: x.ip,
                        last_us: x.last_us,
                        shared: x.shared,
                    };
                    (i, live)
                })
                .unzip();
            let i = wsos_gateway::tunnels::victim(&live, ip, now, idle).ok_or(503u16)?;
            let victim = &mut t[index[i]];
            if now.saturating_sub(victim.last_us) < idle {
                metrics::GW_WEBSOCKET_EVICTED_SHARE.inc();
            }
            victim.evicted = true;
            if let Some(w) = victim.waker.take() {
                w.wake();
            }
            metrics::GW_WEBSOCKETS.sub(1);
            metrics::GW_WEBSOCKET_EVICTED.inc();
        }
        let id = TUNNEL_IDS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        t.push(Tunnel {
            id,
            ip,
            port,
            program,
            door,
            shared: trusted,
            last_us: now,
            evicted: false,
            waker: None,
        });
        drop(t);
        metrics::GW_WEBSOCKETS.inc();
        Ok(WebSocketSlot { id, _seat: seat })
    }

    /// Вытеснен ли туннель; если нет — разбудить `waker` при вытеснении.
    fn evicted(&self, waker: &core::task::Waker) -> bool {
        let mut t = TUNNELS.lock();
        let Some(x) = t.iter_mut().find(|x| x.id == self.id) else {
            return true;
        };
        if !x.evicted && !x.waker.as_ref().is_some_and(|w| w.will_wake(waker)) {
            x.waker = Some(waker.clone());
        }
        x.evicted
    }

    /// Через долгий ответ прошли байты: `false` — место вытеснено.
    fn alive(&self) -> bool {
        let now = crate::time::uptime_us();
        let mut t = TUNNELS.lock();
        match t.iter_mut().find(|x| x.id == self.id) {
            Some(x) if !x.evicted => {
                x.last_us = now;
                true
            }
            _ => false,
        }
    }

    /// Через туннель прошли байты.
    fn touch(&self) {
        let now = crate::time::uptime_us();
        if let Some(x) = TUNNELS.lock().iter_mut().find(|x| x.id == self.id) {
            x.last_us = now;
        }
    }
}

impl Drop for WebSocketSlot {
    fn drop(&mut self) {
        let mut t = TUNNELS.lock();
        if let Some(i) = t.iter().position(|x| x.id == self.id) {
            if !t[i].evicted {
                metrics::GW_WEBSOCKETS.sub(1);
            }
            t.swap_remove(i);
        }
    }
}

/// Новые предел и ожидание в очереди от управляющего процесса (этап 8).
pub fn reconfigure(limit_max: u32, queue_wait_us: u64) {
    *RECONFIGURED.lock() = Some((limit_max, queue_wait_us));
    let ports: Vec<u16> = CONTROL.lock().iter().map(|(p, _)| *p).collect();
    for port in ports {
        control(port, |c| {
            c.set_limit_max(limit_max);
            c.set_queue_wait_us(queue_wait_us);
        });
    }
}

/// Запросы в работе по экземплярам: порт (127.0.0.1), поколение, сколько.
static INSTANCE_LOAD: IrqMutex<Vec<(u16, u32, u32)>> = IrqMutex::new("gateway instances", Vec::new());
/// Очередь среди одинаково занятых экземпляров.
static INSTANCE_TURN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Экземпляр программы, выбранный для запроса: пока жив, числится за ним.
struct Instance {
    port: u16,
    generation: u32,
}

impl Instance {
    /// Экземпляр за внешним портом `port`; пока все выведены из выбора
    /// (мягкая остановка, FAILURES П14) — запрос ждёт замену до
    /// [`DRAIN_HOLD_MS`], а не получает 502.
    async fn pick(port: u16) -> Self {
        let ports = crate::apps::instance_ports(port);
        let start = time::uptime_us();
        loop {
            if let Some(i) = Self::try_pick(port, false) {
                return i;
            }
            if !ports.clone().any(draining)
                || time::uptime_us().saturating_sub(start) > DRAIN_HOLD_MS * 1000
            {
                break;
            }
            crate::timer::sleep_ms(DRAIN_POLL_MS).await;
        }
        Self::try_pick(port, true).unwrap_or_else(|| unreachable!())
    }

    /// Экземпляр за внешним портом `port` с наименьшим числом запросов в
    /// работе среди слушающих и не выведенных из выбора (упавший и
    /// перезапускающийся пропускается); нет такого — `None`, а при
    /// `fallback` — первый (программа ответит отказом, 502).
    fn try_pick(port: u16, fallback: bool) -> Option<Self> {
        let ports = crate::apps::instance_ports(port);
        let mut load = INSTANCE_LOAD.lock();
        let busy =
            |p: u16, load: &Vec<(u16, u32, u32)>| load.iter().filter(|e| e.0 == p).map(|e| e.2).sum::<u32>();
        // Наименее занятый; среди равных — по кругу: иначе при коротких
        // запросах (ответ раньше следующего) всё шло бы первому экземпляру.
        let n = ports.len().max(1);
        let turn = INSTANCE_TURN.fetch_add(1, core::sync::atomic::Ordering::Relaxed) % n;
        let now = time::uptime_us();
        let fits = |p: u16, skip_suspect: bool, any: bool| {
            crate::apps::instance_listening(p)
                && !draining(p)
                && (any || !unready(p))
                && !(skip_suspect && (suspect(p, now) || stalled(p)))
        };
        // От наименее занятого к самому занятому: проверка одного — пять
        // блокировок, а подходит обычно первый же.
        let pick = |skip_suspect: bool, any: bool| {
            let mut tried = None;
            loop {
                let (next, p) = ports
                    .clone()
                    .cycle()
                    .skip(turn)
                    .take(n)
                    .enumerate()
                    .map(|(i, p)| ((busy(p, &load), i), p))
                    .filter(|(key, _)| tried.is_none_or(|t| *key > t))
                    .min()?;
                if fits(p, skip_suspect, any) {
                    return Some(p);
                }
                tried = Some(next);
            }
        };
        // Зависший экземпляр (П5) и экземпляр с занятым циклом событий (F8)
        // пропускаются, пока есть другие; единственный получает запросы, как
        // прежде (подождут в очереди его сокета, а не получат 502).
        let chosen = pick(true, false).or_else(|| pick(false, false));
        // Готовность пропала, пока запрос ждал в очереди: отвечает программа.
        let chosen = chosen.or_else(|| fallback.then(|| pick(false, true)).flatten());
        let chosen = match chosen {
            Some(p) => p,
            None if fallback => ports.start,
            None => return None,
        };
        let generation = pipe::pick_generation(chosen, crate::apps::live()).unwrap_or(u32::MAX);
        Some(Self::counted(&mut load, chosen, generation))
    }

    /// Запрос числится за выпуском `generation`.
    fn of(port: u16, generation: u32) -> Self {
        Self::counted(&mut INSTANCE_LOAD.lock(), port, generation)
    }

    fn counted(load: &mut Vec<(u16, u32, u32)>, port: u16, generation: u32) -> Self {
        match load.iter_mut().find(|e| (e.0, e.1) == (port, generation)) {
            Some(e) => e.2 += 1,
            None => load.push((port, generation, 1)),
        }
        Self { port, generation }
    }
}

/// Экземпляр, который получил бы запрос с `port` (127.0.0.1), не готов.
fn unready(port: u16) -> bool {
    pipe::pick_generation(port, crate::apps::live())
        .is_some_and(|g| crate::readiness::unready(port, g))
}

/// Через сколько клиенту повторить, когда не готов ни один экземпляр, с.
const NOT_READY_RETRY_S: u32 = 5;

/// Экземпляры за внешним портом `port` слушают, но ни один не готов. Пока
/// какой-то выведен ради перезапуска, запрос ждёт его замену ([`Instance`]).
fn nobody_ready(port: u16) -> bool {
    let mut listening = false;
    for p in crate::apps::instance_ports(port) {
        if draining(p) {
            return false;
        }
        if crate::apps::instance_listening(p) {
            if !unready(p) {
                return false;
            }
            listening = true;
        }
    }
    listening
}

/// Экземпляр с серией ошибок (П5, этап 18).
struct Suspect {
    port: u16,
    /// Ошибок подряд.
    fails: u32,
    /// До какого времени, мкс, выведен из выбора; 0 — не выводился.
    until: u64,
    /// Ядро сейчас само спрашивает экземпляр ([`examine`]).
    asked: bool,
}

static SUSPECT: IrqMutex<Vec<Suspect>> = IrqMutex::new("gateway suspects", Vec::new());
/// Ошибок 502–504 подряд, после которых ядро проверяет экземпляр само и, если
/// тот молчит, выводит его из выбора.
const SUSPECT_FAILS: u32 = 3;
/// На сколько он выводится; потом получает запрос на пробу, и первая же
/// ошибка ведёт к новой проверке.
const SUSPECT_PAUSE_MS: u64 = 30_000;

fn suspect(port: u16, now: u64) -> bool {
    SUSPECT.lock().iter().any(|e| e.port == port && now < e.until)
}

/// Когда экземпляр последний раз ответил на запрос: порт, поколение, мкс.
static ANSWERED: IrqMutex<Vec<(u16, u32, u64)>> = IrqMutex::new("gateway answers", Vec::new());

fn answered(port: u16, generation: u32) {
    let now = time::uptime_us();
    let mut a = ANSWERED.lock();
    match a.iter_mut().find(|e| (e.0, e.1) == (port, generation)) {
        Some(e) => e.2 = now,
        None => {
            // На одном порту — не больше двух поколений: в работе и на смену.
            if a.iter().filter(|e| e.0 == port).count() > 1
                && let Some((i, _)) = a.iter().enumerate().filter(|(_, e)| e.0 == port).min_by_key(|(_, e)| e.2)
            {
                a.swap_remove(i);
            }
            a.push((port, generation, now));
        }
    }
}

/// Отвечал ли экземпляр поколения `generation` на порту `port` за последние
/// `ms` миллисекунд.
pub fn answered_within(port: u16, generation: u32, ms: u64) -> bool {
    let now = time::uptime_us();
    ANSWERED
        .lock()
        .iter()
        .any(|e| (e.0, e.1) == (port, generation) && now.saturating_sub(e.2) < ms * 1000)
}

fn suspect_ok(port: u16) {
    let mut s = SUSPECT.lock();
    if let Some(i) = s.iter().position(|e| e.port == port) {
        s.swap_remove(i);
    }
}

/// Сами ошибки ещё ничего не решают: запрос, на котором программа рвёт
/// соединение, клиент может слать сколько угодно, и исправный экземпляр
/// уходил бы в карантин и на перезапуск. Решает ответ на запрос ядра.
fn suspect_fail(port: u16) {
    let now = time::uptime_us();
    let mut s = SUSPECT.lock();
    let i = s.iter().position(|e| e.port == port).unwrap_or_else(|| {
        s.push(Suspect {
            port,
            fails: 0,
            until: 0,
            asked: false,
        });
        s.len() - 1
    });
    let e = &mut s[i];
    e.fails += 1;
    let due = e.fails >= SUSPECT_FAILS * 2 || e.fails >= SUSPECT_FAILS && now >= e.until;
    if !due || core::mem::replace(&mut e.asked, true) {
        return;
    }
    drop(s);
    // Процесс входной точки сообщает об отказах с любого ядра, а задачи
    // программ запускает только CPU 0.
    crate::executor::spawn_from_any(examine(port));
}

/// Спрашивает экземпляр с серией ошибок: ответил — серия забыта, молчит —
/// выводится из выбора, а молчит и после этого — завис: перезапуск.
async fn examine(port: u16) {
    let alive = match pipe::pick_generation(port, crate::apps::live()) {
        Some(generation) => crate::readiness::answers(port, generation, crate::apps::health_path(port)).await,
        None => false,
    };
    if alive {
        suspect_ok(port);
        return;
    }
    let now = time::uptime_us();
    let mut s = SUSPECT.lock();
    // Записи нет — экземпляр за это время ответил клиенту или поднялся заново.
    let Some(e) = s.iter_mut().find(|e| e.port == port) else {
        return;
    };
    e.asked = false;
    let hung = e.until != 0 && e.fails >= SUSPECT_FAILS * 2;
    if hung {
        e.fails = 0;
        e.until = 0;
    } else {
        if now >= e.until {
            metrics::GW_INSTANCE_QUARANTINED.inc();
        }
        e.until = now + SUSPECT_PAUSE_MS * 1000;
    }
    drop(s);
    if hung {
        crate::apps::restart_hung(port, None, "gateway errors (502-504) again after quarantine");
    }
}

/// Экземпляр на порту `port` поднялся заново или снова готов: прежние ошибки к
/// нему не относятся. Без этого исправная программа отвечала бы отказом до
/// конца паузы автомата, до 30 с.
pub fn recovered(port: u16, generation: u32) {
    // Выпуск ещё не в работе — отвечает прежний: о нём это не говорит.
    if pipe::pick_generation(port, crate::apps::live()) != Some(generation) {
        return;
    }
    suspect_ok(port);
    let known: Vec<u16> = CONTROL.lock().iter().map(|(p, _)| *p).collect();
    if let Some(program) = known.into_iter().find(|&p| crate::apps::instance_ports(p).contains(&port)) {
        close_breaker(program);
    }
}

/// Программы в работе — из другого выпуска.
pub fn replaced() {
    count_sharers();
    SUSPECT.lock().clear();
    let known: Vec<u16> = CONTROL.lock().iter().map(|(p, _)| *p).collect();
    known.into_iter().for_each(close_breaker);
}

fn close_breaker(port: u16) {
    if control(port, Controller::recovered) {
        log!("gateway", "port {port}: the program is up again, requests are let in");
    }
}

/// Порты экземпляров, чей цикл событий занят дольше `LOOP_STALL_MS`
/// (аудит F8; следит `apps::watch_loops`).
static STALLED: IrqMutex<Vec<u16>> = IrqMutex::new("gateway stalled", Vec::new());

fn stalled(port: u16) -> bool {
    STALLED.lock().contains(&port)
}

/// Отметить экземпляр на порту `port` (127.0.0.1) как занятый (вне выбора,
/// пока есть другие) или свободный. Перезапуска это не вызывает.
pub fn set_stalled(port: u16, on: bool) {
    let mut s = STALLED.lock();
    let was = s.contains(&port);
    if on && !was {
        s.push(port);
        metrics::GW_INSTANCE_STALLED.add(1);
        metrics::GW_INSTANCE_STALLS.inc();
    } else if !on && was {
        s.retain(|&p| p != port);
        metrics::GW_INSTANCE_STALLED.sub(1);
    }
}

/// Порты экземпляров, выведенных из выбора (мягкая остановка, `apps.rs`).
static DRAINING: IrqMutex<Vec<u16>> = IrqMutex::new("gateway draining", Vec::new());
/// Сколько запрос ждёт замену, когда все экземпляры выведены из выбора, мс.
/// `WSOS_GATEWAY_DRAIN_HOLD_MS` при сборке — для тестов без KVM, где программы
/// поднимаются дольше.
pub const DRAIN_HOLD_MS: u64 = match option_env!("WSOS_GATEWAY_DRAIN_HOLD_MS") {
    Some(s) => crate::smp::parse_u64(s),
    None => 30_000,
};
const DRAIN_POLL_MS: u64 = 20;

fn draining(port: u16) -> bool {
    DRAINING.lock().contains(&port)
}

/// Вывести экземпляр на порту `port` (127.0.0.1) из выбора или вернуть.
/// При выводе свободные соединения с ним закрываются: программа видит их
/// конец и может выйти, не дожидаясь своего тайм-аута простоя.
pub fn drain(port: u16, on: bool) {
    {
        let mut d = DRAINING.lock();
        d.retain(|&p| p != port);
        if on {
            d.push(port);
        }
    }
    if on {
        ring3::drain_idle(port, u32::MAX);
    }
}

/// Подмена выпуска на ходу (этап 15): свободные соединения с экземплярами
/// поколения `generation` закрываются — новые запросы идут поколению в
/// работе, а старые экземпляры видят конец соединений.
pub fn close_idle_of(generation: u32) {
    ring3::drain_idle(0, generation);
}

/// Запросов в работе у экземпляров всех поколений на порту `port`.
pub fn in_flight(port: u16) -> u32 {
    let load = INSTANCE_LOAD.lock();
    load.iter().filter(|e| e.0 == port).map(|e| e.2).sum()
}

/// Есть ли запросы в работе у экземпляра поколения `generation`.
pub fn busy(port: u16, generation: u32) -> bool {
    INSTANCE_LOAD
        .lock()
        .iter()
        .any(|e| (e.0, e.1) == (port, generation) && e.2 > 0)
}

impl Drop for Instance {
    fn drop(&mut self) {
        let own = (self.port, self.generation);
        let mut load = INSTANCE_LOAD.lock();
        if let Some(i) = load.iter().position(|e| (e.0, e.1) == own) {
            load[i].2 = load[i].2.saturating_sub(1);
            // Прежние поколения списка не растят.
            if load[i].2 == 0 {
                load.swap_remove(i);
            }
        }
    }
}

/// Соединение с программой на 127.0.0.1 (`net::pipe`, без TCP): порт не
/// слушают — 502, очередь непринятых полна — 503 (программе не в вину).
fn open_channel(port: u16) -> Result<pipe::End, Stop> {
    // Поколение выпуска в работе, а пока его экземпляр не слушает — прежнее
    // (подмена на ходу, этап 15).
    let Some(generation) = pipe::pick_generation(port, crate::apps::live()) else {
        return Err(Stop::Error(502, "Bad Gateway", None));
    };
    let up = pipe::connect(
        port,
        generation,
        config::GATEWAY_UP_TX_BUFFER,
        config::GATEWAY_UP_RX_BUFFER,
    )
    .ok_or(Stop::Error(503, "Service Unavailable", Some(1)))?;
    up.grow(config::GATEWAY_UP_TX_GROW, config::GATEWAY_UP_RX_GROW);
    Ok(up)
}
