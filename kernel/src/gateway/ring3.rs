//! Входная точка в кольце 3: соединения клиентов ведёт процесс `wsos:http`,
//! а здесь — то, что решает ядро (договор — `wsos_gateway::ring3`).
//!
//! Задача приёма отдаёт процессу соединение и ждёт, пока он его закроет
//! ([`serve_tcp`], [`serve_pipe`]): сокет клиента в процессе держит [`Lease`].
//! Вызовы процесса выполняет [`call`] на том ядре, где он идёт. Запрос
//! ([`Request`]) живёт при соединении клиента: закрытие и смерть процесса
//! возвращают место в очереди и экземпляр.

use super::*;
use crate::user::poll::Waiters;
use crate::user::socket::Socket;
use crate::assets::Lookup;
use crate::filestore::Held;
use crate::user::{Process, files};
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Weak;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};
use alloc::task::Wake;
use core::task::{Context, Waker};
use core::ops::Range;
use crate::net::mailbox::Mailbox;
pub use wsos_gateway::ring3::{END, MORE};
use wsos_gateway::ring3::{
    self, Admitted, AssetAsk, AssetFound, Begin, Begun, Counts, Event, Get, Op, Put, Report,
};
use wsos_manifest::server::Action;
use wsos_gateway::Phase;

const ENOENT: i64 = 2;
const EIO: i64 = 5;
const EBADF: i64 = 9;
const EFAULT: i64 = 14;
const EAGAIN: i64 = 11;
const EINVAL: i64 = 22;
const EINPROGRESS: i64 = 115;
const ECONNABORTED: i64 = 103;

/// Что ждёт процесс.
enum Item {
    Client(Arc<files::OpenFile>, Arc<Client>),
    Event(Event),
}

static ITEMS: IrqMutex<VecDeque<Item>> = IrqMutex::new("http process events", VecDeque::new());
/// Готовность дескриптора событий ([`files::FileKind::Http`]).
pub static WAITERS: Waiters = Waiters::new();

pub fn has_items() -> bool {
    !ITEMS.lock().is_empty() || !RAISED.lock().is_empty()
}

/// Соединения и каналы, у которых что-то изменилось.
static RAISED: IrqMutex<VecDeque<Arc<Raise>>> = IrqMutex::new("http process ready", VecDeque::new());

const READ: u32 = 1;
const WRITE: u32 = 2;

/// Что изменилось у дескриптора с прошлого [`Event::Ready`].
struct Raise {
    /// 0 — сокет закрыт.
    fd: AtomicU32,
    bits: AtomicU32,
}

/// Половина [`Raise`]: новые данные или место.
struct Side<const BIT: u32>(Arc<Raise>);

impl<const BIT: u32> Wake for Side<BIT> {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if self.0.bits.fetch_or(BIT, Ordering::AcqRel) == 0 {
            RAISED.lock().push_back(self.0.clone());
            WAITERS.wake_all();
        }
    }
}

/// Готовность сокета процесса: кого будить, когда она изменится. Процесс
/// узнаёт о ней из очереди, а не обходом всех соединений, и подписывается
/// тем же вызовом, что читает и пишет.
pub struct Link {
    raise: Arc<Raise>,
    pub read: Waker,
    pub write: Waker,
    /// У соединения по TCP — его ящик.
    pub mail: Option<Arc<Mailbox>>,
}

impl Link {
    pub fn new(tcp: Option<SocketHandle>) -> Self {
        let raise = Arc::new(Raise {
            fd: AtomicU32::new(0),
            bits: AtomicU32::new(0),
        });
        let read: Waker = Arc::new(Side::<READ>(raise.clone())).into();
        let write: Waker = Arc::new(Side::<WRITE>(raise.clone())).into();
        Self {
            mail: tcp.map(|handle| Mailbox::new(handle, read.clone(), write.clone())),
            read,
            write,
            raise,
        }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.raise.fd.store(0, Ordering::Release);
    }
}

/// Соединение или канал, чья готовность изменилась.
fn next_raised() -> Option<Event> {
    loop {
        let raise = RAISED.lock().pop_front()?;
        let bits = raise.bits.swap(0, Ordering::AcqRel);
        let fd = raise.fd.load(Ordering::Acquire);
        if fd != 0 {
            return Some(Event::Ready {
                fd,
                read: bits & READ != 0,
                write: bits & WRITE != 0,
            });
        }
    }
}

pub fn is_transfer(op: u64) -> bool {
    op == Op::Read as u64 || op == Op::Write as u64
}

/// [`Op::Read`] и [`Op::Write`]: данные идут через общий буфер ядра, а не
/// выделенный на вызов. `copy` — между ним и памятью процесса; `false` — её
/// страниц нет. `more` — за этой записью сейчас же будет другая.
pub fn transfer(
    proc: &Process,
    read: bool,
    fd: u64,
    len: usize,
    more: bool,
    copy: &mut dyn FnMut(&mut [u8]) -> bool,
) -> Option<i64> {
    static BUFFER: IrqMutex<alloc::vec::Vec<u8>> =
        IrqMutex::new("http process buffer", alloc::vec::Vec::new());
    let file = proc.files.lock().get(fd);
    let Some(files::FileKind::Socket(socket)) = file.as_ref().map(|f| &f.kind) else {
        return Some(-EBADF);
    };
    let mut buffer = BUFFER.lock();
    if buffer.is_empty() {
        *buffer = crate::memory::try_zeroed(ring3::MAX_IO)?;
    }
    let data = &mut buffer[..len.min(ring3::MAX_IO)];
    let ret = if read {
        let ret = socket.read_armed(data);
        let n = ret.max(0) as u32 as usize;
        // Быстрый путь проверил страницы до чтения. На медленном данных уже
        // не вернуть, но об успехе не сообщается; `None` повторил бы чтение.
        if copy(&mut data[..n]) { ret } else { -EFAULT }
    } else {
        if !copy(data) {
            return None;
        }
        socket.write_armed(data, more)
    };
    Some(ret)
}

fn post(item: Item) {
    ITEMS.lock().push_back(item);
    WAITERS.wake_all();
}

/// Соединение клиента, отданное процессу.
pub struct Client {
    /// Порт входной точки.
    port: u16,
    /// Не клиент, а сама машина: обновляет ответ в кэше.
    local: bool,
    /// `None` — канал терминатора TLS.
    tcp: Option<SocketHandle>,
    peer: IpAddr,
    from_terminator: bool,
    from_proxy: bool,
    /// Дескриптор в процессе.
    fd: AtomicU32,
    closed: AtomicBool,
    closer: IrqMutex<Option<Waker>>,
    /// С какого момента у соединения нет запроса, мкс (0 — он есть).
    idle_us: AtomicU64,
    state: IrqMutex<State>,
}

#[derive(Default)]
struct State {
    /// Клиент — программа этой машины ([`Env::limit_key`]).
    program: Option<IpAddr>,
    /// Соединение клиента с терминатором, названное в PROXY.
    tls: Option<tcp::ClientConn>,
    /// До этого момента, мкс, оно проверено.
    tls_until: u64,
    /// Адрес клиента, который назвал терминатор и проверило ядро.
    named: Option<IpAddr>,
    request: Option<Request>,
    /// Ждёт допуска.
    waiting: Option<Arc<Cancel>>,
    slot: Option<WebSocketSlot>,
    /// Порция файла хранилища, которую сейчас забирает клиент.
    portion: Option<Portion>,
}

/// Подключён ли ещё клиент терминатора, сверяется не чаще: сверка берёт
/// блокировку сети, а спрашивает о нём каждый запрос.
const TLS_CHECK_US: u64 = 100_000;

/// Байты файла, прочитанные с диска: держит их, пока они уходят клиенту.
struct Portion {
    file: Arc<files::OpenFile>,
    range: Range<u64>,
    /// `None` — диск не прочитал.
    held: Option<Held>,
}

/// Запрос клиента от разбора до итога.
struct Request {
    trace: RequestTrace,
    /// Порт программы, которой запрос ушёл; 0 — никакой.
    target: u16,
    /// Место в контуре и экземпляр; место долгий ответ отпускает раньше.
    admitted: Option<(Option<InFlight>, Instance)>,
}

/// Процесс держит соединение клиента; сбрасывается вместе с его сокетом.
pub struct Lease(Arc<Client>);

impl Lease {
    pub fn client(&self) -> Arc<Client> {
        self.0.clone()
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let state = core::mem::take(&mut *self.0.state.lock());
        if let Some(c) = &state.waiting {
            c.cancel();
        }
        drop(state);
        self.0.closed.store(true, Ordering::Release);
        if let Some(w) = self.0.closer.lock().take() {
            w.wake();
        }
    }
}

/// Отмена ожидания допуска.
struct Cancel {
    done: AtomicBool,
    waker: IrqMutex<Option<Waker>>,
}

impl Cancel {
    fn cancel(&self) {
        self.done.store(true, Ordering::Release);
        if let Some(w) = self.waker.lock().take() {
            w.wake();
        }
    }

    async fn wait(&self) {
        raised(&self.done, &self.waker).await
    }
}

/// Ждёт флага `on`; тот, кто его ставит, потом будит `waker`.
async fn raised(on: &AtomicBool, waker: &IrqMutex<Option<Waker>>) {
    poll_fn(|cx| {
        *waker.lock() = Some(cx.waker().clone());
        if on.load(Ordering::Acquire) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await
}

/// Место долгого ответа отдано другому: процесс закроет ответ.
struct Evicted(u32);

impl Wake for Evicted {
    fn wake(self: Arc<Self>) {
        post(Item::Event(Event::Evicted { fd: self.0 }));
    }
}

impl Client {
    fn new(info: &wsos_gateway::Conn, tcp: Option<SocketHandle>, local: bool) -> Self {
        Client {
            port: info.port,
            local,
            tcp,
            peer: info.peer,
            from_terminator: info.from_terminator,
            from_proxy: info.from_proxy,
            fd: AtomicU32::new(0),
            closed: AtomicBool::new(false),
            closer: IrqMutex::new("http client closer", None),
            idle_us: AtomicU64::new(time::uptime_us()),
            state: IrqMutex::new("http client", State::default()),
        }
    }

    /// Адрес, по которому считать лимиты клиента `client`: у программы этой
    /// же машины — свой на программу, иначе её запросы шли бы без лимитов,
    /// как у терминатора TLS и ядра.
    fn limit_key(&self, client: IpAddr) -> IpAddr {
        match self.state.lock().program {
            Some(key) if tcp::is_local(client) => key,
            _ => client,
        }
    }

    /// Адрес клиента для лимитов. Процессу верим, только когда адрес называет
    /// доверенный балансировщик; иначе он тот, что проверило ядро.
    fn checked(&self, claimed: IpAddr) -> IpAddr {
        if self.from_proxy {
            return claimed;
        }
        self.state.lock().named.unwrap_or(self.peer)
    }
}

/// Соединение клиента по TCP: процессу, до закрытия им.
pub async fn serve_tcp(handle: SocketHandle, info: &wsos_gateway::Conn) {
    let program = (!info.from_terminator && tcp::is_local(info.peer))
        .then(|| tcp::with_socket(handle, |s| s.remote_endpoint().map(|e| e.port)))
        .flatten()
        .and_then(|from| tcp::program_key(info.peer, from));
    serve(Socket::from_tcp(handle), Some(handle), info, program).await;
}

/// Канал терминатора TLS: процессу, до закрытия им.
pub async fn serve_pipe(end: pipe::End, info: &wsos_gateway::Conn) {
    serve(Socket::from_pipe(end), None, info, None).await;
}

async fn serve(
    socket: Socket,
    tcp: Option<SocketHandle>,
    info: &wsos_gateway::Conn,
    program: Option<IpAddr>,
) {
    let socket = socket.linked();
    let client = Arc::new(Client::new(info, tcp, false));
    client.state.lock().program = program;
    socket.lease(Lease(client.clone()));
    let file = files::nonblocking_socket(socket);
    post(Item::Client(file, client.clone()));
    let closed = raised(&client.closed, &client.closer);
    match tcp {
        Some(handle) => {
            select(closed, watch(&client, handle)).await;
            raised(&client.closed, &client.closer).await;
        }
        None => closed.await,
    }
}

/// Сбрасывает соединение, которое держит место зря: молчит между запросами,
/// пока другие ждут обработчика, или не забирает отправленное. Процесс
/// узнаёт об этом из самого соединения.
async fn watch(client: &Client, handle: SocketHandle) {
    // Судить по номеру, а не по длине очереди: у занятого соединения с
    // одинаковыми ответами она совпадала десять секунд подряд, и живой клиент
    // получал сброс.
    let (mut taken, mut since) = (0, time::uptime_us());
    loop {
        let quiet_ms = crate::tuning::get(crate::tuning::P::EvictIdleMs);
        crate::timer::sleep_ms(quiet_ms.clamp(100, 1_000)).await;
        let now = time::uptime_us();
        let (left, first) = tcp::with_socket(handle, |s| (s.send_queue(), s.first_unacked()));
        if left == 0 || first != taken {
            (taken, since) = (first, now);
        } else if now - since > config::SEND_STALL_MS * 1000 {
            metrics::CONN_SLOW.inc();
            return tcp::with_socket(handle, |s| s.abort());
        }
        let idle = client.idle_us.load(Ordering::Relaxed);
        if idle != 0 && now.saturating_sub(idle) >= quiet_ms * 1000 && tcp::evict_quiet(handle) {
            return;
        }
    }
}

/// Процесс HTTP, запущенный последним.
static PROCESS: IrqMutex<Weak<Process>> = IrqMutex::new("gateway http", Weak::new());

/// Занятые процессом страницы.
pub fn pages() -> u64 {
    let proc = PROCESS.lock().upgrade();
    proc.map_or(0, |p| p.space.lock().mapped_pages())
}

/// Держит процесс запущенным: вместо упавшего — новый.
pub async fn supervise() {
    let mut pause_ms = 0;
    loop {
        // События прежнего процесса новому ничего не говорят: его дескрипторов
        // уже нет. Соединения, которых он не взял, ждут нового.
        ITEMS.lock().retain(|i| matches!(i, Item::Client(..)));
        crate::respcache::forget();
        let started = time::uptime_us();
        match crate::user::spawn_http() {
            Ok(proc) => {
                metrics::GW_HTTP_STARTS.inc();
                *PROCESS.lock() = Arc::downgrade(&proc);
                // Порт мог открыться, пока процесс запускался.
                crate::user::widen_http(&proc);
                let code = proc.finished().await;
                log!(
                    "gateway",
                    "HTTP process exited with code {code}, restarting"
                );
            }
            Err(_) => log!("gateway", "HTTP process does not start"),
        }
        if time::uptime_us() - started > 60_000_000 {
            pause_ms = 0;
        }
        crate::timer::sleep_ms(pause_ms).await;
        pause_ms = (pause_ms * 2).clamp(50, 5_000);
    }
}

/// Мест у входной точки или кэша ответов прибавилось: пределы — и работающему процессу.
pub fn widen() {
    let proc = PROCESS.lock().upgrade();
    if let Some(proc) = proc {
        crate::user::widen_http(&proc);
        settings_changed();
    }
}

/// Свободные каналы закрыть: экземпляра `port` или (0) выпуска `generation`.
pub fn drain_idle(port: u16, generation: u32) {
    post(Item::Event(Event::Drain { port, generation }));
}

/// Манифест или настройки сменились.
pub fn settings_changed() {
    post(Item::Event(Event::Settings));
}

/// Начало отсчёта процесса (время Unix нулевой микросекунды, мс), отданное ему
/// последним; 0 — ещё не спрашивал.
static UNIX_BASE_MS: AtomicU64 = AtomicU64::new(0);
/// Расхождение, с которого процесс получает его заново, мс.
const UNIX_SLACK_MS: u64 = 50;

fn unix_base_ms() -> u64 {
    crate::clock::now_unix_us().saturating_sub(time::uptime_us()) / 1000
}

/// Процесс считает время Unix от отданного начала по номинальному ходу TSC, а
/// часы ядра подстраиваются и бывают переведены: ушли — начало отдаётся
/// заново. Зовётся раз в секунду.
pub fn follow_clock() {
    let sent = UNIX_BASE_MS.load(Ordering::Relaxed);
    let now = unix_base_ms();
    if sent != 0 && now.abs_diff(sent) >= UNIX_SLACK_MS {
        // Сразу, а не когда процесс спросит: занятому событие нужно одно.
        UNIX_BASE_MS.store(now, Ordering::Relaxed);
        post(Item::Event(Event::Clock));
    }
}

/// В очереди есть команды сброса кэша.
pub fn purge() {
    post(Item::Event(Event::Purge));
}

fn settings() -> ring3::Settings {
    static SALT: AtomicU64 = AtomicU64::new(0);
    if SALT.load(Ordering::Relaxed) == 0 {
        SALT.store(crate::limits::salt(), Ordering::Relaxed);
    }
    let (tsc_base, us_per_tick) = time::vdso_params();
    let keepalive = crate::apps::get().and_then(|m| m.gateway.keepalive_s);
    let tracing = crate::apps::get().is_some_and(|m| m.trace_sample.is_some());
    let unix_ms = unix_base_ms();
    UNIX_BASE_MS.store(unix_ms, Ordering::Relaxed);
    ring3::Settings {
        tsc_base,
        us_per_tick,
        unix_ms,
        header_timeout_ms: config::HEADER_TIMEOUT_MS,
        header_pressure_ms: config::HEADER_PRESSURE_MS,
        keepalive_ms: keepalive.map_or(config::KEEPALIVE_IDLE_MS, |s| u64::from(s) * 1000),
        response_timeout_ms: config::GATEWAY_RESPONSE_TIMEOUT_MS,
        stream_idle_ms: config::GATEWAY_WEBSOCKET_IDLE_MS,
        write_progress_ms: config::WRITE_PROGRESS_TIMEOUT_MS,
        max_body: config::GATEWAY_MAX_BODY,
        min_body_rate: config::MIN_BODY_RATE,
        send_rate_window_ms: config::SEND_RATE_WINDOW_MS,
        min_send_rate: config::MIN_SEND_RATE,
        cache_slow_leader_ms: config::CACHE_SLOW_LEADER_MS,
        deadline_grace_ms: config::GATEWAY_DEADLINE_GRACE_MS,
        deadline_ms: set_deadline_ms().unwrap_or(config::GATEWAY_DEADLINE_MS),
        deadline_set: set_deadline_ms().is_some().into(),
        tracing: tracing.into(),
        upstream_idle: config::GATEWAY_UPSTREAM_IDLE as u64,
        upstream_idle_ms: config::GATEWAY_UPSTREAM_IDLE_MS,
        send_stall_ms: config::SEND_STALL_MS,
        memory: crate::user::http_memory_mib() << 20,
        conns: super::conns() as u64,
        salt: SALT.load(Ordering::Relaxed),
        manifest_len: crate::apps::current().map_or(0, |p| p.text.len() as u64),
        cache_memory: crate::respcache::budget(),
        cache_object: crate::respcache::object(),
        cache_pass_ms: config::RESPONSE_CACHE_PASS_MS,
        cache_max_stale_s: config::RESPONSE_CACHE_MAX_STALE_S.into(),
        cache_soft_purge_s: config::RESPONSE_CACHE_SOFT_PURGE_S,
    }
}

/// Вызов процесса: `buf` — вопрос и место для ответа. Ответ — результат и
/// сколько байт `buf` вернуть.
pub fn call(proc: &Process, [op, fd, a]: [u64; 3], buf: &mut [u8]) -> (i64, usize) {
    let Some(op) = Op::from(op).filter(|_| proc.is_http()) else {
        return (-EINVAL, 0);
    };
    let put = |buf: &mut [u8], f: &dyn Fn(&mut Put<'_>)| {
        let mut p = Put::new(buf);
        f(&mut p);
        p.len()
    };
    match op {
        Op::Settings => {
            let s = settings();
            return (0, put(buf, &|p| s.put(p)));
        }
        Op::Events => return events(proc, buf),
        Op::Healthy => return (crate::boot::monitor_health().is_empty().into(), 0),
        Op::Close => return (close(proc, fd), 0),
        Op::Taken => return (with_channel(proc, a, |end| end.taken_by_peer() as i64), 0),
        Op::Reset => {
            let reset = |end: &pipe::End| {
                end.reset();
                0
            };
            return (with_channel(proc, a, reset), 0);
        }
        Op::Manifest => {
            let text = crate::apps::current().map_or(&[][..], |p| p.text);
            let rest = text.get(a as usize..).unwrap_or(&[]);
            let part = &rest[..rest.len().min(buf.len())];
            return (part.len() as i64, put(buf, &|p| p.bytes(part)));
        }
        Op::Count => {
            let Ok(counts) = <[u8; ring3::METRICS.len()]>::try_from(&*buf) else {
                return (-EINVAL, 0);
            };
            count(&Counts(counts));
            return (0, 0);
        }
        Op::Generation => {
            let live = crate::apps::live();
            let generation = pipe::pick_generation(a as u16, live).unwrap_or(live);
            return (generation.into(), 0);
        }
        Op::Local => return (local(proc, a as u16), 0),
        Op::Cache => {
            let known = crate::respcache::report(buf).is_some();
            return (if known { 0 } else { -EINVAL }, 0);
        }
        Op::Purge => {
            let mut p = Put::new(buf);
            let more = crate::respcache::next_command(&mut p);
            return (more.into(), p.len());
        }
        Op::Purged => {
            crate::respcache::purged(fd as u32, a);
            return (0, 0);
        }
        _ => {}
    }
    let file = proc.files.lock().get(fd);
    let Some(files::FileKind::Socket(socket)) = file.as_ref().map(|f| &f.kind) else {
        return (-EBADF, 0);
    };
    let Some(client) = socket.client() else {
        return (-EBADF, 0);
    };
    let ret = match op {
        Op::Proxied => {
            let mut g = Get(buf);
            let (Some(addr), Some(port)) = (g.addr(), g.u32()) else {
                return (-EINVAL, 0);
            };
            let port = port as u16;
            let tls = crate::apps::get()
                .filter(|_| client.from_terminator)
                .and_then(|m| tcp::client_connected(m.tls_port, addr, port));
            let Some(tls) = tls else {
                return (-ECONNABORTED, 0);
            };
            let program = tcp::program_key(addr, port);
            let mut state = client.state.lock();
            state.program = program;
            state.tls = Some(tls);
            state.named = Some(addr);
            0
        }
        Op::Client => {
            let Some(addr) = Get(buf).addr() else {
                return (-EINVAL, 0);
            };
            if let Some(handle) = client.tcp {
                tcp::set_client(handle, client.checked(addr));
            }
            0
        }
        Op::Banned => {
            let banned = Get(buf).addr().is_some_and(crate::net::filter::is_banned);
            (client.from_proxy && banned).into()
        }
        Op::TrustedProxy => Get(buf).addr().is_some_and(tcp::is_trusted_proxy).into(),
        Op::BadRequest => {
            signal_bad_request(client.checked(client.peer));
            0
        }
        Op::Alive => {
            let (tls, until) = {
                let state = client.state.lock();
                (state.tls, state.tls_until)
            };
            let now = time::uptime_us();
            if now >= until {
                if !tls.is_some_and(|c| c.alive()) {
                    return (0, 0);
                }
                client.state.lock().tls_until = now + TLS_CHECK_US;
            }
            1
        }
        Op::Gone => socket.peer_gone().into(),
        Op::Begin => {
            let Some(begun) = buf.get(..a as usize).and_then(Begin::get).map(|b| begin(&client, &b)) else {
                return (-EINVAL, 0);
            };
            return (0, put(buf, &|p| begun.put(p)));
        }
        Op::Open => match open(&client, a as u16, a & ring3::UPLOAD != 0) {
            Some(result) => return (0, put(buf, &|p| result.put(p))),
            None => -EINPROGRESS,
        },
        Op::Received => {
            // Под блокировкой клиента контур не берут: билет — наружу.
            let state = client.state.lock();
            let admitted = state.request.as_ref().and_then(|r| r.admitted.as_ref());
            let ticket = admitted.and_then(|(f, _)| f.as_ref()).map(|f| (f.port, f.ticket));
            drop(state);
            if let Some((port, ticket)) = ticket {
                super::received(port, ticket);
            }
            0
        }
        Op::Cancel => {
            let waiting = client.state.lock().waiting.take();
            if let Some(c) = waiting {
                c.cancel();
            }
            0
        }
        Op::Notice => {
            let page = crate::quarantine::page((a >> 2) as u16, a & 1 != 0, a & 2 != 0);
            let page = page.filter(|p| p.len() <= buf.len()).unwrap_or_default();
            return (page.len() as i64, put(buf, &|p| p.bytes(&page)));
        }
        Op::UnknownHost => {
            let named = Get(buf).addr().unwrap_or(client.peer);
            crate::scans::host(client.checked(named));
            0
        }
        Op::Asset => {
            let Some(ask) = buf.get(..a as usize).and_then(AssetAsk::get) else {
                return (-EINVAL, 0);
            };
            let ask_path = ask.path.to_vec();
            let ask = AssetAsk {
                path: &ask_path,
                ..ask
            };
            return asset(proc, &ask, buf);
        }
        Op::Stored => {
            let path = buf.get(..a as usize).and_then(|p| core::str::from_utf8(p).ok());
            let Some(path) = path.map(String::from) else {
                return (-EINVAL, 0);
            };
            return stored(proc, &client, &path, buf);
        }
        Op::Send => send(proc, &client, socket, a, buf),
        Op::Connect => connect_to(proc, &client),
        Op::Release => {
            let mut state = client.state.lock();
            let admitted = state.request.as_mut().map(|r| &mut r.admitted);
            let taken = admitted.and_then(|a| a.as_mut()?.0.take());
            drop(state);
            if let Some(mut flight) = taken {
                flight.outcome = Outcome::Ok { rtt_us: a };
            }
            0
        }
        Op::Finish => match Report::get(buf) {
            Some(report) => finish(&client, &report),
            None => -EINVAL,
        },
        Op::Slot => {
            let named = Get(buf).addr().unwrap_or(client.peer);
            let key = client.limit_key(client.checked(named));
            let request = client.state.lock();
            let admitted = request.request.as_ref().and_then(|r| r.admitted.as_ref());
            let port = admitted.map_or(0, |(_, instance)| instance.port);
            drop(request);
            match WebSocketSlot::take(key, client.port, port) {
                Ok(slot) => {
                    if a & 1 != 0 {
                        metrics::GW_STREAMS_TOTAL.inc();
                        let up = proc.files.lock().get(a >> 1);
                        if let Some(files::FileKind::Socket(s)) = up.as_ref().map(|f| &f.kind)
                            && s.client().is_none()
                        {
                            s.settle_pipe();
                        }
                    }
                    slot.evicted(&Waker::from(Arc::new(Evicted(fd as u32))));
                    let old = client.state.lock().slot.replace(slot);
                    drop(old);
                    0
                }
                Err(code) => code.into(),
            }
        }
        Op::Touch => {
            // У места своя блокировка: под блокировкой клиента её не берём.
            let slot = client.state.lock().slot.take();
            let alive = slot.as_ref().is_some_and(WebSocketSlot::alive);
            client.state.lock().slot = slot;
            alive.into()
        }
        Op::SlotDrop => {
            let slot = client.state.lock().slot.take();
            drop(slot);
            0
        }
        Op::Tunnel => tunnel(proc, &client, socket, a),
        _ => -EINVAL,
    };
    (ret, 0)
}

/// Накопившиеся события: соединения получают дескрипторы.
fn events(proc: &Process, buf: &mut [u8]) -> (i64, usize) {
    let room = buf.len() / Event::SIZE;
    let mut p = Put::new(buf);
    let mut n = 0;
    while n < room {
        let item = ITEMS.lock().pop_front();
        let Some(item) = item.or_else(|| next_raised().map(Item::Event)) else {
            break;
        };
        let event = match item {
            Item::Event(e) => e,
            Item::Client(file, client) => {
                // Мест нет — соединение закрывается вместе с сокетом.
                let Ok(fd) = install(proc, file) else {
                    continue;
                };
                client.fd.store(fd, Ordering::Relaxed);
                Event::Client {
                    fd,
                    port: client.port,
                    from_terminator: client.from_terminator,
                    from_proxy: client.from_proxy,
                    pressure: super::pressure(client.port),
                    peer: client.peer,
                }
            }
        };
        event.put(&mut p);
        n += 1;
    }
    (n as i64, p.len())
}

/// Сокет — процессу.
fn install(proc: &Process, file: Arc<files::OpenFile>) -> Result<u32, i64> {
    let fd = proc.files.lock().install(file.clone(), false);
    let n = u32::try_from(fd).map_err(|_| fd)?;
    if let files::FileKind::Socket(s) = &file.kind
        && let Some(link) = s.link()
    {
        link.raise.fd.store(n, Ordering::Release);
    }
    Ok(n)
}

fn close(proc: &Process, fd: u64) -> i64 {
    if fd <= u64::from(ring3::EPOLL_FD) {
        return -EBADF;
    }
    files::close_now(proc, fd)
}

/// Канал к программе: дескриптор, который не клиент.
fn with_channel(proc: &Process, fd: u64, f: impl FnOnce(&pipe::End) -> i64) -> i64 {
    let file = proc.files.lock().get(fd);
    match file.as_ref().map(|f| &f.kind) {
        Some(files::FileKind::Socket(s)) if s.client().is_none() => s.with_pipe(f),
        _ => None,
    }
    .unwrap_or(-EBADF)
}

fn begin(client: &Client, begin: &Begin<'_>) -> Begun {
    client.idle_us.store(0, Ordering::Relaxed);
    let addr = client.checked(begin.client);
    let sample = crate::apps::get().and_then(|m| m.trace_sample);
    let mut trace = RequestTrace::new(
        sample,
        begin.method,
        client.port,
        begin.h2,
        client.local,
    );
    if client.from_terminator && begin.connection != 0 {
        trace.tls_connection = Some(begin.connection);
    }
    trace.request(addr, begin.target);
    let id = trace.context().is_some().then_some((trace.id, trace.sampled));
    let old = client.state.lock().request.replace(Request {
        trace,
        target: 0,
        admitted: None,
    });
    drop(old);
    let key = client.limit_key(addr);
    Begun {
        retry_s: match crate::limits::admit_addr(key) {
            Ok(()) => 0,
            Err(s) => s.max(1),
        },
        heap_low: crate::memory::heap_low(),
        should_yield: client.tcp.is_some_and(tcp::should_yield),
        pressure: super::pressure(client.port),
        notice: crate::quarantine::any(),
        trusted: tcp::is_trusted(key),
        events: !ITEMS.lock().is_empty(),
        epoch: pipe::epoch(),
        id,
        key,
    }
}

async fn admit(target: u16, key: IpAddr, upload: bool) -> Result<(InFlight, Instance), Stop> {
    let ticket = acquire(target, key, upload).await?;
    let flight = InFlight {
        port: target,
        ticket,
        outcome: Outcome::Ignore,
    };
    Ok((flight, Instance::pick(target).await))
}

/// Отдаёт место запросу `client`. Запроса уже нет — место возвращается.
fn settle(client: &Client, result: Result<(InFlight, Instance), Stop>) -> Admitted {
    let (flight, instance) = match result {
        Ok(pair) => pair,
        Err(stop) => {
            let (status, retry) = match stop {
                Stop::Error(status, _, retry) => (status, retry),
                Stop::Close => (503, None),
            };
            return Admitted::Refused {
                status,
                retry_s: retry.unwrap_or(0),
            };
        }
    };
    let (port, generation) = (instance.port, instance.generation);
    let mut pair = Some((Some(flight), instance));
    if let Some(r) = client.state.lock().request.as_mut() {
        r.trace.mark(Phase::Admitted);
        r.trace.instance(port);
        core::mem::swap(&mut r.admitted, &mut pair);
    }
    drop(pair);
    Admitted::Instance { port, generation }
}

fn open(client: &Arc<Client>, target: u16, upload: bool) -> Option<Admitted> {
    let own = target == client.port && !crate::domains::enabled();
    if !own && !crate::domains::serves(target) {
        return Some(Admitted::Refused {
            status: 502,
            retry_s: 0,
        });
    }
    let named = {
        let mut state = client.state.lock();
        state.request.as_mut().and_then(|r| {
            r.target = target;
            r.trace.client()
        })
    };
    let key = client.limit_key(named.unwrap_or(client.peer));
    crate::limits::visit(key, target);
    let mut waiting: Pin<Box<_>> = Box::pin(admit(target, key, upload));
    let mut cx = Context::from_waker(Waker::noop());
    if let Poll::Ready(r) = waiting.as_mut().poll(&mut cx) {
        return Some(settle(client, r));
    }
    // Очередь: ждёт задача CPU 0, ответ придёт событием.
    let cancel = Arc::new(Cancel {
        done: AtomicBool::new(false),
        waker: IrqMutex::new("http admission", None),
    });
    client.state.lock().waiting = Some(cancel.clone());
    let client = client.clone();
    crate::executor::spawn_from_any(async move {
        let Either::First(r) = select(waiting, cancel.wait()).await else {
            return;
        };
        let result = settle(&client, r);
        let left = {
            let mut state = client.state.lock();
            state.waiting = None;
            // Отменили, пока место выдавали.
            let cancelled = cancel.done.load(Ordering::Acquire);
            cancelled.then(|| state.request.as_mut().and_then(|r| r.admitted.take()))
        };
        if left.is_none() {
            let fd = client.fd.load(Ordering::Relaxed);
            post(Item::Event(Event::Admitted { fd, result }));
        }
    });
    None
}

/// Канал к экземпляру, выбранному этому запросу. Ответ — дескриптор, а бит 32
/// просит закрыть лишний свободный; ошибка — код HTTP со знаком минус.
fn connect_to(proc: &Process, client: &Client) -> i64 {
    let port = client
        .state
        .lock()
        .request
        .as_ref()
        .and_then(|r| Some(r.admitted.as_ref()?.1.port));
    let Some(port) = port else {
        return -EINVAL;
    };
    let end = match open_channel(port) {
        Ok(end) => end,
        Err(Stop::Error(code, ..)) => return -i64::from(code),
        Err(Stop::Close) => return -502,
    };
    let tight = !pipe::has_room(port, end.generation);
    match install(proc, files::nonblocking_socket(Socket::from_pipe(end).linked())) {
        Ok(fd) => i64::from(fd) | i64::from(tight) << 32,
        Err(_) => -503,
    }
}

fn count(counts: &Counts) {
    for (metric, &n) in ring3::METRICS.iter().zip(&counts.0) {
        if n != 0 {
            counter(*metric).add(n.into());
            if *metric == Metric::SourceWithheld {
                source_withheld();
            }
        }
    }
}

/// Запись о программе, которая отдаёт свой код; не чаще раза в минуту: запросы
/// шлёт кто угодно.
fn source_withheld() {
    const PERIOD_US: u64 = 60_000_000;
    static NEXT_US: AtomicU64 = AtomicU64::new(0);
    let now = crate::time::uptime_us();
    if now >= NEXT_US.load(Ordering::Relaxed) {
        NEXT_US.store(now + PERIOD_US, Ordering::Relaxed);
        log!(
            "gateway",
            "WARNING: a program answered with its source code (<?php), the client got 500: is PHP running?"
        );
    }
}

/// Клиент без соединения: от имени самой машины.
fn local(proc: &Process, port: u16) -> i64 {
    let info = wsos_gateway::Conn {
        peer: crate::net::LOOPBACK.address().into(),
        port,
        from_terminator: false,
        from_proxy: false,
    };
    let client = Arc::new(Client::new(&info, None, true));
    let socket = Socket::detached();
    socket.lease(Lease(client.clone()));
    match install(proc, files::nonblocking_socket(socket)) {
        Ok(fd) => {
            client.fd.store(fd, Ordering::Relaxed);
            fd.into()
        }
        Err(e) => e,
    }
}

/// Файл процессу: дескриптор без подписки epoll.
fn install_file(proc: &Process, kind: files::FileKind) -> Result<u32, i64> {
    let file = files::served(kind);
    let fd = proc.files.lock().install(file, false);
    u32::try_from(fd).map_err(|_| fd)
}

/// Ищет файл выпуска для пути запроса.
fn asset(proc: &Process, ask: &AssetAsk<'_>, buf: &mut [u8]) -> (i64, usize) {
    let files = crate::apps::get()
        .and_then(|m| m.servers.get(ask.server as usize))
        .and_then(|s| {
            let own = ask.location.and_then(|l| s.locations.get(l as usize));
            let own = own.and_then(|l| l.directives.action.as_ref());
            match own.or(s.directives.action.as_ref()) {
                Some(Action::Files(files)) => Some(files),
                _ => None,
            }
        });
    // Манифест уже другой: процесс ещё не перечитал его.
    let found = files.map_or(Lookup::Status(503), |f| {
        crate::assets::find(f, ask.path, ask.accepted)
    });
    let mut p = Put::new(buf);
    match found {
        Lookup::File(asset) => {
            let name = asset.name.clone();
            let mut reply = AssetFound::File {
                fd: 0,
                len: asset.len(),
                generation: asset.generation(),
                encoding: asset.encoding,
                vary: asset.vary,
                fallback: asset.fallback,
                name: name.as_bytes(),
            };
            let body = files::FileKind::Data(files::Data::Asset(Arc::new(asset.body())));
            match (install_file(proc, body), &mut reply) {
                (Ok(n), AssetFound::File { fd, .. }) => *fd = n,
                (Err(e), _) => return (e, 0),
                _ => {}
            }
            reply.put(&mut p);
        }
        Lookup::Slash => AssetFound::Slash.put(&mut p),
        Lookup::Program(i) => AssetFound::Program(i as u32).put(&mut p),
        Lookup::Status(code) => AssetFound::Status(code).put(&mut p),
    }
    (0, p.len())
}

/// Файл `/files` программы, которая ответила на запрос клиента.
fn stored(proc: &Process, client: &Client, path: &str, buf: &mut [u8]) -> (i64, usize) {
    use crate::filestore::{Found, Reader, lookup, within};
    let target = client.state.lock().request.as_ref().map_or(0, |r| r.target);
    let full = crate::apps::files_area(target).and_then(|area| within(&area, path));
    let Some(Ok(Found::File(file))) = full.map(|p| lookup(&p)) else {
        return (-ENOENT, 0);
    };
    metrics::GW_STORED.inc();
    let mut p = Put::new(buf);
    p.u64(file.size);
    let etag = alloc::format!("\"{:x}-{:x}\"", file.sums, file.size);
    p.u8(etag.len() as u8);
    p.bytes(etag.as_bytes());
    let len = p.len();
    match install_file(proc, files::FileKind::Stored(Reader::new(file))) {
        Ok(fd) => (fd.into(), len),
        Err(e) => (e, 0),
    }
}

/// Порция чтения с диска.
const STEP: u64 = 256 * 1024;

/// Клиенту — остаток заголовка и байты файла, сколько войдёт.
fn send(proc: &Process, client: &Arc<Client>, socket: &Socket, fd: u64, buf: &[u8]) -> i64 {
    let mut g = Get(buf);
    let (Some(start), Some(end), Some(head)) = (g.u64(), g.u64(), g.u32()) else {
        return -EINVAL;
    };
    let Some(head) = g.bytes(head as usize) else {
        return -EINVAL;
    };
    let Some(file) = proc.files.lock().get(fd) else {
        return -EBADF;
    };
    let end = match &file.kind {
        files::FileKind::Data(files::Data::Asset(_)) => end,
        files::FileKind::Stored(_) if start < end => {
            let state = client.state.lock();
            let ready = state.portion.as_ref().filter(|p| {
                Arc::ptr_eq(&p.file, &file) && p.range.contains(&start)
            });
            match ready {
                Some(Portion { held: None, .. }) => return -EIO,
                Some(p) => end.min(p.range.end),
                None => {
                    drop(state);
                    load(client, &file, start, end);
                    if head.is_empty() {
                        return -EINPROGRESS;
                    }
                    start
                }
            }
        }
        files::FileKind::Stored(_) => end,
        _ => return -EBADF,
    };
    let body = end.saturating_sub(start) as usize;
    let fill = |out: &mut [u8], done: usize| {
        let of_head = head.get(done..).unwrap_or(&[]);
        let n = of_head.len().min(out.len());
        out[..n].copy_from_slice(&of_head[..n]);
        let rest = &mut out[n..];
        if rest.is_empty() {
            return Ok(n);
        }
        let at = start + (done + n - head.len()) as u64;
        Ok(n + files::read_into(&file, rest, Some(at))?)
    };
    loop {
        match socket.send_from(head.len() + body, fill) {
            Ok(n) => return n as i64,
            Err(e) if e == -EAGAIN && socket.room_armed() => {}
            Err(e) => return e,
        }
    }
}

/// Читает с диска порцию файла, которая нужна клиенту; готова — событие.
fn load(client: &Arc<Client>, file: &Arc<files::OpenFile>, start: u64, end: u64) {
    let (client, file) = (client.clone(), file.clone());
    // По границам порций: каждая читается один раз.
    let range = start..end.min((start / STEP + 1) * STEP);
    crate::executor::spawn_from_any(async move {
        let files::FileKind::Stored(reader) = &file.kind else {
            return;
        };
        let held = reader.hold(range.start, range.end - range.start).await.ok();
        let portion = Portion {
            file: file.clone(),
            range,
            held,
        };
        let old = client.state.lock().portion.replace(portion);
        drop(old);
        let fd = client.fd.load(Ordering::Relaxed);
        post(Item::Event(Event::Loaded { fd }));
    });
}

/// Итог запроса; ответ 1 — закрыть лишний свободный канал экземпляра.
fn finish(client: &Client, report: &Report) -> i64 {
    count(&report.counts);
    if let Some((us, ok)) = report.timed {
        metrics::GW_STATS.record(us, None, ok);
    }
    client.idle_us.store(time::uptime_us(), Ordering::Relaxed);
    let request = client.state.lock().request.take();
    let Some(mut request) = request else {
        return 0;
    };
    if let Some(error) = report.answered.filter(|_| request.target != 0) {
        // За балансировщиком — клиент, которого назвал он, а не сам он.
        let from = request.trace.client().unwrap_or(client.peer);
        crate::swap::answered(request.target, from, error);
    }
    let mut tight = false;
    if let Some((mut flight, instance)) = request.admitted.take() {
        let (port, generation) = (instance.port, instance.generation);
        if let Some(f) = &mut flight {
            f.outcome = report.outcome.into();
        }
        drop((flight, instance));
        match report.suspect {
            Some(true) => {
                answered(port, generation);
                suspect_ok(port);
            }
            Some(false) => suspect_fail(port),
            None => {}
        }
        let generation = pipe::pick_generation(port, crate::apps::live());
        tight = generation.is_some_and(|g| !pipe::has_room(port, g));
    }
    request.trace.marks(&report.phases);
    let (status, completed) = report.status.unwrap_or((None, false));
    // Без доменов программа — та, на чей порт пришёл клиент.
    let target = if crate::domains::enabled() { report.target } else { client.port };
    request.trace.finish(status, completed, report.server, target);
    tight.into()
}

/// Байты туннеля дальше ведёт ядро; сокеты процесса остаются пустыми.
fn tunnel(proc: &Process, client: &Arc<Client>, socket: &Socket, up: u64) -> i64 {
    let file = proc.files.lock().get(up);
    let end = match file.as_ref().map(|f| &f.kind) {
        Some(files::FileKind::Socket(s)) if s.client().is_none() => s.take_pipe(),
        _ => None,
    };
    let Some(end) = end else {
        return -EBADF;
    };
    let slot = client.state.lock().slot.take();
    let Some((lease, from, early)) = socket.take_client() else {
        return -EBADF;
    };
    // Клиент уже прислал начало туннеля, а процесс его не прочитал.
    if !early.is_empty() && end.write(&early) != Ok(early.len()) {
        return -EIO;
    }
    end.settle();
    let tcp = client.tcp;
    crate::executor::spawn_from_any(async move {
        let idle_us = config::GATEWAY_WEBSOCKET_IDLE_MS * 1000;
        let evicted = |w: &Waker| slot.as_ref().is_some_and(|s| s.evicted(w));
        let touch = || {
            if let Some(s) = &slot {
                s.touch()
            }
        };
        if let Some(handle) = tcp {
            pipe::tunnel(handle, &end, idle_us, evicted, touch).await;
        } else if let Some(from) = &from {
            pipe::tunnel_pipes(from, &end, idle_us, evicted, touch).await;
            from.shutdown_write();
        }
        drop((end, from));
        drop(lease);
    });
    0
}
