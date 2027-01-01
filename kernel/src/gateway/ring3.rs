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
use crate::user::socket::{ECONNRESET, ENOTCONN, Socket};
use crate::assets::Lookup;
use crate::filestore::Held;
use crate::user::{Process, files};
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Weak;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize};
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
    /// Порция файла для клиента прочитана ([`Client::loaded`]).
    Loaded(Weak<Client>),
    Event(Event),
}

/// Место одного процесса HTTP: его очереди и буфер. Соединение клиента
/// достаётся одному месту до закрытия.
pub struct Slot {
    items: IrqMutex<VecDeque<Item>>,
    /// Соединения и каналы, у которых что-то изменилось.
    raised: IrqMutex<VecDeque<Arc<Raise>>>,
    /// Готовность дескриптора событий ([`files::FileKind::Http`]).
    pub waiters: Waiters,
    buffer: IrqMutex<alloc::vec::Vec<u8>>,
    /// Процесс, запущенный последним.
    process: IrqMutex<Weak<Process>>,
    /// Процесс работает: от запуска до выхода. Меняет только CPU 0.
    alive: AtomicBool,
    /// Открытых соединений клиентов.
    open: AtomicU32,
    /// Начало отсчёта процесса (время Unix нулевой микросекунды, мс), отданное
    /// ему последним; 0 — ещё не спрашивал.
    unix_base_ms: AtomicU64,
    /// Сколько раз процесс забирал события.
    asked: AtomicU32,
    /// Сколько запросов забыл процесс ([`forgotten`]).
    lost: AtomicU32,
}

/// Процессов HTTP. `WSOS_HTTP_PROCS=N` при сборке — `N`.
pub const PROCS: usize = match option_env!("WSOS_HTTP_PROCS") {
    Some(n) => crate::smp::parse_u64(n) as usize,
    None => 1,
};
const _: () = assert!(PROCS >= 1 && PROCS <= 8, "WSOS_HTTP_PROCS: 1..8");

static SLOTS: [Slot; PROCS] = [const {
    Slot {
        items: IrqMutex::new("http process events", VecDeque::new()),
        raised: IrqMutex::new("http process ready", VecDeque::new()),
        waiters: Waiters::new(),
        buffer: IrqMutex::new("http process buffer", alloc::vec::Vec::new()),
        process: IrqMutex::new("gateway http", Weak::new()),
        alive: AtomicBool::new(false),
        open: AtomicU32::new(0),
        unix_base_ms: AtomicU64::new(0),
        asked: AtomicU32::new(0),
        lost: AtomicU32::new(0),
    }
}; PROCS];

/// Соединений, которые достаются одному процессу: доля от всех с запасом на
/// четверть. По ней и его пределы (`user::http_limits`).
pub fn conns_each() -> usize {
    let all = super::conns();
    all.min((all * 5).div_ceil(PROCS * 4))
}

/// Место новому соединению: живой процесс, у которого есть место, с наименьшим
/// числом открытых. Нет такого — соединение ждёт в очереди запуска процесса.
fn pick() -> usize {
    let each = conns_each() as u32;
    let key = |s: &Slot| {
        let open = s.open.load(Ordering::Relaxed);
        let ready = s.alive.load(Ordering::Relaxed) && open < each;
        (!ready, open)
    };
    (0..PROCS).min_by_key(|&i| key(&SLOTS[i])).unwrap_or(0)
}

pub fn slot(i: usize) -> &'static Slot {
    &SLOTS[i]
}

impl Slot {
    pub fn has_items(&self) -> bool {
        !self.items.lock().is_empty() || !self.raised.lock().is_empty()
    }

    fn post(&self, item: Item) {
        self.items.lock().push_back(item);
        self.waiters.wake_all();
    }
}

/// Соединения, которых процесс места `from` не взял до своей смерти, — живым.
/// Сколько перешло. Только CPU 0, как и [`pick`].
fn hand_over(from: usize) -> usize {
    let slot = &SLOTS[from];
    // События умершего процесса никому ничего не говорят: его дескрипторов нет.
    slot.items.lock().retain(|i| matches!(i, Item::Client(..)));
    let mut moved = 0;
    loop {
        let to = pick();
        if to == from || !SLOTS[to].alive.load(Ordering::Relaxed) {
            return moved;
        }
        let Some(item) = slot.items.lock().pop_front() else {
            return moved;
        };
        if let Item::Client(file, client) = &item {
            if let files::FileKind::Socket(s) = &file.kind
                && let Some(link) = s.link()
            {
                link.raise.move_to(to);
            }
            client.slot.store(to, Ordering::Relaxed);
            slot.open.fetch_sub(1, Ordering::Relaxed);
            SLOTS[to].open.fetch_add(1, Ordering::Relaxed);
        }
        SLOTS[to].post(item);
        moved += 1;
    }
}

fn post_all(event: impl Fn() -> Event) {
    for s in &SLOTS {
        s.post(Item::Event(event()));
    }
}

const READ: u32 = 1;
const WRITE: u32 = 2;

/// Что изменилось у дескриптора с прошлого [`Event::Ready`].
struct Raise {
    /// Меняется под замком `raised` прежнего места ([`Raise::move_to`]).
    slot: AtomicUsize,
    /// 0 — сокет закрыт.
    fd: AtomicU32,
    bits: AtomicU32,
}

impl Raise {
    /// В очередь своего места.
    fn push(self: &Arc<Self>) {
        loop {
            let at = self.slot.load(Ordering::Acquire);
            let mut raised = SLOTS[at].raised.lock();
            // Соединение перешло, пока ждали замок: очередь уже не его.
            if self.slot.load(Ordering::Acquire) == at {
                raised.push_back(self.clone());
                drop(raised);
                return SLOTS[at].waiters.wake_all();
            }
        }
    }

    /// Другому месту. Процесс соединения ещё не взял, и о готовности ему
    /// говорит само [`Event::Client`]: прежние отметки снимаются.
    fn move_to(self: &Arc<Self>, to: usize) {
        let mut raised = SLOTS[self.slot.load(Ordering::Acquire)].raised.lock();
        raised.retain(|r| !Arc::ptr_eq(r, self));
        self.bits.store(0, Ordering::Release);
        self.slot.store(to, Ordering::Release);
    }
}

/// Половина [`Raise`]: новые данные или место.
struct Side<const BIT: u32>(Arc<Raise>);

impl<const BIT: u32> Wake for Side<BIT> {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if self.0.bits.fetch_or(BIT, Ordering::AcqRel) == 0 {
            self.0.push();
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
    /// У канала к программе с хранилищем `/files`.
    pub watch: Option<Watch>,
}

/// Что ядро само видит в канале программы, которая отдаёт файлы через
/// `X-Accel-Redirect`.
pub struct Watch {
    /// Область её файлов.
    area: String,
    seen: IrqMutex<Box<wsos_http1::Exchanges>>,
}

impl Watch {
    pub fn new(area: String) -> Self {
        Self {
            area,
            seen: IrqMutex::new("http exchanges", Box::default()),
        }
    }
}

impl Link {
    pub fn new(slot: usize, tcp: Option<SocketHandle>) -> Self {
        let raise = Arc::new(Raise {
            slot: AtomicUsize::new(slot),
            fd: AtomicU32::new(0),
            bits: AtomicU32::new(0),
        });
        let read: Waker = Arc::new(Side::<READ>(raise.clone())).into();
        let write: Waker = Arc::new(Side::<WRITE>(raise.clone())).into();
        Self {
            mail: tcp.map(|handle| Mailbox::new(handle, read.clone(), write.clone())),
            watch: None,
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
fn next_raised(slot: &Slot) -> Option<Event> {
    loop {
        let raise = slot.raised.lock().pop_front()?;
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

/// Копия прямо между соединением и памятью процесса: `(данные, смещение)`;
/// `false` — её страниц нет. Идёт под блокировкой соединения, поэтому
/// страницы не подгружает.
pub enum Direct<'a> {
    Take(&'a mut dyn FnMut(&[u8], usize) -> bool),
    Put(&'a mut dyn FnMut(&mut [u8], usize) -> bool),
}

/// С такой длины передача идёт мимо общего буфера: тело ответа копировалось
/// лишний раз на каждом переходе.
const DIRECT_FROM: usize = 4096;

/// [`Op::Read`] и [`Op::Write`] длиннее [`DIRECT_FROM`] без общего буфера.
/// Внешний `None` — нужен обычный путь: за каналом следят ([`Watch`]) или это
/// не соединение; внутренний — страниц процесса нет, ничего не передано.
pub fn transfer_direct(proc: &Process, fd: u64, len: usize, copy: Direct) -> Option<Option<i64>> {
    let len = len.min(ring3::MAX_IO);
    if len < DIRECT_FROM {
        return None;
    }
    let file = proc.files.lock().get(fd)?;
    let files::FileKind::Socket(socket) = &file.kind else {
        return None;
    };
    if socket.link()?.watch.is_some() {
        return None;
    }
    match copy {
        Direct::Take(take) => {
            let ret = socket.read_armed_with(len, take)?;
            socket.client_moved();
            Some(Some(ret))
        }
        Direct::Put(put) => {
            socket.client_moved();
            Some(socket.write_armed_with(len, put))
        }
    }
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
    let file = proc.files.lock().get(fd);
    let file = file.as_ref();
    let socket = match file.map(|f| &f.kind) {
        Some(files::FileKind::Socket(socket)) => Some(socket),
        // Файл выпуска: процесс считает его тег и шлёт страницы ошибок.
        Some(files::FileKind::Data(files::Data::Asset(_))) if read => None,
        _ => return Some(-EBADF),
    };
    if let Some(socket) = socket {
        socket.client_moved();
    }
    let mut buffer = SLOTS[proc.http_slot()].buffer.lock();
    if buffer.is_empty() {
        *buffer = crate::memory::try_zeroed(ring3::MAX_IO)?;
    }
    let data = &mut buffer[..len.min(ring3::MAX_IO)];
    let Some(socket) = socket else {
        let n = match files::read_into(file?, data, None) {
            Ok(n) => n,
            Err(e) => return Some(e),
        };
        return Some(if copy(&mut data[..n]) { n as i64 } else { -EFAULT });
    };
    // Замок — на всю передачу: ответы и запросы видны в том порядке, в каком
    // шли по каналу.
    let mut seen = socket.link().and_then(|l| l.watch.as_ref()).map(|w| w.seen.lock());
    if let Some(seen) = seen.as_mut().filter(|_| crate::memory::heap_low()) {
        seen.lose();
    }
    let ret = if read {
        let ret = socket.read_armed(data);
        let n = ret.max(0) as u32 as usize;
        if let Some(seen) = &mut seen {
            seen.read(&data[..n]);
        }
        // Быстрый путь проверил страницы до чтения. На медленном данных уже
        // не вернуть, но об успехе не сообщается; `None` повторил бы чтение.
        if copy(&mut data[..n]) { ret } else { -EFAULT }
    } else {
        if !copy(data) {
            return None;
        }
        let ret = socket.write_armed(data, more);
        if let Some(seen) = &mut seen {
            seen.wrote(&data[..ret.max(0) as usize]);
        }
        ret
    };
    Some(ret)
}

/// Соединение клиента, отданное процессу.
pub struct Client {
    /// Чей это клиент ([`Slot`]). После [`Event::Client`] не меняется.
    slot: AtomicUsize,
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
    /// Когда процесс в последний раз делал что-то с этим соединением, мкс;
    /// `u64::MAX` — его ведёт ядро ([`tunnel`]).
    moved_us: AtomicU64,
    /// [`Item::Loaded`] уже в очереди.
    loaded: AtomicBool,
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
    /// Какую порцию читает задача ([`load`]): она у клиента одна.
    loading: Option<Wanted>,
    /// Тестовая сборка: о допуске этого запроса процесс не узнает.
    lose: bool,
    /// Тестовая сборка: между допуском этого запроса и каналом «сменился»
    /// выпуск.
    stale: bool,
}

/// Файл и байты, которые нужны клиенту.
type Wanted = (Arc<files::OpenFile>, Range<u64>);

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
    /// Место порта; у туннеля оно переходит к нему ([`WebSocketSlot`]).
    seat: Option<Seat>,
    /// Место в контуре и экземпляр; место долгий ответ отпускает раньше.
    admitted: Option<(Option<InFlight>, Instance)>,
}

/// Процесс держит соединение клиента; сбрасывается вместе с его сокетом.
pub struct Lease(Arc<Client>);

impl Lease {
    pub fn client(&self) -> Arc<Client> {
        self.0.clone()
    }

    /// Процесс помнит об этом соединении.
    pub fn moved(&self) {
        self.0.moved();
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
struct Evicted(usize, u32);

impl Wake for Evicted {
    fn wake(self: Arc<Self>) {
        SLOTS[self.0].post(Item::Event(Event::Evicted { fd: self.1 }));
    }
}

impl Client {
    fn new(slot: usize, info: &wsos_gateway::Conn, tcp: Option<SocketHandle>, local: bool) -> Self {
        Client {
            slot: AtomicUsize::new(slot),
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
            moved_us: AtomicU64::new(time::uptime_us()),
            loaded: AtomicBool::new(false),
            state: IrqMutex::new("http client", State::default()),
        }
    }

    fn moved(&self) {
        self.moved_us.store(time::uptime_us(), Ordering::Relaxed);
    }

    fn home(&self) -> &'static Slot {
        &SLOTS[self.slot.load(Ordering::Relaxed)]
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

    /// Соединение терминатора, клиента которого ещё не назвали.
    fn unnamed(&self) -> bool {
        self.from_terminator && self.state.lock().named.is_none()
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

/// Открытое соединение на счету своего места.
struct Open(Arc<Client>);

impl Open {
    fn new(client: Arc<Client>) -> Self {
        client.home().open.fetch_add(1, Ordering::Relaxed);
        Self(client)
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.0.home().open.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn serve(
    socket: Socket,
    tcp: Option<SocketHandle>,
    info: &wsos_gateway::Conn,
    program: Option<IpAddr>,
) {
    let slot = pick();
    let socket = socket.linked(slot);
    let client = Arc::new(Client::new(slot, info, tcp, false));
    let _open = Open::new(client.clone());
    client.state.lock().program = program;
    socket.lease(Lease(client.clone()));
    let file = files::nonblocking_socket(socket);
    let held = Arc::downgrade(&file);
    SLOTS[slot].post(Item::Client(file, client.clone()));
    let closed = raised(&client.closed, &client.closer);
    // Сброшенное соединение процесс закрывает сам, а забывший запрос — не
    // закроет: `forgotten` ждёт и после сброса.
    let watched = async {
        if let Some(handle) = tcp {
            watch(&client, handle).await;
        }
        core::future::pending::<()>().await
    };
    let lost = select(closed, select(watched, forgotten(&client))).await;
    if matches!(lost, Either::Second(_)) {
        match tcp {
            Some(handle) => tcp::with_socket(handle, |s| s.abort()),
            None => {
                if let Some(files::FileKind::Socket(s)) = held.upgrade().as_ref().map(|f| &f.kind) {
                    s.with_pipe(pipe::End::reset);
                }
            }
        }
    }
    // Дескриптор закрывает только сам процесс: номер, отобранный у него,
    // достался бы другому соединению.
    raised(&client.closed, &client.closer).await;
}

/// Дольше этого живой процесс о соединении с запросом не молчит: каждое его
/// ожидание короче. Запас — на несколько ожиданий подряд.
fn longest_silence_ms() -> u64 {
    if let Some(ms) = config::GATEWAY_LOST_MS {
        return ms;
    }
    const SLACK_MS: u64 = 120_000;
    let answer = match super::set_deadline_ms() {
        Some(0) => wsos_gateway::WAIT_MOST_MS,
        Some(ms) => ms,
        None => config::GATEWAY_DEADLINE_MS,
    };
    answer
        .max(super::longest_route_ms())
        .max(config::GATEWAY_RESPONSE_TIMEOUT_MS)
        .max(config::GATEWAY_WEBSOCKET_IDLE_MS)
        + SLACK_MS
}

/// Ждёт, пока процесс не забудет запрос `client`: от разбора до итога он
/// молчит дольше любого своего срока. Места запроса отпускает само ядро —
/// иначе у программы их становилось бы меньше до перезапуска процесса.
async fn forgotten(client: &Client) {
    // Предел перебирает маршруты манифеста: считается, только когда пора.
    let mut limit = longest_silence_ms();
    loop {
        let quiet = |client: &Client| match client.idle_us.load(Ordering::Relaxed) {
            0 => {
                let moved = client.moved_us.load(Ordering::Relaxed);
                time::uptime_us().saturating_sub(moved) / 1000
            }
            _ => 0,
        };
        if quiet(client) >= limit {
            limit = longest_silence_ms();
            if quiet(client) >= limit {
                break;
            }
        }
        crate::timer::sleep_ms((limit - quiet(client).min(limit)).clamp(1_000, 60_000)).await;
    }
    metrics::GW_HTTP_LOST.inc();
    client.home().lost.fetch_add(1, Ordering::Relaxed);
    stop_waiting(client);
    let (request, slot) = {
        let mut state = client.state.lock();
        (state.request.take(), state.slot.take())
    };
    let target = request.as_ref().map_or(0, |r| r.target);
    drop((request, slot));
    log!(
        "gateway",
        "ERROR: HTTP process forgot a request to port {target}: no step for {} s, connection dropped",
        limit / 1000
    );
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
        let tight = super::pressure(client.port);
        let (left, first, stall_ms) = tcp::with_socket(handle, |s| {
            (s.send_queue(), s.first_unacked(), tcp::stall_ms(s, since, tight))
        });
        if left == 0 || first != taken {
            (taken, since) = (first, now);
        } else if now - since > stall_ms * 1000 {
            metrics::CONN_SLOW.inc();
            return tcp::with_socket(handle, |s| s.abort());
        }
        let idle = client.idle_us.load(Ordering::Relaxed);
        if idle != 0 && now.saturating_sub(idle) >= quiet_ms * 1000 && tcp::evict_quiet(handle) {
            return;
        }
    }
}

fn processes() -> impl Iterator<Item = Arc<Process>> {
    SLOTS.iter().filter_map(|s| s.process.lock().upgrade())
}

/// Занятые процессом страницы.
pub fn pages() -> u64 {
    processes().map(|p| p.space.lock().mapped_pages()).sum()
}

/// Держит процессы запущенными: у каждого места свой надзор.
pub fn supervise() {
    for i in 0..PROCS {
        crate::executor::spawn(supervise_one(i));
    }
}

/// Столько секунд подряд процесс не берёт ждущих событий — он завис.
const HUNG_S: u32 = 30;

/// После стольких забытых запросов процесс перезапускается: место
/// обработчика и память каждого возвращаются только с ним.
const LOST_MOST: u32 = 8;

/// Ждёт, пока процесс места перестанет брать события или забудет слишком много
/// запросов; ответ — причина. Счёт — своими секундами, а не часами: пауза всей
/// машины зависанием не выглядит.
async fn hung(slot: &Slot) -> &'static str {
    let (mut asked, mut still) = (slot.asked.load(Ordering::Relaxed), 0);
    while still < HUNG_S {
        crate::timer::sleep_ms(1_000).await;
        if slot.lost.load(Ordering::Relaxed) >= LOST_MOST {
            return "forgets requests";
        }
        let now = slot.asked.load(Ordering::Relaxed);
        still = if now == asked && slot.has_items() { still + 1 } else { 0 };
        asked = now;
    }
    "takes no events"
}

/// Как часто ждущим у остановленного процесса ищется место у живых, мс.
const HAND_OVER_MS: u64 = 50;

/// Держит процесс места `i` запущенным: вместо упавшего или зависшего — новый.
async fn supervise_one(i: usize) {
    let slot = &SLOTS[i];
    let mut pause_ms = 0;
    loop {
        crate::respcache::started(i);
        let started = time::uptime_us();
        match crate::user::spawn_http(i) {
            Ok(proc) => {
                metrics::GW_HTTP_STARTS.inc();
                *slot.process.lock() = Arc::downgrade(&proc);
                slot.lost.store(0, Ordering::Relaxed);
                slot.alive.store(true, Ordering::Relaxed);
                // Пока живых не было, соединения ждали в очередях всех мест.
                for other in (0..PROCS).filter(|&o| !SLOTS[o].alive.load(Ordering::Relaxed)) {
                    hand_over(other);
                }
                // Порт мог открыться, пока процесс запускался.
                crate::user::widen_http(&proc);
                let finished = select(proc.finished(), hung(slot)).await;
                if let Either::Second(why) = finished {
                    metrics::GW_HTTP_HUNG.inc();
                    log!("gateway", "ERROR: HTTP process {why}: killing it");
                    proc.kill();
                }
                let code = proc.finished().await;
                slot.alive.store(false, Ordering::Relaxed);
                let moved = hand_over(i);
                log!(
                    "gateway",
                    "HTTP process exited with code {code}, restarting; waiting connections given to others: {moved}"
                );
            }
            Err(e) => log!("gateway", "HTTP process does not start: {e:?}"),
        }
        crate::respcache::stopped(i);
        if time::uptime_us() - started > 60_000_000 {
            pause_ms = 0;
        }
        // Живые бывают полны: место у них освободится раньше, чем кончится пауза.
        let until = time::uptime_us() + pause_ms * 1000;
        loop {
            hand_over(i);
            let left = until.saturating_sub(time::uptime_us()) / 1000;
            crate::timer::sleep_ms(left.min(HAND_OVER_MS)).await;
            if left <= HAND_OVER_MS {
                break;
            }
        }
        pause_ms = (pause_ms * 2).clamp(50, 5_000);
    }
}

/// Мест у входной точки или кэша ответов прибавилось: пределы — и работающему процессу.
pub fn widen() {
    for proc in processes() {
        crate::user::widen_http(&proc);
    }
    settings_changed();
}

/// Свободные каналы закрыть: экземпляра `port` или (0) выпуска `generation`.
pub fn drain_idle(port: u16, generation: u32) {
    post_all(|| Event::Drain { port, generation });
}

/// Манифест или настройки сменились.
pub fn settings_changed() {
    post_all(|| Event::Settings);
}

/// Расхождение, с которого процесс получает его заново, мс.
const UNIX_SLACK_MS: u64 = 50;

fn unix_base_ms() -> u64 {
    crate::clock::now_unix_us().saturating_sub(time::uptime_us()) / 1000
}

/// Процесс считает время Unix от отданного начала по номинальному ходу TSC, а
/// часы ядра подстраиваются и бывают переведены: ушли — начало отдаётся
/// заново. Зовётся раз в секунду.
pub fn follow_clock() {
    let now = unix_base_ms();
    for slot in &SLOTS {
        let sent = slot.unix_base_ms.load(Ordering::Relaxed);
        if sent != 0 && now.abs_diff(sent) >= UNIX_SLACK_MS {
            // Сразу, а не когда процесс спросит: занятому событие нужно одно.
            slot.unix_base_ms.store(now, Ordering::Relaxed);
            slot.post(Item::Event(Event::Clock));
        }
    }
}

/// В очереди есть команды сброса кэша.
pub fn purge() {
    for s in &SLOTS {
        // Одно событие на все команды: процесс забирает их сам.
        let mut items = s.items.lock();
        if !items.iter().any(|i| matches!(i, Item::Event(Event::Purge))) {
            items.push_back(Item::Event(Event::Purge));
        }
        drop(items);
        s.waiters.wake_all();
    }
}

fn settings(slot: &Slot) -> ring3::Settings {
    static SALT: AtomicU64 = AtomicU64::new(0);
    if SALT.load(Ordering::Relaxed) == 0 {
        SALT.store(crate::limits::salt(), Ordering::Relaxed);
    }
    let (tsc_base, us_per_tick) = time::vdso_params();
    let keepalive = crate::apps::get().and_then(|m| m.gateway.keepalive_s);
    let tracing = crate::apps::get().is_some_and(|m| m.trace_sample.is_some());
    let unix_ms = unix_base_ms();
    slot.unix_base_ms.store(unix_ms, Ordering::Relaxed);
    ring3::Settings {
        tsc_base,
        us_per_tick,
        unix_ms,
        first_byte_ms: config::FIRST_BYTE_MS,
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
        // Клиента, который на связи, но не читает, раньше отключает `watch`.
        send_stall_ms: config::SILENT_STALL_MS,
        memory: crate::user::http_memory_mib() << 20,
        conns: conns_each() as u64,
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
            let s = settings(&SLOTS[proc.http_slot()]);
            return (0, put(buf, &|p| s.put(p)));
        }
        Op::Events => return events(proc, buf),
        Op::Healthy => return (crate::boot::monitor_health().is_empty().into(), 0),
        Op::Close => return (close(proc, fd), 0),
        Op::Believed => {
            let is_open = watching(proc, a, |_, seen| seen.is_open());
            return (is_open.unwrap_or(true).into(), 0);
        }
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
            let port = a as u16;
            // Первый экземпляр мог упасть, а отвечают остальные. Порт назвал
            // процесс: за 65535 экземпляров не считать.
            let ports = match port {
                u16::MAX => port..port,
                _ => crate::apps::instance_ports(port),
            };
            let of = |port| pipe::pick_generation(port, live);
            let generation = of(port).or_else(|| ports.clone().find_map(of)).unwrap_or(live);
            return (generation.into(), 0);
        }
        Op::Local => return (local(proc, a as u16), 0),
        Op::Cache => {
            let known = crate::respcache::report(proc.http_slot(), buf).is_some();
            return (if known { 0 } else { -EINVAL }, 0);
        }
        Op::Purge => {
            let mut p = Put::new(buf);
            let more = crate::respcache::next_command(proc.http_slot(), &mut p);
            return (more.into(), p.len());
        }
        Op::Purged => {
            crate::respcache::purged(proc.http_slot(), fd as u32, a);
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
    client.moved();
    // Терминатор называет клиента первым делом. Без этого адрес соединения —
    // сама машина, а она лимитов не знает: захваченный процесс не назвал бы
    // клиента и слал запросы без них.
    let counted = matches!(op, Op::Client | Op::BadRequest | Op::Begin | Op::Slot | Op::UnknownHost);
    if counted && client.unnamed() {
        return (-ECONNABORTED, 0);
    }
    let ret = match op {
        // Клиент у соединения один: назвать другого нельзя.
        Op::Proxied if client.from_terminator && !client.unnamed() => -ECONNABORTED,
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
            // За балансировщиком клиента называет процесс, как и в `Client`:
            // адрес соединения — сам балансировщик, к нему решений нет.
            let addr = Get(buf).addr().unwrap_or(client.peer);
            signal_bad_request(client.checked(addr));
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
            // Тестовая сборка: запрос, от которого процесс умирает.
            if config::TEST_ROUTES
                && Begin::get(&buf[..buf.len().min(a as usize)])
                    .is_some_and(|b| b.target == b"/test/kill-http")
            {
                proc.kill();
            }
            // И запрос, который он забывает: событие о допуске не приходит.
            if config::TEST_ROUTES {
                let ask = Begin::get(&buf[..buf.len().min(a as usize)]);
                let asks = |target: &[u8]| ask.as_ref().is_some_and(|b| b.target == target);
                let mut state = client.state.lock();
                state.lose = asks(b"/test/lose-http");
                // И запрос, допущенный, пока работал другой выпуск.
                state.stale = asks(b"/test/stale-release");
            }
            let Some(begun) = buf.get(..a as usize).and_then(Begin::get).map(|b| begin(&client, &b)) else {
                return (-EINVAL, 0);
            };
            return (0, put(buf, &|p| begun.put(p)));
        }
        Op::Open => match open(&client, a as u16, a & ring3::UPLOAD != 0) {
            Some(_) if config::TEST_ROUTES && client.state.lock().lose => -EINPROGRESS,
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
            stop_waiting(&client);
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
            return stored(proc, a, buf);
        }
        Op::Send => send(proc, &client, socket, a, buf),
        Op::Relay => relay(proc, socket, a),
        Op::Connect => return connect_to(proc, &client, buf),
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
            let mut state = client.state.lock();
            let (port, program, seat) = state.request.as_mut().map_or((0, 0, None), |r| {
                let port = r.admitted.as_ref().map_or(0, |(_, instance)| instance.port);
                (port, r.target, r.seat.take())
            });
            drop(state);
            match WebSocketSlot::take(key, client.port, program, port, seat) {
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
                    slot.evicted(&Waker::from(Arc::new(Evicted(proc.http_slot(), fd as u32))));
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
    let slot = &SLOTS[proc.http_slot()];
    slot.asked.fetch_add(1, Ordering::Relaxed);
    let room = buf.len() / Event::SIZE;
    let mut p = Put::new(buf);
    let mut n = 0;
    while n < room {
        let item = slot.items.lock().pop_front();
        let Some(item) = item.or_else(|| next_raised(slot).map(Item::Event)) else {
            break;
        };
        let event = match item {
            Item::Event(e) => e,
            Item::Loaded(client) => {
                let Some(client) = client.upgrade() else {
                    continue;
                };
                client.loaded.store(false, Ordering::Release);
                Event::Loaded {
                    fd: client.fd.load(Ordering::Relaxed),
                }
            }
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

/// Что ядро знает об ответах в канале к программе с `/files`.
fn watching<R>(
    proc: &Process,
    fd: u64,
    f: impl FnOnce(&str, &wsos_http1::Exchanges) -> R,
) -> Option<R> {
    let file = proc.files.lock().get(fd);
    let files::FileKind::Socket(s) = &file.as_ref()?.kind else {
        return None;
    };
    let watch = s.link()?.watch.as_ref()?;
    let seen = watch.seen.lock();
    Some(f(&watch.area, &seen))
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
    // Место прежнему запросу новому не достаётся.
    stop_waiting(client);
    let old = client.state.lock().request.replace(Request {
        trace,
        target: 0,
        seat: None,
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
        events: !client.home().items.lock().is_empty(),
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

/// Больше не ждёт допуска. Ожидание у клиента одно: процесс HTTP может быть
/// взломан и просить допуск снова и снова, не дожидаясь ответа.
fn stop_waiting(client: &Client) {
    let waiting = client.state.lock().waiting.take();
    if let Some(c) = waiting {
        c.cancel();
    }
}

/// Отдаёт место запросу `client`. Запроса уже нет — место возвращается.
/// `None` — ожидание `turn` отменили или сменило другое: место возвращается, и
/// отвечать некому.
fn settle(
    client: &Client,
    result: Result<(InFlight, Instance), Stop>,
    turn: Option<&Arc<Cancel>>,
) -> Option<Admitted> {
    let stale = config::TEST_ROUTES && client.state.lock().stale;
    let result = result.map(|(flight, now)| match stale {
        true => (flight, Instance::of(now.port, now.generation ^ 1)),
        false => (flight, now),
    });
    let mut state = client.state.lock();
    if let Some(turn) = turn {
        if !state.waiting.as_ref().is_some_and(|w| Arc::ptr_eq(w, turn)) {
            drop(state);
            drop(result);
            return None;
        }
        state.waiting = None;
    }
    let (flight, instance) = match result {
        Ok(pair) => pair,
        Err(stop) => {
            let (status, retry) = match stop {
                Stop::Error(status, _, retry) => (status, retry),
                Stop::Close => (503, None),
            };
            return Some(Admitted::Refused {
                status,
                retry_s: retry.unwrap_or(0),
            });
        }
    };
    let (port, generation) = (instance.port, instance.generation);
    let mut pair = Some((Some(flight), instance));
    if let Some(r) = state.request.as_mut() {
        r.trace.mark(Phase::Admitted);
        r.trace.instance(port);
        core::mem::swap(&mut r.admitted, &mut pair);
    }
    drop(state);
    drop(pair);
    Some(Admitted::Instance { port, generation })
}

fn open(client: &Arc<Client>, target: u16, upload: bool) -> Option<Admitted> {
    stop_waiting(client);
    let own = target == client.port && !crate::domains::enabled();
    if !own && !crate::domains::serves(target) {
        return Some(Admitted::Refused {
            status: 502,
            retry_s: 0,
        });
    }
    let (named, old) = {
        let mut state = client.state.lock();
        let request = state.request.as_mut();
        request.map_or((None, None), |r| {
            r.target = target;
            (r.trace.client(), r.seat.take())
        })
    };
    // Повтор того же запроса: прежнее место свободно до нового.
    drop(old);
    let Some(seat) = Seat::take(client.port, target) else {
        metrics::GW_REJECTED_SEATS.inc();
        return Some(Admitted::Refused {
            status: 503,
            retry_s: 1,
        });
    };
    if let Some(r) = client.state.lock().request.as_mut() {
        r.seat = Some(seat);
    }
    let key = client.limit_key(named.unwrap_or(client.peer));
    crate::limits::visit(key, target);
    let mut waiting: Pin<Box<_>> = Box::pin(admit(target, key, upload));
    let mut cx = Context::from_waker(Waker::noop());
    if let Poll::Ready(r) = waiting.as_mut().poll(&mut cx) {
        return settle(client, r, None);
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
        if let Some(result) = settle(&client, r, Some(&cancel)) {
            let fd = client.fd.load(Ordering::Relaxed);
            client.home().post(Item::Event(Event::Admitted { fd, result }));
        }
    });
    None
}

/// Канал к экземпляру, выбранному этому запросу. Ответ — дескриптор, а бит 32
/// просит закрыть лишний свободный; ошибка — код HTTP со знаком минус. В `buf` —
/// выпуск, к которому канал: с допуска он мог смениться.
fn connect_to(proc: &Process, client: &Client, buf: &mut [u8]) -> (i64, usize) {
    let (end, port) = match channel_of(client) {
        Ok(found) => found,
        Err(e) => return (e, 0),
    };
    let generation = end.generation;
    account(client, port, generation);
    if config::TEST_ROUTES {
        let state = client.state.lock();
        let admitted = state.request.as_ref().and_then(|r| r.admitted.as_ref());
        let counted = admitted.map(|(_, i)| i.generation).filter(|_| state.stale);
        drop(state);
        if let Some(counted) = counted {
            log!("gateway", "test: the request counts with release {counted}, its channel leads to {generation}");
        }
    }
    let tight = !pipe::has_room(port, generation);
    let area = crate::apps::files_area(port, generation);
    let socket = Socket::from_pipe(end).linked(proc.http_slot());
    let socket = match area {
        Some(area) => socket.watched(area),
        None => socket,
    };
    match install(proc, files::nonblocking_socket(socket)) {
        Ok(fd) => {
            let mut p = Put::new(buf);
            p.u32(generation);
            (i64::from(fd) | i64::from(tight) << 32, p.len())
        }
        Err(_) => (-503, 0),
    }
}

fn channel_of(client: &Client) -> Result<(pipe::End, u16), i64> {
    let state = client.state.lock();
    let admitted = state.request.as_ref().and_then(|r| r.admitted.as_ref());
    let port = admitted.map(|(_, instance)| instance.port).ok_or(-EINVAL)?;
    drop(state);
    match open_channel(port) {
        Ok(end) => Ok((end, port)),
        Err(Stop::Error(code, ..)) => Err(-i64::from(code)),
        Err(Stop::Close) => Err(-502),
    }
}

/// Запрос числится за тем выпуском, к которому открыт канал: иначе остановка
/// прежнего ждала бы его, а нового — нет.
fn account(client: &Client, port: u16, generation: u32) {
    let other = |r: &Request| {
        let admitted = r.admitted.as_ref();
        admitted.is_some_and(|(_, i)| i.port == port && i.generation != generation)
    };
    if !client.state.lock().request.as_ref().is_some_and(other) {
        return;
    }
    let mut instance = Instance::of(port, generation);
    if let Some(r) = client.state.lock().request.as_mut().filter(|r| other(r))
        && let Some((_, old)) = &mut r.admitted
    {
        core::mem::swap(old, &mut instance);
    }
    // Лишний — вне замка клиента.
    drop(instance);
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
    // Процесс может быть взломан, а контур и счёт ответов заводятся по порту
    // и не удаляются: у порта должна быть входная точка.
    if super::handlers(port).is_none() {
        return -EINVAL;
    }
    let info = wsos_gateway::Conn {
        peer: crate::net::LOOPBACK.address().into(),
        port,
        from_terminator: false,
        from_proxy: false,
    };
    let client = Arc::new(Client::new(proc.http_slot(), &info, None, true));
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
    let server = crate::apps::get().and_then(|m| m.servers.get(ask.server as usize));
    let files = server.and_then(|s| {
            let own = ask.location.and_then(|l| s.locations.get(l as usize));
            let own = own.and_then(|l| l.directives.action.as_ref());
            match own.or(s.directives.action.as_ref()) {
                Some(Action::Files(files)) => Some(files),
                _ => None,
            }
        });
    let page = server.filter(|_| ask.page != 0).and_then(|s| {
        let location = ask.location.map(|l| l as usize).filter(|&l| l < s.locations.len());
        wsos_manifest::files::error_page(s.route_of(location).error_page, ask.page)
    });
    // Манифест уже другой: процесс ещё не перечитал его.
    let found = match (page, files) {
        (Some(page), _) => crate::assets::page(page),
        (None, Some(f)) if ask.page == 0 => crate::assets::find(f, ask.path, ask.accepted),
        _ => Lookup::Status(503),
    };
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

/// Файл `/files`, который программа назвала последним ответом в канале `up`.
/// Путь ядро прочло там само: взломанный процесс HTTP чужих файлов не откроет.
fn stored(proc: &Process, up: u64, buf: &mut [u8]) -> (i64, usize) {
    use crate::filestore::{Found, Reader, lookup, within};
    let full = watching(proc, up, |area, seen| match seen.is_lost() {
        true => Err(-EAGAIN),
        false => Ok(seen.path().and_then(|path| within(area, path))),
    });
    let full = match full {
        Some(Err(e)) => return (e, 0),
        Some(Ok(full)) => full,
        None => None,
    };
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
    // Числа называет процесс HTTP, а он может быть взломан: за концом файла
    // отдавать нечего, и дальше суммы не переполняются.
    let size = match &file.kind {
        files::FileKind::Data(files::Data::Asset(a)) => (**a).as_ref().len() as u64,
        files::FileKind::Stored(r) => r.file.size,
        _ => return -EBADF,
    };
    if start > end || end > size {
        return -EINVAL;
    }
    let end = match &file.kind {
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
        _ => end,
    };
    let body = (end - start) as usize;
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

/// [`Op::Relay`]: одна копия, из канала сразу в буфер отправки клиента.
/// Блокировку канала берут внутри блокировки сети; обратного порядка нет, а
/// программу о месте будит [`pipe::End::take_armed`] уже после неё.
fn relay(proc: &Process, client: &Socket, a: u64) -> i64 {
    let max = ((a >> 32) as usize).min(ring3::MAX_IO);
    let file = proc.files.lock().get(a & u64::from(u32::MAX));
    let Some(files::FileKind::Socket(up)) = file.as_ref().map(|f| &f.kind) else {
        return -EBADF;
    };
    let Some(link) = up.link().filter(|_| up.client().is_none() && max > 0) else {
        return -EINVAL;
    };
    let Some((source, have)) = up.with_pipe(|end| (end.source(), end.pending())) else {
        return -ENOTCONN;
    };
    // Замок — на всю передачу, как у [`transfer`].
    let mut seen = link.watch.as_ref().map(|w| w.seen.lock());
    if let Some(seen) = seen.as_mut().filter(|_| crate::memory::heap_low()) {
        seen.lose();
    }
    let len = have.min(max);
    let sent = loop {
        if len == 0 {
            break 0;
        }
        match client.send_from(len, |out, at| Ok(source.copy(at, out))) {
            Ok(n) => break n,
            Err(e) if e == -EAGAIN && client.room_armed() => {}
            Err(e) => return e,
        }
    };
    let took = up.with_pipe(|end| {
        end.take_armed(sent, &link.read, |part| {
            if let Some(seen) = &mut seen {
                seen.read(part);
            }
        })
    });
    match took {
        Some(Ok((more, end))) => {
            let marks = if more { ring3::MORE } else { 0 } | if end { ring3::END } else { 0 };
            sent as i64 | marks
        }
        Some(Err(pipe::PipeError::Reset)) => -ECONNRESET,
        _ => -ENOTCONN,
    }
}

/// Читает с диска порцию файла, которая нужна клиенту; готова — событие.
/// `start < end`, и обе границы — в файле.
/// Пока задача читает, новая просьба только заменяет прежнюю: процесс HTTP
/// может быть взломан и повторять вызов без конца.
fn load(client: &Arc<Client>, file: &Arc<files::OpenFile>, start: u64, end: u64) {
    // По границам порций: каждая читается один раз.
    let range = start..end.min((start / STEP + 1) * STEP);
    let old = client.state.lock().loading.replace((file.clone(), range));
    if old.is_some() {
        return;
    }
    let client = client.clone();
    crate::executor::spawn_from_any(async move {
        loop {
            let wanted = client.state.lock().loading.clone();
            let Some((file, range)) = wanted else {
                return;
            };
            let files::FileKind::Stored(reader) = &file.kind else {
                client.state.lock().loading = None;
                return;
            };
            let held = reader.hold(range.start, range.end - range.start, None).await.ok();
            let (old, wanted) = {
                let mut state = client.state.lock();
                let same = |w: &Wanted| Arc::ptr_eq(&w.0, &file) && w.1 == range;
                let done = state.loading.as_ref().is_some_and(same);
                let portion = Portion { file: file.clone(), range, held };
                let wanted = if done { state.loading.take() } else { None };
                (state.portion.replace(portion), wanted)
            };
            drop(old);
            if wanted.is_some() {
                break;
            }
            crate::user::yield_now().await;
        }
        if !client.loaded.swap(true, Ordering::AcqRel) {
            client.home().post(Item::Loaded(Arc::downgrade(&client)));
        }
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
        if report.login_failed {
            // Имя программы — на счёт её решений: захваченная не отрежет всех
            // своих посетителей.
            let manifest = crate::apps::get();
            let program = manifest.as_ref().and_then(|m| m.programs.iter().find(|p| p.port == Some(request.target)));
            if let Some(program) = program {
                crate::net::filter::signal_from(from, crate::net::filter::Signal::LoginFailed, Some(&program.process.name));
            }
        }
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
    end.settle();
    // Молчание туннеля считает он сам: `finish` перед ним отметил соединение
    // простаивающим, и `watch` вытеснил бы живой WebSocket.
    client.moved_us.store(u64::MAX, Ordering::Relaxed);
    client.idle_us.store(0, Ordering::Relaxed);
    let tcp = client.tcp;
    crate::executor::spawn_from_any(async move {
        let idle_us = config::GATEWAY_WEBSOCKET_IDLE_MS * 1000;
        let evicted = |w: &Waker| slot.as_ref().is_some_and(|s| s.evicted(w));
        let touch = || {
            if let Some(s) = &slot {
                s.touch()
            }
        };
        // `early` — начало туннеля, которое клиент уже прислал, а процесс не
        // прочитал.
        if let Some(handle) = tcp {
            pipe::tunnel(handle, &end, &early, idle_us, evicted, touch).await;
        } else if let Some(from) = &from {
            pipe::tunnel_pipes(from, &end, &early, idle_us, evicted, touch).await;
            from.shutdown_write();
        }
        drop((end, from));
        drop(lease);
    });
    0
}
