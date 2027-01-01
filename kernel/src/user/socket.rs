//! Сокеты TCP и UDP для программ поверх smoltcp ядра.
//!
//! Слушающий сокет — пул сокетов smoltcp на порт (`net::tcp`, как у HTTP и
//! SSH ядра): у smoltcp нет очереди ожидания, поэтому backlog — это число
//! сокетов пула. `accept` забирает установленное соединение из пула насовсем,
//! пул получает новый сокет взамен.
//!
//! Исходящее соединение (`connect`) — свой сокет smoltcp с эфемерным портом;
//! неблокирующий `connect` отвечает `EINPROGRESS`, результат — через
//! готовность на запись и `SO_ERROR`, как в Linux. Соединения с собой
//! (127.0.0.1, свой адрес) идут через петлю устройства (`net::device`);
//! 0.0.0.0 и остальные адреса 127.0.0.0/8 означают 127.0.0.1.
//!
//! UDP — датаграммы через сокет smoltcp: `bind` (или автоматически при первой
//! отправке), `connect` задаёт адрес по умолчанию, `sendto`/`recvfrom`,
//! `sendmsg`/`recvmsg`/`sendmmsg`. Этого хватает резолверу libc (DNS).
//!
//! Сокет `AF_INET6` (Bun слушает `::`) — двойного стека: и IPv6, и IPv4 с
//! адресами вида `::ffff:a.b.c.d`, с `IPV6_V6ONLY` — только IPv6; `AF_INET` —
//! только IPv4. Адрес IPv6, до которого нет пути (IPv6 выключен, нет адреса
//! или шлюза), — сразу `ENETUNREACH`.
//!
//! Готовность: ожидающие (`epoll_wait`, `poll`, блокирующий `read`)
//! регистрируются в списке сокета, а у сокета smoltcp или пула регистрируется
//! «прокси»-waker, который будит весь список (у smoltcp на сокет один waker).
//!
//! Закрытие TCP-соединения — корректное: FIN, ожидание подтверждения и FIN
//! другой стороны в отдельной задаче ядра (не дольше `CLOSE_TIMEOUT_US`),
//! затем сокет удаляется из набора smoltcp. Собеседник, который замолчал, о
//! закрытии узнаёт, когда связь вернётся ([`knock`]).

use super::budget::{Charge, HeapBudget};
use super::neighbours;
use super::netbudget::{self, NetBudget};
use super::poll::{EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP, Queue, Waiters};
use super::vm::AddressSpace;
use crate::config;
use crate::gateway::ring3;
use crate::memory::try_zeroed as buffer;
use crate::net::mailbox::{Mailbox, Received, Refused};
use crate::net::{self, pipe, tcp};
use crate::sync::IrqMutex;
use crate::{executor, time, timer};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::task::Wake;
use alloc::vec;
use alloc::vec::Vec;
use core::future::poll_fn;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use core::task::{Poll, Waker};
use smoltcp::iface::SocketHandle;
use smoltcp::socket::tcp::{self as stcp, State as TcpState};
use smoltcp::socket::udp;
use smoltcp::wire::IpEndpoint;

pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;

pub const EAGAIN: i64 = 11;
pub const EPIPE: i64 = 32;
const EPERM: i64 = 1;
pub const EINVAL: i64 = 22;
pub const EADDRINUSE: i64 = 98;
const EADDRNOTAVAIL: i64 = 99;
pub const ENOTCONN: i64 = 107;
pub const EISCONN: i64 = 106;
pub const ECONNREFUSED: i64 = 111;
pub const EINPROGRESS: i64 = 115;
pub const EALREADY: i64 = 114;
pub const ENETUNREACH: i64 = 101;
pub const ETIMEDOUT: i64 = 110;
const EDESTADDRREQ: i64 = 89;
const EACCES: i64 = 13;
const EMSGSIZE: i64 = 90;
const ENOBUFS: i64 = 105;
pub const ECONNRESET: i64 = 104;

/// Соединений в очереди слушающего сокета (сокетов пула), сколько есть у каждого.
/// Больше — от кучи программы ([`local_backlog`], [`terminator_backlog`]).
const MAX_BACKLOG: usize = 32;
/// Очередь порта для соседей по машине, не больше. Соединение сверх неё
/// повторяется через секунду: пул приложения открывает разом все свои.
const LOCAL_BACKLOG: usize = 128;
/// Сокетов TCP у слушающего порта экземпляра: входная точка приходит через
/// `net::pipe`, по TCP — только соседи по машине. Не больше 1/32 кучи.
fn instance_backlog(heap: u64) -> usize {
    ((heap / 32 / CONN_HEAP) as usize).clamp(4, MAX_BACKLOG)
}
/// Буфер приёма принятого соединения: запись TLS помещается, а загрузке он
/// вырастет (`config::RX_GROW`).
const RX_BUFFER: usize = 16 * 1024;
/// Буфер приёма исходящего. Не меньше: выросших у программы на все соединения
/// с базой не хватит (`HeapBudget::grown`).
const OUT_RX_BUFFER: usize = 32 * 1024;
/// Буфер отправки: с какой ёмкости начинает и до какой вырастает, когда запись
/// не поместилась. Нет данных — нет и буфера (`net/txbuf.rs`).
const TX_START: usize = 16 * 1024;
const TX_BUFFER: usize = 64 * 1024;
/// Куча на одно принятое соединение TCP; выросшее сверх неё — в своих пределах
/// ([`HeapBudget::grown_tx`], `net/txbuf.rs`).
pub const CONN_HEAP: u64 = (RX_BUFFER + TX_START) as u64;
/// На исходящее.
const OUT_HEAP: u64 = (OUT_RX_BUFFER + TX_START) as u64;
/// Буферы UDP: датаграмм в очереди и байт на все.
const UDP_PACKETS: usize = 32;
const UDP_BUFFER: usize = 64 * 1024;
/// Датаграмм подряд, после которых сокет один раз отвечает `EAGAIN`, даже
/// если есть ещё. Программы читают UDP до `EAGAIN` (Bun — всегда), и сосед,
/// который шлёт быстрее, чем они читают, не выпускал бы их цикл событий из
/// этого чтения: остальные соединения сервера ждали бы его секундами.
const UDP_BURST: u32 = 64;
/// Куча под UDP-сокет: два буфера и метаданные пакетов.
const UDP_SOCKET_BYTES: u64 = 2 * UDP_BUFFER as u64 + 4096;
/// Сколько ждать подтверждения FIN и FIN другой стороны после close.
const CLOSE_TIMEOUT_US: u64 = 10_000_000;
/// То же, когда у процесса кончается куча: другая сторона уже всё забрала, а
/// её молчание держало бы буферы, которых ждут новые клиенты.
const CLOSE_TIMEOUT_TIGHT_US: u64 = 1_000_000;
/// Сколько стучаться к собеседнику, который замолчал ([`knock`]): Linux
/// повторяет передачу примерно столько же (`tcp_retries2` = 15, 924 с).
const KNOCK_FOR_US: u64 = 15 * 60 * 1_000_000;
/// Пауза между попытками: первая и самая длинная.
const KNOCK_FIRST_US: u64 = 2_000_000;
const KNOCK_MAX_US: u64 = 30_000_000;
/// К скольким собеседникам сразу: сокет без буферов — около 1 КиБ кучи ядра.
const KNOCKING_MAX: u32 = 256;
static KNOCKING: AtomicU32 = AtomicU32::new(0);
/// Меньше стольких соединений в остатке кучи — она кончается.
const TIGHT_CONNS: usize = 16;
/// Сколько блокирующий connect ждёт установления соединения.
pub const CONNECT_TIMEOUT_US: u64 = 75_000_000;
/// Первый порт, назначаемый bind с портом 0 и исходящим соединениям.
pub const EPHEMERAL_START: u16 = 49152;

/// Адрес и порт. `::ffff:a.b.c.d` здесь всегда уже IPv4 (`parse_addr`).
pub type Addr = (IpAddr, u16);

/// Адрес, которого у сокета ещё нет: 0.0.0.0 у `AF_INET`, `::` у `AF_INET6`.
const UNSPECIFIED: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

/// Куча на соединение, которое примет слушающий сокет: канал от входной точки
/// (`piped`) или TCP — у порта экземпляра по нему приходят соседи.
fn accepted_heap(piped: bool) -> u64 {
    if piped { pipe::START_HEAP } else { CONN_HEAP }
}

pub enum State {
    Fresh,
    Bound {
        port: u16,
        generation: u32,
    },
    /// `instance` — порт экземпляра за входной точкой: соединения от неё —
    /// через `net::pipe` по паре (порт, поколение выпуска).
    Listening {
        port: u16,
        generation: u32,
        instance: bool,
        /// Порт терминатора TLS: принятым соединениям — ящик
        /// ([`Socket::boxed`]).
        boxes: bool,
        /// Строка о начале попала в лог.
        said: bool,
    },
    Connected {
        handle: SocketHandle,
    },
    /// Соединение от входной точки ядра без TCP (`net::pipe`).
    Pipe {
        end: pipe::End,
    },
    Udp {
        handle: SocketHandle,
        port: u16,
        peer: Option<Addr>,
    },
    /// Вопросы `getifaddrs` ([`super::ifaddrs`]): ответ, который ещё не
    /// прочитан. `links` — программа уже спросила интерфейсы.
    Interfaces {
        reply: Vec<u8>,
        links: bool,
    },
    /// Локальный сокет с именем (`socket(AF_UNIX)`): слушать его некому,
    /// поэтому `connect` отвечает отказом, как Linux без нужного демона.
    Local,
    Closed,
}

/// Чтение и запись не длиннее — без вопроса, сколько их выйдет: лишнее
/// обнуление дешевле, чем ещё раз ждать блокировку сети.
const NO_ASK: usize = 4096;
/// То же для чтения из TCP: буфер терминатора TLS.
const READ_NO_ASK: usize = 16 * 1024;

/// `WSOS_ARM_DELAY_US=N` при сборке — пауза до и после взвода: другое ядро
/// успевает изменить сокет между шагами просмотра (`tools/test-tls.sh`).
const ARM_DELAY_US: Option<u64> = match option_env!("WSOS_ARM_DELAY_US") {
    Some(s) => Some(crate::smp::parse_u64(s)),
    None => None,
};

fn arm_delay() {
    if let Some(us) = ARM_DELAY_US {
        let from = crate::time::uptime_us();
        while crate::time::uptime_us() - from < us {
            core::hint::spin_loop();
        }
    }
}

/// Ждущие сокета: все, кто смотрит за готовностью, и очередь потоков в
/// `accept` — из неё новое соединение будит одного.
struct Proxy(Waiters, Queue);

impl Wake for Proxy {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.wake_all();
        self.1.wake_one();
    }
}

pub struct Socket {
    pub family: u16,
    /// `IPV6_V6ONLY`: сокет `AF_INET6` не видит IPv4.
    v6only: AtomicBool,
    /// Конец канала `pipe2` ([`Fifo`]), а не сокет: различает их `splice`.
    fifo: AtomicU32,
    pub state: IrqMutex<State>,
    /// CPU 0 отдаёт прочитанное и ещё не снял его с входа
    /// ([`Socket::recv_given`]).
    giving: AtomicBool,
    /// Датаграмм прочитано подряд: с последнего `EAGAIN`, который видела
    /// программа, или опроса готовности ([`UDP_BURST`]).
    burst: AtomicU32,
    /// Исходящее соединение устанавливается: его результат ещё не сообщён
    /// (connect или SO_ERROR).
    connecting: AtomicBool,
    proxy: Arc<Proxy>,
    /// Буферы сокета (или пула `listen`), записанные на процесс. Закрытое
    /// соединение передаёт запись задаче `close_gracefully`.
    heap: IrqMutex<Option<Charge>>,
    /// TCP_NODELAY: без алгоритма Нейгла. Принятые соединения наследуют
    /// флаг слушающего сокета, как в Linux.
    nodelay: AtomicBool,
    /// `shutdown(SHUT_RD)`: чтение отдаёт пришедшее, а вместо ожидания —
    /// конец потока.
    read_closed: AtomicBool,
    /// SO_LINGER с нулевым сроком: закрытие — сбросом (RST), а не FIN.
    /// Терминатор так закрывает поток HTTP/2, брошенный клиентом:
    /// входная точка однозначно видит уход клиента (этап 13).
    linger_zero: AtomicBool,
    /// SO_RCVTIMEO и SO_SNDTIMEO, мкс (0 — ждать без срока): блокирующий
    /// приём, accept и отправка по истечении отвечают EAGAIN.
    rcv_timeout_us: AtomicU64,
    snd_timeout_us: AtomicU64,
    /// Keep-alive TCP (RESILIENCE Т1): `SO_KEEPALIVE` — [`KEEP_DEFAULT`],
    /// [`KEEP_ON`] или [`KEEP_OFF`]; по умолчанию — у исходящих соединений
    /// не к этой машине (`remote`), как у libpq: мёртвый собеседник
    /// (переключение реплики, NAT облака) виден на простое.
    keepalive: AtomicU32,
    /// `TCP_KEEPIDLE`, `TCP_KEEPINTVL` (с), `TCP_KEEPCNT`.
    keep_idle_s: AtomicU32,
    keep_intvl_s: AtomicU32,
    keep_cnt: AtomicU32,
    /// Исходящее соединение не к этой машине.
    remote: AtomicBool,
    /// Процесс, создавший сокет UDP: датаграммы проверяются по его правилам
    /// исходящих (манифест) при отправке — и по адресу `sendto`, и по адресу
    /// `connect`.
    owner: IrqMutex<Option<alloc::sync::Weak<super::Process>>>,
    /// Счёт отправленного ([`Meter`]).
    meter: IrqMutex<Meter>,
    /// Место среди исходящих соединений программы: уходит с сокетом.
    conn: IrqMutex<Option<netbudget::Conn>>,
    /// Соединение TCP с портом 53 DNS-сервера машины: вопросы проверяются
    /// при отправке, ответы запоминаются (`net::names`), как у UDP.
    dns: IrqMutex<Option<alloc::boxed::Box<DnsTcp>>>,
    /// `dns` занят: остальным сокетам его лок не нужен.
    is_dns: AtomicBool,
    /// Клиент входной точки, отданный процессу HTTP: его соединение закрывает
    /// она, а не сокет.
    lease: IrqMutex<Option<ring3::Lease>>,
    /// Кому сообщать о готовности, если сокет ведёт процесс HTTP.
    link: Option<ring3::Link>,
    /// Ящик соединения TCP: короткие чтение, запись и взгляд — без блокировки
    /// сети. Всё остальное обращается к сокету через [`Socket::with_tcp`].
    boxed: Option<Arc<Mailbox>>,
}

struct DnsTcp {
    server: IpAddr,
    local_port: u16,
    replies: wsos_manifest::dns::Stream,
}

/// Чья скорость тратится на отправку в сокет.
#[derive(Clone)]
enum Meter {
    /// Не считается: петля, каналы процесса.
    Free,
    /// Отправка программы наружу (`outbound_kib_s`).
    Outbound(Arc<NetBudget>),
    /// Ответы клиентам (`response_kib_s`).
    Response(Arc<NetBudget>),
}

impl Meter {
    fn rate(&self) -> Option<&netbudget::Rate> {
        match self {
            Self::Free => None,
            Self::Outbound(b) => Some(&b.outbound),
            Self::Response(b) => Some(&b.response),
        }
    }
}

/// Столько портов программа держит `bind` без `listen` и `connect`, кроме
/// своих портов манифеста. Временные порты у машины общие, а такой сокет почти
/// ничего не стоит: без предела одна программа заняла бы весь диапазон, и
/// соединения соседей получали бы `EADDRINUSE` (аудит 2026-12-28, P-1). Все
/// программы и задания манифеста вместе займут не больше половины диапазона.
const BOUND_MOST: usize = 128;
const _: () = assert!(
    BOUND_MOST * (wsos_manifest::MAX_PROGRAMS + wsos_manifest::MAX_JOBS)
        <= (u16::MAX - EPHEMERAL_START + 1) as usize / 2
);

/// Порты, занятые bind без listen (у слушающих есть пул), поколение выпуска и
/// счёт сети программы (`NetBudget::id`); 0 — порт из её манифеста.
static BOUND: IrqMutex<Vec<(u16, u32, u32)>> = IrqMutex::new("bound ports", Vec::new());

/// Привязан ли порт процессом поколения, для которого верно `whose`.
fn bound(port: u16, whose: impl Fn(u32) -> bool) -> bool {
    BOUND.lock().iter().any(|&(p, g, _)| p == port && whose(g))
}

/// Снимает одну бронь: другое поколение могло занять тот же порт.
fn unbind(port: u16, generation: u32) {
    let mut taken = BOUND.lock();
    if let Some(i) = taken.iter().position(|b| (b.0, b.1) == (port, generation)) {
        taken.swap_remove(i);
    }
}
/// Порты UDP-сокетов программ. smoltcp отдаёт датаграмму первому сокету с
/// этим портом, поэтому два сокета на одном порту — это кража чужих ответов
/// (DNS другой программы). Занятый порт — `EADDRINUSE`, как в Linux.
static UDP_BOUND: IrqMutex<Vec<u16>> = IrqMutex::new("udp ports", Vec::new());
static NEXT_EPHEMERAL: IrqMutex<u16> = IrqMutex::new("ephemeral port", EPHEMERAL_START);

/// Порт UDP, занятый ядром (`net::udp`); освобождается вместе со значением.
pub struct UdpPort(u16);

impl UdpPort {
    pub fn reserve() -> Option<Self> {
        let mut taken = UDP_BOUND.lock();
        let port = ephemeral_port_where(|p| taken.contains(&p)).ok()?;
        taken.push(port);
        Some(Self(port))
    }

    pub fn number(&self) -> u16 {
        self.0
    }
}

impl Drop for UdpPort {
    fn drop(&mut self) {
        UDP_BOUND.lock().retain(|&p| p != self.0);
    }
}

/// Слушает ли программа порт из `listen`: TCP или UDP. Чужая программа порт
/// из манифеста не займёт (`Policy::may_bind`).
pub fn listening(port: u16) -> bool {
    tcp::pool_exists(port) || UDP_BOUND.lock().contains(&port)
}

/// На порту пока нет слушающего TCP: есть только UDP (или ничего).
pub fn without_tcp(port: u16) -> bool {
    !tcp::pool_exists(port)
}

fn port_in_use(port: u16) -> bool {
    // Последним — обход всех сокетов под блокировкой сети.
    bound(port, |_| true)
        || tcp::pool_exists(port)
        || neighbours::is_held(port)
        || tcp::local_port_in_use(port)
}

/// Порт экземпляра слушает только другое поколение выпуска (подмена на
/// ходу, этап 15): новое поколение занимает тот же порт, пул TCP для
/// соединений с этой машины у них общий.
fn other_generation_instance(port: u16, generation: u32) -> bool {
    pipe::listening(port) && !pipe::listening_in(port, generation) && !bound(port, |g| g == generation)
}

/// Свободный эфемерный порт, со случайного места диапазона (RFC 6056,
/// алгоритм 1; находка 15): подряд выданные порты выдают число соединений и
/// облегчают подмену сегментов вслепую. Дальше от случайного места — первый
/// свободный. Без генератора — по порядку.
pub fn ephemeral_port() -> Result<u16, i64> {
    ephemeral_port_where(port_in_use)
}

fn ephemeral_port_where(in_use: impl Fn(u16) -> bool) -> Result<u16, i64> {
    let span = u16::MAX - EPHEMERAL_START + 1;
    let mut start = NEXT_EPHEMERAL.lock();
    let mut r = [0u8; 2];
    let offset = if crate::rng::fill(&mut r).is_ok() {
        u16::from_le_bytes(r) % span
    } else {
        *start - EPHEMERAL_START
    };
    for i in 0..span {
        let p = EPHEMERAL_START + (offset + i) % span;
        if !in_use(p) && !crate::apps::is_claimed(p) {
            *start = if p == u16::MAX {
                EPHEMERAL_START
            } else {
                p + 1
            };
            return Ok(p);
        }
    }
    Err(-EADDRINUSE)
}

fn with_udp<R>(handle: SocketHandle, f: impl FnOnce(&mut udp::Socket<'static>) -> R) -> R {
    net::with(|n| f(n.sockets.get_mut::<udp::Socket>(handle)))
}

/// Адрес назначения: 0.0.0.0 и вся сеть 127.0.0.0/8 — это 127.0.0.1
/// (у интерфейса из петли только он), `::` — `::1`.
fn destination(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(a) if a.is_loopback() || a.is_unspecified() => net::LOOPBACK.address().into(),
        IpAddr::V6(a) if a.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
        _ => ip,
    }
}

/// Есть ли путь до `to` (после [`destination`]): сокету `AF_INET` адреса
/// IPv6 недоступны, а без адреса или шлюза IPv6 отказ нужен сразу — программа
/// с адресами обоих семейств переходит к IPv4 (так же выбирает `getaddrinfo`
/// musl и glibc — по `connect` сокета UDP). Сокету с `IPV6_V6ONLY`
/// недоступны адреса IPv4. Частная сеть без линка или адаптера — отказ для
/// обоих семейств (`net::links`).
fn reachable(stack: tcp::Stack, to: IpAddr) -> Result<(), i64> {
    match (stack, to.is_ipv4()) {
        (tcp::Stack::V6, true) => Err(-ENETUNREACH),
        (tcp::Stack::V4, false) => Err(-EAFNOSUPPORT),
        (_, true) if net::links::of(to).is_none() => Ok(()),
        _ => net::source_for(to).map(|_| ()).ok_or(-ENETUNREACH),
    }
}

/// Какой конец канала `pipe2` представляет сокет.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Fifo {
    None,
    Read,
    Write,
}

impl Socket {
    /// `ENOBUFS`, если буферы UDP превышают предел процесса или запас кучи ядра.
    pub fn new(family: u16, dgram: bool, budget: &Arc<HeapBudget>) -> Result<Self, i64> {
        let mut heap = None;
        let state = if dgram {
            heap = Some(budget.charge(UDP_SOCKET_BYTES).ok_or(-ENOBUFS)?);
            let (rx, tx) = (
                buffer(UDP_BUFFER).ok_or(-ENOBUFS)?,
                buffer(UDP_BUFFER).ok_or(-ENOBUFS)?,
            );
            let rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; UDP_PACKETS], rx);
            let tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; UDP_PACKETS], tx);
            let handle = net::with(|n| n.sockets.add(udp::Socket::new(rx, tx)));
            State::Udp {
                handle,
                port: 0,
                peer: None,
            }
        } else {
            State::Fresh
        };
        Ok(Self::with_state(family, state, heap))
    }

    /// Сокет над каналом ядра: соединение, которое программа не открывала.
    pub fn from_pipe(end: pipe::End) -> Self {
        Self::with_state(AF_UNIX, State::Pipe { end }, None)
    }

    /// Сокет без соединения: держит только аренду процесса HTTP.
    pub fn detached() -> Self {
        Self::with_state(AF_UNIX, State::Closed, None)
    }

    fn with_state(family: u16, state: State, heap: Option<Charge>) -> Self {
        Self {
            family,
            v6only: AtomicBool::new(false),
            fifo: AtomicU32::new(Fifo::None as u32),
            state: IrqMutex::new("socket", state),
            giving: AtomicBool::new(false),
            burst: AtomicU32::new(0),
            connecting: AtomicBool::new(false),
            proxy: Arc::new(Proxy(Waiters::new(), Queue::new())),
            heap: IrqMutex::new("socket heap", heap),
            nodelay: AtomicBool::new(false),
            read_closed: AtomicBool::new(false),
            linger_zero: AtomicBool::new(false),
            rcv_timeout_us: AtomicU64::new(0),
            snd_timeout_us: AtomicU64::new(0),
            keepalive: AtomicU32::new(KEEP_DEFAULT),
            keep_idle_s: AtomicU32::new(KEEP_IDLE_S),
            keep_intvl_s: AtomicU32::new(KEEP_INTVL_S),
            keep_cnt: AtomicU32::new(KEEP_CNT),
            remote: AtomicBool::new(false),
            owner: IrqMutex::new("socket owner", None),
            meter: IrqMutex::new("socket meter", Meter::Free),
            conn: IrqMutex::new("socket connection", None),
            dns: IrqMutex::new("socket dns", None),
            is_dns: AtomicBool::new(false),
            lease: IrqMutex::new("socket lease", None),
            link: None,
            boxed: None,
        }
    }

    /// Соединение терминатора TLS: через ящик.
    fn with_box(mut self) -> Self {
        let proxy = Waker::from(self.proxy.clone());
        self.boxed = self
            .handle()
            .map(|h| Mailbox::new(h, proxy.clone(), proxy));
        self
    }

    /// Обращение к сокету smoltcp; записанное в ящик — в сокет раньше.
    fn with_tcp<R>(
        &self,
        handle: SocketHandle,
        f: impl FnOnce(&mut stcp::Socket<'static>) -> R,
    ) -> R {
        match (self.mail(), &self.boxed) {
            (Some(mail), _) => mail.with(|s, _| f(s)),
            (None, Some(mail)) => mail.with(|s, _| {
                let r = f(s);
                s.register_send_waker(&Waker::from(self.proxy.clone()));
                r
            }),
            (None, None) => tcp::with_socket(handle, f),
        }
    }

    /// Соединение клиента из пула входной точки.
    pub fn from_tcp(handle: SocketHandle) -> Self {
        Self::with_state(AF_INET, State::Connected { handle }, None)
    }

    /// Сокет процесса HTTP: о готовности ему сообщает [`ring3::Link`].
    pub fn linked(mut self, slot: usize) -> Self {
        self.link = Some(ring3::Link::new(slot, self.handle()));
        self
    }

    /// Канал к программе, чьи файлы лежат в области `area`: ядро следит за её
    /// ответами. Только после [`Self::linked`].
    pub fn watched(mut self, area: String) -> Self {
        if let Some(link) = &mut self.link {
            link.watch = Some(ring3::Watch::new(area));
        }
        self
    }

    /// Канал, за которым следит ядро, читают и пишут только через
    /// [`ring3::transfer`]: обычный вызов прошёл бы мимо счёта ответов, и
    /// взломанный процесс HTTP выдал бы тело ответа за его начало.
    fn unwatched(&self) -> Result<(), i64> {
        match &self.link {
            Some(link) if link.watch.is_some() => Err(-files::EBADF),
            _ => Ok(()),
        }
    }

    pub fn link(&self) -> Option<&ring3::Link> {
        self.link.as_ref()
    }

    fn mail(&self) -> Option<&Arc<Mailbox>> {
        self.link.as_ref()?.mail.as_ref()
    }

    /// [`ring3::Op::Read`]: чтение и подписка на новое одной блокировкой.
    pub fn read_armed(&self, out: &mut [u8]) -> i64 {
        let Some(link) = &self.link else {
            return -ENOTCONN;
        };
        match (&*self.state.lock(), &link.mail) {
            (State::Connected { .. }, Some(mail)) => match mail.read(out) {
                (0, false, false) => -EAGAIN,
                (n, more, end) => marks(n, more, end),
            },
            (State::Pipe { end }, _) => armed(end.read_armed(out, &link.read)),
            _ => -ENOTCONN,
        }
    }

    /// [`Self::read_armed`] без промежуточной копии: `take(данные, смещение)`
    /// забирает их под блокировкой канала. `None` — это не канал или память
    /// процесса недоступна; прочитанного нет.
    pub fn read_armed_with(
        &self,
        max: usize,
        take: impl FnMut(&[u8], usize) -> bool,
    ) -> Option<i64> {
        let link = self.link.as_ref()?;
        let State::Pipe { end } = &*self.state.lock() else {
            return None;
        };
        match end.read_armed_with(max, &link.read, take) {
            Err(pipe::PipeError::Fault) => None,
            r => Some(armed(r)),
        }
    }

    /// [`Self::write_armed`] без промежуточной копии: `put(место, смещение)`
    /// кладёт байты под блокировкой канала или сокета. `None` — память процесса
    /// недоступна, и не записано ничего.
    pub fn write_armed_with(
        &self,
        len: usize,
        put: impl FnMut(&mut [u8], usize) -> bool,
    ) -> Option<i64> {
        let link = self.link.as_ref()?;
        match (&*self.state.lock(), &link.mail) {
            (State::Connected { .. }, Some(mail)) => match mail.write_with(len, put) {
                Ok(Some(0)) => Some(-EAGAIN),
                Ok(Some(n)) => Some(n as i64),
                Ok(None) => Some(-EPIPE),
                Err(_) => None,
            },
            (State::Pipe { end }, _) => match end.write_armed_with(len, &link.write, put) {
                Err(pipe::PipeError::Fault) => None,
                r => Some(pipe_result(r).map_or_else(|e| e, |n| n as i64)),
            },
            _ => Some(-ENOTCONN),
        }
    }

    /// [`ring3::Op::Write`]: запись; вошло не всё — с подпиской на место.
    /// `more` — короткое начало подождёт следующей записи.
    pub fn write_armed(&self, data: &[u8], more: bool) -> i64 {
        let Some(link) = &self.link else {
            return -ENOTCONN;
        };
        match (&*self.state.lock(), &link.mail) {
            (State::Connected { .. }, Some(mail)) => match mail.write(data, more) {
                Some(0) => -EAGAIN,
                Some(n) => n as i64,
                None => -EPIPE,
            },
            (State::Pipe { end }, _) => {
                pipe_result(end.write_armed(data, &link.write)).map_or_else(|e| e, |n| n as i64)
            }
            _ => -ENOTCONN,
        }
    }

    /// Есть ли место для записи; нет — с подпиской на него.
    pub fn room_armed(&self) -> bool {
        let Some(link) = &self.link else {
            return true;
        };
        match (&*self.state.lock(), &link.mail) {
            (State::Connected { .. }, Some(mail)) => mail.has_room(),
            (State::Pipe { end }, _) => {
                end.register(&link.write);
                let state = end.state();
                state.writable || state.hangup
            }
            _ => true,
        }
    }

    pub fn lease(&self, lease: ring3::Lease) {
        *self.lease.lock() = Some(lease);
    }

    /// Клиент входной точки, которого ведёт процесс.
    pub fn client(&self) -> Option<Arc<ring3::Client>> {
        self.lease.lock().as_ref().map(ring3::Lease::client)
    }

    /// Процесс читает или пишет: о клиенте этого сокета он помнит.
    pub fn client_moved(&self) {
        if let Some(lease) = self.lease.lock().as_ref() {
            lease.moved();
        }
    }

    /// Соединение клиента — назад ядру (вместо канала `None` — оно по TCP);
    /// сокет остаётся закрытым. Последнее — байты, которых процесс не прочёл.
    pub fn take_client(&self) -> Option<(ring3::Lease, Option<pipe::End>, Vec<u8>)> {
        let lease = self.lease.lock().take()?;
        let end = self.take_pipe();
        *self.state.lock() = State::Closed;
        let rest = self.mail().map_or_else(Vec::new, |m| m.close());
        Some((lease, end, rest))
    }

    pub fn with_pipe<R>(&self, f: impl FnOnce(&pipe::End) -> R) -> Option<R> {
        match *self.state.lock() {
            State::Pipe { ref end } => Some(f(end)),
            _ => None,
        }
    }

    /// Забирает канал: сокет остаётся закрытым.
    pub fn take_pipe(&self) -> Option<pipe::End> {
        let mut state = self.state.lock();
        match core::mem::replace(&mut *state, State::Closed) {
            State::Pipe { end } => Some(end),
            other => {
                *state = other;
                None
            }
        }
    }

    /// Соединение с программой стало долгим ответом ([`pipe::End::settle`]).
    pub fn settle_pipe(&self) {
        if let State::Pipe { end } = &*self.state.lock() {
            end.settle();
        }
    }

    /// Ушёл ли собеседник; нет — с подпиской на изменения.
    pub fn peer_gone(&self) -> bool {
        match (&*self.state.lock(), &self.link) {
            (State::Connected { .. }, _) => self.mail().is_none_or(|m| m.gone()),
            (State::Pipe { end }, link) => {
                if let Some(link) = link {
                    end.register(&link.read);
                }
                pipe::peer_gone_now(end)
            }
            _ => true,
        }
    }

    pub fn fifo(&self) -> Fifo {
        match self.fifo.load(Ordering::Relaxed) {
            f if f == Fifo::Read as u32 => Fifo::Read,
            f if f == Fifo::Write as u32 => Fifo::Write,
            _ => Fifo::None,
        }
    }

    /// Концы одного канала — этот сокет и `other`.
    pub fn one_pipe(&self, other: &Socket) -> bool {
        let id = self.with_pipe(pipe::End::pipe_id);
        id.is_some() && id == other.with_pipe(pipe::End::pipe_id)
    }

    /// Какие семейства адресов видит сокет.
    fn stack(&self) -> tcp::Stack {
        if self.family == AF_INET {
            tcp::Stack::V4
        } else if self.v6only.load(Ordering::Relaxed) {
            tcp::Stack::V6
        } else {
            tcp::Stack::Dual
        }
    }

    /// Отправка сокета ждёт пополнения скорости программы: waker сокета
    /// разбудят при пополнении.
    fn throttled(&self) -> bool {
        let meter = self.meter.lock().clone();
        meter
            .rate()
            .is_some_and(|r| r.exhausted(&Waker::from(self.proxy.clone())))
    }

    /// `send(n)` с учётом скорости: `n` — сколько можно отправить сейчас из
    /// `len` байт. Датаграмма (`whole`) не делится и считается с заголовками.
    fn metered(
        &self,
        meter: Meter,
        len: usize,
        whole: bool,
        send: impl FnOnce(usize) -> Result<usize, i64>,
    ) -> Result<usize, i64> {
        let Some(rate) = meter.rate() else {
            return send(len);
        };
        let extra = if whole { netbudget::DATAGRAM_OVERHEAD } else { 0 };
        if len + extra == 0 {
            return send(len);
        }
        let taken = rate.take(len + extra, whole, &Waker::from(self.proxy.clone()));
        if taken == 0 {
            return Err(-EAGAIN);
        }
        let r = send(taken - extra);
        let used = r.map_or(0, |n| n + extra);
        rate.give_back(taken.saturating_sub(used));
        r
    }

    /// Применяет TCP_NODELAY к соединению, если оно уже есть.
    fn apply_nodelay(&self) {
        if let State::Connected { handle } = *self.state.lock() {
            let on = self.nodelay.load(Ordering::Relaxed);
            tcp::with_socket(handle, |s| s.set_nagle_enabled(!on));
        }
    }

    /// Keep-alive и срок молчания собеседника для smoltcp: первая проба
    /// после `TCP_KEEPIDLE` простоя (дальше — с тем же шагом: у smoltcp он
    /// один), соединение рвётся, если собеседник молчит `idle + intvl * cnt`.
    fn keepalive_settings(
        &self,
    ) -> (
        Option<smoltcp::time::Duration>,
        Option<smoltcp::time::Duration>,
    ) {
        let on = match self.keepalive.load(Ordering::Relaxed) {
            KEEP_ON => true,
            KEEP_OFF => false,
            _ => self.remote.load(Ordering::Relaxed),
        };
        if !on {
            return (None, None);
        }
        let idle = u64::from(self.keep_idle_s.load(Ordering::Relaxed));
        let dead = idle
            + u64::from(self.keep_intvl_s.load(Ordering::Relaxed))
                * u64::from(self.keep_cnt.load(Ordering::Relaxed));
        (
            Some(smoltcp::time::Duration::from_secs(idle)),
            Some(smoltcp::time::Duration::from_secs(dead)),
        )
    }

    fn apply_keepalive(&self) {
        if let State::Connected { handle } = *self.state.lock() {
            let (keep, timeout) = self.keepalive_settings();
            tcp::with_socket(handle, |s| {
                s.set_keep_alive(keep);
                s.set_timeout(timeout);
            });
        }
    }

    /// Поколение состояния для EPOLLET (см. `poll.rs`).
    pub fn generation(&self) -> u64 {
        self.proxy.0.generation()
    }

    /// Локальный сокет с именем ([`State::Local`]).
    fn is_interfaces(&self) -> bool {
        matches!(*self.state.lock(), State::Interfaces { .. })
    }

    fn is_local(&self) -> bool {
        matches!(*self.state.lock(), State::Local)
    }

    pub fn is_dgram(&self) -> bool {
        matches!(*self.state.lock(), State::Udp { .. })
    }

    /// `own` — порт даёт программе её манифест: бронь или исходящее соединение
    /// другого поколения с этого порта ему не мешают, иначе прежний выпуск не
    /// дал бы запустить следующий. `program` — счёт сети программы: чужих ей
    /// портов она держит не больше [`BOUND_MOST`].
    pub fn bind(&self, port: u16, generation: u32, own: bool, program: u32) -> i64 {
        let mut state = self.state.lock();
        match &mut *state {
            State::Udp {
                handle,
                port: bound,
                ..
            } => {
                if *bound != 0 {
                    return -EINVAL;
                }
                let mut taken = UDP_BOUND.lock();
                let p = if port == 0 {
                    match ephemeral_port_where(|p| taken.contains(&p)) {
                        Ok(p) => p,
                        Err(e) => return e,
                    }
                } else if taken.contains(&port) {
                    return -EADDRINUSE;
                } else {
                    port
                };
                if with_udp(*handle, |s| s.bind(p)).is_err() {
                    return -EADDRINUSE;
                }
                taken.push(p);
                *bound = p;
                self.proxy.0.wake_all();
                0
            }
            State::Fresh => {
                let program = if own { 0 } else { program };
                if program != 0 && BOUND.lock().iter().filter(|b| b.2 == program).count() >= BOUND_MOST {
                    return -EADDRINUSE;
                }
                let port = if port == 0 {
                    match ephemeral_port() {
                        Ok(p) => p,
                        Err(e) => return e,
                    }
                } else if (tcp::pool_exists(port)
                    || bound(port, |g| g == generation || !own)
                    || !own && tcp::local_port_bound(port))
                    && !other_generation_instance(port, generation)
                {
                    return -EADDRINUSE;
                } else {
                    port
                };
                BOUND.lock().push((port, generation, program));
                *state = State::Bound { port, generation };
                0
            }
            _ => -EINVAL,
        }
    }

    pub fn listen(&self, backlog: u64, proc: &super::Process) -> i64 {
        let (budget, policy) = (&proc.heap, &proc.policy);
        let mut state = self.state.lock();
        let port = match *state {
            State::Bound { port, .. } => port,
            State::Listening { .. } => return 0,
            State::Fresh => {
                drop(state);
                let r = self.bind(0, policy.generation, false, proc.net.id);
                if r < 0 {
                    return r;
                }
                return self.listen(backlog, proc);
            }
            State::Udp { .. } => return -EOPNOTSUPP,
            _ => return -EINVAL,
        };
        // Порт экземпляра программы — за входной точкой ядра: программа
        // слушает 127.0.0.1. Порт терминатора TLS открыт снаружи напрямую.
        // Остальные порты программ закрыты снаружи. Какие порты программе
        // можно слушать, задаёт манифест (`apps.rs`).
        let mode = match policy.listen_mode(port) {
            Ok(mode) => mode,
            Err(()) => {
                if denials::count(&policy.name, denials::Kind::Port, None) {
                    log!(
                        "user",
                        "{}: listen on port {port} is not in the manifest: EACCES",
                        policy.name
                    );
                }
                return -EACCES;
            }
        };
        // Входная точка приходит к экземпляру без TCP (`net::pipe`): пул TCP
        // нужен только соединениям процессов этой машины — их мало.
        let tls = matches!(mode, crate::apps::ListenMode::Tls);
        let most = if tls {
            terminator_backlog(budget.limit())
        } else {
            local_backlog(budget.limit())
        };
        let mut count = match mode {
            crate::apps::ListenMode::Instance => instance_backlog(budget.limit()),
            _ => (backlog as usize).clamp(4, most),
        };
        // К локальному порту ходят только программы этой машины: очередь
        // растёт с их соединениями (`tcp::make_room`).
        let grows = matches!(mode, crate::apps::ListenMode::Local);
        // При отказе порт остаётся за сокетом (`Bound`): снять резерв раньше —
        // и другой процесс займёт порт между отказом и повтором `listen`.
        let mut heap = if grows {
            budget.charge(tcp::FIRST as u64 * CONN_HEAP)
        } else {
            budget.charge(count as u64 * CONN_HEAP)
        };
        if heap.is_none() && count > MAX_BACKLOG && !grows {
            count = MAX_BACKLOG;
            heap = budget.charge(count as u64 * CONN_HEAP);
        }
        let Some(heap) = heap else {
            return -ENOBUFS;
        };
        if let State::Bound { port, generation } = *state {
            unbind(port, generation);
        }
        *self.heap.lock() = Some(heap);
        let what = match mode {
            crate::apps::ListenMode::Instance => "behind the gateway",
            crate::apps::ListenMode::Tls => "TLS terminator, public",
            crate::apps::ListenMode::Local => "local only",
        };
        let listen = crate::apps::pool_listen(&mode);
        let instance = matches!(mode, crate::apps::ListenMode::Instance);
        if instance {
            pipe::listen(port, policy.generation, budget);
            proc.instance_port.store(port, Ordering::Relaxed);
        }
        // Пул на 127.0.0.1 у экземпляров разных поколений общий.
        if !tcp::pool_exists(port) {
            // К остальным портам приходят только соседи по машине, все с одного
            // адреса: доля на адрес отрезала бы часть очереди.
            let per_ip = if tls { count * 3 / 4 } else { count };
            let stack = self.stack();
            let start = (TX_START, budget.grown_tx());
            let growth = grows.then(|| tcp::Growth::new(count, CONN_HEAP, budget.clone()));
            let first = if grows { tcp::FIRST } else { count };
            tcp::init_program_pool(
                first, port, RX_BUFFER, TX_BUFFER, per_ip, listen, stack, start, growth,
            );
        }
        neighbours::listen(port, count, tls, crate::apps::local_clients(policy, port));
        // `listen` и `close` в цикле — из запаса строк программы, обе сразу.
        let said = proc.may_log(2);
        if said {
            let upto = if grows { "up to " } else { "" };
            log!("user", "listening on port {port} ({upto}{count} sockets, {what})");
        }
        *state = State::Listening {
            port,
            generation: policy.generation,
            instance,
            boxes: tls,
            said,
        };
        0
    }

    /// connect: TCP — начинает соединение (`EINPROGRESS`; результат —
    /// `connect_result`), UDP — задаёт адрес по умолчанию.
    /// Соединение не к этой машине занимает место в `net` до удаления сокета;
    /// мест нет — `EADDRNOTAVAIL`.
    pub fn connect(&self, to: Addr, budget: &Arc<HeapBudget>, net: &Arc<NetBudget>) -> i64 {
        // Правила, счёт и само соединение — об одном адресе: `127.0.0.2` и
        // `0.0.0.0` ведут на `127.0.0.1`.
        let dest = destination(to.0);
        if let Err(e) = reachable(self.stack(), dest) {
            net::links::refused(to.0, to.1);
            return e;
        }
        let mut state = self.state.lock();
        let local_port = match &mut *state {
            State::Udp { peer, .. } => {
                *peer = Some(to);
                drop(state);
                self.proxy.0.wake_all();
                return self.ensure_bound();
            }
            State::Connected { .. } if self.connecting.load(Ordering::Relaxed) => return -EALREADY,
            State::Connected { .. } => return -EISCONN,
            State::Fresh => None,
            State::Bound { port, generation } => Some((*port, *generation)),
            _ => return -EINVAL,
        };
        let remote = !tcp::is_local(dest);
        let Some(mut conn) = net.connect(dest, to.1, remote) else {
            return -EADDRNOTAVAIL;
        };
        // Закрытые сокеты ещё до CLOSE_TIMEOUT_US держат буферы в наборе
        // smoltcp, поэтому предел — свободная куча, а не число дескрипторов.
        let Some(heap) = budget.charge_conn(OUT_HEAP) else {
            return -ENOBUFS;
        };
        let Some(rx) = buffer(OUT_RX_BUFFER) else {
            return -ENOBUFS;
        };
        let port = match local_port {
            Some((p, _)) => p,
            None => match ephemeral_port() {
                Ok(p) => p,
                Err(e) => return e,
            },
        };
        let rx = stcp::SocketBuffer::new(rx);
        let mut socket = stcp::Socket::new(rx, stcp::SocketBuffer::new(Vec::new()));
        socket.set_unacked_timeout(Some(tcp::UNACKED));
        socket.set_tx_lazy(TX_BUFFER);
        socket.set_tx_start(TX_START, budget.grown_tx());
        socket.set_nagle_enabled(!self.nodelay.load(Ordering::Relaxed));
        // К своей же машине — без отложенного ACK: на петле он ничего не
        // экономит, а входная точка перед закрытием ждёт подтверждения всего
        // ответа (`TcpWriter::flush`) — терминатор TLS откладывал его на
        // 10 мс, и каждое соединение HTTPS закрывалось на 10 мс позже
        // (81 запрос/с против 1400 без TLS, EC2 2026-12-11).
        if remote {
            self.remote.store(true, Ordering::Relaxed);
            // Одно окно за круг до базы: с 32 КиБ и 20 мс — 1,6 МБ/с.
            if config::OUT_RX_GROW > OUT_RX_BUFFER {
                socket.set_rx_allowance(budget.grown());
                socket.set_rx_grow(config::OUT_RX_GROW);
                socket.set_rx_wide(config::OUT_RX_WIDE);
            }
            // И в другую сторону: за время пути уходит не больше буфера.
            if config::OUT_TX_GROW > TX_BUFFER {
                socket.set_tx_large_allowance(budget.grown_out());
                socket.set_tx_grow(config::OUT_TX_GROW);
                socket.set_tx_wide(config::OUT_TX_WIDE);
                socket.set_tx_bulk(config::OUT_TX_BULK);
                socket.set_tx_low(config::TX_LOW);
            }
        } else {
            socket.set_ack_delay(None);
        }
        let (keep, timeout) = self.keepalive_settings();
        socket.set_keep_alive(keep);
        socket.set_timeout(timeout);
        let peer = IpEndpoint::new(dest.into(), to.1);
        // На своём адресе порт входной точки слушает она, а не программа;
        // порт TLS — терминатор, и его места считаются с любого адреса.
        if !remote
            && (dest.is_loopback() || !crate::apps::is_gateway_port(to.1))
            && !net.sit(&mut conn, to.1, port)
        {
            return -EADDRNOTAVAIL;
        }
        let handle = crate::net::with(|n| {
            socket.connect(n.context(dest)?, peer, port).ok()?;
            if !remote {
                socket.set_syn_retry(tcp::LOCAL_SYN_RETRY);
            }
            let handle = n.sockets.add(socket);
            n.sockets.set_owner(handle, net.id);
            Some(handle)
        });
        let Some(handle) = handle else {
            return -ENETUNREACH;
        };
        conn.started();
        // Бронь `bind` снимается только теперь: после отказа выше сокет
        // остаётся привязанным, и порт — его.
        if let Some(p) = local_port {
            unbind(p.0, p.1);
        }
        *state = State::Connected { handle };
        *self.heap.lock() = Some(heap);
        if remote {
            *self.meter.lock() = Meter::Outbound(net.clone());
        }
        *self.conn.lock() = Some(conn);
        if to.1 == 53 && net::dns_servers().contains(&dest) {
            *self.dns.lock() = Some(alloc::boxed::Box::new(DnsTcp {
                server: dest,
                local_port: port,
                replies: wsos_manifest::dns::Stream::default(),
            }));
            self.is_dns.store(true, Ordering::Relaxed);
        }
        self.connecting.store(true, Ordering::Relaxed);
        -EINPROGRESS
    }

    /// Соединение терминатора TLS с входной точкой порта `port` каналом ядра
    /// (`net::pipe`, [`pipe::connect_terminator`]) вместо TCP через петлю.
    /// `None` — канал не годится (сокет уже не новый, входная точка порта
    /// каналы не принимает): тогда соединение идёт по TCP, как раньше.
    pub fn connect_gateway_pipe(&self, port: u16, budget: &Arc<HeapBudget>) -> Option<i64> {
        let mut state = self.state.lock();
        if !matches!(*state, State::Fresh) || !pipe::terminator_listening(port) {
            return None;
        }
        let Some(heap) = budget.charge_conn(pipe::TERMINATOR_HEAP) else {
            return Some(-ENOBUFS);
        };
        let Some(end) = pipe::connect_terminator(port, heap) else {
            return Some(-ECONNREFUSED);
        };
        *state = State::Pipe { end };
        Some(0)
    }

    /// Сокет smoltcp соединения (TCP после `connect`).
    fn tcp_handle(&self) -> Option<SocketHandle> {
        match *self.state.lock() {
            State::Connected { handle } => Some(handle),
            _ => None,
        }
    }

    /// Результат исходящего соединения: `None` — ещё устанавливается,
    /// `Some(0)` — установлено, `Some(-ECONNREFUSED)` — отказ или сброс,
    /// `Some(-ETIMEDOUT)` — собеседник не ответил за срок keep-alive,
    /// `Some(-ECONNRESET)` — установилось и сразу сброшено.
    /// Сообщается один раз (дальше — `Some(0)`).
    pub fn connect_result(&self) -> Option<i64> {
        if !self.connecting.load(Ordering::Relaxed) {
            return Some(0);
        }
        let handle = self.handle()?;
        let r = tcp::with_socket(handle, |s| match s.state() {
            TcpState::SynSent | TcpState::SynReceived => None,
            TcpState::Closed => Some(failure_of(s).unwrap_or(-ECONNREFUSED)),
            _ => Some(0),
        })?;
        self.connecting.store(false, Ordering::Relaxed);
        Some(r)
    }

    /// Ошибка неблокирующего connect, если соединение не установилось: как в
    /// Linux, первое чтение или запись после отказа возвращает ECONNREFUSED
    /// (и забирает его, как `SO_ERROR`), а не конец потока или EPIPE.
    fn take_connect_error(&self) -> Result<(), i64> {
        match self.connect_result() {
            Some(r) if r < 0 => Err(r),
            _ => Ok(()),
        }
    }

    /// `SO_ERROR`: ошибка соединения, один раз.
    fn take_error(&self) -> i64 {
        match self.connect_result() {
            Some(0) => {}
            r => return r.unwrap_or(0),
        }
        self.tcp_handle()
            .and_then(|h| tcp::with_socket(h, failure_of))
            .unwrap_or(0)
    }

    /// Результат записи в ящик в кодах Linux.
    fn boxed_sent(&self, r: Result<usize, Refused>) -> Result<usize, i64> {
        match r {
            Err(Refused::Closed) => self.boxed_end(Err(-EPIPE)),
            r => boxed_result(r),
        }
    }

    /// Ящик соединения закрыт: по сроку или сбросом — ошибка, иначе `other`.
    fn boxed_end(&self, other: Result<usize, i64>) -> Result<usize, i64> {
        match self.tcp_handle().and_then(|h| tcp::with_socket(h, failure_of)) {
            Some(e) => Err(e),
            None => other,
        }
    }

    /// UDP: привязка к эфемерному порту перед первой отправкой.
    fn ensure_bound(&self) -> i64 {
        let unbound = matches!(*self.state.lock(), State::Udp { port: 0, .. });
        if unbound { self.bind(0, 0, false, 0) } else { 0 }
    }

    /// Установленное соединение из очереди (или EAGAIN).
    /// Принятое соединение уходит из пула, пул получает новый сокет: на
    /// процесс записываются буферы ещё одного соединения. Сверх предела —
    /// `EAGAIN`, и сокет не сообщает о готовности ([`Self::can_accept`]),
    /// пока куча не освободится: иначе программа крутила бы `accept` (Bun так
    /// и делал на `ENOBUFS` — 2 млн вызовов в секунду). Соединения ждут в
    /// очереди; когда пул заполнен, новые получают отказ.
    pub fn accept(&self, budget: &Arc<HeapBudget>, net: &Arc<NetBudget>) -> Result<Socket, i64> {
        let (port, generation, boxes) = match *self.state.lock() {
            State::Listening {
                port,
                generation,
                boxes,
                ..
            } => (port, generation, boxes),
            State::Udp { .. } => return Err(-EOPNOTSUPP),
            _ => return Err(-EINVAL),
        };
        let local = pipe::has_queued(port, generation);
        let conn = accepted_heap(local);
        let room = self.room(conn);
        if !(local || tcp::has_ready(port, room)) || !self.can_accept(conn) {
            self.proxy.0.bump();
            return Err(-EAGAIN);
        }
        let heap = budget.charge_conn(conn).ok_or(-EAGAIN)?;
        if local {
            // Канал мог забрать другой поток, а куча взята под канал.
            let Some(end) = pipe::accept(port, generation) else {
                self.proxy.0.bump();
                return Err(-EAGAIN);
            };
            // Запись о куче — у канала: у туннеля она меньше ([`pipe::End::settle`]).
            end.keep(heap);
            let conn = Self::with_state(self.family, State::Pipe { end }, None);
            *conn.meter.lock() = Meter::Response(net.clone());
            return Ok(conn);
        }
        match tcp::take_queued(port, room) {
            Some((handle, from)) => {
                let conn = Self::with_state(self.family, State::Connected { handle }, Some(heap));
                conn.nodelay
                    .store(self.nodelay.load(Ordering::Relaxed), Ordering::Relaxed);
                conn.apply_nodelay();
                let neighbour = neighbours::accept(port, from);
                if conn.peer().is_some_and(|(_, ip)| !tcp::is_local(ip)) {
                    *conn.meter.lock() = Meter::Response(net.clone());
                } else if let Some(accepted) = neighbour {
                    *conn.conn.lock() = Some(netbudget::Conn::from_neighbour(accepted));
                }
                Ok(if boxes { conn.with_box() } else { conn })
            }
            None => Err(-EAGAIN),
        }
    }

    /// Хватит ли кучи принять соединение: буферы соединения на процесс и
    /// замена в пуле (запас ядра). Без записи о пуле (сокет не слушающий) — да.
    fn can_accept(&self, conn: u64) -> bool {
        let own = self.heap.lock().as_ref().is_none_or(|c| c.budget().fits_conn(conn));
        own && crate::memory::heap_allows(2 * conn)
    }

    /// На сколько ещё соединений по `conn` байт у слушающей программы есть куча.
    fn room(&self, conn: u64) -> usize {
        // Без записи о пуле предел один — куча ядра ([`Self::can_accept`]).
        const MANY: usize = 1 << 20;
        let heap = self.heap.lock();
        heap.as_ref().map_or(MANY, |c| c.budget().conns_left(conn))
    }

    /// Имя программы этой машины, которая начала принятое соединение с
    /// порта `port`; `None` — соединение не то или не от программы.
    pub fn accepted_from(&self, port: u16) -> Option<Arc<str>> {
        let conn = self.conn.lock();
        let a = conn.as_ref()?.accepted.as_ref()?;
        (a.from == port).then(|| a.name.clone())
    }

    fn handle(&self) -> Option<SocketHandle> {
        match *self.state.lock() {
            State::Connected { handle } => Some(handle),
            _ => None,
        }
    }

    pub fn recv(&self, out: &mut [u8], peek: bool) -> Result<usize, i64> {
        self.recv_from(out, peek).map(|(n, _)| n)
    }

    /// Чтение; у UDP — одна датаграмма (лишнее отбрасывается) и её отправитель.
    ///
    /// Данные, пришедшие после прочтения, — новый фронт для EPOLLET, даже если
    /// ждущих не было: сокет взводит сам просмотр ([`Socket::arm_ready`]).
    /// Тогда программе не нужно читать до EAGAIN: короткое чтение уже значит
    /// «всё прочитано» (ядро отдаёт за вызов всё, что есть), и терминатор TLS
    /// экономит вызов на каждое чтение. Конец потока, пришедший вместе с
    /// данными, короткое чтение не показало бы — о нём новый фронт
    /// ([`Socket::ended`]).
    pub fn recv_from(&self, out: &mut [u8], peek: bool) -> Result<(usize, Option<Addr>), i64> {
        let r = match self.recv_from_inner(out, peek) {
            Err(e) if e == -EAGAIN && self.read_closed.load(Ordering::Relaxed) => Ok((0, None)),
            r => r,
        };
        if r == Err(-EAGAIN) {
            self.burst.store(0, Ordering::Relaxed);
            self.proxy.0.bump();
        }
        r
    }

    /// Чтение, которое снимает с входа только отданное: `give` получает байты и
    /// отвечает, сколько из них ушло. Другое ядро их за это время не возьмёт
    /// ([`Self::recv_with`]), а на CPU 0 вызов не прерывается. У датаграммы
    /// остаток пропадает, как в Linux.
    pub fn recv_given(
        &self,
        out: &mut [u8],
        give: impl FnOnce(&[u8], Option<Addr>) -> Result<usize, i64>,
    ) -> Result<(usize, Option<Addr>), i64> {
        self.giving.store(true, Ordering::Relaxed);
        let r = self.recv_from(out, true).and_then(|(n, from)| {
            let given = give(&out[..n], from)?;
            if n == 0 && !self.is_dgram() {
                return Ok((0, from));
            }
            // Байты уже отданы: обрыв соединения этого не отменит.
            let _ = self.recv_from(&mut out[..given], false);
            Ok((given, from))
        });
        self.giving.store(false, Ordering::Relaxed);
        r
    }

    /// Чтение в память программы: `put` копирует туда прочитанное, и не
    /// вошедшее остаётся в потоке; датаграмма пропадает, как в Linux. `ready` —
    /// страницы программы на месте ([`AddressSpace::ready`]), копия не откажет:
    /// смотреть и снимать порознь незачем.
    pub fn recv_to(
        &self,
        out: &mut [u8],
        peek: bool,
        ready: bool,
        put: impl FnOnce(&[u8], Option<Addr>) -> Result<(), i64>,
    ) -> Result<usize, i64> {
        if ready || peek || self.is_dgram() {
            let (n, from) = self.recv_from(out, peek)?;
            return put(&out[..n], from).map(|()| n);
        }
        self.recv_given(out, |data, from| put(data, from).map(|()| data.len()))
            .map(|(n, _)| n)
    }

    fn recv_from_inner(&self, out: &mut [u8], peek: bool) -> Result<(usize, Option<Addr>), i64> {
        self.unwatched()?;
        if let State::Interfaces { ref mut reply, .. } = *self.state.lock() {
            if reply.is_empty() {
                return Err(-EAGAIN);
            }
            let n = reply.len().min(out.len());
            out[..n].copy_from_slice(&reply[..n]);
            if !peek {
                reply.clear();
            }
            return Ok((n, None));
        }
        let udp = match *self.state.lock() {
            State::Udp { handle, port, peer } => Some((handle, port, peer)),
            _ => None,
        };
        if let Some((h, local_port, peer)) = udp {
            return with_udp(h, |s| {
                self.skip_foreign(s, peer);
                if !s.can_recv() || self.burst.load(Ordering::Relaxed) >= UDP_BURST {
                    return Err(-EAGAIN);
                }
                if !peek {
                    self.burst.fetch_add(1, Ordering::Relaxed);
                }
                let (data, meta) = if peek {
                    s.peek().map(|(d, m)| (d, *m))
                } else {
                    s.recv()
                }
                .map_err(|_| -EAGAIN)?;
                let n = data.len().min(out.len());
                out[..n].copy_from_slice(&data[..n]);
                let from = IpAddr::from(meta.endpoint.addr);
                // Номер запроса DNS на проводе — ядра, программе — её собственный.
                let own =
                    crate::net::names::received(local_port, from, meta.endpoint.port, data, peek);
                if let Some((id, own)) = out[..n].first_chunk_mut::<2>().zip(own) {
                    *id = own.to_be_bytes();
                }
                Ok((n, Some((from, meta.endpoint.port))))
            });
        }
        self.take_connect_error()?;
        if let State::Pipe { ref end } = *self.state.lock() {
            return match end.read(out, peek) {
                Ok((n, last)) => {
                    self.ended(n, last && !peek);
                    Ok((n, None))
                }
                Err(pipe::PipeError::WouldBlock) => Err(-EAGAIN),
                Err(pipe::PipeError::Reset) => Err(-ECONNRESET),
                Err(pipe::PipeError::Closed) => Ok((0, None)),
                Err(pipe::PipeError::Fault) => Err(-EFAULT),
                Err(pipe::PipeError::NoMemory) => Err(-ENOBUFS),
            };
        }
        let handle = self.handle().ok_or(-ENOTCONN)?;
        if let Some(mail) = self.boxed.as_ref().filter(|_| !out.is_empty()) {
            if peek {
                return match mail.peek(out) {
                    Some(0) => Err(-EAGAIN),
                    Some(n) => Ok((n, None)),
                    None => self.boxed_end(Ok(0)).map(|n| (n, None)),
                };
            }
            let max = out.len();
            let r = mail.recv_with(max, |part, at| {
                out[at..at + part.len()].copy_from_slice(part);
                true
            });
            return self.received(r).map(|n| (n, None));
        }
        let mut last = false;
        let got = tcp::with_socket(handle, |s| {
            if out.is_empty() {
                Ok((0, None))
            } else if matches!(s.state(), TcpState::SynSent | TcpState::SynReceived) {
                // Соединение ещё устанавливается: данных пока нет, это не
                // конец потока (на быстром процессоре терминатор TLS читал
                // программу до SYN-ACK и принимал 0 за её закрытие).
                Err(-EAGAIN)
            } else if s.can_recv() {
                let r = if peek {
                    s.peek_slice(out)
                } else {
                    s.recv_slice(out)
                };
                last = !peek && !s.may_recv();
                r.map(|n| (n, None)).map_err(|_| -ENOTCONN)
            } else if !s.may_recv() {
                // Другая сторона закрыла свою — конец потока. Срок и сброс —
                // ошибка: иначе оборванный ответ сошёл бы за целый.
                failure_of(s).map_or(Ok((0, None)), Err)
            } else {
                Err(-EAGAIN)
            }
        });
        if let Ok((n, _)) = got {
            self.ended(n, last);
        }
        if let Ok((n, _)) = got
            && !peek
            && self.is_dns.load(Ordering::Relaxed)
        {
            self.dns_replies(&out[..n]);
        }
        got
    }

    /// Чтение из ящика в кодах Linux.
    fn received(&self, r: Received) -> Result<usize, i64> {
        match r {
            Received::Data(n, last) => {
                self.ended(n, last);
                Ok(n)
            }
            Received::End => self.boxed_end(Ok(0)),
            Received::Empty => Err(-EAGAIN),
            Received::Fault => Err(-EFAULT),
        }
    }

    /// Прочитаны последние `n` байт, дальше — конец потока: новый фронт.
    fn ended(&self, n: usize, last: bool) {
        if last && n > 0 {
            self.proxy.0.bump();
        }
    }

    /// Чтение потока без промежуточной копии (`user::fast`): `take(данные,
    /// смещение)` забирает их под блокировкой соединения. `-EFAULT` — память
    /// программы недоступна или эти байты уже отдаёт CPU 0
    /// ([`Self::recv_given`]): всё прочитанное осталось в соединении. Только
    /// [`Self::copies_directly`].
    pub fn recv_with(
        &self,
        max: usize,
        mut take: impl FnMut(&[u8], usize) -> bool,
    ) -> Result<usize, i64> {
        // `take` зовётся под блокировкой соединения, под ней же CPU 0 смотрит
        // и снимает: отметки до взгляда и после снятия довольно.
        let take = |data: &[u8], at: usize| !self.giving.load(Ordering::Relaxed) && take(data, at);
        let r = match self.recv_with_inner(max, take) {
            Err(e) if e == -EAGAIN && self.read_closed.load(Ordering::Relaxed) => Ok(0),
            r => r,
        };
        if r == Err(-EAGAIN) {
            self.proxy.0.bump();
        }
        r
    }

    fn recv_with_inner(
        &self,
        max: usize,
        take: impl FnMut(&[u8], usize) -> bool,
    ) -> Result<usize, i64> {
        self.unwatched()?;
        self.take_connect_error()?;
        if let State::Pipe { ref end } = *self.state.lock() {
            return match end.read_with(max, take) {
                Err(pipe::PipeError::Closed) => Ok(0),
                Ok((n, last)) => {
                    self.ended(n, last);
                    Ok(n)
                }
                Err(e) => pipe_result(Err(e)),
            };
        }
        let handle = self.handle().ok_or(-ENOTCONN)?;
        if let Some(mail) = self.boxed.as_ref().filter(|_| max > 0) {
            return self.received(mail.recv_with(max, take));
        }
        let mut last = false;
        let got = tcp::with_socket(handle, |s| {
            if max == 0 {
                Ok(0)
            } else if matches!(s.state(), TcpState::SynSent | TcpState::SynReceived) {
                Err(-EAGAIN)
            } else if s.can_recv() {
                let r = s.recv_with(max, take).map_err(|_| -ENOTCONN)?;
                last = !s.may_recv();
                r.ok_or(-EFAULT)
            } else if !s.may_recv() {
                failure_of(s).map_or(Ok(0), Err)
            } else {
                Err(-EAGAIN)
            }
        });
        if let Ok(n) = got {
            self.ended(n, last);
        }
        got
    }

    /// Запись в поток без буфера из кучи: `put(место, смещение)` даёт `len`
    /// байт ([`Self::write_size`]) под блокировкой соединения. `-EFAULT` —
    /// память программы недоступна, не отправлено ничего. Только
    /// [`Self::copies_directly`].
    pub fn send_with(
        &self,
        len: usize,
        put: impl FnMut(&mut [u8], usize) -> bool,
    ) -> Result<usize, i64> {
        self.unwatched()?;
        self.take_connect_error()?;
        let meter = self.meter.lock().clone();
        let r = self.metered(meter, len, false, |n| {
            if let State::Pipe { ref end } = *self.state.lock() {
                return pipe_result(end.write_with(n, put));
            }
            let handle = self.handle().ok_or(-ENOTCONN)?;
            if let Some(mail) = &self.boxed {
                return self.boxed_sent(mail.send_with(n, put));
            }
            tcp::with_socket(handle, |s| {
                if matches!(s.state(), TcpState::SynSent | TcpState::SynReceived) {
                    Err(-EAGAIN)
                } else if !s.may_send() {
                    Err(failure_of(s).unwrap_or(-EPIPE))
                } else if n == 0 {
                    Ok(0)
                } else if s.can_send() {
                    s.send_with(n, put).map_err(|_| -EPIPE)?.ok_or(-EFAULT)
                } else {
                    Err(-EAGAIN)
                }
            })
        });
        if r == Err(-EAGAIN) {
            self.proxy.0.bump();
        }
        r
    }

    /// Поток, который можно копировать прямо в память программы и из неё.
    /// TCP к DNS-серверу — нет: ядро проверяет содержимое, и программа не
    /// должна успеть его сменить.
    pub fn copies_directly(&self) -> bool {
        !self.is_dns.load(Ordering::Relaxed)
    }

    /// Прочитано с DNS-сервера по TCP: адреса из законченных ответов — в
    /// таблицу имён.
    fn dns_replies(&self, data: &[u8]) {
        let (server, local_port, replies) = {
            let mut dns = self.dns.lock();
            let Some(dns) = &mut *dns else { return };
            (dns.server, dns.local_port, dns.replies.feed(data))
        };
        for reply in replies {
            crate::net::names::observe(local_port, server, 53, &reply);
        }
    }

    /// Отправка DNS-серверу по TCP: целые сообщения, каждое — по тем же
    /// правилам, что датаграмма. Резолверы (musl, glibc, c-ares, Go) шлют
    /// длину и вопрос одним вызовом. Программе с `dns:*` можно любые куски.
    fn send_dns(&self, data: &[u8]) -> Result<usize, i64> {
        // Ещё не соединились, закрыто: вопрос не потрачен.
        self.send_stream(&[])?;
        let Some((server, local_port)) =
            self.dns.lock().as_ref().map(|d| (d.server, d.local_port))
        else {
            return Err(-ENOTCONN);
        };
        let proc = self.owner().ok_or(-EACCES)?;
        // Сервер мог смениться (DHCP), правило — исчезнуть.
        outbound(&proc, server, 53)?;
        let messages = wsos_manifest::dns::frames(data);
        match &messages {
            Some(all) => all
                .iter()
                .try_for_each(|m| dns_question(&proc, server, 53, m))?,
            // Не целые сообщения: без `dns:*` — отказ. Сам кусок проверять
            // нельзя: он бывает годным вопросом, если первые два байта —
            // длина, и тогда сервер прочтёт дальше уже непроверенное.
            None => dns_question(&proc, server, 53, &[])?,
        }
        // Проверенное не делится: остаток выглядел бы чужим сообщением.
        let meter = self.meter.lock().clone();
        let sent = self.metered(meter, data.len(), true, |_| {
            let handle = self.handle().ok_or(-ENOTCONN)?;
            if tcp::with_socket(handle, |s| s.reserve_tx(data.len())) < data.len() {
                return Err(-EAGAIN);
            }
            self.send_stream(data)
        })?;
        for message in messages.iter().flatten() {
            crate::net::names::asked(proc.pid, local_port, server, 53, message);
        }
        Ok(sent)
    }

    fn owner(&self) -> Option<Arc<super::Process>> {
        self.owner
            .lock()
            .as_ref()
            .and_then(alloc::sync::Weak::upgrade)
    }

    /// Выбрасывает из начала очереди датаграммы, которых сокет не видит:
    /// IPv6 у `AF_INET`, IPv4 с `IPV6_V6ONLY` и, после `connect`, не от `peer` (как в Linux —
    /// программа, подключившая сокет, отправителя уже не проверяет).
    fn skip_foreign(&self, s: &mut udp::Socket<'static>, peer: Option<Addr>) {
        let stack = self.stack();
        let visible = |from: IpAddr, port: u16| {
            let hidden = match stack {
                tcp::Stack::Dual => false,
                tcp::Stack::V4 => from.is_ipv6(),
                tcp::Stack::V6 => from.is_ipv4(),
            };
            if hidden {
                return false;
            }
            let Some((ip, p)) = peer else { return true };
            let ip = destination(ip).to_canonical();
            // Свой адрес: петля ядра может подставить другой из своих.
            port == p
                && (from.to_canonical() == ip || net::own::is_own(ip) && net::own::is_own(from))
        };
        while s
            .peek()
            .is_ok_and(|(_, m)| !visible(IpAddr::from(m.endpoint.addr), m.endpoint.port))
        {
            let _ = s.recv();
        }
    }

    pub fn send(&self, data: &[u8]) -> Result<usize, i64> {
        self.send_to(data, None)
    }

    /// Датаграмма `data` в канал `pipe2` — целиком или никак.
    pub fn send_whole(&self, data: &[u8]) -> Result<usize, i64> {
        let r = match *self.state.lock() {
            State::Pipe { ref end } => pipe_result(end.write_whole(data)),
            _ => Err(-EINVAL),
        };
        if r == Err(-EAGAIN) {
            self.proxy.0.bump();
        }
        r
    }

    /// Запись; у UDP — датаграмма на `to` или адрес из connect.
    pub fn send_to(&self, data: &[u8], to: Option<Addr>) -> Result<usize, i64> {
        let r = self.send_to_inner(data, to);
        if r == Err(-EAGAIN) {
            self.proxy.0.bump();
        }
        r
    }

    fn send_to_inner(&self, data: &[u8], to: Option<Addr>) -> Result<usize, i64> {
        self.unwatched()?;
        let asked = match *self.state.lock() {
            State::Interfaces { ref mut reply, ref mut links } => {
                Some(super::ifaddrs::reply(data, links).map(|r| *reply = r))
            }
            _ => None,
        };
        if let Some(answered) = asked {
            answered.ok_or(-EOPNOTSUPP)?;
            // Ответа ждут и в epoll: netlink-proto (Rust) читает только так.
            self.proxy.0.wake_all();
            return Ok(data.len());
        }
        let udp = match *self.state.lock() {
            State::Udp { handle, peer, .. } => Some((handle, peer)),
            _ => None,
        };
        if let Some((h, peer)) = udp {
            let (ip, port) = to.or(peer).ok_or(-EDESTADDRREQ)?;
            let owner = self.owner();
            if let Some(proc) = &owner
                && let Err(e) =
                    outbound(proc, ip, port).and_then(|()| dns_question(proc, ip, port, data))
            {
                return self.no_such_name(h, (ip, port), data, e);
            }
            if data.len() > UDP_BUFFER / 2 {
                return Err(-EMSGSIZE);
            }
            let r = self.ensure_bound();
            if r < 0 {
                return Err(r);
            }
            let dest = destination(ip);
            reachable(self.stack(), dest)?;
            // Иначе программа считала бы датаграмму отправленной, а она
            // пропала бы в стеке: QUIC и DNS по этой ошибке берут короче.
            if data.len() > net::with(|n| n.udp_most(dest)) {
                return Err(-EMSGSIZE);
            }
            let to = IpEndpoint::new(dest.into(), port);
            let meter = match &owner {
                Some(proc) if !tcp::is_local(dest) => Meter::Outbound(proc.net.clone()),
                _ => Meter::Free,
            };
            // О готовности к записи сокет сообщает по последнему адресу.
            let last = core::mem::replace(&mut *self.meter.lock(), meter.clone());
            if let Meter::Outbound(now) = &meter
                && !matches!(&last, Meter::Outbound(b) if Arc::ptr_eq(b, now))
            {
                net::with(|n| n.sockets.set_owner(h, now.id));
            }
            let local_port = with_udp(h, |s| s.endpoint().port);
            let program = owner.as_ref().map_or((0, ""), |p| (p.pid, p.name.as_str()));
            let id = crate::net::names::sending(program, local_port, dest, port, data);
            let sent = self.metered(meter, data.len(), true, |_| {
                with_udp(h, |s| {
                    let place = s.send(data.len(), to).map_err(|e| match e {
                        udp::SendError::BufferFull => -EAGAIN,
                        _ => -ENETUNREACH,
                    })?;
                    place.copy_from_slice(data);
                    if let Some((at, id)) = place.first_chunk_mut::<2>().zip(id) {
                        *at = id.to_be_bytes();
                    }
                    Ok(data.len())
                })
            });
            if sent.is_err()
                && let Some(id) = id
            {
                crate::net::names::forget(local_port, id);
            }
            return sent;
        }
        self.take_connect_error()?;
        if self.is_dns.load(Ordering::Relaxed) {
            return self.send_dns(data);
        }
        let meter = self.meter.lock().clone();
        self.metered(meter, data.len(), false, |n| self.send_stream(&data[..n]))
    }

    /// Вопрос DNS-серверу машины, который задавать нельзя: наружу он не идёт,
    /// а программа сразу читает «такого имени нет». Одной ошибки `e` мало:
    /// резолвер musl её не замечает и ждёт ответа секундами — со всеми
    /// запросами, где он нужен.
    fn no_such_name(
        &self,
        handle: SocketHandle,
        (ip, port): Addr,
        data: &[u8],
        e: i64,
    ) -> Result<usize, i64> {
        let server = destination(ip);
        if e != -EACCES || port != 53 || !net::dns_servers().contains(&server) {
            return Err(e);
        }
        let reply = wsos_manifest::dns::no_such_name(data).ok_or(e)?;
        let r = self.ensure_bound();
        if r < 0 {
            return Err(r);
        }
        with_udp(handle, |s| s.deliver(&reply, IpEndpoint::new(server.into(), port)));
        Ok(data.len())
    }

    fn send_stream(&self, data: &[u8]) -> Result<usize, i64> {
        if let State::Pipe { ref end } = *self.state.lock() {
            return pipe_result(end.write(data));
        }
        let handle = self.handle().ok_or(-ENOTCONN)?;
        if let Some(mail) = &self.boxed {
            return self.boxed_sent(mail.send_with(data.len(), |part, at| {
                part.copy_from_slice(&data[at..at + part.len()]);
                true
            }));
        }
        tcp::with_socket(handle, |s| {
            if matches!(s.state(), TcpState::SynSent | TcpState::SynReceived) {
                Err(-EAGAIN)
            } else if !s.may_send() {
                Err(failure_of(s).unwrap_or(-EPIPE))
            } else if data.is_empty() {
                Ok(0)
            } else if s.can_send() {
                s.send_slice(data).map_err(|_| -EPIPE)
            } else {
                Err(-EAGAIN)
            }
        })
    }

    /// Запись не больше `max` байт, которые даёт `fill(буфер, уже_записано)`
    /// (sendfile). У TCP `fill` пишет прямо в буфер отправки smoltcp; у UDP —
    /// одна датаграмма через копию.
    pub fn send_from(
        &self,
        max: usize,
        fill: impl FnMut(&mut [u8], usize) -> Result<usize, i64>,
    ) -> Result<usize, i64> {
        if max == 0 {
            return Ok(0);
        }
        // У датаграмм скорость считает `send_to`.
        let meter = match *self.state.lock() {
            State::Udp { .. } => Meter::Free,
            _ if self.is_dns.load(Ordering::Relaxed) => Meter::Free,
            _ => self.meter.lock().clone(),
        };
        let r = self.metered(meter, max, false, |max| self.send_from_inner(max, fill));
        if r == Err(-EAGAIN) {
            self.proxy.0.bump();
        }
        r
    }

    fn send_from_inner(
        &self,
        max: usize,
        mut fill: impl FnMut(&mut [u8], usize) -> Result<usize, i64>,
    ) -> Result<usize, i64> {
        self.unwatched()?;
        // UDP — через `send_to`, который сам берёт `state`: под локом ниже
        // это был бы повторный захват своего же лока — паника ядра на
        // `sendfile` в UDP-сокет (LockBud, 13 декабря 2026).
        // TCP к DNS-серверу — тоже: там проверяется содержимое.
        if matches!(*self.state.lock(), State::Udp { .. }) || self.is_dns.load(Ordering::Relaxed) {
            let mut buf = buffer(max.min(UDP_BUFFER / 2)).ok_or(-ENOBUFS)?;
            let n = fill(&mut buf, 0)?;
            return self.send_to(&buf[..n], None);
        }
        let handle = match *self.state.lock() {
            State::Connected { handle } => handle,
            State::Pipe { ref end } => {
                // Через копию: место в очереди соединения не непрерывно.
                let st = end.state();
                return if st.reset {
                    Err(-ECONNRESET)
                } else if st.hangup || st.shut {
                    Err(-EPIPE)
                } else {
                    match end.room_for(max).min(max) {
                        0 => Err(-EAGAIN),
                        room => {
                            let mut buf = buffer(room).ok_or(-ENOBUFS)?;
                            let n = fill(&mut buf, 0)?;
                            pipe_result(end.write(&buf[..n]))
                        }
                    }
                };
            }
            _ => return Err(-ENOTCONN),
        };
        self.take_connect_error()?;
        if self.mail().is_some_and(|m| m.is_stuck()) {
            return Err(-EAGAIN);
        }
        self.with_tcp(handle, |s| {
            if matches!(s.state(), TcpState::SynSent | TcpState::SynReceived) {
                return Err(-EAGAIN);
            }
            if !s.may_send() {
                return Err(failure_of(s).unwrap_or(-EPIPE));
            }
            if !s.can_send() {
                return Err(-EAGAIN);
            }
            // Свободное место кольцевого буфера может быть в двух частях.
            let mut done = 0;
            for _ in 0..2 {
                if done == max || !s.can_send() {
                    break;
                }
                let r = s.send(|buf| {
                    let n = buf.len().min(max - done);
                    match fill(&mut buf[..n], done) {
                        Ok(k) => (k, Ok(k)),
                        Err(e) => (0, Err(e)),
                    }
                });
                match r {
                    Ok(Ok(0)) => break,
                    Ok(Ok(k)) => done += k,
                    Ok(Err(e)) if done == 0 => return Err(e),
                    Ok(Err(_)) => break,
                    Err(_) => return Err(-EPIPE),
                }
            }
            Ok(done)
        })
    }

    /// Байт, готовых к чтению (FIONREAD).
    /// Буфер под чтение не больше `len` байт: сколько уже пришло, но не меньше
    /// байта (пустой буфер — это чтение нуля байт, а не конец потока). Программы
    /// читают буферами в десятки КиБ, а приходит обычно сотня байт: буфер ядра
    /// полной длины обнулялся на каждый вызов (5% CPU 0 под нагрузкой).
    /// Соединение с входной точкой (`net::pipe`), а не TCP или UDP.
    pub fn is_pipe(&self) -> bool {
        matches!(*self.state.lock(), State::Pipe { .. })
    }

    /// Соединение через ящик: сеть о прочитанном и записанном он извещает сам.
    pub fn is_boxed(&self) -> bool {
        self.boxed.is_some()
    }

    /// Установленное соединение TCP (`user::fast`: чтение и запись — на
    /// ядре потока).
    pub fn is_tcp(&self) -> bool {
        matches!(*self.state.lock(), State::Connected { .. })
    }

    /// Сколько байт записи стоит копировать из программы: не больше места
    /// в буфере отправки TCP или в канале (лишнее всё равно не запишется,
    /// а копия и обнуление до 1 МиБ на вызов были 37% CPU 0 при скачивании
    /// по HTTPS). Датаграмма — целиком. Не меньше байта: полный буфер
    /// отвечает EAGAIN.
    pub fn write_size(&self, len: u64) -> usize {
        let wanted = len as usize;
        let len = wanted.min(1 << 20);
        if len <= NO_ASK {
            return len;
        }
        let room = match *self.state.lock() {
            State::Connected { handle } => {
                // С запасом на рост: обрезанная по старому буферу запись не
                // показала бы, что ответ в него не поместился.
                self.with_tcp(handle, |s| {
                    // Полную длину знает только этот вызов: сама запись идёт
                    // кусками, и по ним широкий буфер не попросить.
                    if s.may_send() && wanted >= 2 * config::OUT_TX_GROW {
                        s.reserve_tx(wanted);
                    }
                    s.send_room()
                })
            }
            State::Pipe { ref end } => end.room_for(len),
            _ => return len,
        };
        len.min(room.max(1))
    }

    pub fn read_size(&self, len: u64) -> usize {
        let len = (len as usize).min(1 << 20);
        if len <= NO_ASK || len <= READ_NO_ASK && self.is_tcp() {
            return len;
        }
        len.min(self.pending().max(1))
    }

    pub fn pending(&self) -> usize {
        match *self.state.lock() {
            State::Connected { handle } => match &self.boxed {
                Some(mail) => mail.pending(),
                None => tcp::with_socket(handle, |s| s.recv_queue()),
            },
            State::Pipe { ref end } => end.pending(),
            State::Udp { handle, peer, .. } => with_udp(handle, |s| {
                self.skip_foreign(s, peer);
                s.peek().map_or(0, |(d, _)| d.len())
            }),
            State::Interfaces { ref reply, .. } => reply.len(),
            _ => 0,
        }
    }

    /// shutdown: SHUT_WR (1) и SHUT_RDWR (2) шлют FIN; SHUT_RD (0) и
    /// SHUT_RDWR будят ждущих чтения концом потока — так MariaDB при остановке
    /// отпускает потоки простаивающих соединений.
    pub fn shutdown(&self, how: u64) -> i64 {
        if how as u32 > 2 {
            return -EINVAL;
        }
        let pipe = match *self.state.lock() {
            State::Pipe { ref end } => {
                if how as u32 >= 1 {
                    end.shutdown_write();
                }
                if how as u32 != 1 && self.family == AF_UNIX {
                    end.shutdown_read();
                }
                true
            }
            _ => false,
        };
        if !pipe {
            let Some(handle) = self.handle() else {
                return -ENOTCONN;
            };
            if how as u32 >= 1 {
                match &self.boxed {
                    Some(mail) => mail.shutdown_write(),
                    None => tcp::with_socket(handle, |s| s.close()),
                }
            }
        }
        if how as u32 != 1 {
            self.read_closed.store(true, Ordering::Relaxed);
        }
        // Готовность сменил свой же вызов: будить больше некому.
        self.proxy.0.wake_all();
        0
    }

    /// Порт и адрес этой стороны.
    pub fn local(&self) -> (u16, IpAddr) {
        match *self.state.lock() {
            State::Bound { port, .. } | State::Listening { port, .. } => (port, UNSPECIFIED),
            // Подключённый UDP-сокет: адрес, с которого уйдут датаграммы (glibc
            // getaddrinfo так выбирает адрес источника и для AF_INET6 ждёт
            // ::ffff:a.b.c.d, а не ::).
            State::Udp {
                port,
                peer: Some((ip, _)),
                ..
            } => (
                port,
                net::source_for(destination(ip)).unwrap_or(UNSPECIFIED),
            ),
            State::Udp { port, .. } => (port, UNSPECIFIED),
            State::Pipe { ref end } => (end.port, net::LOOPBACK.address().into()),
            State::Connected { handle } => tcp::with_socket(handle, |s| match s.local_endpoint() {
                Some(e) => (e.port, e.addr.into()),
                None => (0, UNSPECIFIED),
            }),
            _ => (0, UNSPECIFIED),
        }
    }

    /// Порт и адрес другой стороны.
    pub fn peer(&self) -> Option<(u16, IpAddr)> {
        match *self.state.lock() {
            State::Udp { peer, .. } => return peer.map(|(ip, port)| (port, ip)),
            State::Pipe { ref end } => {
                return Some((end.peer_port, net::LOOPBACK.address().into()));
            }
            _ => {}
        }
        let handle = self.handle()?;
        // Как в Linux: пока соединение устанавливается, getpeername — ENOTCONN
        // (mio и std по нему узнают, что неблокирующий connect завершён).
        tcp::with_socket(handle, |s| match s.state() {
            TcpState::SynSent | TcpState::SynReceived => None,
            _ => s.remote_endpoint().map(|e| (e.port, e.addr.into())),
        })
    }

    /// Готовность (маска EPOLL*). Скорость программы исчерпана — на запись
    /// не готов до пополнения.
    pub fn readiness(&self) -> u32 {
        self.look(false).1
    }

    /// Взводит сокет и смотрит на него: следующее изменение сменит поколение.
    /// Ответ — поколение и готовность.
    pub fn arm_ready(&self) -> (u64, u32) {
        self.look(true)
    }

    fn look(&self, arm: bool) -> (u64, u32) {
        let (generation, r) = self.transport_readiness(arm);
        (generation, self.limited(r))
    }

    fn limited(&self, mut r: u32) -> u32 {
        if self.read_closed.load(Ordering::Relaxed) {
            r |= EPOLLIN | EPOLLRDHUP;
        }
        if r & EPOLLOUT != 0 && r & (EPOLLERR | EPOLLHUP) == 0 && self.throttled() {
            r & !EPOLLOUT
        } else {
            r
        }
    }

    /// Поколение прочитано до взвода, а готовность — после. Наоборот нельзя:
    /// изменение на другом ядре между ними израсходовало бы взвод, а поколение
    /// запомнилось бы уже новое — сокет считался бы взведённым, и о следующем
    /// изменении никто бы не узнал. Так лишним бывает только просмотр. У TCP
    /// взвод и поколение — под одной блокировкой сети: её почти всё время
    /// держит опрос на CPU 0.
    fn transport_readiness(&self, arm: bool) -> (u64, u32) {
        let mut generation = self.generation();
        let tcp = matches!(*self.state.lock(), State::Connected { .. });
        if arm && !tcp {
            arm_delay();
            self.arm();
            arm_delay();
        }
        let r = match *self.state.lock() {
            State::Listening { port, generation, .. } => {
                let piped = pipe::has_queued(port, generation);
                let conn = accepted_heap(piped);
                if (piped || tcp::has_ready(port, self.room(conn)))
                    && self.can_accept(conn)
                {
                    EPOLLIN
                } else {
                    0
                }
            }
            State::Connected { handle } => match &self.boxed {
                Some(mail) => match mail.glance() {
                    Some(true) => EPOLLIN | EPOLLOUT,
                    Some(false) => EPOLLOUT,
                    None => mail.inspect(|s, unread, room| {
                        generation = self.generation();
                        self.tcp_readiness(s, unread, room)
                    }),
                },
                None => tcp::with_socket(handle, |s| {
                    if arm {
                        self.arm_tcp(s);
                        generation = self.generation();
                    }
                    let room = s.can_send();
                    self.tcp_readiness(s, false, room)
                }),
            },
            State::Pipe { ref end } => {
                let st = end.state();
                let mut r = 0;
                if st.readable {
                    r |= EPOLLIN;
                }
                if st.peer_done {
                    r |= EPOLLIN | EPOLLRDHUP;
                }
                if st.writable {
                    r |= EPOLLOUT;
                }
                if st.hangup {
                    r |= EPOLLHUP | EPOLLIN;
                }
                // Как у TCP выше.
                if matches!(self.fifo(), Fifo::None) && (st.hangup || st.shut) {
                    r |= EPOLLOUT;
                    if st.peer_done && (!st.readable || self.family == AF_UNIX) {
                        r |= EPOLLHUP;
                    }
                }
                // Канал `pipe2`: у каждого конца своя сторона, а закрытый
                // пишущий конец — только HUP, если читать больше нечего.
                match self.fifo() {
                    Fifo::None => {
                        if st.torn {
                            r |= EPOLLERR;
                        }
                    }
                    Fifo::Read => {
                        if r & EPOLLRDHUP != 0 {
                            r |= EPOLLHUP;
                        }
                        r &= EPOLLHUP | EPOLLERR;
                        if st.readable {
                            r |= EPOLLIN;
                        }
                    }
                    Fifo::Write => {
                        if st.hangup {
                            // Запись сразу ответит EPIPE: это и OUT.
                            r |= EPOLLERR | EPOLLOUT;
                        }
                        r &= EPOLLOUT | EPOLLERR;
                    }
                }
                if st.reset {
                    r |= EPOLLERR;
                }
                r
            }
            State::Udp { handle, peer, .. } => with_udp(handle, |s| {
                self.skip_foreign(s, peer);
                self.burst.store(0, Ordering::Relaxed);
                let mut r = 0;
                if s.can_recv() {
                    r |= EPOLLIN;
                }
                if s.can_send() {
                    r |= EPOLLOUT;
                }
                r
            }),
            State::Interfaces { ref reply, .. } if reply.is_empty() => EPOLLOUT,
            State::Interfaces { .. } => EPOLLIN | EPOLLOUT,
            State::Closed => EPOLLHUP | EPOLLERR,
            _ => EPOLLOUT | EPOLLHUP,
        };
        (generation, r)
    }

    /// Готовность соединения TCP. `unread` — прочитанное опросом ждёт в
    /// ящике, `room` — есть место для записи.
    fn tcp_readiness(&self, s: &stcp::Socket<'_>, unread: bool, room: bool) -> u32 {
        let connecting = self.connecting.load(Ordering::Relaxed);
        let state = s.state();
        if matches!(state, TcpState::SynSent | TcpState::SynReceived) {
            return 0;
        }
        // Установилось: результат connect — успех, даже если программа не
        // спросила SO_ERROR (Bun не спрашивает). Иначе закрытие много позже
        // (срок keep-alive, RESILIENCE Т1) читалось бы как отказ соединения —
        // ECONNREFUSED.
        if connecting && state != TcpState::Closed {
            self.connecting.store(false, Ordering::Relaxed);
        }
        let may_recv = unread || s.may_recv();
        let mut r = 0;
        if unread || s.can_recv() {
            r |= EPOLLIN;
        }
        if !may_recv {
            r |= EPOLLIN | EPOLLRDHUP;
        }
        if s.may_send() && room {
            r |= EPOLLOUT;
        }
        // Как в Linux: наша сторона закрыта — запись не ждёт, а сразу отвечает
        // EPIPE, это OUT; закрыты обе — ещё и HUP. Без OUT сервер, который
        // ждёт только записи (`php -S`), сокет не закроет никогда.
        if !s.may_send() {
            r |= EPOLLOUT;
            if !may_recv {
                r |= EPOLLHUP;
            }
        }
        if state == TcpState::Closed {
            // RDHUP и тогда, когда принятое до сброса ещё не прочитано.
            r |= EPOLLHUP | EPOLLIN | EPOLLRDHUP;
            if connecting || s.expired() || s.was_reset() {
                r |= EPOLLERR; // соединение не установилось или оборвалось
            }
        }
        r
    }

    /// Очередь потоков в `accept`.
    pub fn queue(&self) -> &Queue {
        &self.proxy.1
    }

    /// Ставит `waker` в список ждущих уже взведённого сокета. Ответ —
    /// поколение: если оно сменилось, нужен [`Socket::register`].
    pub fn join(&self, waker: &Waker) -> u64 {
        self.proxy.0.register_at(waker)
    }

    /// Регистрирует `waker` до изменения готовности сокета.
    /// Ответ — поколение при подписке.
    pub fn register(&self, waker: &Waker) -> u64 {
        let generation = self.proxy.0.register_at(waker);
        self.arm();
        generation
    }

    fn arm_tcp(&self, s: &mut smoltcp::socket::tcp::Socket) {
        let proxy = Waker::from(self.proxy.clone());
        s.register_recv_waker(&proxy);
        s.register_send_waker(&proxy);
    }

    /// Следующее изменение готовности сменит поколение.
    pub fn arm(&self) {
        let proxy = Waker::from(self.proxy.clone());
        match *self.state.lock() {
            State::Listening { port, generation, .. } => {
                tcp::register_acceptor(port, &proxy);
                pipe::register_acceptor(port, generation, &proxy);
                let piped = pipe::has_queued(port, generation);
                let conn = accepted_heap(piped);
                // Соединение ждёт кучи — или места, обещанного не ему.
                if (piped || tcp::has_queued(port))
                    && !(self.can_accept(conn) && (piped || tcp::has_ready(port, self.room(conn))))
                {
                    super::budget::RELEASED.register(&proxy);
                }
            }
            State::Connected { handle } => match &self.boxed {
                Some(mail) => mail.inspect(|_, _, _| ()),
                None => tcp::with_socket(handle, |s| self.arm_tcp(s)),
            },
            State::Pipe { ref end } => end.register(&proxy),
            State::Udp { handle, .. } => with_udp(handle, |s| {
                s.register_recv_waker(&proxy);
                s.register_send_waker(&proxy);
            }),
            _ => {}
        }
    }
}

const EOPNOTSUPP: i64 = 95;

impl Drop for Socket {
    fn drop(&mut self) {
        if let Some((lease, end, _)) = self.take_client() {
            // Канал закрывается раньше, чем освободится место обработчика.
            drop(end);
            drop(lease);
            return;
        }
        // Записанное — в сокет до его FIN, а ящик больше не трогает сокет.
        if let Some(mail) = self.boxed.take() {
            mail.close();
        }
        match core::mem::replace(&mut *self.state.lock(), State::Closed) {
            State::Bound { port, generation } => unbind(port, generation),
            State::Listening {
                port,
                generation,
                instance,
                said,
                ..
            } => {
                if instance {
                    pipe::unlisten(port, generation);
                }
                let proxy = Waker::from(self.proxy.clone());
                tcp::forget_acceptor(port, &proxy);
                super::budget::RELEASED.forget(&proxy);
                // Пул — когда порт не слушает больше ни одно поколение.
                if !instance || !pipe::listening(port) {
                    tcp::remove_pool(port, self.heap.lock().take(), CONN_HEAP);
                }
                if said {
                    log!("user", "port {port} closed");
                }
            }
            State::Connected { handle } if self.linger_zero.load(Ordering::Relaxed) => {
                let held = (self.conn.lock().take(), self.heap.lock().take());
                executor::spawn(close_reset(handle, held))
            }
            State::Connected { handle } => {
                let held = (self.conn.lock().take(), self.heap.lock().take());
                let remote = self.remote.load(Ordering::Relaxed);
                executor::spawn(close_gracefully(handle, held, remote))
            }
            State::Udp { handle, port, .. } => {
                if port != 0 {
                    UDP_BOUND.lock().retain(|&p| p != port);
                }
                net::with(|n| {
                    n.sockets.remove(handle);
                });
            }
            State::Pipe { end } => {
                if self.linger_zero.load(Ordering::Relaxed) {
                    end.reset();
                }
                drop(end)
            }
            State::Fresh | State::Interfaces { .. } | State::Local | State::Closed => {}
        }
    }
}

/// Чем кончилось оборванное соединение, один раз, как в Linux: срок
/// keep-alive — `ETIMEDOUT`, сброс до конца потока — `ECONNRESET`.
fn failure_of(s: &mut stcp::Socket<'_>) -> Option<i64> {
    if s.take_expired() {
        return Some(-ETIMEDOUT);
    }
    s.take_reset().then_some(-ECONNRESET)
}

/// Ответ [`Socket::read_armed`]: байты и отметки «есть ещё» и «конец».
fn marks(n: usize, more: bool, end: bool) -> i64 {
    let marks = if more { ring3::MORE } else { 0 } | if end { ring3::END } else { 0 };
    n as i64 | marks
}

/// Он же для канала.
fn armed(r: Result<(usize, bool, bool), pipe::PipeError>) -> i64 {
    match r {
        Ok((n, more, end)) => marks(n, more, end),
        Err(pipe::PipeError::WouldBlock) => -EAGAIN,
        Err(pipe::PipeError::Reset) => -ECONNRESET,
        Err(pipe::PipeError::Closed) => marks(0, false, true),
        Err(pipe::PipeError::Fault) => -EFAULT,
        Err(pipe::PipeError::NoMemory) => -ENOBUFS,
    }
}

/// Результат записи в соединение входной точки в кодах Linux.
fn pipe_result(r: Result<usize, pipe::PipeError>) -> Result<usize, i64> {
    match r {
        Ok(n) => Ok(n),
        Err(pipe::PipeError::WouldBlock) => Err(-EAGAIN),
        Err(pipe::PipeError::Closed) => Err(-EPIPE),
        Err(pipe::PipeError::Reset) => Err(-ECONNRESET),
        Err(pipe::PipeError::Fault) => Err(-EFAULT),
        Err(pipe::PipeError::NoMemory) => Err(-ENOBUFS),
    }
}

/// Результат записи в ящик в кодах Linux.
fn boxed_result(r: Result<usize, Refused>) -> Result<usize, i64> {
    r.map_err(|e| match e {
        Refused::Full => -EAGAIN,
        Refused::Closed => -EPIPE,
        Refused::Fault => -EFAULT,
    })
}

/// Что закрытое соединение занимает до удаления сокета из сети: место в счёте
/// соединений и кучу. В этом порядке и освобождается: возврат кучи будит
/// слушающие сокеты ([`super::budget::RELEASED`]), место к тому времени
/// свободно.
type Held = (Option<netbudget::Conn>, Option<Charge>);

/// Сокетов в очереди порта для соседей у программы с кучей ядра `heap` байт:
/// портов у неё бывает много (очередь сообщений), и каждому — 1/16.
fn local_backlog(heap: u64) -> usize {
    ((heap / 16 / CONN_HEAP) as usize).clamp(MAX_BACKLOG, LOCAL_BACKLOG)
}

/// Сокетов в очереди порта у терминатора с кучей ядра `heap` байт.
fn terminator_backlog(heap: u64) -> usize {
    ((heap / 4 / CONN_HEAP) as usize).clamp(MAX_BACKLOG, config::TLS_BACKLOG)
}

/// Закрывающихся соединений терминатора, под которые оставлена куча, не больше.
const CLOSING: u64 = 8;

/// На сколько сокетов ему хватает этой кучи сверх очереди порта
/// (`TLS_SOCKETS`). У клиента их два: соединение с ним и канал к входной
/// точке; считается среднее. Закрытое соединение с клиентом держит
/// буферы целиком, пока тот не подтвердит конец, — на [`CLOSING`] таких куча
/// оставлена.
pub fn terminator_sockets(heap: u64) -> u64 {
    let backlog = terminator_backlog(heap) as u64 * CONN_HEAP;
    let free = (heap - super::budget::spare(heap)).saturating_sub(backlog);
    let closing = (free / 8).min(CLOSING * CONN_HEAP);
    (free - closing) / ((CONN_HEAP + pipe::TERMINATOR_HEAP) / 2)
}

/// Закрытие сбросом (SO_LINGER 0): RST сразу.
async fn close_reset(handle: SocketHandle, _held: Held) {
    tcp::with_socket(handle, |s| s.abort());
    // Даём сети отправить RST до удаления сокета.
    timer::sleep_until(time::uptime_us() + 50_000).await;
    tcp::forget_proxy_sender(handle);
    net::with(|n| {
        n.sockets.get_mut::<stcp::Socket>(handle).release_buffers();
        n.sockets.remove(handle);
    });
}

/// FIN, ожидание подтверждения ([`tcp::deliver`]) и FIN другой стороны; по
/// тайм-ауту — сброс. `remote` — исходящее соединение не к этой машине: если
/// собеседник молчит, к нему ещё постучатся ([`knock`]).
async fn close_gracefully(handle: SocketHandle, held: Held, remote: bool) {
    tcp::with_socket(handle, |s| s.close());
    let tight =
        || held.1.as_ref().is_some_and(|c| c.budget().conns_left(CONN_HEAP) < TIGHT_CONNS);
    let delivered = tcp::deliver(handle, tight).await;
    let wait = match (delivered, tight()) {
        (false, _) => 0,
        (true, true) => CLOSE_TIMEOUT_TIGHT_US,
        (true, false) => CLOSE_TIMEOUT_US,
    };
    let deadline = time::uptime_us() + wait;
    let closed = poll_fn(|cx| {
        tcp::with_socket(handle, |s| {
            // Непрочитанные данные закрывают окно и мешают прислать FIN.
            while s.can_recv() {
                let _ = s.recv(|d| (d.len(), ()));
            }
            match s.state() {
                TcpState::Closed | TcpState::TimeWait => Poll::Ready(()),
                _ => {
                    s.register_recv_waker(cx.waker());
                    s.register_send_waker(cx.waker());
                    Poll::Pending
                }
            }
        })
    });
    if let embassy_futures::select::Either::Second(()) =
        embassy_futures::select::select(closed, timer::sleep_until(deadline)).await
    {
        // Всё подтверждено — собеседник на связи, и сброс до него дойдёт.
        tcp::with_socket(handle, |s| if delivered { s.abort() } else { s.give_up() });
        // Даём сети отправить RST до удаления сокета.
        timer::sleep_until(time::uptime_us() + 50_000).await;
    }
    tcp::forget_proxy_sender(handle);
    let lost = tcp::with_socket(handle, |s| {
        s.release_buffers();
        s.is_lost()
    });
    drop(held);
    if remote && lost {
        knock(handle).await;
    }
    net::with(|n| {
        n.sockets.remove(handle);
    });
}

/// Соединение брошено, а собеседник об этом не знает: RST потерялся вместе со
/// связью. База держала бы открытую транзакцию с её блокировками часами, и
/// новые соединения той же программы ждали бы их (Ghost и MySQL после обрыва
/// на 5 минут). Проба keep-alive время от времени: собеседник, который ещё
/// помнит соединение, отвечает, и стек сбрасывает его точным номером.
async fn knock(handle: SocketHandle) {
    if KNOCKING.fetch_add(1, Ordering::Relaxed) < KNOCKING_MAX {
        let until = time::uptime_us() + KNOCK_FOR_US;
        let mut pause = KNOCK_FIRST_US;
        while time::uptime_us() < until {
            timer::sleep_until(time::uptime_us() + pause).await;
            tcp::with_socket(handle, |s| s.knock());
            pause = (pause * 2).min(KNOCK_MAX_US);
        }
        // Последняя проба должна уйти до удаления сокета.
        timer::sleep_until(time::uptime_us() + 50_000).await;
    }
    KNOCKING.fetch_sub(1, Ordering::Relaxed);
}

/// sockaddr: порт и адрес. `::ffff:a.b.c.d` — это адрес IPv4: так его видит
/// сокет `AF_INET6`, работающий и с IPv4.
pub fn parse_addr(b: &[u8]) -> Result<(u16, IpAddr), i64> {
    if b.len() < 4 {
        return Err(-EINVAL);
    }
    let port = u16::from_be_bytes([b[2], b[3]]);
    match u16::from_le_bytes([b[0], b[1]]) {
        AF_INET if b.len() >= 8 => Ok((port, IpAddr::from([b[4], b[5], b[6], b[7]]))),
        AF_INET6 => {
            let a = b
                .get(8..24)
                .and_then(|a| <[u8; 16]>::try_from(a).ok())
                .ok_or(-EINVAL)?;
            Ok((port, IpAddr::from(a).to_canonical()))
        }
        _ => Err(-EINVAL),
    }
}

/// sockaddr в формате семейства сокета: адрес IPv4 у `AF_INET6` —
/// `::ffff:a.b.c.d`, неизвестный — `::`.
pub fn encode_addr(family: u16, port: u16, ip: IpAddr) -> Vec<u8> {
    let mut b = vec![0u8; if family == AF_INET6 { 28 } else { 16 }];
    b[..2].copy_from_slice(&family.to_le_bytes());
    b[2..4].copy_from_slice(&port.to_be_bytes());
    match ip {
        _ if ip.is_unspecified() => {}
        IpAddr::V4(a) if family == AF_INET6 => {
            b[8..24].copy_from_slice(&a.to_ipv6_mapped().octets())
        }
        IpAddr::V4(a) => b[4..8].copy_from_slice(&a.octets()),
        IpAddr::V6(a) if family == AF_INET6 => b[8..24].copy_from_slice(&a.octets()),
        IpAddr::V6(_) => {}
    }
    b
}

// --- Системные вызовы ----------------------------------------------------

use super::Thread;
use super::denials;
use super::files::{self, FileKind, OpenFile};

const ENOTSOCK: i64 = 88;
const EAFNOSUPPORT: i64 = 97;
const ESOCKTNOSUPPORT: i64 = 94;
const EPROTONOSUPPORT: i64 = 93;
const IPPROTO_UDP: u64 = 17;
const EFAULT: i64 = 14;
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const SOCK_RAW: u64 = 3;
const SOCK_SEQPACKET: u64 = 5;
const AF_NETLINK: u16 = 16;
/// Размер `sockaddr_nl`.
const SOCKADDR_NL: usize = 12;
const SOCK_NONBLOCK: u64 = 0o4000;
const SOCK_CLOEXEC: u64 = 0o2000000;
pub const MSG_PEEK: u64 = 2;
pub const MSG_DONTWAIT: u64 = 0x40;
const MSG_TRUNC: u32 = 0x20;

pub fn sock(t: &Thread, fd: u64) -> Result<Arc<OpenFile>, i64> {
    let f = files::get(t, fd).ok_or(-files::EBADF)?;
    match &f.kind {
        _ if f.flags.load(Ordering::Relaxed) & files::O_PATH != 0 => Err(-files::EBADF),
        // Конец канала `pipe2` — не сокет, хотя устроен так же.
        FileKind::Socket(s) if s.fifo() == Fifo::None => Ok(f),
        _ => Err(-ENOTSOCK),
    }
}

pub fn as_socket(f: &OpenFile) -> &Socket {
    match &f.kind {
        FileKind::Socket(s) => s,
        _ => unreachable!(),
    }
}

/// Флаги нового дескриптора из SOCK_NONBLOCK | SOCK_CLOEXEC.
fn fd_flags(flags: u64) -> u32 {
    (flags & (SOCK_NONBLOCK | SOCK_CLOEXEC)) as u32
}

pub fn socket(t: &mut Thread, domain: u64, ty: u64, protocol: u64) -> i64 {
    let family = domain as u16;
    if family == AF_NETLINK
        && protocol == 0
        && matches!(ty & 0xf, SOCK_RAW | SOCK_DGRAM)
        && super::ifaddrs::offered(t.proc.policy.profile.name)
    {
        let state = State::Interfaces { reply: Vec::new(), links: false };
        let s = Socket::with_state(family, state, None);
        return files::install_object(t, FileKind::Socket(s), fd_flags(ty));
    }
    // Программы проверяют, нет ли рядом демона (pm2, syslog, nscd): отказ уже
    // здесь, а не в `connect`, многие считают неожиданным и падают.
    if family == AF_UNIX {
        return match (ty & 0xf, protocol as u32) {
            (SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET, 0 | 1) => {
                let s = Socket::with_state(family, State::Local, None);
                files::install_object(t, FileKind::Socket(s), fd_flags(ty))
            }
            (SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET, _) => -EPROTONOSUPPORT,
            _ => -ESOCKTNOSUPPORT,
        };
    }
    if family != AF_INET && family != AF_INET6 {
        return -EAFNOSUPPORT;
    }
    let dgram = match ty & 0xf {
        SOCK_STREAM => false,
        SOCK_DGRAM => true,
        _ => return -ESOCKTNOSUPPORT,
    };
    // Только TCP и UDP. MPTCP (262) Go пробует для каждого сокета (с 1.24 —
    // по умолчанию у слушающих): без поддержки Linux отвечает
    // EPROTONOSUPPORT, и Go открывает обычный TCP. Раньше протокол не
    // смотрели, и MPTCP молча становился TCP; ICMP (ping-сокеты) — тоже.
    match (protocol as u32 as u64, dgram) {
        (0, _) | (IPPROTO_TCP, false) | (IPPROTO_UDP, true) => {}
        _ => return -EPROTONOSUPPORT,
    }
    match Socket::new(family, dgram, &t.proc.heap) {
        Ok(s) => {
            *s.owner.lock() = Some(Arc::downgrade(&t.proc));
            files::install_object(t, FileKind::Socket(s), fd_flags(ty))
        }
        Err(e) => e,
    }
}

/// Семейство локальных сокетов: связь — только через пары `socketpair`,
/// у сокета с именем ([`State::Local`]) `connect` и `bind` отвечают отказом.
pub const AF_UNIX: u16 = 1;
/// Ёмкость каждого направления пары, как у канала Linux.
const PAIR_CAP: usize = 64 * 1024;
/// Куча на сам канал: два сокета, ждущие.
const PAIR_HEAP: u64 = 4096;

/// Пишет два дескриптора в `sv` программы; если не вышло — закрывает их.
fn put_pair(t: &mut Thread, sv: u64, a: i64, b: i64) -> i64 {
    if a < 0 || b < 0 {
        for fd in [a, b] {
            if fd >= 0 {
                files::close(t, fd as u64);
            }
        }
        return if a < 0 { a } else { b };
    }
    let mut raw = [0u8; 8];
    raw[..4].copy_from_slice(&(a as i32).to_le_bytes());
    raw[4..].copy_from_slice(&(b as i32).to_le_bytes());
    if t.proc.space.lock().write(sv, &raw).is_err() {
        files::close(t, a as u64);
        files::close(t, b as u64);
        return -EFAULT;
    }
    0
}

/// Пара сокетов программы на одном `net::pipe` (этап 12): чтение, запись,
/// `shutdown`, epoll — как у соединения входной точки.
/// `ways` — направлений, по которым пойдут данные: в счёт идут их буферы.
/// Каналов, которыми потоки будят друг друга, у среды бывает десяток.
fn pair_sockets(t: &Thread, ways: u64) -> Result<(Socket, Socket), i64> {
    let bytes = ways * PAIR_CAP as u64 + PAIR_HEAP;
    let heap = t.proc.heap.charge_pair(bytes).ok_or(-ENOBUFS)?;
    let (a, b) = pipe::pair(PAIR_CAP, Some(heap));
    Ok((
        Socket::with_state(AF_UNIX, State::Pipe { end: a }, None),
        Socket::with_state(AF_UNIX, State::Pipe { end: b }, None),
    ))
}

/// `socketpair(AF_UNIX, SOCK_STREAM, 0, sv)`: нужна `asyncio` Python и
/// uvloop. Датаграммные пары и `SCM_RIGHTS` — нет.
pub fn socketpair(t: &mut Thread, domain: u64, ty: u64, protocol: u64, sv: u64) -> i64 {
    if domain as u16 != AF_UNIX {
        return -EAFNOSUPPORT;
    }
    if ty & 0xf != SOCK_STREAM || protocol != 0 {
        return -EOPNOTSUPP;
    }
    if ty & !(0xf | SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 {
        return -EINVAL;
    }
    let (a, b) = match pair_sockets(t, 2) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if let State::Pipe { ref end } = *a.state.lock() {
        end.mark_unix();
    }
    let fa = files::install_object(t, FileKind::Socket(a), fd_flags(ty));
    let fb = files::install_object(t, FileKind::Socket(b), fd_flags(ty));
    put_pair(t, sv, fa, fb)
}

/// `pipe2(fds, flags)` (и `pipe` с `flags` 0): однонаправленный канал на
/// той же паре — у конца чтения закрыта запись, у конца записи — чтение
/// (его чтение — конец потока). `fstat` видит сокет, а не FIFO.
pub fn pipe2(t: &mut Thread, fds: u64, flags: u64) -> i64 {
    if flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 {
        return -EINVAL;
    }
    let (r, w) = match pair_sockets(t, 1) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if let State::Pipe { ref end } = *r.state.lock() {
        end.mark_fifo();
        end.shutdown_write();
    }
    r.fifo.store(Fifo::Read as u32, Ordering::Relaxed);
    w.fifo.store(Fifo::Write as u32, Ordering::Relaxed);
    let fr = files::install_object(t, FileKind::Socket(r), fd_flags(flags));
    let fw = files::install_object(t, FileKind::Socket(w), fd_flags(flags));
    put_pair(t, fds, fr, fw)
}

/// Исходящее соединение или датаграмма на `ip:port` по правилам манифеста
/// (`outbound`): `Err(EACCES)`, если не разрешено.
fn outbound(proc: &super::Process, ip: IpAddr, port: u16) -> Result<(), i64> {
    let ip = destination(ip);
    if proc.policy.may_connect(ip, port) {
        return Ok(());
    }
    // Проверка конфига: отказ не в счёт программы и не повод отменить пробу.
    if proc.policy.is_check() {
        return Err(-EACCES);
    }
    crate::metrics::USER_OUTBOUND_DENIED.inc();
    // Имя без права `dns` спрашивают и честные библиотеки: отказ, но не улика.
    if port != 53 || !net::dns_servers().contains(&ip) {
        crate::breach::report(proc, crate::breach::Act::Outbound, &alloc::format!("{}", SocketAddr::new(ip, port)));
    }
    // В лог — первые отказы, новые адреса и дальше всё реже: программа может
    // повторять.
    let to = SocketAddr::new(ip, port);
    if denials::count(&proc.policy.name, denials::Kind::Outbound, Some(to)) {
        crate::audit::record("outbound-denied", &alloc::format!("{} {to}", proc.name));
        log!(
            "user",
            "{}[{}]: outbound {to} is not in the manifest: EACCES",
            proc.name,
            proc.pid
        );
    }
    Err(-EACCES)
}

/// Содержимое для DNS-сервера (`Policy::may_ask`): `data` — датаграмма или
/// сообщение в потоке TCP. `Err(EACCES)` — имени нет в правилах программы,
/// `Err(ENOBUFS)` — вопросов слишком много.
fn dns_question(
    proc: &super::Process,
    ip: IpAddr,
    port: u16,
    data: &[u8],
) -> Result<(), i64> {
    if port != 53 {
        return Ok(());
    }
    let ip = destination(ip);
    let (what, e) = match proc.policy.may_ask(ip, port, data) {
        Ok(()) if !net::dns_servers().contains(&ip) => return Ok(()),
        Ok(()) if proc.policy.is_unrestricted() || proc.net.dns_question() => return Ok(()),
        Ok(()) => (String::from("too many DNS questions"), -ENOBUFS),
        Err(crate::apps::DnsDenied::Name(name)) => {
            // Имя выбирает программа: в лог — печатное и не длиннее строки.
            let name: String = name.chars().take(100).flat_map(char::escape_default).collect();
            (
                alloc::format!("DNS question about {name}: not a name in its outbound"),
                -EACCES,
            )
        }
        Err(crate::apps::DnsDenied::Form) => (
            String::from("not a plain DNS question (outbound \"dns:*\" allows any)"),
            -EACCES,
        ),
    };
    crate::metrics::USER_DNS_DENIED.inc();
    if denials::count(&proc.policy.name, denials::Kind::Dns, None) {
        crate::audit::record("dns-denied", &alloc::format!("{} {what}", proc.name));
        log_quoting!("user", "{}[{}]: {what}: refused", proc.name, proc.pid);
    }
    Err(e)
}

fn read_addr(t: &Thread, addr: u64, len: u64) -> Result<(u16, IpAddr), i64> {
    let mut b = vec![0u8; (len as usize).min(128)];
    if t.proc.space.lock().read(addr, &mut b).is_err() {
        return Err(-EFAULT);
    }
    parse_addr(&b)
}

/// `sockaddr_nl` ядра: номер сокета 0. Он же в ответах и у самой программы:
/// glibc сверяет и отправителя, и номер, а чужой ответ молча ждёт заново.
fn interfaces_addr() -> [u8; SOCKADDR_NL] {
    let mut b = [0u8; SOCKADDR_NL];
    b[..2].copy_from_slice(&AF_NETLINK.to_le_bytes());
    b
}

/// bind сокета `getifaddrs`: glibc зовёт его с нулевым `sockaddr_nl`
/// { семейство, 2 байта, номер, группы }. Подписку на интерфейсы и их адреса
/// (if-watch в libp2p) можно принять: петля не меняется, и событий не будет.
/// Кто подписан, тот спрашивает адреса сразу — не `getaddrinfo` из glibc
/// ([`super::ifaddrs::reply`]). Других подписок нет.
fn bind_interfaces(t: &Thread, s: &Socket, addr: u64, len: u64) -> i64 {
    /// `RTMGRP_LINK`, `RTMGRP_IPV4_IFADDR`, `RTMGRP_IPV6_IFADDR`.
    const WATCHED: u32 = 0x1 | 0x10 | 0x100;
    let mut b = [0u8; SOCKADDR_NL];
    if len < SOCKADDR_NL as u64 {
        return -EINVAL;
    }
    if t.proc.space.lock().read(addr, &mut b).is_err() {
        return -EFAULT;
    }
    if b[..2] != AF_NETLINK.to_le_bytes() {
        return -EINVAL;
    }
    let groups = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
    if groups & !WATCHED != 0 {
        return -EPERM;
    }
    if groups != 0
        && let State::Interfaces { ref mut links, .. } = *s.state.lock()
    {
        *links = true;
    }
    0
}

pub fn bind(t: &mut Thread, fd: u64, addr: u64, len: u64) -> i64 {
    let f = match sock(t, fd) {
        Ok(f) => f,
        Err(e) => return e,
    };
    if as_socket(&f).is_interfaces() {
        return bind_interfaces(t, as_socket(&f), addr, len);
    }
    if as_socket(&f).is_local() {
        return -EAFNOSUPPORT;
    }
    match read_addr(t, addr, len) {
        Ok((port, _)) if port != 0 && !t.proc.policy.may_bind(port) => {
            let name = &t.proc.policy.name;
            if denials::count(name, denials::Kind::Port, None) {
                log!(
                    "user",
                    "{name}: bind on port {port} of another program: EACCES"
                );
            }
            -EACCES
        }
        Ok((port, _)) => {
            let policy = &t.proc.policy;
            let own = !policy.is_unrestricted() && policy.listen_mode(port).is_ok();
            let r = as_socket(&f).bind(port, policy.generation, own, t.proc.net.id);
            if r == -EADDRINUSE && t.proc.policy.shares_port(port) {
                log!(
                    "user",
                    "{}: port {port} belongs to another instance: listen on the port from PORT, it is different for each instance",
                    t.proc.name
                );
            }
            r
        }
        Err(e) => e,
    }
}

pub fn listen(t: &mut Thread, fd: u64, backlog: u64) -> i64 {
    match sock(t, fd) {
        Ok(f) => as_socket(&f).listen(backlog, &t.proc),
        Err(e) => e,
    }
}

/// connect сокета с именем: ошибки как в Linux, где нет слушающего.
fn connect_local(t: &mut Thread, addr: u64, len: u64) -> i64 {
    // sockaddr_un: семейство и до 108 байт пути, `\0` в конце не обязателен.
    if len <= 2 || len > 110 {
        return -EINVAL;
    }
    let mut b = vec![0u8; len as usize];
    if t.proc.space.lock().read(addr, &mut b).is_err() {
        return -EFAULT;
    }
    if b[..2] != AF_UNIX.to_le_bytes() {
        return -EINVAL;
    }
    let name = b[2..].split(|&c| c == 0).next().unwrap_or_default();
    if name.is_empty() {
        return -ECONNREFUSED; // отвлечённое имя
    }
    let Ok(path) = core::str::from_utf8(name) else {
        return -crate::fs::ENOENT;
    };
    match files::exists(t, path) {
        0 => -ECONNREFUSED,
        e => e,
    }
}

/// connect без ожидания: `EINPROGRESS` у TCP (ждёт вызывающий, если сокет
/// блокирующий).
pub fn connect(t: &mut Thread, fd: u64, addr: u64, len: u64) -> i64 {
    let f = match sock(t, fd) {
        Ok(f) => f,
        Err(e) => return e,
    };
    if as_socket(&f).is_local() {
        return connect_local(t, addr, len);
    }
    match read_addr(t, addr, len) {
        // UDP: connect только задаёт адрес (так программы узнают свой адрес,
        // ничего не посылая); проверка — при отправке.
        Ok((port, ip)) => match if as_socket(&f).is_dgram() {
            Ok(())
        } else {
            outbound(&t.proc, ip, port)
        } {
            Ok(()) => {
                let s = as_socket(&f);
                // Терминатор TLS к входной точке этой машины — каналом ядра,
                // без TCP через петлю (`net::pipe`, раздел терминатора).
                if !s.is_dgram()
                    && t.proc.policy.is_tls_terminator()
                    && tcp::is_local(destination(ip))
                    && crate::apps::is_gateway_port(port)
                    && let Some(r) = s.connect_gateway_pipe(port, &t.proc.heap)
                {
                    return r;
                }
                let r = s.connect((ip, port), &t.proc.heap, &t.proc.net);
                if r == -ENOBUFS {
                    t.proc.heap.connect_refused(&t.proc.policy.name, OUT_HEAP);
                }
                // Терминатор TLS к входной точке этой машины: только таким
                // соединениям она верит строку PROXY (аудит, находка 3).
                if r == -EINPROGRESS
                    && !s.is_dgram()
                    && t.proc.policy.is_tls_terminator()
                    && tcp::is_local(destination(ip))
                    && crate::apps::is_gateway_port(port)
                    && let Some(handle) = s.tcp_handle()
                {
                    tcp::trust_proxy_sender(handle);
                }
                // Программа к входной точке этой машины (и через терминатор):
                // лимиты — по её имени.
                if r == -EINPROGRESS
                    && !s.is_dgram()
                    && !t.proc.policy.is_tls_terminator()
                    && !t.proc.policy.is_unrestricted()
                    && tcp::is_local(destination(ip))
                    && crate::apps::is_front_port(port)
                    && let Some(handle) = s.tcp_handle()
                {
                    tcp::note_program_sender(handle, &t.proc.policy.name);
                }
                r
            }
            Err(e) => e,
        },
        Err(e) => e,
    }
}

/// Пишет адрес в (addr, addrlen), если addr не 0: усечённый до размера
/// буфера, в addrlen — полный размер.
fn put_addr(t: &Thread, addr: u64, lenp: u64, bytes: &[u8]) -> i64 {
    if addr == 0 || lenp == 0 {
        return 0;
    }
    let mut space = t.proc.space.lock();
    let mut l = [0u8; 4];
    if space.read(lenp, &mut l).is_err() {
        return -EFAULT;
    }
    if i32::from_le_bytes(l) < 0 {
        return -EINVAL;
    }
    write_addr(&mut space, addr, u32::from_le_bytes(l), lenp, bytes)
}

/// Пишет адрес, усечённый до `cap` байт, и его полный размер в `lenp`.
/// `cap` уже прочитан из памяти программы и повторно не читается.
fn write_addr(space: &mut AddressSpace, addr: u64, cap: u32, lenp: u64, bytes: &[u8]) -> i64 {
    let cap = (cap as usize).min(bytes.len());
    if space.write(addr, &bytes[..cap]).is_err()
        || space
            .write(lenp, &(bytes.len() as u32).to_le_bytes())
            .is_err()
    {
        return -EFAULT;
    }
    0
}

/// accept4 без ожидания: EAGAIN, если очередь пуста.
pub fn accept(t: &mut Thread, fd: u64, addr: u64, lenp: u64, flags: u64) -> i64 {
    let f = match sock(t, fd) {
        Ok(f) => f,
        Err(e) => return e,
    };
    let listener = as_socket(&f);
    // Сначала номер: соединение, которому его не хватило, остаётся в очереди.
    let slot = match files::Slot::take(&t.proc, flags & SOCK_CLOEXEC != 0) {
        Ok(slot) => slot,
        Err(e) => return e,
    };
    let conn = match listener.accept(&t.proc.heap, &t.proc.net) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let peer = conn.peer().unwrap_or((0, UNSPECIFIED));
    let family = conn.family;
    let newfd = slot.socket(conn, flags & SOCK_NONBLOCK != 0);
    if newfd >= 0 {
        let r = put_addr(t, addr, lenp, &encode_addr(family, peer.0, peer.1));
        if r < 0 {
            // Дескриптор, о котором программа не узнала, не остаётся
            // (аудит 2026-12-16, M11).
            files::close(t, newfd as u64);
            return r;
        }
    }
    newfd
}

pub fn name(t: &mut Thread, fd: u64, addr: u64, lenp: u64, peer: bool) -> i64 {
    let f = match sock(t, fd) {
        Ok(f) => f,
        Err(e) => return e,
    };
    let s = as_socket(&f);
    if !peer && s.is_interfaces() {
        if addr == 0 || lenp == 0 {
            return -EFAULT;
        }
        return put_addr(t, addr, lenp, &interfaces_addr());
    }
    let (port, ip) = if peer {
        match s.peer() {
            Some(p) => p,
            None => return -ENOTCONN,
        }
    } else {
        s.local()
    };
    if addr == 0 || lenp == 0 {
        return -EFAULT;
    }
    put_addr(t, addr, lenp, &encode_addr(s.family, port, ip))
}

/// recvfrom без ожидания; у UDP в (addr, addrlen) — отправитель.
pub fn recvfrom(
    t: &mut Thread,
    fd: u64,
    buf: u64,
    len: u64,
    flags: u64,
    addr: u64,
    lenp: u64,
) -> i64 {
    let f = match sock(t, fd) {
        Ok(f) => f,
        Err(e) => return e,
    };
    let s = as_socket(&f);
    let Some(mut data) = buffer(s.read_size(len)) else {
        return -ENOBUFS;
    };
    let ready = t.proc.space.lock().ready(buf, data.len());
    let got = s.recv_to(&mut data, flags & MSG_PEEK != 0, ready, |data, from| {
        if t.proc.space.lock().write(buf, data).is_err() {
            return Err(-EFAULT);
        }
        let r = match from {
            Some((ip, port)) => put_addr(t, addr, lenp, &encode_addr(s.family, port, ip)),
            None if s.is_interfaces() => put_addr(t, addr, lenp, &interfaces_addr()),
            None => 0,
        };
        if r < 0 { Err(r) } else { Ok(()) }
    });
    got.map_or_else(|e| e, |n| n as i64)
}

/// sendto без ожидания; адрес назначения нужен UDP без connect.
pub fn sendto(t: &mut Thread, fd: u64, buf: u64, len: u64, addr: u64, addrlen: u64) -> i64 {
    let f = match sock(t, fd) {
        Ok(f) => f,
        Err(e) => return e,
    };
    let to = if addr != 0 && as_socket(&f).is_dgram() {
        match read_addr(t, addr, addrlen) {
            Ok((port, ip)) => Some((ip, port)),
            Err(e) => return e,
        }
    } else {
        None
    };
    let Some(mut data) = buffer(as_socket(&f).write_size(len)) else {
        return -ENOBUFS;
    };
    if t.proc.space.lock().read(buf, &mut data).is_err() {
        return -EFAULT;
    }
    match as_socket(&f).send_to(&data, to) {
        Ok(n) => n as i64,
        Err(e) => e,
    }
}

fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

/// sendmsg/recvmsg: struct msghdr { name, namelen, iov, iovlen, control,
/// controllen, flags } (56 байт); вспомогательных данных нет. Возвращает
/// число байт.
pub fn msg(t: &mut Thread, fd: u64, msg: u64, write: bool, flags: u64) -> i64 {
    let mut budget = MSG_MAX;
    msg_within(t, fd, msg, write, flags, &mut budget)
}

/// Больше этого одно сообщение не передаёт; столько же — весь sendmmsg или
/// recvmmsg (буферы ядра под все сообщения вместе).
const MSG_MAX: usize = 1 << 20;

/// sendmsg и recvmsg: буфер ядра — не больше `budget`, на столько `budget`
/// и уменьшается.
fn msg_within(
    t: &mut Thread,
    fd: u64,
    msg: u64,
    write: bool,
    flags: u64,
    budget: &mut usize,
) -> i64 {
    let f = match sock(t, fd) {
        Ok(f) => f,
        Err(e) => return e,
    };
    let s = as_socket(&f);
    let mut h = [0u8; 56];
    if t.proc.space.lock().read(msg, &mut h).is_err() {
        return -EFAULT;
    }
    let (name, namelen, iov, iovlen) = (
        u64_at(&h, 0),
        u64::from(u32::from_le_bytes(h[8..12].try_into().unwrap())),
        u64_at(&h, 16),
        u64_at(&h, 24),
    );
    if iovlen > 1024 {
        return -EINVAL;
    }
    let Some(mut raw) = buffer(iovlen as usize * 16) else {
        return -ENOBUFS;
    };
    if t.proc.space.lock().read(iov, &mut raw).is_err() {
        return -EFAULT;
    }
    let parts = || {
        raw.as_chunks::<16>()
            .0
            .iter()
            .map(|c| (u64_at(c, 0), u64_at(c, 8) as usize))
    };
    let total = parts()
        .fold(0usize, |sum, p| sum.saturating_add(p.1))
        .min(*budget);
    if write {
        let to = if name != 0 && s.is_dgram() {
            match read_addr(t, name, namelen) {
                Ok((port, ip)) => Some((ip, port)),
                Err(e) => return e,
            }
        } else {
            None
        };
        let total = s.write_size(total as u64);
        let Some(mut data) = crate::memory::try_with_capacity(total) else {
            return -ENOBUFS;
        };
        *budget = budget.saturating_sub(total);
        {
            let mut space = t.proc.space.lock();
            for (base, len) in parts() {
                let len = len.min(total - data.len());
                let at = data.len();
                data.resize(at + len, 0);
                if space.read(base, &mut data[at..]).is_err() {
                    return -EFAULT;
                }
            }
        }
        match s.send_to(&data, to) {
            Ok(n) => n as i64,
            Err(e) => e,
        }
    } else {
        // Датаграмма — целиком, иначе не видно `MSG_TRUNC`. Буфер программы
        // бывает в сотни раз больше (Bun — 64 КиБ на каждую из восьми), а
        // обнулять его пришлось бы на каждый вызов.
        let size = if s.is_dgram() { s.pending() } else { s.read_size(total as u64) };
        let Some(mut data) = buffer(size) else {
            return -ENOBUFS;
        };
        *budget = budget.saturating_sub(size);
        let ready = {
            let space = t.proc.space.lock();
            let mut left = size;
            parts().all(|(base, len)| {
                let len = len.min(left);
                left -= len;
                space.ready(base, len)
            })
        };
        let put = |data: &[u8], from: Option<Addr>| {
            let copied = data.len().min(total);
            let mut space = t.proc.space.lock();
            let mut done = 0;
            for (base, len) in parts() {
                let len = len.min(copied - done);
                if len > 0 && space.write(base, &data[done..done + len]).is_err() {
                    return Err(-EFAULT);
                }
                done += len;
            }
            let truncated = if data.len() > total { MSG_TRUNC } else { 0 };
            if space.write(msg + 40, &0u64.to_le_bytes()).is_err()
                || space.write(msg + 48, &truncated.to_le_bytes()).is_err()
            {
                return Err(-EFAULT);
            }
            // msg_namelen берётся из копии заголовка: программа могла изменить
            // его после первого чтения.
            let r = match from {
                Some((ip, port)) if name != 0 => write_addr(
                    &mut space,
                    name,
                    namelen as u32,
                    msg + 8,
                    &encode_addr(s.family, port, ip),
                ),
                None if name != 0 && s.is_interfaces() => {
                    write_addr(&mut space, name, namelen as u32, msg + 8, &interfaces_addr())
                }
                _ => match space.write(msg + 8, &0u32.to_le_bytes()) {
                    Ok(()) => 0,
                    Err(_) => -EFAULT,
                },
            };
            if r < 0 { Err(r) } else { Ok(()) }
        };
        let got = s.recv_to(&mut data, flags & MSG_PEEK != 0, ready, put);
        got.map_or_else(|e| e, |n| n.min(total) as i64)
    }
}

/// sendmmsg и recvmmsg: массив struct mmsghdr { msghdr (56), msg_len u32 }
/// по 64 байта. Число обработанных сообщений; ошибка — только если не
/// обработано ни одного (у recvmmsg ждать можно только первого: EAGAIN).
///
/// Буферы ядра под все сообщения вместе — не больше `MSG_MAX`, приём
/// кончается на пустом сообщении (конец потока): 1024 сообщения по 1 МиБ —
/// гигабайт обнулённых буферов за один круг исполнителя
/// (`tools/test-sysfuzz-glibc.sh`). Остаток программа получит следующим вызовом.
pub fn mmsg(t: &mut Thread, fd: u64, vec: u64, count: u64, write: bool, flags: u64) -> i64 {
    let mut sent = 0;
    let mut budget = MSG_MAX;
    let file = sock(t, fd).ok().filter(|_| !write);
    for i in 0..count.min(1024) {
        if budget == 0 {
            break;
        }
        let entry = vec.wrapping_add(i * 64);
        let burst = file.as_ref().map(|f| as_socket(f).burst.load(Ordering::Relaxed));
        let r = msg_within(t, fd, entry, write, flags, &mut budget);
        if r < 0 {
            // Этого отказа программа не увидит: счёт подряд прочитанных
            // продолжается ([`UDP_BURST`]).
            if let (Some(f), Some(n), true) = (&file, burst, sent > 0) {
                as_socket(f).burst.store(n, Ordering::Relaxed);
            }
            return if sent > 0 { sent } else { r };
        }
        if t.proc
            .space
            .lock()
            .write(entry + 56, &(r as u32).to_le_bytes())
            .is_err()
        {
            // Прежние сообщения программа уже получила: о них — их число.
            return if sent > 0 { sent } else { -EFAULT };
        }
        sent += 1;
        if !write && r == 0 {
            break;
        }
    }
    sent
}

pub fn shutdown(t: &mut Thread, fd: u64, how: u64) -> i64 {
    match sock(t, fd) {
        Ok(f) => as_socket(&f).shutdown(how),
        Err(e) => e,
    }
}

const IPPROTO_TCP: u64 = 6;
const TCP_NODELAY: u64 = 1;

/// setsockopt: TCP_NODELAY выключает алгоритм Нейгла (иначе ответ из двух
/// записей ждёт подтверждения первой — до сотен мс при отложенном ACK
/// клиента); SO_LINGER с `l_onoff = 1, l_linger = 0` — закрытие сбросом;
/// SO_RCVTIMEO и SO_SNDTIMEO — срок блокирующего приёма, accept и отправки
/// (по истечении EAGAIN).
/// IPV6_V6ONLY — до `bind`: сокет видит только IPv6 (порт при этом занят и для
/// IPv4: сокет `AF_INET` на нём получит EADDRINUSE).
/// Остальные параметры из [`accepted_option`] (SO_REUSEADDR, SO_LINGER со
/// сроком…) принимаются, но не меняют поведения; прочие —
/// ENOPROTOOPT, у сокета AF_UNIX уровни кроме SOL_SOCKET — EOPNOTSUPP, как в
/// Linux.
pub fn setsockopt(t: &mut Thread, fd: u64, level: u64, opt: u64, val: u64, len: u64) -> i64 {
    let f = match sock(t, fd) {
        Ok(f) => f,
        Err(e) => return e,
    };
    {
        let s = as_socket(&f);
        if s.family == AF_UNIX && level != SOL_SOCKET {
            return -EOPNOTSUPP;
        }
        if !accepted_option(s.family, s.is_dgram(), level, opt) {
            return -ENOPROTOOPT;
        }
    }
    if (level, opt) == (IPPROTO_TCP, TCP_NODELAY) {
        if len < 4 {
            return -EINVAL;
        }
        let mut b = [0u8; 4];
        if t.proc.space.lock().read(val, &mut b).is_err() {
            return -EFAULT;
        }
        let s = as_socket(&f);
        s.nodelay
            .store(u32::from_le_bytes(b) != 0, Ordering::Relaxed);
        s.apply_nodelay();
    }
    if (level, opt) == (IPPROTO_IPV6, IPV6_V6ONLY) {
        if len < 4 {
            return -EINVAL;
        }
        let mut b = [0u8; 4];
        if t.proc.space.lock().read(val, &mut b).is_err() {
            return -EFAULT;
        }
        let s = as_socket(&f);
        if !matches!(
            *s.state.lock(),
            State::Fresh | State::Udp { port: 0, .. }
        ) {
            return -EINVAL;
        }
        s.v6only.store(u32::from_le_bytes(b) != 0, Ordering::Relaxed);
    }
    if (level, opt) == (SOL_SOCKET, SO_LINGER) {
        if len < 8 {
            return -EINVAL;
        }
        let mut b = [0u8; 8];
        if t.proc.space.lock().read(val, &mut b).is_err() {
            return -EFAULT;
        }
        let on = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) != 0;
        let secs = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
        as_socket(&f)
            .linger_zero
            .store(on && secs == 0, Ordering::Relaxed);
    }
    if (level, opt) == (SOL_SOCKET, SO_KEEPALIVE)
        || (level == IPPROTO_TCP && matches!(opt, TCP_KEEPIDLE | TCP_KEEPINTVL | TCP_KEEPCNT))
    {
        if len < 4 {
            return -EINVAL;
        }
        let mut b = [0u8; 4];
        if t.proc.space.lock().read(val, &mut b).is_err() {
            return -EFAULT;
        }
        let v = i32::from_le_bytes(b);
        let s = as_socket(&f);
        // Пределы — как у Linux.
        let (slot, max) = match opt {
            TCP_KEEPIDLE => (&s.keep_idle_s, 32_767),
            TCP_KEEPINTVL => (&s.keep_intvl_s, 32_767),
            TCP_KEEPCNT => (&s.keep_cnt, 127),
            _ => {
                let mode = if v != 0 { KEEP_ON } else { KEEP_OFF };
                s.keepalive.store(mode, Ordering::Relaxed);
                s.apply_keepalive();
                return 0;
            }
        };
        if !(1..=max).contains(&v) {
            return -EINVAL;
        }
        slot.store(v as u32, Ordering::Relaxed);
        s.apply_keepalive();
        return 0;
    }
    if level == SOL_SOCKET && (opt == SO_RCVTIMEO || opt == SO_SNDTIMEO) {
        // struct timeval: секунды и микросекунды (по 8 байт).
        if len < 16 {
            return -EINVAL;
        }
        let mut b = [0u8; 16];
        if t.proc.space.lock().read(val, &mut b).is_err() {
            return -EFAULT;
        }
        let sec = i64::from_le_bytes(b[..8].try_into().unwrap());
        let usec = i64::from_le_bytes(b[8..].try_into().unwrap());
        if sec < 0 || !(0..1_000_000).contains(&usec) {
            return -EDOM;
        }
        let us = (sec as u64)
            .saturating_mul(1_000_000)
            .saturating_add(usec as u64);
        let s = as_socket(&f);
        let slot = if opt == SO_RCVTIMEO {
            &s.rcv_timeout_us
        } else {
            &s.snd_timeout_us
        };
        slot.store(us, Ordering::Relaxed);
    }
    0
}

const ENOPROTOOPT: i64 = 92;
const IPPROTO_IP: u64 = 0;
const IPPROTO_IPV6: u64 = 41;
const IPV6_V6ONLY: u64 = 26;

/// Параметры, которые setsockopt принимает (действующие или без влияния на
/// поведение). Не принимаются и параметры, известные Linux, если молчаливый
/// успех обманул бы программу: членство в группах рассылки (рассылки нет),
/// фильтры BPF, `SO_PEEK_OFF` (меняет смысл recv с MSG_PEEK), `SO_ZEROCOPY`,
/// `TCP_ULP` (ядерный TLS: ключи пришли бы, а данные ушли открытыми),
/// `TCP_REPAIR`, параметры уровня UDP (`UDP_CORK`, `UDP_SEGMENT`, `UDP_GRO`
/// меняют границы датаграмм) — программа получает ENOPROTOOPT и обходится
/// без них.
fn accepted_option(family: u16, dgram: bool, level: u64, opt: u64) -> bool {
    match level {
        SOL_SOCKET => matches!(
            opt,
            1..=10        // SO_DEBUG … SO_OOBINLINE
            | 12..=16     // SO_PRIORITY, SO_LINGER, SO_BSDCOMPAT, SO_REUSEPORT, SO_PASSCRED
            | 18..=21     // SO_RCVLOWAT, SO_SNDLOWAT, SO_RCVTIMEO, SO_SNDTIMEO
            | 25          // SO_BINDTODEVICE (интерфейс один)
            | 29 | 32 | 33 | 35 | 36 // SO_TIMESTAMP, SO_*BUFFORCE, SO_TIMESTAMPNS, SO_MARK
            | 40 | 46 | 49 // SO_RXQ_OVFL, SO_BUSY_POLL, SO_INCOMING_CPU
        ),
        IPPROTO_IP if family != AF_UNIX => matches!(
            opt,
            1 | 2         // IP_TOS, IP_TTL
            | 8 | 10..=13 // IP_PKTINFO, IP_MTU_DISCOVER, IP_RECVERR, IP_RECVTTL, IP_RECVTOS
            | 15 | 24     // IP_FREEBIND, IP_BIND_ADDRESS_NO_PORT
            | 32..=34     // IP_MULTICAST_IF, IP_MULTICAST_TTL, IP_MULTICAST_LOOP
        ),
        IPPROTO_IPV6 if family == AF_INET6 => matches!(
            opt,
            16..=19       // IPV6_UNICAST_HOPS, IPV6_MULTICAST_IF, _HOPS, _LOOP
            | 23 | 25 | 26 // IPV6_MTU_DISCOVER, IPV6_RECVERR, IPV6_V6ONLY
            | 49 | 66 | 67 // IPV6_RECVPKTINFO, IPV6_RECVTCLASS, IPV6_TCLASS
            | 72          // IPV6_ADDR_PREFERENCES
        ),
        IPPROTO_TCP if family != AF_UNIX && !dgram => matches!(
            opt,
            1..=10        // TCP_NODELAY … TCP_WINDOW_CLAMP
            | 12 | 13     // TCP_QUICKACK, TCP_CONGESTION
            | 18 | 23 | 25 | 30 // TCP_USER_TIMEOUT, TCP_FASTOPEN, TCP_NOTSENT_LOWAT, TCP_FASTOPEN_CONNECT
        ),
        _ => false,
    }
}

/// Срок блокирующего ожидания сокета (SO_RCVTIMEO или, для записи,
/// SO_SNDTIMEO), мкс; `None` — без срока или не сокет.
pub fn timeout_us(f: &OpenFile, write: bool) -> Option<u64> {
    let FileKind::Socket(s) = &f.kind else {
        return None;
    };
    let us = if write {
        &s.snd_timeout_us
    } else {
        &s.rcv_timeout_us
    }
    .load(Ordering::Relaxed);
    (us != 0).then_some(us)
}

const SOL_SOCKET: u64 = 1;
const SO_TYPE: u64 = 3;
const SO_ERROR: u64 = 4;
const SO_SNDBUF: u64 = 7;
const SO_RCVBUF: u64 = 8;
const SO_LINGER: u64 = 13;
const SO_RCVTIMEO: u64 = 20;
const SO_SNDTIMEO: u64 = 21;
const SO_KEEPALIVE: u64 = 9;
const SO_PEERCRED: u64 = 17;
const SO_ACCEPTCONN: u64 = 30;
const SO_PROTOCOL: u64 = 38;
const SO_DOMAIN: u64 = 39;
const TCP_KEEPIDLE: u64 = 4;
const TCP_KEEPINTVL: u64 = 5;
const TCP_KEEPCNT: u64 = 6;
const EDOM: i64 = 33;

const KEEP_DEFAULT: u32 = 0;
const KEEP_ON: u32 = 1;
const KEEP_OFF: u32 = 2;
/// Keep-alive по умолчанию (RESILIENCE Т1): проба после 60 с простоя,
/// соединение мертво после 60 + 10 × 6 = 120 с молчания. Linux держит 2 ч
/// простоя — за это время NAT облака (4–6 минут) соединение уже забыл.
const KEEP_IDLE_S: u32 = 60;
const KEEP_INTVL_S: u32 = 10;
const KEEP_CNT: u32 = 6;

/// Есть ли у getsockopt ответ. Прочие параметры — отказ, как в Linux: ноль
/// вместо ответа программа приняла бы за настоящее значение (MTU 0, сосед с
/// uid 0).
fn readable_option(s: &Socket, level: u64, opt: u64) -> Result<(), i64> {
    let dgram = s.is_dgram();
    if accepted_option(s.family, dgram, level, opt) {
        return Ok(());
    }
    let known = match level {
        SOL_SOCKET if matches!(opt, SO_PEERCRED | SO_ACCEPTCONN | SO_PROTOCOL | SO_DOMAIN) => {
            return Ok(());
        }
        SOL_SOCKET => true,
        _ if s.family == AF_UNIX => false,
        // Чужой уровень у IPv4 — EOPNOTSUPP, у IPv6 — ENOPROTOOPT.
        IPPROTO_IP => true,
        IPPROTO_TCP if !dgram => true,
        _ => s.family == AF_INET6,
    };
    Err(if known { -ENOPROTOOPT } else { -EOPNOTSUPP })
}

/// Значение параметра: сколько влезло и сколько записано, как в Linux.
fn put_option(t: &Thread, addr: u64, lenp: u64, bytes: &[u8]) -> i64 {
    let mut space = t.proc.space.lock();
    let mut l = [0u8; 4];
    if space.read(lenp, &mut l).is_err() {
        return -EFAULT;
    }
    let cap = i32::from_le_bytes(l);
    if cap < 0 {
        return -EINVAL;
    }
    let n = (cap as usize).min(bytes.len());
    if space.write(addr, &bytes[..n]).is_err()
        || space.write(lenp, &(n as u32).to_le_bytes()).is_err()
    {
        return -EFAULT;
    }
    0
}

/// getsockopt: SO_TYPE, SO_ERROR (результат connect), размеры буферов,
/// SO_RCVTIMEO и SO_SNDTIMEO (struct timeval), SO_PEERCRED (struct ucred);
/// у остальных принимаемых setsockopt — 0, у неизвестных — ошибка.
pub fn getsockopt(t: &mut Thread, fd: u64, level: u64, opt: u64, val: u64, lenp: u64) -> i64 {
    let f = match sock(t, fd) {
        Ok(f) => f,
        Err(e) => return e,
    };
    if val == 0 || lenp == 0 {
        return -EFAULT;
    }
    match option_value(as_socket(&f), t.proc.pid, level, opt) {
        Ok((value, len)) => put_option(t, val, lenp, &value[..len]),
        Err(e) => e,
    }
}

/// Значение параметра для [`getsockopt`] и его длина; `pid` — спрашивающего.
pub fn option_value(
    s: &Socket,
    pid: u32,
    level: u64,
    opt: u64,
) -> Result<([u8; 16], usize), i64> {
    readable_option(s, level, opt)?;
    let mut value = [0u8; 16];
    if (level, opt) == (SOL_SOCKET, SO_PEERCRED) {
        // Локальные пары создаёт сама программа, и владелец у всех один
        // (root); без соседа Linux отвечает pid 0 и uid -1.
        let pair = s.family == AF_UNIX && matches!(*s.state.lock(), State::Pipe { .. });
        let (pid, id) = if pair { (pid, 0) } else { (0, u32::MAX) };
        value[..4].copy_from_slice(&pid.to_le_bytes());
        value[4..8].copy_from_slice(&id.to_le_bytes());
        value[8..12].copy_from_slice(&id.to_le_bytes());
        return Ok((value, 12));
    }
    if level == SOL_SOCKET && (opt == SO_RCVTIMEO || opt == SO_SNDTIMEO) {
        let us = if opt == SO_RCVTIMEO {
            &s.rcv_timeout_us
        } else {
            &s.snd_timeout_us
        }
        .load(Ordering::Relaxed);
        value[..8].copy_from_slice(&(us / 1_000_000).to_le_bytes());
        value[8..].copy_from_slice(&(us % 1_000_000).to_le_bytes());
        return Ok((value, 16));
    }
    let v: u32 = match (level, opt) {
        (SOL_SOCKET, SO_TYPE) => {
            if s.is_dgram() {
                SOCK_DGRAM as u32
            } else {
                SOCK_STREAM as u32
            }
        }
        (SOL_SOCKET, SO_ERROR) => (-s.take_error()) as u32,
        (SOL_SOCKET, SO_ACCEPTCONN) => {
            u32::from(matches!(*s.state.lock(), State::Listening { .. }))
        }
        (SOL_SOCKET, SO_DOMAIN) => u32::from(s.family),
        (SOL_SOCKET, SO_PROTOCOL) => match s.family {
            AF_INET | AF_INET6 if s.is_dgram() => IPPROTO_UDP as u32,
            AF_INET | AF_INET6 => IPPROTO_TCP as u32,
            _ => 0,
        },
        (SOL_SOCKET, SO_SNDBUF) => TX_BUFFER as u32,
        (SOL_SOCKET, SO_RCVBUF) => OUT_RX_BUFFER as u32,
        (IPPROTO_TCP, TCP_NODELAY) => u32::from(s.nodelay.load(Ordering::Relaxed)),
        (IPPROTO_IPV6, IPV6_V6ONLY) => u32::from(s.v6only.load(Ordering::Relaxed)),
        (SOL_SOCKET, SO_KEEPALIVE) => u32::from(s.keepalive_settings().0.is_some()),
        (IPPROTO_TCP, TCP_KEEPIDLE) => s.keep_idle_s.load(Ordering::Relaxed),
        (IPPROTO_TCP, TCP_KEEPINTVL) => s.keep_intvl_s.load(Ordering::Relaxed),
        (IPPROTO_TCP, TCP_KEEPCNT) => s.keep_cnt.load(Ordering::Relaxed),
        _ => 0,
    };
    value[..4].copy_from_slice(&v.to_le_bytes());
    Ok((value, 4))
}
