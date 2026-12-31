//! Асинхронный TCP поверх smoltcp и его подключение к picoserve.
//!
//! Футура, вернувшая `Pending`, регистрирует waker у сокета smoltcp: на приём
//! (данные, FIN, смена состояния) или на отправку (место в буфере, подтверждения).
//! smoltcp будит их внутри `Interface::poll`. Очередь соединений обслуживает
//! `maintain`, который исполнитель вызывает на каждой итерации.

use crate::sync::IrqMutex;
use crate::user::budget::{Charge, HeapBudget};
use crate::{config, metrics, net};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec;
use core::future::{Future, poll_fn};
use core::net::{IpAddr, Ipv6Addr};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::task::Poll;
use picoserve::io::{ErrorKind, ErrorType, Read};
use picoserve::mem::{BorrowedBuffer, BorrowedCursor};
use picoserve::time::Duration;
use picoserve::{Timeouts, Timer};
use smoltcp::iface::SocketHandle;
use smoltcp::socket::tcp::{self, State};
use smoltcp::wire::IpAddress;
use wsos_web::admission::client_net;

/// Маркер среды исполнения для обобщённых трейтов picoserve.
pub struct KernelRuntime;

#[derive(Debug)]
pub enum TcpError {
    /// Соединение сброшено или закрыто до конца записи.
    Closed,
}

impl core::fmt::Display for TcpError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TCP connection closed")
    }
}

impl core::error::Error for TcpError {}

impl picoserve::io::Error for TcpError {
    fn kind(&self) -> ErrorKind {
        ErrorKind::ConnectionReset
    }
}

/// Сокет соединения, задача которого сейчас опрашивается (см. `with_current`).
/// Станет данными ядра (через `GS`), когда задачи пойдут на нескольких ядрах.
static CURRENT: IrqMutex<Option<SocketHandle>> = IrqMutex::new("tcp current", None);

/// Опрашивает `future`, отмечая `handle` как текущее соединение. Так код, не
/// знающий о сокете (чтение файла), может сбросить соединение при ошибке.
pub async fn with_current<F: Future>(handle: SocketHandle, future: F) -> F::Output {
    let mut future = core::pin::pin!(future);
    poll_fn(|cx| {
        CURRENT.with(|current| *current = Some(handle));
        let result = future.as_mut().poll(cx);
        CURRENT.with(|current| *current = None);
        result
    })
    .await
}

/// Сбрасывает текущее соединение (RST). Вне `with_current` ничего не делает.
pub fn abort_current() {
    if let Some(handle) = CURRENT.with(|current| *current) {
        with_socket(handle, |socket| socket.abort());
    }
}

/// Сокет текущего соединения (см. `with_current`).
pub fn current_handle() -> Option<SocketHandle> {
    CURRENT.with(|current| *current)
}

/// Адрес клиента текущего соединения (см. `with_current`).
pub fn current_remote() -> Option<IpAddr> {
    let handle = CURRENT.with(|current| *current)?;
    with_socket(handle, |socket| {
        socket.remote_endpoint().map(|e| e.addr.into())
    })
}

pub fn with_socket<R>(handle: SocketHandle, f: impl FnOnce(&mut tcp::Socket<'static>) -> R) -> R {
    net::with(|net| f(net.sockets.get_mut::<tcp::Socket>(handle)))
}

/// Сокет пула и его состояние для очереди приёма.
struct PoolEntry {
    handle: SocketHandle,
    /// Сокет отдан обработчику.
    claimed: bool,
    /// Номер в порядке установки соединения, пока соединение ждёт обработчик.
    queued: Option<u64>,
    /// Клиент (адрес IPv4 или сеть /64 IPv6, [`client_net`]): с момента SYN
    /// до освобождения сокета (для лимита на IP).
    remote: Option<IpAddr>,
    /// Порт клиента: по нему узнают программу этой машины
    /// (`user::neighbours`).
    from: u16,
    /// Когда сокет перешёл в SynReceived (для тайм-аута рукопожатия), мкс.
    syn_since: Option<u64>,
    /// Номер SYN в порядке прихода: у всей пачки, принятой за один опрос
    /// сети, `syn_since` одно и то же.
    syn_seq: u64,
    /// Рукопожатие закончено, и лимит на адрес соединение пропустил: учтено
    /// в `Pool::admitted`.
    admitted: bool,
    /// Свободен: не отдан обработчику и слушает (или закрыт и вот-вот снова
    /// будет слушать) — учтён в `Pool::listening`.
    free: bool,
    /// Клиент уже закончил: прислал FIN (или соединение сброшено), а сокет
    /// ещё у обработчика — тот дописывает ответ (CloseWait), ждёт
    /// подтверждения своего FIN (LastAck) или освобождения. Учтён в
    /// `Pool::finished` — лимит на IP считает такие отдельно.
    finished: bool,
    /// Не вытесняется как молчащее (вошедший сеанс SSH: владелец не
    /// теряет консоль из-за чужих соединений, FAILURES С1).
    protected: bool,
    /// Когда соединение отдано обработчику, мкс (`should_yield`: очередь
    /// обработчиков по кругу).
    claimed_at: u64,
    /// С какого времени сокет сброшен, а RST ещё не ушёл.
    reset_at: Option<u64>,
}

/// Не применяются ли к адресу лимиты на IP: адреса этой машины (петля и
/// свои адреса: соединения программ, входной точки и терминатора TLS; снаружи
/// таких источников не бывает, `rx_martian`) и, только если ядро собрано с
/// `WSOS_TRUST_GATEWAY=1`, текущий шлюз — для NAT QEMU и VirtualBox, где все
/// клиенты приходят с его адреса (находка 11: на сервере без NAT шлюз не
/// освобождается от лимитов). В тестовой сборке — ещё сеть замеров
/// (`config::in_trusted_net`).
pub fn is_trusted(addr: IpAddr) -> bool {
    if is_local(addr) {
        return true;
    }
    let addr = addr.to_canonical();
    (config::TRUST_GATEWAY && net::gateway().map(IpAddr::V4) == Some(addr))
        || config::in_trusted_net(addr)
}

/// Доверенные балансировщики (`trusted_proxies` манифеста, RESILIENCE Т3).
static TRUSTED_PROXIES: crate::sync::IrqMutex<alloc::vec::Vec<wsos_manifest::Cidr>> =
    crate::sync::IrqMutex::new("trusted proxies", alloc::vec::Vec::new());

pub fn set_trusted_proxies(nets: alloc::vec::Vec<wsos_manifest::Cidr>) {
    *TRUSTED_PROXIES.lock() = nets;
}

/// Адрес доверенного балансировщика: его PROXY и `X-Forwarded-For`
/// принимаются, лимиты на IP и решения фильтра к нему самому не применяются
/// (за ним многие клиенты; лимиты — по их адресам из PROXY и XFF).
pub fn is_trusted_proxy(addr: IpAddr) -> bool {
    let addr = addr.to_canonical();
    TRUSTED_PROXIES.lock().iter().any(|n| n.contains(addr))
}

/// Настоящий адрес клиента соединения `handle` (из PROXY protocol, когда
/// соединение пришло от терминатора TLS): справедливая доля и вытеснение в
/// пуле считают его, а не адрес терминатора.
pub fn set_client(handle: SocketHandle, addr: IpAddr) {
    POOLS.with(|pools| {
        if let Some((pool, i)) = locate(pools, handle) {
            pool.set_remote(i, Some(client_net(addr)));
        }
    });
}

/// Исходящие соединения терминатора TLS к входной точке (аудит 8 декабря
/// 2026, находка 3): только им входная точка верит строку PROXY — адрес
/// клиента и HTTPS. Признак «соединение с этой же машины» не годится: к
/// своему адресу может подключиться любая программа, у которой `outbound`
/// его покрывает (`*:80`, своя сеть). Отмечает ядро при `connect` процесса
/// терминатора (`user/socket.rs`), снимает — перед удалением сокета.
static PROXY_SENDERS: IrqMutex<alloc::vec::Vec<SocketHandle>> =
    IrqMutex::new("tcp proxy senders", alloc::vec::Vec::new());

/// Сокет терминатора `handle` может слать входной точке PROXY.
pub fn trust_proxy_sender(handle: SocketHandle) {
    PROXY_SENDERS.lock().push(handle);
}

/// Сокет удаляется: его номер в наборе smoltcp достанется другому.
pub fn forget_proxy_sender(handle: SocketHandle) {
    PROXY_SENDERS.lock().retain(|&h| h != handle);
    PROGRAM_SENDERS.lock().retain(|&(h, _)| h != handle);
}

/// Пришло ли соединение входной точки `handle` от отмеченного сокета
/// терминатора: адрес и порт другой стороны — свой адрес отмеченного
/// сокета, его удалённый порт — порт этого соединения. Локальный порт
/// занят одним сокетом машины, пока тот не удалён (`local_port_in_use`).
pub fn from_proxy_sender(handle: SocketHandle) -> bool {
    let senders = PROXY_SENDERS.lock().clone();
    if senders.is_empty() {
        return false;
    }
    net::with(|n| {
        let endpoints = |h: SocketHandle| {
            let t = n.sockets.try_get::<tcp::Socket>(h)?;
            Some((t.local_endpoint()?, t.remote_endpoint()?))
        };
        let Some((local, remote)) = endpoints(handle) else {
            return false;
        };
        senders
            .iter()
            .filter_map(|&h| endpoints(h))
            .any(|(their_local, their_remote)| their_local == remote && their_remote == local)
    })
}

/// Исходящие соединения программ к портам входной точки этой машины: сокет и
/// номер имени в [`PROGRAMS`]. Адрес у них у всех один, свой, поэтому лимиты
/// входной точки считают такие по программе ([`program_key`]).
static PROGRAM_SENDERS: IrqMutex<alloc::vec::Vec<(SocketHandle, u16)>> =
    IrqMutex::new("tcp program senders", alloc::vec::Vec::new());
static PROGRAMS: IrqMutex<alloc::vec::Vec<alloc::string::String>> =
    IrqMutex::new("tcp program names", alloc::vec::Vec::new());

/// Сокет `handle` программы `name` соединяется с входной точкой машины.
pub fn note_program_sender(handle: SocketHandle, name: &str) {
    let n = {
        let mut names = PROGRAMS.lock();
        match names.iter().position(|p| p == name) {
            Some(i) => i,
            None => {
                names.push(name.into());
                names.len() - 1
            }
        }
    };
    PROGRAM_SENDERS.lock().push((handle, n as u16));
}

/// Под каким адресом считать соединение с этой же машины с порта `port`:
/// свой адрес на программу, `None` — соединение не от программы (терминатор
/// TLS, ядро). Адреса — из 0100::/8: настоящих клиентов с такими не бывает
/// (RFC 4291), у каждой программы своя сеть /64, как их считают лимиты.
pub fn program_key(addr: IpAddr, port: u16) -> Option<IpAddr> {
    if !is_local(addr) {
        return None;
    }
    let senders = PROGRAM_SENDERS.lock().clone();
    if senders.is_empty() {
        return None;
    }
    let n = net::with(|n| {
        // Локальный порт занят одним сокетом машины (`local_port_in_use`).
        senders.iter().find_map(|&(h, program)| {
            let t = n.sockets.try_get::<tcp::Socket>(h)?;
            (t.local_endpoint()?.port == port).then_some(program)
        })
    })?;
    Some(core::net::Ipv6Addr::new(0x100, 0x5753, 0x4F53, n, 0, 0, 0, 1).into())
}

/// Есть ли соединение, пришедшее на `port` с `addr:remote_port`: им входная
/// точка сверяет адрес клиента из PROXY терминатора TLS. Рукопожатие TCP
/// должно завершиться: у полуоткрытого адрес может быть поддельным. Поиск —
/// перебором сокетов, раз на соединение терминатора; дальше —
/// [`ClientConn::alive`].
pub fn client_connected(port: u16, addr: IpAddr, remote_port: u16) -> Option<ClientConn> {
    let (addr, remote) = (addr.to_canonical(), remote_port);
    net::with(|n| {
        n.sockets.iter().find_map(|(handle, s)| {
            let smoltcp::socket::Socket::Tcp(t) = s else {
                return None;
            };
            let conn = ClientConn {
                handle,
                port,
                addr,
                remote,
            };
            conn.is(t).then_some(conn)
        })
    })
}

/// Соединение клиента с терминатором TLS, найденное [`client_connected`].
#[derive(Clone, Copy)]
pub struct ClientConn {
    handle: SocketHandle,
    port: u16,
    addr: IpAddr,
    remote: u16,
}

impl ClientConn {
    /// Клиент ещё подключён (закрыл свою сторону — тоже: ответа он ждёт).
    /// Номер сокета мог достаться другому, поэтому адреса сверяются снова.
    pub fn alive(&self) -> bool {
        net::with(|n| {
            n.sockets
                .try_get::<tcp::Socket>(self.handle)
                .is_some_and(|t| self.is(t))
        })
    }

    fn is(&self, t: &tcp::Socket) -> bool {
        !matches!(
            t.state(),
            State::Closed | State::Listen | State::SynSent | State::SynReceived | State::TimeWait
        ) && t.local_endpoint().is_some_and(|e| e.port == self.port)
            && t.remote_endpoint().is_some_and(|e| {
                e.port == self.remote && IpAddr::from(e.addr).to_canonical() == self.addr
            })
    }
}

/// Адрес этой машины ([`net::own::is_own`]).
pub fn is_local(addr: IpAddr) -> bool {
    net::own::is_own(addr)
}

/// Может ли клиент занять сокет порта: сосед — в пределах своей доли
/// (`user::neighbours`), остальные — всегда.
pub fn may_land(port: u16, client: smoltcp::wire::IpEndpoint) -> bool {
    !is_local(client.addr.into()) || crate::user::neighbours::may_land(port, client.port)
}

/// На каких адресах слушает пул. Ни один не привязан к адресу интерфейса:
/// адресов несколько, и они меняются (DHCP, SLAAC), а сокет smoltcp слушает
/// либо один адрес, либо все — поэтому все, с отбором по адресу назначения
/// SYN ([`Listen::filter`], `set_listen_filter`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Listen {
    /// Любой адрес: сервер и SSH ядра.
    Any,
    /// Любой адрес, но только соединения с этой же машины (порт программы,
    /// закрытый снаружи): остальные сбрасываются.
    Local,
    /// Только петля (127.0.0.1, `::1`): порт программы за входной точкой.
    Loopback,
    /// Любой адрес, кроме петли: входная точка (порт тот же, что у
    /// программы на 127.0.0.1) — основной, дополнительные и IPv6.
    Public,
}

/// Какие семейства адресов принимает сокет программы.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Stack {
    /// `AF_INET6`: и IPv6, и IPv4.
    Dual,
    /// `AF_INET`.
    V4,
    /// `AF_INET6` с `IPV6_V6ONLY`.
    V6,
}

impl Listen {
    /// С каких и на какие адреса (клиент, назначение) принимают сокеты пула.
    /// [`Listen::Local`] чужому адресу отвечает как закрытый порт: SYN-ACK и
    /// следом RST показывали бы снаружи порты программ.
    fn filter(self, stack: Stack) -> Option<fn(IpAddress, IpAddress) -> bool> {
        fn loopback(a: IpAddress) -> bool {
            IpAddr::from(a).is_loopback()
        }
        fn is_v4(a: IpAddress) -> bool {
            matches!(a, IpAddress::Ipv4(_))
        }
        fn own(a: IpAddress) -> bool {
            is_local(a.into())
        }
        match (self, stack) {
            (Listen::Any, Stack::Dual) => None,
            (Listen::Any, Stack::V4) => Some(|_, a| is_v4(a)),
            (Listen::Any, Stack::V6) => Some(|_, a| !is_v4(a)),
            (Listen::Local, Stack::Dual) => Some(|from, _| own(from)),
            (Listen::Local, Stack::V4) => Some(|from, a| own(from) && is_v4(a)),
            (Listen::Local, Stack::V6) => Some(|from, a| own(from) && !is_v4(a)),
            (Listen::Loopback, Stack::Dual) => Some(|_, a| loopback(a)),
            (Listen::Loopback, Stack::V4) => Some(|_, a| is_v4(a) && loopback(a)),
            (Listen::Loopback, Stack::V6) => Some(|_, a| !is_v4(a) && loopback(a)),
            (Listen::Public, _) => Some(|_, a| !loopback(a)),
        }
    }
}

/// Очередь порта, к которому ходят только соседи по машине: сокетов в ней
/// столько, сколько ждёт соединений, и [`SPARE`] сверх них. О соединении ядро
/// знает раньше его SYN ([`make_room`]). Прежде каждый порт сразу занимал
/// очередь целиком, и программе с двумя сотнями портов не хватало кучи.
pub struct Growth {
    /// Сокетов, не больше.
    pub most: usize,
    /// Кучи на сокет.
    pub each: u64,
    pub budget: Arc<HeapBudget>,
    /// Сокеты сверх [`FIRST`] и запись о них; первые оплатил слушатель.
    extra: usize,
    paid: Option<Charge>,
}

/// С чего начинает очередь, которая растёт.
pub const FIRST: usize = 2;
/// Сокетов сверх ждущих: сброшенный ещё занят, пока не уйдёт RST.
const SPARE: usize = 2;

impl Growth {
    pub fn new(most: usize, each: u64, budget: Arc<HeapBudget>) -> Self {
        Self {
            most,
            each,
            budget,
            extra: 0,
            paid: None,
        }
    }

    /// Сколько сокетов нужно, когда ждут `waiting` соединений.
    fn target(&self, waiting: usize) -> usize {
        (waiting + SPARE).clamp(FIRST, self.most.max(FIRST))
    }
}

struct Pool {
    entries: alloc::vec::Vec<PoolEntry>,
    /// Номер записи по дескриптору сокета.
    slot: BTreeMap<SocketHandle, usize>,
    /// Установленные соединения, ждущие обработчик: номер прихода → сокет.
    queue: BTreeMap<u64, SocketHandle>,
    /// Сокетов с адресом клиента, вместе с полуоткрытыми.
    used_total: usize,
    /// Из них законченных клиентом (`PoolEntry::finished`), по адресам.
    finished: BTreeMap<IpAddr, usize>,
    /// Отданных обработчикам, по адресам клиента (вытеснение и уступка).
    claimed_by: BTreeMap<Option<IpAddr>, usize>,
    claimed_total: usize,
    /// Свободных сокетов (`PoolEntry::free`).
    listening: usize,
    /// Полуоткрытых (`PoolEntry::syn_since`).
    half_open: usize,
    /// Они же по адресам, давние — первыми: свой предел на адрес
    /// (`evict_half_open_of`).
    half_open_by: BTreeSet<(IpAddr, u64, SocketHandle)>,
    /// Соединений после рукопожатия по адресам (IPv6 — по сетям /64) — лимит на
    /// адрес и справедливая доля. Полуоткрытые
    /// в нём не считаются: их адрес ничем не подтверждён, и поддельные SYN от
    /// имени клиента закрывали бы ему порт (аудит 21 декабря 2026, С-2), а с
    /// чужих адресов — уменьшали бы долю каждого.
    admitted: BTreeMap<IpAddr, usize>,
    admitted_total: usize,
    next_seq: u64,
    port: u16,
    /// Размеры буферов сокетов (для замены сокета, отданного программе).
    buffers: (usize, usize),
    /// С какой ёмкости начинает буфер отправки и чей предел тратит выросший:
    /// у пулов программ.
    start: Option<TxStart>,
    /// Рост очереди по надобности ([`Growth`]).
    growth: Option<Growth>,
    /// Сокетов пула с одного IP, не больше (см. `maintain`). Сокеты ядра
    /// остаются в пуле, пока соединение обслуживается, поэтому лимит
    /// учитывает и принятые соединения, не только ждущие.
    per_ip: usize,
    listen: Listen,
    /// Отбор по адресу назначения ([`Listen::filter`]) — и новым сокетам.
    filter: Option<fn(IpAddress, IpAddress) -> bool>,
    /// Обработчики, ждущие соединение из очереди.
    acceptors: alloc::vec::Vec<core::task::Waker>,
    /// Сколько обработчиков ждут в [`TcpConn::accept`], вместе с уже
    /// разбуженными: те заберут соединение из очереди при ближайшем опросе, и
    /// молчащие не должны уступать ему место.
    waiting: usize,
    /// Свободные обработчики, если их считает владелец пула (входная точка:
    /// одна задача приёма на порт, обработчик — на соединение). Без счёта
    /// свободный обработчик — тот, кто ждёт в `accept` (`waiting`).
    free_handlers: usize,
    /// Режим SYN cookies: с какого времени и с какого числа cookie, выданных
    /// портом, идёт счёт, не кончился ли флуд ([`update_cookie_mode`]).
    cookies_since: (u64, u64),
}

fn bump<K: Ord>(map: &mut BTreeMap<K, usize>, key: K, up: bool) {
    if up {
        *map.entry(key).or_insert(0) += 1;
    } else if let alloc::collections::btree_map::Entry::Occupied(mut e) = map.entry(key) {
        *e.get_mut() -= 1;
        if *e.get() == 0 {
            e.remove();
        }
    }
}

/// Учёт пула ведётся на ходу: поля записи, от которых зависят счётчики,
/// меняются только здесь. Тогда `accept`, освобождение, уступка и
/// справедливая доля не обходят пул — при тысячах сокетов обход на каждое
/// событие съедал CPU 0 (этап 11а: 2 048 сокетов — минус 39% коротких
/// запросов, `maintain` — 19% профиля).
impl Pool {
    /// Есть ли обработчик, который возьмёт соединение из очереди. Не по
    /// `acceptors`: приход соединения забирает оттуда wakers, и до опроса
    /// разбуженных список пуст, хотя свободны все.
    fn has_free_handler(&self) -> bool {
        self.waiting > 0 || self.free_handlers > 0
    }

    fn new(
        port: u16,
        buffers: (usize, usize),
        per_ip: usize,
        listen: Listen,
        stack: Stack,
    ) -> Self {
        Pool {
            entries: alloc::vec::Vec::new(),
            slot: BTreeMap::new(),
            queue: BTreeMap::new(),
            used_total: 0,
            finished: BTreeMap::new(),
            claimed_by: BTreeMap::new(),
            claimed_total: 0,
            listening: 0,
            half_open: 0,
            cookies_since: (0, 0),
            half_open_by: BTreeSet::new(),
            admitted: BTreeMap::new(),
            admitted_total: 0,
            next_seq: 0,
            port,
            buffers,
            start: None,
            growth: None,
            per_ip,
            listen,
            filter: listen.filter(stack),
            acceptors: alloc::vec::Vec::new(),
            waiting: 0,
            free_handlers: 0,
        }
    }

    /// Вклад записи `i` в счётчики: добавить (`up`) или убрать.
    fn account(&mut self, i: usize, up: bool) {
        let e = &self.entries[i];
        let (remote, claimed, queued, free, syn, handle) = (
            e.remote,
            e.claimed,
            e.queued,
            e.free,
            e.syn_since.is_some(),
            e.handle,
        );
        let finished = e.finished;
        let (admitted, seq) = (e.admitted, e.syn_seq);
        if let Some(addr) = remote {
            if admitted {
                bump(&mut self.admitted, addr, up);
                if up {
                    self.admitted_total += 1
                } else {
                    self.admitted_total -= 1
                }
            }
            if syn {
                if up {
                    self.half_open_by.insert((addr, seq, handle));
                } else {
                    self.half_open_by.remove(&(addr, seq, handle));
                }
            }
            // Из допущенных: иначе законченных бывает больше, чем `admitted`
            // (адрес соединения уточнили уже после его FIN).
            if finished && admitted {
                bump(&mut self.finished, addr, up);
            }
            if up {
                self.used_total += 1
            } else {
                self.used_total -= 1
            }
        }
        if claimed {
            bump(&mut self.claimed_by, remote, up);
            if up {
                self.claimed_total += 1
            } else {
                self.claimed_total -= 1
            }
        }
        if let Some(seq) = queued {
            if up {
                self.queue.insert(seq, handle);
            } else {
                self.queue.remove(&seq);
            }
        }
        if free {
            if up {
                self.listening += 1
            } else {
                self.listening -= 1
            }
        }
        if syn {
            if up {
                self.half_open += 1
            } else {
                self.half_open -= 1
            }
        }
    }

    fn update(&mut self, i: usize, f: impl FnOnce(&mut PoolEntry)) {
        self.account(i, false);
        f(&mut self.entries[i]);
        self.account(i, true);
    }

    fn set_remote(&mut self, i: usize, remote: Option<IpAddr>) {
        if self.entries[i].remote != remote {
            self.update(i, |e| {
                e.remote = remote;
                e.admitted = false;
            });
        }
    }

    fn set_queued(&mut self, i: usize, queued: Option<u64>) {
        if self.entries[i].queued != queued {
            self.update(i, |e| e.queued = queued);
        }
    }

    fn set_free(&mut self, i: usize, free: bool) {
        if self.entries[i].free != free {
            self.update(i, |e| e.free = free);
        }
    }

    fn set_syn(&mut self, i: usize, since: Option<u64>) {
        if self.entries[i].syn_since != since {
            let seq = self.next_seq;
            self.next_seq += 1;
            self.update(i, |e| {
                e.syn_since = since;
                e.syn_seq = seq;
            });
        }
    }

    fn push(&mut self, entry: PoolEntry) {
        let i = self.entries.len();
        self.slot.insert(entry.handle, i);
        self.entries.push(entry);
        self.account(i, true);
    }

    fn swap_remove(&mut self, i: usize) -> PoolEntry {
        self.account(i, false);
        let entry = self.entries.swap_remove(i);
        self.slot.remove(&entry.handle);
        if let Some(moved) = self.entries.get(i) {
            self.slot.insert(moved.handle, i);
        }
        entry
    }

    /// Обработчик берёт самое раннее установленное соединение.
    fn claim_oldest(&mut self) -> Option<SocketHandle> {
        let (_, handle) = self.queue.first_key_value()?;
        let i = self.slot[handle];
        let now = crate::time::uptime_us();
        self.update(i, |e| {
            e.claimed = true;
            e.queued = None;
            e.free = false;
            e.claimed_at = now;
        });
        Some(self.entries[i].handle)
    }

    /// Запись соединения, которое сервер примет следующим ([`has_ready`]).
    fn pick(&self, room: usize) -> Option<usize> {
        let at = |h: &SocketHandle| self.slot[h];
        let waiting = self.queue.values().map(|h| self.entries[at(h)].from);
        let n = crate::user::neighbours::pick(self.port, waiting, room)?;
        self.queue.values().nth(n).map(at)
    }

    /// Справедливая доля отданных обработчикам: `⌈занято / адресов⌉`.
    fn claimed_fair(&self) -> usize {
        self.claimed_total.div_ceil(self.claimed_by.len().max(1))
    }
}

fn locate(pools: &mut [Pool], handle: SocketHandle) -> Option<(&mut Pool, usize)> {
    pools
        .iter_mut()
        .find_map(|p| p.slot.get(&handle).copied().map(|i| (p, i)))
}

/// Пулы сокетов, по одному на порт (HTTP, SSH).
static POOLS: IrqMutex<alloc::vec::Vec<Pool>> = IrqMutex::new("tcp pools", alloc::vec::Vec::new());

/// Создаёт пул из `count` сокетов с буферами `rx`/`tx` байт, все слушают `port`.
///
/// У smoltcp нет очереди ожидания: слушающий сокет принимает одно соединение.
/// Поэтому сокетов больше, чем обработчиков, и установленные соединения ждут
/// в пуле, пока обработчик не освободится.
pub fn init_pool(count: usize, port: u16, rx: usize, tx: usize) {
    init_pool_with_limit(
        count,
        port,
        rx,
        tx,
        config::PER_IP_MAX_CONNECTIONS,
        Listen::Any,
    );
}

/// Как `init_pool`, с лимитом сокетов пула на один IP `per_ip` и адресом.
pub fn init_pool_with_limit(
    count: usize,
    port: u16,
    rx: usize,
    tx: usize,
    per_ip: usize,
    listen: Listen,
) {
    create_pool(
        count,
        Pool::new(port, (rx, tx), per_ip, listen, Stack::Dual),
    );
}

/// Начальная ёмкость буфера отправки и предел программы на выросшие
/// (`Socket::set_tx_start`).
pub type TxStart = (usize, Arc<tcp::RxAllowance>);

/// Пул слушающего сокета программы.
#[allow(clippy::too_many_arguments)]
pub fn init_program_pool(
    count: usize,
    port: u16,
    rx: usize,
    tx: usize,
    per_ip: usize,
    listen: Listen,
    stack: Stack,
    start: TxStart,
    growth: Option<Growth>,
) {
    let mut pool = Pool::new(port, (rx, tx), per_ip, listen, stack);
    pool.start = Some(start);
    pool.growth = growth;
    create_pool(count, pool);
}

/// Программа этой машины соединяется с портом `port`, её SYN ещё не ушёл:
/// растущей очереди добавляет недостающие сокеты.
pub fn make_room(port: u16) {
    loop {
        let need = POOLS.with(|pools| {
            let pool = find(pools, port, false)?;
            let g = pool.growth.as_ref()?;
            let target = g.target(crate::user::neighbours::waiting(port));
            (pool.entries.len() < target)
                .then(|| (g.budget.clone(), g.each, g.most, pool.buffers, pool.start.clone()))
        });
        let Some((budget, each, most, (rx, tx), start)) = need else {
            return;
        };
        let paid = budget.charge_queue(each);
        let room = paid.and_then(|paid| Some((paid, crate::memory::try_zeroed(rx)?)));
        let Some((paid, rx)) = room else {
            // Кучи нет: соединения ждут места в той очереди, какая есть.
            let have = POOLS.with(|pools| find(pools, port, false).map(|p| p.entries.len()));
            if let Some(have) = have {
                crate::user::neighbours::resize(port, have);
            }
            return;
        };
        let mut paid = Some(paid);
        let entry = new_entry(rx, tx, start.as_ref());
        let now = crate::time::uptime_us();
        // `Some` — порт закрыли: сокет не нужен.
        let unused = POOLS.with(|pools| {
            let Some(pool) = find(pools, port, false) else {
                return Some(entry.handle);
            };
            let Some(g) = pool.growth.as_mut() else {
                return Some(entry.handle);
            };
            g.extra += 1;
            match (&mut g.paid, &mut paid) {
                (Some(all), Some(more)) => all.absorb(more),
                (none, more) => *none = more.take(),
            }
            pool.push(entry);
            // Слушает сразу: SYN уйдёт раньше ближайшего обхода.
            let i = pool.entries.len() - 1;
            net::with(|n| visit(pool, i, n, now));
            None
        });
        // Запись сбрасывается вне замка: сброс будит ждущих.
        drop(paid);
        if let Some(handle) = unused {
            net::with(|net| {
                net.sockets.get_mut::<tcp::Socket>(handle).release_buffers();
                net.sockets.remove(handle);
            });
            return;
        }
        crate::user::neighbours::resize(port, most);
    }
}

/// Предел сокетов пула `port` на один адрес; открытых соединений не рвёт.
pub fn set_per_ip(port: u16, per_ip: usize) {
    POOLS.with(|pools| {
        for p in pools.iter_mut().filter(|p| p.port == port) {
            p.per_ip = per_ip;
        }
    });
}

fn create_pool(count: usize, mut pool: Pool) {
    let port = pool.port;
    for _ in 0..count {
        pool.push(new_entry(vec![0; pool.buffers.0], pool.buffers.1, pool.start.as_ref()));
    }
    POOLS.with(|pools| {
        pools.push(pool);
        mark_pool_ports(pools, port);
    });
    MAINTAIN_FULL.store(true, Ordering::Release);
    mark_dirty();
    maintain();
}

/// [`config::TCP_UNACKED_S`].
pub const UNACKED: smoltcp::time::Duration =
    smoltcp::time::Duration::from_secs(config::TCP_UNACKED_S);

fn new_entry(rx: alloc::vec::Vec<u8>, tx: usize, start: Option<&TxStart>) -> PoolEntry {
    let rx_len = rx.len();
    let rx_buf = tcp::SocketBuffer::new(rx);
    // Буфер отправки — по требованию (`net/txbuf.rs`): берётся при записи
    // ответа и возвращается, когда клиент подтвердил все данные.
    let mut socket = if config::TX_LAZY {
        let mut socket = tcp::Socket::new(rx_buf, tcp::SocketBuffer::new(vec![]));
        socket.set_tx_lazy(tx);
        if let Some((size, allowance)) = start {
            socket.set_tx_start(*size, allowance.clone());
        }
        socket
    } else {
        tcp::Socket::new(rx_buf, tcp::SocketBuffer::new(vec![0; tx]))
    };
    socket.set_unacked_timeout(Some(UNACKED));
    // Без Nagle, как `tcp_nodelay on` у nginx: иначе хвост ответа длиннее
    // сегмента ждёт ACK, а клиент откладывает ACK (у Linux до 40 мс) — у
    // shop.js четверть запросов шла 27–48 мс при любой нагрузке. Программа,
    // принявшая сокет, может вернуть Nagle через `TCP_NODELAY` = 0.
    socket.set_nagle_enabled(false);
    // Простые страницы и консоль тела запросов не принимают.
    if (config::GATEWAY_RX_BUFFER..config::RX_GROW).contains(&rx_len) {
        socket.set_rx_grow(config::RX_GROW);
        socket.set_rx_wide(config::RX_WIDE);
    }
    // Консоль и простые страницы (буфер приёма меньше) больших ответов не
    // дают. Терминатору TLS большой буфер нужен уже на 64 КиБ: с обвязкой
    // записей ответ в обычный не помещается, и хвост ждал бы ACK.
    if (config::GATEWAY_TX_BUFFER..config::TX_GROW).contains(&tx)
        && rx_len >= config::GATEWAY_RX_BUFFER
    {
        socket.set_tx_grow(config::TX_GROW);
        socket.set_tx_wide(config::TX_WIDE);
        socket.set_tx_low(config::TX_LOW);
    }
    let handle = net::with(|net| net.sockets.add(socket));
    // Новый сокет закрыт: начать слушать — на ближайшем обходе.
    touch(handle);
    PoolEntry {
        handle,
        claimed: false,
        queued: None,
        remote: None,
        from: 0,
        syn_since: None,
        syn_seq: 0,
        admitted: false,
        free: false,
        finished: false,
        protected: false,
        claimed_at: 0,
        reset_at: None,
    }
}

/// Есть ли пул у порта (порт занят). Пул входной точки (`Listen::Public`)
/// порт не занимает: на 127.0.0.1 его слушает программа.
pub fn pool_exists(port: u16) -> bool {
    POOLS.with(|pools| {
        pools
            .iter()
            .any(|p| p.port == port && p.listen != Listen::Public)
    })
}

/// Занят ли локальный порт открытым сокетом TCP (исходящие соединения ядра и
/// программ, включая TIME-WAIT): новый `connect` с тем же портом к тому же
/// адресу дал бы второй сокет с той же четвёркой.
///
/// Сокеты пула входной точки (`Listen::Public`) не считаются: они на внешних
/// адресах, а программа слушает тот же порт на 127.0.0.1. Иначе соединения
/// клиентов, принятые, пока программа запускается или перезапускается после
/// падения, не давали бы ей занять порт (`EADDRINUSE`).
pub fn local_port_in_use(port: u16) -> bool {
    port_used_by(port, false)
}

/// Для `bind` на заданный порт (FAILURES П13): закрывающиеся сокеты
/// (FIN-WAIT, CLOSING, TIME-WAIT, LAST-ACK) порт не держат — их четвёрки
/// не пересекаются с новым слушающим сокетом, а перезапущенный терминатор
/// TLS иначе получал `EADDRINUSE` на 443 до 10 с после выхода прежнего.
pub fn local_port_bound(port: u16) -> bool {
    port_used_by(port, true)
}

fn port_used_by(port: u16, skip_closing: bool) -> bool {
    // Свободный порт — обычный случай каждого `connect`: перебор без выделения
    // памяти, пулы нужны только занятому.
    let holders: alloc::vec::Vec<SocketHandle> = net::with(|n| {
        n.sockets
            .iter()
            .filter(|(_, s)| match s {
                smoltcp::socket::Socket::Tcp(t) => {
                    let closing = matches!(
                        t.state(),
                        State::FinWait1
                            | State::FinWait2
                            | State::Closing
                            | State::TimeWait
                            | State::LastAck
                    );
                    t.local_endpoint().is_some_and(|e| e.port == port)
                        && t.state() != State::Closed
                        && !(skip_closing && closing)
                }
                _ => false,
            })
            .map(|(h, _)| h)
            .collect()
    });
    !holders.is_empty()
        && POOLS.with(|pools| {
            let public = |h| pools.iter().any(|p| p.listen == Listen::Public && p.slot.contains_key(h));
            !holders.iter().all(public)
        })
}

/// Пул порта с адресом `listen` (у порта программы за входной точкой их два).
/// Порты, у которых есть пул (бит на порт): SYN без свободного сокета на
/// такой порт smoltcp отбрасывает молча (`set_syn_drop_policy`), как Linux
/// при полной очереди `accept`, — клиент повторит SYN через секунду. RST
/// вместо этого — сразу отказ клиенту и, у `wrk` и браузеров, новое
/// соединение: при 320 клиентах на ~160 сокетов пула — сотни тысяч отказов
/// в секунду (стенд этапа 11а).
///
/// Отдельно — порты для каждого класса адресов ([`syn_class`]): программа,
/// соединяясь с `localhost`, пробует `::1`, и если порт слушает сокет
/// `AF_INET`, нужен отказ — по нему она переходит к 127.0.0.1, а молчание
/// ждала бы до своего тайм-аута. И порт, закрытый для чужих, снаружи
/// отвечает как закрытый.
static POOL_PORTS: [[AtomicU64; 1024]; CLASSES] =
    [const { [const { AtomicU64::new(0) }; 1024] }; CLASSES];

/// Класс соединения: семейство адреса назначения и откуда оно — снаружи, от
/// этой машины на петлю или на другой свой адрес.
const CLASSES: usize = 6;

fn syn_class(src: IpAddress, dst: IpAddress) -> usize {
    let from = if !is_local(src.into()) {
        0
    } else if IpAddr::from(dst).is_loopback() {
        1
    } else {
        2
    };
    from * 2 + usize::from(matches!(dst, IpAddress::Ipv6(_)))
}

/// Пример адресов каждого класса: клиент и назначение.
const SAMPLES: [(IpAddr, IpAddr); CLASSES] = {
    const LOCAL4: IpAddr = IpAddr::V4(core::net::Ipv4Addr::LOCALHOST);
    const LOCAL6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);
    const ANY4: IpAddr = IpAddr::V4(core::net::Ipv4Addr::UNSPECIFIED);
    const ANY6: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
    [
        (ANY4, ANY4),
        (ANY6, ANY6),
        (LOCAL4, LOCAL4),
        (LOCAL6, LOCAL6),
        (LOCAL4, ANY4),
        (LOCAL6, ANY6),
    ]
};

fn mark_pool_ports(pools: &[Pool], port: u16) {
    let bit = 1u64 << (port % 64);
    for (words, (src, dst)) in POOL_PORTS.iter().zip(SAMPLES) {
        let word = &words[usize::from(port / 64)];
        let accepts = |p: &Pool| p.filter.is_none_or(|f| f(src.into(), dst.into()));
        if pools.iter().any(|p| p.port == port && accepts(p)) {
            word.fetch_or(bit, Ordering::Relaxed);
        } else {
            word.fetch_and(!bit, Ordering::Relaxed);
        }
    }
}

fn listens(class: usize, port: u16) -> bool {
    POOL_PORTS[class][usize::from(port / 64)].load(Ordering::Relaxed) & (1u64 << (port % 64)) != 0
}

/// Открыт ли порт снаружи: без локов, для фильтра кадров.
pub fn is_open(port: u16) -> bool {
    listens(0, port) || listens(1, port)
}

/// Слушает ли порт пул, который берёт клиентов с `src` на адрес `dst`.
pub fn has_pool(src: IpAddress, dst: IpAddress, port: u16) -> bool {
    listens(syn_class(src, dst), port)
}

/// Политика для smoltcp: SYN на порт с пулом без свободного сокета — молча.
pub fn syn_drop_policy(src: IpAddress, dst: IpAddress, port: u16) -> bool {
    let hit = has_pool(src, dst, port);
    if hit {
        metrics::SYN_DROPPED_FULL.inc();
    }
    hit
}

fn find(pools: &mut [Pool], port: u16, public: bool) -> Option<&mut Pool> {
    pools
        .iter_mut()
        .find(|p| p.port == port && (p.listen == Listen::Public) == public)
}

/// Свободных обработчиков у публичного пула `port` (входная точка): пока
/// они есть, соединения в очереди ждут задачу приёма, а не уступки чужих
/// keep-alive.
pub fn set_free_handlers(port: u16, free: usize) {
    POOLS.with(|pools| {
        if let Some(pool) = find(pools, port, true) {
            pool.free_handlers = free;
        }
    });
}

/// Удаляет пул порта: соединения в очереди сбрасываются, сокеты освобождаются.
/// Для пулов программ (у них нет отданных обработчикам сокетов). `heap` —
/// запись слушателя, `each` — доля одного сокета: сокеты, которым ещё уходит
/// RST, оплачены, пока не освободятся.
pub fn remove_pool(port: u16, mut heap: Option<Charge>, each: u64) {
    let pool = POOLS.with(|pools| {
        let i = pools
            .iter()
            .position(|p| p.port == port && p.listen != Listen::Public)?;
        let pool = pools.remove(i);
        mark_pool_ports(pools, port);
        if !pools.iter().any(|p| p.port == port) {
            COOKIE_PORTS[usize::from(port / 64)].fetch_and(!(1u64 << (port % 64)), Ordering::Relaxed);
        }
        Some(pool)
    });
    if let Some(mut pool) = pool {
        if let Some((all, more)) =
            heap.as_mut().zip(pool.growth.as_mut().and_then(|g| g.paid.as_mut()))
        {
            all.absorb(more);
        }
        // Клиенту, для которого соединение установлено, — RST: его запрос уже
        // подтверждён, и без сброса он ждал бы ответа вечно.
        let mut resets = alloc::vec::Vec::new();
        net::with(|net| {
            for e in &pool.entries {
                let socket = net.sockets.get_mut::<tcp::Socket>(e.handle);
                // У сброшенного сокета собеседник есть, пока не ушёл RST.
                let open = !matches!(socket.state(), State::Listen | State::SynReceived);
                if open && socket.remote_endpoint().is_some() {
                    socket.abort();
                    resets.push(e.handle);
                } else {
                    socket.release_buffers();
                    net.sockets.remove(e.handle);
                }
            }
        });
        if !resets.is_empty() {
            // Остальное — программе сразу: она может слушать порт снова.
            let rest = heap
                .as_mut()
                .and_then(|h| h.split_above(resets.len() as u64 * each));
            drop(rest);
            crate::executor::spawn(async move {
                crate::timer::sleep_ms(RESET_WAIT_US / 1000).await;
                net::with(|net| {
                    for handle in resets {
                        net.sockets.get_mut::<tcp::Socket>(handle).release_buffers();
                        net.sockets.remove(handle);
                    }
                });
                drop(heap);
            });
        }
        metrics::CONN_QUEUED.sub(pool.queue.len() as u64);
        mark_dirty();
    }
}

/// Есть ли у пула порта соединение, которое сервер может принять: кучи у него
/// ещё на `room` соединений, и часть её обещана другим программам
/// ([`neighbours::pick`]).
///
/// [`neighbours::pick`]: crate::user::neighbours::pick
pub fn has_ready(port: u16, room: usize) -> bool {
    POOLS.with(|pools| find(pools, port, false).is_some_and(|p| p.pick(room).is_some()))
}

/// Есть ли у пула порта установленное соединение в очереди.
pub fn has_queued(port: u16) -> bool {
    POOLS.with(|pools| {
        pools
            .iter()
            .find(|p| p.port == port && p.listen != Listen::Public)
            .is_some_and(|p| !p.queue.is_empty())
    })
}

/// Будит `waker`, когда в очереди порта появится соединение.
pub fn register_acceptor(port: u16, waker: &core::task::Waker) {
    POOLS.with(|pools| {
        if let Some(pool) = find(pools, port, false)
            && !pool.acceptors.iter().any(|w| w.will_wake(waker))
        {
            pool.acceptors.push(waker.clone());
        }
    });
}

/// Слушающий сокет закрыт, а порт слушает кто-то ещё. Сам список пустеет
/// только с новым соединением TCP, а к экземплярам они приходят каналом: без
/// этого каждый закрытый сокет оставался бы в куче ядра вместе со своими
/// ждущими.
pub fn forget_acceptor(port: u16, waker: &core::task::Waker) {
    let gone = POOLS.with(|pools| {
        let pool = find(pools, port, false)?;
        let i = pool.acceptors.iter().position(|w| w.will_wake(waker))?;
        Some(pool.acceptors.swap_remove(i))
    });
    // Последняя ссылка освобождается вне замка.
    drop(gone);
}

/// Забирает из очереди порта соединение насовсем: сокет уходит из пула (его
/// владелец сам удалит его из набора сокетов), а пул получает новый. Ответ —
/// сокет и порт клиента. Какое соединение и что такое `room` — [`has_ready`].
///
/// Без `maintain`: исполнитель обходит пулы сразу после опроса сети и до
/// опроса задач, состояние свежее (раньше обход шёл и здесь, и в каждом
/// `accept` обработчика — при сотне ждущих обработчиков сто обходов на одно
/// новое соединение).
pub fn take_queued(port: u16, room: usize) -> Option<(SocketHandle, u16)> {
    // Пулу нужен новый сокет взамен отданного: если его буферы не
    // помещаются вне запаса кучи или куча раздроблена, соединение остаётся в
    // очереди (accept — EAGAIN), пока программа не закроет другие.
    let (rx, tx, start, shrink) = POOLS.with(|pools| {
        let pool = find(pools, port, false)?;
        let (rx, tx) = pool.buffers;
        // Растущей очереди замена нужна, только если без неё сокетов меньше,
        // чем ждущих: принимаемое соединение среди них ещё сосчитано.
        let shrink = pool.growth.as_ref().is_some_and(|g| {
            let left = crate::user::neighbours::waiting(port).saturating_sub(1);
            g.extra > 0 && pool.entries.len() > g.target(left)
        });
        (!pool.queue.is_empty()).then(|| (rx, tx, pool.start.clone(), shrink))
    })?;
    if shrink {
        let (taken, _refund) = POOLS.with(|pools| {
            let pool = find(pools, port, false)?;
            let i = pool.pick(room)?;
            let entry = pool.swap_remove(i);
            metrics::CONN_QUEUED.sub(1);
            let refund = pool.growth.as_mut().and_then(|g| {
                g.extra -= 1;
                let keep = g.extra as u64 * g.each;
                g.paid.as_mut()?.split_above(keep)
            });
            // Возврат кучи — вне замка: он будит ждущих.
            Some(((entry.handle, entry.from), refund))
        })?;
        return Some(taken);
    }
    let sent = start.as_ref().map_or(tx, |s| s.0);
    if !crate::memory::heap_allows((rx + sent) as u64) {
        return None;
    }
    let rx = crate::memory::try_zeroed(rx)?;
    let taken = POOLS.with(|pools| {
        let pool = find(pools, port, false)?;
        let i = pool.pick(room)?;
        let entry = pool.swap_remove(i);
        metrics::CONN_QUEUED.sub(1);
        Some((entry.handle, entry.from))
    })?;
    let entry = new_entry(rx, tx, start.as_ref());
    mark_dirty();
    POOLS.with(|pools| match find(pools, port, false) {
        Some(pool) => pool.push(entry),
        None => net::with(|net| {
            net.sockets
                .get_mut::<tcp::Socket>(entry.handle)
                .release_buffers();
            net.sockets.remove(entry.handle);
        }),
    });
    Some(taken)
}

/// Пулы или сокеты сети изменились: следующий [`maintain`] обходит пулы.
static DIRTY: AtomicBool = AtomicBool::new(true);
static LAST_MAINTAIN_US: AtomicU64 = AtomicU64::new(0);
/// Обход без изменений — не реже (тайм-аут полуоткрытых, `syn_since`).
const MAINTAIN_PERIOD_US: u64 = 100_000;
/// Сколько сброшенный сокет ждёт отправки RST, прежде чем снова слушать или
/// уйти из набора сокетов.
const RESET_WAIT_US: u64 = 100_000;

/// Отметка для [`maintain`]: опрос сети что-то изменил, сокет вернулся в пул,
/// пул создан или удалён.
pub fn mark_dirty() {
    DIRTY.store(true, Ordering::Release);
}

/// Следующий [`maintain`] — полный обход всех пулов.
static MAINTAIN_FULL: AtomicBool = AtomicBool::new(true);
/// Сокеты, которые следующий [`maintain`] обходит: сменившие состояние и
/// отмеченные кодом пула. Повторы бывают: соединение по SYN cookie за один
/// опрос меняет состояние дважды.
static CHANGED: IrqMutex<alloc::vec::Vec<SocketHandle>> =
    IrqMutex::new("tcp changed", alloc::vec::Vec::new());

/// Сокет `handle` — на ближайший обход.
pub fn touch(handle: SocketHandle) {
    CHANGED.lock().push(handle);
    mark_dirty();
}

/// Хук smoltcp: сокет сменил состояние (под локом сети).
pub fn state_changed(handle: SocketHandle) {
    touch(handle);
}

/// Свободные закрытые сокеты снова слушают порт, новые установленные соединения
/// встают в очередь, а ждущие обработчики будятся. Вызывается исполнителем на
/// каждой итерации после обслуживания сети.
///
/// Здесь же защита пула: полуоткрытое соединение (SYN без ACK) забывается через
/// `config::SYN_TIMEOUT_MS`, а пока их мало — через `config::SYN_TIMEOUT_CALM_MS`, — иначе поддельные SYN заняли бы все сокеты навсегда,
/// smoltcp сам такие соединения не закрывает; установленное соединение с
/// адреса, у которого их в пуле уже `per_ip` (`config::PER_IP_MAX_CONNECTIONS`
/// у пулов ядра), сбрасывается.
pub fn maintain() {
    let now = crate::time::uptime_us();
    let full = MAINTAIN_FULL.swap(false, Ordering::AcqRel)
        || now.saturating_sub(LAST_MAINTAIN_US.load(Ordering::Relaxed)) >= MAINTAIN_PERIOD_US;
    // Обход — только после изменений в сети или в пулах, иначе раз в
    // MAINTAIN_PERIOD_US (тайм-аут полуоткрытых): при 20 тысячах запросов в
    // секунду обход на каждом круге исполнителя занимал 15% CPU 0.
    if net::take_address_changed() {
        crate::apps::address_changed();
    }
    if !DIRTY.swap(false, Ordering::AcqRel) && !full {
        return;
    }
    // Между полными обходами — только сокеты, сменившие состояние (хук
    // smoltcp `set_state_hook`) или отмеченные кодом пула (`touch`).
    let changed = core::mem::take(&mut *CHANGED.lock());
    if full {
        LAST_MAINTAIN_US.store(now, Ordering::Relaxed);
    }
    // Сеть — одним захватом на весь обход (раньше — два на каждый сокет пула:
    // четверть CPU 0 под нагрузкой уходила на сами захваты).
    POOLS.with(|pools| {
        net::with(|n| {
            let mut arrived = alloc::vec![0usize; pools.len()];
            // Изменения — и при полном обходе первыми: в порядке прихода.
            for handle in changed {
                if let Some(k) = pools.iter().position(|p| p.slot.contains_key(&handle)) {
                    let i = pools[k].slot[&handle];
                    arrived[k] += visit(&mut pools[k], i, n, now) as usize;
                }
            }
            if full {
                for (k, pool) in pools.iter_mut().enumerate() {
                    for i in 0..pool.entries.len() {
                        arrived[k] += visit(pool, i, n, now) as usize;
                    }
                }
            }
            let mut queued_total = 0;
            for (k, pool) in pools.iter_mut().enumerate() {
                evict_half_open(pool, n);
                if matches!(pool.listen, Listen::Any | Listen::Public) {
                    update_cookie_mode(pool, now);
                }
                // Только новое соединение в очереди: соединения, которые ждут
                // (программе не хватает кучи на accept), будили бы ждущих на
                // каждом круге исполнителя. Освобождение кучи будит их само
                // (`user::budget::RELEASED`).
                //
                // Обработчики входной точки — по одному на новое соединение (самые
                // давно ждущие): разбудить всех — это сотня опросов `accept` на
                // одно соединение (22% CPU 0 при 19 тысячах соединений в секунду).
                // Обработчик, закончивший запрос, берёт ждущее соединение сам.
                // У программ ждущие — epoll и `accept` потоков: будятся все.
                if arrived[k] > 0 {
                    let w = if pool.listen == Listen::Public {
                        arrived[k].min(pool.acceptors.len())
                    } else {
                        pool.acceptors.len()
                    };
                    for waker in pool.acceptors.drain(..w) {
                        waker.wake();
                    }
                }
                queued_total += pool.queue.len() as u64;
            }
            metrics::CONN_QUEUED.set(queued_total);
            metrics::CONN_QUEUE_PEAK.max(queued_total);
        })
    });
}

/// Обход одной записи пула: слушать снова, лимит на IP и справедливая доля
/// для нового клиента, тайм-аут рукопожатия, очередь установленных.
/// `true` — соединение только что встало в очередь.
fn visit(pool: &mut Pool, i: usize, n: &mut net::Net, now: u64) -> bool {
    let handle = pool.entries[i].handle;
    if pool.entries[i].claimed {
        // Клиент прислал FIN — с его стороны соединение закончено, хотя
        // обработчик ещё отвечает или ждёт подтверждения своего FIN.
        let e = &pool.entries[i];
        if !e.finished && e.remote.is_some() {
            let state = n.sockets.get::<tcp::Socket>(handle).state();
            if matches!(
                state,
                State::CloseWait
                    | State::LastAck
                    | State::Closing
                    | State::TimeWait
                    | State::Closed
            ) {
                pool.update(i, |e| e.finished = true);
            }
        }
        return false;
    }
    // Чтение — через `get`: `get_mut` сбрасывает отметку smoltcp
    // «сокету нечего отправлять» (`egress_at`).
    let (state, remote, from) = {
        let s = n.sockets.get::<tcp::Socket>(handle);
        let e = s.remote_endpoint();
        (s.state(), e.map(|e| IpAddr::from(e.addr)), e.map_or(0, |e| e.port))
    };

    // Новый клиент на этом сокете. Прежний мог уйти между двумя обходами: RST
    // до конца рукопожатия возвращает сокет слушать, и его сразу занимает
    // следующий SYN. Запись прежнего вела бы чужой счёт.
    if let Some(full) = remote
        && state != State::Closed
        && state != State::Listen
        && pool.entries[i].remote != Some(client_net(full))
    {
        if pool.listen == Listen::Local && !is_local(full) {
            metrics::CONN_REJECTED_IP.inc();
            n.sockets.get_mut::<tcp::Socket>(handle).abort();
            return false;
        }
        pool.set_syn(i, None);
        pool.set_remote(i, Some(client_net(full)));
        // Порты чужих машин с портами соседей не путать (`neighbours`).
    }
    if let Some(full) = remote {
        pool.entries[i].from = if is_local(full) { from } else { 0 };
    }
    // Рукопожатие закончено, адрес клиента настоящий: проверяем лимит на него.
    if let Some(full) = remote
        && !pool.entries[i].admitted
        && !matches!(state, State::Closed | State::Listen | State::SynReceived)
    {
        // Свой или доверенный — полный адрес, а не вся его сеть /64.
        let (trusted, addr) = (is_trusted(full) || is_trusted_proxy(full), client_net(full));
        let held = pool.admitted.get(&addr).copied().unwrap_or(0);
        // Лимит — на соединения, которые клиент ещё держит. Законченные
        // клиентом (прислал FIN, сокет ещё у обработчика) с его стороны уже
        // закрыты: при Connection: close wrk с 48 соединениями держал у нас
        // 64 и больше, из них около 20 — законченных (ab-20261208-1814,
        // -1835), и новые сбрасывались. Законченных — тоже не больше `per_ip`: не
        // подтверждающий FIN клиент держит не больше двух лимитов.
        let finished = pool.finished.get(&addr).copied().unwrap_or(0);
        if (held - finished >= pool.per_ip || held >= 2 * pool.per_ip) && !trusted {
            if metrics::CONN_REJECTED_IP.get() % 16 == 0 {
                snapshot_addr(pool, n, addr, held);
            }
            metrics::CONN_REJECTED_IP.inc();
            n.sockets.get_mut::<tcp::Socket>(handle).abort();
            return false;
        }
        // Справедливость в пуле входной точки: когда свободных сокетов меньше
        // четверти, адрес, держащий больше своей доли (`⌈занято / адресов⌉`),
        // новых не получает — место остаётся другим адресам (потолок `per_ip`
        // один адрес мог бы занять три четверти пула).
        if pool.listen == Listen::Public && !trusted {
            let free = pool.entries.len() - pool.used_total;
            if free * 4 < pool.entries.len() {
                // Вместе с этим соединением: в `admitted` его ещё нет.
                let addrs = pool.admitted.len() + usize::from(held == 0);
                let fair = (pool.admitted_total + 1).div_ceil(addrs);
                if held >= fair {
                    metrics::CONN_REJECTED_SHARE.inc();
                    n.sockets.get_mut::<tcp::Socket>(handle).abort();
                    return false;
                }
            }
        }
        pool.update(i, |e| e.admitted = true);
    }

    if state != State::SynReceived {
        pool.set_syn(i, None);
    }
    pool.set_free(i, matches!(state, State::Listen | State::Closed));
    match state {
        State::Closed => {
            // Сброшен, а RST ещё не ушёл (его отправит следующий опрос):
            // `listen` стёр бы его, и клиент, чей запрос уже подтверждён,
            // ждал бы ответа вечно (замеры 19 и 23 декабря 2026). Полный обход
            // ждёт тоже: он идёт сразу за обходом изменений, который сокет и
            // сбросил. Не дольше `RESET_WAIT_US`: без адреса соседа RST не
            // уйдёт никогда, а сокет пулу нужен.
            if remote.is_some() {
                let since = *pool.entries[i].reset_at.get_or_insert(now);
                if now.saturating_sub(since) < RESET_WAIT_US {
                    touch(handle);
                    return false;
                }
            }
            pool.entries[i].reset_at = None;
            pool.set_queued(i, None);
            pool.set_remote(i, None);
            let socket = n.sockets.get_mut::<tcp::Socket>(handle);
            socket.set_listen_filter(pool.filter);
            // Во входной точке программы этой машины считаются по-своему
            // (`program_key`).
            socket.set_listen_gate((pool.listen != Listen::Public).then_some(may_land));
            socket.listen(pool.port).expect("TCP listen failed");
            false
        }
        State::Listen => {
            pool.set_queued(i, None);
            pool.set_remote(i, None);
            false
        }
        State::SynReceived => {
            pool.set_queued(i, None);
            let since = pool.entries[i].syn_since.unwrap_or(now);
            if pool.entries[i].syn_since.is_none() {
                pool.set_syn(i, Some(since));
                if remote.is_some_and(|a| !is_trusted(a) && !is_trusted_proxy(a)) {
                    evict_half_open_of(pool, i, n);
                }
            }
            // Границы — те же, что у конца режима cookie (`update_cookie_mode`) и
            // у долей адресов: занятое полуоткрытым место уменьшает их всем.
            let size = pool.entries.len();
            let calm = pool.half_open * 8 < size && (size - pool.used_total) * 4 >= size;
            let limit = if calm { config::SYN_TIMEOUT_CALM_MS } else { config::SYN_TIMEOUT_MS };
            if now - since >= limit * 1000 {
                metrics::SYN_TIMEOUTS.inc();
                pool.set_syn(i, None);
                // Без RST: живой клиент повторит SYN и начнёт заново.
                n.sockets.get_mut::<tcp::Socket>(handle).forget_handshake();
            }
            false
        }
        State::Established | State::CloseWait => {
            if pool.entries[i].queued.is_none() {
                let seq = pool.next_seq;
                pool.next_seq += 1;
                pool.set_queued(i, Some(seq));
                return true;
            }
            false
        }
        // Клиент ушёл, не дождавшись обработчика: закрываем сразу.
        State::FinWait1 | State::FinWait2 | State::Closing | State::LastAck | State::TimeWait => {
            pool.set_queued(i, None);
            n.sockets.get_mut::<tcp::Socket>(handle).abort();
            false
        }
        State::SynSent => {
            pool.set_queued(i, None);
            false
        }
    }
}

/// Где сокеты адреса `addr`, упёршегося в лимит на IP: раскладка по
/// состояниям в счётчики `rej_ip_*` (диагностика этапа 11а: сбросы по лимиту
/// у wrk с 48 соединениями при лимите 64). Обход пула — только на выборке.
fn snapshot_addr(pool: &Pool, n: &net::Net, addr: IpAddr, held: usize) {
    use metrics::*;
    REJ_IP_SAMPLES.inc();
    REJ_IP_HELD.add(held as u64);
    let mut found = 0;
    for e in pool.entries.iter().filter(|e| e.remote == Some(addr)) {
        found += 1;
        let state = n.sockets.get::<tcp::Socket>(e.handle).state();
        let counter = match (e.claimed, state) {
            (false, State::SynReceived) => &REJ_IP_SYN,
            (false, _) if e.queued.is_some() => &REJ_IP_QUEUED,
            (false, _) => &REJ_IP_UNCLAIMED_OTHER,
            (true, State::Established) => &REJ_IP_H_OPEN,
            (true, State::CloseWait) => &REJ_IP_H_CLOSE_WAIT,
            (true, State::FinWait1) => &REJ_IP_H_FIN_WAIT1,
            (true, State::FinWait2) => &REJ_IP_H_FIN_WAIT2,
            (true, State::LastAck | State::Closing) => &REJ_IP_H_LAST_ACK,
            (true, _) => &REJ_IP_H_CLOSED,
        };
        counter.inc();
    }
    REJ_IP_LOST.add(held.saturating_sub(found) as u64);
}

/// Бюджет полуоткрытых (находка 9): когда свободных слушающих сокетов не
/// осталось, в SynReceived — не больше половины сокетов пула, сверх —
/// сбрасываются самые давние. Поддельные SYN тогда живут (половина пула / их
/// частота), а не SYN_TIMEOUT_MS, и честное рукопожатие успевает завершиться.
/// Пока свободные есть, не сбрасывается никто: 48 честных клиентов, пришедших
/// за один RTT, раньше теряли 16 рукопожатий при пустом наполовину пуле.
fn evict_half_open(pool: &mut Pool, n: &mut net::Net) {
    let budget = (pool.entries.len() / 2).max(1);
    if pool.listening != 0 || pool.half_open <= budget {
        return;
    }
    let mut half_open: alloc::vec::Vec<(u64, usize)> = pool
        .entries
        .iter()
        .enumerate()
        .filter_map(|(i, e)| e.syn_since.map(|_| (e.syn_seq, i)))
        .collect();
    half_open.sort_unstable();
    let excess = half_open.len() - budget;
    for &(_, i) in &half_open[..excess] {
        metrics::SYN_EVICTED.inc();
        pool.set_syn(i, None);
        n.sockets
            .get_mut::<tcp::Socket>(pool.entries[i].handle)
            .forget_handshake();
    }
}

/// Полуоткрытых одного адреса — не больше лимита на адрес: сверх него
/// сбрасывается самое давнее, а не новое. Чужие SYN от имени клиента тогда
/// не закрывают ему порт: его рукопожатие срывается, только если за время
/// пути успеет прийти столько же поддельных.
fn evict_half_open_of(pool: &mut Pool, i: usize, n: &mut net::Net) {
    let Some(addr) = pool.entries[i].remote else {
        return;
    };
    let own = || pool.half_open_by.range((addr, 0, SocketHandle::default())..).take_while(|e| e.0 == addr);
    if own().count() <= pool.per_ip {
        return;
    }
    let Some(&(_, _, oldest)) = own().next() else {
        return;
    };
    metrics::SYN_EVICTED.inc();
    let i = pool.slot[&oldest];
    pool.set_syn(i, None);
    n.sockets.get_mut::<tcp::Socket>(oldest).forget_handshake();
}

/// Порты в режиме SYN cookies (FAILURES С5), бит на порт: в пуле, открытом
/// снаружи (сервер и SSH ядра, терминатор TLS, входная точка),
/// полуоткрытых не меньше четверти сокетов. Тогда SYN получает SYN-ACK с
/// номером-cookie (`net/isn.rs`) и сокета не занимает: честный клиент
/// заканчивает рукопожатие и без места в пуле, и его ACK занимает свободный
/// сокет. Режим снимается, когда полуоткрытых меньше восьмой части (без
/// дрожания на границе), а cookie за секунду порт выдал меньше восьмой части
/// пула: полуоткрытых в этом режиме не прибавляется, хотя флуд идёт. Читает
/// хук smoltcp во время опроса сети — без захвата `POOLS`.
static COOKIE_PORTS: [AtomicU64; 1024] = [const { AtomicU64::new(0) }; 1024];

fn update_cookie_mode(pool: &mut Pool, now: u64) {
    let (word, bit) = (
        &COOKIE_PORTS[usize::from(pool.port / 64)],
        1u64 << (pool.port % 64),
    );
    let on = word.load(Ordering::Relaxed) & bit != 0;
    let size = pool.entries.len();
    if !on && pool.half_open * 4 >= size && pool.half_open > 0 {
        word.fetch_or(bit, Ordering::Relaxed);
        pool.cookies_since = (now, super::isn::cookies_sent(pool.port));
        metrics::SYN_COOKIE_MODE.inc();
        log!(
            "net",
            "port {}: SYN cookies on ({} of {} sockets half-open)",
            pool.port,
            pool.half_open,
            size
        );
    } else if on && pool.half_open * 8 < size {
        let sent = super::isn::cookies_sent(pool.port);
        let (since, before) = pool.cookies_since;
        if (sent - before) * 8 >= size as u64 {
            pool.cookies_since = (now, sent);
            return;
        }
        if now.saturating_sub(since) < 1_000_000 {
            return;
        }
        word.fetch_and(!bit, Ordering::Relaxed);
        log!("net", "port {}: SYN cookies off", pool.port);
    }
}

pub fn cookie_mode(port: u16) -> bool {
    COOKIE_PORTS[usize::from(port / 64)].load(Ordering::Relaxed) & (1u64 << (port % 64)) != 0
}

/// Обработчик ждёт соединение пула (`Pool::waiting`), пока значение живо.
struct Waiting {
    port: u16,
    public: bool,
}

impl Waiting {
    fn enter(port: u16, public: bool) -> Self {
        POOLS.with(|pools| {
            if let Some(pool) = find(pools, port, public) {
                pool.waiting += 1;
            }
        });
        Self { port, public }
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        POOLS.with(|pools| {
            if let Some(pool) = find(pools, self.port, self.public) {
                pool.waiting = pool.waiting.saturating_sub(1);
            }
        });
    }
}

/// Соединение, отданное обработчику. Сокет принадлежит пулу и переиспользуется.
#[derive(Clone, Copy)]
pub struct TcpConn {
    handle: SocketHandle,
}

impl TcpConn {
    /// Ждёт соединение из очереди пула порта `port`; первым отдаётся
    /// установленное раньше всех.
    pub async fn accept(port: u16) -> Self {
        Self::accept_in(port, false).await
    }

    /// Как `accept`, из пула входной точки порта (`Listen::Public`).
    pub async fn accept_public(port: u16) -> Self {
        Self::accept_in(port, true).await
    }

    async fn accept_in(port: u16, public: bool) -> Self {
        let _waiting = Waiting::enter(port, public);
        poll_fn(|cx| {
            POOLS.with(|pools| {
                let pool = find(pools, port, public).expect("no TCP pool for this port");
                match pool.claim_oldest() {
                    Some(handle) => {
                        metrics::CONN_QUEUED.sub(1);
                        Poll::Ready(Self { handle })
                    }
                    None => {
                        if !pool.acceptors.iter().any(|w| w.will_wake(cx.waker())) {
                            pool.acceptors.push(cx.waker().clone());
                        }
                        Poll::Pending
                    }
                }
            })
        })
        .await
    }

    pub fn handle(&self) -> SocketHandle {
        self.handle
    }

    /// Сбрасывает соединение, если оно ещё открыто, и возвращает сокет в пул;
    /// снова слушать порт он начнёт после отправки RST (см. `maintain`).
    pub fn release(self) {
        with_socket(self.handle, |socket| {
            match socket.state() {
                State::Closed => {}
                // Обе стороны закончили: RST стёр бы у клиента то, что он
                // принял, но ещё не прочитал.
                State::TimeWait => socket.forget(),
                _ => socket.abort(),
            }
        });
        POOLS.with(|pools| {
            if let Some((pool, i)) = locate(pools, self.handle) {
                pool.update(i, |e| {
                    e.claimed = false;
                    e.queued = None;
                    e.remote = None;
                    e.finished = false;
                    e.protected = false;
                });
            }
        });
        // Снова слушать — на ближайшем обходе (состояние могло уже быть Closed).
        touch(self.handle);
    }
}

/// Соединение пула `handle` не вытесняется как молчащее, пока не
/// освобождено (вошедший сеанс SSH).
pub fn protect(handle: SocketHandle) {
    POOLS.with(|pools| {
        if let Some((pool, i)) = locate(pools, handle) {
            pool.update(i, |e| e.protected = true);
        }
    });
}

/// Отбрасывает входящие данные: после ответа они уже не нужны, а непрочитанный
/// буфер приёма закрывает окно и мешает клиенту прислать FIN.
fn discard_input(socket: &mut tcp::Socket) {
    while socket.can_recv() {
        let _ = socket.recv(|data| (data.len(), ()));
    }
}

/// Регистрирует waker на любое изменение сокета: данные, подтверждения, состояние.
fn wait_for_change(socket: &mut tcp::Socket, cx: &core::task::Context) {
    socket.register_recv_waker(cx.waker());
    socket.register_send_waker(cx.waker());
}

pub struct TcpReader {
    handle: SocketHandle,
}

pub struct TcpWriter {
    handle: SocketHandle,
    /// Проверка минимальной скорости чтения ответа клиентом (см. `config::MIN_SEND_RATE`).
    rate: SendRate,
}

/// Окно проверки скорости: время, проведённое в ожидании места в буфере
/// отправки, и байты, отданные за это окно. Время простоя между запросами не
/// считается: ждать места приходится только медленному читателю.
#[derive(Default)]
struct SendRate {
    blocked_us: u64,
    bytes: u64,
}

impl SendRate {
    /// Учитывает ожидание длиной `blocked_us` и `bytes` отданных байт.
    /// `Err`, если окно закрылось, а клиент забрал меньше минимума.
    fn record(&mut self, blocked_us: u64, bytes: u64) -> Result<(), TcpError> {
        self.blocked_us += blocked_us;
        self.bytes += bytes;
        let window_us = config::SEND_RATE_WINDOW_MS * 1000;
        if self.blocked_us < window_us {
            return Ok(());
        }
        let required = config::MIN_SEND_RATE * self.blocked_us / 1_000_000;
        let ok = self.bytes >= required;
        *self = Self::default();
        if ok {
            Ok(())
        } else {
            metrics::CONN_SLOW.inc();
            Err(TcpError::Closed)
        }
    }
}

impl ErrorType for TcpReader {
    type Error = TcpError;
}

impl ErrorType for TcpWriter {
    type Error = TcpError;
}

impl Read for TcpReader {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, TcpError> {
        if buf.is_empty() {
            return Ok(0);
        }
        let handle = self.handle;
        // Данные уже есть или поток кончился — без таймера вытеснения.
        let now = with_socket(handle, |socket| {
            if socket.can_recv() {
                Some(socket.recv_slice(buf).map_err(|_| TcpError::Closed))
            } else if !socket.may_recv() {
                Some(Ok(0))
            } else {
                None
            }
        });
        if let Some(r) = now {
            return r;
        }
        loop {
            let ready = poll_fn(|cx| {
                with_socket(handle, |socket| {
                    if socket.can_recv() {
                        Poll::Ready(socket.recv_slice(buf).map_err(|_| TcpError::Closed))
                    } else if !socket.may_recv() {
                        // Клиент закрыл свою сторону или соединение сброшено: конец потока.
                        Poll::Ready(Ok(0))
                    } else {
                        socket.register_recv_waker(cx.waker());
                        Poll::Pending
                    }
                })
            });
            let sleep = crate::timer::sleep_ms(crate::tuning::get(crate::tuning::P::EvictIdleMs));
            match embassy_futures::select::select(ready, sleep).await {
                embassy_futures::select::Either::First(r) => return r,
                // Клиент молчит, а другие ждут свободный обработчик: место
                // отдаётся им (находка 10). Без очереди ждём дальше — свои
                // тайм-ауты у сервера.
                embassy_futures::select::Either::Second(()) => {
                    if under_pressure(handle) {
                        metrics::CONN_EVICTED.inc();
                        with_socket(handle, |socket| socket.abort());
                        return Err(TcpError::Closed);
                    }
                }
            }
        }
    }
}

/// Сбрасывает молчащее соединение `handle`, если его место ждут другие.
pub fn evict_quiet(handle: SocketHandle) -> bool {
    let evict = under_pressure(handle) && with_socket(handle, |socket| !socket.can_recv());
    if evict {
        metrics::CONN_EVICTED.inc();
        with_socket(handle, |socket| socket.abort());
    }
    evict
}

/// Как часто соединение, ждущее FIN клиента, смотрит, не ждут ли его места.
const CLOSE_STEP_MS: u64 = 100;

/// Места соединения `handle` ждут: в его пуле есть установленные соединения, а
/// свободных обработчиков нет.
fn awaited(handle: SocketHandle) -> bool {
    POOLS.with(|pools| {
        locate(pools, handle).is_some_and(|(p, _)| !p.has_free_handler() && !p.queue.is_empty())
    })
}

/// Уступить ли место соединению `handle`: в его пуле ждут установленные
/// соединения, а все обработчики заняты ([`Pool::has_free_handler`]). Первыми
/// уступают адреса, держащие больше своей доли обработчиков
/// (`⌈занято / адресов⌉`): клиент за общим NAT не теряет keep-alive из-за
/// соседа, держащего десятки соединений. Если таких адресов нет, уступает
/// любой молчащий.
fn under_pressure(handle: SocketHandle) -> bool {
    POOLS.with(|pools| {
        let Some((p, i)) = locate(pools, handle) else {
            return false;
        };
        if p.entries[i].protected
            || p.has_free_handler()
            || p.queue.is_empty()
        {
            return false;
        }
        let fair = p.claimed_fair();
        let held = |addr: Option<IpAddr>| p.claimed_by.get(&addr).copied().unwrap_or(0);
        held(p.entries[i].remote) > fair || !p.claimed_by.values().any(|&c| c > fair)
    })
}

/// Уступить ли обработчик после текущего ответа (сайт и входная точка
/// закрывают keep-alive): в пуле ждут соединения, все обработчики заняты, и
/// адрес соединения держит больше своей доли обработчиков
/// (`⌈занято / адресов⌉`) или соединение держит обработчик дольше кванта
/// (`evict_idle_ms`, по умолчанию 1 с) — иначе соединения одного адреса
/// сверх числа обработчиков ждали бы, пока занявшие не замолчат (ab -k -c 16
/// при 8 обработчиках). Занятый адрес не молчит, поэтому вытеснение молчащих
/// его не трогает.
pub fn should_yield(handle: SocketHandle) -> bool {
    let quantum_us = crate::tuning::get(crate::tuning::P::EvictIdleMs).saturating_mul(1000);
    let now = crate::time::uptime_us();
    POOLS.with(|pools| {
        let Some((p, i)) = locate(pools, handle) else {
            return false;
        };
        if p.has_free_handler() || p.queue.is_empty() {
            return false;
        }
        let entry = &p.entries[i];
        p.claimed_by.get(&entry.remote).copied().unwrap_or(0) > p.claimed_fair()
            || now.saturating_sub(entry.claimed_at) > quantum_us
    })
}

/// Исходящее соединение ядра с программой на 127.0.0.1:`port` (входная
/// точка). Сокет не из пула: после работы — [`abort_detached`].
pub fn connect_local(port: u16, local_port: u16, rx: usize, tx: usize) -> Option<SocketHandle> {
    let to = core::net::SocketAddr::new(net::LOOPBACK.address().into(), port);
    connect_to(to, local_port, rx, tx)
}

/// Первый повтор SYN к своей машине, дальше срок удваивается до секунды: петля
/// ничего не теряет, SYN пропадает только из-за полной очереди, а место в ней
/// появляется, как только программа примет соединение. Обычный первый повтор —
/// через секунду.
pub const LOCAL_SYN_RETRY: smoltcp::time::Duration = smoltcp::time::Duration::from_millis(10);

/// Исходящее соединение ядра с `to` (сеть проверяет вызывающий:
/// `net::source_for`). Освобождается, как и [`connect_local`].
pub fn connect_to(
    to: core::net::SocketAddr,
    local_port: u16,
    rx: usize,
    tx: usize,
) -> Option<SocketHandle> {
    let rx = tcp::SocketBuffer::new(crate::memory::try_zeroed(rx)?);
    let tx = tcp::SocketBuffer::new(crate::memory::try_zeroed(tx)?);
    let mut socket = tcp::Socket::new(rx, tx);
    socket.set_unacked_timeout(Some(UNACKED));
    socket.set_nagle_enabled(false);
    let remote = smoltcp::wire::IpEndpoint::from(to);
    net::with(|n| {
        socket.connect(n.context(to.ip())?, remote, local_port).ok()?;
        if is_local(to.ip()) {
            socket.set_syn_retry(LOCAL_SYN_RETRY);
        }
        Some(n.sockets.add(socket))
    })
}

/// Сбрасывает соединение (RST) и освобождает сокет: соединение входной
/// точки с программой, когда клиент ушёл, — программа узнаёт об этом сразу
/// (в Bun — abort у `req.signal`), а не по концу запроса.
pub fn abort_detached(handle: SocketHandle) {
    with_socket(handle, |s| s.abort());
    crate::executor::spawn(async move {
        // Время отправить RST, затем сокет освобождается.
        crate::timer::sleep_ms(50).await;
        net::with(|n| {
            n.sockets.get_mut::<tcp::Socket>(handle).release_buffers();
            n.sockets.remove(handle);
        });
    });
}

/// Ушёл ли клиент: сброс или FIN без непрочитанных данных. Закрытие
/// только записи после запроса (half-close) тоже считается уходом — как
/// `proxy_ignore_client_abort off` у nginx; данные в буфере приёма (запрос
/// конвейера) — нет.
pub fn gone(s: &tcp::Socket) -> bool {
    match s.state() {
        State::Listen | State::SynSent | State::SynReceived | State::Established => false,
        State::Closed | State::TimeWait => true,
        _ => s.recv_queue() == 0,
    }
}

/// Сколько ждать соединение, у которого с `since` (мкс) не подтверждено ничего
/// нового. Клиент, который не читает, закрыл окно и отвечает на его пробы:
/// ему `SEND_STALL_MS`. Молчит или окно открыто — виновата связь, и повторам
/// нужно время (`SILENT_STALL_MS`), если место не ждут другие (`tight`).
pub fn stall_ms(socket: &tcp::Socket, since: u64, tight: bool) -> u64 {
    // `since` — время проверки, а сам запрос мог прийти чуть позже неё.
    let silent = socket.last_heard() <= (since + 2_000_000) as i64;
    if !tight && (silent || !socket.peer_window_shut()) {
        config::SILENT_STALL_MS
    } else {
        config::SEND_STALL_MS
    }
}

/// Ждут ли в пуле соединения `handle` свободного обработчика.
fn is_wanted(handle: SocketHandle) -> bool {
    POOLS.with(|pools| {
        locate(pools, handle).is_some_and(|(p, _)| !p.has_free_handler() && !p.queue.is_empty())
    })
}

/// Ждёт, пока `done` не даст результат. Клиент, не забравший ни байта
/// (очередь отправки не уменьшилась) за [`stall_ms`], сбрасывается: проверка
/// скорости (`SendRate`) срабатывает только после ответа, а нулевое окно или
/// пропавший клиент не отвечают никогда.
async fn wait_progress<T>(
    handle: SocketHandle,
    mut done: impl FnMut(&mut tcp::Socket) -> Option<Result<T, TcpError>>,
) -> Result<T, TcpError> {
    let mut queue = with_socket(handle, |socket| socket.send_queue());
    let mut since = crate::time::uptime_us();
    let mut until = since + config::SEND_STALL_MS * 1000;
    loop {
        let step = poll_fn(|cx| {
            with_socket(handle, |socket| {
                if let Some(r) = done(socket) {
                    Poll::Ready(Some(r))
                } else if socket.send_queue() < queue {
                    Poll::Ready(None)
                } else {
                    socket.register_send_waker(cx.waker());
                    Poll::Pending
                }
            })
        });
        match embassy_futures::select::select(step, crate::timer::sleep_until(until)).await {
            embassy_futures::select::Either::First(Some(r)) => return r,
            embassy_futures::select::Either::First(None) => {
                queue = with_socket(handle, |socket| socket.send_queue());
                since = crate::time::uptime_us();
                until = since + config::SEND_STALL_MS * 1000;
            }
            embassy_futures::select::Either::Second(()) => {
                let tight = is_wanted(handle);
                let stall = with_socket(handle, |socket| stall_ms(socket, since, tight));
                if crate::time::uptime_us() < since + stall * 1000 {
                    until = crate::time::uptime_us() + 1_000_000;
                    continue;
                }
                with_socket(handle, |socket| socket.abort());
                metrics::CONN_SLOW.inc();
                return Err(TcpError::Closed);
            }
        }
    }
}

/// За сколько микросекунд клиент обязан забрать `queue` байт: дольше — он
/// читает медленнее `MIN_SEND_RATE`.
fn slowest_us(queue: usize, stall_ms: u64) -> u64 {
    stall_ms * 1000 + queue as u64 * 1_000_000 / config::MIN_SEND_RATE
}

/// После `close`: ждёт, пока другая сторона подтвердит остаток и FIN. `false`
/// — она ничего не забирает ([`stall_ms`]) или забирает слишком медленно.
/// `tight` — место соединения нужно другим.
///
/// Общего срока на весь остаток быть не должно: в буфере до 512 КиБ, и клиент
/// с каналом в 20 КиБ/с или с потерями получал бы вместо конца ответа RST.
pub async fn deliver(handle: SocketHandle, tight: impl Fn() -> bool) -> bool {
    let mut queue = with_socket(handle, |socket| socket.send_queue());
    let (start, whole) = (crate::time::uptime_us(), queue);
    let (mut since, mut until) = (start, start + config::SEND_STALL_MS * 1000);
    loop {
        let step = poll_fn(|cx| {
            with_socket(handle, |socket| {
                discard_input(socket);
                wait_for_change(socket, cx);
                match socket.state() {
                    State::FinWait2 | State::TimeWait | State::Closed => Poll::Ready(true),
                    _ if socket.send_queue() < queue => {
                        queue = socket.send_queue();
                        Poll::Ready(false)
                    }
                    _ => Poll::Pending,
                }
            })
        });
        let step = embassy_futures::select::select(step, crate::timer::sleep_until(until)).await;
        let now = crate::time::uptime_us();
        let is_tight = tight();
        let stall = with_socket(handle, |socket| stall_ms(socket, since, is_tight));
        match step {
            embassy_futures::select::Either::First(true) => return true,
            embassy_futures::select::Either::First(false)
                if now < start + slowest_us(whole, stall) =>
            {
                (since, until) = (now, now + config::SEND_STALL_MS * 1000);
            }
            embassy_futures::select::Either::Second(()) if now < since + stall * 1000 => {
                until = now + 1_000_000;
            }
            _ => return false,
        }
    }
}

/// Ждёт места в буфере отправки. Каждое ожидание учитывается в `tx_full_waits`.
/// Возвращает время ожидания, мкс.
async fn wait_send_space(handle: SocketHandle) -> Result<u64, TcpError> {
    let start = crate::time::uptime_us();
    if with_socket(handle, |socket| socket.may_send() && !socket.can_send()) {
        metrics::TX_FULL_WAITS.inc();
    }
    wait_progress(handle, |socket| {
        if !socket.may_send() {
            Some(Err(TcpError::Closed))
        } else if socket.can_send() {
            Some(Ok(crate::time::uptime_us() - start))
        } else {
            None
        }
    })
    .await
}

impl TcpWriter {
    /// Проверка скорости; медленного читателя сбрасывает (RST).
    fn check_rate(&mut self, blocked_us: u64, bytes: u64) -> Result<(), TcpError> {
        let result = self.rate.record(blocked_us, bytes);
        if result.is_err() {
            with_socket(self.handle, |socket| socket.abort());
        }
        result
    }
}

fn record_queue(socket: &tcp::Socket) {
    metrics::TX_QUEUE_PEAK.max(socket.send_queue() as u64);
}

impl picoserve::io::BaseWrite for TcpWriter {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, TcpError> {
        if buf.is_empty() {
            return Ok(0);
        }
        let blocked = wait_send_space(self.handle).await?;
        let sent = with_socket(self.handle, |socket| {
            let sent = socket.send_slice(buf).map_err(|_| TcpError::Closed)?;
            record_queue(socket);
            Ok(sent)
        })?;
        self.check_rate(blocked, sent as u64)?;
        Ok(sent)
    }

    async fn flush(&mut self) -> Result<(), TcpError> {
        let queue = with_socket(self.handle, |socket| socket.send_queue());
        let until = crate::time::uptime_us() + slowest_us(queue, config::SILENT_STALL_MS);
        wait_progress(self.handle, |socket| {
            if socket.send_queue() == 0 {
                Some(Ok(()))
            } else if !socket.may_send() {
                Some(Err(TcpError::Closed))
            } else if crate::time::uptime_us() > until {
                socket.abort();
                metrics::CONN_SLOW.inc();
                Some(Err(TcpError::Closed))
            } else {
                None
            }
        })
        .await
    }
}

impl picoserve::io::Write for TcpWriter {
    async fn write_with<F: FnOnce(BorrowedCursor<'_>) -> R, R>(
        &mut self,
        f: F,
    ) -> Result<R, TcpError> {
        let blocked = wait_send_space(self.handle).await?;
        let (sent, result) = with_socket(self.handle, |socket| {
            let mut sent = 0;
            let result = socket
                .send(|buffer| {
                    let mut buffer = BorrowedBuffer::new(buffer);
                    let output = f(buffer.unfilled());
                    sent = buffer.len();
                    (buffer.len(), output)
                })
                .map_err(|_| TcpError::Closed);
            record_queue(socket);
            (sent, result)
        });
        let result = result?;
        self.check_rate(blocked, sent as u64)?;
        Ok(result)
    }
}

impl picoserve::io::Socket<KernelRuntime> for TcpConn {
    type Error = TcpError;
    type ReadHalf<'a> = TcpReader;
    type WriteHalf<'a> = TcpWriter;

    fn split(&mut self) -> (TcpReader, TcpWriter) {
        (
            TcpReader {
                handle: self.handle,
            },
            TcpWriter {
                handle: self.handle,
                rate: SendRate::default(),
            },
        )
    }

    async fn abort<T: Timer<KernelRuntime>>(
        self,
        _timeouts: &Timeouts,
        _timer: &T,
    ) -> Result<(), picoserve::Error<TcpError>> {
        with_socket(self.handle, |socket| socket.abort());
        Ok(())
    }

    async fn shutdown<T: Timer<KernelRuntime>>(
        self,
        _timeouts: &Timeouts,
        timer: &T,
    ) -> Result<(), picoserve::Error<TcpError>> {
        let handle = self.handle;
        with_socket(handle, |socket| socket.close());

        // 1. Клиент подтверждает остаток ответа и наш FIN. Медленный, но живой
        // клиент получает ответ целиком; переставший читать — нет.
        let delivered = deliver(handle, || is_wanted(handle)).await;

        // 2. Ждём FIN клиента недолго: всё отправленное уже подтверждено, и
        // молчащий клиент не должен держать слот. Дальше соединение забываем
        // молча, как Linux после `tcp_fin_timeout`: RST стёр бы у клиента
        // (BSD, Windows) и у посредника то, что принято, но ещё не прочитано.
        if !delivered {
            with_socket(handle, |socket| socket.abort());
            return Ok(());
        }
        // Место ждут другие — не ждём и этого: молчащие после отказа держали
        // бы все обработчики, и новый клиент стоял бы за ними.
        let mut closed = false;
        for _ in 0..config::CLOSE_LINGER_MS / CLOSE_STEP_MS {
            closed = timer
                .run_with_timeout(
                    Duration::from_millis(CLOSE_STEP_MS),
                    poll_fn(|cx| {
                        with_socket(handle, |socket| {
                            discard_input(socket);
                            wait_for_change(socket, cx);
                            match socket.state() {
                                State::TimeWait | State::Closed => Poll::Ready(()),
                                _ => Poll::Pending,
                            }
                        })
                    }),
                )
                .await
                .is_ok();
            if closed || awaited(handle) {
                break;
            }
        }

        if !closed {
            with_socket(handle, |socket| {
                if socket.state() == State::FinWait2 {
                    socket.forget();
                } else {
                    socket.abort();
                }
            });
        }
        Ok(())
    }
}

/// Сводка пула для консоли.
pub struct PoolSummary {
    pub port: u16,
    pub sockets: usize,
    pub claimed: usize,
    pub queued: usize,
}

pub fn pools_summary() -> alloc::vec::Vec<PoolSummary> {
    POOLS.with(|pools| {
        pools
            .iter()
            .map(|p| PoolSummary {
                port: p.port,
                sockets: p.entries.len(),
                claimed: p.claimed_total,
                queued: p.queue.len(),
            })
            .collect()
    })
}
