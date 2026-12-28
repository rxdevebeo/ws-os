//! WSOS: стек TCP/IP ядра (smoltcp с нашими правками) против второго такого
//! же стека и чужого узла на одном проводе. Вход — сценарий: что сделали
//! программы, какой кадр провод доставил, потерял, повторил, переставил или
//! испортил и что прислал чужой.
//!
//! Проверяется:
//! - ни один кадр не роняет стек (IPv4, IPv6, фрагменты, заголовки
//!   расширений, ARP, NDP, ICMP, TCP с любыми полями);
//! - принятые байты — начало отправленных, в том же порядке;
//! - после сбоев соединение не виснет: либо все данные дошли в обе стороны,
//!   либо клиент узнал о разрыве;
//! - закрытое одной стороной соединение закрывается с обеих, и все данные до
//!   конца потока доходят;
//! - кадр для карты (TSO) режется на сегменты не длиннее MTU;
//! - тайм-аут keep-alive не рвёт соединение, собеседник которого отвечает.
//!
//! Целостность и живость — пока чужой не подделал кадр этого соединения так, что подмена
//! данных или зависание законны (`Harm`). Ложный SACK и ложное окно не дают
//! права ни на то, ни на другое, RST и ложный номер подтверждения — только на
//! зависание. Остальные соединения проверяются дальше.
//!
//! Бит 0x40 команды откладывает работу стека: несколько кадров приходят ему
//! разом, за один `poll`.

#![no_main]

use std::collections::VecDeque;

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{
    Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium, PacketMeta, RxToken, TxToken,
};
use smoltcp::socket::tcp::{self, Socket, SocketBuffer, State};
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{
    EthernetAddress, EthernetFrame, EthernetProtocol, HardwareAddress, IpAddress, IpCidr, IpEndpoint,
    IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr, TcpControl, TcpPacket, TcpRepr,
};

const PORT: u16 = 80;
const POOL: usize = 4;
/// Соединений клиента за сценарий.
const CLIENTS: usize = 6;
/// Сколько данных одно соединение шлёт в одну сторону, не больше.
const STREAM: usize = 48 * 1024;
/// Сколько кадров держит провод: дальше — потеря, как в очереди карты.
const WIRE: usize = 64;

/// Кадр Ethernet на проводе, не больше.
const FRAME: usize = 1514;
/// Наибольший кадр для разрезания картой, как в ядре (`TSO_FRAME`).
const TSO_FRAME: usize = 48 * 1024 - 16;

/// Карта узла: кадры к нему и от него.
#[derive(Default)]
struct Card {
    /// Карта режет большие кадры TCP сама.
    tso: bool,
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

struct Rx(Vec<u8>);
struct Tx<'a> {
    card: &'a mut Card,
    /// Данных в сегменте, если кадр режет карта.
    mss: Option<usize>,
}

impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for Tx<'_> {
    fn set_meta(&mut self, meta: PacketMeta) {
        self.mss = meta.segmentation_offload_size.map(|n| n.get().into());
    }

    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = vec![0; len];
        let r = f(&mut frame);
        let frames = match self.mss {
            Some(mss) => {
                assert!(self.card.tso, "карта не режет кадры");
                assert!(len <= TSO_FRAME, "кадр {len} байт больше предела карты");
                segments(&frame, mss)
            }
            None => vec![frame],
        };
        for frame in frames {
            assert!(frame.len() <= FRAME, "кадр {} байт больше MTU", frame.len());
            if self.card.tx.len() < WIRE {
                self.card.tx.push_back(frame);
            }
        }
        r
    }
}

/// Режет кадр TCP на сегменты по `mss` байт данных, как карта: длина и номер
/// у каждого свои, PSH и FIN — только у последнего.
fn segments(frame: &[u8], mss: usize) -> Vec<Vec<u8>> {
    let v4 = frame[12..14] == [8, 0];
    let tcp = if v4 { 14 + usize::from(frame[14] & 0x0f) * 4 } else { 54 };
    assert_eq!(frame[if v4 { 23 } else { 20 }], 6, "режется не TCP");
    let data = tcp + usize::from(frame[tcp + 12] >> 4) * 4;
    let seq = u32::from_be_bytes(frame[tcp + 4..tcp + 8].try_into().unwrap());
    let count = (frame.len() - data).div_ceil(mss);
    assert!(count > 1, "нечего резать");
    let cut = |(i, part): (usize, &[u8])| {
        let mut f = frame[..data].to_vec();
        f.extend_from_slice(part);
        let (at, len) = if v4 { (16, f.len() - 14) } else { (18, f.len() - 54) };
        f[at..at + 2].copy_from_slice(&(len as u16).to_be_bytes());
        let seq = seq.wrapping_add((i * mss) as u32);
        f[tcp + 4..tcp + 8].copy_from_slice(&seq.to_be_bytes());
        if i + 1 < count {
            f[tcp + 13] &= !0x09;
        }
        f
    };
    frame[data..].chunks(mss).enumerate().map(cut).collect()
}

impl Device for Card {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        let frame = self.rx.pop_front()?;
        Some((Rx(frame), Tx { card: self, mss: None }))
    }

    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        Some(Tx { card: self, mss: None })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = FRAME;
        if self.tso {
            caps.checksum.tcp = Checksum::Rx;
            caps.segmentation.tcpv4 = core::num::NonZeroUsize::new(TSO_FRAME);
            caps.segmentation.tcpv6 = core::num::NonZeroUsize::new(TSO_FRAME);
        }
        caps
    }
}

struct Node {
    iface: Interface,
    card: Card,
    sockets: SocketSet<'static>,
}

fn v4(host: u8) -> IpAddress {
    IpAddress::v4(10, 0, 0, host)
}

fn v6(host: u8) -> IpAddress {
    IpAddress::v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, host.into())
}

fn mac(host: u8) -> EthernetAddress {
    EthernetAddress([2, 0, 0, 0, 0, host])
}

impl Node {
    fn new(host: u8, now: Instant, tso: bool) -> Node {
        let mut card = Card { tso, ..Card::default() };
        let mut config = Config::new(HardwareAddress::Ethernet(mac(host)));
        config.random_seed = host.into();
        let mut iface = Interface::new(config, &mut card, now);
        iface.update_ip_addrs(|a| {
            a.push(IpCidr::new(v4(host), 24)).unwrap();
            a.push(IpCidr::new(v6(host), 64)).unwrap();
        });
        Node {
            iface,
            card,
            sockets: SocketSet::new(Vec::new()),
        }
    }

    fn poll(&mut self, now: Instant) {
        self.iface.poll(now, &mut self.card, &mut self.sockets);
    }
}

/// Самый долгий тайм-аут `set_mode`, с.
const MAX_TIMEOUT: u64 = 8;

/// Режим сокета, как его ставят ядро и программы: бит 0 — без Nagle, биты 1–2 —
/// keep-alive через 1, 2 или 4 с молчания, биты 3–4 — сколько ещё секунд
/// ждать ответа до разрыва. Тайм-аут в ядре бывает только с keep-alive.
fn set_mode(s: &mut Socket, mode: u8) {
    s.set_nagle_enabled(mode & 1 == 0);
    let idle = match mode >> 1 & 3 {
        0 => None,
        n => Some(1 << (n - 1)),
    };
    s.set_keep_alive(idle.map(Duration::from_secs));
    s.set_timeout(idle.map(|n| Duration::from_secs(n + 1 + u64::from(mode >> 3 & 3))));
}

/// Байт `at` потока соединения с портом клиента `port`.
fn byte(port: u16, to_server: bool, at: usize) -> u8 {
    let x = (at as u32 ^ u32::from(port) << 16 ^ u32::from(to_server) << 15)
        .wrapping_mul(0x9e37_79b1);
    (x >> 24) as u8
}

/// Принимает всё, что есть, и сверяет с отправленным.
fn receive(s: &mut Socket, port: u16, to_server: bool, got: &mut usize, sent: usize, check: bool) {
    while s.can_recv() {
        let n = s
            .recv(|data| {
                if check {
                    assert!(*got + data.len() <= sent, "лишние данные");
                    for (i, b) in data.iter().enumerate() {
                        assert_eq!(*b, byte(port, to_server, *got + i), "байт {}", *got + i);
                    }
                }
                (data.len(), data.len())
            })
            .unwrap_or(0);
        if n == 0 {
            break;
        }
        *got += n;
    }
}

/// Отправляет до `n` байт потока.
fn send(s: &mut Socket, port: u16, to_server: bool, sent: &mut usize, n: usize) {
    let n = n.min(STREAM - *sent);
    if n == 0 || !s.can_send() {
        return;
    }
    let data: Vec<u8> = (0..n).map(|i| byte(port, to_server, *sent + i)).collect();
    *sent += s.send_slice(&data).unwrap_or(0);
}

struct Client {
    handle: SocketHandle,
    port: u16,
    sent: usize,
    got: usize,
    /// Одна из программ закрыла соединение: закрыться должны обе стороны.
    closing: bool,
    /// Оборвал сервер, а RST мог не дойти: ACK на тот же cookie заводит
    /// соединение заново, а на проводе ещё данные прежнего.
    torn: bool,
}

/// Соединение на стороне сервера, по порту клиента.
#[derive(Clone, Copy, Default)]
struct Served {
    port: u16,
    sent: usize,
    got: usize,
}

/// Чему могли навредить подделанные кадры.
#[derive(Clone, Copy, Default)]
struct Harm {
    /// Данные могли быть подменены.
    altered: bool,
    /// Соединение может зависнуть.
    stuck: bool,
    /// Одна сторона могла закрыть соединение без ведома другой. Данных это не
    /// меняет, но на cookie оно заводится заново (см. `Client::torn`).
    reset: bool,
}

impl Harm {
    const ALL: Harm = Harm { altered: true, stuck: true, reset: true };
    const STUCK: Harm = Harm { altered: false, stuck: true, reset: false };
    const RESET: Harm = Harm { altered: false, stuck: true, reset: true };

    fn and(self, o: Harm) -> Harm {
        Harm {
            altered: self.altered || o.altered,
            stuck: self.stuck || o.stuck,
            reset: self.reset || o.reset,
        }
    }
}

/// Что стек узла `host` увидит в кадре.
enum Seen<'a> {
    /// Отбросит при разборе.
    Nothing,
    Tcp(IpAddress, IpAddress, TcpRepr<'a>),
    /// ARP, ICMP, NDP, UDP: данных TCP не меняют, но могут увести соседа.
    Other,
    /// Заголовки расширений IPv6: внутри может быть что угодно.
    Unclear,
}

fn seen(frame: &[u8], host: u8) -> Seen<'_> {
    let sums = ChecksumCapabilities::ignored();
    let Ok(eth) = EthernetFrame::new_checked(frame) else {
        return Seen::Nothing;
    };
    let to = eth.dst_addr();
    if to != mac(host) && !to.is_multicast() && !to.is_broadcast() {
        return Seen::Nothing;
    }
    let (src, dst, next, payload): (IpAddress, IpAddress, _, _) = match eth.ethertype() {
        EthernetProtocol::Arp => return Seen::Other,
        EthernetProtocol::Ipv4 => {
            let Ok(ip) = Ipv4Packet::new_checked(eth.payload()) else {
                return Seen::Nothing;
            };
            let Ok(repr) = Ipv4Repr::parse(&ip, &sums) else {
                return Seen::Nothing;
            };
            (repr.src_addr.into(), repr.dst_addr.into(), repr.next_header, ip.payload())
        }
        EthernetProtocol::Ipv6 => {
            let Ok(ip) = Ipv6Packet::new_checked(eth.payload()) else {
                return Seen::Nothing;
            };
            let Ok(repr) = Ipv6Repr::parse(&ip) else {
                return Seen::Nothing;
            };
            if !matches!(repr.next_header, IpProtocol::Tcp | IpProtocol::Udp | IpProtocol::Icmpv6) {
                return Seen::Unclear;
            }
            (repr.src_addr.into(), repr.dst_addr.into(), repr.next_header, ip.payload())
        }
        _ => return Seen::Nothing,
    };
    if next != IpProtocol::Tcp {
        return Seen::Other;
    }
    match TcpPacket::new_checked(payload).and_then(|p| TcpRepr::parse(&p, &src, &dst, &sums)) {
        Ok(tcp) => Seen::Tcp(src, dst, tcp),
        Err(_) => Seen::Nothing,
    }
}

/// Порт клиента и вред от подделанного кадра; `None` вместо порта — всем.
/// `real` — настоящий кадр, из которого он сделан.
fn harm(forged: &[u8], real: Option<&[u8]>, to_server: bool) -> Option<(Option<u16>, Harm)> {
    let host = if to_server { 1 } else { 2 };
    let (src, dst, f) = match seen(forged, host) {
        Seen::Nothing => return None,
        Seen::Other => return Some((None, Harm::STUCK)),
        Seen::Unclear => return Some((None, Harm::ALL)),
        Seen::Tcp(src, dst, f) => (src, dst, f),
    };
    let port = Some(if to_server { f.src_port } else { f.dst_port });
    if let Some(Seen::Tcp(s, d, r)) = real.map(|r| seen(r, host))
        && (s, d, r.src_port, r.dst_port) == (src, dst, f.src_port, f.dst_port)
        && r.control.quash_psh() == f.control.quash_psh()
        && f.control != TcpControl::Syn
        && r.seq_number == f.seq_number
        && r.payload == f.payload
    {
        // Другие только окно и параметры: настоящий ответ всё исправит.
        // Ложное подтверждение отбрасывает данные, но не подменяет их.
        return (r.ack_number != f.ack_number).then_some((port, Harm::RESET));
    }
    Some((port, if f.control == TcpControl::Rst { Harm::RESET } else { Harm::ALL }))
}

struct World {
    now: Instant,
    server: Node,
    client: Node,
    pool: Vec<(SocketHandle, Served)>,
    clients: Vec<Client>,
    /// Всё, что отправил сервер, по порту клиента: сокет уже мог уйти.
    answered: Vec<(u16, usize, usize)>,
    /// Вред от подделок: по порту клиента и всем сразу.
    harmed: Vec<(u16, Harm)>,
    all_harmed: Harm,
    /// В сценарии выдавались cookie.
    cookies: bool,
    /// Режим новых сокетов клиента.
    mode: u8,
    /// Есть сокеты с keep-alive.
    keep: bool,
}

thread_local! {
    /// Порт отвечает на SYN без сокета номером-cookie.
    static COOKIES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Срок выданных cookie не вышел: потом на такой ACK — RST, как в ядре.
    static FRESH: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
    /// Номер соединения: начальные номера растут, как со временем в ядре.
    static TAKEN: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

fn mix(a: IpEndpoint, b: IpEndpoint, n: u32) -> u32 {
    let mut h = 0x811c_9dc5u32 ^ n;
    for e in [a, b] {
        h = (h ^ u32::from(e.port)).wrapping_mul(0x0100_0193);
        h = (h ^ u32::from(matches!(e.addr, IpAddress::Ipv6(_)))).wrapping_mul(0x0100_0193);
    }
    h
}

fn hooks() {
    // Повторный вызов — отказ: хуки одни на процесс.
    let _ = tcp::set_isn_generator(|a, b| {
        let n = TAKEN.with(|t| t.replace(t.get() + 1));
        mix(a, b, 1).wrapping_add(n.wrapping_mul(1 << 20))
    });
    let _ = tcp::set_syn_drop_policy(|_, _, port| port == PORT);
    let _ = tcp::set_syn_cookies(tcp::SynCookies {
        // Как в ядре: масштаб окна и SACK возвращает метка времени.
        make: |a, b, isn, o| {
            let ts = if o.timestamps {
                32 | u32::from(o.window_scale.unwrap_or(15)) | u32::from(o.sack) << 4
            } else {
                0
            };
            COOKIES
                .with(std::cell::Cell::get)
                .then(|| (mix(a, b, isn ^ ts) & !3, ts))
        },
        check: |a, b, isn, cookie, echo| {
            let ts = echo.map_or(0, |e| 32 | e & 31);
            (FRESH.with(std::cell::Cell::get) && cookie == mix(a, b, isn ^ ts) & !3).then_some(tcp::SynOptions {
                mss: 1220,
                window_scale: (echo.is_some() && ts & 15 != 15).then_some((ts & 15) as u8),
                sack: ts & 16 != 0,
                timestamps: echo.is_some(),
            })
        },
        clock: || 64,
        window_shift: 6,
    });
    let _ = tcp::set_tx_buffer_hooks(tcp::TxBufferHooks {
        alloc: |n| Some(vec![0; n]),
        free: drop,
        alloc_rx: |n, _| Some(vec![0; n]),
        free_rx: |_, _| (),
        alloc_large: |n, _| Some(vec![0; n]),
        free_large: |_, _| (),
        alloc_full: |n| Some(vec![0; n]),
        free_full: drop,
    });
}

impl World {
    fn new(tso: bool, mode: u8) -> World {
        hooks();
        let now = Instant::from_millis(1000);
        let mut server = Node::new(1, now, tso);
        let started = std::sync::Arc::new(tcp::RxAllowance::new(8192));
        let pool = (0..POOL)
            .map(|i| {
                // Как у входной точки: малый приём растёт, отправка — по
                // требованию.
                let mut s =
                    Socket::new(SocketBuffer::new(vec![0; 4096]), SocketBuffer::new(vec![]));
                s.set_tx_lazy(8192);
                s.set_tx_grow(32768);
                s.set_rx_grow(16384);
                // Масштаб окна 64, как в ядре: граница окна округляется.
                if i % 2 == 0 {
                    s.set_rx_wide(1 << 21);
                } else {
                    // Короткое начало, как у соединений программ: обычный буфер
                    // достаётся одному из двух сокетов, второй шлёт с начальным.
                    s.set_tx_start(2048, started.clone());
                }
                set_mode(&mut s, mode);
                s.listen(PORT).unwrap();
                (server.sockets.add(s), Served::default())
            })
            .collect();
        World {
            now,
            server,
            client: Node::new(2, now, tso),
            pool,
            clients: Vec::new(),
            answered: Vec::new(),
            harmed: Vec::new(),
            all_harmed: Harm::default(),
            cookies: false,
            mode,
            keep: mode & 6 != 0,
        }
    }

    /// Подделанный кадр — на вход узла.
    fn forge(&mut self, frame: Vec<u8>, real: Option<&[u8]>, to_server: bool) {
        match harm(&frame, real, to_server) {
            None => (),
            Some((None, h)) => self.all_harmed = self.all_harmed.and(h),
            Some((Some(port), h)) => match self.harmed.iter_mut().find(|x| x.0 == port) {
                Some(x) => x.1 = x.1.and(h),
                None => self.harmed.push((port, h)),
            },
        }
        self.wire(to_server).1.push_back(frame);
    }

    fn harm_of(&self, port: u16) -> Harm {
        let own = self.harmed.iter().find(|x| x.0 == port);
        own.map_or(self.all_harmed, |x| x.1.and(self.all_harmed))
    }

    /// Данные соединения обязаны быть целы.
    fn intact(&self, port: u16) -> bool {
        let h = self.harm_of(port);
        !h.altered && !(h.reset && self.cookies)
    }

    fn set_cookies(&mut self, on: bool) {
        COOKIES.with(|c| c.set(on));
        self.cookies |= on;
    }

    fn connect(&mut self, ipv6: bool) {
        if self.clients.len() == CLIENTS {
            return;
        }
        let port = 40000 + self.clients.len() as u16;
        let mut s = Socket::new(
            SocketBuffer::new(vec![0; 8192]),
            SocketBuffer::new(vec![0; 8192]),
        );
        // Каждый второй клиент — с метками времени.
        s.set_tsval_generator((port % 2 == 0).then_some(|| 7));
        set_mode(&mut s, self.mode);
        let to = if ipv6 { v6(1) } else { v4(1) };
        s.connect(self.client.iface.context(), (to, PORT), port)
            .unwrap();
        self.clients.push(Client {
            handle: self.client.sockets.add(s),
            port,
            sent: 0,
            got: 0,
            closing: false,
            torn: false,
        });
    }

    /// Программы: сервер принимает соединения и читает, клиент читает.
    fn apps(&mut self) {
        for i in 0..self.pool.len() {
            let handle = self.pool[i].0;
            let remote = self.server.sockets.get::<Socket>(handle).remote_endpoint();
            let check = remote.is_some_and(|r| self.intact(r.port));
            let served = &mut self.pool[i].1;
            let s = self.server.sockets.get_mut::<Socket>(handle);
            if let Some(remote) = s.remote_endpoint()
                && s.state() != State::SynReceived
            {
                if served.port != remote.port {
                    *served = Served {
                        port: remote.port,
                        ..Served::default()
                    };
                }
                let c = self.clients.iter().find(|c| c.port == remote.port);
                let sent = c.map_or(0, |c| c.sent);
                let check = check && !c.is_some_and(|c| c.torn);
                receive(s, remote.port, true, &mut served.got, sent, check);
                self.answered.retain(|a| a.0 != remote.port);
                self.answered.push((remote.port, served.sent, served.got));
            }
            if s.state() == State::CloseWait {
                s.close();
            }
            // Молчание дольше тайм-аута: RST мог не дойти, как при `abort`.
            if s.take_expired() {
                for c in self.clients.iter_mut().filter(|c| c.port == served.port) {
                    c.torn = true;
                }
            }
            if !s.is_open() && s.remote_endpoint().is_none() {
                *served = Served::default();
                s.listen(PORT).unwrap();
            }
        }
        for i in 0..self.clients.len() {
            let check = self.intact(self.clients[i].port);
            let c = &mut self.clients[i];
            let s = self.client.sockets.get_mut::<Socket>(c.handle);
            let sent = self
                .answered
                .iter()
                .find(|a| a.0 == c.port)
                .map_or(0, |a| a.1);
            receive(s, c.port, false, &mut c.got, sent, check && !c.torn);
            if s.state() == State::CloseWait {
                s.close();
                c.closing = true;
            }
        }
        self.check_closed();
    }

    /// TIME-WAIT: сторона получила конец потока и подтверждение своего. Значит,
    /// и данные до него дошли в обе стороны.
    fn check_closed(&self) {
        let ended = |s: &Socket, port| {
            s.state() == State::TimeWait && s.remote_endpoint().is_some_and(|r| r.port == port)
        };
        for c in &self.clients {
            if c.torn || self.harm_of(c.port).stuck || !self.intact(c.port) {
                continue;
            }
            let client = self.client.sockets.get::<Socket>(c.handle);
            let mut pool = self.pool.iter().map(|(h, _)| self.server.sockets.get::<Socket>(*h));
            if ended(client, c.port) || pool.any(|s| ended(s, c.port)) {
                let served = self.answered.iter().find(|a| a.0 == c.port);
                let (sent, got) = served.map_or((0, 0), |a| (a.1, a.2));
                assert!(
                    got == c.sent && c.got == sent,
                    "порт {}: конец потока раньше данных: клиент {}/{got}, сервер {sent}/{}",
                    c.port,
                    c.sent,
                    c.got
                );
            }
        }
    }

    /// Разбор находки: `TCP_TRACE=1 …/tcp ФАЙЛ` печатает кадры на проводе.
    fn trace(&self) {
        use smoltcp::wire::{EthernetFrame, PrettyPrinter};
        for (name, card) in [("клиент", &self.client.card), ("сервер", &self.server.card)] {
            for f in &card.tx {
                let text = PrettyPrinter::<EthernetFrame<&[u8]>>::new("", &f.as_slice()).to_string();
                println!("{} {name}: {}", self.now, text.lines().last().unwrap_or(""));
            }
        }
    }

    fn step(&mut self) {
        self.server.poll(self.now);
        self.client.poll(self.now);
        self.apps();
        self.server.poll(self.now);
        self.client.poll(self.now);
    }

    fn wire(&mut self, to_server: bool) -> (&mut VecDeque<Vec<u8>>, &mut VecDeque<Vec<u8>>) {
        if to_server {
            (&mut self.client.card.tx, &mut self.server.card.rx)
        } else {
            (&mut self.server.card.tx, &mut self.client.card.rx)
        }
    }

    /// Стеки работают, и провод доставляет всё.
    fn deliver(&mut self) {
        self.step();
        if std::env::var_os("TCP_TRACE").is_some() {
            self.trace();
        }
        for to_server in [true, false] {
            let (from, to) = self.wire(to_server);
            to.append(from);
        }
        let quiet = self.client.card.rx.is_empty() && self.server.card.rx.is_empty();
        self.now += Duration::from_millis(if quiet { 250 } else { 1 });
    }

    fn deliver_for(&mut self, secs: u64) {
        let end = self.now + Duration::from_secs(secs);
        while self.now < end {
            self.deliver();
        }
    }

    /// Соединения, открытые с обеих сторон.
    fn open(&self) -> Vec<u16> {
        let established = |s: &Socket, port| {
            s.state() == State::Established && s.remote_endpoint().is_some_and(|r| r.port == port)
        };
        let both = |c: &&Client| {
            let s = self.client.sockets.get::<Socket>(c.handle);
            s.state() == State::Established
                && self
                    .pool
                    .iter()
                    .any(|(h, _)| established(self.server.sockets.get::<Socket>(*h), c.port))
        };
        self.clients.iter().filter(both).map(|c| c.port).collect()
    }

    /// По байту в обе стороны; `false` — отправить не вышло.
    fn exchange(&mut self, port: u16) -> bool {
        let Some(c) = self.clients.iter_mut().find(|c| c.port == port) else {
            return false;
        };
        let up = c.sent;
        send(self.client.sockets.get_mut(c.handle), port, true, &mut c.sent, 1);
        let up = c.sent > up;
        for (h, served) in self.pool.iter_mut().filter(|x| x.1.port == port) {
            let down = served.sent;
            send(self.server.sockets.get_mut(*h), port, false, &mut served.sent, 1);
            if let Some(a) = self.answered.iter_mut().find(|a| a.0 == port) {
                a.1 = served.sent;
            }
            return up && served.sent > down && !c.torn;
        }
        false
    }

    /// Всё отправленное в обе стороны подтверждено.
    fn quiet(&self, port: u16) -> bool {
        let c = self.clients.iter().filter(|c| c.port == port && !c.torn);
        let mut up = c.map(|c| self.client.sockets.get::<Socket>(c.handle));
        let down = self.pool.iter().map(|(h, _)| self.server.sockets.get::<Socket>(*h));
        let mut down = down.filter(|s| s.remote_endpoint().is_some_and(|r| r.port == port));
        up.all(|s| s.send_queue() == 0) && down.all(|s| s.send_queue() == 0)
    }

    /// Программы молчат, провод исправен: keep-alive держит соединения.
    fn idle(&mut self) {
        // Тайм-аут мог идти ещё со времени сбоев, а пауза повтора — вырасти
        // до него. Кому подтвердили новый байт, у того всё начато заново.
        let mut before = self.open();
        before.retain(|&port| self.exchange(port));
        for _ in 0..400 {
            let open = self.open();
            before.retain(|port| open.contains(port));
            if before.iter().all(|&port| self.quiet(port)) {
                break;
            }
            self.deliver();
        }
        before.retain(|&port| self.quiet(port));
        self.deliver_for(2 * MAX_TIMEOUT);
        let after = self.open();
        for port in before {
            assert!(
                after.contains(&port) || self.harm_of(port).stuck,
                "порт {port}: тайм-аут при живом собеседнике"
            );
        }
    }

    /// Сбои кончились: всё доходит. Либо данные дошли, либо разрыв виден.
    fn calm(&mut self) {
        COOKIES.with(|c| c.set(false));
        // Повтор передачи — до минуты, соседа ищут ещё секунды.
        for i in 0..4000 {
            if i == 500 {
                FRESH.with(|f| f.set(false));
            }
            self.deliver();
            if self.clients.iter().all(|c| self.settled(c)) {
                if self.keep {
                    self.idle();
                }
                return;
            }
        }
        if self.clients.iter().all(|c| self.settled(c) || self.harm_of(c.port).stuck) {
            return;
        }
        for c in &self.clients {
            let s = self.client.sockets.get::<Socket>(c.handle);
            println!(
                "клиент {}: {} отправил {} принял {}; сервер {:?}",
                c.port,
                s.state(),
                c.sent,
                c.got,
                self.answered.iter().find(|a| a.0 == c.port)
            );
        }
        for (h, served) in &self.pool {
            let s = self.server.sockets.get::<Socket>(*h);
            println!("сервер: {} {:?} порт {}", s.state(), s.remote_endpoint(), served.port);
        }
        panic!("соединение зависло");
    }

    fn settled(&self, c: &Client) -> bool {
        let s = self.client.sockets.get::<Socket>(c.handle);
        if c.torn || !s.is_open() || s.state() == State::SynSent {
            return true;
        }
        if c.closing {
            return false;
        }
        match self.answered.iter().find(|a| a.0 == c.port) {
            Some(&(_, sent, got)) => got == c.sent && c.got == sent,
            // Сервер о нём не знает, и спросить клиенту нечего.
            None => c.sent == 0,
        }
    }
}

/// Кадр чужого узла: верный Ethernet и IP с произвольным содержимым.
fn foreign(kind: u8, body: &[u8], to_server: bool) -> Vec<u8> {
    let to = if to_server { 1 } else { 2 };
    let mut f = Vec::with_capacity(60 + body.len());
    f.extend_from_slice(&mac(to).0);
    f.extend_from_slice(&mac(9).0);
    let (next, body) = body.split_first().map_or((6, body), |(n, b)| (*n, b));
    if kind & 1 == 0 {
        f.extend_from_slice(&[8, 0, 0x45, 0]);
        f.extend_from_slice(&(20 + body.len() as u16).to_be_bytes());
        // Флаги и смещение фрагмента — из сценария.
        let frag = u16::from(kind >> 1) << 8 | u16::from(next);
        f.extend_from_slice(&[0, 7]);
        f.extend_from_slice(&(if kind & 2 == 0 { 0 } else { frag }).to_be_bytes());
        f.extend_from_slice(&[64, next, 0, 0, 10, 0, 0, 9, 10, 0, 0, to]);
    } else {
        f.extend_from_slice(&[0x86, 0xdd, 0x60, 0, 0, 0]);
        f.extend_from_slice(&(body.len() as u16).to_be_bytes());
        f.extend_from_slice(&[next, 255]);
        for host in [9, to] {
            let IpAddress::Ipv6(a) = v6(host) else {
                unreachable!()
            };
            f.extend_from_slice(&a.octets());
        }
    }
    f.extend_from_slice(body);
    f
}

/// Подтверждение без данных из кадра TCP поверх IPv4 с блоками SACK
/// `(начало, длина)`, начало — от номера подтверждения.
fn with_sack(frame: &[u8], blocks: &[(u32, u32)]) -> Option<Vec<u8>> {
    const TCP: usize = 34;
    if frame.len() < TCP + 20 || frame[12..15] != [8, 0, 0x45] || frame[23] != 6 || frame[TCP + 13] & 0x17 != 0x10 {
        return None;
    }
    let mut f = frame[..TCP + 20].to_vec();
    let ack = u32::from_be_bytes(f[TCP + 8..TCP + 12].try_into().unwrap());
    f.extend_from_slice(&[1, 1, 5, 2 + 8 * blocks.len() as u8]);
    for &(start, len) in blocks {
        let start = ack.wrapping_add(start);
        f.extend_from_slice(&start.to_be_bytes());
        f.extend_from_slice(&start.wrapping_add(len).to_be_bytes());
    }
    f[TCP + 12] = ((f.len() - TCP) as u8 / 4) << 4;
    let total = (f.len() - 14) as u16;
    f[16..18].copy_from_slice(&total.to_be_bytes());
    Some(f)
}

struct Script<'a>(&'a [u8]);

impl<'a> Script<'a> {
    fn next(&mut self) -> Option<u8> {
        let (b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*b)
    }

    fn arg(&mut self) -> usize {
        self.next().unwrap_or(0).into()
    }

    fn take(&mut self, n: usize) -> &'a [u8] {
        let (a, b) = self.0.split_at(n.min(self.0.len()));
        self.0 = b;
        a
    }
}

fn run(data: &[u8]) {
    let mut s = Script(data);
    // Бит 0 — cookies, бит 1 — TSO, выше — режим сокетов (`set_mode`).
    let start = s.arg() as u8;
    let mut w = World::new(start & 2 != 0, start >> 2);
    COOKIES.with(|c| c.set(false));
    w.set_cookies(start & 1 == 1);
    FRESH.with(|f| f.set(true));
    TAKEN.with(|t| t.set(0));
    while let Some(op) = s.next() {
        let to_server = op & 0x80 != 0;
        match op & 0x0f {
            0 => w.connect(op & 0x10 != 0),
            1 => w.now += Duration::from_millis((s.arg() * s.arg()) as u64 / 8),
            // Доставить: один кадр или всё, что на проводе.
            2 | 3 => {
                let n = if op & 0x10 == 0 { 1 } else { WIRE };
                let (from, to) = w.wire(to_server);
                let n = n.min(from.len());
                to.extend(from.drain(..n));
            }
            4 => {
                w.wire(to_server).0.pop_front();
            }
            5 => {
                let at = s.arg();
                let (from, to) = w.wire(to_server);
                if !from.is_empty() {
                    to.push_back(from[at % from.len()].clone());
                }
            }
            6 => {
                let at = s.arg();
                let from = w.wire(to_server).0;
                if !from.is_empty() {
                    let last = from.len() - 1;
                    from.swap(0, at % (last + 1));
                }
            }
            // Порча копии кадра. Сумм под `cfg(fuzzing)` smoltcp не проверяет:
            // принятая порча — то же, что подделка с верной суммой.
            7 | 8 => {
                let (pick, n) = (s.arg(), s.arg() % 4 + 1);
                let edits: Vec<(usize, u8)> = (0..n)
                    .map(|_| (s.arg() | s.arg() << 8, s.arg() as u8))
                    .collect();
                let from = w.wire(to_server).0;
                if from.is_empty() {
                    continue;
                }
                let real = from[pick % from.len()].clone();
                let mut f = real.clone();
                for (at, x) in edits {
                    let at = at % f.len();
                    f[at] ^= x;
                }
                w.forge(f, Some(&real), to_server);
            }
            9 => {
                let n = s.arg();
                let f = foreign(op >> 4, s.take(n), to_server);
                w.wire(to_server).1.push_back(f);
            }
            // Любой кадр: ARP, VLAN, обрезанные заголовки.
            10 => {
                let n = s.arg();
                let f = s.take(n).to_vec();
                w.forge(f, None, to_server);
            }
            11 => {
                let (i, n) = (s.arg(), s.arg() * 32);
                if to_server {
                    if let Some(c) = w.clients.get_mut(i % CLIENTS) {
                        let sock = w.client.sockets.get_mut::<Socket>(c.handle);
                        send(sock, c.port, true, &mut c.sent, n);
                    }
                } else {
                    let (h, served) = &mut w.pool[i % POOL];
                    let sock = w.server.sockets.get_mut::<Socket>(*h);
                    if served.port != 0 && sock.remote_endpoint().is_some() {
                        send(sock, served.port, false, &mut served.sent, n);
                        let (port, sent) = (served.port, served.sent);
                        if let Some(a) = w.answered.iter_mut().find(|a| a.0 == port) {
                            a.1 = sent;
                        }
                    }
                }
            }
            12 => {
                let i = s.arg();
                if to_server {
                    if let Some(c) = w.clients.get_mut(i % CLIENTS) {
                        let sock = w.client.sockets.get_mut::<Socket>(c.handle);
                        if op & 0x10 == 0 {
                            c.closing = true;
                            sock.close();
                        } else {
                            sock.abort();
                        }
                    }
                } else {
                    let (h, _) = w.pool[i % POOL];
                    let sock = w.server.sockets.get_mut::<Socket>(h);
                    if let Some(remote) = sock.remote_endpoint() {
                        let close = op & 0x10 != 0;
                        if !close {
                            sock.abort();
                        } else if sock.state() == State::Established {
                            sock.close();
                        } else {
                            continue;
                        }
                        for c in w.clients.iter_mut().filter(|c| c.port == remote.port) {
                            c.torn |= !close;
                            c.closing |= close;
                        }
                    }
                }
            }
            // ICMP об узком звене: номер — из кадра на проводе или выдуман.
            13 => {
                let (i, mtu) = (s.arg(), s.arg() * 8);
                let seq = w
                    .server
                    .card
                    .tx
                    .back()
                    .and_then(|f| f.get(38..42))
                    .map_or(i as i32, |b| i32::from_be_bytes([b[0], b[1], b[2], b[3]]));
                let (h, _) = w.pool[i % POOL];
                let sock = w.server.sockets.get_mut::<Socket>(h);
                sock.path_mtu(smoltcp::wire::TcpSeqNumber(seq), mtu);
            }
            // Программа меняет режим сокета на ходу, как `setsockopt`.
            14 if op & 0x20 != 0 => {
                let (i, mode) = (s.arg(), s.arg() as u8);
                w.keep |= mode & 6 != 0;
                if !to_server {
                    let (h, _) = w.pool[i % POOL];
                    set_mode(w.server.sockets.get_mut(h), mode);
                } else if let Some(c) = w.clients.get(i % CLIENTS) {
                    set_mode(w.client.sockets.get_mut(c.handle), mode);
                }
            }
            14 => w.set_cookies(op & 0x10 != 0),
            // Подтверждение с любыми блоками SACK: границы — от номера
            // подтверждения, со сдвигом на любую степень двойки. Всё остальное в
            // кадре настоящее, а отчётам SACK верить нельзя (RFC 2018, раздел 8):
            // ни данные, ни живость от них не зависят.
            _ => {
                let blocks: Vec<(u32, u32)> = (0..s.arg() % 3 + 1)
                    .map(|_| {
                        let mut edge = || ((s.arg() as u32) << (s.arg() % 32)).wrapping_add(s.arg() as u32);
                        (edge(), edge())
                    })
                    .collect();
                let (from, to) = w.wire(to_server);
                if let Some(f) = from.back().and_then(|f| with_sack(f, &blocks)) {
                    to.push_back(f);
                }
            }
        }
        // Стек займётся кадрами позже, вместе со следующими.
        if op & 0x40 == 0 {
            w.step();
        }
    }
    w.calm();
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| run(data));
