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
//! - соединение, которое никто не обрывал, не сброшено;
//! - данных в сегменте не больше, чем MSS, объявленный собеседником;
//! - кадр для карты (TSO) режется на сегменты не длиннее MTU;
//! - тайм-аут keep-alive не рвёт соединение, собеседник которого отвечает.
//!
//! Целостность и живость — пока чужой не подделал кадр этого соединения так, что подмена
//! данных или зависание законны (`Harm`). Ложный SACK и ложное окно не дают
//! права ни на то, ни на другое, RST и ложный номер подтверждения — только на
//! зависание. Остальные соединения проверяются дальше.
//!
//! Кадр, который получатель обязан отбросить, не вредит ничему (`rejected`):
//! RST не с точным номером (RFC 5961), данные за окном, подтверждение того,
//! чего не отправляли. Команда 8 метит номерами в эти границы.
//!
//! Чужой узел открывает и настоящие соединения (`Stranger`), с тех же портов,
//! что и клиент, а потом шлёт что хочет: данные с дырами, перекрытиями и за
//! окном, FIN и RST где угодно, любые подтверждения, окна и MSS. Как бы он их ни
//! нарезал, программа сервера получает байты его потока по порядку, и конец
//! потока — там, где стоял FIN. Сервер не подтверждает того, чего не получал, и
//! не шлёт ему ни чужих данных, ни больше MSS, ни дальше окна. Соединениям
//! клиента он не вредит.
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
    IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber,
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
    /// Программа оборвала соединение: собеседник увидит сброс.
    aborted: bool,
    /// Оборвал сервер, а RST мог не дойти: ACK на тот же cookie заводит
    /// соединение заново, а на проводе ещё данные прежнего.
    torn: bool,
}

/// Адрес узла клиента: с чужого узла приходят с теми же портами.
fn ours(addr: IpAddress) -> bool {
    addr == v4(2) || addr == v6(2)
}

/// Соединение сокета сервера с портом клиента `port`.
fn serves(s: &Socket, port: u16) -> bool {
    s.remote_endpoint().is_some_and(|r| r.port == port && ours(r.addr))
}

/// Соединений чужого узла за сценарий: чётные по IPv4, нечётные по IPv6.
const STRANGERS: usize = 4;

/// Чужой конец соединения с сервером. Места — от начала потока: 0 — первый
/// байт после SYN.
struct Stranger {
    port: u16,
    addr: IpAddress,
    /// Начальные номера: свой и сервера, если он ответил на этот SYN.
    iss: TcpSeqNumber,
    irs: Option<TcpSeqNumber>,
    /// Докуда сервер подтвердил и докуда отправлено.
    acked: usize,
    sent: usize,
    /// Места отправленных FIN.
    fins: Vec<usize>,
    /// Докуда получено подряд и докуда подтверждено.
    seen: usize,
    ack: usize,
    /// Самый дальний край окна, который видел сервер.
    edge: usize,
    window: u16,
    scale: Option<u8>,
    mss: usize,
    /// Кадр этого соединения прислан и помимо `Stranger`: проверять нечего.
    spoiled: bool,
}

impl Stranger {
    fn new(i: usize) -> Stranger {
        Stranger {
            port: 40000 + i as u16,
            addr: if i % 2 == 0 { v4(9) } else { v6(9) },
            iss: TcpSeqNumber(0),
            irs: None,
            acked: 0,
            sent: 0,
            fins: Vec::new(),
            seen: 0,
            ack: 0,
            edge: 0,
            window: 0,
            scale: None,
            mss: 536,
            spoiled: false,
        }
    }

    /// FIN стоит после всех данных. Если чужой сам прислал и то, что дальше,
    /// верного конца у потока нет: стек отдаёт программе и эти байты.
    fn consistent(&self) -> bool {
        self.fins.iter().all(|&n| n == self.sent)
    }

    /// Чьи байты (`byte`): поток клиента с того же порта другой.
    fn stream(&self) -> u16 {
        self.port + 10000
    }

    /// Кадр к серверу: `at` и `ack` — места в потоках.
    fn frame(&mut self, control: TcpControl, at: i32, ack: Option<i32>, data: &[u8]) -> Vec<u8> {
        let repr = TcpRepr {
            src_port: self.port,
            dst_port: PORT,
            control,
            seq_number: TcpSeqNumber(self.iss.0.wrapping_add(1).wrapping_add(at)),
            ack_number: ack.map(|n| TcpSeqNumber(self.irs.map_or(0, |i| i.0).wrapping_add(1).wrapping_add(n))),
            window_len: self.window,
            window_scale: self.scale.filter(|_| control == TcpControl::Syn),
            max_seg_size: (control == TcpControl::Syn).then_some(self.mss as u16),
            sack_permitted: control == TcpControl::Syn,
            sack_ranges: [None; 3],
            timestamp: None,
            payload: data,
        };
        if let Some(ack) = ack.filter(|&n| n >= 0 && control != TcpControl::Rst) {
            let ack = ack as usize;
            self.ack = self.ack.max(ack);
            self.edge = self.edge.max(ack + (usize::from(self.window) << self.scale.unwrap_or(0)));
        }
        let mut body = vec![0; 1 + repr.buffer_len()];
        body[0] = 6;
        let to = if is_v4(self.addr) { v4(1) } else { v6(1) };
        let mut packet = TcpPacket::new_unchecked(&mut body[1..]);
        repr.emit(&mut packet, &self.addr, &to, &ChecksumCapabilities::ignored());
        foreign(u8::from(!is_v4(self.addr)), &body, true)
    }

    /// Кадр от сервера. `cookies` — MSS и масштаб окна сервер мог не запомнить.
    fn receive(&mut self, f: &TcpRepr, cookies: bool) {
        if f.control == TcpControl::Syn {
            if f.ack_number == Some(self.iss + 1) {
                self.irs = Some(f.seq_number);
                (self.seen, self.ack, self.edge) = (0, 0, self.window.into());
            }
            return;
        }
        let (Some(irs), false) = (self.irs, self.spoiled || f.control == TcpControl::Rst) else {
            return;
        };
        let place = |n: TcpSeqNumber, start: TcpSeqNumber| n.0.wrapping_sub(start.0).wrapping_sub(1);
        if let Some(ack) = f.ack_number.map(|n| place(n, self.iss)) {
            let sent = self.sent + usize::from(!self.fins.is_empty());
            assert!(ack <= sent as i32, "чужой {}: подтверждено {ack}, отправлено {sent}", self.port);
            self.acked = ack.max(0) as usize;
        }
        let at = place(f.seq_number, irs);
        let end = (at + f.payload.len() as i32).max(0) as usize;
        for (i, b) in f.payload.iter().enumerate() {
            // Байт keep-alive стоит перед неподтверждённым и ничего не значит.
            let at = at + i as i32;
            if at >= self.ack as i32 {
                assert_eq!(*b, byte(self.stream(), false, at as usize), "чужой {}: байт {at}", self.port);
            }
        }
        if !cookies {
            let len = f.payload.len();
            let mss = if self.mss == 0 { 536 } else { self.mss.max(48) };
            assert!(len <= mss, "чужой {}: сегмент {len} байт больше MSS {mss}", self.port);
            // Проба нулевого окна — один байт.
            assert!(len <= 1 || end <= self.edge, "чужой {}: данные до {end} за окном {}", self.port, self.edge);
        }
        if at <= self.seen as i32 {
            self.seen = self.seen.max(end + usize::from(f.control == TcpControl::Fin));
        }
    }
}

fn is_v4(addr: IpAddress) -> bool {
    matches!(addr, IpAddress::Ipv4(_))
}

/// Соединение на стороне сервера, по порту клиента.
#[derive(Clone, Copy, Default)]
struct Served {
    /// Чужое соединение: место в `World::strangers` и его начальный номер.
    stranger: Option<(usize, TcpSeqNumber)>,
    /// 0 — соединение не клиента.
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
        // Соединения клиента такой кадр не касается.
        Seen::Tcp(src, dst, _) if !ours(if to_server { src } else { dst }) => return None,
        Seen::Tcp(src, dst, f) => (src, dst, f),
    };
    let port = Some(if to_server { f.src_port } else { f.dst_port });
    if let Some(Seen::Tcp(s, d, r)) = real.map(|r| seen(r, host))
        && (s, d, r.src_port, r.dst_port) == (src, dst, f.src_port, f.dst_port)
        && r.control.quash_psh() == f.control.quash_psh()
        && r.seq_number == f.seq_number
        && r.payload == f.payload
        && (f.control != TcpControl::Syn
            || (r.ack_number, r.sack_permitted, r.timestamp) == (f.ack_number, f.sack_permitted, f.timestamp))
    {
        if f.control == TcpControl::Syn {
            // MSS по пути меняют и честные маршрутизаторы. С чужим масштабом
            // стороны по-разному понимают окно: оно может остаться нулевым.
            return (r.window_scale != f.window_scale).then_some((port, Harm::STUCK));
        }
        // Другие только окно и параметры: настоящий ответ всё исправит.
        // Ложное подтверждение отбрасывает данные, но не подменяет их.
        return (r.ack_number != f.ack_number).then_some((port, Harm::RESET));
    }
    Some((port, if f.control == TcpControl::Rst { Harm::RESET } else { Harm::ALL }))
}

/// Сокет, у которого рукопожатие позади, обязан отбросить кадр, не изменив ни
/// данных, ни соединения.
fn rejected(s: &Socket, f: &TcpRepr) -> bool {
    if matches!(s.state(), State::Closed | State::Listen | State::SynSent | State::SynReceived) {
        return false;
    }
    let [acked, sent, next, end] = s.edges();
    if f.control == TcpControl::Rst {
        return f.seq_number != next;
    }
    let Some(ack) = f.ack_number else {
        return true;
    };
    f.control == TcpControl::Syn
        || ack < acked
        || ack > sent
        || f.seq_number > end
        || f.seq_number + f.payload.len() < next
        || (ack == acked && f.payload.is_empty() && f.control != TcpControl::Fin)
}

/// Копия кадра TCP, где одно поле поставлено на границу: `kind` — какое и с
/// какими флагами, `near` — сдвиг от границы или номер значения.
fn aimed(frame: &[u8], kind: u8, near: u8, edges: Option<[TcpSeqNumber; 4]>) -> Option<Vec<u8>> {
    let tcp = match frame.get(12..15)? {
        [8, 0, ihl] if *frame.get(23)? == 6 => 14 + usize::from(ihl & 0x0f) * 4,
        [0x86, 0xdd, _] if *frame.get(20)? == 6 => 54,
        _ => return None,
    };
    let mut f = frame.to_vec();
    let mut p = TcpPacket::new_checked(f.get_mut(tcp..)?).ok()?;
    let (header, len) = (usize::from(p.header_len()), p.segment_len());
    match kind & 0x30 {
        0x10 => p.set_rst(true),
        0x20 => p.set_fin(true),
        0x30 => p.set_syn(true),
        _ => (),
    }
    let shift = |at: TcpSeqNumber| TcpSeqNumber(at.0.wrapping_add(i32::from(near as i8)));
    let pick = |values: &[u16]| values[usize::from(near) % values.len()];
    match (kind & 7, edges) {
        (0, Some([_, _, next, _])) => p.set_seq_number(shift(next)),
        (1, Some([_, _, _, end])) => p.set_seq_number(shift(end)),
        // Кадр кончается у края окна.
        (2, Some([_, _, _, end])) => p.set_seq_number(shift(TcpSeqNumber(end.0.wrapping_sub(len as i32)))),
        (3, Some([acked, ..])) => p.set_ack_number(shift(acked)),
        (4, Some([_, sent, ..])) => p.set_ack_number(shift(sent)),
        (5, _) => p.set_window_len(pick(&[0, 1, 2, 63, 64, 1459, 0x7fff, 0x8000, 0xffff])),
        // MSS и масштаб окна — только в SYN.
        (n @ (6 | 7), _) => {
            let option = if n == 6 { 2 } else { 3 };
            let options = p.options_mut();
            let mut at = 0;
            while *options.get(at)? != option {
                at += if options[at] == 1 { 1 } else { usize::from(*options.get(at + 1)?).max(2) };
            }
            if n == 6 {
                let mss = pick(&[0, 1, 47, 48, 49, 64, 88, 536, 1220, 1460, 8960, 0xffff]);
                options.get_mut(at + 2..at + 4)?.copy_from_slice(&mss.to_be_bytes());
            } else {
                *options.get_mut(at + 2)? = near;
            }
        }
        _ => return None,
    }
    // Без данных: так выглядят и RST, и чистое подтверждение.
    if kind & 8 != 0 {
        f.truncate(tcp + header);
        let (at, start) = if tcp == 54 { (18, 54) } else { (16, 14) };
        let total = (f.len() - start) as u16;
        f[at..at + 2].copy_from_slice(&total.to_be_bytes());
    }
    Some(f)
}

struct World {
    now: Instant,
    /// Чужой узел: сам отвечает только на ARP и NDP.
    foreign: Node,
    strangers: Vec<Stranger>,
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
    /// Порты клиентов, чьи соединения сброшены на сервере.
    reset: Vec<u16>,
    /// Наибольший MSS из SYN, дошедших до узла: порт клиента, до сервера ли.
    mss: Vec<(u16, bool, usize)>,
    /// Последний доставленный кадр: к клиенту и к серверу.
    last: [Option<Vec<u8>>; 2],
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
        alloc: |n, _| Some(vec![0; n]),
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
            foreign: Node::new(9, now, false),
            strangers: (0..STRANGERS).map(Stranger::new).collect(),
            server,
            client: Node::new(2, now, tso),
            pool,
            clients: Vec::new(),
            answered: Vec::new(),
            harmed: Vec::new(),
            all_harmed: Harm::default(),
            cookies: false,
            reset: Vec::new(),
            mss: Vec::new(),
            last: [None, None],
            mode,
            keep: mode & 6 != 0,
        }
    }

    /// Кадр дошёл до узла: запоминает MSS из SYN, а у настоящего (`real`)
    /// сверяет с ним длину данных.
    fn arrived(&mut self, frame: &[u8], to_server: bool, real: bool) {
        let Seen::Tcp(_, _, f) = seen(frame, if to_server { 1 } else { 2 }) else {
            return;
        };
        let port = if to_server { f.src_port } else { f.dst_port };
        if f.control == TcpControl::Syn {
            // Без MSS и с нулём — 536; меньше 48 стек не берёт.
            let mss = f.max_seg_size.filter(|&n| n != 0).map_or(536, |n| usize::from(n).max(48));
            match self.mss.iter_mut().find(|x| (x.0, x.1) == (port, to_server)) {
                Some(x) => x.2 = x.2.max(mss),
                None => self.mss.push((port, to_server, mss)),
            }
        } else if real && !self.cookies {
            let limit = self.mss.iter().find(|x| (x.0, x.1) == (port, !to_server));
            assert!(
                limit.is_none_or(|x| f.payload.len() <= x.2),
                "порт {port}: сегмент {} байт больше MSS {limit:?}",
                f.payload.len()
            );
        }
    }

    /// Кадр с адреса чужого узла, но не от `Stranger`.
    fn spoil(&mut self, frame: &[u8]) {
        let of = match seen(frame, 1) {
            Seen::Tcp(src, _, f) => Some((src, f.src_port)),
            Seen::Unclear => None,
            Seen::Nothing | Seen::Other => return,
        };
        for x in &mut self.strangers {
            x.spoiled |= of.is_none_or(|of| of == (x.addr, x.port));
        }
    }

    /// Кадры сервера чужому узлу: доходят сразу и мимо клиента.
    fn to_strangers(&mut self) {
        let mut other = false;
        for f in std::mem::take(&mut self.server.card.tx) {
            let own = f[..6] == mac(9).0;
            if let Seen::Tcp(_, dst, tcp) = seen(&f, 9) {
                if own {
                    self.show("сервер чужому", &f);
                }
                let x = self.strangers.iter_mut().find(|x| (x.addr, x.port) == (dst, tcp.dst_port));
                if let Some(x) = x {
                    x.receive(&tcp, self.cookies);
                }
            } else if own || f[0] & 1 == 1 {
                self.foreign.card.rx.push_back(f.clone());
                other = true;
            }
            if !own {
                self.server.card.tx.push_back(f);
            }
        }
        if other {
            self.foreign.poll(self.now);
            let answers = std::mem::take(&mut self.foreign.card.tx);
            self.server.card.rx.extend(answers.into_iter().filter(|f| f[..6] == mac(1).0));
        }
    }

    /// Чужой узел шлёт кадр своего соединения `who & 3`. Что — биты 2–4, бит 5
    /// — места шагом 64, а не 1; `a` — сдвиг места, `b` — длина или окно.
    fn stranger(&mut self, who: u8, a: u8, b: u8) {
        const WINDOWS: [u16; 8] = [0, 1, 63, 64, 536, 4096, 0x7fff, 0xffff];
        self.settle(true);
        let i = usize::from(who) % STRANGERS;
        let ends = Some(IpEndpoint::new(self.strangers[i].addr, self.strangers[i].port));
        let held = self.pool.iter().any(|(h, _)| self.server.sockets.get::<Socket>(*h).remote_endpoint() == ends);
        let x = &mut self.strangers[i];
        let shift = i32::from(a as i8) * if who & 0x20 == 0 { 1 } else { 64 };
        let window = WINDOWS[usize::from(b) % WINDOWS.len()];
        let seen = Some(x.seen as i32);
        let at = x.acked as i32 + shift;
        let frame = match who >> 2 & 7 {
            // SYN: нового соединения или поверх ещё живого.
            0 if held => x.frame(TcpControl::Syn, at, None, &[]),
            0 => {
                let old = std::mem::replace(x, Stranger::new(i));
                x.spoiled = old.spoiled;
                x.iss = TcpSeqNumber(old.iss.0.wrapping_add(0x1234_5678));
                x.mss = [1460, 0, 1, 48, 88, 536, 1220, 8960][usize::from(a) % 8];
                x.scale = (b & 0x80 == 0).then_some(b >> 3 & 0x0f);
                x.window = window;
                x.frame(TcpControl::Syn, -1, None, &[])
            }
            // Подтверждение: окно, ложные и частичные номера.
            1 => {
                x.window = window;
                x.frame(TcpControl::None, x.acked as i32, seen.map(|n| n + shift), &[])
            }
            n @ (2 | 3) => {
                let len = usize::from(b) * 5;
                let data: Vec<u8> = (0..len as i32).map(|i| byte(x.stream(), true, (at + i) as usize)).collect();
                let end = at + len as i32;
                x.sent = x.sent.max(end.max(0) as usize);
                if n == 3 && end >= 0 {
                    x.fins.push(end as usize);
                }
                x.frame(if n == 3 { TcpControl::Fin } else { TcpControl::Psh }, at, seen, &data)
            }
            4 => x.frame(TcpControl::Rst, at, seen, &[]),
            // SYN|ACK посреди соединения.
            5 => x.frame(TcpControl::Syn, at, seen, &[]),
            // Всё, что подтвердил сервер, и ответ на всё, что он прислал.
            _ => x.frame(TcpControl::None, x.acked as i32, seen, &[]),
        };
        self.show("чужой", &frame);
        self.server.card.rx.push_back(frame);
    }

    /// Получатель разбирает всё, что уже пришло.
    fn settle(&mut self, to_server: bool) {
        let node = if to_server { &mut self.server } else { &mut self.client };
        node.poll(self.now);
    }

    /// Сокет соединения, которому придёт кадр.
    fn receiver(&self, src: IpAddress, dst: IpAddress, f: &TcpRepr, to_server: bool) -> Option<&Socket<'static>> {
        let ends = (Some(IpEndpoint::new(dst, f.dst_port)), Some(IpEndpoint::new(src, f.src_port)));
        let own = |s: &&Socket<'static>| (s.local_endpoint(), s.remote_endpoint()) == ends;
        if to_server {
            self.pool.iter().map(|(h, _)| self.server.sockets.get::<Socket>(*h)).find(own)
        } else {
            self.clients.iter().map(|c| self.client.sockets.get::<Socket>(c.handle)).find(own)
        }
    }

    /// Подделанный кадр — на вход узла. `alone` — стек займётся им сразу, и
    /// состояние получателя известно.
    fn forge(&mut self, frame: Vec<u8>, real: Option<&[u8]>, to_server: bool, alone: bool) {
        self.spoil(&frame);
        if alone {
            self.settle(to_server);
        }
        let refused = alone
            && match seen(&frame, if to_server { 1 } else { 2 }) {
                Seen::Tcp(src, dst, f) => self.receiver(src, dst, &f, to_server).is_some_and(|s| rejected(s, &f)),
                _ => false,
            };
        match harm(&frame, real, to_server).filter(|_| !refused) {
            None => (),
            Some((None, h)) => self.all_harmed = self.all_harmed.and(h),
            Some((Some(port), h)) => match self.harmed.iter_mut().find(|x| x.0 == port) {
                Some(x) => x.1 = x.1.and(h),
                None => self.harmed.push((port, h)),
            },
        }
        self.arrived(&frame, to_server, false);
        self.wire(to_server).1.push_back(frame);
    }

    fn harm_of(&self, port: u16) -> Harm {
        let own = self.harmed.iter().find(|x| x.0 == port);
        own.map_or(self.all_harmed, |x| x.1.and(self.all_harmed))
    }

    /// Данные соединения обязаны быть целы.
    fn intact(&self, port: u16) -> bool {
        let h = self.harm_of(port);
        // После ложного подтверждения FIN байт keep-alive встаёт на его место.
        !h.altered && !(h.reset && (self.cookies || self.keep))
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
            aborted: false,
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
                && !ours(remote.addr)
            {
                let of = |x: &Stranger| (x.addr, x.port) == (remote.addr, remote.port);
                if let Some(i) = self.strangers.iter().position(of) {
                    let x = &self.strangers[i];
                    if served.stranger != Some((i, x.iss)) {
                        *served = Served {
                            stranger: Some((i, x.iss)),
                            ..Served::default()
                        };
                    }
                    let ended = matches!(
                        s.state(),
                        State::CloseWait | State::LastAck | State::Closing | State::TimeWait
                    );
                    let check = !x.spoiled && (!ended || x.consistent());
                    receive(s, x.stream(), true, &mut served.got, x.sent, check);
                    assert!(
                        !ended || !check || x.fins.contains(&served.got),
                        "чужой {}: поток кончился на {}, FIN в {:?}",
                        x.port,
                        served.got,
                        x.fins
                    );
                } else {
                    *served = Served::default();
                    receive(s, remote.port, true, &mut served.got, 0, false);
                }
            } else if let Some(remote) = s.remote_endpoint()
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
            if s.was_reset() {
                self.reset.push(served.port);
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
        self.check_reset();
    }

    /// Сброс видит только тот, чьё соединение оборвал собеседник. Тайм-аут
    /// keep-alive и cookie, срок которой вышел, тоже кончаются сбросом.
    fn check_reset(&self) {
        if self.keep || self.cookies {
            return;
        }
        for c in self.clients.iter().filter(|c| !c.aborted && !c.torn && !self.harm_of(c.port).stuck) {
            let client = self.client.sockets.get::<Socket>(c.handle);
            assert!(
                !client.was_reset() && !self.reset.contains(&c.port),
                "порт {}: соединение сброшено, хотя его никто не обрывал",
                c.port
            );
        }
    }

    /// TIME-WAIT: сторона получила конец потока и подтверждение своего. Значит,
    /// и данные до него дошли в обе стороны.
    fn check_closed(&self) {
        for c in &self.clients {
            if c.torn || self.harm_of(c.port).stuck || !self.intact(c.port) {
                continue;
            }
            let client = self.client.sockets.get::<Socket>(c.handle);
            let mut pool = self.pool.iter().map(|(h, _)| self.server.sockets.get::<Socket>(*h));
            let ended = |s: &Socket| s.state() == State::TimeWait;
            if ended(client) || pool.any(|s| ended(s) && serves(s, c.port)) {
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
        for (name, card) in [("клиент", &self.client.card), ("сервер", &self.server.card)] {
            for f in &card.tx {
                self.show(name, f);
            }
        }
    }

    fn show(&self, name: &str, frame: &[u8]) {
        use smoltcp::wire::PrettyPrinter;
        if std::env::var_os("TCP_TRACE").is_some() {
            let text = PrettyPrinter::<EthernetFrame<&[u8]>>::new("", &frame).to_string();
            println!("{} {name}: {}", self.now, text.lines().last().unwrap_or(""));
        }
    }

    fn step(&mut self) {
        self.server.poll(self.now);
        self.client.poll(self.now);
        self.apps();
        self.server.poll(self.now);
        self.client.poll(self.now);
        self.to_strangers();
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
        self.trace();
        for to_server in [true, false] {
            let frames = std::mem::take(self.wire(to_server).0);
            for f in &frames {
                self.arrived(f, to_server, true);
            }
            self.wire(to_server).1.extend(frames);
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
            s.state() == State::Established && serves(s, port)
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
        let mut down = down.filter(|s| serves(s, port));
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
            1 => {
                let n = s.arg() as u64;
                w.now += Duration::from_millis(n * n / 8);
            }
            // Чужой узел в своём соединении.
            3 => {
                let (who, a, b) = (s.arg(), s.arg(), s.arg());
                w.stranger(who as u8, a as u8, b as u8);
            }
            // Доставить: один кадр или всё, что на проводе.
            2 => {
                let n = if op & 0x10 == 0 { 1 } else { WIRE };
                let (from, to) = w.wire(to_server);
                let n = n.min(from.len());
                let frames: Vec<_> = from.drain(..n).collect();
                to.extend(frames.iter().cloned());
                for f in &frames {
                    w.arrived(f, to_server, true);
                }
                if let Some(f) = frames.into_iter().next_back() {
                    w.last[usize::from(to_server)] = Some(f);
                }
            }
            4 => {
                w.wire(to_server).0.pop_front();
            }
            5 => {
                let at = s.arg();
                let (from, to) = w.wire(to_server);
                if !from.is_empty() {
                    let f = from[at % from.len()].clone();
                    to.push_back(f.clone());
                    w.arrived(&f, to_server, true);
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
            7 => {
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
                w.forge(f, Some(&real), to_server, op & 0x40 == 0);
            }
            // Копия кадра с полем на границе (`aimed`). Провод пуст — из
            // последнего доставленного: чужому, который угадывает номера, чужие
            // кадры не нужны. С 0x10 она заменяет настоящий кадр.
            8 => {
                let (pick, kind, near) = (s.arg(), s.arg() as u8, s.arg() as u8);
                if op & 0x40 == 0 {
                    w.settle(to_server);
                }
                let from = w.wire(to_server).0;
                let at = (!from.is_empty()).then(|| pick % from.len());
                let real = at.map(|at| from[at].clone());
                let Some(real) = real.or_else(|| w.last[usize::from(to_server)].clone()) else {
                    continue;
                };
                let edges = match seen(&real, if to_server { 1 } else { 2 }) {
                    Seen::Tcp(src, dst, f) => w.receiver(src, dst, &f, to_server).map(Socket::edges),
                    _ => None,
                };
                let Some(f) = aimed(&real, kind, near, edges) else {
                    continue;
                };
                if op & 0x10 != 0 && let Some(at) = at {
                    w.wire(to_server).0.remove(at);
                }
                w.forge(f, Some(&real), to_server, op & 0x40 == 0);
            }
            9 => {
                let n = s.arg();
                let f = foreign(op >> 4, s.take(n), to_server);
                w.spoil(&f);
                w.wire(to_server).1.push_back(f);
            }
            // Любой кадр: ARP, VLAN, обрезанные заголовки.
            10 => {
                let n = s.arg();
                let f = s.take(n).to_vec();
                w.forge(f, None, to_server, op & 0x40 == 0);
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
                    if let Some((i, _)) = served.stranger {
                        send(sock, w.strangers[i].stream(), false, &mut served.sent, n);
                    } else if served.port != 0 && sock.remote_endpoint().is_some() {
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
                            c.aborted = true;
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
                        for c in w.clients.iter_mut().filter(|c| c.port == remote.port && ours(remote.addr)) {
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
