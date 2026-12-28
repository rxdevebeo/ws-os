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
//!   либо клиент узнал о разрыве.
//!
//! Последние два — пока чужой не подделал кадр самих собеседников: тогда
//! подмена данных и разрыв законны.

#![no_main]

use std::collections::VecDeque;

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, Socket, SocketBuffer, State};
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{
    EthernetAddress, HardwareAddress, IpAddress, IpCidr, IpEndpoint,
};

const PORT: u16 = 80;
const POOL: usize = 4;
/// Соединений клиента за сценарий.
const CLIENTS: usize = 6;
/// Сколько данных одно соединение шлёт в одну сторону, не больше.
const STREAM: usize = 48 * 1024;
/// Сколько кадров держит провод: дальше — потеря, как в очереди карты.
const WIRE: usize = 64;

/// Карта узла: кадры к нему и от него.
#[derive(Default)]
struct Card {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);

impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = vec![0; len];
        let r = f(&mut frame);
        if self.0.len() < WIRE {
            self.0.push_back(frame);
        }
        r
    }
}

impl Device for Card {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        let frame = self.rx.pop_front()?;
        Some((Rx(frame), Tx(&mut self.tx)))
    }

    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1514;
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
    fn new(host: u8, now: Instant) -> Node {
        let mut card = Card::default();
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
    /// Программа закрыла или оборвала соединение сама.
    done: bool,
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

struct World {
    now: Instant,
    server: Node,
    client: Node,
    pool: Vec<(SocketHandle, Served)>,
    clients: Vec<Client>,
    /// Всё, что отправил сервер, по порту клиента: сокет уже мог уйти.
    answered: Vec<(u16, usize, usize)>,
    /// Кадр собеседников подделан: целостность больше не обещана.
    forged: bool,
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
    fn new() -> World {
        hooks();
        let now = Instant::from_millis(1000);
        let mut server = Node::new(1, now);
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
                s.listen(PORT).unwrap();
                (server.sockets.add(s), Served::default())
            })
            .collect();
        World {
            now,
            server,
            client: Node::new(2, now),
            pool,
            clients: Vec::new(),
            answered: Vec::new(),
            forged: false,
        }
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
        let to = if ipv6 { v6(1) } else { v4(1) };
        s.connect(self.client.iface.context(), (to, PORT), port)
            .unwrap();
        self.clients.push(Client {
            handle: self.client.sockets.add(s),
            port,
            sent: 0,
            got: 0,
            done: false,
            torn: false,
        });
    }

    /// Программы: сервер принимает соединения и читает, клиент читает.
    fn apps(&mut self) {
        let check = !self.forged;
        for (handle, served) in &mut self.pool {
            let s = self.server.sockets.get_mut::<Socket>(*handle);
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
            if !s.is_open() && s.remote_endpoint().is_none() {
                *served = Served::default();
                s.listen(PORT).unwrap();
            }
        }
        for c in &mut self.clients {
            let s = self.client.sockets.get_mut::<Socket>(c.handle);
            let sent = self
                .answered
                .iter()
                .find(|a| a.0 == c.port)
                .map_or(0, |a| a.1);
            receive(s, c.port, false, &mut c.got, sent, check && !c.torn);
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

    /// Сбои кончились: всё доходит. Либо данные дошли, либо разрыв виден.
    fn calm(&mut self) {
        COOKIES.with(|c| c.set(false));
        // Повтор передачи — до минуты, соседа ищут ещё секунды.
        for i in 0..4000 {
            if i == 500 {
                FRESH.with(|f| f.set(false));
            }
            self.step();
            if std::env::var_os("TCP_TRACE").is_some() {
                self.trace();
            }
            for to_server in [true, false] {
                let (from, to) = self.wire(to_server);
                to.append(from);
            }
            self.now += Duration::from_millis(if self.client.card.rx.is_empty()
                && self.server.card.rx.is_empty()
            {
                250
            } else {
                1
            });
            if self.settled() {
                return;
            }
        }
        if self.forged {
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

    fn settled(&self) -> bool {
        self.clients.iter().all(|c| {
            let s = self.client.sockets.get::<Socket>(c.handle);
            if c.done || c.torn || !s.is_open() || s.state() == State::SynSent {
                return true;
            }
            match self.answered.iter().find(|a| a.0 == c.port) {
                Some(&(_, sent, got)) => got == c.sent && c.got == sent,
                // Сервер о нём не знает, и спросить клиенту нечего.
                None => c.sent == 0,
            }
        })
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
    let mut w = World::new();
    let mut s = Script(data);
    COOKIES.with(|c| c.set(s.arg() & 1 == 1));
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
                let (from, to) = w.wire(to_server);
                if from.is_empty() {
                    continue;
                }
                let mut f = from[pick % from.len()].clone();
                for (at, x) in edits {
                    let at = at % f.len();
                    f[at] ^= x;
                }
                to.push_back(f);
                w.forged = true;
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
                w.wire(to_server).1.push_back(f);
                w.forged = true;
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
                        c.done = true;
                        if op & 0x10 == 0 {
                            sock.close();
                        } else {
                            sock.abort();
                        }
                    }
                } else {
                    let (h, _) = w.pool[i % POOL];
                    let sock = w.server.sockets.get_mut::<Socket>(h);
                    if let Some(remote) = sock.remote_endpoint() {
                        sock.abort();
                        for c in w.clients.iter_mut().filter(|c| c.port == remote.port) {
                            c.torn = true;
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
            14 => COOKIES.with(|c| c.set(op & 0x10 != 0)),
            // Подтверждение с любыми блоками SACK: границы — от номера
            // подтверждения, со сдвигом на любую степень двойки.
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
                    w.forged = true;
                }
            }
        }
        w.step();
    }
    w.calm();
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| run(data));
