//! WSOS: response times for a far client, in virtual time: the stack sends
//! through a link with a delay, a rate, a queue and losses to a model of a
//! Linux receiver (delayed ACKs, SACK). `FAR_TABLE=1 cargo test --release
//! --test far_client -- --nocapture` prints a table for tuning.
#![cfg(all(
    feature = "std",
    feature = "medium-ip",
    feature = "proto-ipv4",
    feature = "socket-tcp"
))]

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::rc::Rc;

use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, TcpControl,
    TcpPacket, TcpRepr, TcpSeqNumber,
};

const SERVER: Ipv4Address = Ipv4Address::new(10, 0, 0, 1);
const CLIENT: Ipv4Address = Ipv4Address::new(10, 0, 0, 2);
const MSS: usize = 1460;
const SHIFT: u8 = 7;

#[derive(Clone, Copy)]
struct Link {
    /// Round trip, microseconds; all of it on the way to the client.
    rtt: u64,
    /// Bytes per microsecond.
    rate: f64,
    /// Packets that wait for the link; the rest is dropped.
    queue: usize,
    /// Losses per million data packets.
    loss: u64,
}

struct Card {
    rx: VecDeque<Vec<u8>>,
    tx: Rc<RefCell<Vec<Vec<u8>>>>,
}
struct Rx(Vec<u8>);
struct Tx(Rc<RefCell<Vec<Vec<u8>>>>);
impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl TxToken for Tx {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = vec![0; len];
        let r = f(&mut frame);
        self.0.borrow_mut().push(frame);
        r
    }
}
impl Device for Card {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx;
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx)> {
        let tx = Tx(self.tx.clone());
        self.rx.pop_front().map(|f| (Rx(f), tx))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx> {
        Some(Tx(self.tx.clone()))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        caps
    }
}

/// The receiving side.
struct Client {
    next: u32,
    seq: i32,
    /// Received out of order, the latest first.
    apart: Vec<(u32, u32)>,
    unacked: usize,
    ack_at: Option<u64>,
    last_ack: Option<u32>,
    got: usize,
}

impl Client {
    fn frame(&self, control: TcpControl, payload: &[u8]) -> Vec<u8> {
        let syn = control == TcpControl::Syn;
        let mut sack_ranges = [None; 3];
        for (to, r) in sack_ranges.iter_mut().zip(&self.apart) {
            *to = Some(*r);
        }
        let tcp = TcpRepr {
            src_port: 50000,
            dst_port: 80,
            control,
            seq_number: TcpSeqNumber(self.seq),
            ack_number: (!syn).then_some(TcpSeqNumber(self.next as i32)),
            window_len: if syn { u16::MAX } else { (4 << 20 >> SHIFT) as u16 },
            window_scale: syn.then_some(SHIFT),
            max_seg_size: syn.then_some(MSS as u16),
            sack_permitted: syn,
            sack_ranges,
            timestamp: None,
            payload,
        };
        let ip = Ipv4Repr {
            src_addr: CLIENT,
            dst_addr: SERVER,
            next_header: IpProtocol::Tcp,
            payload_len: tcp.buffer_len(),
            hop_limit: 64,
        };
        let mut frame = vec![0; ip.buffer_len() + tcp.buffer_len()];
        let sums = ChecksumCapabilities::default();
        let mut packet = Ipv4Packet::new_unchecked(&mut frame[..]);
        ip.emit(&mut packet, &sums);
        tcp.emit(
            &mut TcpPacket::new_unchecked(packet.payload_mut()),
            &CLIENT.into(),
            &SERVER.into(),
            &sums,
        );
        frame
    }

    /// A data segment; `true` — acknowledge at once.
    fn take(&mut self, start: u32, len: usize, now: u64) -> bool {
        let end = start.wrapping_add(len as u32);
        let after = |a: u32, b: u32| (a.wrapping_sub(b) as i32) > 0;
        if !after(end, self.next) {
            return true;
        }
        if after(start, self.next) {
            let (mut a, mut b) = (start, end);
            self.apart.retain(|r| {
                let joins = !after(r.0, b) && !after(a, r.1);
                if joins {
                    a = if after(a, r.0) { r.0 } else { a };
                    b = if after(r.1, b) { r.1 } else { b };
                }
                !joins
            });
            self.apart.insert(0, (a, b));
            return true;
        }
        let before = self.next;
        let filled = !self.apart.is_empty();
        self.next = end;
        while let Some(i) = self.apart.iter().position(|r| !after(r.0, self.next)) {
            let r = self.apart.swap_remove(i);
            if after(r.1, self.next) {
                self.next = r.1;
            }
        }
        self.got += self.next.wrapping_sub(before) as usize;
        self.unacked += len;
        if filled || self.unacked >= 2 * MSS {
            return true;
        }
        self.ack_at.get_or_insert(now + 40_000);
        false
    }
}

#[derive(Debug)]
struct Run {
    /// Response times, microseconds.
    times: Vec<u64>,
    sent: usize,
    dropped: usize,
}

fn run(link: Link, size: usize, buffer: usize, responses: usize, seed: u64) -> Run {
    let trace = std::env::var("FAR_TRACE").is_ok();
    let mut random = seed | 1;
    let mut chance = move || {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        (random >> 11) % 1_000_000
    };
    let tx = Rc::new(RefCell::new(Vec::new()));
    let mut card = Card {
        rx: VecDeque::new(),
        tx: tx.clone(),
    };
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = seed;
    let mut iface = Interface::new(config, &mut card, Instant::ZERO);
    iface.update_ip_addrs(|a| {
        a.push(IpCidr::new(IpAddress::Ipv4(SERVER), 24)).unwrap();
    });
    let mut sockets = SocketSet::new(vec![]);
    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 65536]),
        tcp::SocketBuffer::new(vec![0; buffer]),
    );
    socket.set_nagle_enabled(false);
    socket.listen(80).unwrap();
    let handle = sockets.add(socket);

    let mut client = Client {
        next: 0,
        seq: 1000,
        apart: vec![],
        unacked: 0,
        ack_at: None,
        last_ack: None,
        got: 0,
    };
    // Frames on the way to the client by the time of arrival.
    let mut wire: BTreeMap<(u64, u64), Vec<u8>> = BTreeMap::new();
    let mut number = 0;
    let mut free_at = 0.0f64;
    let mut out = Run {
        times: vec![],
        sent: 0,
        dropped: 0,
    };
    card.rx.push_back(client.frame(TcpControl::Syn, &[]));
    client.seq += 1;
    let mut now = 0u64;
    let mut asked = 0u64;
    let mut left = 0usize;
    let chunk = [7u8; 65536];
    loop {
        let at = Instant::from_micros(now as i64);
        loop {
            iface.poll(at, &mut card, &mut sockets);
            let socket = sockets.get_mut::<tcp::Socket>(handle);
            while socket.can_recv() {
                socket.recv(|b| (b.len(), ())).unwrap();
                left = size;
            }
            let mut wrote = false;
            while left > 0 && socket.can_send() {
                let n = socket.send_slice(&chunk[..left.min(chunk.len())]).unwrap();
                left -= n;
                wrote = true;
            }
            if !wrote && card.rx.is_empty() {
                break;
            }
        }
        for frame in tx.borrow_mut().drain(..) {
            let data = frame.len() > 100;
            out.sent += data as usize;
            let start = free_at.max(now as f64);
            let waiting = (start - now as f64) * link.rate / 1500.0;
            let lost = data && chance() < link.loss;
            if trace {
                let p = Ipv4Packet::new_checked(&frame[..]).unwrap();
                let t = TcpPacket::new_checked(p.payload()).unwrap();
                println!(
                    "{:9.3} send {} +{} {}",
                    now as f64 / 1000.0,
                    (t.seq_number().0 as u32).wrapping_sub(client.next),
                    t.payload().len(),
                    if lost { "LOST" } else if waiting > link.queue as f64 { "DROP" } else { "" }
                );
            }
            if waiting > link.queue as f64 || lost {
                out.dropped += 1;
                continue;
            }
            free_at = start + frame.len() as f64 / link.rate;
            number += 1;
            wire.insert((free_at as u64 + link.rtt, number), frame);
        }
        // The next event.
        let mut next = u64::MAX;
        if let Some((&(t, _), _)) = wire.first_key_value() {
            next = next.min(t);
        }
        if let Some(t) = client.ack_at {
            next = next.min(t);
        }
        if let Some(t) = iface.poll_at(at, &sockets) {
            next = next.min((t.total_micros() as u64).max(now + 1));
        }
        assert!(next != u64::MAX, "the connection hangs");
        assert!(next < 3_600_000_000, "the connection is stuck");
        now = next;
        let mut ack = client.ack_at.is_some_and(|t| t <= now);
        while let Some((&key, _)) = wire.first_key_value().filter(|(k, _)| k.0 <= now) {
            let frame = wire.remove(&key).unwrap();
            let packet = Ipv4Packet::new_checked(&frame[..]).unwrap();
            let seg = TcpPacket::new_checked(packet.payload()).unwrap();
            let start = seg.seq_number().0 as u32;
            if seg.syn() {
                client.next = start.wrapping_add(1);
                asked = now;
                let frame = client.frame(TcpControl::Psh, b"GET");
                card.rx.push_back(frame);
                client.seq += 3;
                continue;
            }
            if seg.payload().is_empty() {
                continue;
            }
            if client.take(start, seg.payload().len(), now) {
                // One ACK per segment out of order, as in Linux.
                let frame = client.frame(TcpControl::None, &[]);
                card.rx.push_back(frame);
                client.last_ack = Some(client.next);
                client.unacked = 0;
                client.ack_at = None;
                ack = false;
            }
            if client.got == size {
                out.times.push(now - asked);
                if trace {
                    println!("{:9.3} done in {:.1}", now as f64 / 1000.0, (now - asked) as f64 / 1000.0);
                }
                if out.times.len() == responses {
                    return out;
                }
                client.got = 0;
                asked = now;
                let frame = client.frame(TcpControl::Psh, b"GET");
                card.rx.push_back(frame);
                client.seq += 3;
                (client.unacked, client.ack_at) = (0, None);
                ack = false;
            }
        }
        if ack {
            card.rx.push_back(client.frame(TcpControl::None, &[]));
            (client.unacked, client.ack_at) = (0, None);
        }
    }
}

fn percentile(times: &mut [u64], p: usize) -> f64 {
    times.sort_unstable();
    times[(times.len() - 1) * p / 100] as f64 / 1000.0
}

fn measure(link: Link, size: usize, buffer: usize, connections: u64, responses: usize) -> (f64, f64, f64, f64) {
    let (mut times, mut sent, mut dropped) = (vec![], 0, 0);
    for seed in 1..=connections {
        let r = run(link, size, buffer, responses, seed * 0x9E37_79B9_7F4A_7C15);
        times.extend(r.times);
        sent += r.sent;
        dropped += r.dropped;
    }
    let mean = times.iter().sum::<u64>() as f64 / times.len() as f64 / 1000.0;
    let extra = sent as f64 * 1460.0 / (times.len() * size) as f64;
    let _ = dropped;
    (percentile(&mut times, 50), percentile(&mut times, 99), mean, extra)
}

#[test]
fn table() {
    if std::env::var("FAR_TABLE").is_err() {
        return;
    }
    for (name, rtt, rate, queue, loss) in [
        ("40 ms", 40_000, 250.0, 100_000, 0),
        ("40 ms 0.1%", 40_000, 250.0, 100_000, 1_000),
        ("40 ms 1%", 40_000, 250.0, 100_000, 10_000),
        ("100 ms 1%", 100_000, 250.0, 100_000, 10_000),
        ("40 ms queue 300", 40_000, 250.0, 300, 0),
        ("40 ms 200 Mbit/s queue 500", 40_000, 25.0, 500, 0),
        ("40 ms 20 Mbit/s queue 100", 40_000, 2.5, 100, 0),
        ("100 ms 1 Gbit/s queue 100", 100_000, 125.0, 100, 0),
        ("100 ms 1 Gbit/s queue 250", 100_000, 125.0, 250, 0),
        ("40 ms 2 Gbit/s queue 1500", 40_000, 250.0, 1500, 0),
        ("100 ms 2 Gbit/s queue 1500", 100_000, 250.0, 1500, 0),
        ("40 ms 200 Mbit/s queue 2000", 40_000, 25.0, 2000, 0),
        ("100 ms 1 Gbit/s queue 250 .01", 100_000, 125.0, 250, 100),
    ] {
        let link = Link { rtt, rate, queue, loss };
        for (size, buffer, n) in [(65536, 65536 * 4, 200), (1 << 20, 1 << 20, 60)] {
            let (p50, p99, mean, extra) = measure(link, size, buffer, 30, n);
            println!("{name:28} {:5} KiB: p50 {p50:7.1}  p99 {p99:7.1}  mean {mean:7.1} ms, sent x{extra:.3}", size >> 10);
        }
    }
}

/// Losses: what was lost is resent within a round trip, and nothing else.
#[test]
fn losses() {
    let link = |loss| Link { rtt: 40_000, rate: 250.0, queue: 100_000, loss };
    // The window is twice the response, so after a loss most still take one
    // round trip.
    let (p50, p99, mean, extra) = measure(link(1_000), 65536, 65536 * 4, 20, 100);
    assert!(p50 < 45.0 && p99 < 170.0 && mean < 65.0 && extra < 1.01, "{p50} {p99} {mean} {extra}");
    let (p50, p99, _, extra) = measure(link(10_000), 1 << 20, 1 << 20, 10, 20);
    assert!(p50 < 3000.0 && p99 < 4500.0 && extra < 1.03, "{p50} {p99} {extra}");
    // A short queue loses a run of segments at the end of slow start.
    let queue = Link { queue: 300, ..link(0) };
    let (p50, p99, _, extra) = measure(queue, 1 << 20, 1 << 20, 10, 30);
    assert!(p50 < 60.0 && p99 < 450.0 && extra < 1.02, "{p50} {p99} {extra}");
}

/// The window goes out at the rate of the path, not at once: a queue shorter
/// than the window loses nothing, and no time is spent on a path without one.
#[test]
fn pace() {
    let link = |rate, queue| Link { rtt: 100_000, rate, queue, loss: 0 };
    let (p50, _, _, extra) = measure(link(125.0, 250), 1 << 20, 1 << 20, 10, 30);
    assert!(p50 < 130.0 && extra < 1.01, "{p50} {extra}");
    let (p50, _, _, _) = measure(link(250.0, 100_000), 1 << 20, 1 << 20, 10, 30);
    assert!(p50 < 107.0, "{p50}");
    // A response with its headers has to fit the buffer, or the tail waits
    // for the first ACK: another round trip.
    let size = (1 << 20) + 300;
    let (tight, _, _, _) = measure(link(250.0, 100_000), size, 1 << 20, 4, 30);
    let (p50, _, _, _) = measure(link(250.0, 100_000), size, 5 << 18, 4, 30);
    assert!(p50 < 107.0 && tight > 190.0, "{p50} {tight}");
}

/// The packets of the slowest responses (`FAR_SLOW=KiB,RTT ms,bytes per
/// microsecond,queue,loss per million`).
#[test]
fn slow() {
    let Ok(spec) = std::env::var("FAR_SLOW") else { return };
    let [kib, rtt, rate, queue, loss]: [u64; 5] =
        spec.split(',').map(|n| n.parse().unwrap()).collect::<Vec<_>>().try_into().unwrap();
    let link = Link { rtt: rtt * 1000, rate: rate as f64, queue: queue as usize, loss };
    run(link, (kib as usize) << 10, 1 << 20, 60, 12345);
}

/// Round trips a new connection spends on its first response.
#[test]
fn first_response() {
    let link = Link { rtt: 40_000, rate: 1250.0, queue: 100_000, loss: 0 };
    let (p50, ..) = measure(link, 14_000, 65536, 1, 1);
    assert!(p50 < 45.0, "10 segments take one round trip, not {p50} ms");
    let (p50, ..) = measure(link, 65536, 65536 * 4, 1, 1);
    assert!(p50 < 130.0, "64 KiB take three round trips, not {p50} ms");
}
