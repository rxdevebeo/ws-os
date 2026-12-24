//! WSOS: a datagram to a port nobody listens on costs the same with sixteen
//! sockets and with thousands: it walked every TCP socket.
#![cfg(all(
    feature = "alloc",
    feature = "medium-ip",
    feature = "proto-ipv4",
    feature = "socket-tcp",
    feature = "socket-udp"
))]

use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};

struct Flood {
    port: u16,
    left: u32,
}

struct Rx(Vec<u8>);
struct Tx;

impl smoltcp::phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl smoltcp::phy::TxToken for Tx {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        f(&mut vec![0; len])
    }
}

impl Device for Flood {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx;

    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx)> {
        self.left = self.left.checked_sub(1)?;
        Some((Rx(datagram(self.port)), Tx))
    }

    fn transmit(&mut self, _: Instant) -> Option<Tx> {
        Some(Tx)
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        caps.checksum = ChecksumCapabilities::ignored();
        caps
    }
}

/// An IPv4 datagram of four bytes from port 5353 to `port`.
fn datagram(port: u16) -> Vec<u8> {
    let mut f = vec![0; 32];
    f[0] = 0x45;
    f[3] = 32;
    f[8] = 64;
    f[9] = 17;
    f[12..16].copy_from_slice(&[10, 0, 0, 9]);
    f[16..20].copy_from_slice(&[10, 0, 0, 1]);
    f[20..22].copy_from_slice(&5353u16.to_be_bytes());
    f[22..24].copy_from_slice(&port.to_be_bytes());
    f[25] = 12;
    f
}

/// Nanoseconds per datagram among `sockets` TCP sockets, the best of several
/// rounds. A UDP socket on port 7 stands after them.
fn cost(sockets: usize) -> f64 {
    const N: u32 = 2000;
    let mut dev = Flood { port: 50000, left: 0 };
    let now = Instant::from_millis(1);
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut dev, now);
    iface.update_ip_addrs(|a| a.push(IpCidr::new(IpAddress::v4(10, 0, 0, 1), 24)).unwrap());
    let mut set = SocketSet::new(vec![]);
    for i in 0..sockets {
        let buffer = || tcp::SocketBuffer::new(vec![0; 16]);
        let mut s = tcp::Socket::new(buffer(), buffer());
        s.listen(1000 + i as u16).unwrap();
        set.add(s);
    }
    let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 64]);
    let mut s = udp::Socket::new(buffer(), buffer());
    s.bind(7).unwrap();
    let echo = set.add(s);
    iface.poll(now, &mut dev, &mut set);

    dev.port = 7;
    dev.left = 1;
    iface.poll(now, &mut dev, &mut set);
    assert!(set.get_mut::<udp::Socket>(echo).recv().is_ok());

    dev.port = 50000;
    (0..15)
        .map(|_| {
            dev.left = N;
            let start = std::time::Instant::now();
            while dev.left > 0 {
                iface.poll(now, &mut dev, &mut set);
            }
            start.elapsed().as_nanos() as f64 / f64::from(N)
        })
        .fold(f64::MAX, f64::min)
}

#[test]
fn stray_datagrams_do_not_walk_the_sockets() {
    let (few, many) = (cost(16), cost(4096));
    println!("{few:.0} ns with 16 sockets, {many:.0} ns with 4096");
    assert!(many < 5.0 * few + 200.0, "{few:.0} ns, then {many:.0} ns");
}
