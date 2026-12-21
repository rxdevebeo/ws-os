//! WSOS: a segment of no connection costs the same with sixteen sockets and
//! with thousands (audit of 21 December 2026, С-3): it walked every socket,
//! and a flood of RST took the only core that serves the network.
#![cfg(all(feature = "alloc", feature = "medium-ip", feature = "proto-ipv4", feature = "socket-tcp"))]

use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp::{Socket, SocketBuffer};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};

/// Gives the same segment `left` times, each from another port.
struct Flood {
    frame: Vec<u8>,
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
        self.frame[20..22].copy_from_slice(&(self.left as u16 | 1).to_be_bytes());
        Some((Rx(self.frame.clone()), Tx))
    }

    fn transmit(&mut self, _: Instant) -> Option<Tx> {
        Some(Tx)
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        caps.checksum = ChecksumCapabilities::ignored();
        caps.checksum.tcp = Checksum::None;
        caps
    }
}

/// An IPv4 segment without data to port 80 with these flags.
fn segment(flags: u8) -> Vec<u8> {
    let mut f = vec![0; 40];
    f[0] = 0x45;
    f[3] = 40;
    f[8] = 64;
    f[9] = 6;
    f[12..16].copy_from_slice(&[10, 0, 0, 9]);
    f[16..20].copy_from_slice(&[10, 0, 0, 1]);
    f[23] = 80;
    f[27] = 7;
    f[32] = 5 << 4;
    f[33] = flags;
    f
}

/// Nanoseconds per segment, the best of several rounds.
fn cost(sockets: usize, flags: u8) -> f64 {
    const N: u32 = 2000;
    let mut dev = Flood {
        frame: segment(flags),
        left: 0,
    };
    let now = Instant::from_millis(1);
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut dev, now);
    iface.update_ip_addrs(|a| a.push(IpCidr::new(IpAddress::v4(10, 0, 0, 1), 24)).unwrap());
    let mut set = SocketSet::new(vec![]);
    for i in 0..sockets {
        let mut s = Socket::new(SocketBuffer::new(vec![0; 16]), SocketBuffer::new(vec![0; 16]));
        s.listen(1000 + i as u16).unwrap();
        set.add(s);
    }
    iface.poll(now, &mut dev, &mut set);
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
fn stray_segments_do_not_walk_the_sockets() {
    const RST: u8 = 4;
    const ACK: u8 = 16;
    const SYN: u8 = 2;
    for (name, flags) in [("RST", RST), ("ACK", ACK), ("SYN", SYN)] {
        let (few, many) = (cost(16, flags), cost(4096, flags));
        println!("{name}: {few:.0} ns with 16 sockets, {many:.0} ns with 4096");
        assert!(many < 5.0 * few + 200.0, "{name}: {few:.0} ns, then {many:.0} ns");
    }
}
