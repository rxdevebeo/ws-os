//! Команда консоли `capture`: разбор аргументов, фильтр кадров и формат pcap.
//! Захват — `kernel/src/net/capture.rs`.
//!
//! ```text
//! capture [N] [--for 60s] [--snap 128] [ФИЛЬТР]
//! capture 200 tcp port 443 not host 203.0.113.7
//! ```
//!
//! Фильтр — подмножество языка `tcpdump`: условия соединяются по «и» (слово
//! `and` можно писать), `not` относится к следующему условию. `or` и скобок
//! нет: лишнее отбирается в Wireshark уже из файла.

use crate::Cidr;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::net::IpAddr;

pub const USAGE: &str = "usage: ssh HOST capture [N] [--for 60s] [--snap BYTES] [FILTER] > f.pcap\n\
     FILTER: [not] tcp|udp|icmp|icmp6|arp|ip|ip6|[src|dst] host A|net A/N|port P, joined by and";

/// Кадров: по умолчанию и не больше.
pub const DEFAULT_FRAMES: u32 = 1000;
pub const MAX_FRAMES: u32 = 1_000_000;
/// Длительность, с: по умолчанию и не больше.
pub const DEFAULT_S: u64 = 60;
pub const MAX_S: u64 = 3600;
/// Байт кадра в файле: по умолчанию кадр целиком.
pub const MAX_SNAP: u32 = 65_535;
const MIN_SNAP: u32 = 14;
const MAX_TERMS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Any,
    Src,
    Dst,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Test {
    /// EtherType.
    Ether(u16),
    /// Протокол поверх IP: номер и EtherType, если версия IP важна.
    Proto(u8, Option<u16>),
    Net(Side, Cidr),
    Port(Side, u16),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Term {
    not: bool,
    test: Test,
}

/// Какие кадры писать. Пустой — все.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    terms: Vec<Term>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    pub frames: u32,
    pub seconds: u64,
    pub snap: u32,
    pub filter: Filter,
}

const IPV4: u16 = 0x0800;
const ARP: u16 = 0x0806;
const IPV6: u16 = 0x86DD;
const TCP: u8 = 6;
const UDP: u8 = 17;

impl Args {
    /// Слова после `capture`.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut args = Args {
            frames: DEFAULT_FRAMES,
            seconds: DEFAULT_S,
            snap: MAX_SNAP,
            filter: Filter::default(),
        };
        let mut words = text.split_whitespace().peekable();
        if let Some(n) = words.next_if(|w| w.bytes().all(|b| b.is_ascii_digit())) {
            args.frames = number(n, 1, MAX_FRAMES)
                .ok_or_else(|| alloc::format!("frames: 1..{MAX_FRAMES}"))?;
        }
        while let Some(option) = words.next_if(|w| w.starts_with('-')) {
            let value = words.next().unwrap_or("");
            match option {
                "--for" => {
                    args.seconds = crate::keys::duration_s(value)
                        .filter(|s| (1..=MAX_S).contains(s))
                        .ok_or("--for: 1s..1h")?;
                }
                "--snap" => {
                    args.snap = number(value, MIN_SNAP, MAX_SNAP)
                        .ok_or_else(|| alloc::format!("--snap: {MIN_SNAP}..{MAX_SNAP} bytes"))?;
                }
                _ => return Err(USAGE.to_string()),
            }
        }
        args.filter = Filter::parse(&words.collect::<Vec<_>>())?;
        Ok(args)
    }
}

fn number(text: &str, min: u32, max: u32) -> Option<u32> {
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok().filter(|n| (min..=max).contains(n))
}

impl Filter {
    fn parse(words: &[&str]) -> Result<Self, String> {
        let mut terms = Vec::new();
        let mut words = words.iter().copied();
        let mut first = true;
        while let Some(mut word) = words.next() {
            let mut next = || words.next().ok_or_else(|| USAGE.to_string());
            if word == "and" && !first {
                word = next()?;
            }
            first = false;
            let not = word == "not";
            if not {
                word = next()?;
            }
            let side = match word {
                "src" => Side::Src,
                "dst" => Side::Dst,
                _ => Side::Any,
            };
            if side != Side::Any {
                word = next()?;
            }
            let test = match word {
                "host" | "net" => {
                    let value = next()?;
                    let net = Cidr::parse(value)
                        .filter(|_| word == "net" || !value.contains('/'))
                        .ok_or_else(|| alloc::format!("{word}: not an address: {value}"))?;
                    Test::Net(side, net)
                }
                "port" => {
                    let value = next()?;
                    let port = number(value, 1, 65_535)
                        .ok_or_else(|| alloc::format!("port: 1..65535, not {value}"))?;
                    Test::Port(side, port as u16)
                }
                _ if side != Side::Any => return Err(USAGE.to_string()),
                "tcp" => Test::Proto(TCP, None),
                "udp" => Test::Proto(UDP, None),
                "icmp" => Test::Proto(1, Some(IPV4)),
                "icmp6" => Test::Proto(58, Some(IPV6)),
                "arp" => Test::Ether(ARP),
                "ip" => Test::Ether(IPV4),
                "ip6" => Test::Ether(IPV6),
                _ => return Err(USAGE.to_string()),
            };
            if terms.len() == MAX_TERMS {
                return Err(alloc::format!("filter: at most {MAX_TERMS} conditions"));
            }
            terms.push(Term { not, test });
        }
        Ok(Filter { terms })
    }

    pub fn matches(&self, p: &Packet) -> bool {
        self.terms.iter().all(|t| {
            let side = |s: Side, src: bool, dst: bool| match s {
                Side::Any => src || dst,
                Side::Src => src,
                Side::Dst => dst,
            };
            let yes = match &t.test {
                Test::Ether(e) => p.ether == *e,
                Test::Proto(n, e) => p.proto == Some(*n) && e.is_none_or(|e| p.ether == e),
                Test::Net(s, net) => p
                    .addrs
                    .is_some_and(|(a, b)| side(*s, net.contains(a), net.contains(b))),
                Test::Port(s, port) => p
                    .ports
                    .is_some_and(|(a, b)| side(*s, a == *port, b == *port)),
            };
            yes != t.not
        })
    }
}

/// Что фильтр видит в кадре Ethernet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet {
    ether: u16,
    proto: Option<u8>,
    addrs: Option<(IpAddr, IpAddr)>,
    /// TCP и UDP; у фрагмента, кроме первого, портов нет.
    ports: Option<(u16, u16)>,
}

impl Packet {
    pub fn parse(frame: &[u8]) -> Self {
        let mut p = Packet {
            ether: be16(frame, 12).unwrap_or(0),
            proto: None,
            addrs: None,
            ports: None,
        };
        let Some(body) = frame.get(14..) else {
            return p;
        };
        // Смещение заголовка TCP или UDP.
        let l4 = match p.ether {
            ARP => {
                p.addrs = v4(body, 14).zip(v4(body, 24));
                None
            }
            IPV4 => p.ipv4(body),
            IPV6 => p.ipv6(body),
            _ => None,
        };
        if let (Some(at), Some(TCP | UDP)) = (l4, p.proto) {
            p.ports = be16(body, at).zip(be16(body, at + 2));
        }
        p
    }

    fn ipv4(&mut self, ip: &[u8]) -> Option<usize> {
        self.addrs = v4(ip, 12).zip(v4(ip, 16));
        self.addrs?;
        self.proto = Some(ip[9]);
        let first = be16(ip, 6)? & 0x1FFF == 0;
        let header = usize::from(ip[0] & 0xF) * 4;
        (first && header >= 20).then_some(header)
    }

    fn ipv6(&mut self, ip: &[u8]) -> Option<usize> {
        self.addrs = v6(ip, 8).zip(v6(ip, 24));
        self.addrs?;
        let (mut next, mut at) = (ip[6], 40);
        // Заголовки расширений: hop-by-hop, routing, destination, fragment.
        for _ in 0..8 {
            let len = match next {
                0 | 43 | 60 => (usize::from(*ip.get(at + 1)?) + 1) * 8,
                44 => 8,
                _ => break,
            };
            let fragment = next == 44 && be16(ip, at + 2)? & 0xFFF8 != 0;
            next = *ip.get(at)?;
            at += len;
            if fragment {
                self.proto = Some(next);
                return None;
            }
        }
        self.proto = Some(next);
        Some(at)
    }

    /// Кадр соединения TCP между портом `port` машины и `peer` (`None` —
    /// любым): сеанс SSH самого захвата, иначе каждый показанный кадр
    /// порождал бы новые.
    pub fn is_session(&self, port: u16, peer: Option<IpAddr>) -> bool {
        let (Some(TCP), Some((src, dst)), Some((sport, dport))) =
            (self.proto, self.addrs, self.ports)
        else {
            return false;
        };
        let is_peer = |a: IpAddr| peer.is_none_or(|p| p.to_canonical() == a.to_canonical());
        dport == port && is_peer(src) || sport == port && is_peer(dst)
    }
}

fn be16(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

fn v4(data: &[u8], at: usize) -> Option<IpAddr> {
    let a: [u8; 4] = data.get(at..at + 4)?.try_into().ok()?;
    Some(a.into())
}

fn v6(data: &[u8], at: usize) -> Option<IpAddr> {
    let a: [u8; 16] = data.get(at..at + 16)?.try_into().ok()?;
    Some(a.into())
}

/// Заголовок файла pcap: время в микросекундах, Ethernet.
pub fn file_header(snap: u32) -> [u8; 24] {
    let mut h = [0; 24];
    h[..4].copy_from_slice(&0xA1B2_C3D4u32.to_le_bytes());
    h[4..6].copy_from_slice(&2u16.to_le_bytes());
    h[6..8].copy_from_slice(&4u16.to_le_bytes());
    h[16..20].copy_from_slice(&snap.to_le_bytes());
    h[20..24].copy_from_slice(&1u32.to_le_bytes());
    h
}

/// Заголовок записи: в файле `stored` байт кадра длиной `len`.
pub fn record_header(unix_us: u64, stored: usize, len: usize) -> [u8; 16] {
    let mut h = [0; 16];
    h[..4].copy_from_slice(&((unix_us / 1_000_000) as u32).to_le_bytes());
    h[4..8].copy_from_slice(&((unix_us % 1_000_000) as u32).to_le_bytes());
    h[8..12].copy_from_slice(&(stored as u32).to_le_bytes());
    h[12..].copy_from_slice(&(len as u32).to_le_bytes());
    h
}
