use std::net::IpAddr;
use wsos_manifest::capture::{Args, MAX_SNAP, Packet, file_header, record_header};

fn eth(kind: u16, body: &[u8]) -> Vec<u8> {
    [&[0u8; 12][..], &kind.to_be_bytes(), body].concat()
}

fn ports(a: u16, b: u16) -> Vec<u8> {
    [&a.to_be_bytes()[..], &b.to_be_bytes(), &[0; 16]].concat()
}

fn ipv4(proto: u8, src: [u8; 4], dst: [u8; 4], fragment: u16, l4: &[u8]) -> Vec<u8> {
    let mut h = vec![0x45, 0, 0, 0, 0, 0];
    h.extend(fragment.to_be_bytes());
    h.extend([64, proto, 0, 0]);
    h.extend(src);
    h.extend(dst);
    h.extend(l4);
    eth(0x0800, &h)
}

/// `chain` — байты после заголовка IPv6, `next` — его поле Next Header.
fn ipv6(next: u8, chain: &[u8]) -> Vec<u8> {
    let mut h = vec![0x60, 0, 0, 0, 0, 0, next, 64];
    h.extend(
        "2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    h.extend(
        "2001:db8::2"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    h.extend(chain);
    eth(0x86DD, &h)
}

fn hit(filter: &str, frame: &[u8]) -> bool {
    Args::parse(filter)
        .unwrap()
        .filter
        .matches(&Packet::parse(frame))
}

#[test]
fn arguments() {
    let a = Args::parse("").unwrap();
    assert_eq!((a.frames, a.seconds, a.snap), (1000, 60, MAX_SNAP));
    let a = Args::parse("50 --for 2m --snap 96 tcp and not port 22").unwrap();
    assert_eq!((a.frames, a.seconds, a.snap), (50, 120, 96));
    for bad in [
        "0",
        "1000001",
        "99999999999",
        "--for",
        "--for 0s",
        "--for 2h",
        "--for 10",
        "--snap 5",
        "--snap 65536",
        "--snap +96",
        "-w f",
        "tcp 5",
        "and tcp",
        "tcp and",
        "tcp or udp",
        "not",
        "not not tcp",
        "host",
        "host example.com",
        "host 10.0.0.0/8",
        "net 10.0.0.1/8",
        "port 0",
        "port 65536",
        "port http",
        "src tcp",
        "src",
        "(tcp)",
        &"tcp ".repeat(17),
    ] {
        assert!(Args::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn filter_ipv4() {
    let f = ipv4(6, [10, 0, 0, 5], [192, 0, 2, 1], 0x4000, &ports(5555, 443));
    for yes in [
        "",
        "tcp",
        "ip",
        "tcp port 443",
        "dst port 443 and src port 5555",
        "host 10.0.0.5 host 192.0.2.1",
        "src net 10.0.0.0/8 dst host 192.0.2.1",
        "not udp not arp not port 80 not ip6",
    ] {
        assert!(hit(yes, &f), "{yes}");
    }
    for no in [
        "udp",
        "icmp",
        "ip6",
        "not tcp",
        "src port 443",
        "dst host 10.0.0.5",
        "tcp port 80",
        "not host 10.0.0.5",
        "host 2001:db8::1",
    ] {
        assert!(!hit(no, &f), "{no}");
    }
    // Второй фрагмент: протокол известен, портов нет.
    let f = ipv4(17, [10, 0, 0, 5], [192, 0, 2, 1], 100, &ports(53, 53));
    assert!(hit("udp", &f) && !hit("port 53", &f) && hit("not port 53", &f));
    // Протокол 58 в IPv4 — не ICMPv6.
    let f = ipv4(58, [10, 0, 0, 5], [192, 0, 2, 1], 0, &[]);
    assert!(!hit("icmp6", &f));
}

#[test]
fn filter_ipv6_and_arp() {
    let f = ipv6(17, &ports(546, 547));
    assert!(hit("ip6 udp port 547 src host 2001:db8::1", &f));
    // hop-by-hop, затем первый фрагмент, затем TCP.
    let first = [
        &[44, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 1, 0, 0, 0, 0][..],
        &ports(1, 443),
    ]
    .concat();
    assert!(hit("tcp port 443", &ipv6(0, &first)));
    let mut later = first;
    later[11] = 8;
    assert!(hit("tcp not port 443", &ipv6(0, &later)));
    assert!(hit("icmp6", &ipv6(58, &[128, 0, 0, 0])));

    let mut arp = vec![0, 1, 8, 0, 6, 4, 0, 1];
    arp.extend([0; 6]);
    arp.extend([10, 0, 2, 2]);
    arp.extend([0; 6]);
    arp.extend([10, 0, 2, 15]);
    let f = eth(0x0806, &arp);
    assert!(hit("arp dst host 10.0.2.15", &f) && !hit("ip", &f) && !hit("tcp", &f));
}

#[test]
fn own_session() {
    let peer = |s: &str| Some(s.parse::<IpAddr>().unwrap());
    let to = Packet::parse(&ipv4(6, [10, 0, 0, 5], [192, 0, 2, 1], 0, &ports(5555, 22)));
    let from = Packet::parse(&ipv4(6, [192, 0, 2, 1], [10, 0, 0, 5], 0, &ports(22, 5555)));
    for p in [to, from] {
        assert!(p.is_session(22, peer("10.0.0.5")) && p.is_session(22, None));
        assert!(p.is_session(22, peer("::ffff:10.0.0.5")));
        assert!(!p.is_session(22, peer("10.0.0.6")) && !p.is_session(443, None));
    }
    let udp = Packet::parse(&ipv4(
        17,
        [10, 0, 0, 5],
        [192, 0, 2, 1],
        0,
        &ports(5555, 22),
    ));
    assert!(!udp.is_session(22, None));
}

/// Обрезанный в любом месте и испорченный кадр разбирается без паники.
#[test]
fn damaged_frames() {
    let ext = [&[43, 0, 0, 0, 0, 0, 0, 0, 44, 255][..], &[0; 20]].concat();
    for f in [
        ipv4(6, [1; 4], [2; 4], 0, &ports(1, 2)),
        ipv6(6, &ports(1, 2)),
        ipv6(0, &ext),
        eth(0x0806, &[0; 28]),
    ] {
        for n in 0..=f.len() {
            let _ = Packet::parse(&f[..n]);
        }
        for i in 0..f.len() {
            for v in [0, 1, 0x0F, 0x7F, 0xFF] {
                let mut g = f.clone();
                g[i] = v;
                let _ = Packet::parse(&g);
            }
        }
    }
}

#[test]
fn pcap_format() {
    let h = file_header(96);
    assert_eq!(h[..8], [0xD4, 0xC3, 0xB2, 0xA1, 2, 0, 4, 0]);
    assert_eq!((h[16], h[20]), (96, 1));
    let r = record_header(1_700_000_000_000_007, 96, 1514);
    assert_eq!(r[..4], 1_700_000_000u32.to_le_bytes());
    assert_eq!((r[4], r[8]), (7, 96));
    assert_eq!(r[12..], 1514u32.to_le_bytes());
}
