#[cfg(feature = "proto-ipv4")]
mod ipv4;
#[cfg(feature = "proto-ipv6")]
mod ipv6;
#[cfg(feature = "proto-sixlowpan")]
mod sixlowpan;

#[allow(unused)]
use std::vec::Vec;

use crate::tests::setup;

use rstest::*;

use super::*;

use crate::iface::Interface;
use crate::phy::ChecksumCapabilities;
#[cfg(feature = "alloc")]
use crate::phy::Loopback;
use crate::time::Instant;

#[allow(unused)]
fn fill_slice(s: &mut [u8], val: u8) {
    for x in s.iter_mut() {
        *x = val
    }
}

#[allow(unused)]
fn recv_all(device: &mut crate::tests::TestingDevice, timestamp: Instant) -> Vec<Vec<u8>> {
    let mut pkts = Vec::new();
    while let Some(pkt) = device.tx_queue.pop_front() {
        pkts.push(pkt)
    }
    pkts
}

#[derive(Debug, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
struct MockTxToken;

impl TxToken for MockTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut junk = [0; 1536];
        f(&mut junk[..len])
    }
}

#[test]
#[should_panic(expected = "The hardware address does not match the medium of the interface.")]
#[cfg(all(feature = "medium-ip", feature = "medium-ethernet", feature = "alloc"))]
fn test_new_panic() {
    let mut device = Loopback::new(Medium::Ethernet);
    let config = Config::new(HardwareAddress::Ip);
    Interface::new(config, &mut device, Instant::ZERO);
}

#[cfg(feature = "socket-udp")]
#[rstest]
#[case::ip(Medium::Ip)]
#[cfg(feature = "medium-ip")]
#[case::ethernet(Medium::Ethernet)]
#[cfg(feature = "medium-ethernet")]
#[case::ieee802154(Medium::Ieee802154)]
#[cfg(feature = "medium-ieee802154")]
fn test_handle_udp_broadcast(#[case] medium: Medium) {
    use crate::socket::udp;
    use crate::wire::IpEndpoint;

    static UDP_PAYLOAD: [u8; 5] = [0x48, 0x65, 0x6c, 0x6c, 0x6f];

    let (mut iface, mut sockets, _device) = setup(medium);

    let rx_buffer = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY], vec![0; 15]);
    let tx_buffer = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY], vec![0; 15]);

    let udp_socket = udp::Socket::new(rx_buffer, tx_buffer);

    let mut udp_bytes = vec![0u8; 13];
    let mut packet = UdpPacket::new_unchecked(&mut udp_bytes);

    let socket_handle = sockets.add(udp_socket);

    #[cfg(feature = "proto-ipv6")]
    let src_ip = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    #[cfg(all(not(feature = "proto-ipv6"), feature = "proto-ipv4"))]
    let src_ip = Ipv4Address::new(0x7f, 0x00, 0x00, 0x02);

    let udp_repr = UdpRepr {
        src_port: 67,
        dst_port: 68,
    };

    #[cfg(feature = "proto-ipv6")]
    let ip_repr = IpRepr::Ipv6(Ipv6Repr {
        src_addr: src_ip,
        dst_addr: IPV6_LINK_LOCAL_ALL_NODES,
        next_header: IpProtocol::Udp,
        payload_len: udp_repr.header_len() + UDP_PAYLOAD.len(),
        hop_limit: 0x40,
    });
    #[cfg(all(not(feature = "proto-ipv6"), feature = "proto-ipv4"))]
    let ip_repr = IpRepr::Ipv4(Ipv4Repr {
        src_addr: src_ip,
        dst_addr: Ipv4Address::BROADCAST,
        next_header: IpProtocol::Udp,
        payload_len: udp_repr.header_len() + UDP_PAYLOAD.len(),
        hop_limit: 0x40,
    });
    let dst_addr = ip_repr.dst_addr();

    // Bind the socket to port 68
    let socket = sockets.get_mut::<udp::Socket>(socket_handle);
    assert_eq!(socket.bind(68), Ok(()));
    assert!(!socket.can_recv());
    assert!(socket.can_send());

    udp_repr.emit(
        &mut packet,
        &ip_repr.src_addr(),
        &ip_repr.dst_addr(),
        UDP_PAYLOAD.len(),
        |buf| buf.copy_from_slice(&UDP_PAYLOAD),
        &ChecksumCapabilities::default(),
    );

    // Packet should be handled by bound UDP socket
    assert_eq!(
        iface.inner.process_udp(
            &mut sockets,
            PacketMeta::default(),
            false,
            ip_repr,
            packet.into_inner(),
        ),
        None
    );

    // Make sure the payload to the UDP packet processed by process_udp is
    // appended to the bound sockets rx_buffer
    let socket = sockets.get_mut::<udp::Socket>(socket_handle);
    assert!(socket.can_recv());
    assert_eq!(
        socket.recv(),
        Ok((
            &UDP_PAYLOAD[..],
            udp::UdpMetadata {
                local_address: Some(dst_addr),
                ..IpEndpoint::new(src_ip.into(), 67).into()
            }
        ))
    );
}

#[test]
#[cfg(all(feature = "medium-ip", feature = "socket-tcp", feature = "proto-ipv6"))]
pub fn tcp_not_accepted() {
    let (mut iface, mut sockets, _) = setup(Medium::Ip);
    let tcp = TcpRepr {
        src_port: 4242,
        dst_port: 4243,
        control: TcpControl::Syn,
        seq_number: TcpSeqNumber(-10001),
        ack_number: None,
        window_len: 256,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };

    let mut tcp_bytes = vec![0u8; tcp.buffer_len()];

    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut tcp_bytes),
        &Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2).into(),
        &Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).into(),
        &ChecksumCapabilities::default(),
    );

    assert_eq!(
        iface.inner.process_tcp(
            &mut sockets,
            PacketMeta::default(),
            false,
            IpRepr::Ipv6(Ipv6Repr {
                src_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
                dst_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
                next_header: IpProtocol::Tcp,
                payload_len: tcp.buffer_len(),
                hop_limit: 64,
            }),
            &tcp_bytes,
        ),
        Some(Packet::new_ipv6(
            Ipv6Repr {
                src_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
                dst_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
                next_header: IpProtocol::Tcp,
                payload_len: tcp.buffer_len(),
                hop_limit: 64,
            },
            IpPayload::Tcp(TcpRepr {
                src_port: 4243,
                dst_port: 4242,
                control: TcpControl::Rst,
                seq_number: TcpSeqNumber(0),
                ack_number: Some(TcpSeqNumber(-10000)),
                window_len: 0,
                window_scale: None,
                max_seg_size: None,
                sack_permitted: false,
                sack_ranges: [None, None, None],
                timestamp: None,
                payload: &[],
            })
        ))
    );
    // Unspecified destination address.
    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut tcp_bytes),
        &Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2).into(),
        &Ipv6Address::UNSPECIFIED.into(),
        &ChecksumCapabilities::default(),
    );

    assert_eq!(
        iface.inner.process_tcp(
            &mut sockets,
            PacketMeta::default(),
            false,
            IpRepr::Ipv6(Ipv6Repr {
                src_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
                dst_addr: Ipv6Address::UNSPECIFIED,
                next_header: IpProtocol::Tcp,
                payload_len: tcp.buffer_len(),
                hop_limit: 64,
            }),
            &tcp_bytes,
        ),
        None,
    );
}

#[test]
#[cfg(all(feature = "medium-ip", feature = "socket-tcp", feature = "proto-ipv4"))]
pub fn tcp_listen_drops_unspecified_src() {
    use crate::socket::tcp;

    let (mut iface, mut sockets, _) = setup(Medium::Ip);

    let tcp_socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 64]),
        tcp::SocketBuffer::new(vec![0; 64]),
    );
    let handle = sockets.add(tcp_socket);
    sockets.get_mut::<tcp::Socket>(handle).listen(1234).unwrap();

    let tcp = TcpRepr {
        src_port: 65000,
        dst_port: 1234,
        control: TcpControl::Syn,
        seq_number: TcpSeqNumber(0),
        ack_number: None,
        window_len: 1024,
        window_scale: None,
        max_seg_size: Some(1460),
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };

    let mut tcp_bytes = vec![0u8; tcp.buffer_len()];
    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut tcp_bytes),
        &Ipv4Address::UNSPECIFIED.into(),
        &Ipv4Address::new(127, 0, 0, 1).into(),
        &ChecksumCapabilities::default(),
    );

    let reply = iface.inner.process_tcp(
        &mut sockets,
        PacketMeta::default(),
        false,
        IpRepr::Ipv4(Ipv4Repr {
            src_addr: Ipv4Address::UNSPECIFIED,
            dst_addr: Ipv4Address::new(127, 0, 0, 1),
            next_header: IpProtocol::Tcp,
            payload_len: tcp.buffer_len(),
            hop_limit: 64,
        }),
        &tcp_bytes,
    );

    assert_eq!(reply, None);
    assert!(sockets.get_mut::<tcp::Socket>(handle).is_listening());
}

// WSOS: a segment sent to everyone opens nothing and gets no reset (RFC 1122
// section 4.2.3.10): the answer would carry the broadcast address as its source.
#[test]
#[cfg(all(feature = "medium-ethernet", feature = "socket-tcp", feature = "proto-ipv4"))]
pub fn tcp_to_broadcast_is_dropped() {
    use crate::socket::tcp;

    let (mut iface, mut sockets, _) = setup(Medium::Ethernet);
    iface.update_ip_addrs(|addrs| {
        addrs.push(IpCidr::new(IpAddress::v4(192, 168, 1, 1), 24)).unwrap();
    });
    let handle = sockets.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 64]),
        tcp::SocketBuffer::new(vec![0; 64]),
    ));
    sockets.get_mut::<tcp::Socket>(handle).listen(1234).unwrap();

    let src_addr = Ipv4Address::new(192, 168, 1, 2);
    for dst_addr in [
        Ipv4Address::BROADCAST,
        Ipv4Address::new(192, 168, 1, 255),
        Ipv4Address::new(224, 0, 0, 1),
    ] {
        for dst_port in [1234, 4321] {
            let tcp = TcpRepr {
                src_port: 65000,
                dst_port,
                control: TcpControl::Syn,
                seq_number: TcpSeqNumber(0),
                ack_number: None,
                window_len: 1024,
                window_scale: None,
                max_seg_size: Some(1460),
                sack_permitted: false,
                sack_ranges: [None, None, None],
                timestamp: None,
                payload: &[],
            };
            let mut tcp_bytes = vec![0u8; tcp.buffer_len()];
            tcp.emit(
                &mut TcpPacket::new_unchecked(&mut tcp_bytes),
                &src_addr.into(),
                &dst_addr.into(),
                &ChecksumCapabilities::default(),
            );
            let reply = iface.inner.process_tcp(
                &mut sockets,
                PacketMeta::default(),
                false,
                IpRepr::Ipv4(Ipv4Repr {
                    src_addr,
                    dst_addr,
                    next_header: IpProtocol::Tcp,
                    payload_len: tcp.buffer_len(),
                    hop_limit: 64,
                }),
                &tcp_bytes,
            );
            assert_eq!(reply, None, "{dst_addr}:{dst_port}");
            assert!(sockets.get_mut::<tcp::Socket>(handle).is_listening(), "{dst_addr}");
        }
    }
}

// WSOS: while a port hands out SYN cookies, a SYN gets one and leaves the
// listening socket alone; the client that returns the cookie takes the socket.
// A port without cookies and the kernel's own connections go the usual way.
// The window scale and SACK are offered only to a client with timestamps: its
// echo brings them back.
#[test]
#[cfg(all(feature = "alloc", feature = "medium-ip", feature = "socket-tcp", feature = "proto-ipv4"))]
pub fn tcp_syn_cookie_before_listener() {
    use crate::socket::tcp;
    use crate::wire::TcpTimestampRepr;

    const COOKIE_PORT: u16 = 4242;
    const COOKIE: i32 = 0x1234_5678;
    const TSVAL: u32 = 777;
    const FULL: tcp::SynOptions = tcp::SynOptions {
        mss: 1460,
        window_scale: Some(7),
        sack: true,
        timestamps: true,
    };
    const PLAIN: tcp::SynOptions = tcp::SynOptions {
        window_scale: None,
        sack: false,
        timestamps: false,
        ..FULL
    };
    // One for the whole process: SYNs of the tests in other threads come here
    // too, with any options, but not to this port.
    let _ = tcp::set_syn_cookies(tcp::SynCookies {
        make: |local, _, _, options| {
            (local.port == COOKIE_PORT).then(|| {
                assert!(options == FULL || options == PLAIN);
                (COOKIE as u32, TSVAL)
            })
        },
        check: |local, _, _, n, echo| {
            (local.port == COOKIE_PORT && n == COOKIE as u32 && echo.is_none_or(|e| e == TSVAL))
                .then_some(if echo.is_some() { FULL } else { PLAIN })
        },
        clock: || TSVAL + 1,
        window_shift: 6,
    });
    let own = Ipv4Address::new(127, 0, 0, 1);
    let stranger = Ipv4Address::new(192, 0, 2, 7);
    for (port, src_addr, cookie, stamps) in [
        (COOKIE_PORT, stranger, true, false),
        (COOKIE_PORT, stranger, true, true),
        (1234, stranger, false, true),
        (COOKIE_PORT, Ipv4Address::new(127, 0, 0, 2), false, true),
        (COOKIE_PORT, own, false, true),
    ] {
        let (mut iface, mut sockets, _) = setup(Medium::Ip);
        let handle = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 64]),
            tcp::SocketBuffer::new(vec![0; 64]),
        ));
        sockets.get_mut::<tcp::Socket>(handle).listen(port).unwrap();
        let mut send = |sockets: &mut SocketSet, control, seq, ack_number, tsecr| {
            let syn = control == TcpControl::Syn;
            let tcp = TcpRepr {
                src_port: 65000,
                dst_port: port,
                control,
                seq_number: TcpSeqNumber(seq),
                ack_number,
                window_len: 1024,
                window_scale: syn.then_some(7),
                max_seg_size: syn.then_some(1460),
                sack_permitted: syn,
                sack_ranges: [None, None, None],
                timestamp: stamps.then_some(TcpTimestampRepr::new(9, tsecr)),
                payload: &[],
            };
            let mut bytes = vec![0u8; tcp.buffer_len()];
            tcp.emit(
                &mut TcpPacket::new_unchecked(&mut bytes),
                &src_addr.into(),
                &own.into(),
                &ChecksumCapabilities::default(),
            );
            let ip = IpRepr::Ipv4(Ipv4Repr {
                src_addr,
                dst_addr: own,
                next_header: IpProtocol::Tcp,
                payload_len: tcp.buffer_len(),
                hop_limit: 64,
            });
            iface
                .inner
                .process_tcp(sockets, PacketMeta::default(), false, ip, &bytes)
                .map(|packet| match packet.payload() {
                    IpPayload::Tcp(tcp) => {
                        assert_eq!(packet.ip_repr().payload_len(), tcp.buffer_len());
                        (
                            tcp.control,
                            tcp.window_scale,
                            tcp.sack_permitted,
                            tcp.timestamp.map(|t| (t.tsval, t.tsecr)),
                        )
                    }
                    _ => unreachable!(),
                })
        };
        let answer = send(&mut sockets, TcpControl::Syn, 0, None, 0);
        let expected = (
            TcpControl::Syn,
            stamps.then_some(6),
            stamps,
            stamps.then_some((TSVAL, 9)),
        );
        assert_eq!(answer, cookie.then_some(expected), "{port} {src_addr}");
        let state = sockets.get_mut::<tcp::Socket>(handle).state();
        if !cookie {
            assert_eq!(state, tcp::State::SynReceived, "{port} {src_addr}");
            continue;
        }
        assert_eq!(state, tcp::State::Listen);
        let ack = Some(TcpSeqNumber(COOKIE + 1));
        if stamps {
            let refused = send(&mut sockets, TcpControl::None, 1, ack, TSVAL + 1);
            assert_eq!(refused.map(|r| r.0), Some(TcpControl::Rst));
        }
        send(&mut sockets, TcpControl::None, 1, ack, TSVAL);
        let socket = sockets.get_mut::<tcp::Socket>(handle);
        assert_eq!(socket.state(), tcp::State::Established);
        assert_eq!(socket.timestamp_enabled(), stamps);
    }
}

// WSOS: a checksum verified by the device is not computed again; without the
// verdict a bad checksum drops the segment.
#[test]
#[cfg(all(feature = "medium-ip", feature = "socket-tcp", feature = "proto-ipv4"))]
pub fn tcp_checksum_verified_by_device() {
    use crate::socket::tcp;

    for verified in [false, true] {
        let (mut iface, mut sockets, _) = setup(Medium::Ip);
        let tcp_socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 64]),
            tcp::SocketBuffer::new(vec![0; 64]),
        );
        let handle = sockets.add(tcp_socket);
        sockets.get_mut::<tcp::Socket>(handle).listen(1234).unwrap();

        let tcp = TcpRepr {
            src_port: 65000,
            dst_port: 1234,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(0),
            ack_number: None,
            window_len: 1024,
            window_scale: None,
            max_seg_size: Some(1460),
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        let (src_addr, dst_addr) = (Ipv4Address::new(127, 0, 0, 2), Ipv4Address::new(127, 0, 0, 1));
        let mut tcp_bytes = vec![0u8; tcp.buffer_len()];
        let mut packet = TcpPacket::new_unchecked(&mut tcp_bytes);
        tcp.emit(
            &mut packet,
            &src_addr.into(),
            &dst_addr.into(),
            &ChecksumCapabilities::default(),
        );
        let wrong = packet.checksum() ^ 0x5555;
        packet.set_checksum(wrong);

        let mut meta = PacketMeta::default();
        meta.tcp_checksum_verified = verified;
        iface.inner.process_tcp(
            &mut sockets,
            meta,
            false,
            IpRepr::Ipv4(Ipv4Repr {
                src_addr,
                dst_addr,
                next_header: IpProtocol::Tcp,
                payload_len: tcp.buffer_len(),
                hop_limit: 64,
            }),
            &tcp_bytes,
        );
        assert_eq!(
            sockets.get_mut::<tcp::Socket>(handle).is_listening(),
            !verified
        );
    }
}

// WSOS: two interfaces share a socket set; each sends only to its own
// destinations, and nothing falls back to the other one (`Interface::set_scope`).
#[test]
#[cfg(all(
    feature = "medium-ip",
    feature = "proto-ipv4",
    feature = "socket-tcp",
    feature = "socket-udp"
))]
fn scope_divides_destinations() {
    use crate::socket::{tcp, udp};
    use crate::wire::IpEndpoint;

    let private = [IpCidr::new(IpAddress::v4(10, 0, 0, 0), 16)];
    let (mut main, mut sockets, mut main_device) = setup(Medium::Ip);
    main.routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(127, 0, 0, 9))
        .unwrap();
    let hole = [IpCidr::new(IpAddress::v4(10, 0, 7, 7), 32)];
    main.set_scope(Scope::Except, &private, &hole);
    let (mut link, _, mut link_device) = setup(Medium::Ip);
    link.update_ip_addrs(|addrs| {
        addrs.clear();
        addrs
            .push(IpCidr::new(IpAddress::v4(10, 0, 0, 2), 16))
            .unwrap();
    });
    link.set_scope(Scope::Only, &private, &hole);

    let inside = IpEndpoint::new(IpAddress::v4(10, 0, 0, 5), 5432);
    let outside = IpEndpoint::new(IpAddress::v4(192, 0, 2, 5), 443);
    let mut connect = |iface: &mut Interface, to: IpEndpoint, port: u16| {
        let buffer = || tcp::SocketBuffer::new(vec![0; 64]);
        let mut socket = tcp::Socket::new(buffer(), buffer());
        socket.connect(iface.context(), to, port).unwrap();
        sockets.add(socket);
    };
    connect(&mut link, inside, 49152);
    connect(&mut main, outside, 49153);
    let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 64]);
    let mut socket = udp::Socket::new(buffer(), buffer());
    socket.bind(49154).unwrap();
    for to in [inside, outside, inside] {
        socket.send_slice(b"x", to).unwrap();
    }
    sockets.add(socket);

    let sent = |device: &mut crate::tests::TestingDevice| -> Vec<(IpAddress, IpAddress, IpProtocol)> {
        recv_all(device, Instant::ZERO)
            .iter()
            .map(|p| {
                let p = Ipv4Packet::new_checked(&p[..]).unwrap();
                (p.src_addr().into(), p.dst_addr().into(), p.next_header())
            })
            .filter(|p| p.2 != IpProtocol::Igmp)
            .collect()
    };
    // Alone, the main interface sends its own SYN and stops at the datagram
    // of the other network.
    main.poll(Instant::ZERO, &mut main_device, &mut sockets);
    let packets = sent(&mut main_device);
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].1, outside.addr);
    for _ in 0..3 {
        link.poll(Instant::ZERO, &mut link_device, &mut sockets);
        main.poll(Instant::ZERO, &mut main_device, &mut sockets);
    }
    let packets = sent(&mut link_device);
    assert_eq!(packets.len(), 3);
    for (src, dst, _) in packets {
        assert_eq!((src, dst), (IpAddress::v4(10, 0, 0, 2), inside.addr));
    }
    let packets = sent(&mut main_device);
    assert_eq!(packets.len(), 1);
    assert_eq!((packets[0].1, packets[0].2), (outside.addr, IpProtocol::Udp));
    // A response is not routed there either.
    assert!(main.inner.route(&inside.addr, Instant::ZERO).is_none());
    assert!(link.inner.route(&outside.addr, Instant::ZERO).is_none());
    // A hole in the network belongs to the main interface.
    let hole = IpAddress::v4(10, 0, 7, 7);
    assert!(main.inner.route(&hole, Instant::ZERO).is_some());
    assert!(link.inner.route(&hole, Instant::ZERO).is_none());
}
