//! netvsc byte by byte, and messages a host could send to break the guest.

use wsos_hyperv::net::*;

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn bytes(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// Start of a message of the host: a frame of 60 bytes at 256 and `infos`.
fn message(infos: &[u32]) -> Vec<u8> {
    let len = infos.len() as u32 * 4;
    let mut head = bytes(&[1, 1806, 248, 60, 0, 0, 0, 36, len, 0, 0]);
    head.extend(bytes(infos));
    head
}

#[test]
fn the_conversation_starts() {
    let first = |setup: Setup| -> [u32; 4] {
        let packet = setup.packet();
        [0, 4, 8, 12].map(|at| word(&packet, at))
    };
    assert_eq!(first(Setup::Version(VERSIONS[0])), [1, 0x60000, 0x60000, 0]);
    assert_eq!(first(Setup::Config { frame: 1514, card: false }), [125, 1514, 0, 0]);
    assert_eq!(first(Setup::Config { frame: 1514, card: true }), [125, 1514, 0, 4]);
    assert_eq!(first(Setup::Ndis), [100, 6, 30, 0]);
    assert_eq!(first(Setup::Receive { gpadl: 7 }), [101, 7, 0xcafe, 0]);
    assert_eq!(first(Setup::Send { gpadl: 8 }), [104, 8, 0, 0]);
}

#[test]
fn the_host_agrees_or_not() {
    let version = Setup::Version(VERSIONS[0]);
    assert!(version.accepted(&bytes(&[2, u32::MAX, 34, 1])));
    assert!(!version.accepted(&bytes(&[2, u32::MAX, 34, 0])));
    assert!(!version.accepted(&bytes(&[2, 1, 1])));
    let receive = Setup::Receive { gpadl: 7 };
    assert!(receive.accepted(&bytes(&[102, 1, 1, 0, 1806, 10, 18060])));
    assert!(!receive.accepted(&bytes(&[105, 1, 6144])));
    assert!(Setup::Send { gpadl: 8 }.accepted(&bytes(&[105, 1, 6144])));
    assert!(sent(&bytes(&[108, 1])));
    assert!(!sent(&bytes(&[108, 2])));
    assert_eq!(TAKEN[..], bytes(&[108, 1]));
}

#[test]
fn a_frame_without_offload() {
    let (header, len) = header(&mut [0xab; 60], None);
    assert_eq!(len, 44);
    assert_eq!(header[..44], bytes(&[1, 104, 36, 60, 0, 0, 0, 0, 0, 0, 0]));
    let content = |c| word(&rndis(c), 4);
    assert_eq!([Content::Frame, Content::Control].map(content), [0, 1]);
    assert_eq!(word(&rndis(Content::Frame), 8), u32::MAX);
}

#[test]
fn the_host_completes_the_checksum() {
    let offload = |v6| Offload {
        tcp: 34,
        v6,
        mss: None,
    };
    let mut frame = [0xab; 100];
    let (header4, len) = header(&mut frame, Some(offload(false)));
    assert_eq!(len, HEADER);
    let info = [16, 0, 12, 34 << 16 | 0b101];
    assert_eq!(
        header4[..],
        bytes(&[[1, 160, 52, 100, 0, 0, 0, 36, 16, 0, 0].as_slice(), &info].concat())
    );
    let (header6, _) = header(&mut frame, Some(offload(true)));
    assert_eq!(word(&header6, 56), 34 << 16 | 0b110);
    assert_eq!(frame, [0xab; 100]);
}

#[test]
fn the_host_cuts_into_segments() {
    let mut frame = [0x11; 3054];
    // The sum of the pseudo header, with the length of the segment in it.
    let (rest, len) = (0xfff0u32, 3054 - 34u32);
    let sum = rest + len;
    let sum = (sum + (sum >> 16)) as u16;
    frame[50..52].copy_from_slice(&sum.to_be_bytes());
    let offload = Offload {
        tcp: 34,
        v6: false,
        mss: Some(1460),
    };
    let (header, _) = header(&mut frame, Some(offload));
    assert_eq!([44, 48, 52].map(|at| word(&header, at)), [16, 2, 12]);
    assert_eq!(word(&header, 56), 1460 | 34 << 20 | 1 << 30);
    assert_eq!(frame[16..18], [0, 0]);
    assert_eq!(frame[24..26], [0, 0]);
    assert_eq!(frame[50..52], (rest as u16).to_be_bytes());
}

#[test]
fn frames_of_the_host() {
    let plain = Frame {
        start: 256,
        len: 60,
        tcp_ok: false,
        vlan: 0,
    };
    assert_eq!(frame(&message(&[]), 1806), Some(plain));
    let checked = |bits| frame(&message(&[16, 0, 12, bits]), 1806).unwrap().tcp_ok;
    assert!(checked(1 << 3 | 1 << 5));
    assert!(!checked(0));
    assert!(!checked(1 << 3 | 1));
    let tagged = frame(&message(&[16, 0, 12, 8, 16, 6, 12, 0x65 << 4 | 7]), 1806);
    assert_eq!(
        tagged,
        Some(Frame {
            tcp_ok: true,
            vlan: 0x65,
            ..plain
        })
    );
}

#[test]
fn broken_frames() {
    let head = message(&[16, 0, 12, 8]);
    assert!(frame(&head, 316).is_some());
    // The frame ends after the message.
    assert_eq!(frame(&head, 315), None);
    for len in 0..head.len() {
        assert_eq!(frame(&head[..len], 1806), None);
    }
    let broken = |at: usize, value: u32| {
        let mut head = head.clone();
        head[at..at + 4].copy_from_slice(&value.to_le_bytes());
        frame(&head, 1806)
    };
    for (at, value) in [
        (0, 2),
        // Inside the header, past the end, and an overflow.
        (8, 4),
        (8, 1790),
        (8, u32::MAX),
        (12, 0),
        (12, u32::MAX),
        (28, u32::MAX),
        (32, 200),
        // Size of the information and the place of its value.
        (44, 0),
        (44, 17),
        (52, 13),
        (52, u32::MAX),
    ] {
        assert_eq!(broken(at, value), None, "{value:#x} at {at}");
    }
}

#[test]
fn requests_and_replies() {
    let (message, len) = Request::Initialize.message(5).unwrap();
    assert_eq!(message[..len], bytes(&[2, 24, 5, 1, 0, 0x4000]));
    let (message, len) = Request::Set(oid::PACKET_FILTER, &FILTER)
        .message(6)
        .unwrap();
    assert_eq!(message[..len], bytes(&[5, 32, 6, 0x1010e, 4, 20, 0, 13]));
    assert!(Request::Query(oid::MAC, &[0; 229]).message(7).is_none());

    let mut answer = bytes(&[0x8000_0004, 30, 7, 0, 6, 16]);
    answer.extend([0, 0x15, 0x5d, 1, 2, 3]);
    let reply = Reply {
        id: 7,
        status: 0,
        data: &[0, 0x15, 0x5d, 1, 2, 3],
    };
    assert_eq!(Reply::parse(&answer), Some(reply));
    assert_eq!(Reply::parse(&answer[..29]), None);
    let set = bytes(&[0x8000_0005, 16, 8, 0xc000_00bb]);
    assert_eq!(
        Reply::parse(&set),
        Some(Reply {
            id: 8,
            status: 0xc000_00bb,
            data: &[]
        })
    );
    assert_eq!(Reply::parse(&bytes(&[5, 16, 8, 0])), None);

    let status = |code| link_change(&bytes(&[7, 20, code, 0, 0]));
    assert_eq!(
        [0x4001_000b, 0x4001_000c, 1].map(status),
        [Some(true), Some(false), None]
    );
}

#[test]
fn capabilities() {
    let mut data = vec![0; 156];
    data[..4].copy_from_slice(&[0xa7, 3, 156, 0]);
    let mut set = |at: usize, value: u32| data[at..at + 4].copy_from_slice(&value.to_le_bytes());
    for at in [4, 12, 20, 28, 80] {
        set(at, 2);
    }
    for at in [8, 16, 24] {
        set(at, 0x155);
    }
    set(84, 0xf53c);
    set(88, 2);
    // The host does not check the sums of received IPv6.
    let some = Capabilities {
        tcp4: true,
        tcp6: false,
        segment4: 0xf53c,
    };
    assert_eq!(Capabilities::parse(&data), Some(some));
    assert_eq!(
        some.parameters()[..16],
        [0x80, 3, 28, 0, 1, 4, 1, 1, 1, 0, 0, 2, 1, 0, 0, 0]
    );
    assert_eq!(Capabilities::parse(&data[..80]), None);
    data[0] = 0x80;
    assert_eq!(Capabilities::parse(&data), None);
    assert_eq!(
        Capabilities::default().parameters()[4..13],
        [1, 1, 1, 1, 1, 0, 0, 1, 1]
    );
}

#[test]
fn the_host_names_the_card_behind() {
    let message = |words: [u32; 3]| words.map(u32::to_le_bytes).concat();
    assert_eq!(wsos_hyperv::net::card(&message([128, 1, 7])), Some(Some(7)));
    assert_eq!(wsos_hyperv::net::card(&message([128, 0, 7])), Some(None));
    assert_eq!(wsos_hyperv::net::card(&message([133, 1, 7])), None);
    assert_eq!(wsos_hyperv::net::path(true)[..12], message([129, 1, 0]));
    assert_eq!(wsos_hyperv::net::path(false)[..12], message([129, 0, 0]));
    let whole = message([128, 1, 7]);
    for n in 0..whole.len() {
        assert_eq!(wsos_hyperv::net::card(&whole[..n]), None, "{n}");
    }
}
