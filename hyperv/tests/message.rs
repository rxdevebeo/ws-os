//! Messages byte by byte: sizes and offsets of the protocol.

use wsos_hyperv::{Guid, class, message::*};

const CONTACT: Contact = Contact {
    target_vp: 3,
    interrupt_source: 2,
    monitor_pages: [0x1000, 0x2000],
};

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn long(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

fn message(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

#[test]
fn guid_has_the_mixed_byte_order() {
    assert_eq!(
        class::NET,
        Guid([
            0x63, 0x51, 0x61, 0xf8, 0x3e, 0xdf, 0xc5, 0x46, 0x91, 0x3f, 0xf2, 0xd2, 0xf9, 0x65,
            0xed, 0x0e
        ])
    );
}

#[test]
fn contact_and_its_hypercall() {
    let contact = Negotiation::default().message(&CONTACT).unwrap();
    let bytes = contact.bytes();
    assert_eq!(bytes.len(), 40);
    assert_eq!([0, 4, 8, 12].map(|at| word(bytes, at)), [14, 0, 0x50003, 3]);
    assert_eq!([16, 24, 32].map(|at| long(bytes, at)), [2, 0x1000, 0x2000]);

    let input = contact.post(CONTACT_CONNECTION);
    assert_eq!([0, 4, 8, 12].map(|at| word(&input, at)), [4, 0, 1, 40]);
    assert_eq!(&input[16..56], bytes);
    assert!(input[56..].iter().all(|b| *b == 0));
}

#[test]
fn negotiation_goes_down_and_stops() {
    let no = VersionResponse {
        supported: false,
        state: 0,
        connection: 0,
    };
    let yes = VersionResponse {
        supported: true,
        state: 0,
        connection: 77,
    };
    let mut n = Negotiation::default();
    assert_eq!(n.answer(no), Negotiated::Retry);
    assert_eq!(word(n.message(&CONTACT).unwrap().bytes(), 8), 0x50002);
    assert_eq!(
        n.answer(yes),
        Negotiated::Connected {
            version: 0x50002,
            connection: 77
        }
    );

    let mut n = Negotiation::default();
    assert_eq!(
        n.answer(VersionResponse { state: 1, ..yes }),
        Negotiated::Refused
    );

    let mut n = Negotiation::default();
    for _ in 1..VERSIONS.len() {
        assert_eq!(n.answer(no), Negotiated::Retry);
    }
    assert_eq!(n.answer(no), Negotiated::Refused);
    assert!(n.message(&CONTACT).is_none());
    assert_eq!(n.answer(yes), Negotiated::Refused);
}

#[test]
fn short_requests() {
    assert_eq!(request_offers().bytes(), message(&[3, 0]));
    assert_eq!(unload().bytes(), message(&[16, 0]));
    assert_eq!(close(9).bytes(), message(&[7, 0, 9]));
    assert_eq!(release(9).bytes(), message(&[13, 0, 9]));
    assert_eq!(
        gpadl_teardown(9, 0x1234).bytes(),
        message(&[11, 0, 9, 0x1234])
    );
}

#[test]
fn open_channel() {
    let request = Open {
        channel: 5,
        request: 6,
        gpadl: 7,
        target_vp: 1,
        outgoing_frames: 33,
        user: b"abc",
    };
    let opened = open(&request).unwrap();
    let bytes = opened.bytes();
    assert_eq!(bytes.len(), 148);
    assert_eq!(bytes[..28], message(&[5, 0, 5, 6, 7, 1, 33]));
    assert_eq!(&bytes[28..33], b"abc\0\0");
    assert!(
        open(&Open {
            user: &[0; USER_DATA],
            ..request
        })
        .is_some()
    );
    assert!(
        open(&Open {
            user: &[0; USER_DATA + 1],
            ..request
        })
        .is_none()
    );
}

/// Puts the list of a GPADL together again, as the host does.
fn frames_of(messages: impl Iterator<Item = Message>) -> Vec<u64> {
    let mut list = Vec::new();
    let mut expected = 0;
    for (i, message) in messages.enumerate() {
        let bytes = message.bytes();
        assert!(bytes.len() <= PAYLOAD);
        if i == 0 {
            assert_eq!([0, 8, 12].map(|at| word(bytes, at)), [8, 5, 70]);
            expected = usize::from(u16::from_le_bytes([bytes[16], bytes[17]]));
            assert_eq!(bytes[18..20], [1, 0]);
            list.extend_from_slice(&bytes[20..]);
        } else {
            assert_eq!([0, 12].map(|at| word(bytes, at)), [9, 70]);
            list.extend_from_slice(&bytes[16..]);
        }
    }
    assert_eq!(list.len(), expected);
    assert_eq!(word(&list, 0) as usize, (expected - 8) / 8 * 4096);
    assert_eq!(word(&list, 4), 0);
    list[8..].chunks(8).map(|c| long(c, 0)).collect()
}

#[test]
fn gpadl_of_any_length() {
    let frames: Vec<u64> = (0..GPADL_FRAMES as u64)
        .map(|i| 0x1_0000_0000 + i * 3)
        .collect();
    for count in [1, 25, 26, 27, 53, 54, 55, 1000, GPADL_FRAMES] {
        let messages = gpadl_create(5, 70, &frames[..count]).unwrap();
        assert_eq!(frames_of(messages), frames[..count], "{count}");
    }
    for (count, messages) in [(26, 1), (27, 2), (54, 2), (55, 3)] {
        assert_eq!(
            gpadl_create(5, 70, &frames[..count]).unwrap().count(),
            messages
        );
    }
    assert!(gpadl_create(5, 70, &[]).is_none());
    assert!(gpadl_create(5, 70, &vec![0; GPADL_FRAMES + 1]).is_none());
}

fn offer() -> Vec<u8> {
    let mut bytes = vec![0; 196];
    bytes[0] = 1;
    bytes[8..24].copy_from_slice(&class::SCSI.0);
    bytes[24..40].copy_from_slice(&[7; 16]);
    bytes[60] = 0xaa;
    bytes[179] = 0xbb;
    bytes[180] = 2;
    bytes[184] = 11;
    bytes[192..196].copy_from_slice(&0x1000bu32.to_le_bytes());
    bytes
}

#[test]
fn offers() {
    let Ok(Incoming::Offer(parsed)) = Incoming::parse(&offer()) else {
        panic!()
    };
    assert_eq!(parsed.interface, class::SCSI);
    assert_eq!(parsed.instance, Guid([7; 16]));
    assert_eq!(
        (parsed.channel, parsed.subchannel, parsed.connection),
        (11, 2, 0x1000b)
    );
    assert_eq!((parsed.user[0], parsed.user[119]), (0xaa, 0xbb));
    for len in 0..196 {
        assert_eq!(Incoming::parse(&offer()[..len]), Err(Error::Short), "{len}");
    }
    for number in [0, CHANNELS, u32::MAX] {
        let mut bytes = offer();
        bytes[184..188].copy_from_slice(&number.to_le_bytes());
        assert_eq!(Incoming::parse(&bytes), Err(Error::Channel(number)));
    }
}

#[test]
fn answers() {
    let cases = [
        (message(&[2, 0, 9]), Incoming::Rescind { channel: 9 }),
        (message(&[4, 0]), Incoming::OffersDelivered),
        (
            message(&[6, 0, 9, 8, 1]),
            Incoming::Opened {
                channel: 9,
                request: 8,
                status: 1,
            },
        ),
        (
            message(&[10, 0, 9, 70, 0]),
            Incoming::GpadlCreated {
                channel: 9,
                gpadl: 70,
                status: 0,
            },
        ),
        (message(&[12, 0, 70]), Incoming::GpadlTornDown { gpadl: 70 }),
        (
            message(&[15, 0, 0x0201, 55]),
            Incoming::Version(VersionResponse {
                supported: true,
                state: 2,
                connection: 55,
            }),
        ),
        (message(&[17, 0]), Incoming::Unloaded),
    ];
    for (bytes, expected) in cases {
        assert_eq!(Incoming::parse(&bytes), Ok(expected));
        for len in 0..bytes.len() {
            assert_eq!(
                Incoming::parse(&bytes[..len]),
                Err(Error::Short),
                "{expected:?} {len}"
            );
        }
    }
    // Requests of the guest do not come from the host.
    for kind in [0, 3, 5, 14, 99] {
        assert_eq!(
            Incoming::parse(&message(&[kind, 0])),
            Err(Error::Kind(kind))
        );
    }
}

#[test]
fn slots() {
    let mut copy = [0; SLOT];
    assert_eq!(slot(&copy), Slot::Empty);
    copy[0] = 1;
    copy[4] = 240;
    copy[16] = 5;
    let Slot::Channel(payload) = slot(&copy) else {
        panic!()
    };
    assert_eq!((payload.len(), payload[0]), (240, 5));
    copy[4] = 241;
    assert_eq!(slot(&copy), Slot::Broken);
    copy[..4].copy_from_slice(&0x8000_0010u32.to_le_bytes());
    assert_eq!(slot(&copy), Slot::Other(0x8000_0010));
    assert!(more(1) && more(3) && !more(2));
}
