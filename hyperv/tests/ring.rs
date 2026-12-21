//! Ring buffer against its own other end, and against a host that breaks it.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};
use wsos_hyperv::ring::*;

struct Pages {
    control: Control,
    data: Vec<AtomicU64>,
}

fn pages(count: usize) -> Pages {
    Pages {
        control: [const { AtomicU32::new(0) }; 1024],
        data: (0..count * 512).map(|_| AtomicU64::new(0)).collect(),
    }
}

impl Pages {
    fn ends(&self) -> (Sender<'_>, Receiver<'_>) {
        let sender = Sender::new(&self.control, &self.data).unwrap();
        (sender, Receiver::new(&self.control, &self.data).unwrap())
    }

    /// Writes words at the start of the ring as the host would.
    fn host(&self, words: &[u64]) {
        for (cell, word) in self.data.iter().zip(words) {
            cell.store(*word, SeqCst);
        }
        self.control[0].store(words.len() as u32 * 8, SeqCst);
    }

    fn words(&self, count: usize) -> Vec<u64> {
        self.data[..count].iter().map(|w| w.load(SeqCst)).collect()
    }
}

fn descriptor(code: u16, header8: u16, len8: u16, flags: u16) -> u64 {
    u64::from(code) | u64::from(header8) << 16 | u64::from(len8) << 32 | u64::from(flags) << 48
}

#[test]
fn layout_of_a_packet() {
    let p = pages(1);
    let (mut tx, _) = p.ends();
    assert_eq!(p.control[16].load(SeqCst), 1);
    tx.send(Kind::Request, 0x1122, b"123456789").unwrap();
    assert_eq!(p.control[0].load(SeqCst), 0, "not visible before commit");
    assert!(tx.commit());
    tx.send(Kind::InBand, 0, &[]).unwrap();
    assert!(!tx.commit(), "the host has not read the first packet");
    let text = u64::from_le_bytes(*b"12345678");
    let first = [descriptor(6, 2, 4, 1), 0x1122, text, u64::from(b'9'), 0];
    assert_eq!(p.words(5), first);
    // The second one ends with the offset of its start.
    assert_eq!(p.words(8)[5..], [descriptor(6, 2, 2, 0), 0, 40 << 32]);
    assert_eq!(p.control[0].load(SeqCst), 64);
}

#[test]
fn layout_of_a_direct_packet() {
    let p = pages(1);
    let (mut tx, mut rx) = p.ends();
    let ranges = [
        Range {
            bytes: 5000,
            offset: 16,
            frames: &[0xa, 0xb],
        },
        Range {
            bytes: 512,
            offset: 0,
            frames: &[0xc],
        },
    ];
    tx.send(Kind::Direct(&ranges), 9, &[1; 8]).unwrap();
    assert!(tx.commit());
    let body = 0x0101_0101_0101_0101;
    assert_eq!(
        p.words(10),
        [
            descriptor(9, 8, 9, 1),
            9,
            2 << 32,
            5000 | 16 << 32,
            0xa,
            0xb,
            512,
            0xc,
            body,
            0
        ]
    );
    // Such packets go to the host only.
    assert_eq!(
        rx.receive(&mut [0; 256]),
        Err(ReceiveError::Corrupt(Corrupt::Kind(9)))
    );
}

#[test]
fn transfer_pages() {
    let p = pages(1);
    let packet = |count: u64| {
        [
            descriptor(7, 5, 6, 1),
            33,
            0xcafe | count << 32,
            60 | 100 << 32,
            70 | 200 << 32,
            4,
            0,
        ]
    };
    p.host(&packet(2));
    let (_, mut rx) = p.ends();
    let mut buffer = [0; 64];
    let got = rx.receive(&mut buffer).unwrap().unwrap();
    let Received::TransferPages {
        transaction,
        set,
        ranges,
    } = got.kind
    else {
        panic!()
    };
    assert_eq!((transaction, set), (Some(33), 0xcafe));
    assert_eq!(ranges.collect::<Vec<_>>(), [(60, 100), (70, 200)]);
    assert_eq!(got.payload, 4u64.to_le_bytes());
    // More ranges than the descriptor has room for.
    for count in [3, u64::from(u32::MAX)] {
        p.host(&packet(count));
        let (_, mut rx) = p.ends();
        assert_eq!(
            rx.receive(&mut buffer),
            Err(ReceiveError::Corrupt(Corrupt::Length))
        );
    }
    // No room for the number of ranges itself.
    p.host(&[descriptor(7, 2, 3, 0), 0, 0, 0]);
    let (_, mut rx) = p.ends();
    assert_eq!(
        rx.receive(&mut buffer),
        Err(ReceiveError::Corrupt(Corrupt::Length))
    );
}

/// Payload of a packet that takes `bytes` of the ring.
fn payload_of(bytes: usize) -> Vec<u8> {
    vec![0x5a; bytes - 24]
}

fn check(rx: &mut Receiver, buffer: &mut [u8], kind: Received, payload: &[u8]) {
    let got = rx.receive(buffer).unwrap().unwrap();
    assert_eq!(got.kind, kind);
    assert_eq!(got.payload.len(), payload.len().next_multiple_of(8));
    assert_eq!(&got.payload[..payload.len()], payload);
    assert!(got.payload[payload.len()..].iter().all(|b| *b == 0));
}

/// Random traffic with wraparound: every packet arrives once, in order, whole,
/// and signals come exactly when the other end waits.
#[test]
fn model() {
    for count in [1, 3] {
        let p = pages(count);
        let (mut tx, mut rx) = p.ends();
        let mut sent = VecDeque::new();
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = |limit: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 20) as usize % limit
        };
        let (mut delivered, mut full) = (0, 0);
        let mut buffer = [0; 4096];
        for number in 0..100_000u64 {
            if random(2) == 0 {
                let payload: Vec<u8> = (0..random(900))
                    .map(|i| (i as u64 ^ number) as u8)
                    .collect();
                let (kind, expected) = match random(3) {
                    0 => (Kind::InBand, Received::InBand { transaction: None }),
                    1 => (
                        Kind::Request,
                        Received::InBand {
                            transaction: Some(number),
                        },
                    ),
                    _ => (
                        Kind::Completion,
                        Received::Completion {
                            transaction: number,
                        },
                    ),
                };
                match tx.send(kind, number, &payload) {
                    Ok(()) => {
                        assert_eq!(tx.commit(), sent.is_empty());
                        sent.push_back((expected, payload));
                    }
                    Err(SendError::Full(bytes)) => {
                        full += 1;
                        assert!(!tx.want(bytes).unwrap());
                        let payload = payload_of(bytes);
                        loop {
                            let (kind, payload_sent) = sent.pop_front().unwrap();
                            check(&mut rx, &mut buffer, kind, &payload_sent);
                            delivered += 1;
                            let signal = rx.commit();
                            assert_eq!(signal, tx.send(Kind::InBand, 0, &payload).is_ok());
                            if signal {
                                break;
                            }
                        }
                        tx.unwant();
                        assert_eq!(tx.commit(), sent.is_empty());
                        sent.push_back((Received::InBand { transaction: None }, payload));
                    }
                    Err(e) => panic!("{e:?}"),
                }
            } else if let Some((kind, payload)) = sent.pop_front() {
                check(&mut rx, &mut buffer, kind, &payload);
                delivered += 1;
                assert!(!rx.commit(), "nobody waits for space");
            } else {
                assert_eq!(rx.receive(&mut buffer), Ok(None));
                assert!(!rx.unmask());
            }
        }
        assert!(delivered > 10_000 && full > 100, "{delivered} {full}");
    }
}

#[test]
fn limits() {
    let p = pages(1);
    assert!(Sender::new(&p.control, &[]).is_none());
    assert!(Receiver::new(&p.control, &p.data[..511]).is_none());
    let (mut tx, mut rx) = p.ends();
    // 8 bytes stay free: equal offsets are an empty ring.
    let most = 4096 - 8 - 24;
    assert_eq!(
        tx.send(Kind::InBand, 0, &vec![0; most + 1]),
        Err(SendError::TooLong)
    );
    tx.send(Kind::InBand, 0, &vec![7; most]).unwrap();
    assert!(tx.commit());
    assert_eq!(tx.send(Kind::InBand, 0, &[]), Err(SendError::Full(24)));
    assert_eq!(
        rx.receive(&mut [0; 64]),
        Err(ReceiveError::Buffer(most + 16))
    );
    let mut buffer = [0; 4096];
    assert_eq!(
        rx.receive(&mut buffer).unwrap().unwrap().payload,
        vec![7; most]
    );

    // The length of a packet is a 16-bit number of words.
    let big = pages(256);
    let (mut tx, _) = big.ends();
    assert_eq!(
        tx.send(Kind::InBand, 0, &vec![0; 65534 * 8]),
        Err(SendError::TooLong)
    );
    tx.send(Kind::InBand, 0, &vec![0; 65533 * 8]).unwrap();
}

#[test]
fn masked_reader_gets_no_signal() {
    let p = pages(1);
    let (mut tx, mut rx) = p.ends();
    rx.mask();
    tx.send(Kind::InBand, 0, &[]).unwrap();
    assert!(!tx.commit());
    assert!(rx.unmask(), "a packet came while signals were off");
    assert!(rx.receive(&mut [0; 64]).unwrap().is_some());
    assert!(!rx.commit());
    assert!(!rx.unmask());
    tx.send(Kind::InBand, 0, &[]).unwrap();
    assert!(tx.commit());
}

#[test]
fn broken_host() {
    let mut buffer = [0; 4096];
    for offset in [4, 4096, 4100, u32::MAX] {
        let p = pages(1);
        let (mut tx, mut rx) = p.ends();
        p.control[0].store(offset, SeqCst);
        p.control[1].store(offset, SeqCst);
        let corrupt = Corrupt::Offset(offset);
        assert_eq!(rx.receive(&mut buffer), Err(ReceiveError::Corrupt(corrupt)));
        assert_eq!(
            tx.send(Kind::InBand, 0, &[]),
            Err(SendError::Corrupt(corrupt))
        );
        assert_eq!(tx.want(64), Err(corrupt));
    }
    let cases = [
        (vec![0], Corrupt::Length),
        (vec![descriptor(6, 2, 2, 0), 0], Corrupt::Length),
        (vec![descriptor(6, 1, 2, 0), 0, 0], Corrupt::Length),
        (vec![descriptor(6, 3, 2, 0), 0, 0], Corrupt::Length),
        (vec![descriptor(6, 2, 3, 0), 0, 0], Corrupt::Length),
        (vec![descriptor(6, 2, 0xffff, 0), 0, 0], Corrupt::Length),
        (vec![descriptor(6, 2, 2, 2), 0, 0], Corrupt::Kind(2)),
        (vec![descriptor(5, 2, 2, 0), 0, 0], Corrupt::Kind(5)),
    ];
    for (words, expected) in cases {
        let p = pages(1);
        p.host(&words);
        let (_, mut rx) = p.ends();
        assert_eq!(
            rx.receive(&mut buffer),
            Err(ReceiveError::Corrupt(expected)),
            "{words:x?}"
        );
        assert!(!rx.commit());
        assert_eq!(
            p.control[1].load(SeqCst),
            0,
            "a broken packet is not consumed"
        );
    }
}

/// Two threads: no packet is seen half-written.
#[test]
fn threads() {
    const COUNT: u64 = 20_000;
    let payload = |number: u64| number.to_le_bytes().repeat(1 + (number % 40) as usize);
    let p = pages(1);
    let (mut tx, mut rx) = p.ends();
    std::thread::scope(|s| {
        s.spawn(move || {
            for number in 0..COUNT {
                while tx.send(Kind::Request, number, &payload(number)).is_err() {
                    std::thread::yield_now();
                }
                let _ = tx.commit();
            }
        });
        let mut buffer = [0; 1024];
        for number in 0..COUNT {
            while !rx.unmask() {
                std::thread::yield_now();
            }
            let packet = rx.receive(&mut buffer).unwrap().unwrap();
            assert_eq!(
                packet.kind,
                Received::InBand {
                    transaction: Some(number)
                }
            );
            assert_eq!(packet.payload, payload(number));
            let _ = rx.commit();
        }
    });
}
