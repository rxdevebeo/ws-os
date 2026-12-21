//! Integration services: messages as the host of OpenVMM sends them, and
//! broken ones.

use wsos_hyperv::ic::*;

const TRANSACTION_REQUEST: u8 = 1 | 2;

/// Pipe header, message header of `kind` with `body`.
fn packet(kind: u16, flags: u8, body: &[u8]) -> Vec<u8> {
    let mut message = vec![0; 20];
    message[..4].copy_from_slice(&[3, 0, 0, 0]);
    message[4..6].copy_from_slice(&kind.to_le_bytes());
    message[6..10].copy_from_slice(&[3, 0, 2, 0]);
    message[10..12].copy_from_slice(&(body.len() as u16).to_le_bytes());
    message[16] = 9;
    message[17] = flags;
    message.extend(body);
    let mut payload = 1u32.to_le_bytes().to_vec();
    payload.extend((message.len() as u32).to_le_bytes());
    payload.extend(message);
    // The ring pads a packet to 8 bytes.
    payload.resize(payload.len().next_multiple_of(8), 0xee);
    payload
}

fn negotiation(frameworks: &[(u16, u16)], versions: &[(u16, u16)]) -> Vec<u8> {
    let mut body = (frameworks.len() as u16).to_le_bytes().to_vec();
    body.extend((versions.len() as u16).to_le_bytes());
    body.extend([0; 4]);
    for (major, minor) in frameworks.iter().chain(versions) {
        body.extend(major.to_le_bytes());
        body.extend(minor.to_le_bytes());
    }
    packet(0, TRANSACTION_REQUEST, &body)
}

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

#[test]
fn versions_are_agreed_on() {
    let mut out = [0; 64];
    let host = negotiation(&[(1, 0), (3, 0)], &[(1, 0), (3, 0), (3, 1), (3, 2)]);
    let (len, event) = answer(Service::Shutdown, &host, &mut out).unwrap();
    assert_eq!(event, Event::Negotiated(Some([(3, 0), (3, 2)])));
    assert_eq!(len, 8 + 20 + 16);
    let reply = &out[..len];
    assert_eq!((word(reply, 0), word(reply, 4)), (1, 36));
    // Same transaction, now a response; size of the body, success.
    assert_eq!((reply[8 + 16], reply[8 + 17]), (9, 1 | 4));
    assert_eq!(u16::from_le_bytes([reply[18], reply[19]]), 16);
    assert_eq!(word(reply, 20), 0);
    assert_eq!(
        &reply[28..],
        &[1, 0, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 3, 0, 2, 0]
    );

    let (_, event) = answer(Service::Heartbeat, &host, &mut out).unwrap();
    assert_eq!(event, Event::Negotiated(Some([(3, 0), (3, 0)])));
}

#[test]
fn unknown_versions_are_refused() {
    let mut out = [0; 64];
    let host = negotiation(&[(4, 0)], &[(9, 9)]);
    let (len, event) = answer(Service::Heartbeat, &host, &mut out).unwrap();
    assert_eq!(event, Event::Negotiated(None));
    assert_eq!(len, 8 + 20 + 8);
    assert_eq!(&out[28..36], &[0; 8]);
}

#[test]
fn shutdown_and_restart() {
    let mut out = [0; 64];
    let shutdown = |flags: u32| {
        let mut body = vec![0; 12 + 2048];
        body[..4].copy_from_slice(&0x8000_0000u32.to_le_bytes());
        body[8..12].copy_from_slice(&flags.to_le_bytes());
        packet(3, TRANSACTION_REQUEST, &body)
    };
    let (len, event) = answer(Service::Shutdown, &shutdown(0), &mut out).unwrap();
    assert_eq!(
        event,
        Event::Shutdown {
            restart: false,
            force: false
        }
    );
    assert_eq!((len, word(&out, 20)), (28, 0));
    let (_, event) = answer(Service::Shutdown, &shutdown(3), &mut out).unwrap();
    assert_eq!(
        event,
        Event::Shutdown {
            restart: true,
            force: true
        }
    );
    let (_, event) = answer(Service::Shutdown, &shutdown(4), &mut out).unwrap();
    assert_eq!((event, word(&out, 20)), (Event::Hibernate, 0x8000_4005));
    // Not this service's message.
    assert_eq!(
        answer(Service::Heartbeat, &shutdown(0), &mut out),
        Ok((0, Event::Other(3)))
    );
}

#[test]
fn heartbeat_counts_on() {
    let mut out = [0; 64];
    let mut body = 41u64.to_le_bytes().to_vec();
    body.extend([0; 8]);
    let (len, event) = answer(
        Service::Heartbeat,
        &packet(1, TRANSACTION_REQUEST, &body),
        &mut out,
    )
    .unwrap();
    assert_eq!((len, event), (8 + 20 + 16, Event::Heartbeat));
    assert_eq!(u64::from_le_bytes(out[28..36].try_into().unwrap()), 42);
    assert_eq!(word(&out, 36), 1);
}

#[test]
fn broken_messages() {
    let mut out = [0; 64];
    let good = packet(1, TRANSACTION_REQUEST, &[0; 16]);
    // Not a data packet, a pipe length past the payload, a body past the message.
    let mut wrong = good.clone();
    wrong[0] = 2;
    assert_eq!(
        answer(Service::Heartbeat, &wrong, &mut out),
        Err(Error::Pipe)
    );
    let mut long = good.clone();
    long[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        answer(Service::Heartbeat, &long, &mut out),
        Err(Error::Pipe)
    );
    let mut body = good.clone();
    body[8 + 10] = 200;
    assert_eq!(
        answer(Service::Heartbeat, &body, &mut out),
        Err(Error::Short)
    );
    assert_eq!(
        answer(Service::Heartbeat, &good[..20], &mut out),
        Err(Error::Pipe)
    );
    assert_eq!(
        answer(Service::Heartbeat, &good, &mut [0; 30]),
        Err(Error::Room)
    );
    // A version list longer than the body.
    let mut many = negotiation(&[(3, 0)], &[(3, 0)]);
    many[28] = 200;
    assert_eq!(
        answer(Service::Shutdown, &many, &mut out),
        Err(Error::Short)
    );
    // A response of the host is not answered.
    assert_eq!(
        answer(Service::Heartbeat, &packet(1, 1 | 4, &[0; 16]), &mut out),
        Ok((0, Event::Other(1)))
    );
    for len in 0..good.len() {
        let _ = answer(Service::Heartbeat, &good[..len], &mut out);
    }
}
