//! Сообщения DNS в потоке TCP (kernel/src/user/socket.rs, `DnsTcp`).

use wsos_manifest::dns::{Stream, answers, frames, plain_question, query};

fn framed(message: &[u8]) -> Vec<u8> {
    let mut out = (message.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(message);
    out
}

#[test]
fn frames_are_whole_messages() {
    let (a, b) = (
        query(1, "api.test", 1).unwrap(),
        query(2, "b.test", 28).unwrap(),
    );
    let mut both = framed(&a);
    both.extend(framed(&b));
    assert_eq!(frames(&both), Some(vec![&a[..], &b[..]]));
    for cut in 0..both.len() {
        let whole = cut == a.len() + 2;
        assert_eq!(frames(&both[..cut]).is_some(), whole, "{cut}");
    }
    assert!(frames(&[0, 0]).is_none());
    // Хвост после вопроса внутри сообщения — дело `plain_question`.
    let mut tail = a.clone();
    tail.extend_from_slice(b"secret");
    let tail = framed(&tail);
    assert_eq!(plain_question(frames(&tail).unwrap()[0]), None);
}

#[test]
fn replies_are_collected_from_any_pieces() {
    let mut reply = query(7, "big.test", 1).unwrap();
    reply[2] = 0x81;
    reply[3] = 0x80;
    reply[7] = 100;
    for i in 0..100 {
        reply.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, i]);
    }
    let long = vec![7u8; Stream::MAX + 1];
    let mut data = framed(&reply);
    data.extend(framed(&[]));
    data.extend(framed(&long)); // пропущено
    data.extend(framed(&reply));
    for piece in [1, 2, 3, 700, data.len()] {
        let mut stream = Stream::default();
        let got: Vec<Vec<u8>> = data.chunks(piece).flat_map(|c| stream.feed(c)).collect();
        assert_eq!(got, [reply.clone(), reply.clone()], "{piece}");
    }
    assert_eq!(answers(&reply).unwrap().len(), 100);
}
