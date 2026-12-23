//! Сообщения DNS в потоке TCP (kernel/src/user/socket.rs, `DnsTcp`).

use wsos_manifest::dns::{Stream, answers, frames, no_such_name, plain_question, query, question};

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

/// Ответ ядра на вопрос, который задавать нельзя: тот же номер и вопрос.
#[test]
fn no_such_name_repeats_only_the_question() {
    let mut ask = query(0xBEEF, "secret.evil.test", 28).unwrap();
    let end = ask.len();
    ask[3] = 0x30; // AD и CD
    // EDNS с cookie: в ответ не переходит.
    ask[11] = 1;
    ask.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 12, 0, 10, 0, 8]);
    ask.extend_from_slice(b"12345678");
    let reply = no_such_name(&ask).unwrap();
    assert_eq!(reply.len(), end);
    assert_eq!(reply[2..12], [0x81, 0x93, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(question(&reply, true), question(&ask, false));
    assert_eq!(answers(&reply), None);
    // MX: имя может и быть, записей нет. Хвост вопроса в ответ не переходит.
    let mut mx = query(1, "a.test", 15).unwrap();
    let end = mx.len();
    mx.extend_from_slice(b"secret");
    let reply = no_such_name(&mx).unwrap();
    assert_eq!((reply[2], reply[3], reply.len()), (0x81, 0x80, end));
    // Ответ и не DNS — без ответа.
    assert_eq!(no_such_name(&reply), None);
    assert_eq!(no_such_name(b"secret"), None);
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
