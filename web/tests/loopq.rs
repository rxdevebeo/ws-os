//! UDP не занимает очередь петли целиком.

use wsos_web::loopq::{LoopQueue, MAX, Pushed, UDP_MAX};

fn frame(v6: bool, protocol: u8) -> Vec<u8> {
    let mut f = vec![0; 60];
    let (kind, at) = if v6 {
        ([0x86, 0xDD], 20)
    } else {
        ([0x08, 0x00], 23)
    };
    f[12..14].copy_from_slice(&kind);
    f[at] = protocol;
    f
}

#[test]
fn udp_keeps_to_its_quarter() {
    const TCP: u8 = 6;
    const UDP: u8 = 17;
    let mut q = LoopQueue::default();
    for i in 0..UDP_MAX {
        assert_eq!(q.push(&frame(i % 2 == 0, UDP)), Pushed::Queued);
    }
    assert_eq!(q.push(&frame(false, UDP)), Pushed::UdpFull);
    assert_eq!(q.push(&frame(true, UDP)), Pushed::UdpFull);
    // TCP проходит до полной очереди.
    for i in UDP_MAX..MAX {
        assert_eq!(q.push(&frame(i % 2 == 0, TCP)), Pushed::Queued);
    }
    assert!(q.is_full());
    assert_eq!(q.push(&frame(false, TCP)), Pushed::Full);
    // Ушла датаграмма — есть место ещё одной.
    assert_eq!(q.pop().unwrap()[20], UDP);
    assert!(!q.is_full());
    assert_eq!(q.push(&frame(false, UDP)), Pushed::Queued);
    assert_eq!(q.push(&frame(false, UDP)), Pushed::UdpFull);
    while q.pop().is_some() {}
    assert!(q.is_empty());
    assert_eq!(q.push(&frame(false, UDP)), Pushed::Queued);
}
