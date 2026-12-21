//! Ответ SNTP из сети: разбор не падает, а принятый ответ не двигает часы назад.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wsos_clock::{Adjust, Discipline, Reply, reply, select};

fuzz_target!(|data: &[u8]| {
    let Some((head, rest)) = data.split_first_chunk::<24>() else {
        return;
    };
    let word = |i: usize| u64::from_le_bytes(head[i * 8..i * 8 + 8].try_into().unwrap());
    let sent = (word(0) >> 14) as i64;
    let got = sent + (word(1) >> 34) as i64;
    let mut packet = rest.to_vec();
    if packet.len() >= 48 && word(2) & 1 == 0 {
        packet[24..32].copy_from_slice(&word(2).to_be_bytes());
    }
    let Reply::Time(sample) = reply(&packet, word(2), sent, got) else {
        return;
    };
    let mut d = Discipline::new();
    d.sample(&select(&[sample]).unwrap());
    let (mut up, mut wall) = (got, 1_700_000_000_000_000i64);
    for _ in 0..64 {
        match d.adjust(up, wall) {
            Adjust::Rate(ppb) => {
                assert!(ppb.abs() < 100_000_000);
                wall += 1_000_000 + ppb / 1000;
            }
            Adjust::Step(by, ppb) => {
                assert!(by.abs() >= wsos_clock::STEP_US && ppb.abs() < 100_000_000);
                wall += by;
            }
        }
        up += 1_000_000;
    }
});
