//! GVE: разбор описания устройства от железа и завершений очередей. Числа из
//! дескриптора не читаются за границами буфера, опции не выходят за `total`,
//! а поля завершений остаются в пределах разрядности протокола.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wsos_gve::{Descriptor, PAGE, dqo};

fn word<const N: usize>(data: &[u8], at: usize) -> [u8; N] {
    let mut out = [0; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = data.get(at + i).copied().unwrap_or(0);
    }
    out
}

fuzz_target!(|data: &[u8]| {
    if let Ok(descriptor) = Descriptor::parse(data) {
        let total = usize::from(u16::from_be_bytes([data[32], data[33]]));
        let declared = usize::from(u16::from_be_bytes([data[30], data[31]]));
        assert!((40..=PAGE).contains(&total));
        assert!(total <= data.len());
        let mut count = 0;
        for option in descriptor.options() {
            count += 1;
            let _ = option.queue_format();
            assert!(option.payload.len() <= total - 40);
        }
        assert_eq!(count, declared);
    }

    let tx: [u8; dqo::TX_COMPLETION] = word(data, 0);
    let (descriptor, kind, length) = dqo::tx_completion(tx);
    assert!(descriptor < 0x800);
    assert!(kind < 8);
    let _ = length;

    let rx: [u8; dqo::RX_COMPLETION] = word(data, 8);
    let received = dqo::rx_completion(rx);
    assert!(received.index < 0x1_0000);
    assert!(received.length < 0x4000);
    if received.valid {
        assert!(matches!(rx[0] & 0xf, 1 | 2));
        assert_eq!(rx[1] & 4, 0);
        assert_eq!(u16::from_le_bytes([rx[4], rx[5]]) & 0x8000, 0);
        assert_eq!(u16::from_le_bytes([rx[6], rx[7]]) & 0xc00, 0);
        assert_eq!(rx[8] & 0x6, 0x2);
    }

    // Сборка команд админ-очереди и дескрипторов: любые аргументы, без паники.
    let a = u64::from_le_bytes(word(data, 0));
    let b = u64::from_le_bytes(word(data, 8));
    let c = u64::from_le_bytes(word(data, 16));
    let d = u32::from_le_bytes(word(data, 24));
    let e = u32::from_le_bytes(word(data, 28));
    let entries = u16::from_le_bytes(word(data, 32));
    let _ = dqo::configure(a, b, d, e);
    let _ = dqo::create_tx(a, b, c, entries, d, e);
    let _ = dqo::create_rx(a, b, c, entries, d, e);
    let _ = dqo::configure_rss(a, b, entries);
    let length = entries & dqo::TX_MAX_BUFFER as u16;
    let _ = dqo::tx(a, length, u16::from_le_bytes(word(data, 34)), a & 1 != 0, a & 2 != 0);
    if let Some(cut) = dqo::Segmentation::new(b as usize, usize::from(entries), length) {
        let _ = dqo::tx_segmentation(cut);
    }
    let _ = dqo::without_length(entries, a as u32);
    let _ = dqo::rx(a, entries);
    let _ = dqo::tx_context();
    let _ = dqo::tx_flow_hash(data);
});
