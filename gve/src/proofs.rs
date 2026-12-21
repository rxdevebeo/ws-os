//! Доказательства Kani (`cargo kani -p wsos-gve`): разбор байтов от карты и
//! из сети не паникует ни на каких входах.

use crate::dqo::{self, BUFFER, RX_COMPLETION, TX_COMPLETION};

/// Хеш потока читает заголовки IPv4 и порты из кадра любой длины и
/// содержимого без выхода за границы.
#[kani::proof]
#[kani::unwind(81)]
fn tx_flow_hash_never_panics() {
    let bytes: [u8; 80] = kani::any();
    let len: usize = kani::any_where(|&l: &usize| l <= 80);
    let _ = dqo::tx_flow_hash(&bytes[..len]);
}

/// Длина из завершения RX — не больше 14 бит, но может превышать буфер:
/// граница по MTU — на драйвере ядра (`rx_next`, `rx_finish`).
#[kani::proof]
fn rx_completion_bounds() {
    let r = dqo::rx_completion(kani::any::<[u8; RX_COMPLETION]>());
    assert!(r.length < 1 << 14);
    assert!(r.index <= usize::from(u16::MAX));
    if kani::any() {
        // Пример: устройство может объявить кадр длиннее буфера.
        kani::cover!(r.length > BUFFER);
    }
}

#[kani::proof]
fn tx_completion_bounds() {
    let (id, kind, _) = dqo::tx_completion(kani::any::<[u8; TX_COMPLETION]>());
    assert!(id < 1 << 11 && kind < 8);
}
