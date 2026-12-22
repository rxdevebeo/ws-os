//! Сумма целостности — часть формата диска: значения не меняются.

use wsos_store::{hash, hash_pages};

/// Та же сумма, записанная прямо по определению: слова по 8 байт, хвост
/// дополнен нулями.
fn plain(seed: u64, data: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325 ^ seed ^ data.len() as u64;
    for chunk in data.chunks(8) {
        let mut w = [0; 8];
        w[..chunk.len()].copy_from_slice(chunk);
        h = (h ^ u64::from_le_bytes(w)).wrapping_mul(0x0000_0100_0000_01b3);
        h ^= h >> 29;
    }
    h = (h ^ (h >> 33)).wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^ (h >> 33)
}

const KNOWN: [(usize, u64); 5] = [
    (0, 0xf021_cebb_6aa9_85f7),
    (1, 0x08fc_4890_b09b_e3bf),
    (8, 0xbea4_a1af_ce66_0e50),
    (13, 0x1f89_bda2_a335_a7cd),
    (4096, 0xd878_ab66_ddeb_2f2f),
];

#[test]
fn values_are_those_on_disks() {
    // Те же значения давала и первая реализация: по ним проверяются диски.
    let data: Vec<u8> = (0..4096u32).map(|i| (i * 7 + (i >> 8)) as u8).collect();
    for (len, want) in KNOWN {
        assert_eq!(hash(5, &data[..len]), want, "{len}");
    }
}

#[test]
fn every_length_and_split() {
    let data: Vec<u8> = (0..20_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    for len in (0..200).chain([4095, 4096, 4097, 8192, 12_289, 20_000]) {
        let data = &data[..len];
        let want = plain(len as u64, data);
        assert_eq!(hash(len as u64, data), want, "{len}");
        for page in [8, 4096] {
            assert_eq!(
                hash_pages(len as u64, len, data.chunks(page)),
                want,
                "{len} по {page}"
            );
        }
    }
}
