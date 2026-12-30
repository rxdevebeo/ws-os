//! То же без инструкций процессора: медленно, зато диск откроется на любой
//! машине. Время не зависит от ключа и данных.

use aes::Aes256;
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};

pub fn cipher(key: &[u8; 32]) -> Aes256 {
    Aes256::new(&Array::from(*key))
}

pub fn block(k: &Aes256, block: &mut [u8; 16]) {
    let mut b = Array::from(*block);
    k.encrypt_block(&mut b);
    *block = b.into();
}

pub fn ctr(k: &Aes256, data: &mut [u8], counter: &[u8; 16]) {
    let mut n = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]]);
    for part in data.chunks_mut(128) {
        let mut pad = [Array::from(*counter); 8];
        for p in &mut pad {
            p[12..].copy_from_slice(&n.to_be_bytes());
            n = n.wrapping_add(1);
        }
        k.encrypt_blocks(&mut pad);
        for (d, p) in part.iter_mut().zip(pad.iter().flatten()) {
            *d ^= p;
        }
    }
}

/// Младшая половина произведения без переносов: биты через три, чтобы
/// переносы обычного умножения не доставали до соседей.
fn low(x: u64, y: u64) -> u64 {
    const M: [u64; 4] = [
        0x1111_1111_1111_1111,
        0x2222_2222_2222_2222,
        0x4444_4444_4444_4444,
        0x8888_8888_8888_8888,
    ];
    let mut z = 0;
    for (i, m) in M.iter().enumerate() {
        let mut part = 0;
        for (j, n) in M.iter().enumerate() {
            part ^= (x & n).wrapping_mul(y & M[(4 + i - j) % 4]);
        }
        z ^= part & m;
    }
    z
}

fn wide(x: u64, y: u64) -> u128 {
    let high = low(x.reverse_bits(), y.reverse_bits()).reverse_bits() >> 1;
    u128::from(high) << 64 | u128::from(low(x, y))
}

/// Произведение POLYVAL: `a · b · x⁻¹²⁸`.
pub fn mul(a: u128, b: u128) -> u128 {
    const POLY: u64 = 0xc200_0000_0000_0000;
    let (a0, a1, b0, b1) = (a as u64, (a >> 64) as u64, b as u64, (b >> 64) as u64);
    let mid = wide(a0, b1) ^ wide(a1, b0);
    let mut lo = wide(a0, b0) ^ mid << 64;
    let hi = wide(a1, b1) ^ mid >> 64;
    lo = lo.rotate_left(64) ^ wide(lo as u64, POLY);
    lo = lo.rotate_left(64) ^ wide(lo as u64, POLY);
    hi ^ lo
}

pub fn ghash(h: u128, acc: &mut [u8; 16], data: &[u8]) {
    let mut a = u128::from_le_bytes(*acc);
    for b in data.as_chunks::<16>().0 {
        a = mul(a ^ u128::from_be_bytes(*b), h);
    }
    *acc = a.to_le_bytes();
}
