//! AES-256-GCM против OpenSSL 3 (значения получены им) и двух реализаций друг
//! против друга.

use sha2::{Digest, Sha256};
use wsos_cipher::Cpu;
use wsos_cipher::gcm::Key;

/// Обе реализации; без инструкций процессора — одна.
fn cpus() -> Vec<Cpu> {
    // SAFETY: в процессе xmm при вызове функции ничьи.
    let fast = unsafe { Cpu::detect(|| {}) };
    if !fast.is_fast() {
        eprintln!("no AES instructions here: only the portable code is tested");
    }
    [Cpu::SOFT, fast].into_iter().filter(|c| !c.is_fast() || fast.is_fast()).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn matches_openssl() {
    let key: [u8; 32] = std::array::from_fn(|i| i as u8);
    let nonce: [u8; 12] = std::array::from_fn(|i| i as u8 * 17);
    let aad: [u8; 32] = std::array::from_fn(|i| 255 - i as u8);
    let known = [
        (0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "afedcb9169a5c43c7ee710be604ec2f9"),
        (128, "ce1ae607c1233cf5f21148e8b75ccecf64e0b6a8572baaf0bd6f7c0649e8cf36", "a15d95374daea90b492212e869691a4a"),
        (4096, "fe458ecfdcb03327f795b0beb37b5265764f67f8f339de3a51ca0ed51fb03331", "5fcecdee39bcb656b8679a1e95b973d3"),
        (65536, "06db55eaa04de7b8a58109d52ace17eef30154a1aee7d98b0340d254208c4db5", "1b0958a0b7d5d83f3e63536f1142db46"),
    ];
    for cpu in cpus() {
        let k = Key::new(cpu, &key);
        for (len, sum, tag) in known {
            let plain: Vec<u8> = (0..len).map(|i: usize| (i * 31 + (i >> 8)) as u8).collect();
            let mut data = plain.clone();
            let t = k.seal(cpu, &nonce, &aad, &mut [&mut data]);
            assert_eq!((hex(&Sha256::digest(&data)), hex(&t)), (sum.into(), tag.into()), "{len} fast {}", cpu.is_fast());
            assert!(k.open(cpu, &nonce, &aad, &mut [&mut data], &t).is_ok());
            assert_eq!(data, plain);
        }
    }
}

#[test]
fn both_ways_agree_and_every_change_is_seen() {
    let cpus = cpus();
    let mut x = 1u64;
    let mut byte = || {
        x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (x >> 56) as u8
    };
    for round in 0..200 {
        let key: [u8; 32] = std::array::from_fn(|_| byte());
        let nonce: [u8; 12] = std::array::from_fn(|_| byte());
        let aad: Vec<u8> = (0..round % 4 * 16).map(|_| byte()).collect();
        let plain: Vec<u8> = (0..round % 7 * 128).map(|_| byte()).collect();
        let sealed = cpus.iter().map(|&cpu| {
            let mut d = plain.clone();
            let t = Key::new(cpu, &key).seal(cpu, &nonce, &aad, &mut [&mut d]);
            (d, t)
        });
        // То же сообщение частями.
        let parts = cpus.iter().map(|&cpu| {
            let mut d = plain.clone();
            let mut parts: Vec<&mut [u8]> = d.chunks_mut(128 * (1 + round % 3)).collect();
            let t = Key::new(cpu, &key).seal(cpu, &nonce, &aad, &mut parts);
            (d, t)
        });
        let sealed = sealed.chain(parts);
        let sealed: Vec<_> = sealed.collect();
        assert!(sealed.windows(2).all(|w| w[0] == w[1]));
        let (data, tag) = &sealed[0];
        for &cpu in &cpus {
            let k = Key::new(cpu, &key);
            let bit = 1 << (byte() % 8);
            let refused = |n: &[u8; 12], a: &[u8], d: &[u8], t: &[u8; 16]| {
                let mut copy = d.to_vec();
                assert!(k.open(cpu, n, a, &mut [&mut copy], t).is_err());
                assert_eq!(copy, d, "a refused block stays as it was");
            };
            let (mut n, mut a, mut d, mut t) = (nonce, aad.clone(), data.clone(), *tag);
            n[usize::from(byte()) % 12] ^= bit;
            refused(&n, &aad, data, tag);
            t[usize::from(byte()) % 16] ^= bit;
            refused(&nonce, &aad, data, &t);
            if !a.is_empty() {
                let i = usize::from(byte()) % a.len();
                a[i] ^= bit;
                refused(&nonce, &a, data, tag);
            }
            if !d.is_empty() {
                let i = usize::from(byte()) * 256 % d.len();
                d[i] ^= bit;
                refused(&nonce, &aad, &d, tag);
            }
        }
    }
}

/// Цена блока: `cargo test --release -p wsos-cipher --test gcm -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement"]
fn price() {
    for cpu in cpus() {
        let k = Key::new(cpu, &[7; 32]);
        let mut d = vec![0u8; 4096];
        let mut all: Vec<u128> = (0..2000)
            .map(|i| {
                let t = std::time::Instant::now();
                for j in 0..16u8 {
                    let mut n = [j; 12];
                    n[0] = i as u8;
                    std::hint::black_box(k.seal(cpu, &n, &[0; 32], &mut [&mut d]));
                }
                t.elapsed().as_nanos() / 16
            })
            .collect();
        all.sort_unstable();
        eprintln!("fast {}: 4 KiB in {} ns (median), {} ns (5 %)", cpu.is_fast(), all[1000], all[100]);
    }
}
