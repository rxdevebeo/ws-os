//! AES-256-GCM (NIST SP 800-38D) для блоков диска: 96-битное число, метка 16
//! байт, данные и каждая их часть кратны 128 байтам, дополнительные — 16.

use crate::Cpu;
use crate::hard::{Regs, Rounds};
use crate::soft;
use alloc::boxed::Box;
use zeroize::Zeroize;

/// Больше за раз не шифруется: счётчик блоков 32-битный.
pub const MAX: usize = 1 << 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wrong;

#[expect(clippy::large_enum_variant, reason = "the large one is the usual one")]
enum Aes {
    Hard(Rounds),
    Soft(Box<aes::Aes256>),
}

/// Ключ, готовый к работе.
pub struct Key {
    aes: Aes,
    /// Степени ключа GHASH: [H⁸ … H], в виде POLYVAL.
    powers: [[u8; 16]; 8],
}

impl Drop for Key {
    fn drop(&mut self) {
        // Программный AES остаётся без затирания: такой процессор — только в
        // тестах.
        if let Aes::Hard(k) = &mut self.aes {
            k.zeroize();
        }
        self.powers.zeroize();
    }
}

impl Key {
    pub fn new(cpu: Cpu, key: &[u8; 32]) -> Key {
        let mut h = [0; 16];
        let aes = cpu.with(|regs| match regs {
            Some(r) => {
                let k = r.expand(key);
                r.block(&k, &mut h);
                Aes::Hard(k)
            }
            None => {
                let k = soft::cipher(key);
                soft::block(&k, &mut h);
                Aes::Soft(Box::new(k))
            }
        });
        // Умножение на x: GHASH считается как POLYVAL (RFC 8452, прил. A).
        let v = u128::from_be_bytes(h);
        let carry = 0u128.wrapping_sub(v >> 127) & (0xc2 << 120 | 1);
        let h = v << 1 ^ carry;
        let mut powers = [[0; 16]; 8];
        let mut p = h;
        for out in powers.iter_mut().rev() {
            *out = p.to_le_bytes();
            p = soft::mul(p, h);
        }
        Key { aes, powers }
    }

    fn tag(
        &self,
        regs: Option<&Regs>,
        nonce: &[u8; 16],
        aad: &[u8],
        data: &[&mut [u8]],
    ) -> [u8; 16] {
        let mut sizes = [0; 16];
        sizes[..8].copy_from_slice(&(aad.len() as u64 * 8).to_be_bytes());
        sizes[8..].copy_from_slice(&(total(data) as u64 * 8).to_be_bytes());
        let mut acc = [0; 16];
        let parts = data.iter().map(|p| &**p);
        for part in [aad].into_iter().chain(parts).chain([&sizes[..]]) {
            match regs {
                Some(r) => r.ghash(&self.powers, &mut acc, part),
                None => soft::ghash(u128::from_le_bytes(self.powers[7]), &mut acc, part),
            }
        }
        acc.reverse();
        let mut pad = *nonce;
        match (&self.aes, regs) {
            (Aes::Hard(k), Some(r)) => r.block(k, &mut pad),
            (Aes::Soft(k), _) => soft::block(k, &mut pad),
            (Aes::Hard(_), None) => unreachable!("the processor lost AES"),
        }
        acc.iter_mut().zip(pad).for_each(|(a, p)| *a ^= p);
        acc
    }

    fn ctr(&self, regs: Option<&Regs>, nonce: &[u8; 16], data: &mut [&mut [u8]]) {
        let (mut first, mut n) = (*nonce, 2u32);
        for part in data {
            first[12..].copy_from_slice(&n.to_be_bytes());
            n += (part.len() / 16) as u32;
            match (&self.aes, regs) {
                (Aes::Hard(k), Some(r)) => r.ctr(k, part, &first),
                (Aes::Soft(k), _) => soft::ctr(k, part, &first),
                (Aes::Hard(_), None) => unreachable!("the processor lost AES"),
            }
        }
    }

    /// Шифрует на месте; `data` — части одного сообщения. Число `nonce` под одним
    /// ключом — один раз.
    pub fn seal(
        &self,
        cpu: Cpu,
        nonce: &[u8; 12],
        aad: &[u8],
        data: &mut [&mut [u8]],
    ) -> [u8; 16] {
        check(aad, data);
        cpu.with(|regs| {
            let n = initial(nonce);
            self.ctr(regs, &n, data);
            self.tag(regs, &n, aad, data)
        })
    }

    /// Расшифровывает на месте; метка не сошлась — данные не тронуты.
    pub fn open(
        &self,
        cpu: Cpu,
        nonce: &[u8; 12],
        aad: &[u8],
        data: &mut [&mut [u8]],
        tag: &[u8; 16],
    ) -> Result<(), Wrong> {
        check(aad, data);
        cpu.with(|regs| {
            let n = initial(nonce);
            let want = self.tag(regs, &n, aad, data);
            // Время сравнения не зависит от места расхождения.
            if want.iter().zip(tag).fold(0, |d, (a, b)| d | (a ^ b)) != 0 {
                return Err(Wrong);
            }
            self.ctr(regs, &n, data);
            Ok(())
        })
    }
}

fn total(data: &[&mut [u8]]) -> usize {
    data.iter().map(|p| p.len()).sum()
}

fn check(aad: &[u8], data: &[&mut [u8]]) {
    let whole = data.iter().all(|p| p.len().is_multiple_of(128));
    assert!(aad.len().is_multiple_of(16) && whole && total(data) <= MAX);
}

fn initial(nonce: &[u8; 12]) -> [u8; 16] {
    let mut n = [0; 16];
    n[..12].copy_from_slice(nonce);
    n[15] = 1;
    n
}
