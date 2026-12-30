//! Шифр дисков `/data`, `/db` и `/files`.
//!
//! - Данные — AES-256-GCM ([`gcm`]): инструкции процессора ([`hard`]) или
//!   обычный код ([`soft`]), итог один.
//! - У диска свой случайный ключ. В суперблоке он лежит закрытым ключом машины
//!   ([`wrap`]).
//! - Одноразовое число — счётчик записей; ключ, под которым он идёт, выводится из
//!   ключа диска и случайной эпохи. Эпоха новая при каждом монтировании: после
//!   сбоя или возврата диска из снимка счётчик начинается под другим ключом.
//! - Место блока входит в метку: переставленный блок не откроется.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod gcm;
mod hard;
mod soft;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::RefCell;
use gcm::Key;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use wsos_store::{At, Block, Guard, Seal};
use zeroize::Zeroizing;

/// Вид печати в суперблоке.
pub const ID: u8 = 1;
/// Место под закрытый ключ диска; в суперблоке их четыре, занято первое.
pub const WRAP: usize = 256;
const WRAPPED: usize = 12 + 128 + 16;
/// Записей под одним ключом эпохи; потом — новая эпоха.
const EPOCH_WRITES: u64 = 1 << 32;
/// Сколько прежних эпох держать готовыми к чтению.
const KEPT: usize = 32;

pub type Secret = Zeroizing<[u8; 32]>;

/// Как занять регистры xmm. Программа могла оставить в них своё: ядро
/// сохраняет это в `enter`.
#[derive(Clone, Copy)]
pub struct Cpu {
    enter: Option<fn()>,
}

impl Cpu {
    /// Без инструкций процессора.
    pub const SOFT: Cpu = Cpu { enter: None };

    /// Инструкции, если они есть.
    ///
    /// # Safety
    /// После `enter` и до следующего ожидания или входа в программу значения
    /// xmm этого процессора никому не нужны.
    pub unsafe fn detect(enter: fn()) -> Cpu {
        Cpu { enter: hard::available().then_some(enter) }
    }

    pub fn is_fast(&self) -> bool {
        self.enter.is_some()
    }

    fn with<R>(self, f: impl FnOnce(Option<&hard::Regs>) -> R) -> R {
        let Some(enter) = self.enter else { return f(None) };
        enter();
        // SAFETY: инструкции есть (`detect`), регистры свободны (`enter`).
        let regs = unsafe { hard::Regs::claim() };
        f(Some(&regs))
    }
}

fn derive(key: &[u8; 32], parts: &[&[u8]]) -> Secret {
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(key) else {
        unreachable!("HMAC takes a key of any length")
    };
    parts.iter().for_each(|p| mac.update(p));
    Zeroizing::new(mac.finalize().into_bytes().into())
}

/// Ключ, которым закрыты ключи дисков: не сам ключ машины и у каждого
/// назначения диска свой.
fn outer(cpu: Cpu, machine: &[u8; 32], role: u8) -> Key {
    Key::new(cpu, &derive(machine, &[b"wsos-disk-wrap", &[role]]))
}

/// Закрывает ключ диска ключом машины; `nonce` — случайное.
pub fn wrap(cpu: Cpu, machine: &[u8; 32], role: u8, disk: &Secret, nonce: [u8; 12]) -> Vec<u8> {
    let mut body = Zeroizing::new([0u8; 128]);
    body[..32].copy_from_slice(&disk[..]);
    let tag = outer(cpu, machine, role).seal(cpu, &nonce, &[], &mut [&mut body[..]]);
    let mut out = Vec::with_capacity(WRAP);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body[..]);
    out.extend_from_slice(&tag);
    out
}

/// `None` — закрыт другим ключом или испорчен.
pub fn unwrap(cpu: Cpu, machine: &[u8; 32], role: u8, wrapped: &[u8]) -> Option<Secret> {
    let (nonce, rest) = wrapped.get(..WRAPPED)?.split_first_chunk::<12>()?;
    let (body, tag) = rest.split_last_chunk::<16>()?;
    let mut open = Zeroizing::new([0u8; 128]);
    open.copy_from_slice(body);
    outer(cpu, machine, role).open(cpu, nonce, &[], &mut [&mut open[..]], tag).ok()?;
    let mut key = Secret::default();
    key.copy_from_slice(&open[..32]);
    Some(key)
}

/// Случайные числа ядра.
#[derive(Clone, Copy)]
pub struct Random {
    pub fill: fn(&mut [u8]) -> Result<(), ()>,
    /// Меняется, когда машину продолжили из снимка памяти: её двойник
    /// продолжил бы тот же счётчик.
    pub copy_of: fn() -> u64,
}

struct Epoch {
    id: u64,
    key: Box<Key>,
}

/// Печать блоков одного диска.
pub struct Cipher {
    cpu: Cpu,
    random: Random,
    disk: Secret,
    stamp: Secret,
    keys: Vec<u8>,
    now: Epoch,
    count: u64,
    copy_of: u64,
    /// Прежние эпохи, последняя прочитанная — в конце.
    before: RefCell<Vec<Epoch>>,
}

impl Cipher {
    /// `keys` — места обёрток из суперблока, как они лежат. `None` — нет случайных
    /// чисел.
    pub fn new(cpu: Cpu, random: Random, disk: Secret, keys: &[u8]) -> Option<Cipher> {
        let mut id = [0; 8];
        (random.fill)(&mut id).ok()?;
        let now = Epoch::new(cpu, &disk, u64::from_le_bytes(id));
        Some(Cipher {
            cpu,
            random,
            stamp: derive(&disk, &[b"wsos-disk-super"]),
            keys: keys.to_vec(),
            now,
            count: 0,
            copy_of: (random.copy_of)(),
            before: RefCell::new(Vec::new()),
            disk,
        })
    }

    /// Новая эпоха. Случайных чисел может не найтись: прежняя эпоха, счётчик и
    /// метка копии в основе не дадут повторить пару «ключ, число».
    fn renew(&mut self, copy_of: u64) {
        let mut fresh = [0; 32];
        let _ = (self.random.fill)(&mut fresh);
        let parts = [self.now.id, self.count, copy_of].map(u64::to_le_bytes);
        let [id, count, copy] = &parts;
        let new = derive(&self.disk, &[b"wsos-disk-renew", &fresh, id, count, copy]);
        let mut id = [0; 8];
        id.copy_from_slice(&new[..8]);
        let new = Epoch::new(self.cpu, &self.disk, u64::from_le_bytes(id));
        let old = core::mem::replace(&mut self.now, new);
        keep(self.before.get_mut(), old);
        (self.count, self.copy_of) = (0, copy_of);
    }
}

impl Epoch {
    fn new(cpu: Cpu, disk: &[u8; 32], id: u64) -> Epoch {
        let key = derive(disk, &[b"wsos-disk-epoch", &id.to_le_bytes()]);
        Epoch { id, key: Box::new(Key::new(cpu, &key)) }
    }
}

fn keep(all: &mut Vec<Epoch>, e: Epoch) {
    if all.len() >= KEPT {
        all.remove(0);
    }
    all.push(e);
}

fn place(at: &At) -> [u8; 32] {
    let mut a = [0; 32];
    a[..8].copy_from_slice(&at.block.to_le_bytes());
    a[8..16].copy_from_slice(&at.birth.to_le_bytes());
    a[16..20].copy_from_slice(&at.file.to_le_bytes());
    a[20..24].copy_from_slice(&at.page.to_le_bytes());
    a[24] = at.level;
    a
}

fn number(count: u64) -> [u8; 12] {
    let mut n = [0; 12];
    n[..8].copy_from_slice(&count.to_le_bytes());
    n
}

impl Guard for Cipher {
    fn id(&self) -> u8 {
        ID
    }

    fn wide(&self) -> bool {
        true
    }

    fn seal(&mut self, at: &At, data: &mut Block) -> Seal {
        self.seal_parts(at, &mut [data])
    }

    fn open(&self, at: &At, seal: &Seal, data: &mut Block) -> bool {
        self.open_parts(at, seal, &mut [data])
    }

    fn keys(&self) -> &[u8] {
        &self.keys
    }

    fn stamp(&self, superblock: &Block) -> [u8; 16] {
        let mut out = [0; 16];
        out.copy_from_slice(&derive(&self.stamp, &[superblock])[..16]);
        out
    }
}

impl Cipher {
    /// Печать без шифра: 64 бита. Подбирать их можно только перезагрузками.
    pub fn mac(&self, at: &At, data: &[u8]) -> u64 {
        let all = derive(&self.stamp, &[b"wsos-disk-mac", &place(at), data]);
        let mut w = [0; 8];
        w.copy_from_slice(&all[..8]);
        u64::from_le_bytes(w)
    }

    /// Шифрует одно сообщение из частей, кратных 128 байтам.
    pub fn seal_parts(&mut self, at: &At, data: &mut [&mut [u8]]) -> Seal {
        let copy_of = (self.random.copy_of)();
        if copy_of != self.copy_of || self.count >= EPOCH_WRITES {
            self.renew(copy_of);
        }
        let count = self.count;
        self.count += 1;
        let tag = self.now.key.seal(self.cpu, &number(count), &place(at), data);
        let mut s = [0; 32];
        s[..16].copy_from_slice(&tag);
        s[16..24].copy_from_slice(&self.now.id.to_le_bytes());
        s[24..].copy_from_slice(&count.to_le_bytes());
        s
    }

    /// Обратно; `false` — печать не сошлась, данные не тронуты.
    pub fn open_parts(&self, at: &At, seal: &Seal, data: &mut [&mut [u8]]) -> bool {
        let part = |i: usize| {
            let mut b = [0; 8];
            b.copy_from_slice(&seal[i..i + 8]);
            u64::from_le_bytes(b)
        };
        let mut tag = [0; 16];
        tag.copy_from_slice(&seal[..16]);
        let (id, nonce, aad) = (part(16), number(part(24)), place(at));
        let mut open = |e: &Epoch| e.key.open(self.cpu, &nonce, &aad, data, &tag).is_ok();
        if self.now.id == id {
            return open(&self.now);
        }
        let mut before = self.before.borrow_mut();
        let known = before.iter().position(|e| e.id == id);
        let e = match known {
            Some(i) => before.remove(i),
            None => Epoch::new(self.cpu, &self.disk, id),
        };
        let ok = open(&e);
        // Эпоха из испорченного указателя не вытесняет настоящие.
        if ok || known.is_some() {
            keep(&mut before, e);
        }
        ok
    }
}
