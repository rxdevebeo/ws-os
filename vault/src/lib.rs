//! Хранилище секретов программ: пароли БД, токены API и т. п. — значения,
//! которые программа получает от ядра, а не из образа или манифеста.
//!
//! - Программа объявляет имена в манифесте (`secrets = ["db_password"]`) и
//!   видит только свои: файлы `/run/secrets/ИМЯ` (только чтение) и, по
//!   желанию, переменные окружения (`secret_env`).
//! - Значения — из секретов развёртывания (`program/ПРОГРАММА/ИМЯ`) и с
//!   консоли (`secret set ПРОГРАММА ИМЯ < значение`). Значение с консоли
//!   хранится вместе с отпечатком значения образа, поверх которого оно
//!   задано ([`Entry::base`]): новый образ, поменявший значение сам,
//!   побеждает ([`resolve`]).
//! - Значения с консоли лежат на томе данных в одном файле под
//!   ChaCha20-Poly1305 ([`seal_file`]); ключ — от секрета развёртывания
//!   `vault/key`. Том без образа (снимок, резервная копия) значений не
//!   раскрывает.
//!
//! Защиты от программы, выполняющей чужой код, хранилище не даёт: то, что
//! программа может прочитать, после взлома прочитает и злоумышленник. Его
//! дело — секреты не в образе и не в git, смена без развёртывания, каждой
//! программе — только её секреты, значения не в журнале и не в выводе
//! консоли.

#![no_std]

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;
use sha2::{Digest, Sha256};
/// Буфер с открытым текстом: затирается при освобождении. Затирание —
/// `zeroize`, а не `fill(0)`: обычную запись перед освобождением оптимизатор
/// вправе выбросить (аудит 2026-12-16, M12).
pub use zeroize::{Zeroize, Zeroizing};

pub mod copies;

/// Наибольший размер значения.
pub const MAX_VALUE: usize = 16 * 1024;
/// Наибольшее число значений с консоли.
pub const MAX_ENTRIES: usize = 64;
/// Начало файла на томе: версия формата.
const MAGIC: &[u8; 8] = b"WSOSVLT1";

/// ChaCha20-Poly1305 (RFC 8439, AEAD_CHACHA20_POLY1305).
pub mod aead {
    use alloc::vec::Vec;
    use chacha20::ChaCha20;
    use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
    use poly1305::Poly1305;
    use poly1305::universal_hash::KeyInit;
    use zeroize::Zeroize as _;

    fn mac(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
        let mut otk = [0u8; 32];
        ChaCha20::new(key.into(), nonce.into()).apply_keystream(&mut otk);
        let pad = |n: usize| (16 - n % 16) % 16;
        let mut data = Vec::with_capacity(aad.len() + ct.len() + 48);
        data.extend_from_slice(aad);
        data.resize(data.len() + pad(aad.len()), 0);
        data.extend_from_slice(ct);
        data.resize(data.len() + pad(ct.len()), 0);
        data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
        data.extend_from_slice(&(ct.len() as u64).to_le_bytes());
        let tag = Poly1305::new((&otk).into()).compute_unpadded(&data);
        otk.zeroize();
        tag.into()
    }

    fn xor(key: &[u8; 32], nonce: &[u8; 12], data: &mut [u8]) {
        let mut c = ChaCha20::new(key.into(), nonce.into());
        c.seek(64u32);
        c.apply_keystream(data);
    }

    /// Шифртекст и тег (16 байт в конце).
    pub fn seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let mut out = plaintext.to_vec();
        xor(key, nonce, &mut out);
        let tag = mac(key, nonce, aad, &out);
        out.extend_from_slice(&tag);
        out
    }

    /// Открытый текст; `None` — тег не сходится.
    pub fn open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
        let (ct, tag) = sealed.split_at_checked(sealed.len().checked_sub(16)?)?;
        let want = mac(key, nonce, aad, ct);
        // Сравнение без раннего выхода.
        if want.iter().zip(tag).fold(0u8, |a, (x, y)| a | (x ^ y)) != 0 {
            return None;
        }
        let mut out = ct.to_vec();
        xor(key, nonce, &mut out);
        Some(out)
    }
}

/// Имя программы или секрета: строчные латинские буквы, цифры, `_`, `-`,
/// `.`; не с точки; до 64.
pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('.')
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.')
        })
}

/// Отпечаток значения образа (SHA-256); `None` — значения в образе нет.
pub fn digest(value: Option<&[u8]>) -> Option<[u8; 32]> {
    value.map(|v| Sha256::digest(v).into())
}

/// Значение с консоли.
#[derive(Clone, PartialEq, Eq)]
pub struct Entry {
    pub program: String,
    pub name: String,
    pub value: Vec<u8>,
    /// Отпечаток значения образа, поверх которого задано ([`digest`]).
    pub base: Option<[u8; 32]>,
    /// Когда задано, секунды Unix.
    pub set_unix: u64,
}

/// Значение не попадает в отладочный вывод.
impl core::fmt::Debug for Entry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "Entry({}/{}, {} bytes)",
            self.program,
            self.name,
            self.value.len()
        )
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

/// Действующее значение: с консоли, если образ с тех пор не поменял своё,
/// иначе — образа.
pub fn resolve<'a>(image: Option<&'a [u8]>, console: Option<&'a Entry>) -> Option<&'a [u8]> {
    match console {
        Some(e) if e.base == digest(image) => Some(&e.value),
        _ => image,
    }
}

fn hex(bytes: &[u8], out: &mut String) {
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let d = |c: u8| (c as char).to_digit(16).map(|v| v as u8);
    s.as_bytes()
        .chunks(2)
        .map(|p| Some(d(p[0])? * 16 + d(p[1])?))
        .collect()
}

/// Открытый текст файла: метка `rules_reset` и строка на значение
/// `set ПРОГРАММА ИМЯ ОТПЕЧАТОК|- КОГДА ЗНАЧЕНИЕ_HEX`.
pub fn encode(reset: Option<&str>, entries: &[Entry]) -> Zeroizing<String> {
    // Место — сразу на всё: рост оставил бы копии значений в куче.
    let size = 128
        + reset.map_or(0, str::len)
        + entries
            .iter()
            .map(|e| e.program.len() + e.name.len() + 2 * e.value.len() + 128)
            .sum::<usize>();
    let mut s = Zeroizing::new(String::with_capacity(size));
    s.push_str("# WS-OS vault: secrets of programs set from the console\n");
    if let Some(r) = reset {
        s.push_str("# reset ");
        s.push_str(r);
        s.push('\n');
    }
    for e in entries {
        let _ = write!(s, "set {} {} ", e.program, e.name);
        match e.base {
            Some(b) => hex(&b, &mut s),
            None => s.push('-'),
        }
        let _ = write!(s, " {} ", e.set_unix);
        hex(&e.value, &mut s);
        s.push('\n');
    }
    s
}

/// Разбор открытого текста: значения и метка сброса. Испорченные строки
/// пропускаются.
pub fn decode(text: &str) -> (Vec<Entry>, Option<String>) {
    let reset = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("# reset "))
        .map(|r| r.trim().to_string());
    let mut out: Vec<Entry> = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
        let mut w = line.split(' ');
        let (Some("set"), Some(program), Some(name), Some(base), Some(when), Some(value), None) = (
            w.next(),
            w.next(),
            w.next(),
            w.next(),
            w.next(),
            w.next(),
            w.next(),
        ) else {
            continue;
        };
        let base = match base {
            "-" => None,
            b => match unhex(b).and_then(|b| <[u8; 32]>::try_from(b).ok()) {
                Some(b) => Some(b),
                None => continue,
            },
        };
        let value = unhex(value).map(Zeroizing::new);
        let (Ok(set_unix), Some(mut value)) = (when.parse(), value) else {
            continue;
        };
        if !valid_name(program)
            || !valid_name(name)
            || value.len() > MAX_VALUE
            || out.len() >= MAX_ENTRIES
        {
            continue;
        }
        out.retain(|e| !(e.program == program && e.name == name));
        out.push(Entry {
            program: program.to_string(),
            name: name.to_string(),
            value: core::mem::take(&mut *value),
            base,
            set_unix,
        });
    }
    (out, reset)
}

/// Ключ файла от секрета развёртывания `vault/key`.
pub fn file_key(master: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"wsos-vault-file-key");
    h.update(master);
    h.finalize().into()
}

/// Файл на томе: метка формата, nonce (12 случайных байт на каждую запись)
/// и шифртекст с тегом. Метка формата — дополнительные данные AEAD.
pub fn seal_file(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(plaintext.len() + 36);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&aead::seal(key, nonce, MAGIC, plaintext));
    out
}

/// Открывает файл тома; ошибка — другой ключ, повреждение или не тот формат.
pub fn open_file(key: &[u8; 32], data: &[u8]) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let rest = data
        .strip_prefix(MAGIC.as_slice())
        .ok_or("not a vault file")?;
    let (nonce, sealed) = rest
        .split_first_chunk::<12>()
        .ok_or("vault file is truncated")?;
    aead::open(key, nonce, MAGIC, sealed)
        .map(Zeroizing::new)
        .ok_or("vault file does not open: another vault/key or damage")
}

/// Открытый ключ по зерну закрытого.
pub fn ed25519_public(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

/// Подпись `message` ключом с зерном `seed`.
pub fn ed25519_sign(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    use ed25519_dalek::Signer;
    ed25519_dalek::SigningKey::from_bytes(seed)
        .sign(message)
        .to_bytes()
}

/// Подпись Ed25519 (RFC 8032, строгая проверка: без малых подгрупп и
/// неканонических `S`). Для выпусков (`kernel/src/release.rs`) и входа SSH.
pub fn ed25519_verify(key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(key) else {
        return false;
    };
    key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(signature))
        .is_ok()
}
