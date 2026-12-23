//! Файл ключа хранилища на томе (`.wsos/vault-key`): копии
//! ключа, запечатанные в TPM под состояние загрузки, и он же под запасным
//! ключом владельца. Открытого ключа в файле нет.
//!
//! Файл не подписан: подпись служебных файлов — от этого самого ключа.
//! Подменить копию может тот, кто пишет диск тома и работал на этой машине,
//! но узнать из неё прежний ключ он не может.

use crate::{Zeroizing, aead};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use sha2::{Digest, Sha256};

const MAGIC: &[u8; 8] = b"WSOSKEY1";
/// Копий бывает три; место — на время смены.
const MAX_COPIES: usize = 16;
const MAX_BLOB: usize = 1024;
/// К чему относится запасная запись: в другом месте её не открыть.
const SPARE: &[u8] = b"wsos-vault-spare";
const SPARE_LEN: usize = 12 + 32 + 16;

/// Ключ под одно состояние загрузки.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Copy {
    /// Политика TPM: отпечаток значений PCR.
    pub policy: [u8; 32],
    pub blob: Vec<u8>,
}

#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct KeyFile {
    pub copies: Vec<Copy>,
    /// Ключ хранилища под запасным ключом; `None` — его ещё не забрали.
    pub spare: Option<[u8; SPARE_LEN]>,
}

impl KeyFile {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.push(self.copies.len() as u8);
        for c in &self.copies {
            out.extend(c.policy);
            out.extend((c.blob.len() as u16).to_be_bytes());
            out.extend(&c.blob);
        }
        out.push(u8::from(self.spare.is_some()));
        out.extend(self.spare.iter().flatten());
        let sum = Sha256::digest(&out);
        out.extend(sum);
        out
    }

    /// `None` — файл испорчен.
    pub fn decode(data: &[u8]) -> Option<KeyFile> {
        let (body, sum) = data.split_last_chunk::<32>()?;
        if Sha256::digest(body)[..] != sum[..] {
            return None;
        }
        let mut rest = body.strip_prefix(MAGIC)?;
        let mut take = |n: usize| {
            let (now, later) = rest.split_at_checked(n)?;
            rest = later;
            Some(now)
        };
        let count = usize::from(take(1)?[0]);
        if count > MAX_COPIES {
            return None;
        }
        let mut file = KeyFile::default();
        for _ in 0..count {
            let policy = take(32)?.try_into().ok()?;
            let len = u16::from_be_bytes(take(2)?.try_into().ok()?).into();
            if len > MAX_BLOB {
                return None;
            }
            let blob = take(len)?.to_vec();
            file.copies.push(Copy { policy, blob });
        }
        file.spare = match take(1)?[0] {
            0 => None,
            1 => Some(take(SPARE_LEN)?.try_into().ok()?),
            _ => return None,
        };
        rest.is_empty().then_some(file)
    }

    pub fn copy(&self, policy: &[u8; 32]) -> Option<&Copy> {
        self.copies.iter().find(|c| c.policy == *policy)
    }

    /// Каких копий из `wanted` нет.
    pub fn missing(&self, wanted: &[[u8; 32]]) -> Vec<[u8; 32]> {
        let mut out = Vec::new();
        for p in wanted {
            if self.copy(p).is_none() && !out.contains(p) {
                out.push(*p);
            }
        }
        out
    }

    /// Дописывает копии `new`. Без диска выпусков лишние не стираются, и каждая
    /// смена образа добавляет одну: сверх [`MAX_COPIES`] файл не прочитать,
    /// поэтому уходят самые старые не из `wanted`.
    pub fn add(&mut self, new: Vec<Copy>, wanted: &[[u8; 32]]) {
        self.copies.extend(new);
        while self.copies.len() > MAX_COPIES
            && let Some(old) = self.copies.iter().position(|c| !wanted.contains(&c.policy))
        {
            self.copies.remove(old);
        }
    }

    /// Забывает копии из `wanted`: их мог запечатать другой TPM. Политика у
    /// машин с одним образом общая, и по ней чужую копию не отличить.
    pub fn forget(&mut self, wanted: &[[u8; 32]]) {
        self.copies.retain(|c| !wanted.contains(&c.policy));
    }

    /// Стирает копии не из `wanted`; возвращает, сколько стёрто.
    pub fn keep(&mut self, wanted: &[[u8; 32]]) -> usize {
        let before = self.copies.len();
        self.copies.retain(|c| wanted.contains(&c.policy));
        before - self.copies.len()
    }

    /// Прячет ключ хранилища под запасной.
    pub fn set_spare(&mut self, spare: &[u8; 32], nonce: &[u8; 12], master: &[u8; 32]) {
        let mut out = [0; SPARE_LEN];
        out[..12].copy_from_slice(nonce);
        out[12..].copy_from_slice(&aead::seal(spare, nonce, SPARE, master));
        self.spare = Some(out);
    }

    /// Ключ хранилища по запасному; `None` — ключ не тот.
    pub fn open_spare(&self, spare: &[u8; 32]) -> Option<Zeroizing<[u8; 32]>> {
        let (nonce, sealed) = self.spare.as_ref()?.split_first_chunk::<12>()?;
        let master = Zeroizing::new(aead::open(spare, nonce, SPARE, sealed)?);
        Some(Zeroizing::new(master.as_slice().try_into().ok()?))
    }
}

/// Запасной ключ для человека: восемь групп по восемь шестнадцатеричных цифр.
pub fn spare_text(key: &[u8; 32]) -> Zeroizing<String> {
    // Место сразу: рост строки оставил бы копию ключа в куче.
    let mut out = Zeroizing::new(String::with_capacity(80));
    for (i, group) in key.chunks(4).enumerate() {
        if i > 0 {
            out.push('-');
        }
        for b in group {
            let _ = write!(out, "{b:02x}");
        }
    }
    out
}

/// Разбор [`spare_text`]: регистр, пробелы и дефисы не важны.
pub fn parse_spare(text: &str) -> Option<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0; 32]);
    let mut n = 0;
    for c in text.chars().filter(|c| !c.is_whitespace() && *c != '-') {
        let digit = c.to_digit(16)? as u8;
        let byte = out.get_mut(n / 2)?;
        *byte = *byte << 4 | digit;
        n += 1;
    }
    (n == 64).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn sample() -> KeyFile {
        let copy = |n: u8| Copy {
            policy: [n; 32],
            blob: vec![n; 100 + usize::from(n)],
        };
        let mut file = KeyFile {
            copies: vec![copy(1), copy(2), copy(3)],
            spare: None,
        };
        file.set_spare(&[7; 32], &[8; 12], &[9; 32]);
        file
    }

    #[test]
    fn round_trip_and_damage() {
        for file in [KeyFile::default(), sample()] {
            let data = file.encode();
            assert_eq!(KeyFile::decode(&data), Some(file));
            for i in 0..data.len() {
                let mut bad = data.clone();
                bad[i] ^= 1;
                assert_eq!(KeyFile::decode(&bad), None, "{i}");
                assert_eq!(KeyFile::decode(&data[..i]), None, "{i}");
            }
        }
        // Верная сумма под неверными длинами.
        for body in [
            &b"WSOSKEY1\x11"[..],
            b"WSOSKEY1\x01",
            b"WSOSKEY1\0\x02",
            b"WSOSKEY1\0\0x",
        ] {
            let mut data = body.to_vec();
            data.extend(Sha256::digest(body));
            assert_eq!(KeyFile::decode(&data), None);
        }
    }

    #[test]
    fn copies_by_policy() {
        let mut file = sample();
        assert_eq!(
            file.missing(&[[1; 32], [4; 32], [4; 32], [3; 32]]),
            [[4; 32]]
        );
        assert_eq!(file.keep(&[[1; 32], [4; 32]]), 2);
        assert_eq!(file.copies.len(), 1);
        assert!(file.copy(&[1; 32]).is_some() && file.copy(&[2; 32]).is_none());
        assert_eq!(file.keep(&[[1; 32]]), 0);
    }

    #[test]
    fn forgotten_copies_are_missing_again() {
        let mut file = sample();
        file.forget(&[[1; 32], [4; 32]]);
        assert_eq!(file.missing(&[[1; 32], [2; 32]]), [[1; 32]]);
        assert_eq!(file.copies.len(), 2);
        assert!(file.open_spare(&[7; 32]).is_some());
    }

    /// Смена образа за сменой без диска выпусков: файл читается всегда.
    #[test]
    fn copies_never_outgrow_the_file() {
        let mut file = sample();
        for n in 4..100 {
            let new = Copy {
                policy: [n; 32],
                blob: vec![n; 100],
            };
            file.add(vec![new], &[[1; 32], [n; 32]]);
            assert_eq!(KeyFile::decode(&file.encode()).as_ref(), Some(&file), "{n}");
            assert!(file.copy(&[1; 32]).is_some() && file.copy(&[n; 32]).is_some());
        }
        assert_eq!(file.copies.len(), MAX_COPIES);
        assert!(file.copy(&[98; 32]).is_some() && file.copy(&[50; 32]).is_none());
    }

    #[test]
    fn spare_opens_only_with_its_key() {
        let file = sample();
        assert_eq!(file.open_spare(&[7; 32]).map(|k| *k), Some([9; 32]));
        assert!(file.open_spare(&[6; 32]).is_none());
        assert!(KeyFile::default().open_spare(&[7; 32]).is_none());
        // Ключа в файле открыто нет.
        assert!(!file.encode().windows(8).any(|w| w == [9; 8]));
    }

    #[test]
    fn spare_as_text() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8 * 7);
        let text = spare_text(&key);
        assert_eq!(text.len(), 71);
        assert!(text.starts_with("00070e15-1c232a31-"));
        assert_eq!(parse_spare(&text).map(|k| *k), Some(key));
        let loose = alloc::format!("  {} \n", text.to_uppercase().replace('-', " "));
        assert_eq!(parse_spare(&loose).map(|k| *k), Some(key));
        for bad in ["", "00", &text[1..], &alloc::format!("{}0", *text), "zz"] {
            assert!(parse_spare(bad).is_none(), "{bad}");
        }
    }
}
