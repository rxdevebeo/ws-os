//! Опознание базы выпуска — файл `/etc/wsos-base` в её дереве. Пишет его
//! `tools/base-id.sh`, показывают `version` и `status --json`:
//!
//! ```text
//! bun 1.4.5 r1
//! profiles 1
//! ```
//!
//! Строка среды — имя, версия и ревизия сборки базы; `profiles` — набор
//! вызовов, на который база рассчитана (`contracts::PROFILES`): `wsos deploy`
//! переносит его в раздел `needs`.

use alloc::vec::Vec;

/// Путь файла в базе.
pub const FILE: &str = "/etc/wsos-base";
/// Больше ядро не читает: файл приходит с выпуском.
pub const MAX: usize = 1024;

/// Среда выполнения базы.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Runtime<'a> {
    pub name: &'a str,
    pub version: &'a str,
    pub revision: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Base<'a> {
    pub runtimes: Vec<Runtime<'a>>,
    /// Номер соглашения `profiles`; `None` — база его не назвала.
    pub profiles: Option<u32>,
}

/// Разбор файла. Непонятные строки пропускаются: это справка, а не право.
pub fn parse(text: &[u8]) -> Base<'_> {
    let mut base = Base::default();
    let plain = |w: &str| {
        !w.is_empty() && w.len() <= 40 && w.bytes().all(|b| b.is_ascii_alphanumeric() || b".+-".contains(&b))
    };
    for line in core::str::from_utf8(text).unwrap_or_default().lines() {
        let words: Vec<&str> = line.split(' ').collect();
        match words[..] {
            ["profiles", number] => base.profiles = number.parse().ok(),
            [name, version, revision] if plain(name) && plain(version) => {
                if let Some(revision) = revision.strip_prefix('r').and_then(|r| r.parse().ok()) {
                    base.runtimes.push(Runtime { name, version, revision });
                }
            }
            _ => {}
        }
    }
    base
}
