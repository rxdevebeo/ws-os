//! Что выпуску нужно от системы: раздел `needs` контейнера. `wsos` пишет его
//! при сборке выпуска, ядро сверяет до разбора манифеста: незнакомый ключ
//! тогда называется нехваткой версии, а не опечаткой.
//!
//! ```text
//! wsos 1.4 program.http2
//! release 1
//! manifest 1
//! profiles 1
//! epoch 1
//! ```
//!
//! Строка `test-kernel 1` — ядро выпуска собрано для тестов
//! (`tools/build.sh` без `PROFILE=release`): рабочая машина его не берёт.
//!
//! Строка `seals-drivers 1` — ядро выпуска открывает ключ хранилища,
//! запечатанный в TPM и под драйверы UEFI. Ядру без неё нужна прежняя копия.
//!
//! `epoch` — эпоха безопасности ядра, которое несёт выпуск
//! ([`contracts::EPOCH`]); без ядра строки нет.
//!
//! Наименьшая версия — по ключам манифеста ([`fields::Field::since`]); ключ `wsos = "X.Y"`
//! её только поднимает. Контейнер без раздела (`tools/bundle.py`) сверяется
//! по самому манифесту.

use crate::toml::{self, Error, Value};
use crate::{Manifest, contracts, fields};
use alloc::format;
use alloc::string::{String, ToString};
use core::fmt;

/// Имя раздела контейнера.
pub const SECTION: &str = "needs";

/// Версия ОС без PATCH: новое в манифесте появляется только с MINOR.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    pub major: u32,
    pub minor: u32,
}

impl Version {
    /// Версия этой сборки.
    pub fn ours() -> Version {
        Self::parse_start(env!("CARGO_PKG_VERSION")).unwrap_or(Version { major: 0, minor: 0 })
    }

    /// `X.Y`, без лишних знаков.
    pub fn parse(text: &str) -> Option<Version> {
        let v = Self::parse_start(text)?;
        (v.to_string() == text).then_some(v)
    }

    /// Начало `X.Y.Z`.
    fn parse_start(text: &str) -> Option<Version> {
        let mut parts = text.split('.').map(|p| p.parse().ok());
        Some(Version { major: parts.next()??, minor: parts.next()?? })
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Нужды выпуска.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Needs {
    pub os: Version,
    /// Ключ манифеста, который задал версию; `None` — хватит первой в MAJOR.
    pub why: Option<String>,
    /// Номера соглашений `release`, `manifest`, `profiles`.
    pub contracts: [u32; 3],
    /// Эпоха безопасности ядра в выпуске; `None` — ядра в нём нет.
    pub epoch: Option<u32>,
    /// Ядро выпуска — тестовая сборка.
    pub test_kernel: bool,
    /// Ядро выпуска знает политику TPM с драйверами UEFI.
    pub seals_drivers: bool,
}

const NAMES: [&str; 3] = ["release", "manifest", "profiles"];
const OURS: [u32; 3] = [contracts::RELEASE, contracts::MANIFEST, contracts::PROFILES];

/// Нужды манифеста этой сборки.
pub fn of(text: &str) -> Result<Needs, Error> {
    of_with(text, Version::ours(), |section, key| {
        fields::find(section, key).map_or(0, |f| f.since)
    })
}

/// То же с версией `ours` и MINOR появления ключа `since(вид секции, ключ)`:
/// для тестов.
pub fn of_with(text: &str, ours: Version, since: impl Fn(&str, &str) -> u32) -> Result<Needs, Error> {
    let mut os = Version { major: ours.major, minor: 0 };
    let mut why = None;
    let mut asked = None;
    for s in &toml::parse(text)? {
        for e in &s.entries {
            if s.kind.is_empty() && e.key == "wsos" {
                asked = asked_for(&e.value).map(|v| (v, e.line));
            }
            let minor = since(&s.kind, &e.key);
            if minor > os.minor {
                os.minor = minor;
                why = Some(if s.kind.is_empty() {
                    e.key.clone()
                } else {
                    format!("{}.{}", s.kind, e.key)
                });
            }
        }
    }
    if let Some((v, line)) = asked {
        if v < os {
            return Err(Error {
                line,
                msg: "wsos is below the version that the keys of this manifest need: wsos check names it",
            });
        }
        if v > os {
            os = v;
            why = Some(String::from("wsos"));
        }
    }
    Ok(Needs { os, why, contracts: OURS, epoch: None, test_kernel: false, seals_drivers: false })
}

fn asked_for(value: &Value) -> Option<Version> {
    match value {
        Value::Str(s) => Version::parse(s),
        _ => None,
    }
}

impl Needs {
    /// Номер соглашения `profiles`, на который рассчитана база выпуска.
    pub fn set_profiles(&mut self, number: u32) {
        self.contracts[2] = number;
    }

    /// Текст раздела.
    pub fn text(&self) -> String {
        let mut t = format!("wsos {}", self.os);
        if let Some(why) = &self.why {
            t.push(' ');
            t.push_str(why);
        }
        t.push('\n');
        for (name, number) in NAMES.iter().zip(self.contracts) {
            t.push_str(&format!("{name} {number}\n"));
        }
        if let Some(epoch) = self.epoch {
            t.push_str(&format!("epoch {epoch}\n"));
        }
        if self.test_kernel {
            t.push_str("test-kernel 1\n");
        }
        if self.seals_drivers {
            t.push_str("seals-drivers 1\n");
        }
        t
    }

    /// Разбор раздела. Незнакомые строки пропускаются: их пишет более новая
    /// сборка, и о несовместимости говорят номера.
    pub fn parse(text: &[u8]) -> Option<Needs> {
        let text = core::str::from_utf8(text).ok()?;
        let mut os = None;
        let mut contracts = [None; 3];
        let mut epoch = None;
        let mut test_kernel = false;
        let mut seals_drivers = false;
        for line in text.lines() {
            let mut words = line.split(' ');
            let name = words.next()?;
            if name == "wsos" {
                let version = Version::parse(words.next()?)?;
                let why = words.next();
                let plain = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
                if os.is_some() || why.is_some_and(|w| w.len() > 80 || !w.bytes().all(plain)) {
                    return None;
                }
                os = Some((version, why.map(String::from)));
            } else if name == "epoch" {
                if epoch.replace(words.next()?.parse().ok()?).is_some() {
                    return None;
                }
            } else if name == "test-kernel" {
                test_kernel = true;
            } else if name == "seals-drivers" {
                seals_drivers = true;
            } else if let Some(i) = NAMES.iter().position(|n| *n == name) {
                let number = words.next()?.parse().ok()?;
                if contracts[i].replace(number).is_some() {
                    return None;
                }
            }
        }
        let (os, why) = os?;
        let [Some(a), Some(b), Some(c)] = contracts else { return None };
        Some(Needs { os, why, contracts: [a, b, c], epoch, test_kernel, seals_drivers })
    }

    /// Почему выпуск не для системы версии `ours`.
    pub fn refusal(&self, ours: Version) -> Option<String> {
        if self.os.major != ours.major {
            return Some(format!(
                "the release is for WS-OS {}.x, this machine runs {ours}: another major version needs its own upgrade, see its release notes",
                self.os.major
            ));
        }
        if self.os > ours {
            let why = match self.why.as_deref() {
                Some("wsos") => String::from(" (the manifest asks for it: wsos)"),
                Some(key) => format!(" (manifest key {key})"),
                None => String::new(),
            };
            return Some(format!(
                "the release needs WS-OS {}{why}, this machine runs {ours}: deploy a newer kernel first",
                self.os
            ));
        }
        let i = (0..NAMES.len()).find(|&i| self.contracts[i] != OURS[i])?;
        Some(format!(
            "the release speaks {} contract {}, this machine speaks {}: build both from the same version",
            NAMES[i], self.contracts[i], OURS[i]
        ))
    }
}

/// Ключ `wsos` манифеста.
pub(crate) fn key(text: &str) -> Option<Version> {
    Version::parse(text)
}

/// Отказ выпуску с разделом `needs` (`section`) или, без него, по манифесту.
/// Неразборчивый манифест без раздела — не здесь: его назовёт сам разбор.
pub fn refusal(section: Option<&[u8]>, manifest: Option<&Manifest>) -> Option<String> {
    let ours = Version::ours();
    match (section, manifest) {
        (Some(text), _) => match Needs::parse(text) {
            Some(needs) => needs.refusal(ours),
            None => Some(String::from("section needs is not readable")),
        },
        (None, Some(m)) => {
            let os = m.wsos?;
            Needs { os, why: Some(String::from("wsos")), contracts: OURS, epoch: None, test_kernel: false, seals_drivers: false }.refusal(ours)
        }
        (None, None) => None,
    }
}
