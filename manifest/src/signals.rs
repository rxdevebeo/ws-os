//! Пороги решений по адресам: сколько сигналов с адреса за окно дают мягкое
//! и жёсткое решение и на сколько (`kernel/src/net/filter.rs`).
//!
//! Значения по умолчанию — в ядре ([`Policy::DEFAULT`]); манифест меняет их
//! секцией `[signal.ИМЯ]`, владелец — с консоли (`signal ИМЯ КЛЮЧ ЗНАЧЕНИЕ`)
//! без нового образа. Изменение с консоли хранится вместе со значением
//! манифеста, поверх которого сделано: если новый образ поменял это значение
//! сам, изменение с консоли не применяется (решение образа новее).
//!
//! ```toml
//! [signal.login-failed]
//! window_s = 600        # окно счёта, с (10..86400)
//! soft_at = 10          # мягкое решение на N-м сигнале (0 — нет)
//! hard_at = 50          # жёсткое (0 — нет; больше soft_at)
//! soft_ttl_s = 600      # срок мягкого, с (1..86400)
//! hard_ttl_s = 3600     # срок жёсткого, с (1..86400)
//! ```

use crate::fields::{self, range};
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Сигналы, у которых есть пороги.
pub const NAMES: [&str; 3] = ["bad-request", "login-failed", "breach"];

/// Ключи порогов: имя, наименьшее и наибольшее значение.
pub const KEYS: [(&str, u32, u32); 5] = [
    range("signal", "window_s"),
    range("signal", "soft_at"),
    range("signal", "hard_at"),
    range("signal", "soft_ttl_s"),
    range("signal", "hard_ttl_s"),
];

/// Пороги сигнала.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub window_s: u32,
    pub soft_at: u32,
    pub hard_at: u32,
    pub soft_ttl_s: u32,
    pub hard_ttl_s: u32,
}

impl Policy {
    /// Десяток сигналов за 10 минут — не случайность, а прощупывание:
    /// мягкое решение на 10 минут; полсотни — жёсткое на час.
    pub const DEFAULT: Policy = Policy {
        window_s: 600,
        soft_at: 10,
        hard_at: 50,
        soft_ttl_s: 600,
        hard_ttl_s: 3600,
    };

    /// Программа сделала запрещённое по запросу с этого адреса: честный
    /// клиент до такого не доходит, решение — жёсткое и сразу.
    pub const BREACH: Policy = Policy {
        window_s: 3600,
        soft_at: 0,
        hard_at: 1,
        soft_ttl_s: 600,
        hard_ttl_s: 3600,
    };

    /// Пороги сигнала `name` без манифеста.
    pub fn default_of(name: &str) -> Policy {
        if name == "breach" {
            Self::BREACH
        } else {
            Self::DEFAULT
        }
    }

    fn slot(&mut self, key: &str) -> Option<&mut u32> {
        Some(match key {
            "window_s" => &mut self.window_s,
            "soft_at" => &mut self.soft_at,
            "hard_at" => &mut self.hard_at,
            "soft_ttl_s" => &mut self.soft_ttl_s,
            "hard_ttl_s" => &mut self.hard_ttl_s,
            _ => return None,
        })
    }

    pub fn get(&self, key: &str) -> Option<u32> {
        let mut p = *self;
        p.slot(key).map(|v| *v)
    }

    /// Мягкое решение — раньше жёсткого, если есть оба.
    pub(crate) fn ordered(&self) -> Result<(), &'static str> {
        if self.soft_at != 0 && self.hard_at != 0 && self.hard_at <= self.soft_at {
            return Err("hard_at must be above soft_at (or 0)");
        }
        Ok(())
    }

    /// Ставит значение без проверок: пределы проверил разбор манифеста, а
    /// порядок ([`Policy::ordered`]) — когда прочитаны все ключи секции.
    pub(crate) fn put(&mut self, key: &str, value: u32) {
        if let Some(slot) = self.slot(key) {
            *slot = value;
        }
    }

    /// Ставит значение ключа с проверкой пределов и порядка порогов.
    pub fn set(&mut self, key: &str, value: u32) -> Result<(), &'static str> {
        let &(_, lo, hi) = KEYS
            .iter()
            .find(|k| k.0 == key)
            .ok_or("keys: window_s, soft_at, hard_at, soft_ttl_s, hard_ttl_s")?;
        if !(lo..=hi).contains(&value) {
            return Err(fields::find("signal", key).map_or("value out of range", |f| f.expect));
        }
        let mut next = *self;
        next.put(key, value);
        next.ordered()?;
        *self = next;
        Ok(())
    }
}

/// Пороги всех сигналов.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policies(pub Vec<(String, Policy)>);

impl Default for Policies {
    fn default() -> Self {
        Policies(
            NAMES
                .iter()
                .map(|n| (n.to_string(), Policy::default_of(n)))
                .collect(),
        )
    }
}

impl Policies {
    pub fn get(&self, name: &str) -> Option<&Policy> {
        self.0.iter().find(|(n, _)| n == name).map(|(_, p)| p)
    }

    pub fn get_mut(&mut self, name: &str) -> Option<&mut Policy> {
        self.0.iter_mut().find(|(n, _)| n == name).map(|(_, p)| p)
    }
}

/// Изменение с консоли: сигнал, ключ, значение и значение манифеста, поверх
/// которого оно сделано.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub name: String,
    pub key: String,
    pub value: u32,
    pub base: u32,
}

impl Change {
    /// Строка команды `signal ИМЯ КЛЮЧ ЗНАЧЕНИЕ` (base — из `manifest`).
    pub fn parse(line: &str, manifest: &Policies) -> Result<Change, &'static str> {
        let mut w = line.split_whitespace();
        let (Some("signal"), Some(name), Some(key), Some(value), None) =
            (w.next(), w.next(), w.next(), w.next(), w.next())
        else {
            return Err("usage: signal bad-request|login-failed|breach KEY VALUE");
        };
        let base = manifest
            .get(name)
            .ok_or("signals: bad-request, login-failed, breach")?;
        let base = base
            .get(key)
            .ok_or("keys: window_s, soft_at, hard_at, soft_ttl_s, hard_ttl_s")?;
        let value = value.parse().map_err(|_| "value: a number")?;
        Ok(Change {
            name: name.to_string(),
            key: key.to_string(),
            value,
            base,
        })
    }
}

impl core::fmt::Display for Change {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{} {} {} base {}",
            self.name, self.key, self.value, self.base
        )
    }
}

/// Применяет изменение. Изменение того же ключа заменяет прежнее в списке.
pub fn apply(p: &mut Policies, changes: &mut Vec<Change>, c: Change) -> Result<(), &'static str> {
    p.get_mut(&c.name)
        .ok_or("signals: bad-request, login-failed, breach")?
        .set(&c.key, c.value)?;
    changes.retain(|x| !(x.name == c.name && x.key == c.key));
    if c.value != c.base {
        changes.push(c);
    }
    Ok(())
}

/// Применяет изменения в том порядке, в котором каждое принимается: новый
/// `soft_at` может быть выше прежнего `hard_at`, пока не изменён и он.
/// Возвращает непринятые с причиной.
pub fn apply_all(
    p: &mut Policies,
    changes: &mut Vec<Change>,
    mut new: Vec<Change>,
) -> Vec<(Change, &'static str)> {
    loop {
        let mut refused = Vec::new();
        let before = new.len();
        for c in new {
            if let Err(why) = apply(p, changes, c.clone()) {
                refused.push((c, why));
            }
        }
        if refused.is_empty() || refused.len() == before {
            return refused;
        }
        new = refused.into_iter().map(|(c, _)| c).collect();
    }
}

/// Применяет файл изменений к порогам манифеста `manifest`. Новая метка
/// `reset` отбрасывает всё; изменение, значение манифеста под которым с тех
/// пор поменял образ, пропускается. Возвращает пороги, применённые
/// изменения и пропущенные строки с причиной.
pub fn replay(
    manifest: &Policies,
    text: &str,
    reset: Option<&str>,
) -> (Policies, Vec<Change>, Vec<(String, &'static str)>) {
    let mut p = manifest.clone();
    let mut changes = Vec::new();
    let mut skipped = Vec::new();
    let mut accepted = Vec::new();
    let lines = || {
        text.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
    };
    let saved_reset = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("# reset "))
        .map(str::trim);
    if reset.is_some() && saved_reset != reset {
        skipped.extend(lines().map(|l| {
            (
                l.to_string(),
                "rules_reset of the manifest is new: changes dropped",
            )
        }));
        return (p, changes, skipped);
    }
    for line in lines() {
        let mut w = line.split_whitespace();
        let parsed = match (w.next(), w.next(), w.next(), w.next(), w.next(), w.next()) {
            (Some(name), Some(key), Some(value), Some("base"), Some(base), None) => {
                match (value.parse::<u32>(), base.parse::<u32>()) {
                    (Ok(value), Ok(base)) => Some(Change {
                        name: name.to_string(),
                        key: key.to_string(),
                        value,
                        base,
                    }),
                    _ => None,
                }
            }
            _ => None,
        };
        let Some(c) = parsed else {
            skipped.push((line.to_string(), "not a change line"));
            continue;
        };
        if manifest.get(&c.name).and_then(|m| m.get(&c.key)) != Some(c.base) {
            skipped.push((
                line.to_string(),
                "the manifest changed this value: its value is in effect",
            ));
            continue;
        }
        accepted.push(c);
    }
    for (c, why) in apply_all(&mut p, &mut changes, accepted) {
        skipped.push((c.to_string(), why));
    }
    (p, changes, skipped)
}

/// Текст файла изменений.
pub fn render(reset: Option<&str>, changes: &[Change]) -> String {
    let mut s =
        String::from("# WS-OS: thresholds of address decisions changed from the console (signal)\n");
    if let Some(r) = reset {
        s.push_str("# reset ");
        s.push_str(r);
        s.push('\n');
    }
    for c in changes {
        s.push_str(&c.to_string());
        s.push('\n');
    }
    s
}
