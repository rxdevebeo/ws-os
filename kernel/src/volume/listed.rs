//! Какие служебные файлы на томе были записаны. Файл, которого нет, и файл с
//! неверной подписью иначе выглядят одинаково — «ничего не настроено», а
//! часть файлов только запрещает: испорченный список отзывов снимал бы отзыв,
//! испорченные ключи первой загрузки снова спрашивали бы их у чужого диска
//! (аудит 25 декабря 2026, 12).
//!
//! Имена лежат в двух местах, оба подписаны: в [`FILE`] и в файле счётчика
//! загрузок. Один испорченный блок список не теряет. Подмену всего тома
//! прежней его копией список не видит, как и подпись.

use alloc::string::String;
use alloc::vec::Vec;

/// Имя служебного файла со списком.
pub const FILE: &str = "index";
/// Начало строки со списком.
const NAMES: &str = "files ";
/// Начало строки с меткой `rules_reset`, при которой список записан.
const RESET: &str = "rules_reset ";

/// Файлы, без которых программы запускать нельзя: они только запрещают.
const PROGRAMS: [&str; 5] = ["release-revoked", "epoch", "os-epoch", "format", "quarantine"];
/// Без этих нельзя решать, кого пускать на консоль.
const LOGIN: [&str; 2] = ["keys", "ssh-first"];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listed {
    pub names: Vec<String>,
    /// Метка `rules_reset`: с новой меткой изменения ключей входа не нужны.
    pub reset: String,
}

impl Listed {
    /// Список из текста; `None` — строки со списком нет.
    pub fn parse(text: &[u8]) -> Option<Self> {
        let text = core::str::from_utf8(text).ok()?;
        let names = text.lines().find_map(|l| l.strip_prefix(NAMES))?;
        Some(Self {
            names: names.split(',').filter(|n| !n.is_empty()).map(String::from).collect(),
            reset: String::from(text.lines().find_map(|l| l.strip_prefix(RESET)).unwrap_or("")),
        })
    }

    pub fn render(&self) -> String {
        alloc::format!("{NAMES}{}\n{RESET}{}\n", self.names.join(","), self.reset)
    }

    /// Новая метка: пропавшие ключи входа ей не нужны.
    pub fn set_reset(&mut self, reset: String, valid: impl Fn(&str) -> bool) {
        if self.reset != reset {
            self.names.retain(|n| !LOGIN.contains(&n.as_str()) || valid(n));
            self.reset = reset;
        }
    }

    /// Добавляет имена; `false` — все уже были.
    pub fn add<'a>(&mut self, names: impl IntoIterator<Item = &'a str>) -> bool {
        let before = self.names.len();
        for name in names {
            if name != FILE && !self.names.iter().any(|n| n == name) {
                self.names.push(String::from(name));
            }
        }
        self.names.len() > before
    }
}

/// Убирает список из текста: он относится к прежним файлам.
pub fn without(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for line in text.split_inclusive(|&b| b == b'\n') {
        if !line.starts_with(NAMES.as_bytes()) && !line.starts_with(RESET.as_bytes()) {
            out.extend_from_slice(line);
        }
    }
    out
}

/// Потерянное: файлы, которые были записаны, а теперь не читаются.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lost {
    pub programs: Vec<String>,
    pub login: Vec<String>,
}

/// Сверяет `listed` с годными файлами. `reset` — метка нынешнего манифеста.
/// `sealed` — список обязан быть: ключ подписи машина сделала сама и давно, а
/// другого ключа, как у образа с новым `vault/key`, у неё быть не может.
pub fn lost(
    listed: Option<&Listed>,
    valid: impl Fn(&str) -> bool,
    reset: &str,
    sealed: bool,
) -> Lost {
    let Some(listed) = listed else {
        return match sealed {
            true => Lost {
                programs: Vec::from([String::from(FILE)]),
                login: missing(&LOGIN, |n| !valid(n)),
            },
            false => Lost::default(),
        };
    };
    let gone = |n: &str| listed.names.iter().any(|l| l == n) && !valid(n);
    Lost {
        programs: missing(&PROGRAMS, gone),
        login: match listed.reset == reset {
            true => missing(&LOGIN, gone),
            false => Vec::new(),
        },
    }
}

fn missing(names: &[&str], gone: impl Fn(&str) -> bool) -> Vec<String> {
    names.iter().filter(|n| gone(n)).map(|n| String::from(*n)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listed(names: &[&str], reset: &str) -> Listed {
        let mut l = Listed { reset: reset.into(), ..Listed::default() };
        l.add(names.iter().copied());
        l
    }

    #[test]
    fn the_list_survives_other_lines() {
        let l = listed(&["keys", "epoch", "keys", FILE], "after-1");
        assert_eq!(l.names, ["keys", "epoch"]);
        let text = alloc::format!("# boot\nattempts 1\n{}", l.render());
        assert_eq!(Listed::parse(text.as_bytes()), Some(l));
        assert_eq!(without(text.as_bytes()), b"# boot\nattempts 1\n");
        assert_eq!(Listed::parse(b"attempts 1\n"), None);
        let empty = Listed::default();
        assert_eq!(Listed::parse(empty.render().as_bytes()), Some(empty));
    }

    #[test]
    fn a_written_file_cannot_disappear() {
        let l = listed(&["keys", "ssh-first", "release-revoked", "tls"], "");
        assert_eq!(lost(Some(&l), |_| true, "", true), Lost::default());
        let got = lost(Some(&l), |_| false, "", false);
        assert_eq!(got.programs, ["release-revoked"]);
        assert_eq!(got.login, ["keys", "ssh-first"]);
        // Не записанного файла не ждут.
        assert_eq!(lost(Some(&listed(&[], "")), |_| false, "", true), Lost::default());
    }

    /// Новая метка `rules_reset` отбрасывает ключи входа и без порчи, но не
    /// отзывы и эпохи.
    #[test]
    fn a_new_reset_mark_opens_the_console_only() {
        let l = listed(&["keys", "epoch"], "old");
        let got = lost(Some(&l), |_| false, "new", true);
        assert!(got.login.is_empty());
        assert_eq!(got.programs, ["epoch"]);
        let mut l = l;
        l.set_reset("new".into(), |_| false);
        assert_eq!(l.names, ["epoch"]);
    }

    /// Списка нет: у запечатанного ключа это потеря, у ключа образа — том
    /// прежнего ядра или новый `vault/key`.
    #[test]
    fn no_list_at_all() {
        assert_eq!(lost(None, |_| false, "", false), Lost::default());
        let got = lost(None, |n| n == "keys", "", true);
        assert_eq!(got.programs, [FILE]);
        assert_eq!(got.login, ["ssh-first"]);
    }
}
