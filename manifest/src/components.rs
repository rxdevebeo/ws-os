//! Состав выпуска: раздел `components` контейнера. Состав базы пишет
//! `tools/components.py` при её сборке, приложения — `wsos` при выкатке;
//! ядро отдаёт раздел командой `release components`, не разбирая, а `wsos
//! audit` сверяет его с базой уязвимостей OSV.
//!
//! ```text
//! components 1
//! base Alpine:v3.24 openssl 3.5.10-r0
//! app npm hono 4.6.1
//! base ? bin/tool -
//! ```
//!
//! Строка — слой, экосистема OSV, имя, версия. Экосистема `?` — программа или
//! библиотека, о которой ничего не известно. Раздел подписан вместе с
//! выпуском; программам он не виден: в дереве файлов его нет.

use alloc::vec::Vec;

/// Имя раздела контейнера.
pub const SECTION: &str = "components";
/// Наибольшая длина раздела, байт.
pub const MAX_SECTION: u64 = 256 * 1024;
/// Первая строка.
pub const HEADER: &str = "components 1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Component<'a> {
    pub layer: &'a str,
    pub ecosystem: &'a str,
    pub name: &'a str,
    pub version: &'a str,
}

impl Component<'_> {
    pub fn known(&self) -> bool {
        self.ecosystem != "?"
    }
}

/// Разбор раздела. Строку, которую не понять, пропускать нельзя: проверка
/// сказала бы «чисто» о том, чего не видела.
pub fn parse(text: &str) -> Result<Vec<Component<'_>>, &'static str> {
    let mut lines = text.lines();
    if lines.next() != Some(HEADER) {
        return Err("not a list of components, or a newer format of it");
    }
    let mut out = Vec::new();
    for line in lines {
        let mut words = line.split(' ');
        let (Some(layer), Some(ecosystem), Some(name), Some(version), None) =
            (words.next(), words.next(), words.next(), words.next(), words.next())
        else {
            return Err("a damaged line in the list of components");
        };
        // Список приходит с сервера и печатается в терминал владельца.
        if [layer, ecosystem, name, version]
            .iter()
            .any(|w| w.is_empty() || w.len() > 512 || w.chars().any(char::is_control))
        {
            return Err("a damaged line in the list of components");
        }
        out.push(Component { layer, ecosystem, name, version });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_lines_and_refuses_what_it_does_not_understand() {
        let list = parse("components 1\nbase Alpine:v3.24 openssl 3.5.0-r0\nbase ? bin/x -\n").unwrap();
        assert_eq!(list[0].name, "openssl");
        assert!(list[0].known() && !list[1].known());
        assert_eq!(parse("components 1\n").unwrap(), []);
        for bad in [
            "",
            "components 2\n",
            "components 1\nbase npm x\n",
            "components 1\nbase npm x 1 2\n",
            "components 1\nbase npm  1\n",
            "components 1\nbase npm x\u{1b}[2J 1\n",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }
}
