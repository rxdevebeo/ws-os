//! Запись JSON для ответов консоли (`--json`) без зависимостей и без `std`.
//!
//! Запятые ставит сам писатель: значение после значения или ключ после
//! значения. Правильность вложенности — на вызывающем, её сверяет тест
//! ответов со схемой (`tools/test-console.sh`).

use alloc::string::String;
use core::fmt::{Display, Write};

/// Номер формата ответов: поля только добавляются; поле убрано или сменило
/// смысл — новый номер.
pub const SCHEMA: u32 = 1;

/// Пишет один документ.
#[derive(Debug, Default)]
pub struct Json {
    out: String,
    comma: bool,
}

impl Json {
    /// Объект ответа: открыт, первым полем — номер формата [`SCHEMA`].
    pub fn answer() -> Json {
        let mut j = Json::object();
        j.key("schema").num(SCHEMA);
        j
    }

    /// Объект без номера формата: формат документа задан не нами.
    pub fn object() -> Json {
        let mut j = Json::default();
        j.open('{');
        j
    }

    /// Закрывает объект [`Json::answer`] или [`Json::object`]; документ — одной строкой.
    pub fn end(mut self) -> String {
        self.close('}');
        self.out.push('\n');
        self.out
    }

    fn sep(&mut self) {
        if self.comma {
            self.out.push(',');
        }
        self.comma = true;
    }

    fn open(&mut self, c: char) {
        self.sep();
        self.out.push(c);
        self.comma = false;
    }

    fn close(&mut self, c: char) {
        self.out.push(c);
        self.comma = true;
    }

    pub fn key(&mut self, name: &str) -> &mut Json {
        self.sep();
        string(name, &mut self.out);
        self.out.push(':');
        self.comma = false;
        self
    }

    pub fn str(&mut self, value: &str) -> &mut Json {
        self.sep();
        string(value, &mut self.out);
        self
    }

    /// Число: текст `value` — уже правильное число JSON.
    pub fn num(&mut self, value: impl Display) -> &mut Json {
        self.sep();
        let _ = write!(self.out, "{value}");
        self
    }

    pub fn bool(&mut self, value: bool) -> &mut Json {
        self.num(value)
    }

    pub fn null(&mut self) -> &mut Json {
        self.num("null")
    }

    /// Строка или `null`.
    pub fn opt(&mut self, value: Option<&str>) -> &mut Json {
        match value {
            Some(v) => self.str(v),
            None => self.null(),
        }
    }

    pub fn obj(&mut self, f: impl FnOnce(&mut Json)) -> &mut Json {
        self.open('{');
        f(self);
        self.close('}');
        self
    }

    pub fn arr(&mut self, f: impl FnOnce(&mut Json)) -> &mut Json {
        self.open('[');
        f(self);
        self.close(']');
        self
    }

    /// Массив строк.
    pub fn strs<T: AsRef<str>>(&mut self, items: impl IntoIterator<Item = T>) -> &mut Json {
        self.arr(|j| {
            for i in items {
                j.str(i.as_ref());
            }
        })
    }
}

/// Знак, который не виден или меняет порядок соседних (как `hidden` в
/// `wsos-logrec`): имя с ним выглядит в терминале другим.
fn hidden(c: char) -> bool {
    matches!(u32::from(c),
        0xad | 0x61c | 0x180e | 0x200b..=0x200f | 0x2028..=0x202e | 0x2060..=0x206f | 0xfeff
        | 0xfff9..=0xfffb | 0xe0000..=0xe007f)
}

/// Строка JSON. Управляющие знаки — `\u00XX`, в том числе C1 и DEL, и
/// невидимые ([`hidden`]): ответ безопасно показать в терминале.
fn string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if c.is_control() || hidden(c) => {
                for unit in c.encode_utf16(&mut [0; 2]) {
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invisible_characters_are_escaped() {
        let mut out = String::new();
        string("a\u{202e}b\u{200b}\u{e0041}", &mut out);
        assert_eq!(out, "\"a\\u202eb\\u200b\\udb40\\udc41\"");
    }

    #[test]
    fn nests_and_escapes() {
        let mut j = Json::answer();
        j.key("a").arr(|j| {
            j.num(1).str("x\"\\\n\u{1b}\u{9b}я");
            j.obj(|_| {}).arr(|_| {});
        });
        j.key("b").obj(|j| {
            j.key("c").null().key("d").bool(true);
        });
        j.key("e").opt(None).key("f").strs(["g", "h"]);
        assert_eq!(
            j.end(),
            "{\"schema\":1,\"a\":[1,\"x\\\"\\\\\\n\\u001b\\u009bя\",{},[]],\
             \"b\":{\"c\":null,\"d\":true},\"e\":null,\"f\":[\"g\",\"h\"]}\n"
        );
    }
}
