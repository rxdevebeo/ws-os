//! Подмножество TOML, которого хватает манифесту:
//!
//! ```toml
//! # комментарий
//! tls_port = 443
//!
//! [program.app]
//! command = ["/bin/bun", "/app/load.js"]
//! port = 3000
//! restart = true
//! outbound = ["dns", "203.0.113.5:443"]
//! ```
//!
//! Значения: строка в двойных кавычках (экранирование `\"`, `\\`, `\n`,
//! `\t`), целое без знака, `true`/`false`, массив строк в одну строку.
//! Заголовок секции — `[вид.имя]`. Ключ повторяться не может. Всё прочее —
//! ошибка с номером строки: манифест исполняет ядро, и неоднозначностей в нём
//! быть не должно.

use alloc::string::String;
use alloc::vec::Vec;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Str(String),
    Int(u64),
    Bool(bool),
    List(Vec<String>),
}

/// Пара ключ — значение и строка, где она записана.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub key: String,
    pub value: Value,
    pub line: usize,
}

/// Секция: `kind.name` из заголовка (у ключей до первой секции — пустые).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub kind: String,
    pub name: String,
    pub line: usize,
    pub entries: Vec<Entry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error {
    /// Номер строки, с 1.
    pub line: usize,
    pub msg: &'static str,
}

/// Предел размера манифеста: он читается ядром целиком.
pub const MAX_LEN: usize = 64 * 1024;
const MAX_KEY: usize = 64;
const MAX_STRING: usize = 4096;
const MAX_LIST: usize = 64;

/// Разбирает текст в секции; первая — ключи верхнего уровня.
pub fn parse(text: &str) -> Result<Vec<Section>, Error> {
    if text.len() > MAX_LEN {
        return Err(Error {
            line: 0,
            msg: "manifest is larger than 64 KiB",
        });
    }
    let mut sections = alloc::vec![Section {
        kind: String::new(),
        name: String::new(),
        line: 0,
        entries: Vec::new()
    }];
    for (i, raw) in text.split('\n').enumerate() {
        let line = i + 1;
        let err = |msg| Error { line, msg };
        let s = raw
            .strip_suffix('\r')
            .unwrap_or(raw)
            .trim_matches([' ', '\t']);
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        if let Some(rest) = s.strip_prefix('[') {
            let (head, tail) = rest.split_once(']').ok_or(err("unclosed section header"))?;
            if !is_blank_or_comment(tail) {
                return Err(err("text after section header"));
            }
            let (kind, name) = head
                .trim()
                .split_once('.')
                .ok_or(err("section header must be [kind.name]"))?;
            if !is_name(kind) || !is_name(name) {
                return Err(err(
                    "section kind and name: lowercase letters, digits, '-', up to 32",
                ));
            }
            if sections.iter().any(|x| x.kind == kind && x.name == name) {
                return Err(err("duplicate section"));
            }
            sections.push(Section {
                kind: kind.into(),
                name: name.into(),
                line,
                entries: Vec::new(),
            });
            continue;
        }
        let (key, rest) = s.split_once('=').ok_or(err("expected key = value"))?;
        let key = key.trim_matches([' ', '\t']);
        if key.is_empty()
            || key.len() > MAX_KEY
            || !key
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(err("key: lowercase letters, digits, '_'"));
        }
        let (value, tail) = value(rest.trim_start_matches([' ', '\t'])).map_err(err)?;
        if !is_blank_or_comment(tail) {
            return Err(err("text after value"));
        }
        let section = sections.last_mut().expect("top level section");
        if section.entries.iter().any(|e| e.key == key) {
            return Err(err("duplicate key"));
        }
        section.entries.push(Entry {
            key: key.into(),
            value,
            line,
        });
    }
    Ok(sections)
}

/// Имя секции или программы: строчные латинские буквы, цифры, `-`, до 32.
pub fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
}

fn is_blank_or_comment(s: &str) -> bool {
    let s = s.trim_start_matches([' ', '\t']);
    s.is_empty() || s.starts_with('#')
}

/// Значение в начале `s` и остаток строки.
fn value(s: &str) -> Result<(Value, &str), &'static str> {
    if s.starts_with('"') {
        let (v, rest) = string(s)?;
        return Ok((Value::Str(v), rest));
    }
    if let Some(mut rest) = s.strip_prefix('[') {
        let mut items = Vec::new();
        loop {
            rest = rest.trim_start_matches([' ', '\t']);
            if let Some(r) = rest.strip_prefix(']') {
                return Ok((Value::List(items), r));
            }
            if items.len() >= MAX_LIST {
                return Err("list longer than 64 items");
            }
            let (item, r) = string(rest).map_err(|_| "list items are strings")?;
            items.push(item);
            rest = r.trim_start_matches([' ', '\t']);
            if let Some(r) = rest.strip_prefix(',') {
                rest = r;
            } else if !rest.starts_with(']') {
                return Err("expected ',' or ']' in list");
            }
        }
    }
    let end = s.find([' ', '\t', '#']).unwrap_or(s.len());
    let (word, rest) = s.split_at(end);
    let v = match word {
        "true" => Value::Bool(true),
        "false" => Value::Bool(false),
        _ if !word.is_empty() && word.len() <= 19 && word.bytes().all(|b| b.is_ascii_digit()) => {
            Value::Int(word.parse().map_err(|_| "integer out of range")?)
        }
        _ => return Err("value: \"string\", integer, true/false or [\"list\"]"),
    };
    Ok((v, rest))
}

/// Строка в кавычках в начале `s` и остаток.
fn string(s: &str) -> Result<(String, &str), &'static str> {
    let body = s.strip_prefix('"').ok_or("expected string")?;
    let mut out = String::new();
    let mut chars = body.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Ok((out, &body[i + 1..])),
            '\\' => match chars.next().map(|(_, c)| c) {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                _ => return Err("unknown escape in string"),
            },
            c if (c as u32) < 0x20 => return Err("control character in string"),
            c => out.push(c),
        }
        if out.len() > MAX_STRING {
            return Err("string longer than 4096 bytes");
        }
    }
    Err("unclosed string")
}

/// Где в строке `ключ = значение # комментарий` записано значение: диапазон
/// байт. Строка — без конца строки. Правка манифеста формой (`wsos ui`)
/// заменяет только его. `None` — строка не такая или значение не разобрать.
pub fn value_range(line: &str) -> Option<core::ops::Range<usize>> {
    let after = &line[line.find('=')? + 1..];
    let body = after.trim_start_matches([' ', '\t']);
    let (_, tail) = value(body).ok()?;
    let start = line.len() - body.len();
    is_blank_or_comment(tail).then(|| start..line.len() - tail.len())
}
