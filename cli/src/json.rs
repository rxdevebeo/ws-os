//! Чтение ответов консоли (`--json`). Пишет их ядро (`manifest/src/json.rs`),
//! поэтому разбор — только того, что оно умеет: без дробной точности, но с
//! отказом на любой иной вход. Описания копий прежде писал Python: он
//! разбивает знаки старше U+FFFF на две части `\uXXXX`.

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Default)]
pub enum Value {
    #[default]
    Null,
    Bool(bool),
    /// Число — как написано: счётчики ядра не теряют знаков.
    Num(String),
    Str(String),
    Arr(Vec<Value>),
    Obj(BTreeMap<String, Value>),
}

impl Value {
    pub fn parse(text: &str) -> Result<Value, String> {
        let mut p = Parser {
            rest: text.trim(),
            depth: 0,
        };
        let v = p.value()?;
        match p.rest.trim() {
            "" => Ok(v),
            _ => Err(p.bad("end of the answer")),
        }
    }

    /// Поле объекта; нет его — `Null`.
    pub fn get(&self, key: &str) -> &Value {
        match self {
            Value::Obj(m) => m.get(key).unwrap_or(&Value::Null),
            _ => &Value::Null,
        }
    }

    pub fn str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    /// Элементы массива; не массив — пусто.
    pub fn items(&self) -> &[Value] {
        match self {
            Value::Arr(a) => a,
            _ => &[],
        }
    }

    pub fn is_true(&self) -> bool {
        *self == Value::Bool(true)
    }

    /// Поля объекта с числами: ответ `metrics`.
    pub fn numbers(&self) -> BTreeMap<String, String> {
        let Value::Obj(m) = self else {
            return BTreeMap::new();
        };
        m.iter()
            .filter_map(|(k, v)| match v {
                Value::Num(n) => Some((k.clone(), n.clone())),
                _ => None,
            })
            .collect()
    }
}

struct Parser<'a> {
    rest: &'a str,
    depth: usize,
}

impl Parser<'_> {
    fn bad(&self, want: &str) -> String {
        let near: String = self.rest.chars().take(20).collect();
        format!("the console answered no valid JSON: expected {want} at {near:?}")
    }

    fn take(&mut self, token: &str) -> bool {
        self.rest = self.rest.trim_start();
        match self.rest.strip_prefix(token) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    fn value(&mut self) -> Result<Value, String> {
        if self.take("{") {
            return self.nested(|p| {
                let mut m = BTreeMap::new();
                p.list("}", |p| {
                    let Value::Str(key) = p.value()? else {
                        return Err(p.bad("a name"));
                    };
                    if !p.take(":") {
                        return Err(p.bad(":"));
                    }
                    m.insert(key, p.value()?);
                    Ok(())
                })?;
                Ok(Value::Obj(m))
            });
        }
        if self.take("[") {
            return self.nested(|p| {
                let mut items = Vec::new();
                p.list("]", |p| {
                    items.push(p.value()?);
                    Ok(())
                })?;
                Ok(Value::Arr(items))
            });
        }
        if self.take("\"") {
            return self.string().map(Value::Str);
        }
        for (word, v) in [
            ("null", Value::Null),
            ("true", Value::Bool(true)),
            ("false", Value::Bool(false)),
        ] {
            if self.take(word) {
                return Ok(v);
            }
        }
        let number = |c: char| c.is_ascii_digit() || matches!(c, '-' | '+' | '.' | 'e' | 'E');
        let end = self
            .rest
            .find(|c| !number(c))
            .unwrap_or(self.rest.len());
        let (n, rest) = self.rest.split_at(end);
        if n.parse::<f64>().is_err() {
            return Err(self.bad("a value"));
        }
        self.rest = rest;
        Ok(Value::Num(n.into()))
    }

    fn nested(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<Value, String>,
    ) -> Result<Value, String> {
        self.depth += 1;
        if self.depth > 32 {
            return Err(self.bad("less nesting"));
        }
        let v = f(self);
        self.depth -= 1;
        v
    }

    fn list(
        &mut self,
        end: &str,
        mut item: impl FnMut(&mut Self) -> Result<(), String>,
    ) -> Result<(), String> {
        if self.take(end) {
            return Ok(());
        }
        loop {
            item(self)?;
            if self.take(end) {
                return Ok(());
            }
            if !self.take(",") {
                return Err(self.bad(end));
            }
        }
    }

    fn string(&mut self) -> Result<String, String> {
        let mut out = String::new();
        let mut chars = self.rest.char_indices();
        while let Some((i, c)) = chars.next() {
            match c {
                '"' => {
                    self.rest = &self.rest[i + 1..];
                    return Ok(out);
                }
                '\\' => match chars.next().map(|(_, c)| c) {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    Some(c @ ('"' | '\\' | '/')) => out.push(c),
                    Some('u') => {
                        let mut unit = || {
                            let hex: String = chars.by_ref().take(4).map(|(_, c)| c).collect();
                            u16::from_str_radix(&hex, 16).ok()
                        };
                        let mut units = vec![unit().ok_or_else(|| self.bad("\\uXXXX"))?];
                        if (0xd800..0xdc00).contains(&units[0]) {
                            let mark = (chars.next(), chars.next());
                            if !matches!(mark, (Some((_, '\\')), Some((_, 'u')))) {
                                return Err(self.bad("the second half of a character"));
                            }
                            let hex: String = chars.by_ref().take(4).map(|(_, c)| c).collect();
                            units.extend(u16::from_str_radix(&hex, 16));
                        }
                        out.push_str(&String::from_utf16(&units).map_err(|_| self.bad("\\uXXXX"))?);
                    }
                    _ => return Err(self.bad("an escape")),
                },
                c => out.push(c),
            }
        }
        Err(self.bad("the end of a string"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn characters_in_two_parts() {
        let v = Value::parse(r#""a\ud83d\ude00\u044f""#);
        assert_eq!(v, Ok(Value::Str("a😀я".into())));
        for bad in [r#""\ud83d""#, r#""\ud83dx""#, r#""\ude00""#, r#""\ud83d\u0041""#, r#""\u12""#] {
            assert!(Value::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn reads_what_the_kernel_writes() {
        let mut j = wsos_manifest::json::Json::answer();
        j.key("release").obj(|j| {
            j.key("base").str("0f3a").key("trial").bool(true);
            j.key("none").null().key("text").str("a\"\\\n\u{1b}я");
        });
        j.key("m").obj(|j| {
            j.key("a{le=\"5\"}").num(7).key("b").num("0.5");
        });
        j.key("l").arr(|j| {
            j.num(u64::MAX).arr(|_| {}).obj(|_| {});
        });
        let v = Value::parse(&j.end()).unwrap();
        let r = v.get("release");
        assert_eq!(r.get("base").str(), Some("0f3a"));
        assert!(r.get("trial").is_true());
        assert_eq!(r.get("none"), &Value::Null);
        assert_eq!(r.get("text").str(), Some("a\"\\\n\u{1b}я"));
        assert_eq!(v.get("m").numbers()["a{le=\"5\"}"], "7");
        let Value::Arr(l) = v.get("l") else { panic!() };
        assert_eq!(l[0], Value::Num(u64::MAX.to_string()));
        assert_eq!(v.get("nope").get("deeper"), &Value::Null);
    }

    #[test]
    fn refuses_the_rest() {
        for bad in [
            "", "{", "{\"a\"}", "{\"a\":1,}", "[1 2]", "\"x", "nul", "{} x", "\"\\u00\"", "\"\\q\"",
        ] {
            assert!(Value::parse(bad).is_err(), "{bad}");
        }
        assert!(Value::parse(&"[".repeat(1000)).is_err());
    }
}
