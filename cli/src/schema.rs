//! `wsos schema`: ключи манифеста из таблицы крейта `manifest`
//! ([`wsos_manifest::fields`]) — справкой, данными для форм и JSON Schema для
//! редакторов.

use std::fmt::Write;
use wsos_manifest::fields::{DOCS, Doc, FIELDS, Field, Format, Kind, Level, PROFILES, SECTIONS, Without};
use wsos_manifest::json::Json;

/// Ключи секции вида `section`: сначала те, что нужны всем.
fn of(section: &str) -> Vec<(&'static Field, &'static Doc)> {
    let rows = FIELDS.iter().zip(DOCS);
    let mut keys: Vec<_> = rows.filter(|(f, _)| f.sections.contains(&section)).collect();
    keys.sort_by_key(|(f, _)| f.level);
    keys
}

fn level(level: Level) -> &'static str {
    match level {
        Level::Basic => "basic",
        Level::Advanced => "advanced",
        Level::Expert => "expert",
    }
}

/// Слова, из которых выбирают значение или элемент списка.
fn words(kind: Kind) -> Option<&'static [&'static str]> {
    match kind {
        Kind::Choice(words) => Some(words),
        Kind::Text(of) | Kind::List { of, .. } => match of {
            Format::OneOf(words) => Some(words),
            Format::Profile => Some(PROFILES),
            _ => None,
        },
        Kind::Bool | Kind::Int { .. } => None,
    }
}

/// Что ожидается в значении, без имени ключа.
fn expect(f: &Field) -> &'static str {
    match f.expect.split_once(": ") {
        Some((_, what)) => what,
        None => f.expect,
    }
}

/// Пример строкой манифеста.
fn example(f: &Field, d: &Doc) -> Option<String> {
    match f.kind {
        Kind::Text(_) => d.example.first().map(|e| format!("{} = {e:?}", f.key)),
        Kind::List { .. } => Some(format!("{} = {:?}", f.key, d.example)),
        _ => None,
    }
}

/// Справка: все секции или одна.
pub fn text(only: Option<&str>) -> Result<String, String> {
    let sections: Vec<_> = SECTIONS
        .iter()
        .filter(|(kind, _)| only.is_none_or(|o| o == *kind || o == "top" && kind.is_empty()))
        .collect();
    if sections.is_empty() {
        let kinds: Vec<&str> = SECTIONS.iter().map(|s| if s.0.is_empty() { "top" } else { s.0 }).collect();
        return Err(format!("no such section; sections: {}", kinds.join(", ")));
    }
    let mut out = String::new();
    for (kind, about) in sections {
        let title = if kind.is_empty() { "Top of the file".into() } else { format!("[{kind}.NAME]") };
        let _ = writeln!(out, "{title}\n  {about}.\n");
        for (f, d) in of(kind) {
            let shape = match f.kind {
                Kind::Bool => "true or false".to_string(),
                Kind::Int { .. } | Kind::Choice(_) => expect(f).to_string(),
                Kind::Text(_) => format!("string: {}", expect(f)),
                Kind::List { .. } => format!("list: {}", expect(f)),
            };
            let default = match f.default {
                Without::Required => ", required".to_string(),
                Without::Unset => String::new(),
                Without::Bool(v) => format!(", default {v}"),
                Without::Int(v) => format!(", default {v}"),
            };
            let _ = writeln!(out, "  {} ({}{default})\n      {}.", f.key, level(f.level), d.text);
            let _ = match words(f.kind) {
                Some(words) => writeln!(out, "      Value: {}", words.join(", ")),
                None => writeln!(out, "      Value: {shape}"),
            };
            if let Some(needs) = d.needs {
                let _ = writeln!(out, "      Needs: {}", needs.replace(" | ", " or "));
            }
            if let Some(example) = example(f, d) {
                let _ = writeln!(out, "      Example: {example}");
            }
            if f.since > 0 {
                let _ = writeln!(out, "      Since: this major version, minor {}", f.since);
            }
        }
        out.push('\n');
    }
    out.truncate(out.trim_end().len());
    Ok(out)
}

/// Та же таблица данными: по ней строится форма.
pub fn json() -> String {
    let mut j = Json::answer();
    j.key("sections").arr(|j| {
        for (kind, about) in SECTIONS {
            j.obj(|j| {
                j.key("kind").str(kind).key("text").str(about);
                j.key("keys").arr(|j| {
                    for (f, d) in of(kind) {
                        j.obj(|j| field(j, f, d));
                    }
                });
            });
        }
    });
    j.end()
}

fn field(j: &mut Json, f: &Field, d: &Doc) {
    j.key("key").str(f.key);
    let (kind, format) = match f.kind {
        Kind::Bool => ("bool", None),
        Kind::Int { min, max } => {
            j.key("min").num(min).key("max").num(max);
            ("int", None)
        }
        Kind::Choice(_) => ("choice", None),
        Kind::Text(of) => ("string", Some(of.name())),
        Kind::List { of, min, max } => {
            j.key("min_items").num(min).key("max_items").num(max);
            ("list", Some(of.name()))
        }
    };
    j.key("type").str(kind);
    if format.is_some() {
        j.key("format").opt(format);
    }
    if let Some(words) = words(f.kind) {
        j.key("values").strs(words);
    }
    j.key("required").bool(f.default == Without::Required);
    match f.default {
        Without::Bool(v) => drop(j.key("default").bool(v)),
        Without::Int(v) => drop(j.key("default").num(v)),
        Without::Required | Without::Unset => {}
    }
    j.key("level").str(level(f.level)).key("since").num(f.since);
    j.key("expect").str(expect(f)).key("text").str(d.text);
    if let Some(needs) = d.needs {
        j.key("needs_any").strs(needs.split(" | "));
    }
    if !d.example.is_empty() {
        j.key("example").strs(d.example);
    }
}

/// JSON Schema для редакторов, которые проверяют по ней TOML. Связи между
/// ключами в неё не входят: их проверяет `wsos check`.
pub fn json_schema() -> String {
    let mut j = Json::object();
    j.key("$schema").str("http://json-schema.org/draft-07/schema#");
    j.key("title").str("WS-OS manifest (wsos.toml)");
    j.key("type").str("object").key("additionalProperties").bool(false);
    j.key("properties").obj(|j| {
        properties(j, "");
        for (kind, about) in SECTIONS.iter().filter(|s| !s.0.is_empty()) {
            j.key(kind).obj(|j| {
                j.key("type").str("object").key("description").str(about);
                j.key("additionalProperties").obj(|j| {
                    j.key("type").str("object").key("additionalProperties").bool(false);
                    j.key("properties").obj(|j| properties(j, kind));
                    let all = of(kind).into_iter();
                    let required = all.filter(|(f, _)| f.default == Without::Required);
                    let required: Vec<&str> = required.map(|(f, _)| f.key).collect();
                    if !required.is_empty() {
                        j.key("required").strs(required);
                    }
                });
            });
        }
    });
    j.end()
}

fn properties(j: &mut Json, section: &str) {
    for (f, d) in of(section) {
        j.key(f.key).obj(|j| {
            let kind = match f.kind {
                Kind::Bool => "boolean",
                Kind::Int { min, max } => {
                    j.key("minimum").num(min).key("maximum").num(max);
                    "integer"
                }
                Kind::Choice(_) | Kind::Text(_) => "string",
                Kind::List { min, max, .. } => {
                    j.key("minItems").num(min).key("maxItems").num(max);
                    "array"
                }
            };
            j.key("type").str(kind);
            if matches!(f.kind, Kind::List { .. }) {
                j.key("items").obj(|j| {
                    j.key("type").str("string");
                    if let Some(words) = words(f.kind) {
                        j.key("enum").strs(words);
                    }
                });
            } else if let Some(words) = words(f.kind) {
                j.key("enum").strs(words);
            }
            match f.default {
                Without::Bool(v) => drop(j.key("default").bool(v)),
                Without::Int(v) => drop(j.key("default").num(v)),
                Without::Required | Without::Unset => {}
            }
            let value = match f.kind {
                Kind::Bool | Kind::Choice(_) => String::new(),
                _ => format!(". Value: {}", expect(f)),
            };
            j.key("description").str(&format!("{}{value}", d.text));
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::Value;

    #[test]
    fn answers_are_json_with_every_key() {
        let (data, schema) = (Value::parse(&json()).unwrap(), Value::parse(&json_schema()).unwrap());
        let Value::Arr(sections) = data.get("sections") else { panic!("sections") };
        assert_eq!(sections.len(), SECTIONS.len());
        for (section, (kind, _)) in sections.iter().zip(SECTIONS) {
            let Value::Arr(keys) = section.get("keys") else { panic!("keys") };
            assert_eq!(keys.len(), of(kind).len(), "{kind}");
            let top = schema.get("properties");
            let own = if kind.is_empty() { top } else { top.get(kind).get("additionalProperties").get("properties") };
            for (f, d) in of(kind) {
                let description = own.get(f.key).get("description").str();
                assert!(description.is_some_and(|t| t.starts_with(d.text)), "{kind}.{}", f.key);
            }
        }
    }

    #[test]
    fn help_shows_one_section_or_all() {
        let all = text(None).unwrap();
        assert!(FIELDS.iter().all(|f| all.contains(&format!("  {} (", f.key))));
        let job = text(Some("job")).unwrap();
        assert!(job.contains("schedule") && !job.contains("server_name"));
        assert!(text(Some("top")).unwrap().contains("volume"));
        assert!(text(Some("nope")).unwrap_err().contains("sections: top, program"));
    }
}
