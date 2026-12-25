//! Документация для пользователя (`docs/`, `README.md`) не расходится с кодом:
//! команды консоли и `wsos`, ключи и примеры манифеста, скрипты, ссылки.
//!
//! `docs/MANIFEST-REFERENCE.md` пишет этот же тест из таблицы ключей:
//!
//! ```text
//! WSOS_UPDATE_DOCS=1 cargo test -p wsos-manifest --test docs
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::fs;
use std::path::{Path, PathBuf};
use wsos_manifest::Manifest;
use wsos_manifest::commands::parse;
use wsos_manifest::fields::{DOCS, FIELDS, Kind, Level, SECTIONS, Without};

const REFERENCE: &str = "docs/MANIFEST-REFERENCE.md";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

/// Текст с переводами строк `\n`: копия на Windows бывает с `\r\n`.
fn read(path: &Path) -> String {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    text.replace("\r\n", "\n")
}

/// `README.md` и все страницы `docs/`: путь от корня и текст.
fn pages() -> Vec<(String, String)> {
    let root = root();
    let mut pages = vec![("README.md".to_string(), read(&root.join("README.md")))];
    for dir in ["docs", "docs/technical"] {
        for entry in fs::read_dir(root.join(dir)).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            if name.ends_with(".md") {
                let path = format!("{dir}/{name}");
                pages.push((path.clone(), read(&root.join(path))));
            }
        }
    }
    pages.sort();
    pages
}

/// Начало вхождения `needle` не внутри другого слова.
fn starts(text: &str, at: usize) -> bool {
    !text[..at].ends_with(|c: char| c.is_alphanumeric() || "-_/.".contains(c))
}

/// Ячейка таблицы Markdown.
fn cell(text: &str) -> String {
    text.replace('|', "\\|").replace('<', "&lt;")
}

fn reference() -> String {
    let mut out = String::from(
        "# Manifest reference\n\n\
         <!-- Generated from manifest/src/fields.rs, do not edit. Update:\n\
         WSOS_UPDATE_DOCS=1 cargo test -p wsos-manifest --test docs -->\n\n\
         Every key of `wsos.toml`. How to use them together is in [The manifest](MANIFEST.md).\n\
         `wsos schema` prints the same in the terminal, `wsos check` checks a file.\n\n\
         **Level:** *basic* keys are for everyone, *advanced* ones for load and environment,\n\
         *expert* ones for those who know how the system works inside. A dash in\n\
         \"Default\" means that the key is not set; the description says what happens then.\n",
    );
    for (section, about) in SECTIONS {
        let title = if section.is_empty() { "Top of the file".to_string() } else { format!("[{section}.NAME]") };
        let _ = write!(out, "\n## {title}\n\n{about}.\n\n| Key | Level | Default | Value | Meaning |\n| --- | --- | --- | --- | --- |\n");
        let rows = FIELDS.iter().zip(DOCS).filter(|(f, _)| f.sections.contains(section));
        let mut rows: Vec<_> = rows.collect();
        rows.sort_by_key(|(f, _)| f.level);
        for (f, d) in rows {
            let level = match f.level {
                Level::Basic => "basic",
                Level::Advanced => "advanced",
                Level::Expert => "expert",
            };
            let default = match f.default {
                Without::Required => "**required**".to_string(),
                Without::Unset => "—".to_string(),
                Without::Bool(v) => format!("`{v}`"),
                Without::Int(v) => format!("`{v}`"),
            };
            let expect = f.expect.split_once(": ").map_or(f.expect, |(_, what)| what);
            let value = match f.kind {
                Kind::Bool => "`true` or `false`".to_string(),
                Kind::Int { .. } | Kind::Choice(_) => cell(expect),
                Kind::Text(_) => format!("string: {}", cell(expect)),
                Kind::List { .. } => format!("list: {}", cell(expect)),
            };
            let mut meaning = format!("{}.", cell(d.text));
            if let Some(needs) = d.needs {
                let _ = write!(meaning, " Needs `{}`.", needs.replace(" | ", "` or `"));
            }
            match f.kind {
                Kind::Text(_) if !d.example.is_empty() => {
                    let _ = write!(meaning, " Example: `{} = {:?}`", f.key, d.example[0]);
                }
                Kind::List { .. } if !d.example.is_empty() => {
                    let _ = write!(meaning, " Example: `{} = {:?}`", f.key, d.example);
                }
                _ => {}
            }
            let _ = writeln!(out, "| `{}` | {level} | {default} | {value} | {meaning} |", f.key);
        }
    }
    out
}

#[test]
fn reference_is_generated() {
    let path = root().join(REFERENCE);
    let text = reference();
    if std::env::var_os("WSOS_UPDATE_DOCS").is_some() {
        fs::write(&path, &text).unwrap();
        return;
    }
    assert!(
        read(&path) == text,
        "{REFERENCE} is out of date: WSOS_UPDATE_DOCS=1 cargo test -p wsos-manifest --test docs"
    );
}

/// Команды консоли существуют, а их параметры есть в справке.
#[test]
fn console_commands_exist() {
    let source = read(&root().join("kernel/src/console.rs"));
    let help = &source[source.find("const HELP").unwrap()..source.find("const MAX_LINE").unwrap()];
    let mut checked = 0;
    for (page, text) in pages() {
        for part in text.split("ssh HOST ").skip(1) {
            let line = part.trim_start_matches('"');
            let end = line.find(['`', '"', '<', '>', '|', ';', '\n']).unwrap_or(line.len());
            let line = line[..end].split(" #").next().unwrap();
            let line = line.trim_end_matches('\\').trim();
            if line == "…" || line == "help" || line == "command" {
                continue;
            }
            let call = parse(line).unwrap_or_else(|e| panic!("{page}: ssh HOST {line}: {}", e.text));
            assert!(
                !call.command.args.is_empty() || call.args().is_empty(),
                "{page}: ssh HOST {line}: {}",
                call.command.usage()
            );
            // Слова после --why и --grep — чужие.
            let own = line.split(" --why ").next().unwrap();
            for flag in own.split_whitespace().filter(|w| w.starts_with("--")) {
                assert!(help.contains(flag), "{page}: ssh HOST {line}: {flag} is not in help");
            }
            checked += 1;
        }
    }
    assert!(checked > 200, "{checked}");
}

/// Команды `wsos` и их параметры есть в справке программы.
#[test]
fn wsos_commands_exist() {
    let source = read(&root().join("cli/src/main.rs"));
    let mut commands: BTreeMap<&str, String> = BTreeMap::new();
    let mut now: Vec<&str> = Vec::new();
    for line in source.lines() {
        // Строка справки с командой: два пробела, `wsos`, слово.
        if let Some(rest) = line.strip_prefix("  wsos ") {
            now = vec![rest.split(' ').next().unwrap()];
        } else if !line.starts_with(' ') && !line.is_empty() {
            now.clear();
        }
        for name in &now {
            commands.entry(name).or_default().push_str(&format!("{line}\n"));
        }
    }
    assert!(commands.len() > 25, "{commands:?}");
    let mut checked = 0;
    for (page, text) in pages() {
        let text = text.replace("\\\n", " ");
        for (at, _) in text.match_indices("wsos ") {
            let start = text[..at].strip_suffix("tools/").map_or(at, str::len);
            let before = &text[..start];
            // Команда — в коде: после ` или в начале строки блока.
            let line_start = before.rfind('\n').map_or(0, |i| i + 1);
            let line = &before[line_start..];
            let fenced = text[..line_start].lines().filter(|l| l.trim_start().starts_with("```")).count() % 2 == 1;
            let quoted = line.matches('`').count() % 2 == 1 && line.ends_with('`');
            let command = line.split_whitespace().all(|w| w.contains('=') || w == "wsl" || w == "--")
                || line.trim_end().ends_with("$WSOS/");
            if !(quoted || fenced && command) {
                continue;
            }
            let rest = &text[at + 5..];
            let end = rest.find(['`', '\n', '|', ';', '<', '>']).unwrap_or(rest.len());
            let mut words = rest[..end].split_whitespace();
            let Some(name) = words.next().filter(|n| n.starts_with(|c: char| c.is_ascii_lowercase())) else { continue };
            if name == "help" {
                continue;
            }
            let usage = commands.get(name).unwrap_or_else(|| panic!("{page}: no command wsos {name}"));
            for flag in words.filter(|w| w.starts_with("--") && w.len() > 2) {
                let flag = flag.trim_end_matches(['.', ',']);
                assert!(usage.contains(flag), "{page}: wsos {name} has no {flag}");
            }
            checked += 1;
        }
    }
    assert!(checked > 100, "{checked}");
}

/// Блоки ```toml — целые манифесты, их принимает разбор. Правила `wsos-out`
/// помечены ```text, а в `docs/technical/` и руководствах по шлюзу бывают
/// выдержки: их здесь нет.
#[test]
fn manifests_parse() {
    let excerpts = ["docs/EXTERNAL-APIS.md"];
    let mut checked = 0;
    for (page, text) in pages() {
        if page.starts_with("docs/technical/") || excerpts.contains(&page.as_str()) {
            continue;
        }
        for block in text.split("```toml\n").skip(1) {
            let block = &block[..block.find("```").unwrap()];
            if let Err(e) = Manifest::parse(block) {
                panic!("{page}: {e:?}\n{block}");
            }
            checked += 1;
        }
    }
    assert!(checked > 30, "{checked}");
}

/// Якорь заголовка, как у GitHub.
fn anchor(title: &str) -> String {
    let mut plain = String::new();
    let mut rest = title;
    // Ссылка в заголовке: остаётся её текст.
    while let Some((before, tail)) = rest.split_once("](") {
        plain.push_str(&before.replacen('[', "", 1));
        rest = tail.split_once(')').map_or("", |(_, r)| r);
    }
    plain.push_str(rest);
    let kept = plain.trim().to_lowercase();
    let kept = kept.chars().filter(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_'));
    kept.map(|c| if c == ' ' { '-' } else { c }).collect()
}

fn anchors(text: &str) -> BTreeSet<String> {
    let (mut found, mut fenced) = (BTreeSet::new(), false);
    for line in text.lines() {
        fenced ^= line.trim_start().starts_with("```");
        if !fenced && line.starts_with('#') {
            let base = anchor(line.trim_start_matches('#'));
            let mut name = base.clone();
            let mut n = 0;
            while !found.insert(name.clone()) {
                n += 1;
                name = format!("{base}-{n}");
            }
        }
    }
    found
}

/// Ссылки ведут к файлам и заголовкам, которые есть; скрипты `tools/` — тоже.
#[test]
fn links_lead_somewhere() {
    let root = root();
    let mut broken = Vec::new();
    for (page, text) in pages() {
        let dir = root.join(&page).parent().unwrap().to_path_buf();
        for part in text.split("](").skip(1) {
            let Some(end) = part.find([')', '\n']) else { continue };
            let link = &part[..end];
            if link.contains("://") || link.contains(' ') || link.is_empty() {
                continue;
            }
            let (file, name) = link.split_once('#').map_or((link, None), |(f, a)| (f, Some(a)));
            let path = if file.is_empty() { root.join(&page) } else { dir.join(file) };
            if !path.exists() {
                broken.push(format!("{page}: {link}: no such file"));
            } else if let Some(name) = name.filter(|_| path.extension().is_some_and(|e| e == "md"))
                && !anchors(&read(&path)).contains(name)
            {
                broken.push(format!("{page}: {link}: no such heading"));
            }
        }
        for (at, _) in text.match_indices("tools/") {
            let word = &text[at..];
            let end = word.find(|c: char| !(c.is_ascii_alphanumeric() || "/._-".contains(c)));
            let word = word[..end.unwrap_or(word.len())].trim_end_matches('.');
            if starts(&text, at) && !root.join(word).exists() {
                broken.push(format!("{page}: {word}: no such file"));
            }
        }
    }
    assert!(broken.is_empty(), "{}", broken.join("\n"));
}

/// Каждая страница есть в оглавлении; внутренних документов у читателя нет.
#[test]
fn index_is_complete() {
    let index = read(&root().join("docs/README.md"));
    for (page, text) in pages() {
        assert!(!text.contains(concat!("dev-", "docs")), "{page}: refers to internal documents");
        if let Some(name) = page.strip_prefix("docs/").filter(|n| *n != "README.md") {
            assert!(index.contains(&format!("({name})")), "{page} is not in docs/README.md");
        }
    }
}
