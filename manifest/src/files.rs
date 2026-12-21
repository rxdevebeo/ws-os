//! Файлы выпуска через входную точку: `root` (или `alias`), `index`,
//! `try_files`, `expires` у `server` и `location` (п. 2).
//!
//! Отличия от nginx:
//!
//! - каталог — только внутри `/app`, но не сам `/app`: там лежит код;
//! - имя, которое начинается с точки (`.env`, `.git/`), не отдаётся, кроме
//!   `.well-known`;
//! - последний параметр `try_files` — `=КОД`, `/файл` под `root` или
//!   `@программа` (у nginx — именованный `location`);
//! - без `expires` ответ идёт с `Cache-Control: no-cache`: браузер
//!   переспрашивает по `ETag`.
//!
//! Здесь — разбор ключей и выбор файла по пути запроса; сами файлы читает
//! ядро (`kernel/src/assets.rs`).

use crate::Keys;
use crate::toml::Error;
use alloc::string::{String, ToString as _};
use alloc::vec::Vec;

/// Наибольшая длина `root` и файла `try_files`.
const MAX_PATH: usize = 256;
/// Имён в `index` и шагов в `try_files`.
const MAX_LIST: usize = 8;

/// Шаг `try_files`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Try {
    /// `$uri` с окончанием: `$uri`, `$uri.html`.
    Uri(String),
    /// `$uri/`: файл `index` в каталоге.
    Dir,
}

/// Последний параметр `try_files`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Last {
    /// `=404`.
    Status(u16),
    /// `/index.html` — файл под `root`.
    File(String),
    /// `@app` — программа (индекс в `Manifest::programs`).
    Program(usize),
}

/// Каталог файлов блока.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Files {
    /// Каталог без `/` в конце.
    pub root: String,
    /// Байт пути запроса, которые `alias` отбрасывает (0 — `root`).
    pub strip: usize,
    pub index: Vec<String>,
    pub tries: Vec<Try>,
    pub last: Last,
}

/// Что лежит по пути в файловой системе выпуска.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    File,
    Dir,
    Missing,
}

/// Чем ответить на запрос.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// Файл; `fallback` — взят из последнего параметра `try_files`.
    File {
        path: String,
        fallback: bool,
    },
    /// Каталог без `/` в конце: перенаправить на путь с `/`.
    Slash,
    Program(usize),
    Status(u16),
}

/// Имя с точки в пути запроса, кроме `/.well-known/` (RFC 8615).
fn hidden(path: &str) -> bool {
    path.split('/')
        .any(|seg| seg.starts_with('.') && seg != ".well-known")
}

impl Files {
    /// Файл для пути запроса (`server::normalize_path`: раскрыт, без `..`).
    pub fn resolve(&self, path: &[u8], mut entry: impl FnMut(&str) -> Entry) -> Found {
        let rel = path
            .get(self.strip.saturating_sub(1)..)
            .and_then(|p| core::str::from_utf8(p).ok())
            .filter(|p| p.starts_with('/') && !hidden(p));
        let Some(rel) = rel else {
            return match &self.last {
                Last::Program(i) => Found::Program(*i),
                Last::Status(code) => Found::Status(*code),
                Last::File(_) => Found::Status(404),
            };
        };
        let full = alloc::format!("{}{rel}", self.root);
        let dir = rel.ends_with('/');
        for t in &self.tries {
            match t {
                Try::Uri(_) if dir => {}
                Try::Uri(suffix) => {
                    let path = alloc::format!("{full}{suffix}");
                    if entry(&path) == Entry::File {
                        return Found::File {
                            path,
                            fallback: false,
                        };
                    }
                }
                Try::Dir if !dir && entry(&full) != Entry::Dir => {}
                Try::Dir => {
                    let base = full.trim_end_matches('/');
                    let index = self
                        .index
                        .iter()
                        .map(|name| alloc::format!("{base}/{name}"))
                        .find(|p| entry(p) == Entry::File);
                    match index {
                        Some(path) if dir => {
                            return Found::File {
                                path,
                                fallback: false,
                            };
                        }
                        Some(_) => return Found::Slash,
                        None => {}
                    }
                }
            }
        }
        match &self.last {
            Last::Program(i) => Found::Program(*i),
            Last::Status(code) => Found::Status(*code),
            Last::File(f) => {
                let path = alloc::format!("{}{f}", self.root);
                if entry(&path) == Entry::File {
                    Found::File {
                        path,
                        fallback: true,
                    }
                } else {
                    Found::Status(404)
                }
            }
        }
    }
}

/// Абсолютный путь без `.`, `..` и пустых компонентов, без `/` в конце.
fn clean(p: &str) -> bool {
    p.len() <= MAX_PATH
        && p.bytes().all(|b| b.is_ascii_graphic() && b != b'\\')
        && p.strip_prefix('/')
            .is_some_and(|rest| rest.split('/').all(|seg| !matches!(seg, "" | "." | "..")))
}

/// Каталог внутри `/app`.
pub fn parse_root(s: &str) -> Option<String> {
    let p = s.strip_suffix('/').unwrap_or(s);
    (clean(p) && p.starts_with("/app/")).then(|| p.to_string())
}

/// `try_files`: шаги, последний параметр и имя программы, если он `@имя`
/// (индекс находит разбор манифеста).
pub fn parse_try_files(s: &str) -> Option<(Vec<Try>, Last, Option<String>)> {
    let mut toks: Vec<&str> = s.split_ascii_whitespace().collect();
    let last = toks.pop()?;
    if toks.is_empty() || toks.len() > MAX_LIST {
        return None;
    }
    let mut tries = Vec::new();
    for t in toks {
        let suffix = t.strip_prefix("$uri")?;
        let t = match suffix {
            "/" => Try::Dir,
            "" => Try::Uri(String::new()),
            s if s.len() <= 16
                && s.len() > 1
                && s.starts_with('.')
                && s[1..].bytes().all(|b| b.is_ascii_alphanumeric()) =>
            {
                Try::Uri(s.to_string())
            }
            _ => return None,
        };
        if tries.contains(&t) {
            return None;
        }
        tries.push(t);
    }
    if let Some(code) = last.strip_prefix('=') {
        let code = (code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit()))
            .then(|| code.parse::<u16>().ok())
            .flatten()
            .filter(|c| (400..=599).contains(c) && *c != 444)?;
        Some((tries, Last::Status(code), None))
    } else if let Some(name) = last.strip_prefix('@') {
        (!name.is_empty()).then(|| (tries, Last::Program(usize::MAX), Some(name.to_string())))
    } else {
        (clean(last) && !hidden(last)).then(|| (tries, Last::File(last.to_string()), None))
    }
}

/// `expires`: секунды хранения; `max` — год и `immutable`, `epoch` — 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expires {
    Epoch,
    Max,
    Seconds(u32),
}

impl Expires {
    /// `epoch`, `max` или время nginx с точностью до секунды (`1h`, `30d`).
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "epoch" => return Some(Self::Epoch),
            "max" => return Some(Self::Max),
            _ => {}
        }
        let secs = if let Some(days) = s.strip_suffix('d') {
            (!days.is_empty() && days.len() <= 4 && days.bytes().all(|b| b.is_ascii_digit()))
                .then(|| days.parse::<u64>().ok())
                .flatten()?
                * 86_400
        } else {
            let ms = crate::server::parse_time_ms(s)?;
            if ms % 1000 != 0 {
                return None;
            }
            ms / 1000
        };
        (1..=31_536_000)
            .contains(&secs)
            .then_some(Self::Seconds(secs as u32))
    }

    /// Значение `Cache-Control`.
    pub fn cache_control(self) -> String {
        match self {
            Self::Epoch => "no-cache".to_string(),
            Self::Max => "public, max-age=31536000, immutable".to_string(),
            Self::Seconds(n) => alloc::format!("public, max-age={n}"),
        }
    }
}

/// Имя файла `index`.
fn index_name(s: &str) -> bool {
    !s.contains('/') && !s.starts_with('.') && clean(&alloc::format!("/{s}"))
}

/// Ключи `root`, `alias`, `index`, `try_files` блока и программа из
/// `try_files` со строкой, где она названа. `strip` у `alias` ставит разбор
/// `location`. `busy` — у блока уже есть `proxy_pass` или `return`.
pub(crate) fn files(
    keys: &mut Keys,
    busy: bool,
) -> Result<Option<(Files, crate::server::Pending)>, Error> {
    let err = |line, msg| Error { line, msg };
    let root = keys.string("root")?;
    let alias = keys.string("alias")?;
    let index = keys.list("index")?;
    let tries = keys.string("try_files")?;
    let (dir, line, strip) = match (root, alias) {
        (Some(_), Some((_, l))) => return Err(err(l, "root and alias exclude each other")),
        (Some((v, l)), None) => (v, l, 0),
        (None, Some((v, l))) => {
            if !v.ends_with('/') {
                return Err(err(l, "alias: the directory ends with /"));
            }
            (v, l, usize::MAX)
        }
        (None, None) => {
            if let Some((_, l)) = index {
                return Err(err(l, "index needs root or alias in the same section"));
            }
            if let Some((_, l)) = tries {
                return Err(err(l, "try_files needs root or alias in the same section"));
            }
            return Ok(None);
        }
    };
    if busy {
        return Err(err(
            line,
            "root (alias) excludes proxy_pass and return in one section: use try_files = \"$uri @program\"",
        ));
    }
    let root = parse_root(&dir).ok_or(err(
        line,
        "root, alias: a directory inside /app (\"/app/public\"), not /app itself, up to 256",
    ))?;
    let index = match index {
        None => alloc::vec!["index.html".to_string()],
        Some((list, l)) => {
            if list.is_empty() || list.len() > MAX_LIST || !list.iter().all(|n| index_name(n)) {
                return Err(err(l, "index: 1..8 file names without / (\"index.html\")"));
            }
            list
        }
    };
    let (tries, last, program) = match tries {
        None => (
            alloc::vec![Try::Uri(String::new()), Try::Dir],
            Last::Status(404),
            None,
        ),
        Some((v, l)) => {
            let (tries, last, name) = parse_try_files(&v).ok_or(err(
                l,
                "try_files: \"$uri\", \"$uri.html\", \"$uri/\", then \"=404\", \"/file\" or \"@program\"",
            ))?;
            if strip != 0 && matches!(last, Last::File(_)) {
                return Err(err(
                    l,
                    "try_files: the last \"/file\" needs root, not alias",
                ));
            }
            (tries, last, name.map(|n| (n, l)))
        }
    };
    Ok(Some((
        Files {
            root,
            strip,
            index,
            tries,
            last,
        },
        program,
    )))
}
