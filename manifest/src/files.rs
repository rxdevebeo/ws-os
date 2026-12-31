//! Файлы выпуска через входную точку: `root` (или `alias`), `index`,
//! `try_files`, `expires` у `server` и `location` (п. 2).
//!
//! Отличия от nginx:
//!
//! - каталог — только внутри `/app`, но не сам `/app`: там лежит код;
//! - имя, которое начинается с точки (`.env`, `.git/`), не отдаётся, кроме
//!   `.well-known`;
//! - исходники и настройки ([`SOURCES`]) не отдаются, пока окончание не
//!   названо в `serve_files`: запрос к ним — как к имени с точки;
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
const MAX_LIST: usize = crate::fields::most("server", "index");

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
    /// Окончания из [`SOURCES`], которые всё же отдаются (`serve_files`).
    pub serve: Vec<&'static str>,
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

/// Окончания исходников, настроек, баз и ключей. `.js` и `.map` — обычные файлы
/// сайта.
pub const SOURCES: &[&str] = &[
    ".php", ".php5", ".phtml", ".phar", ".inc", ".py", ".rb", ".env", ".ini", ".conf", ".toml",
    ".yml", ".yaml", ".sql", ".sqlite", ".sqlite3", ".log", ".pem", ".key", ".p12", ".pfx",
];
/// Окончания копий: `db.php.bak` и `dump.sql.gz` — те же исходники.
const COPIES: &[&str] = &[
    "~", ".bak", ".old", ".orig", ".save", ".swp", ".gz", ".br", ".zst",
];

/// `name` без окончания `end`; регистр букв не важен.
fn without<'a>(name: &'a str, end: &str) -> Option<&'a str> {
    let at = name.len().checked_sub(end.len())?;
    let tail = name.get(at..)?;
    tail.eq_ignore_ascii_case(end).then(|| &name[..at])
}

/// Окончание исходника у файла `path`, само или под окончаниями копий.
pub fn source(path: &str) -> Option<&'static str> {
    let mut name = path.rsplit('/').next().unwrap_or(path);
    loop {
        if let Some(end) = SOURCES.iter().find(|end| without(name, end).is_some()) {
            return Some(end);
        }
        name = COPIES.iter().find_map(|end| without(name, end))?;
    }
}

/// Имя с точки в пути запроса, кроме `/.well-known/` (RFC 8615).
fn hidden(path: &str) -> bool {
    path.split('/')
        .any(|seg| seg.starts_with('.') && seg != ".well-known")
}

impl Files {
    /// Файл `path` — исходник, который не отдаётся.
    pub fn withheld(&self, path: &str) -> bool {
        source(path).is_some_and(|end| !self.serve.contains(&end))
    }

    /// Файл для пути запроса (`server::normalize_path`: раскрыт, без `..`).
    pub fn resolve(&self, path: &[u8], mut entry: impl FnMut(&str) -> Entry) -> Found {
        let rel = path
            .get(self.strip.saturating_sub(1)..)
            .and_then(|p| core::str::from_utf8(p).ok())
            .filter(|p| p.starts_with('/') && !hidden(p) && !self.withheld(p));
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

/// Страница из выпуска для ответа с ошибкой (`error_page`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorPage {
    /// Коды ответов входной точки; [`QUARANTINE`] — программа в карантине.
    pub codes: Vec<u16>,
    /// Абсолютный путь внутри `/app`.
    pub file: String,
}

/// Место карантина среди кодов [`ErrorPage`].
pub const QUARANTINE: u16 = 1;
/// Ошибки, которые отвечает сама входная точка вместо программы.
const PAGE_CODES: [u16; 4] = [429, 502, 503, 504];

/// `error_page`: коды и `quarantine`, последним — файл.
pub fn parse_error_page(s: &str) -> Option<ErrorPage> {
    let mut toks: Vec<&str> = s.split_ascii_whitespace().collect();
    let file = toks.pop()?;
    let html = file.rsplit_once('.').is_some_and(|(_, end)| end == "html" || end == "htm");
    if !clean(file) || !file.starts_with("/app/") || hidden(file) || !html {
        return None;
    }
    let mut codes = Vec::new();
    for t in toks {
        let code = match t {
            "quarantine" => QUARANTINE,
            _ => t.parse().ok().filter(|c| PAGE_CODES.contains(c))?,
        };
        if codes.contains(&code) {
            return None;
        }
        codes.push(code);
    }
    (!codes.is_empty()).then(|| ErrorPage { codes, file: file.to_string() })
}

/// Файл страницы для кода. Карантин без своей страницы — как 503.
pub fn error_page(pages: &[ErrorPage], code: u16) -> Option<&str> {
    let of = |code| pages.iter().find(|p| p.codes.contains(&code));
    let page = of(code).or_else(|| (code == QUARANTINE).then(|| of(503)).flatten());
    page.map(|p| p.file.as_str())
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
    let serve = keys.list("serve_files")?;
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
            if let Some((_, l)) = serve {
                return Err(err(l, "serve_files needs root or alias in the same section"));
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
    let serve = match serve {
        None => Vec::new(),
        Some((list, l)) => {
            let known = |end: &String| SOURCES.iter().copied().find(|s| s == end);
            let ends: Option<Vec<_>> = list.iter().map(known).collect();
            ends.ok_or(keys.bad("serve_files", l))?
        }
    };
    // Исходник, названный в манифесте, никогда бы не ответил.
    let withheld = |name: &str| source(name).is_some_and(|end| !serve.contains(&end));
    let index = match index {
        None => alloc::vec!["index.html".to_string()],
        Some((list, l)) => {
            if !list.iter().all(|n| index_name(n)) {
                return Err(keys.bad("index", l));
            }
            if list.iter().any(|n| withheld(n)) {
                return Err(err(
                    l,
                    "index: source files (.php, .py, ...) are not served: pass them to the program with try_files = \"$uri $uri/ @program\"",
                ));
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
            let (tries, last, name) = parse_try_files(&v).ok_or(keys.bad("try_files", l))?;
            if strip != 0 && matches!(last, Last::File(_)) {
                return Err(err(
                    l,
                    "try_files: the last \"/file\" needs root, not alias",
                ));
            }
            let named = match &last {
                Last::File(f) => withheld(f),
                _ => false,
            };
            if named || tries.iter().any(|t| matches!(t, Try::Uri(end) if withheld(end))) {
                return Err(err(
                    l,
                    "try_files: source files (.php, .py, ...) are not served: pass them to the program with \"@program\"",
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
            serve,
        },
        program,
    )))
}
