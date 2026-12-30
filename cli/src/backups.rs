//! `wsos backups`: копии тома `/data` или хранилища `/db` с историей — на
//! приёмнике, а не на сервере.
//!
//! Приёмник сам забирает выгрузку (`ssh HOST volume export`) ключом
//! `role=backup`: у сервера нет ни адреса, ни ключа приёмника, поэтому прежние
//! копии он не удалит и не перезапишет, даже захваченный целиком.
//!
//! Копия — `ГГГГММДДTЧЧММССZ.tar` и описание `.json` рядом. Содержимому архива
//! доверия нет: его могла писать захваченная программа. Имена из архива путями
//! на диске не становятся, ссылки не раскрываются, базы проверяются прямо в
//! архиве ([`Db::check`]).

use crate::bundle::hex;
use crate::console::Console;
use crate::drill::is_stamp;
use crate::json::Value;
use crate::sqlite::{self, Bytes, Db};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{ErrorKind, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use wsos_manifest::json::Json;
use wsos_manifest::tls::{civil_from_days, days_from_civil};

const CHUNK: usize = 1 << 20;
/// Непригодные копии хранятся для разбора, но пригодных не вытесняют.
const KEEP_BAD: usize = 3;
/// Таблиц одной базы в описании.
const TABLES: usize = 200;
const DAY: i64 = 86_400;
/// Архив начат, а выгрузка кончилась ошибкой.
const CUT: &str = "the archive is not whole: the connection broke, or files are damaged on the server; the reason is in its log";
/// Настолько часы могут уйти назад при обычной сверке, секунд.
const AHEAD: i64 = 300;

/// Сколько копий оставить: последних и по одной на день, неделю и месяц.
pub struct Steps {
    pub last: usize,
    pub days: usize,
    pub weeks: usize,
    pub months: usize,
}

pub struct Pull<'a> {
    pub host: &'a str,
    pub db: bool,
    pub steps: Steps,
    pub max_gib: f64,
    pub reserve_gib: f64,
    /// Каталог продолжают копиями другого сервера.
    pub moved: bool,
}

/// Строка с сервера — без управляющих символов терминала.
fn clean(text: &str) -> String {
    let turns = |c| matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    text.chars().take(300).map(|c| if c.is_control() || turns(c) { '?' } else { c }).collect()
}

fn at(path: &Path, e: impl std::fmt::Display) -> String {
    format!("{}: {e}", path.display())
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

fn stamp(t: i64) -> String {
    let (y, m, d) = civil_from_days(t.div_euclid(DAY));
    let s = t.rem_euclid(DAY);
    format!("{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z", s / 3600, s % 3600 / 60, s % 60)
}

fn time_of(name: &str) -> Option<i64> {
    if !is_stamp(name) {
        return None;
    }
    let n = |a: usize, b: usize| name[a..b].parse::<i64>().ok();
    let days = days_from_civil(n(0, 4)?, n(4, 6)?, n(6, 8)?);
    let t = days * DAY + n(9, 11)? * 3600 + n(11, 13)? * 60 + n(13, 15)?;
    // Небывалая дата дала бы другое имя.
    (stamp(t) == name).then_some(t)
}

/// Файл копии в описании.
#[derive(Debug, Clone, Default, PartialEq)]
struct Item {
    link: Option<String>,
    /// Вид ссылки: жёсткая или символическая; в описаниях прежних версий его
    /// нет.
    hard: Option<bool>,
    size: u64,
    sha256: String,
    /// Таблицы базы и сколько в них строк.
    rows: BTreeMap<String, u64>,
    /// Свободные страницы базы, байт; в описаниях прежних версий их нет.
    free: u64,
    error: Option<String>,
}

/// Хранилище, из которого копия.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
enum Store {
    #[default]
    Data,
    Db,
    /// Описание потеряно, а по архиву не видно.
    Unknown,
}

impl Store {
    fn of(db: bool) -> Store {
        if db { Store::Db } else { Store::Data }
    }

    fn name(self) -> &'static str {
        match self {
            Store::Data => "data",
            Store::Db => "db",
            Store::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
struct About {
    ok: bool,
    why: Vec<String>,
    size: u64,
    sha256: String,
    files: BTreeMap<String, Item>,
    databases: u64,
    store: Store,
    /// Откуда копия; в описаниях прежних версий пусто.
    host: String,
    verified: u64,
}

impl About {
    /// `None` — описания нет или оно испорчено: о копии ничего не известно.
    /// Ошибка — файл есть, но его не прочитать: в нём может быть целая сумма.
    fn read(path: &Path) -> Result<Option<About>, String> {
        match fs::read(path) {
            Ok(text) => Ok(std::str::from_utf8(&text).ok().and_then(About::parse)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(at(path, e)),
        }
    }

    fn parse(text: &str) -> Option<About> {
        let v = Value::parse(text).ok()?;
        let Value::Bool(ok) = *v.get("ok") else { return None };
        let number = |v: &Value| match v {
            Value::Num(n) => n.parse().unwrap_or(0),
            _ => 0,
        };
        let text = |v: &Value| v.str().unwrap_or_default().to_string();
        let mut files = BTreeMap::new();
        // Без списка файлов копия выглядела бы пустой.
        let Value::Obj(all) = v.get("files") else { return None };
        {
            for (path, f) in all {
                let rows = match f.get("rows") {
                    Value::Obj(rows) => rows.iter().map(|(t, n)| (t.clone(), number(n))).collect(),
                    _ => BTreeMap::new(),
                };
                let item = Item {
                    link: f.get("link").str().map(String::from),
                    hard: match f.get("hard") {
                        Value::Bool(hard) => Some(*hard),
                        _ => None,
                    },
                    size: number(f.get("size")),
                    sha256: text(f.get("sha256")),
                    rows,
                    free: number(f.get("free")),
                    error: f.get("error").str().map(String::from),
                };
                files.insert(path.clone(), item);
            }
        }
        Some(About {
            ok,
            why: v.get("why").items().iter().map(text).collect(),
            size: number(v.get("size")),
            sha256: text(v.get("sha256")),
            files,
            databases: number(v.get("databases")),
            // В описаниях прежних версий поля нет: тогда был только `/data`.
            store: match v.get("store").str() {
                Some("db") => Store::Db,
                Some("unknown") => Store::Unknown,
                _ => Store::Data,
            },
            host: text(v.get("host")),
            verified: number(v.get("verified")),
        })
    }

    fn json(&self) -> String {
        let mut j = Json::object();
        j.key("ok").bool(self.ok).key("why").strs(&self.why);
        j.key("size").num(self.size).key("sha256").str(&self.sha256);
        j.key("databases").num(self.databases).key("verified").num(self.verified);
        j.key("store").str(self.store.name());
        if !self.host.is_empty() {
            j.key("host").str(&self.host);
        }
        j.key("files").obj(|j| {
            for (path, f) in &self.files {
                j.key(path).obj(|j| {
                    if let Some(link) = &f.link {
                        j.key("link").str(link);
                        if let Some(hard) = f.hard {
                            j.key("hard").bool(hard);
                        }
                        return;
                    }
                    j.key("size").num(f.size).key("sha256").str(&f.sha256);
                    if !f.rows.is_empty() {
                        j.key("rows").obj(|j| {
                            for (t, n) in &f.rows {
                                j.key(t).num(n);
                            }
                        });
                    }
                    if f.free != 0 {
                        j.key("free").num(f.free);
                    }
                    if let Some(e) = &f.error {
                        j.key("error").str(e);
                    }
                });
            }
        });
        j.end()
    }

    fn write(&self, path: &Path) -> Result<(), String> {
        let part = path.with_extension("json.part");
        let put = || {
            let mut f = File::create(&part)?;
            f.write_all(self.json().as_bytes())?;
            f.sync_all()?;
            fs::rename(&part, path)
        };
        put().map_err(|e| at(path, e))
    }

    /// То же описание после неудачной проверки.
    fn failed(&self, why: &str) -> About {
        About { ok: false, why: vec![clean(why)], verified: now() as u64, ..self.clone() }
    }

    /// Строка о проверке; `false` — копия не годна.
    fn report(&self, name: &str) -> bool {
        if self.ok {
            println!("{name}: good, {} files, {} databases checked", self.files.len(), self.databases);
        } else {
            eprintln!("{name}: BAD: {}", self.why.join("; "));
        }
        self.ok
    }
}

/// Область программы, к которой относится файл копии.
fn area_of(path: &str, store: Store) -> &str {
    let mut parts = path.split('/');
    match (parts.next(), parts.next()) {
        (Some(".apps"), next) => next.unwrap_or_default(),
        // В копии /db области — в корне архива.
        (Some(first), Some(_)) if store == Store::Db => first,
        _ => "",
    }
}

/// Место файла в архиве.
#[derive(Clone, Copy)]
struct Place {
    at: u64,
    len: u64,
}

/// Файлы архива, сколько среди них баз и что с базами не так.
type Checked = (BTreeMap<String, Item>, u64, Vec<String>);

/// Разбирает архив целиком: файлы с суммами, базы — с проверкой.
fn inspect(path: &Path, seconds: u64) -> Result<Checked, String> {
    let mut file = File::open(path).map_err(|e| e.to_string())?;
    let size = file.metadata().map_err(|e| e.to_string())?.len();
    let mut end = Vec::new();
    let tail = file.seek(SeekFrom::Start(size.saturating_sub(1024)));
    tail.and_then(|_| file.read_to_end(&mut end)).map_err(|e| e.to_string())?;
    if end != wsos_tar::END {
        return Err("the archive is cut short: it has no end".into());
    }
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let (mut files, places, aliases) = entries(&mut file)?;
    let mut bad = Vec::new();
    let mut databases = 0;
    for (path, place) in places.iter().filter(|(p, _)| !aliases.contains_key(*p)) {
        let part = |p: Option<&Place>| match p {
            Some(p) => Bytes::Part { file: &file, at: p.at, len: p.len },
            None => Bytes::NONE,
        };
        if !is_database(&file, *place)? {
            continue;
        }
        databases += 1;
        // Журнал лежит рядом с тем именем, под которым базу открывает
        // программа, а у жёсткой ссылки их несколько.
        let journal = |name: &str| ["-wal", "-journal"].iter().any(|t| places.contains_key(&format!("{name}{t}")));
        let more = aliases.iter().filter(|(_, to)| *to == path).map(|(name, _)| name);
        let name = std::iter::once(path).chain(more).find(|n| journal(n)).unwrap_or(path);
        let near = |tail: &str| part(places.get(&format!("{name}{tail}")));
        let until = Instant::now() + Duration::from_secs(seconds);
        // Без журнала копия базы, снятая посреди записи, неполна.
        let checked = Db::open_until(part(Some(place)), near("-wal"), near("-journal"), Some(until))
            .and_then(|db| Ok((db.check(until)?, db.space()?.free)));
        let item = files.get_mut(path).expect("every place has its file");
        match checked {
            Ok((rows, free)) => {
                item.free = free;
                let shown = rows.into_iter().take(TABLES);
                item.rows = shown.map(|(t, n)| (clean(&t).chars().take(100).collect(), n)).collect();
            }
            Err(e) => {
                bad.push(format!("{}: {}", clean(path), clean(&e)));
                item.error = Some(clean(&e));
            }
        }
    }
    Ok((files, databases, bad))
}

fn is_database(file: &File, place: Place) -> Result<bool, String> {
    let head = Bytes::Part { file, at: place.at, len: place.len }.read(0, sqlite::MAGIC.len())?;
    Ok(head.is_some_and(|h| h == sqlite::MAGIC))
}

/// Файлы, места данных и имена, под которыми те же данные лежат ещё раз.
type Found = (BTreeMap<String, Item>, BTreeMap<String, Place>, BTreeMap<String, String>);

/// Файлы архива с суммами и местами данных.
fn entries(file: &mut File) -> Result<Found, String> {
    let (mut files, mut places) = (BTreeMap::new(), BTreeMap::new());
    let mut reader = wsos_tar::Reader::new();
    let mut open: Option<(String, u64, Sha256)> = None;
    let mut close = |open: &mut Option<(String, u64, Sha256)>| {
        if let Some((path, size, sum)) = open.take() {
            let item: &mut Item = files.entry(path).or_default();
            (item.size, item.sha256) = (size, hex(&sum.finalize()));
        }
    };
    let mut names = BTreeSet::new();
    let mut links = Vec::new();
    let mut buf = vec![0u8; CHUNK];
    let mut before = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 && reader.finished() {
            break;
        }
        if n == 0 {
            return Err("the archive is cut short".into());
        }
        let mut input = &buf[..n];
        loop {
            let left = input.len();
            match reader.next(&mut input).map_err(|e| format!("the archive is not readable: {}", e.0))? {
                wsos_tar::Event::Entry(e) => {
                    close(&mut open);
                    if !names.insert(e.path.clone()) {
                        return Err(format!("a name is in the archive twice: {}", clean(&e.path)));
                    }
                    match e.kind {
                        wsos_tar::Kind::File(size) => open = Some((e.path, size, Sha256::new())),
                        wsos_tar::Kind::Symlink(to) => links.push((e.path, to, false)),
                        wsos_tar::Kind::Link(to) => links.push((e.path, to, true)),
                        wsos_tar::Kind::Dir => {}
                    }
                }
                wsos_tar::Event::Data(data) => {
                    if let Some((path, size, sum)) = &mut open {
                        // Данные файла в архиве — одним куском.
                        let from = before + (n - left) as u64;
                        places.entry(path.clone()).or_insert(Place { at: from, len: *size });
                        sum.update(data);
                    }
                }
                wsos_tar::Event::More | wsos_tar::Event::End => break,
            }
        }
        before += n as u64;
    }
    close(&mut open);
    let mut aliases = BTreeMap::new();
    for (path, to, hard) in links {
        if hard && let Some(place) = places.get(&to).copied() {
            places.insert(path.clone(), place);
            // Ссылка на ссылку — имя того же первого файла.
            let first = aliases.get(&to).unwrap_or(&to).clone();
            aliases.insert(path.clone(), first);
        }
        files.insert(path, Item { link: Some(to), hard: Some(hard), ..Item::default() });
    }
    Ok((files, places, aliases))
}

fn digest(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| at(path, e))?;
    let (mut sum, mut buf) = (Sha256::new(), vec![0u8; CHUNK]);
    loop {
        match file.read(&mut buf).map_err(|e| at(path, e))? {
            0 => return Ok(hex(&sum.finalize())),
            n => sum.update(&buf[..n]),
        }
    }
}

fn describe(path: &Path, store: Store, seconds: u64) -> Result<About, String> {
    let size = fs::metadata(path).map_err(|e| at(path, e))?.len();
    let mut about = About { size, sha256: digest(path)?, store, verified: now() as u64, ..About::default() };
    match inspect(path, seconds) {
        Ok((files, databases, bad)) => {
            (about.ok, about.why) = (bad.is_empty(), bad);
            (about.files, about.databases) = (files, databases);
        }
        Err(e) => about.why = vec![e],
    }
    Ok(about)
}

struct Kept {
    name: String,
    time: i64,
    /// `None` — о копии ничего не известно ([`About::read`]).
    about: Option<About>,
    /// Описание есть, но не читается: почему.
    unread: Option<String>,
}

impl Kept {
    fn store(&self) -> Store {
        self.about.as_ref().map_or(Store::Unknown, |a| a.store)
    }

    /// Проверена и годна. Копия неизвестно чего здешней копией не считается.
    fn good(&self) -> bool {
        self.about.as_ref().is_some_and(|a| a.ok) && self.store() != Store::Unknown
    }

    /// Проверена и не годна.
    fn bad(&self) -> bool {
        self.about.as_ref().is_some_and(|a| !a.ok)
    }

    fn state(&self) -> &'static str {
        match (self.good(), self.bad()) {
            (true, _) => "good",
            (_, true) => "BAD",
            _ => "UNKNOWN",
        }
    }
}

/// Копии каталога от старых к новым.
fn copies(root: &Path) -> Result<Vec<Kept>, String> {
    let mut out = Vec::new();
    for entry in fs::read_dir(root).map_err(|e| at(root, e))? {
        let path = entry.map_err(|e| at(root, e))?.path();
        let name = path.file_stem().and_then(|s| s.to_str()).unwrap_or_default();
        if path.extension().is_some_and(|x| x == "tar")
            && let Some(time) = time_of(name)
        {
            let (about, unread) = match About::read(&path.with_extension("json")) {
                Ok(about) => (about, None),
                Err(e) => (None, Some(e)),
            };
            out.push(Kept { name: name.into(), time, about, unread });
        }
    }
    out.sort_by_key(|k| k.time);
    Ok(out)
}

fn one(root: &Path, name: &str) -> Result<About, String> {
    let found = copies(root)?.into_iter().find(|k| k.name == name);
    let found = found.ok_or_else(|| format!("no copy {}", clean(name)))?;
    if let Some(e) = found.unread {
        return Err(e);
    }
    found.about.ok_or_else(|| format!("{name} has no description: run wsos backups verify"))
}

/// Что оставить: последние копии и последнюю копию каждого из последних дней,
/// недель и месяцев, в которых копии есть. Счёт — по копиям, а не по
/// календарю: пока выгрузка стоит, старые копии не стареют до удаления.
fn kept(times: &[i64], steps: &Steps) -> BTreeSet<i64> {
    let mut times = times.to_vec();
    times.sort_unstable_by(|a, b| b.cmp(a));
    let mut keep: BTreeSet<i64> = times.iter().take(steps.last).copied().collect();
    // Неделя — с понедельника: 1 января 1970 года — четверг.
    let week = |t: i64| (t.div_euclid(DAY) + 3).div_euclid(7);
    let month = |t: i64| {
        let (y, m, _) = civil_from_days(t.div_euclid(DAY));
        y * 12 + m
    };
    let day = |t: i64| t.div_euclid(DAY);
    let periods: [(usize, &dyn Fn(i64) -> i64); 3] =
        [(steps.days, &day), (steps.weeks, &week), (steps.months, &month)];
    for (count, period) in periods {
        let mut seen = Vec::new();
        for &t in &times {
            if seen.last() != Some(&period(t)) {
                if seen.len() == count {
                    break;
                }
                seen.push(period(t));
                keep.insert(t);
            }
        }
    }
    keep
}

/// Удаляет лишнее. `new` — копия этого запуска: она остаётся, даже если часы
/// перевели назад и по имени она старше прежних. Копия, о которой ничего не
/// известно, сроком не удаляется: в ней могут быть целые данные.
fn prune(root: &Path, steps: &Steps, new: &str) -> Result<(), String> {
    let found = copies(root)?;
    let good: Vec<i64> = found.iter().filter(|k| k.good()).map(|k| k.time).collect();
    let mut keep = kept(&good, steps);
    keep.extend(found.iter().rev().filter(|k| k.bad()).take(KEEP_BAD).map(|k| k.time));
    for k in found.iter().filter(|k| k.name != new && !keep.contains(&k.time)) {
        if !k.good() && !k.bad() {
            eprintln!("{}: kept, but it has no usable description: run wsos backups verify", k.name);
            continue;
        }
        let path = root.join(format!("{}.tar", k.name));
        fs::remove_file(&path).map_err(|e| at(&path, e))?;
        let _ = fs::remove_file(path.with_extension("json"));
        println!("removed by age: {}", k.name);
    }
    Ok(())
}

/// Каталог — для копий одного хранилища одного сервера: ротация и `check`
/// считают их вместе, и чужие вытеснили бы свои.
fn same_source(root: &Path, o: &Pull) -> Result<(), String> {
    let all = copies(root)?;
    if all.is_empty() {
        return Ok(());
    }
    // У копии с восстановленным описанием имени сервера нет: его помнят
    // прежние.
    let known = all.iter().rev().filter_map(|k| k.about.as_ref()).find(|a| !a.host.is_empty());
    let from = known.map(|a| a.host.clone()).unwrap_or_default();
    let Some(last) = all.into_iter().rev().filter(|k| k.store() != Store::Unknown).find_map(|k| k.about) else {
        return Err(format!(
            "{}: the descriptions of the copies are lost, and it is not known which store and server they are of: use another directory",
            root.display()
        ));
    };
    let store = Store::of(o.db);
    if last.store != store {
        return Err(format!(
            "{} keeps copies of /{}: use another directory for /{}",
            root.display(),
            last.store.name(),
            store.name()
        ));
    }
    let host = machine(o.host);
    if !o.moved && !from.is_empty() && from != host {
        return Err(format!(
            "{} keeps copies of {}: use another directory for {host}, or add --moved if it took the place of that server",
            root.display(),
            clean(&from)
        ));
    }
    Ok(())
}

/// Адрес без имени пользователя.
fn machine(host: &str) -> &str {
    host.rsplit_once('@').map_or(host, |(_, host)| host)
}

/// Один запуск на каталог.
fn lock(root: &Path) -> Result<File, String> {
    let path = root.join(".lock");
    let file = File::options().create(true).truncate(false).write(true).open(&path).map_err(|e| at(&path, e))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(fs::TryLockError::WouldBlock) => Err("another run still works with this directory".into()),
        Err(fs::TryLockError::Error(e)) => Err(at(&path, e)),
    }
}

/// Файл, который видит только владелец.
fn private() -> fs::OpenOptions {
    let mut options = File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

pub fn private_dir(root: &Path) -> Result<(), String> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(root).map_err(|e| at(root, e))
}

#[cfg(unix)]
fn free_space(dir: &Path) -> Result<u64, String> {
    use std::os::unix::ffi::OsStrExt as _;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).map_err(|e| at(dir, e))?;
    // SAFETY: statvfs — структура из чисел, нули для неё годны; `path` живёт
    // весь вызов и кончается нулём.
    let s = unsafe {
        let mut s: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(path.as_ptr(), &mut s) != 0 {
            return Err(at(dir, std::io::Error::last_os_error()));
        }
        s
    };
    #[allow(clippy::unnecessary_cast)] // на macOS поля уже
    Ok(s.f_bavail as u64 * s.f_frsize as u64)
}

#[cfg(windows)]
fn free_space(dir: &Path) -> Result<u64, String> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let path: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
    let mut free = 0u64;
    // SAFETY: `path` кончается нулём и живёт весь вызов; остальные выходы не нужны.
    let ok = unsafe { GetDiskFreeSpaceExW(path.as_ptr(), &mut free, std::ptr::null_mut(), std::ptr::null_mut()) };
    if ok == 0 {
        return Err(at(dir, std::io::Error::last_os_error()));
    }
    Ok(free)
}

/// Выгрузка в `part`: не больше предела и не в последнее место диска.
fn fetch(o: &Pull, root: &Path, part: &Path) -> Result<(), String> {
    let gib = |n: f64| (n * f64::from(1 << 30)) as u64;
    let (limit, reserve) = (gib(o.max_gib), gib(o.reserve_gib));
    let console = Console::unattended(o.host, None);
    let mut child = console
        .command(&[if o.db { "db" } else { "volume" }, "export"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("ssh: {e}"))?;
    let mut from = child.stdout.take().expect("stdout piped");
    let mut out = private().open(part).map_err(|e| at(part, e))?;
    let mut copy = || {
        let (mut buf, mut total, mut said) = (vec![0u8; CHUNK], 0u64, Vec::new());
        loop {
            let n = from.read(&mut buf).map_err(|e| format!("ssh: {e}"))?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > limit {
                return Err(format!("the export is larger than {} GiB (--max-gib)", o.max_gib));
            }
            if free_space(root)? < reserve {
                return Err("the disk of this machine is almost full (--reserve-gib)".into());
            }
            if said.len() < 300 {
                said.extend_from_slice(&buf[..n.min(300)]);
            }
            out.write_all(&buf[..n]).map_err(|e| at(part, e))?;
        }
        out.sync_all().map_err(|e| at(part, e))?;
        Ok(crate::console::refusal(&said))
    };
    let copied = copy();
    if copied.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|e| format!("ssh: {e}"))?;
    let said = copied?;
    if !status.success() {
        return Err(format!("the export failed ({status}): {}", clean(&said.unwrap_or_else(|| CUT.into()))));
    }
    Ok(())
}

/// Незаконченная выгрузка; удаляется, если не стала копией.
struct Part(PathBuf);

impl Drop for Part {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Забрать копию, проверить, убрать лишние. `Ok(false)` — копия не годна.
pub fn pull(o: &Pull, root: &Path, seconds: u64) -> Result<bool, String> {
    private_dir(root)?;
    let _lock = lock(root)?;
    for entry in fs::read_dir(root).map_err(|e| at(root, e))?.flatten() {
        if entry.file_name().to_string_lossy().starts_with(".pull-") {
            let _ = fs::remove_file(entry.path());
        }
    }
    same_source(root, o)?;
    let name = stamp(now());
    let last = root.join(format!("{name}.tar"));
    if last.exists() {
        return Err(format!("copy {name} is already here"));
    }
    let part = Part(root.join(format!(".pull-{name}")));
    fetch(o, root, &part.0)?;
    let mut about = describe(&part.0, Store::of(o.db), seconds)?;
    about.host = machine(o.host).into();
    // Windows не удалила бы такой файл по сроку.
    #[cfg(unix)]
    fs::set_permissions(&part.0, std::os::unix::fs::PermissionsExt::from_mode(0o400)).map_err(|e| at(&part.0, e))?;
    // Описание раньше архива: иначе сбой между ними оставил бы копию без него.
    let json = last.with_extension("json");
    about.write(&json)?;
    fs::rename(&part.0, &last).map_err(|e| {
        let _ = fs::remove_file(&json);
        at(&last, e)
    })?;
    #[cfg(unix)]
    File::open(root).and_then(|d| d.sync_all()).map_err(|e| at(root, e))?;
    let good = about.report(&name);
    // Негодная копия прежних не вытесняет: у годных свой счёт. Негодные
    // убираются и без новой годной, иначе они заняли бы весь диск.
    prune(root, &o.steps, &name)?;
    Ok(good)
}

/// Есть ли свежая проверенная копия.
pub fn check(root: &Path, max_age_hours: f64) -> Result<(), String> {
    let good: Vec<Kept> = copies(root)?.into_iter().filter(Kept::good).collect();
    // Такая копия закрывала бы собой и отсутствие свежих.
    if let Some(k) = good.iter().find(|k| k.time > now() + AHEAD) {
        return Err(format!(
            "copy {} is from the future: the clock of this machine was wrong then or is wrong now; \
             if it is right now, delete the copy or rename both its files",
            k.name
        ));
    }
    let last = good.last().ok_or("no good copies")?;
    let age = (now() - last.time) as f64 / 3600.0;
    if age > max_age_hours {
        return Err(format!("the last good copy {} is {age:.1} h old, the limit is {max_age_hours} h", last.name));
    }
    println!("the last good copy {} is {age:.1} h old, {} good in all", last.name, good.len());
    Ok(())
}

/// Проверить заново. `Ok(false)` — есть негодные.
pub fn verify(root: &Path, name: Option<&str>, seconds: u64) -> Result<bool, String> {
    let _lock = lock(root)?;
    let all = copies(root)?;
    let chosen: Vec<&Kept> = all.iter().filter(|k| name.is_none_or(|n| n == k.name)).collect();
    if let (Some(name), true) = (name, chosen.is_empty()) {
        return Err(format!("no copy {}", clean(name)));
    }
    if all.is_empty() {
        return Err("no copies".into());
    }
    // В каталоге — копии одного хранилища ([`same_source`]).
    let store = all.iter().rev().map(Kept::store).find(|s| *s != Store::Unknown);
    let mut good = true;
    for k in chosen {
        // Новое описание стёрло бы сумму, с которой копию сверяют.
        if let Some(e) = &k.unread {
            eprintln!("{}: BAD: its description cannot be read and is left as it is: {}", k.name, clean(e));
            good = false;
            continue;
        }
        let path = root.join(format!("{}.tar", k.name));
        let before = k.about.as_ref();
        let store = match k.store() {
            Store::Unknown => store.unwrap_or(Store::Unknown),
            known => known,
        };
        let checked = describe(&path, store, seconds);
        let about = match (checked, before) {
            (Ok(about), None) => about,
            (Ok(about), Some(b)) if b.sha256 == about.sha256 => About { host: b.host.clone(), ..about },
            // Сумма и список файлов остаются прежними: по ним видно подмену, а
            // вернувшийся на место файл снова станет годным.
            (Ok(_), Some(b)) => b.failed("the file has changed since the export"),
            // Один нечитаемый файл не мешает проверить остальные.
            (Err(e), Some(b)) => b.failed(&e),
            (Err(e), None) => {
                eprintln!("{}: BAD: {}", k.name, clean(&e));
                good = false;
                continue;
            }
        };
        about.write(&path.with_extension("json"))?;
        good &= about.report(&k.name);
        if about.ok && about.store == Store::Unknown {
            eprintln!("{}: it is not known which store and server it is of: check does not count it", k.name);
            good = false;
        }
    }
    Ok(good)
}

pub fn list(root: &Path, area: Option<&str>) -> Result<(), String> {
    for k in copies(root)? {
        let about = k.about.clone().unwrap_or_default();
        // Без описания размер — у самого файла.
        let size = match k.about {
            Some(_) => about.size,
            None => fs::metadata(root.join(format!("{}.tar", k.name))).map_or(0, |m| m.len()),
        };
        println!("{}  {}  {} KiB", k.name, k.state(), size / 1024);
        let Some(area) = area else { continue };
        if k.bad() && !about.files.is_empty() {
            println!("    (the files as they were before the failed check)");
        }
        for (path, f) in &about.files {
            if f.link.is_some() || area_of(path, about.store) != area {
                continue;
            }
            let rows: Vec<String> = f.rows.iter().map(|(t, n)| format!("{}={n}", clean(t))).collect();
            let sum = f.sha256.get(..12).unwrap_or_default();
            let free = if f.free == 0 { String::new() } else { format!("(free pages: {} KiB)  ", f.free >> 10) };
            println!("{}", format!("    {}  {}  {sum}  {free}{}", clean(path), f.size, rows.join(" ")).trim_end());
        }
    }
    Ok(())
}

/// Чем копии отличаются. `Ok(false)` — одна из них не прошла проверку, и
/// сравнение — по тому, что о ней известно.
pub fn diff(root: &Path, old: &str, new: &str, area: Option<&str>) -> Result<bool, String> {
    let names = [old, new];
    let (old, new) = (one(root, old)?, one(root, new)?);
    for (name, about) in names.into_iter().zip([&old, &new]).filter(|(_, a)| !a.ok) {
        eprintln!(
            "WARNING: {name} did not pass its check ({}): it is compared by the description, the file may differ",
            about.why.join("; ")
        );
    }
    let paths: BTreeSet<&String> = old.files.keys().chain(new.files.keys()).collect();
    for path in paths {
        let (a, b) = (old.files.get(path), new.files.get(path));
        // Описание прежней версии свободных страниц не знает: это не изменение.
        // Как и вида ссылки.
        let same = |a: &Item, b: &Item| {
            let hard = if a.hard.is_none() || b.hard.is_none() { a.hard } else { b.hard };
            *a == Item { free: a.free, hard, ..b.clone() }
        };
        if a.zip(b).is_some_and(|(a, b)| same(a, b)) || area.is_some_and(|x| area_of(path, old.store) != x) {
            continue;
        }
        let what = match (a, b) {
            (_, None) => "gone",
            (None, _) => "new",
            _ => "changed",
        };
        let rows = |f: Option<&Item>| f.map(|f| f.rows.clone()).unwrap_or_default();
        let (a, b) = (rows(a), rows(b));
        let tables: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
        let shown = |n: Option<&u64>| n.map_or("-".into(), u64::to_string);
        let changed: Vec<String> = tables
            .into_iter()
            .filter(|t| a.get(*t) != b.get(*t))
            .map(|t| format!("{}: {} → {}", clean(t), shown(a.get(t)), shown(b.get(t))))
            .collect();
        println!("{}", format!("{what:<8} {}  {}", clean(path), changed.join(", ")).trim_end());
    }
    Ok(old.ok && new.ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_times() {
        assert_eq!(stamp(0), "19700101T000000Z");
        assert_eq!(time_of("20261224T010203Z").map(stamp).as_deref(), Some("20261224T010203Z"));
        for bad in ["20261324T010203Z", "20260230T010203Z", "20261224T250000Z", "x"] {
            assert_eq!(time_of(bad), None, "{bad}");
        }
    }

    #[test]
    fn steps_of_history() {
        let start = time_of("20260101T030000Z").unwrap();
        let times: Vec<i64> = (0..600).map(|n| start + n * DAY / 2).collect();
        let steps = Steps { last: 1, days: 7, weeks: 4, months: 6 };
        let months = |k: &BTreeSet<i64>| {
            let all = k.iter().map(|t| civil_from_days(t / DAY)).map(|(y, m, _)| (y, m));
            all.collect::<BTreeSet<_>>().len()
        };
        let keep = kept(&times, &steps);
        assert_eq!(keep.last(), times.last());
        assert_eq!(keep.iter().rev().take(7).map(|t| t / DAY).collect::<BTreeSet<_>>().len(), 7);
        assert_eq!(months(&keep), 6);
        assert!(keep.len() <= 7 + 4 + 6);
        // Ежедневное прореживание оставляет ту же историю, что и разовое.
        let mut state: Vec<i64> = Vec::new();
        for t in &times {
            state.push(*t);
            state = kept(&state, &steps).into_iter().collect();
        }
        assert_eq!(months(&state.iter().copied().collect()), 6);
        assert!(state.iter().rev().take(7).eq(keep.iter().rev().take(7)));
        // Несколько копий за день: последние остаются все.
        let few = Steps { last: 3, days: 1, weeks: 1, months: 1 };
        assert_eq!(kept(&times[..4], &few).into_iter().collect::<Vec<_>>(), times[1..4]);
        // Выгрузка стояла год: прежние копии на месте.
        let before = state.len();
        state.push(times[599] + 365 * DAY);
        assert!(kept(&state, &steps).len() >= before - 3);
    }

    #[test]
    fn a_link_to_a_link_is_a_name_of_the_file() {
        use wsos_tar::{Entry, Kind};
        let mut out = Vec::new();
        for (path, kind) in [
            ("a.db", Kind::File(512)),
            ("b", Kind::Link("a.db".into())),
            ("c", Kind::Link("b".into())),
        ] {
            wsos_tar::header(&mut out, &Entry { path: path.into(), mode: 0o640, mtime: 7, kind });
            if path == "a.db" {
                out.extend_from_slice(&[1; 512]);
            }
        }
        out.extend_from_slice(&wsos_tar::END);
        let path = std::env::temp_dir().join(format!("wsos-cli-links-{}.tar", std::process::id()));
        fs::write(&path, out).unwrap();
        let (files, places, aliases) = entries(&mut File::open(&path).unwrap()).unwrap();
        fs::remove_file(&path).unwrap();
        assert_eq!((files.len(), places.len()), (3, 3));
        assert!(["b", "c"].iter().all(|n| aliases[*n] == "a.db"));
    }

    #[test]
    fn areas() {
        assert_eq!(area_of(".apps/app/x/y", Store::Data), "app");
        assert_eq!(area_of("app/x", Store::Db), "app");
        assert_eq!(area_of("note", Store::Db), "");
        assert_eq!(area_of("app/x", Store::Data), "");
    }
}
