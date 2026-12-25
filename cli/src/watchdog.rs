//! `wsos watchdog`: наблюдатель за сервером с другой машины — там, где виден
//! его последовательный порт (узел виртуализации, консоль облака в файл).
//!
//! Захваченный сервер может замолчать или соврать, поэтому наблюдатель верит
//! только подписанному журналу (`watchdog/chain.rs`), сам опрашивает адрес
//! проверки и складывает лог в архивы с суммами, по желанию — зашифрованные
//! открытым ключом, которого для чтения мало.
//!
//! Каталог состояния: `alerts.ndjson` — тревоги, `probes.ndjson` — опросы,
//! `status.json` — жив ли сам наблюдатель ([`check`] — для cron на третьей
//! машине). Каталог архива: `segment-*.zip` или `.cms`.

mod chain;
mod zip;

use crate::bundle::hex;
use crate::json::Value;
use chain::{Chain, Found, Key, Lines};
use sha2::{Digest as _, Sha256};
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use wsos_manifest::json::Json;
use wsos_manifest::tls::{civil_from_days, days_from_civil};

/// Сервер, который заливает лог, пишет о потерях на каждом переполнении:
/// тревога — не чаще, остальные складываются в неё.
const DROPPED_EVERY: Duration = Duration::from_secs(60);
/// Тревог в очереди к записи.
const QUEUE: usize = 128;
const READ: usize = 64 * 1024;
const LOG: &str = "serial.log";
const EVENTS: &str = "events.ndjson";
const MANIFEST: &str = "manifest.json";
/// Файл сегмента при проверке: намного больше настоящих.
const MAX_ARTIFACT: u64 = 1 << 31;
const JOURNAL: u64 = 1 << 20;
/// Прежних журналов рядом с нынешним.
const JOURNALS: u64 = 4;

#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Null,
    Bool(bool),
    Num(u64),
    Int(i64),
    Real(f64),
    Str(String),
}

pub struct Options<'a> {
    pub log: &'a Path,
    pub vm: &'a str,
    pub health: &'a str,
    pub state: &'a Path,
    pub archive: &'a Path,
    pub keys: Vec<&'a Path>,
    /// Сертификат получателя: архивы шифруются.
    pub recipient: Option<&'a Path>,
    pub openssl: &'a str,
    /// Секрет-приманка: его чтение — тревога.
    pub canary: Option<&'a str>,
    pub heartbeat: Duration,
    pub collector: Duration,
    pub restart: Duration,
    pub probe_every: Duration,
    pub probe_limit: Duration,
    pub segment_time: Duration,
    pub segment_bytes: u64,
    pub keep: usize,
    /// Остановиться самому: для проверок.
    pub duration: Option<Duration>,
}

fn at(path: &Path, e: impl std::fmt::Display) -> String {
    format!("{}: {e}", path.display())
}

/// Время как у ISO 8601: `2026-12-24T10:20:30.123+00:00`.
fn utc() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let s = now.as_secs() as i64;
    let (y, m, d) = civil_from_days(s / 86_400);
    let s = s % 86_400;
    let ms = now.subsec_millis();
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{ms:03}+00:00", s / 3600, s % 3600 / 60, s % 60)
}

/// Секунды с 1970 года из [`utc`].
fn seconds(text: &str) -> Option<f64> {
    let n = |a: usize, b: usize| text.get(a..b)?.parse::<i64>().ok();
    let days = days_from_civil(n(0, 4)?, n(5, 7)?, n(8, 10)?);
    let s = days * 86_400 + n(11, 13)? * 3600 + n(14, 16)? * 60 + n(17, 19)?;
    text.ends_with("+00:00").then_some(s as f64 + n(20, 23)? as f64 / 1000.0)
}

/// Событие строкой вместе с её концом.
fn record(vm: &str, kind: &str, fields: &[(&str, Val)]) -> String {
    let mut j = Json::object();
    j.key("schema").num(1).key("vm").str(vm).key("kind").str(kind).key("received_at").str(&utc());
    for (name, v) in fields {
        j.key(name);
        match v {
            Val::Null => j.null(),
            Val::Bool(b) => j.bool(*b),
            Val::Num(n) => j.num(n),
            Val::Int(n) => j.num(n),
            Val::Real(x) => j.num(x),
            Val::Str(s) => j.str(s),
        };
    }
    j.end()
}

/// Дочерняя программа без окна: наблюдатель на Windows работает заданием.
fn quiet(program: &str) -> Command {
    #[allow(unused_mut)]
    let mut c = Command::new(program);
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut c, 0x0800_0000);
    c
}

/// Журнал тревог или опросов: нынешний файл и несколько прежних.
struct Journal {
    dir: PathBuf,
    name: &'static str,
    file: File,
    size: u64,
    generation: u64,
}

impl Journal {
    fn open(dir: &Path, name: &'static str) -> std::io::Result<Journal> {
        let mut generation = 0;
        for entry in fs::read_dir(dir)?.flatten() {
            let file = entry.file_name();
            let old = file.to_str().and_then(|f| f.strip_prefix(name)?.strip_prefix('.')?.strip_suffix(".ndjson"));
            generation = generation.max(old.and_then(|n| n.parse().ok()).unwrap_or(0));
        }
        let file = File::options().append(true).create(true).open(dir.join(format!("{name}.ndjson")))?;
        let size = file.metadata()?.len();
        Ok(Journal { dir: dir.into(), name, file, size, generation })
    }

    fn write(&mut self, line: &str) -> std::io::Result<()> {
        if self.size != 0 && self.size + line.len() as u64 > JOURNAL {
            self.generation += 1;
            let old = |n: u64| self.dir.join(format!("{}.{n:08}.ndjson", self.name));
            let now = self.dir.join(format!("{}.ndjson", self.name));
            fs::rename(&now, old(self.generation))?;
            if let Some(n) = self.generation.checked_sub(JOURNALS).filter(|n| *n != 0) {
                let _ = fs::remove_file(old(n));
            }
            self.file = File::options().append(true).create_new(true).open(now)?;
            self.size = 0;
        }
        self.size += line.len() as u64;
        self.file.write_all(line.as_bytes())
    }
}

fn write_status(path: &Path, line: &str) -> std::io::Result<()> {
    let part = path.with_extension("tmp");
    fs::write(&part, line)?;
    fs::rename(part, path)
}

/// Файлы сегмента, который ещё пишется.
struct Open {
    dir: PathBuf,
    log: File,
    events: File,
    since: Instant,
    start: String,
    from: u64,
    size: u64,
}

struct Archives<'a> {
    o: &'a Options<'a>,
    capture: String,
    offset: u64,
    open: Option<Open>,
}

fn random() -> String {
    let mut b = [0; 16];
    getrandom::fill(&mut b).expect("the random numbers of the system");
    hex(&b)
}

impl Archives<'_> {
    fn open(&mut self) -> std::io::Result<&mut Open> {
        if self.open.is_none() {
            let dir = self.o.archive.join(format!(".segment-{}", random()));
            fs::create_dir(&dir)?;
            self.open = Some(Open {
                log: File::create_new(dir.join(LOG))?,
                events: File::create_new(dir.join(EVENTS))?,
                dir,
                since: Instant::now(),
                start: utc(),
                from: self.offset,
                size: 0,
            });
        }
        Ok(self.open.as_mut().expect("just opened"))
    }

    fn log(&mut self, data: &[u8]) -> std::io::Result<()> {
        let s = self.open()?;
        s.log.write_all(data)?;
        s.size += data.len() as u64;
        self.offset += data.len() as u64;
        Ok(())
    }

    fn event(&mut self, line: &str) -> std::io::Result<()> {
        let s = self.open()?;
        s.events.write_all(line.as_bytes())?;
        s.size += line.len() as u64;
        Ok(())
    }

    /// Закрыть сегмент, если он велик или стар; `force` — в любом случае.
    fn rotate(&mut self, force: bool) -> Result<(), String> {
        let full = |s: &Open| s.size >= self.o.segment_bytes || s.since.elapsed() >= self.o.segment_time;
        if !self.open.as_ref().is_some_and(|s| force || full(s)) {
            return Ok(());
        }
        let s = self.open.take().expect("checked above");
        let dir = s.dir.clone();
        self.pack(s).map_err(|e| {
            // Архив, который положено шифровать, открытым не остаётся и после
            // ошибки. Незашифрованный отдавать некому: пусть его разберут руками.
            if self.o.recipient.is_none() {
                return format!("{e}; the segment is left in {}", dir.display());
            }
            match fs::remove_dir_all(&dir) {
                Ok(()) => format!("{e}; the segment is lost: it must not stay unencrypted"),
                Err(left) => format!("{e}; the segment is NOT encrypted in {}: {left}", dir.display()),
            }
        })?;
        fs::remove_dir_all(&dir).map_err(|e| at(&dir, e))?;
        self.prune().map_err(|e| at(self.o.archive, e))
    }

    /// Готовый сегмент — в архив.
    fn pack(&self, s: Open) -> Result<(), String> {
        let Open { dir, log, events, start, from, .. } = s;
        drop((log, events));
        let io = |e: std::io::Error| at(&dir, e);
        let mut sums = Vec::new();
        for name in [LOG, EVENTS] {
            let data = fs::read(dir.join(name)).map_err(io)?;
            sums.push((name, hex(&Sha256::digest(&data)), data.len()));
        }
        let mut j = Json::object();
        j.key("schema").num(1).key("vm").str(self.o.vm).key("capture_id").str(&self.capture);
        j.key("start_utc").str(&start).key("end_utc").str(&utc());
        j.key("byte_start").num(from).key("byte_end").num(self.offset);
        j.key("artifacts").obj(|j| {
            for (name, sum, len) in &sums {
                j.key(name).obj(|j| {
                    j.key("sha256").str(sum).key("bytes").num(len);
                });
            }
        });
        fs::write(dir.join(MANIFEST), j.end()).map_err(io)?;
        let packed = dir.join("archive.zip");
        let parts = [MANIFEST, LOG, EVENTS].map(|n| (n, dir.join(n)));
        zip::write(&packed, &parts).map_err(io)?;
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
        let to = self.o.archive.join(format!("segment-{nanos:020}-{}", random()));
        match self.o.recipient {
            Some(cert) => {
                let sealed = dir.join("archive.cms");
                encrypt(self.o.openssl, &packed, &sealed, cert)?;
                fs::rename(sealed, to.with_extension("cms")).map_err(io)?;
            }
            None => fs::rename(packed, to.with_extension("zip")).map_err(io)?,
        }
        Ok(())
    }

    fn prune(&self) -> std::io::Result<()> {
        let mut all: Vec<PathBuf> = fs::read_dir(self.o.archive)?
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_file()) && is_segment(&e.file_name().to_string_lossy()))
            .map(|e| e.path())
            .collect();
        all.sort();
        let extra = all.len().saturating_sub(self.o.keep);
        all[..extra].iter().try_for_each(fs::remove_file)
    }
}

/// `segment-` 20 цифр `-` 32 шестнадцатеричных знака и расширение: чужие файлы
/// каталога не трогаем.
fn is_segment(name: &str) -> bool {
    let Some((time, id)) = name.strip_prefix("segment-").and_then(|n| n.split_once('-')) else {
        return false;
    };
    let id = id.strip_suffix(".zip").or(id.strip_suffix(".cms")).unwrap_or_default();
    time.len() == 20
        && time.bytes().all(|b| b.is_ascii_digit())
        && id.len() == 32
        && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn encrypt(openssl: &str, from: &Path, to: &Path, cert: &Path) -> Result<(), String> {
    // Полный путь: сертификат с именем «-…» — не ключ openssl (аудит 2026-12-17, P2-M6).
    let cert = std::path::absolute(cert).map_err(|e| at(cert, e))?;
    let out = quiet(openssl)
        .args(["cms", "-encrypt", "-binary", "-aes-256-gcm", "-outform", "DER", "-in"])
        .arg(from)
        .arg("-out")
        .arg(to)
        .arg(cert)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{openssl}: {e}"))?;
    if !out.status.success() {
        return Err(format!("{openssl}: {}: {}", out.status, String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(())
}

/// Тревоги от чтения лога к записи: срочные — в своей очереди, поток обычных их
/// не вытеснит (аудит 2026-12-17, P2-H5).
#[derive(Default)]
struct Shared {
    urgent: Mutex<VecDeque<String>>,
    ordinary: Mutex<VecDeque<String>>,
    lost: AtomicU64,
    /// Когда чтение лога последний раз шло, мс от начала.
    last: AtomicU64,
    stop: AtomicBool,
}

impl Shared {
    fn signal(&self, kind: &str, line: String) {
        let urgent = ["canary_access", "audit_integrity_error", "collector_failed", "archive_failed"].contains(&kind);
        let mut queue = if urgent { &self.urgent } else { &self.ordinary }.lock().expect("signals");
        if queue.len() == QUEUE {
            self.lost.fetch_add(1, Ordering::Relaxed);
        } else {
            queue.push_back(line);
        }
    }

    fn next(&self) -> Option<String> {
        let urgent = self.urgent.lock().expect("signals").pop_front();
        urgent.or_else(|| self.ordinary.lock().expect("signals").pop_front())
    }
}

/// Файл тот же, а не новый под тем же именем.
#[cfg(unix)]
fn identity(file: &File) -> std::io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    file.metadata().map(|m| (m.dev(), m.ino()))
}

#[cfg(windows)]
fn identity(file: &File) -> std::io::Result<(u64, u64)> {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle};
    // SAFETY: структура из чисел, нули для неё годны; описатель открыт весь вызов.
    let info = unsafe {
        let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
        if GetFileInformationByHandle(file.as_raw_handle(), &mut info) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        info
    };
    let index = u64::from(info.nFileIndexHigh) << 32 | u64::from(info.nFileIndexLow);
    Ok((info.dwVolumeSerialNumber.into(), index))
}

/// С какого места лога чтение приманки — тревога. `saved` — файл прежнего
/// сборщика: `УСТРОЙСТВО НОМЕР БАЙТ`. Лог с тех пор другой или короче — весь
/// он новый.
fn resume(saved: Option<&str>, id: (u64, u64), len: u64) -> u64 {
    let Some(saved) = saved else { return len };
    let numbers: Vec<u64> = saved.split_whitespace().map_while(|n| n.parse().ok()).collect();
    match numbers[..] {
        [device, file, read] if (device, file) == id && read <= len => read,
        _ => 0,
    }
}

struct Collector<'a> {
    o: &'a Options<'a>,
    shared: &'a Shared,
    archives: Archives<'a>,
    /// Чтения приманки до этого места — прошлые: при первом запуске — конец
    /// лога, дальше — где остановился прежний сборщик ([`Position`]).
    armed: u64,
    dropped: (Option<Instant>, u64, u64),
}

impl Collector<'_> {
    fn emit(&mut self, kind: &str, mut fields: Vec<(&'static str, Val)>) -> Result<(), String> {
        fields.push(("capture_id", Val::Str(self.archives.capture.clone())));
        let line = record(self.o.vm, kind, &fields);
        self.archives.event(&line).map_err(|e| at(self.o.archive, e))
    }

    fn found(&mut self, f: Found) -> Result<(), String> {
        let Found { kind, offset, mut fields } = f;
        let text = |name: &str| match fields.iter().find(|(n, _)| *n == name) {
            Some((_, Val::Str(s))) => s.as_str(),
            _ => "",
        };
        let canary = kind == "vault_access"
            && offset >= self.armed
            && self.o.canary.is_some_and(|c| c == text("secret"))
            && text("result") == "ok"
            && ["read", "map"].contains(&text("op"));
        fields.push(("offset", Val::Num(offset)));
        self.emit(kind, fields.clone())?;
        if kind == "guest_log_dropped" {
            let lines = fields.iter().find_map(|(n, v)| match v {
                Val::Num(x) if *n == "lines" => Some(*x),
                _ => None,
            });
            self.dropped.1 = self.dropped.1.saturating_add(lines.unwrap_or(0));
            self.dropped.2 += 1;
            if self.dropped.0.is_some_and(|t| t.elapsed() < DROPPED_EVERY) {
                return Ok(());
            }
            fields.extend([
                ("lines_since_last_alert", Val::Num(self.dropped.1)),
                ("notices_since_last_alert", Val::Num(self.dropped.2)),
            ]);
            self.dropped = (Some(Instant::now()), 0, 0);
        }
        let known = ["audit_integrity_error", "audit_heartbeat_timeout", "audit_liveness_restored", "guest_log_dropped"];
        let kind = if canary { "canary_access" } else { kind };
        if canary || known.contains(&kind) {
            self.shared.signal(kind, record(self.o.vm, kind, &fields));
        }
        Ok(())
    }

    fn follow(&mut self, keys: &[Key], begun: Instant) -> Result<(), String> {
        let path = self.o.log;
        let io = |e: std::io::Error| at(path, e);
        if !fs::metadata(path).map_err(io)?.is_file() {
            return Err(at(path, "not a regular file"));
        }
        let mut source = File::open(path).map_err(io)?;
        let id = identity(&source).map_err(io)?;
        let len = source.metadata().map_err(io)?.len();
        let place = self.o.state.join("position");
        self.armed = resume(fs::read_to_string(&place).ok().as_deref(), id, len);
        let mut saved = None;
        let (mut chain, mut lines) = (Chain::new(keys, self.o.heartbeat), Lines::default());
        let mut buf = vec![0; READ];
        self.emit("collector_started", vec![("mode", Val::Str("observe".into()))])?;
        while !self.shared.stop.load(Ordering::Relaxed) {
            let now = File::open(path).map_err(io)?;
            if identity(&now).map_err(io)? != id || now.metadata().map_err(io)?.len() < lines.offset {
                return Err(at(path, "the log was replaced or truncated"));
            }
            let n = source.read(&mut buf).map_err(io)?;
            if n != 0 {
                self.archives.log(&buf[..n]).map_err(|e| at(self.o.archive, e))?;
                lines.feed(&mut chain, &buf[..n]);
            }
            chain.check_deadline(lines.offset);
            for f in chain.take() {
                self.found(f)?;
            }
            // Уже после тревог: сбой между ними повторит тревогу, а не скроет.
            let read = lines.offset.max(self.armed);
            if saved != Some(read) {
                write_status(&place, &format!("{} {} {read}\n", id.0, id.1)).map_err(|e| at(&place, e))?;
                saved = Some(read);
            }
            self.shared.last.store(begun.elapsed().as_millis() as u64, Ordering::Relaxed);
            self.archives.rotate(false)?;
            if n == 0 {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        self.emit("collector_stopped", vec![])
    }

    fn run(mut self, keys: &[Key], begun: Instant) {
        let failed = |c: &Self, kind: &str, e: String| {
            let id = ("capture_id", Val::Str(c.archives.capture.clone()));
            c.shared.signal(kind, record(c.o.vm, kind, &[id, ("error", Val::Str(e))]));
        };
        if let Err(e) = self.follow(keys, begun) {
            failed(&self, "collector_failed", e);
        }
        if let Err(e) = self.archives.rotate(true) {
            failed(&self, "archive_failed", e);
        }
    }
}

/// Ответ ровно `ok` с кодом 200; перенаправление — не ответ.
fn probe(url: &str, limit: Duration) -> (bool, String) {
    let child = quiet("curl")
        .args(["-s", "--proto", "=http,https", "--max-time", &format!("{:.3}", limit.as_secs_f64())])
        .args(["-w", "\n%{http_code}", "--", url])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => return (false, format!("curl: {e}")),
    };
    let mut out = Vec::new();
    let read = child.stdout.take().expect("stdout piped").take(4200).read_to_end(&mut out);
    // Ответ длиннее дочитывать незачем.
    if read.is_err() || out.len() >= 4200 {
        let _ = child.kill();
    }
    let status = child.wait();
    let text = String::from_utf8_lossy(&out);
    let (body, code) = text.rsplit_once('\n').unwrap_or(("", "000"));
    match (status, code) {
        (_, "200") if body.trim() == "ok" => (true, "200".into()),
        (Ok(s), "000") => (false, format!("no answer (curl {})", s.code().unwrap_or(-1))),
        (Err(e), _) => (false, format!("curl: {e}")),
        (_, "200") => (false, "unexpected health response (200)".into()),
        (_, code) => (false, format!("HTTP {code}")),
    }
}

static STOP: AtomicBool = AtomicBool::new(false);

/// Ctrl+C и остановка службы: дописать архив и состояние.
#[cfg(unix)]
fn stop_on_signal() {
    extern "C" fn stop(_: i32) {
        STOP.store(true, Ordering::Relaxed);
    }
    for signal in [libc::SIGINT, libc::SIGTERM] {
        // SAFETY: обработчик только пишет атомарный флаг.
        unsafe { libc::signal(signal, stop as extern "C" fn(i32) as libc::sighandler_t) };
    }
}

#[cfg(windows)]
fn stop_on_signal() {
    unsafe extern "system" fn stop(_: u32) -> windows_sys::core::BOOL {
        STOP.store(true, Ordering::Relaxed);
        1
    }
    // SAFETY: обработчик только пишет атомарный флаг и живёт всю программу.
    unsafe { windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(stop), 1) };
}

/// `Ok(false)` — остановлен, когда лог не читался.
pub fn run(o: &Options) -> Result<bool, String> {
    let rest = o.health.strip_prefix("https://").or(o.health.strip_prefix("http://"));
    let host = rest.and_then(|r| r.split(['/', '?', '#']).next()).unwrap_or_default();
    if host.is_empty() || host.contains('@') {
        return Err("--health-url: expected http(s)://HOST/... without credentials".into());
    }
    let mut keys = Vec::new();
    for path in &o.keys {
        let text = fs::read_to_string(path).map_err(|e| at(path, e))?;
        keys.push(chain::read_key(&text).ok_or_else(|| at(path, "expected a key of 64 hexadecimal digits"))?);
    }
    for dir in [o.state, o.archive] {
        crate::backups::private_dir(dir)?;
    }
    let path = o.state.join("observer.lock");
    let lock = File::options().create(true).truncate(false).write(true).open(&path).map_err(|e| at(&path, e))?;
    lock.try_lock().map_err(|_| at(o.state, "another watchdog already works with this directory"))?;
    stop_on_signal();
    let shared = Arc::new(Shared::default());
    let result = std::thread::scope(|scope| {
        let result = supervise(o, &keys, &shared, scope);
        shared.stop.store(true, Ordering::Relaxed);
        result
    });
    result.map_err(|e| at(o.state, e))
}

fn supervise<'s>(
    o: &'s Options<'s>,
    keys: &'s [Key],
    shared: &'s Shared,
    scope: &'s std::thread::Scope<'s, '_>,
) -> std::io::Result<bool> {
    let begun = Instant::now();
    let start = || {
        shared.last.store(begun.elapsed().as_millis() as u64, Ordering::Relaxed);
        let archives = Archives { o, capture: random(), offset: 0, open: None };
        let collector = Collector { o, shared, archives, armed: 0, dropped: (None, 0, 0) };
        scope.spawn(move || collector.run(keys, begun))
    };
    let mut alerts = Journal::open(o.state, "alerts")?;
    let mut probes = Journal::open(o.state, "probes")?;
    let status = |observer: &str, reading: bool, answers: Option<bool>| {
        let fields = [
            ("observer", Val::Str(observer.into())),
            ("collector_ok", Val::Bool(reading)),
            ("probe_ok", answers.map_or(Val::Null, Val::Bool)),
            ("signal_dropped", Val::Num(shared.lost.load(Ordering::Relaxed))),
        ];
        write_status(&o.state.join("status.json"), &record(o.vm, "observer_status", &fields))
    };
    let mut reader = start();
    let (mut answers, mut probe_at) = (None, begun);
    let (mut reading, mut restart_at) = (true, begun + o.restart);
    while !STOP.load(Ordering::Relaxed) && o.duration.is_none_or(|d| begun.elapsed() < d) {
        let now = Instant::now();
        if now >= probe_at {
            let (ok, result) = probe(o.health, o.probe_limit);
            let took = (now.elapsed().as_secs_f64() * 10_000.0).round() / 10.0;
            let fields = [("ok", Val::Bool(ok)), ("result", Val::Str(result)), ("latency_ms", Val::Real(took))];
            probes.write(&record(o.vm, "health_probe", &fields))?;
            // Первый удачный опрос — не новость.
            if answers != Some(ok) && (!ok || answers.is_some()) {
                let kind = if ok { "health_restored" } else { "health_failed" };
                alerts.write(&record(o.vm, kind, &fields))?;
            }
            answers = Some(ok);
            probe_at = now + o.probe_every;
        }
        for _ in 0..2 * QUEUE {
            let Some(line) = shared.next() else { break };
            alerts.write(&line)?;
        }
        let quiet = begun.elapsed().saturating_sub(Duration::from_millis(shared.last.load(Ordering::Relaxed)));
        let ok = !reader.is_finished() && quiet < o.collector;
        if ok != reading {
            let kind = if ok { "collector_restored" } else { "collector_unavailable" };
            alerts.write(&record(o.vm, kind, &[]))?;
            reading = ok;
        }
        if reader.is_finished() && now >= restart_at {
            alerts.write(&record(o.vm, "collector_restart", &[]))?;
            reader = start();
            restart_at = now + o.restart;
        }
        status("running", ok, answers)?;
        std::thread::sleep(Duration::from_millis(250));
    }
    shared.stop.store(true, Ordering::Relaxed);
    let _ = reader.join();
    while let Some(line) = shared.next() {
        alerts.write(&line)?;
    }
    status("stopped", false, answers)?;
    Ok(reading)
}

/// Жив ли наблюдатель и отвечает ли сервер — по файлу состояния.
pub fn check(path: &Path, max_age: f64) -> Result<(), String> {
    let text = fs::read_to_string(path).map_err(|e| at(path, e))?;
    let v = Value::parse(&text).map_err(|e| at(path, e))?;
    let written = v.get("received_at").str().and_then(seconds).ok_or_else(|| at(path, "not a watchdog status"))?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
    let fresh = (-1.0..=max_age).contains(&(now - written));
    if !fresh || v.get("observer").str() != Some("running") || !v.get("collector_ok").is_true() {
        return Err("the watchdog does not run or does not read the log".into());
    }
    if !v.get("probe_ok").is_true() {
        return Err("the server does not answer the health probe".into());
    }
    println!("the watchdog runs, reads the log, and the server answers");
    Ok(())
}

/// Сходится ли архив со своим описанием.
pub fn verify(path: &Path) -> Result<(), String> {
    let bad = |e: String| at(path, e);
    let mut archive = zip::Zip::open(path).map_err(bad)?;
    let text = archive.read(MANIFEST, 65_536).map_err(bad)?;
    let text = String::from_utf8(text).map_err(|_| at(path, "its description is not text"))?;
    let v = Value::parse(&text).map_err(bad)?;
    let mut names: Vec<&str> = archive.items.iter().map(|i| i.name.as_str()).collect();
    names.sort_unstable();
    if names != [EVENTS, MANIFEST, LOG] || v.get("schema") != &Value::Num("1".into()) {
        return Err(at(path, "not an archive of the watchdog"));
    }
    let mut said = String::new();
    for name in [LOG, EVENTS] {
        let about = v.get("artifacts").get(name);
        let size = match about.get("bytes") {
            Value::Num(n) => n.parse::<u64>().ok().filter(|n| *n <= MAX_ARTIFACT),
            _ => None,
        };
        let size = size.ok_or_else(|| at(path, format!("{name}: its size is out of range")))?;
        let data = archive.read(name, size).map_err(bad)?;
        if data.len() as u64 != size || about.get("sha256").str() != Some(&hex(&Sha256::digest(&data))) {
            return Err(at(path, format!("{name} does not match its description")));
        }
        let _ = write!(said, ", {name} {size} bytes");
    }
    // Описание пришло вместе с архивом: управляющие знаки в терминал не идут.
    let id = v.get("capture_id").str().unwrap_or("?");
    let id: String = id.chars().take(64).map(|c| if c.is_ascii_graphic() { c } else { '?' }).collect();
    println!("good, capture {id}{said}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_there_and_back() {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64();
        assert!((seconds(&utc()).unwrap() - now).abs() < 1.0);
        assert_eq!(seconds("1970-01-02T00:00:01.500+00:00"), Some(86_401.5));
        assert_eq!(seconds("x"), None);
    }

    /// Перезапуск продолжает с прежнего места; подменённый лог — весь новый.
    #[test]
    fn a_restart_does_not_hide_reads_of_the_canary() {
        assert_eq!(resume(None, (1, 2), 500), 500);
        assert_eq!(resume(Some("1 2 300\n"), (1, 2), 500), 300);
        for other in ["1 3 300", "1 2 501", "1 2", "", "x"] {
            assert_eq!(resume(Some(other), (1, 2), 500), 0, "{other}");
        }
    }

    #[test]
    fn urgent_alerts_are_not_displaced() {
        let shared = Shared::default();
        for _ in 0..QUEUE + 6 {
            shared.signal("guest_log_dropped", "dropped".into());
        }
        shared.signal("canary_access", "canary".into());
        assert_eq!(shared.lost.load(Ordering::Relaxed), 6);
        assert_eq!(shared.next().as_deref(), Some("canary"));
        assert_eq!(shared.next().as_deref(), Some("dropped"));
    }

    #[test]
    fn journals_rotate() {
        let dir = std::env::temp_dir().join(format!("wsos-journal-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let line = format!("{}\n", "x".repeat(300_000));
        for _ in 0..2 {
            let mut j = Journal::open(&dir, "alerts").unwrap();
            (0..15).for_each(|_| j.write(&line).unwrap());
        }
        let mut names: Vec<String> =
            fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        assert_eq!(names.len() as u64, JOURNALS + 1, "{names:?}");
        assert!(names.contains(&"alerts.ndjson".into()) && names[0] > "alerts.00000004".into());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_own_segments_are_removed() {
        let id = "0123456789abcdef0123456789abcdef";
        assert!(is_segment(&format!("segment-{:020}-{id}.zip", 5)) && is_segment(&format!("segment-{:020}-{id}.cms", 5)));
        for other in [format!("segment-5-{id}.zip"), format!("segment-{:020}-{id}", 5), "notes.zip".into()] {
            assert!(!is_segment(&other), "{other}");
        }
    }
}
