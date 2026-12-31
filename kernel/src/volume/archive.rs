//! Снимки, выгрузка и загрузка тома с консоли (`volume snapshot`, `export`,
//! `import`, `restore`, `ls`, `get`).
//!
//! - Выгрузка читает снимок, а не файлы программ: архив — одно
//!   зафиксированное состояние. Без имени она делает временный снимок
//!   ([`TEMPORARY`]) и удаляет его, даже если сеанс оборвался.
//! - Загрузка сначала разбирает архив целиком в память и проверяет его
//!   конец; потом останавливает программы, закрепляет прежнее содержимое
//!   снимком, подменяет `/data` одной фиксацией и перезагружает машину.
//!   Ошибка на любом шаге оставляет прежние данные; если диск не ответил о
//!   самой подмене, команда говорит, что итог покажет загрузка.
//! - Служебные файлы ядра (`.wsos/`: секреты, ключи входа, сертификаты,
//!   правила) выгружаются только по `--system`.

use super::slices;
use super::{
    Contents, Entry, KERNEL_DIR, MOUNT, Reply, Request, ask, mib, post, sync, too_long,
};
use crate::filestore::archive::Damaged;
use crate::fs::{self, MemFile};
use crate::sync::IrqMutex;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};
use wsos_store::{BLOCK, Block, Error, MAX_PATH, MAX_SNAPSHOTS, valid_path};
use wsos_tar as tar;
use wsos_tmpfs::Kind as TreeKind;

/// Начало имён временных снимков: с консоли таких не создать.
pub const TEMPORARY: &str = "tmp-";
/// Файлы ядра, которые не переносятся: счётчик загрузок, журнал и ключ
/// журнала аудита относятся к машине, а не к данным (прежде в списке было
/// `audit` вместо `audit-key`, и ключ журнала подменялся архивом: аудит
/// 2026-12-14, п. 3.1).
const NOT_IMPORTED: [&str; 7] = [
    "boot",
    crate::release::policy::ACCEPTED_FILE,
    crate::audit::FILE,
    crate::logfile::NAME,
    crate::accesslog::NAME,
    crate::vaultkey::FILE,
    super::listed::FILE,
];
/// Границы отката (`apps::floor_refusal`): из архива — только не ниже
/// нынешних, иначе архив снимал бы защиту от старого подписанного выпуска.
const FLOORS: [&str; 3] = ["epoch", crate::apps::OS_EPOCH_FILE, "format"];
/// Отзывы ключей выпусков: из архива — только вдобавок к нынешним.
const REVOKED: &str = "release-revoked";
/// Служебных файлов в архиве не больше: их список растёт в куче ядра
/// (аудит 16.12, H11).
const MAX_SYSTEM_FILES: usize = 64;
/// Страниц за одно чтение снимка.
const BATCH: u32 = 32;
const ENOMEM: i64 = 12;
const S_IFDIR: u32 = 0o040_000;
const S_IFREG: u32 = 0o100_000;
const S_IFLNK: u32 = 0o120_000;

type NodeKind = TreeKind<'static, MemFile>;

/// Куда идёт выгрузка.
pub trait Sink {
    async fn send(&mut self, data: &[u8]) -> Result<(), ()>;

    /// Дыра файла, не длиннее страницы.
    async fn hole(&mut self, len: usize) -> Result<(), ()> {
        self.send(&[0; BLOCK][..len]).await
    }
}

async fn put(out: &mut impl Sink, page: Option<&Block>, len: usize) -> Result<(), String> {
    let sent = match page {
        Some(data) => out.send(&data[..len]).await,
        None => out.hole(len).await,
    };
    sent.map_err(|()| String::from("the receiver is gone"))
}

pub fn explain(error: Error) -> String {
    match error {
        Error::Invalid(why) => String::from(why),
        Error::Corrupt(why) => format!("damaged volume: {why}"),
        Error::NoSpace => String::from("no free space on the volume"),
        Error::NoMemory => String::from("out of memory"),
        Error::Io => String::from("disk error"),
        Error::Unread(_) => crate::storage::unread(error),
        Error::Busy => String::from("the volume is busy, try again"),
        Error::Shared => String::from(
            "both the present files and a newer snapshot continue from this one: drop the newer one first (volume shows the list; volume restore leaves before-...)",
        ),
        Error::NotFound => String::from("no such snapshot"),
        Error::Exists => String::from("the snapshot exists"),
        Error::NotEmpty | Error::Kind => String::from("inconsistent names"),
    }
}

fn now_s() -> u64 {
    crate::clock::now_unix_us() / 1_000_000
}

/// `YYYYMMDD-HHMMSS` UTC.
fn stamp() -> String {
    let unix = now_s();
    let day = unix % 86_400;
    format!(
        "{}-{:02}{:02}{:02}",
        wsos_manifest::tls::date(unix as i64).replace('-', ""),
        day / 3600,
        day / 60 % 60,
        day % 60
    )
}

// --- Снимки --------------------------------------------------------------------

/// Снимки, которые сейчас читают: удалить их нельзя.
static READING: IrqMutex<Vec<String>> = IrqMutex::new("volume snapshot readers", Vec::new());

pub(super) fn in_use(name: &str) -> bool {
    READING.lock().iter().any(|n| n == name)
}

struct Reading(String);

impl Reading {
    fn new(name: &str) -> Self {
        READING.lock().push(String::from(name));
        Self(String::from(name))
    }
}

impl Drop for Reading {
    fn drop(&mut self) {
        {
            let mut reading = READING.lock();
            if let Some(i) = reading.iter().position(|n| *n == self.0) {
                reading.swap_remove(i);
            }
        }
        // Временный снимок — только ради этого чтения.
        if self.0.starts_with(TEMPORARY) {
            post(Request::Drop(core::mem::take(&mut self.0)), None);
        }
    }
}

/// Фиксирует том и закрепляет его состояние под именем.
pub(crate) async fn pin(name: &str) -> Result<(), String> {
    sync()
        .await
        .map_err(|e| format!("the volume cannot be committed (error {e})"))?;
    ask(Request::Snapshot(String::from(name)))
        .await
        .map(|_| ())
        .map_err(explain)
}

pub async fn snapshot(name: Option<&str>) -> Result<String, String> {
    let name = name.map_or_else(stamp, String::from);
    if name.starts_with(TEMPORARY) {
        return Err(format!("names starting with {TEMPORARY} are reserved"));
    }
    pin(&name).await?;
    log!("volume", "snapshot {name} created");
    Ok(format!("snapshot {name} created\n"))
}

pub async fn drop_snapshot(name: &str) -> Result<String, String> {
    ask(Request::Drop(String::from(name)))
        .await
        .map_err(explain)?;
    log!("volume", "snapshot {name} dropped");
    Ok(format!("snapshot {name} dropped\n"))
}

pub async fn snapshots() -> Result<String, String> {
    let Reply::Snapshots(list) = ask(Request::Snapshots).await.map_err(explain)? else {
        return Err(String::from("unexpected reply"));
    };
    let (used, total) = (
        crate::metrics::VOL_USED_BLOCKS.get(),
        crate::metrics::VOL_BLOCKS.get(),
    );
    let mut text = format!(
        "volume: {} of {} MiB used, {} of {MAX_SNAPSHOTS} snapshots\n",
        mib(used),
        mib(total),
        list.len()
    );
    for s in list {
        let day = s.created % 86_400;
        let _ = writeln!(
            text,
            "{:32} {} {:02}:{:02} UTC, generation {}, the volume had {} MiB in use",
            s.name,
            wsos_manifest::tls::date(s.created as i64),
            day / 3600,
            day / 60 % 60,
            s.generation,
            mib(s.blocks)
        );
    }
    Ok(text)
}

/// Снимок, открытый для чтения.
struct Source {
    contents: Arc<Contents>,
    _reading: Reading,
    /// Файлы в том порядке, в каком их попросят ([`Source::expect`]), и
    /// первый, до которого пачки ещё не дошли.
    order: Vec<u32>,
    next: usize,
    ahead: BTreeMap<u32, Vec<Option<Box<Block>>>>,
}

impl Source {
    async fn open(name: &str) -> Result<Self, String> {
        let reading = Reading::new(name);
        match ask(Request::Open(String::from(name))).await {
            Ok(Reply::Opened(contents)) => Ok(Self {
                contents,
                _reading: reading,
                order: Vec::new(),
                next: 0,
                ahead: BTreeMap::new(),
            }),
            Ok(_) => Err(String::from("unexpected reply")),
            Err(e) => Err(explain(e)),
        }
    }

    /// Скоро попросят все файлы с этими именами, по порядку: мелкие читать
    /// пачками, а не ждать диск на каждом.
    fn expect(&mut self, wanted: impl Fn(&str) -> bool) {
        let mut seen = BTreeSet::new();
        let names = self.contents.names().iter();
        let files = names.filter(|n| n.kind == Entry::File && wanted(&n.path));
        self.order = files.map(|n| n.id).filter(|&id| seen.insert(id)).collect();
        self.next = 0;
    }

    /// Файл `id`, если он дошёл в пачке; за следующей пачкой идёт сам.
    async fn early(&mut self, id: u32) -> Option<Vec<Option<Box<Block>>>> {
        if !self.ahead.contains_key(&id) {
            let rest = &self.order[self.next..];
            let at = rest.iter().position(|&o| o == id)?;
            let len = |id| self.contents.len(id);
            let (seen, ids) = super::upkeep::together(rest[at..].iter().copied(), len);
            self.next += at + seen;
            let view = self.contents.clone();
            self.ahead = match ask(Request::Files { view, ids }).await {
                Ok(Reply::Files(files)) => files,
                // Причину назовёт чтение по одному.
                _ => BTreeMap::new(),
            };
        }
        self.ahead.remove(&id)
    }

    /// Содержимое файла по порядку, кусками не больше страницы.
    async fn file(&mut self, id: u32, out: &mut impl Sink) -> Result<(), String> {
        let mut left = self.contents.len(id);
        for page in self.early(id).await.into_iter().flatten() {
            let n = left.min(BLOCK as u64) as usize;
            put(out, page.as_deref(), n).await?;
            left -= n as u64;
        }
        let mut first = 0;
        while left > 0 {
            let request = Request::Pages {
                view: self.contents.clone(),
                id,
                first,
                count: left.div_ceil(BLOCK as u64).min(BATCH.into()) as u32,
            };
            let Reply::Pages(pages) = ask(request).await.map_err(explain)? else {
                return Err(String::from("unexpected reply"));
            };
            first += pages.len() as u32;
            for page in &pages {
                let n = left.min(BLOCK as u64) as usize;
                put(out, page.as_deref(), n).await?;
                left -= n as u64;
            }
        }
        Ok(())
    }
}

// --- Выгрузка ------------------------------------------------------------------

/// Ключ учётной записи `wsos-acme` в его `/data`; рядом бывают недописанный и
/// отложенный ключ отключённой записи.
const ACME_ACCOUNT: &str = "acme/account.pk8";
const ACME_COPIES: [&str; 3] = ["", ".new", ".deactivated"];

/// Тот же ключ на томе: в области клиента, а в снимке прежней раскладки — в
/// корне. Область, у которой программы в манифесте больше нет, могла быть
/// клиентом прежнего выпуска.
fn is_acme_account(path: &str) -> bool {
    let programs = crate::apps::get().map_or(&[][..], |m| &m.programs);
    let area = path.strip_prefix(fs::AREAS).and_then(|p| p.strip_prefix('/')?.split_once('/'));
    let file = area.map_or(path, |(_, file)| file);
    let copy = file.strip_prefix(ACME_ACCOUNT);
    if !copy.is_some_and(|copy| ACME_COPIES.contains(&copy)) {
        return false;
    }
    match area {
        None => programs.iter().any(|p| p.acme),
        Some((area, _)) => {
            let mut owners = programs.iter().filter(|p| p.process.area == *area).peekable();
            owners.peek().is_none() || owners.any(|p| p.acme)
        }
    }
}

/// Пишет снимок архивом tar. Повреждённых файлов и ссылок в архиве нет, и тогда
/// выгрузка, дойдя до конца, отвечает ошибкой: иначе приёмник счёл бы такую
/// копию полной и убрал прежнюю, где они целы. Ошибка: началась ли выдача (тогда архив
/// остаётся без конца и загрузка его не примет) и причина.
pub async fn export(
    name: Option<&str>,
    system: bool,
    out: &mut impl Sink,
) -> Result<(), (bool, String)> {
    let before = |e: String| (false, e);
    let temporary = name.is_none();
    let name = match name {
        Some(name) => String::from(name),
        None => {
            let name = format!("{TEMPORARY}{}", crate::time::uptime_us());
            pin(&name).await.map_err(before)?;
            name
        }
    };
    let mut source = Source::open(&name).await.map_err(before)?;
    let contents = source.contents.clone();
    source.expect(|path| system || !path.starts_with(KERNEL_DIR));
    let now = now_s();
    let mut head = Vec::new();
    let (mut files, mut bytes) = (0u64, 0u64);
    // Ключ учётной записи ACME: им отзывают сертификаты сайта. Без него клиент
    // заводит новую запись, поэтому в копии данных он ни к чему.
    // Файл с несколькими именами: первое — данными, остальные — ссылками.
    let mut written: BTreeMap<u32, &str> = BTreeMap::new();
    let mut damaged = Damaged::default();
    let gone = |()| (true, String::from("the receiver is gone"));
    for n in contents.names() {
        // Копии ключа хранилища годятся только этой машине.
        let own = n.path.strip_prefix(KERNEL_DIR) == Some(crate::vaultkey::FILE);
        let account = is_acme_account(&n.path);
        if own || (account || n.path.starts_with(KERNEL_DIR)) && !system {
            continue;
        }
        // Файл с испорченным блоком оборвал бы архив на середине.
        let unreadable = match &n.kind {
            Entry::Dir => false,
            Entry::Link(target) => target == super::DAMAGED_LINK,
            Entry::File => {
                super::was_damaged(n.id) && source.file(n.id, &mut Nowhere).await.is_err()
            }
        };
        if unreadable {
            log!(
                "volume",
                "WARNING: export: {} is damaged on the disk: skipped",
                n.path.escape_debug()
            );
            damaged.add(&n.path);
            continue;
        }
        let times = source.contents.times(n.id);
        // Без метки (том прежней раскладки) — время выгрузки.
        let mtime = match times.mtime {
            0 => now,
            ns => ns.div_euclid(1_000_000_000).max(0) as u64,
        };
        let mut data = None;
        let kind = match &n.kind {
            Entry::Dir => tar::Kind::Dir,
            Entry::Link(target) => tar::Kind::Symlink(target.clone()),
            Entry::File => match written.get(&n.id) {
                Some(first) => tar::Kind::Link(String::from(*first)),
                None => {
                    let len = source.contents.len(n.id);
                    written.insert(n.id, &n.path);
                    data = Some((n.id, len));
                    tar::Kind::File(len)
                }
            },
        };
        head.clear();
        tar::header(
            &mut head,
            &tar::Entry {
                path: n.path.clone(),
                mode: n.mode,
                mtime,
                kind,
            },
        );
        out.send(&head).await.map_err(gone)?;
        if let Some((id, len)) = data {
            source.file(id, out).await.map_err(|e| (true, e))?;
            out.send(&tar::END[..tar::padding(len)])
                .await
                .map_err(gone)?;
            files += 1;
            bytes += len;
        }
    }
    // У шифрованного тома служебные файлы — не в хранилище, и в снимке их нет:
    // в архив идут нынешние.
    for (name, data) in if system { super::open::contents() } else { Vec::new() } {
        if name == crate::vaultkey::FILE {
            continue;
        }
        head.clear();
        let entry = tar::Entry {
            path: format!("{KERNEL_DIR}{name}"),
            mode: 0o100600,
            mtime: now,
            kind: tar::Kind::File(data.len() as u64),
        };
        tar::header(&mut head, &entry);
        for part in [&head, &data, &tar::END[..tar::padding(data.len() as u64)]] {
            out.send(part).await.map_err(gone)?;
        }
        files += 1;
        bytes += data.len() as u64;
    }
    out.send(&tar::END).await.map_err(gone)?;
    let what = format!(
        "export of {}: {files} files, {} KiB{}{}",
        if temporary {
            "the current state"
        } else {
            &name
        },
        bytes / 1024,
        if system { ", with system files" } else { "" },
        if damaged.is_empty() {
            ""
        } else {
            ", DAMAGED FILES SKIPPED"
        }
    );
    log!("volume", "{what}");
    crate::audit::record("volume", &what);
    if damaged.is_empty() {
        crate::metrics::VOL_EXPORT_TIME.set(now_s());
    }
    damaged.finish(Damaged::LEFT_OUT)
}

// --- Просмотр ------------------------------------------------------------------

/// Путь внутри тома: `db/app.sqlite` и `/data/db/app.sqlite` — одно.
fn relative(path: &str) -> Result<String, String> {
    let full = wsos_tmpfs::normalize(MOUNT, path);
    match full.strip_prefix(MOUNT) {
        Some("") => Ok(String::new()),
        Some(rest) if rest.starts_with('/') => Ok(String::from(&rest[1..])),
        _ => Err(format!("{path}: not under {MOUNT}")),
    }
}

/// Узел работающего тома; ссылка за пределы тома — ошибка.
fn live_node(path: &str) -> Result<(String, fs::Node), String> {
    let full = format!("{MOUNT}/{}", relative(path)?);
    let (found, node) = fs::lookup(crate::apps::live(), "/", &full, true)
        .map_err(|e| format!("{path}: error {e}"))?;
    if found != MOUNT && !found.starts_with(&format!("{MOUNT}/")) {
        return Err(format!("{path}: leads outside {MOUNT}"));
    }
    Ok((found, node))
}

fn line(text: &mut String, name: &str, mode: u32, what: &str) {
    let _ = writeln!(
        text,
        "{:04o} {what:>12} {}",
        mode & 0o7777,
        name.escape_debug()
    );
}

pub async fn list(path: &str, snapshot: Option<&str>) -> Result<String, String> {
    let mut text = String::new();
    let link = |target: &str| format!("link -> {}", target.escape_debug());
    if let Some(snapshot) = snapshot {
        let source = Source::open(snapshot).await?;
        let dir = relative(path)?;
        let names = source.contents.names();
        let at = names.iter().find(|n| n.path == dir);
        if !dir.is_empty() && at.is_none() {
            return Err(format!("{path}: no such file"));
        }
        let only = at.filter(|n| n.kind != Entry::Dir);
        for n in names.iter().filter(|n| !n.path.starts_with(KERNEL_DIR)) {
            let (parent, name) = n.path.rsplit_once('/').unwrap_or(("", &n.path));
            let shown = match only {
                Some(only) => core::ptr::eq(only, n),
                None => parent == dir,
            };
            if shown {
                let what = match &n.kind {
                    Entry::Dir => String::from("dir"),
                    Entry::Link(target) => link(target),
                    Entry::File => format!("{}", source.contents.len(n.id)),
                };
                line(&mut text, name, n.mode, &what);
            }
        }
        return Ok(text);
    }
    let (found, node) = live_node(path)?;
    let nodes = if matches!(node.kind, TreeKind::Dir) {
        fs::with(crate::apps::live(), |t| t.list(&found)).map_err(|e| format!("error {e}"))?
    } else {
        let name = found.rsplit('/').next().unwrap_or_default();
        alloc::vec![(String::from(name), node)]
    };
    for (name, node) in nodes {
        let what = match &node.kind {
            TreeKind::Dir => String::from("dir"),
            TreeKind::Symlink(target) => link(target),
            TreeKind::Mem(file) => format!("{}", file.len()),
            TreeKind::File(data) => format!("{}", data.len()),
        };
        line(&mut text, &name, node.mode(), &what);
    }
    Ok(text)
}

/// Содержимое одного файла. Ошибка — как у [`export`].
pub async fn get(
    path: &str,
    snapshot: Option<&str>,
    out: &mut impl Sink,
) -> Result<(), (bool, String)> {
    let before = |e: String| (false, e);
    if let Some(snapshot) = snapshot {
        let mut source = Source::open(snapshot).await.map_err(before)?;
        let path = relative(path).map_err(before)?;
        let found = source.contents.names().iter().find(|n| n.path == path);
        return match found {
            Some(n) if n.kind == Entry::File && !path.starts_with(KERNEL_DIR) => {
                source.file(n.id, out).await.map_err(|e| (true, e))
            }
            Some(_) => Err(before(format!("{path}: not a file"))),
            None => Err(before(format!("{path}: no such file"))),
        };
    }
    let (_, node) = live_node(path).map_err(before)?;
    let TreeKind::Mem(file) = node.kind else {
        return Err(before(format!("{path}: not a file")));
    };
    if file.damaged() {
        return Err(before(format!("{path}: damaged blocks on the disk")));
    }
    // Не больше длины на начало: файл, который дописывают, не бесконечен.
    let len = file.len();
    let mut buf = alloc::vec![0u8; 4 * BLOCK];
    let mut pos = 0;
    while pos < len {
        let want = (len - pos).min(buf.len() as u64) as usize;
        let n = file.read_at(pos, &mut buf[..want]);
        if n == 0 {
            break;
        }
        out.send(&buf[..n])
            .await
            .map_err(|()| (true, String::from("the receiver is gone")))?;
        pos += n as u64;
    }
    Ok(())
}

// --- Загрузка ------------------------------------------------------------------

/// Новое содержимое тома, собранное в памяти.
#[derive(Default)]
struct Staged {
    /// Путь в томе → права с типом и содержимое.
    nodes: BTreeMap<String, (u32, NodeKind)>,
    system: Vec<(String, Arc<MemFile>)>,
    /// Имена всех служебных файлов источника, и пропущенных тоже.
    seen: BTreeSet<String>,
    files: u64,
    bytes: u64,
    /// Принимать служебные файлы `.wsos/` (`volume import --system`).
    allow_system: bool,
    /// Только эта область программы (`/data/.apps/ИМЯ`): остальное в
    /// источнике пропускается, а на томе не меняется.
    area: Option<String>,
}

/// Каталог области `name` в томе.
fn area_path(name: &str) -> Result<String, String> {
    if name.contains('/') || !valid_path(name) {
        return Err(format!(
            "{}: not a name of a program area",
            name.escape_debug()
        ));
    }
    Ok(format!("{}/{name}", fs::AREAS))
}

/// `path` — каталог `dir` или что-то в нём.
fn within(path: &str, dir: &str) -> bool {
    path.strip_prefix(dir)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Есть ли в куче место ещё под одно имя с файлом. Числом имена не
/// ограничены: сколько их помещалось на томе, решали `data_files` программ, и
/// своя же копия тома обязана загрузиться обратно.
fn name_fits(path: &str) -> Result<(), String> {
    crate::memory::heap_allows(path.len() as u64 + 1024)
        .then_some(())
        .ok_or_else(|| String::from("out of kernel memory for the names of files"))
}

impl Staged {
    fn wants(&self, path: &str) -> bool {
        self.area.as_ref().is_none_or(|a| within(path, a))
    }

    /// Область есть в источнике: иначе загрузка стёрла бы её целиком.
    fn has_area(&self, what: &str) -> Result<(), String> {
        match &self.area {
            Some(a) if !self.nodes.contains_key(a) => Err(format!("no {a} in the {what}")),
            _ => Ok(()),
        }
    }

    fn add(&mut self, path: &str, mode: u32, kind: NodeKind) -> Result<(), String> {
        // `MOUNT` и `/` впереди — тоже в пределах длины пути.
        if !valid_path(path) || path.len() + MOUNT.len() + 1 > MAX_PATH {
            return Err(format!("bad path {}", path.escape_debug()));
        }
        // Каталоги, которых нет в архиве отдельной записью.
        for (i, _) in path.match_indices('/') {
            match self.nodes.get(&path[..i]) {
                Some((_, TreeKind::Dir)) => {}
                Some(_) => return Err(format!("{}: not a directory", path[..i].escape_debug())),
                None => {
                    // Каждый неявный каталог — тоже узел (проход 3, L1).
                    name_fits(path)?;
                    let dir = (S_IFDIR | 0o755, TreeKind::Dir);
                    self.nodes.insert(String::from(&path[..i]), dir);
                }
            }
        }
        let is_dir = matches!(kind, TreeKind::Dir);
        let repeated = match self.nodes.get(path) {
            Some((_, TreeKind::Dir)) => !is_dir,
            Some(_) => true,
            None => false,
        };
        if repeated {
            return Err(format!("{}: twice in the archive", path.escape_debug()));
        }
        name_fits(path)?;
        self.nodes.insert(String::from(path), (mode, kind));
        Ok(())
    }

    /// Запись архива; файл, в который пойдут её данные.
    fn entry(&mut self, entry: tar::Entry) -> Result<Option<Arc<MemFile>>, String> {
        let new = || MemFile::new(&[]).map_err(|_| String::from("out of memory for files"));
        let path = entry.path.as_str();
        if !self.wants(path) {
            return Ok(None);
        }
        if path.is_empty() || path == KERNEL_DIR.trim_end_matches('/') {
            return match entry.kind {
                tar::Kind::Dir => Ok(None),
                _ => Err(String::from("bad path in the archive")),
            };
        }
        if let Some(name) = path.strip_prefix(KERNEL_DIR) {
            // Ключи входа, правила, сертификаты и окружение из архива — только
            // по явному `--system` (аудит 2026-12-14, п. 3.1).
            if !self.allow_system {
                return Err(format!(
                    "system file {} in the archive: volume import --system takes keys, rules and certificates from it",
                    path.escape_debug()
                ));
            }
            if !matches!(entry.kind, tar::Kind::File(_)) || name.contains('/') || !valid_path(name)
            {
                return Err(format!("bad system file {}", path.escape_debug()));
            }
            if let tar::Kind::File(len) = entry.kind
                && too_long(name, len)
            {
                return Err(format!("system file {} is too long: {len} bytes", path.escape_debug()));
            }
            // Проверки смотрят на первый файл с именем, а останется последний.
            if self.seen.contains(name) {
                return Err(format!("{}: twice in the archive", path.escape_debug()));
            }
            if self.seen.len() >= MAX_SYSTEM_FILES {
                return Err(format!(
                    "more than {MAX_SYSTEM_FILES} system files in the archive"
                ));
            }
            let file = new()?;
            self.seen.insert(String::from(name));
            if !NOT_IMPORTED.contains(&name) {
                self.system
                    .try_reserve(1)
                    .map_err(|_| String::from("out of memory for files"))?;
                self.system.push((String::from(name), file.clone()));
            }
            return Ok(Some(file));
        }
        match entry.kind {
            tar::Kind::Dir => self.add(path, S_IFDIR | entry.mode, TreeKind::Dir)?,
            tar::Kind::Symlink(target) => {
                if target.is_empty() || target.len() > MAX_PATH {
                    return Err(format!("{}: bad link", path.escape_debug()));
                }
                self.add(path, S_IFLNK | 0o777, TreeKind::Symlink(target))?;
            }
            tar::Kind::Link(first) => {
                let Some((mode, TreeKind::Mem(file))) = self.nodes.get(&first) else {
                    return Err(format!("{}: link to a missing file", path.escape_debug()));
                };
                let (mode, file) = (*mode, file.clone());
                self.add(path, mode, TreeKind::Mem(file))?;
            }
            tar::Kind::File(_) => {
                let file = new()?;
                let kind = TreeKind::Mem(file.clone());
                self.add(path, S_IFREG | entry.mode, kind)?;
                self.files += 1;
                return Ok(Some(file));
            }
        }
        Ok(None)
    }
}

/// Дописывает в конец файла целиком или возвращает ошибку.
fn append(file: &MemFile, data: &[u8]) -> Result<(), String> {
    let end = file.len() + data.len() as u64;
    match file.write_at(None, data) {
        Ok(at) if at == end => Ok(()),
        _ => Err(no_memory()),
    }
}

/// Памяти для файла тома не нашлось: какой именно.
fn no_memory() -> String {
    match fs::machine_full(None, None) {
        Some((what, numbers)) => format!("out of memory for files: {what}, {numbers}"),
        None => format!("out of memory for files: the kernel heap holds {}", crate::memory::heap_state()),
    }
}

async fn receive(
    input: &mut impl crate::release::Source,
    system: bool,
    area: Option<String>,
) -> Result<Staged, String> {
    let mut staged = Staged {
        allow_system: system,
        area,
        ..Staged::default()
    };
    let mut reader = tar::Reader::new();
    let mut current: Option<Arc<MemFile>> = None;
    // Метки — после данных: запись их обновляет.
    let mut mtimes: Vec<(Arc<MemFile>, u64)> = Vec::new();
    let mut buf = alloc::vec![0u8; 4 * BLOCK];
    loop {
        let n = input.chunk(&mut buf).await?;
        if n == 0 {
            break;
        }
        let mut piece = &buf[..n];
        loop {
            match reader
                .next(&mut piece)
                .map_err(|e| format!("bad archive: {}", e.0))?
            {
                tar::Event::Entry(entry) => {
                    let mtime = entry.mtime;
                    current = staged.entry(entry)?;
                    if let Some(file) = &current {
                        mtimes
                            .try_reserve(1)
                            .map_err(|_| String::from("out of memory for files"))?;
                        mtimes.push((file.clone(), mtime));
                    }
                }
                tar::Event::Data(data) => {
                    if let Some(file) = &current {
                        append(file, data)?;
                        staged.bytes += data.len() as u64;
                    }
                }
                tar::Event::More | tar::Event::End => break,
            }
        }
        crate::user::yield_now().await;
    }
    if !reader.finished() {
        return Err(String::from("the archive is cut short"));
    }
    for (file, mtime) in mtimes {
        let mtime = i64::try_from(mtime)
            .unwrap_or(0)
            .saturating_mul(1_000_000_000);
        file.set_times(fs::Times {
            mtime,
            ctime: fs::now_ns(),
        });
    }
    staged.has_area("archive")?;
    Ok(staged)
}

/// Читает, но никуда не пишет: прочтётся ли файл целиком.
struct Nowhere;

impl Sink for Nowhere {
    async fn send(&mut self, _: &[u8]) -> Result<(), ()> {
        Ok(())
    }
}

/// Файл в памяти; второе поле — почему запись не удалась.
struct IntoFile<'a>(&'a MemFile, Option<String>);

impl Sink for IntoFile<'_> {
    async fn send(&mut self, data: &[u8]) -> Result<(), ()> {
        append(self.0, data).map_err(|e| self.1 = Some(e))
    }

    /// Дыра остаётся дырой: файл из одних дыр занял бы памяти на всю длину.
    async fn hole(&mut self, len: usize) -> Result<(), ()> {
        let end = self.0.len() + len as u64;
        self.0.extend(end).map_err(|_| self.1 = Some(no_memory()))
    }
}

/// Нынешний файл `path`, если он не прочёлся с диска: в снимке — те же блоки, и
/// возврат к снимку его не чинит и не портит.
fn same_damage(path: &str) -> Option<Arc<MemFile>> {
    let full = format!("{MOUNT}/{path}");
    match fs::lookup(crate::apps::live(), "/", &full, false).ok()?.1.kind {
        TreeKind::Mem(file) if file.damaged() => Some(file),
        _ => None,
    }
}

async fn from_snapshot(name: &str, area: Option<String>) -> Result<Staged, String> {
    let mut source = Source::open(name).await?;
    let mut staged = Staged {
        area,
        ..Staged::default()
    };
    let contents = source.contents.clone();
    source.expect(|path| !path.starts_with(KERNEL_DIR) && staged.wants(path));
    let mut files: BTreeMap<u32, Arc<MemFile>> = BTreeMap::new();
    for n in contents.names() {
        if n.path.starts_with(KERNEL_DIR) || !staged.wants(&n.path) {
            continue;
        }
        let kind = match &n.kind {
            Entry::Dir => TreeKind::Dir,
            Entry::Link(target) => TreeKind::Symlink(target.clone()),
            Entry::File => {
                let file = match files.get(&n.id) {
                    Some(file) => file.clone(),
                    None => {
                        let file = MemFile::new(&[]).map_err(|_| no_memory())?;
                        let mut into = IntoFile(&file, None);
                        let read = source.file(n.id, &mut into).await;
                        // Не поместилось в память — не ошибка чтения снимка.
                        if let Some(why) = into.1 {
                            return Err(format!("{}: {why}", n.path.escape_debug()));
                        }
                        let file = match read {
                            Ok(()) => {
                                file.set_times(fs::Times {
                                    mtime: source.contents.times(n.id).mtime,
                                    ctime: fs::now_ns(),
                                });
                                file
                            }
                            Err(e) => {
                                let live = super::was_damaged(n.id).then(|| same_damage(&n.path));
                                let live = live.flatten().ok_or_else(|| {
                                    format!("{}: {e}", n.path.escape_debug())
                                })?;
                                log!(
                                    "volume",
                                    "WARNING: {} is damaged on the disk, in the snapshot too: left as it is",
                                    n.path.escape_debug()
                                );
                                live
                            }
                        };
                        staged.files += 1;
                        staged.bytes += file.len();
                        files.insert(n.id, file.clone());
                        file
                    }
                };
                TreeKind::Mem(file)
            }
        };
        staged.add(&n.path, n.mode, kind)?;
    }
    staged.has_area("snapshot")?;
    Ok(staged)
}

type Nodes = Vec<(String, u32, NodeKind)>;

fn clear(t: &mut fs::Tree, nodes: &[(String, u32, NodeKind)]) {
    // Дети — раньше каталогов.
    for (path, _, kind) in nodes.iter().rev() {
        let _ = t.remove(path, matches!(kind, TreeKind::Dir));
    }
}

/// Подменяет всё под `/data` или только область `area`; возвращает прежнее.
/// Дерево меняется под одной блокировкой: фиксация видит либо прежнее, либо
/// новое.
fn swap(new: &Nodes, area: Option<&str>) -> Result<Nodes, i64> {
    // Выгрузка, сделанная до частных `/data`, раскладывается по областям,
    // и области манифеста есть и после подмены: работающие программы свои
    // области заново не создают.
    let areas = super::Areas::of_manifest();
    let mut said = Vec::new();
    // Списки прежних и новых имён и сами новые имена — в куче ядра.
    let cost = |path: &str| path.len() as u64 + 512;
    let mut need: u64 = new.iter().map(|(p, ..)| cost(p)).sum();
    let r = fs::with(crate::apps::live(), |t| {
        let prefix = format!("{MOUNT}/");
        let ours = |p: &str| match area {
            Some(a) => p.strip_prefix(&prefix).is_some_and(|p| within(p, a)),
            None => p.starts_with(&prefix),
        };
        need += t
            .inside(MOUNT)
            .filter(|(p, _)| ours(p))
            .map(|(p, _)| cost(&p))
            .sum::<u64>();
        if !crate::memory::heap_allows(need) {
            return Err(-ENOMEM);
        }
        let old: Nodes = t
            .inside(MOUNT)
            .filter(|(p, _)| ours(p))
            .map(|(p, n)| (p, n.mode(), n.kind.clone()))
            .collect();
        // Как при загрузке тома: его имена — сверх запаса, оставленного программам.
        t.grow_node_limit(new.len().saturating_sub(old.len()));
        clear(t, &old);
        for (i, (path, mode, kind)) in new.iter().enumerate() {
            if let Err(e) = t.insert(path.clone(), kind.clone(), *mode) {
                clear(t, &new[..i]);
                for (path, mode, kind) in &old {
                    let _ = t.insert(path.clone(), kind.clone(), *mode);
                }
                return Err(e);
            }
        }
        said = areas.lay_out(t);
        Ok(old)
    })?;
    super::Areas::report(said);
    fs::adopt_areas(crate::apps::live());
    r
}

static REPLACING: AtomicBool = AtomicBool::new(false);

/// Одна подмена за раз; снимается и при обрыве сеанса.
struct Turn;

impl Turn {
    fn take() -> Result<Self, String> {
        if REPLACING.swap(true, Ordering::AcqRel) {
            return Err(String::from("another import or restore is running"));
        }
        Ok(Self)
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        REPLACING.store(false, Ordering::Release);
    }
}

/// Есть ли в `/data` что терять. Каталоги областей ядро заводит само: пустые
/// есть и на новой машине, куда возвращают копию. Файлов нет только в памяти
/// ([`reload`] не закончен) — на диске они целы.
fn has_files() -> bool {
    if super::commit::abandoned() {
        return true;
    }
    let areas = format!("{MOUNT}/{}", fs::AREAS);
    fs::with(crate::apps::live(), |t| {
        t.list(MOUNT).iter().any(|(name, _)| name != fs::AREAS)
            || t.list(&areas)
                .iter()
                .any(|(area, _)| !t.list(&format!("{areas}/{area}")).is_empty())
    })
    .unwrap_or(true)
}

async fn check(over: bool) -> Result<(), String> {
    if !super::mounted() {
        return Err(String::from("no mounted data volume"));
    }
    if super::closed() {
        return Err(String::from("the data volume is encrypted and not open: see status"));
    }
    if !has_files() {
        return Ok(());
    }
    if !over {
        return Err(format!(
            "{MOUNT} is not empty: add --replace to put the new files in its place (a snapshot keeps the old ones)"
        ));
    }
    match ask(Request::Snapshots).await.map_err(explain)? {
        Reply::Snapshots(list) if list.len() >= MAX_SNAPSHOTS => Err(String::from(
            "no room for the snapshot of the old files: drop one (volume drop NAME)",
        )),
        _ => Ok(()),
    }
}

/// Новое содержимое — на место прежнего, затем перезагрузка. Отдельной
/// задачей: сеанс, оборванный посреди подмены, её не прерывает.
async fn replace(
    work: impl Future<Output = Result<String, String>> + 'static,
    turn: Turn,
    what: &'static str,
) -> Result<String, String> {
    let result = Arc::new(IrqMutex::new("volume replace", None));
    let reply = result.clone();
    crate::executor::spawn(async move {
        let _turn = turn;
        log!("volume", "{what}: stopping programs");
        let done = match crate::apps::stop_all().await {
            Ok(()) => work.await,
            Err(e) => Err(e),
        };
        match &done {
            Ok(text) => {
                log!("volume", "{}", text.trim_end());
                crate::audit::record("volume", text.trim_end());
            }
            Err(why) => {
                log!("volume", "WARNING: {what} failed: {why}");
                crate::audit::record("volume", &format!("{what} failed: {why}"));
            }
        }
        crate::boot::leave();
        *reply.lock() = Some(done);
        // Ответ успевает уйти.
        crate::timer::sleep_ms(500).await;
        crate::boot::reboot_clean().await
    });
    loop {
        if let Some(done) = result.lock().take() {
            return done
                .map(|text| format!("{text}rebooting\n"))
                .map_err(|why| match super::commit::unsure() {
                    true => format!("{why}; rebooting"),
                    false => format!("{why}; the old files are in place, rebooting"),
                });
        }
        crate::timer::sleep_ms(20).await;
    }
}

/// Ошибка подмены словами. Диск не ответил на саму подмену — на нём может быть
/// и прежнее, и новое: обещать нельзя ни того ни другого.
fn failed(why: String, before: Option<&str>) -> String {
    if !super::commit::unsure() {
        return why;
    }
    let old = match before {
        Some(name) => format!("snapshot {name}, if it is in the list, holds the old ones"),
        None => String::from("there is no snapshot of the old ones"),
    };
    format!(
        "{why}; the disk did not answer, so the next boot may find the old files or the new ones: look at them after it ({old})"
    )
}

/// `last` — дальше только перезагрузка: прежние файлы вернёт она, и держать их
/// в памяти на случай отказа незачем.
async fn replace_stopped(
    staged: Staged,
    what: &str,
    keep_old: bool,
    last: bool,
) -> Result<String, String> {
    let mut text = format!(
        "{what}: {} files, {} KiB, {} system files\n",
        staged.files,
        staged.bytes / 1024,
        staged.system.len()
    );
    let mut before = None;
    if keep_old && has_files() {
        let name = format!("before-{}", stamp());
        pin(&name).await?;
        let _ = writeln!(text, "the old files are in snapshot {name}");
        before = Some(name);
    }
    let kept = before.clone();
    let area = staged.area;
    let nodes: Nodes = staged
        .nodes
        .into_iter()
        // Каталоги над областью на томе уже есть.
        .filter(|(path, _)| area.as_ref().is_none_or(|a| within(path, a)))
        .map(|(path, (mode, kind))| (format!("{MOUNT}/{path}"), mode, kind))
        .collect();
    // Данные из копии не снимают карантин и не возвращают его.
    let mut system = staged.system;
    system.retain(|(name, _)| *name != crate::quarantine::FILE);
    // Список записанных файлов и его номер — той же фиксацией, что и они.
    let writes = match system.is_empty() {
        true => None,
        false => Some(super::KERNEL_WRITES.lock().await),
    };
    let list = match &writes {
        Some(_) => super::listing_with(&mut system).map_err(|_| no_memory())?,
        None => None,
    };
    // Дерево и служебные файлы меняются между фиксациями: на диске — либо
    // прежнее, либо всё новое.
    let turn = super::commit::hold().await;
    if cfg!(feature = "restore-pause-test") {
        log!("volume", "test: the files are about to be replaced");
        crate::timer::sleep_ms(6_000).await;
    }
    let mut old = match swap(&nodes, area.as_deref()) {
        Ok(old) => old,
        Err(e) => {
            drop(turn);
            // Прежние файлы на месте: повторы не должны занять все снимки.
            if let Some(name) = before.filter(|_| !last) {
                let _ = drop_snapshot(&name).await;
            }
            return Err(format!("cannot place the files (error {e})"));
        }
    };
    super::commit::publish(&turn, system, last);
    // Фиксации сотни тысяч имён нужна вся куча, какая есть.
    slices::free(nodes).await;
    if last {
        slices::free(core::mem::take(&mut old)).await;
    }
    drop(turn);
    let mut synced = match sync().await {
        // Подмену уже отвергла фиксация, начатая раньше этой.
        Ok(()) if super::commit::abandoned() => Err(-ENOMEM),
        r => r,
    };
    if synced.is_err() && !last {
        let turn = super::commit::hold().await;
        if super::commit::withdraw(&turn) {
            let back = swap(&old, area.as_deref());
            drop(turn);
            // Копия нужна, пока прежние файлы не вернулись и на диск.
            if sync().await.is_ok()
                && back.is_ok()
                && let Some(name) = before
            {
                let _ = drop_snapshot(&name).await;
            }
        } else {
            // Следующая фиксация, по таймеру, удалась: подмена на диске.
            synced = Ok(());
        }
    }
    slices::free(old).await;
    if let Err(e) = synced {
        let why = if e == -28 {
            String::from("no free space on the volume")
        } else {
            format!("the volume cannot be committed (error {e})")
        };
        return Err(failed(why, kept.as_deref()));
    }
    if let Some(list) = list {
        super::listed_now(list).await;
    }
    drop(writes);
    Ok(text)
}

/// Что взять из служебных файлов архива.
#[derive(Clone, Copy)]
pub struct System {
    /// Служебные файлы вообще (`--system`).
    pub files: bool,
    /// И ключи входа, которые он добавляет (`--keys`).
    pub keys: bool,
}

/// Загружает архив из `input` на место содержимого тома.
pub async fn import(
    input: &mut impl crate::release::Source,
    over: bool,
    system: System,
) -> Result<String, String> {
    let turn = Turn::take()?;
    check(over).await?;
    let mut staged = receive(input, system.files, None).await?;
    let (mut texts, foreign) = opened(&staged.system)?;
    keep_floors(&mut texts);
    keep_revoked(&mut texts);
    let foreign_keys = foreign.iter().any(|n| n == crate::keys::FILE);
    let changed = keep_keys(&mut texts, system.keys && !foreign_keys)?;
    staged.system = sealed(texts)?;
    if !staged.system.is_empty() {
        let names: Vec<&str> = staged.system.iter().map(|(n, _)| n.as_str()).collect();
        crate::audit::record("volume-import-system", &names.join(" "));
    }
    for line in &changed {
        log!("keys", "volume import: key {line}");
        crate::audit::record("keys", &format!("volume import: key {line}"));
    }
    let work = async move {
        // Пока шла загрузка, программы работали и могли завести свои файлы.
        if !over {
            check(false).await?;
        }
        replace_stopped(staged, "import", true, true).await
    };
    let mut text = replace(work, turn, "import").await?;
    for line in &changed {
        let _ = writeln!(text, "login key {line}");
    }
    if !foreign.is_empty() {
        let _ = writeln!(
            text,
            "WARNING: {} system files are from a machine with another vault key and are left out: set the secrets, keys and rules again ({})",
            foreign.len(),
            foreign.join(", ")
        );
    }
    Ok(text)
}

/// Служебный файл в архиве не больше, байт.
const MAX_SYSTEM_FILE: u64 = 4 << 20;

/// Служебные файлы архива без подписей ([`super::unseal`]). Чужая подпись —
/// отказ; файл без неё принимает администратор: `--system` — его команда, и
/// в журнале она есть. Ключ, который машина сделала сама, у новой машины
/// всегда другой: там чужие файлы пропускаются (второй список), иначе данные
/// умершей машины не загрузить.
#[allow(clippy::type_complexity)]
fn opened(
    system: &[(String, Arc<MemFile>)],
) -> Result<(Vec<(String, Vec<u8>)>, Vec<String>), String> {
    let mut out = Vec::new();
    let mut foreign = Vec::new();
    for (name, file) in system {
        if file.len() > MAX_SYSTEM_FILE {
            return Err(format!("system file {name} is larger than 4 MiB"));
        }
        let mut text = Vec::new();
        text.try_reserve_exact(file.len() as usize)
            .map_err(|_| String::from("out of memory for files"))?;
        text.resize(file.len() as usize, 0);
        let n = file.read_at(0, &mut text);
        text.truncate(n);
        if super::unseal(name, &mut text) == super::Seal::Wrong {
            if crate::vaultkey::enforced() {
                foreign.push(name.clone());
                // Из изменений ключей входа [`keep_keys`] без `take` берёт
                // только запреты: они действуют и без проверки.
                if *name == crate::keys::FILE {
                    out.push((name.clone(), text));
                }
                continue;
            }
            return Err(format!(
                "system file {name}: its signature does not match: the archive is from a machine with another vault/key or was changed"
            ));
        }
        out.push((name.clone(), text));
    }
    Ok((out, foreign))
}

fn sealed(texts: Vec<(String, Vec<u8>)>) -> Result<Vec<(String, Arc<MemFile>)>, String> {
    if !texts.is_empty() && crate::vaultkey::locked() {
        return Err(
            "the vault key is locked, system files cannot be signed: vault recover first".into(),
        );
    }
    texts
        .into_iter()
        .map(|(name, mut text)| {
            super::seal(&name, &mut text);
            let file = MemFile::new(&text).map_err(|_| String::from("out of memory for files"))?;
            Ok((name, file))
        })
        .collect()
}

/// Отзывы ключей выпусков из архива добавляются к нынешним: старая копия
/// тома не снимает отзыв (аудит 16.12, H11).
fn keep_revoked(system: &mut [(String, Vec<u8>)]) {
    for (_, text) in system.iter_mut().filter(|(name, _)| name == REVOKED) {
        *text = crate::release::merged_revoked(text);
    }
}

/// Ключи входа: без `take` архив приносит только отзывы, а отозванный здесь
/// ключ не возвращает и с ним. Возвращает, что в списке ключей сменится.
fn keep_keys(system: &mut Vec<(String, Vec<u8>)>, take: bool) -> Result<Vec<String>, String> {
    let mut find = |file: &str| {
        let at = system.iter().position(|(name, _)| name == file)?;
        Some(String::from_utf8_lossy(&system.remove(at).1).into_owned())
    };
    let (keys, first) = (find(crate::keys::FILE), find(crate::firstboot::KEYS_FILE));
    // Ключи первой загрузки — основа списка, только если в образе своих нет.
    let first = first.filter(|_| take && crate::ssh::image_keys().keys.is_empty());
    let first = first.and_then(|text| Some((crate::firstboot::keys_of(&text)?, text)));
    if keys.is_none() && first.is_none() {
        return Ok(Vec::new());
    }
    let (base, first) = first.unzip();
    // Нет файла в архиве — нет и причин менять нынешние изменения.
    let take = take && (keys.is_some() || base.is_some());
    let (text, report) = crate::keys::import(keys.as_deref().unwrap_or(""), base, take)?;
    system.push((String::from(crate::keys::FILE), text));
    if let Some(first) = first {
        system.push((String::from(crate::firstboot::KEYS_FILE), first.into_bytes()));
    }
    Ok(report)
}

/// Границы отката из архива ниже нынешних (или нечисловые) не ставятся.
fn keep_floors(system: &mut Vec<(String, Vec<u8>)>) {
    let number = |bytes: &[u8]| core::str::from_utf8(bytes).ok()?.trim().parse::<u32>().ok();
    system.retain(|(name, text)| {
        if !FLOORS.contains(&name.as_str()) {
            return true;
        }
        let Some(new) = number(text) else {
            return false;
        };
        crate::volume::kernel_file(name)
            .and_then(|old| number(&old))
            .is_none_or(|old| new >= old)
    });
}

/// Файлы программ — к снимку `name` без перезагрузки: программы, пишущие в
/// `/data`, вызывающий уже остановил (откат миграции, `migrate.rs`). Нынешние
/// файлы — в снимок `before-…`, если для него есть место. Файлы ядра
/// остаются нынешними, кроме `system`: они меняются той же фиксацией, что и
/// данные.
pub(crate) async fn restore_stopped(
    name: &str,
    system: Vec<(String, Vec<u8>)>,
) -> Result<String, String> {
    let _turn = Turn::take()?;
    let room = match ask(Request::Snapshots).await.map_err(explain)? {
        Reply::Snapshots(list) => list.len() < MAX_SNAPSHOTS,
        _ => false,
    };
    let system = sealed(system)?;
    // Файлы уже отпущены прошлой попыткой — копией их не вернуть.
    if super::commit::abandoned() || !fits_twice(name).await? {
        if !room {
            return Err(String::from(
                "/data is too large for a second copy in memory, and there is no room for a snapshot: drop one (volume drop NAME)",
            ));
        }
        return reload(name, system).await;
    }
    let mut staged = from_snapshot(name, None).await?;
    staged.system = system;
    let mut text = replace_stopped(staged, "restore", room, false).await?;
    if !room {
        text.push_str("no room for a snapshot of the replaced files: they are gone\n");
    }
    Ok(text)
}

/// Имя, под которым [`reload`] на время оставляет заменённое состояние. Начало —
/// как у снимка миграции: брошенный сбоем удалят вместе с ним.
const UNDONE: &str = "migrate-undone";

/// Поместится ли снимок в память рядом с нынешними файлами.
async fn fits_twice(name: &str) -> Result<bool, String> {
    let source = Source::open(name).await?;
    let mut seen = BTreeSet::new();
    let files = source.contents.names().iter().filter(|n| n.kind == Entry::File);
    let bytes: u64 = files.filter(|n| seen.insert(n.id)).map(|n| source.contents.len(n.id)).sum();
    // Запас — на то, что рядом записано после подсчёта.
    Ok(bytes + bytes / 8 <= fs::mem_left())
}

/// Возврат к снимку, когда две копии файлов в памяти не помещаются: нынешние
/// отпускаются, снимок читается на их место, а на диске он становится
/// состоянием тома без записи данных. Ошибка посередине — файлов в памяти нет
/// до перезагрузки или удачного повтора, а на диске прежние.
async fn reload(name: &str, system: Vec<(String, Arc<MemFile>)>) -> Result<String, String> {
    drop_undone().await?;
    sync()
        .await
        .map_err(|e| format!("the volume cannot be committed (error {e})"))?;
    ask(Request::Forget).await.map_err(explain)?;
    let empty = |e| format!("cannot empty {MOUNT} (error {e})");
    slices::free(swap(&Vec::new(), None).map_err(empty)?).await;
    #[cfg(feature = "migrate-fault-test")]
    if crate::migrate::faulty("fault-reload").await {
        return Err(String::from("test"));
    }
    let source = Source::open(name).await?;
    let (nodes, files, bytes) = read_whole(source).await?;
    let count = files.len();
    let old = swap(&nodes, None).map_err(|e| format!("cannot place the files (error {e})"))?;
    slices::free(nodes).await;
    slices::free(old).await;
    // Список записанных файлов и его номер — той же фиксацией, что и они.
    let writes = super::KERNEL_WRITES.lock().await;
    let mut system = system;
    let list = super::listing_with(&mut system).map_err(|_| no_memory())?;
    ask(Request::Rewind {
        name: String::from(name),
        before: String::from(UNDONE),
        loaded: Some(super::Loaded { files, system }),
    })
    .await
    .map_err(|e| failed(explain(e), None))?;
    if let Some(list) = list {
        super::listed_now(list).await;
    }
    drop(writes);
    log!("volume", "snapshot {name} read in place of the current files");
    if let Err(e) = drop_undone().await {
        log!("volume", "WARNING: {e}");
    }
    Ok(format!(
        "restore: {count} files, {} KiB\nthe replaced files are gone: {MOUNT} is too large to keep both\n",
        bytes / 1024
    ))
}

/// Удаляет то, что оставил [`reload`]: от снимка миграции идут два состояния,
/// и раньше него он не удаляется.
pub(crate) async fn drop_undone() -> Result<(), String> {
    match ask(Request::Snapshots).await.map_err(explain)? {
        Reply::Snapshots(list) if list.iter().any(|s| s.name == UNDONE) => {
            drop_snapshot(UNDONE).await.map(drop)
        }
        _ => Ok(()),
    }
}

/// Все файлы программ снимка — как при загрузке тома: с номерами, метками и без
/// несохранённых изменений. Не прочлось то, что при загрузке читалось, — ошибка:
/// заменяемое состояние, где файл может быть цел, иначе удалили бы.
async fn read_whole(mut source: Source) -> Result<(Nodes, BTreeMap<u32, Arc<MemFile>>, u64), String> {
    let contents = source.contents.clone();
    source.expect(|path| !path.starts_with(KERNEL_DIR));
    let mut files: BTreeMap<u32, Arc<MemFile>> = BTreeMap::new();
    let mut nodes = Nodes::new();
    let mut bytes = 0;
    for n in contents.names() {
        if n.path.starts_with(KERNEL_DIR) || n.path == KERNEL_DIR.trim_end_matches('/') {
            continue;
        }
        let kind = match &n.kind {
            Entry::Dir => TreeKind::Dir,
            Entry::Link(target) => TreeKind::Symlink(target.clone()),
            Entry::File => {
                // Файл с несколькими именами — один.
                let file = match files.get(&n.id) {
                    Some(file) => file.clone(),
                    None => whole_file(&mut source, n).await?,
                };
                if files.insert(n.id, file.clone()).is_none() {
                    bytes += file.len();
                }
                TreeKind::Mem(file)
            }
        };
        nodes.try_reserve(1).map_err(|_| no_memory())?;
        nodes.push((format!("{MOUNT}/{}", n.path), n.mode, kind));
    }
    Ok((nodes, files, bytes))
}

async fn whole_file(source: &mut Source, n: &super::upkeep::Name) -> Result<Arc<MemFile>, String> {
    let file = MemFile::new(&[]).map_err(|_| no_memory())?;
    let len = source.contents.len(n.id);
    let read = if len > fs::mem_limit() {
        file.set_unread(len);
        Err(String::from("longer than files may be with the memory of this machine"))
    } else {
        let mut into = IntoFile(&file, None);
        let read = source.file(n.id, &mut into).await;
        // Не поместилось в память — не ошибка чтения снимка.
        if let Some(why) = into.1 {
            return Err(format!("{}: {why}", n.path.escape_debug()));
        }
        file.extend(len).map_err(|_| no_memory())?;
        read
    };
    if let Err(why) = read {
        if !file.damaged() && !super::was_damaged(n.id) {
            return Err(format!("{}: {why}", n.path.escape_debug()));
        }
        super::mark_damaged(n.id, &n.path, &file, &why);
    }
    // С диска — не изменения.
    file.freeze(false);
    file.thaw(true);
    file.set_times(source.contents.times(n.id));
    Ok(file)
}

/// Вернуться ли к снимку без чтения файлов ([`Request::Rewind`]). Прежний
/// путь остаётся, когда:
/// - идёт проба выпуска: она вернула бы ядро, которое такой том, может быть,
///   не открывает;
/// - снимок сделан для миграции: она удалит его сама, а снимок, от которого
///   идут два состояния, не удаляется;
/// - служебный файл ядра не прочёлся с диска: записать его заново нечем;
/// - на томе пусто, и оставлять под именем `before-…` нечего.
fn may_rewind(name: &str) -> bool {
    has_files()
        && crate::release::running_in_effect()
        && !name.starts_with(crate::migrate::PREFIX)
        && !super::KERNEL_FILES.lock().iter().any(|(_, m)| m.damaged())
}

async fn rewind_stopped(source: Source) -> Result<String, String> {
    let Source {
        contents, _reading, ..
    } = source;
    let mut files = BTreeSet::new();
    let own = contents.names().iter();
    let own = own.filter(|n| n.kind == Entry::File && !n.path.starts_with(KERNEL_DIR));
    files.extend(own.map(|n| n.id));
    let bytes: u64 = files.iter().map(|&id| contents.len(id)).sum();
    let count = files.len();
    // Куча нужна фиксации.
    drop((files, contents));
    sync()
        .await
        .map_err(|e| format!("the volume cannot be committed (error {e})"))?;
    let before = format!("before-{}", stamp());
    ask(Request::Rewind {
        name: _reading.0.clone(),
        before: before.clone(),
        loaded: None,
    })
    .await
    .map_err(|e| failed(explain(e), Some(&before)))?;
    Ok(format!(
        "restore: {count} files, {} KiB, 0 system files\nthe old files are in snapshot {before}\nuntil it is dropped, kernels with contract volume 1 cannot open this volume\n",
        bytes / 1024
    ))
}

/// Возвращает файлы программ (или одну область) к снимку; файлы ядра остаются
/// нынешними.
pub async fn restore(name: &str, area: Option<&str>) -> Result<String, String> {
    let turn = Turn::take()?;
    check(true).await?;
    let area = area.map(area_path).transpose()?;
    let what = if area.is_some() {
        "restore of one area"
    } else {
        "restore"
    };
    if area.is_none() && may_rewind(name) {
        let source = Source::open(name).await?;
        return replace(rewind_stopped(source), turn, what).await;
    }
    let staged = from_snapshot(name, area).await?;
    replace(replace_stopped(staged, what, true, true), turn, what).await
}

/// Загружает из архива только область программы `area`: остальные области и
/// файлы ядра остаются нынешними, даже если они в архиве есть.
pub async fn import_area(
    input: &mut impl crate::release::Source,
    area: &str,
) -> Result<String, String> {
    let turn = Turn::take()?;
    let area = area_path(area)?;
    check(true).await?;
    let staged = receive(input, false, Some(area)).await?;
    let what = "import of one area";
    replace(replace_stopped(staged, what, true, true), turn, what).await
}
