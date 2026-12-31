//! Хранилище файлов `/files` (этап 17): файлы на диске, в
//! памяти — каталог и кэш прочитанного. Разметка диска — крейт `wsos-files`,
//! системные вызовы — `user/stored.rs`.
//!
//! Файл пишется один раз, подряд ([`Writer`]), и появляется в каталоге при
//! закрытии: `close` и `fsync` отвечают после фиксации на диске. Дальше он
//! только читается ([`Reader`]): порциями [`CHUNK`] через кэш, каждая
//! сверяется с суммой. Подряд идущее чтение запрашивает следующие порции
//! заранее.
//!
//! Диск читают отдельные задачи: сигнал или конец программы обрывает
//! ожидание, а не запрос к диску. Прочитанная порция остаётся в кэше, пока её
//! держит ответ ([`Held`]), поэтому синхронный код после ожидания ([`cached`])
//! находит её наверняка.

pub mod archive;

use crate::blk::{self, Device, Frame, Op};
use crate::metrics;
use crate::storage;
use crate::sync::{AsyncLock, IrqMutex};
use crate::user::cpu::{CpuBudget, billed};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::future::poll_fn;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::task::{Poll, Waker};
use wsos_files::{
    At, BLOCK, Block, Bulk, CHUNK, Cipher, Disk as _, Draft, Error, File, NAME_HEAP, NO_KEY, Node,
    Refused, Seal, Store, chunk_at, chunks, data_blocks, from_words, sum_blocks, sum_table, to_words, words,
};
use wsos_store::{BlockBuf, Guard as _, hash_pages};

pub const MOUNT: &str = "/files";

/// Буфер записи: столько данных уходит на диск одной пачкой.
const BUFFER: usize = 4 * CHUNK;
/// Буферов, которые пишутся на диск сразу: всех файлов вместе — до 32 МиБ и
/// не больше 1/64 памяти машины ([`behind_max`]), одного — четверть от этого;
/// сверх — по одному на файл. Сетевой диск отвечает за миллисекунды: с восемью
/// буферами на файл загрузка шла на четверть медленнее.
const BEHIND_MAX: usize = 128;
const BEHIND_MIN: usize = 16;
/// Блоков в порции.
const PAGES: usize = CHUNK / BLOCK;
/// Порций в одном задании чтения.
const RUN: u64 = 8;
/// Упреждающее чтение, порций: начало и предел.
const AHEAD_MIN: u64 = 2;
const AHEAD_MAX: u64 = 64;
/// Недописанных файлов у области сразу (у каждого буфер [`BUFFER`]).
const MAX_DRAFTS: usize = 64;
/// Сколько ждать закрытия файла, к которому обратились по имени
/// ([`settle`]), мс после последней записи: имени ещё нет; прежний файл есть.
const SETTLE_MS: u64 = 1000;
const SETTLE_OLD_MS: u64 = 50;
/// Период фиксации удалений и переносов.
const PERIOD_MS: u64 = 1000;
/// Больше неписанных изменений имён не держится: до фиксации — отказ. У каждой
/// области — равная доля: чужие переименования её не займут.
const QUEUE_MOST: u64 = 32 << 20;
/// Сколько раз закрытие файла ждёт фиксации, если очередь его области полна.
const QUEUE_WAITS: usize = 8;
/// Больше одно изменение в очередь не добавит: два полных имени.
const NAMES_MOST: u64 = 2 * 4096 + NAME_HEAP;

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const EIO: i64 = -5;
const ENOMEM: i64 = -12;
const EXDEV: i64 = -18;
const EMFILE: i64 = -24;
const EFBIG: i64 = -27;
/// Под именем уже не тот файл, который заменяли ([`Writer::only_replaced`]).
pub const ESTALE: i64 = -116;
const ENOSPC: i64 = -28;

/// Занятое областью программы и её пределы.
#[derive(Default)]
struct Usage {
    names: usize,
    blocks: u64,
    drafts: usize,
    /// Байт её изменений имён, которых не взяла фиксация.
    queued: u64,
    max_names: usize,
    max_blocks: u64,
}

struct State {
    store: Store,
    dev: Device,
    areas: BTreeMap<String, Usage>,
    /// Недописанные файлы.
    drafts: Vec<Weak<Writer>>,
    /// Удалённые файлы, которые были открыты: место за областью, пока их
    /// читают ([`State::settle`]).
    leaving: Vec<Leaving>,
    /// Файлы с именем, данные которых ещё не на носителе или потеряны.
    unsure: Vec<Unsure>,
    /// Прежние файлы, замена которых не записалась, и её ошибка: о ней скажет
    /// первый [`sync`].
    kept: Vec<(Weak<File>, i64)>,
}

/// Файл, которому имя дали до удачной фиксации.
struct Unsure {
    file: Weak<File>,
    /// [`LOST`] перед первой порцией его данных.
    since: u64,
}

struct Leaving {
    file: Weak<File>,
    area: String,
    blocks: u64,
}

static STATE: IrqMutex<Option<State>> = IrqMutex::new("files store", None);
static MOUNTED: AtomicBool = AtomicBool::new(false);
/// Запросов к диску сейчас: при нескольких ответа не ждут на месте.
static INFLIGHT: AtomicUsize = AtomicUsize::new(0);

/// Сколько читает за раз потоковая отдача, байт.
fn chunks_per_read() -> u64 {
    RUN * CHUNK as u64 / 2
}

fn uptime_ms() -> u64 {
    crate::time::uptime_us() / 1000
}

pub fn mounted() -> bool {
    MOUNTED.load(Ordering::Acquire)
}

fn with<R>(f: impl FnOnce(&mut State) -> R) -> Result<R, i64> {
    STATE.lock().as_mut().map(f).ok_or(EIO)
}

fn errno(e: Error) -> i64 {
    match e {
        Error::NoSpace => ENOSPC,
        Error::NoMemory => ENOMEM,
        _ => EIO,
    }
}

fn refusal(r: Refused) -> i64 {
    match r {
        Refused::Path => -22,
        Refused::Missing => -2,
        Refused::Exists => -17,
        Refused::NotDir => -20,
        Refused::IsDir => -21,
        Refused::NotEmpty => -39,
        Refused::Full => ENOSPC,
        Refused::Memory => ENOMEM,
        // На этот код программы копируют по файлу.
        Refused::Large => EXDEV,
    }
}

async fn io<B: BlockBuf>(op: Op, items: &mut [(u64, B)]) -> Result<(), Error> {
    struct Count;
    impl Drop for Count {
        fn drop(&mut self) {
            INFLIGHT.fetch_sub(1, Ordering::Relaxed);
        }
    }
    let mut dev = with(|s| s.dev.clone()).map_err(|_| Error::Io)?;
    let alone = INFLIGHT.fetch_add(1, Ordering::Relaxed) == 0;
    let _count = Count;
    let write = matches!(op, Op::Write);
    let r = blk::run_shared(&mut dev, op, items, alone).await;
    if r.is_err() {
        if write {
            LOST.fetch_add(1, Ordering::Relaxed);
        }
        metrics::FILES_ERRORS.inc();
    }
    r
}

// --- Шифр ------------------------------------------------------------------

/// Порция шифруется за десятки микросекунд: замок берётся на каждую.
struct Locked(IrqMutex<wsos_cipher::Cipher>);

impl Bulk for Locked {
    fn id(&self) -> u8 {
        self.0.lock().id()
    }
    fn keys(&self) -> Vec<u8> {
        self.0.lock().keys().to_vec()
    }
    fn stamp(&self, superblock: &Block) -> [u8; 16] {
        self.0.lock().stamp(superblock)
    }
    fn seal(&self, at: &At, data: &mut [&mut [u8]]) -> Seal {
        self.0.lock().seal_parts(at, data)
    }
    fn open(&self, at: &At, seal: &Seal, data: &mut [&mut [u8]]) -> bool {
        self.0.lock().open_parts(at, seal, data)
    }
    fn mac(&self, at: &At, data: &[u8]) -> u64 {
        self.0.lock().mac(at, data)
    }
}

fn shared(cipher: wsos_cipher::Cipher) -> Cipher {
    Arc::new(Locked(IrqMutex::new("files cipher", cipher)))
}

/// Чем шифрован диск; `None` — ничем.
fn cipher() -> Result<Option<Cipher>, i64> {
    with(|s| s.store.cipher().cloned())
}

fn pages(frames: &mut [Frame]) -> Vec<&mut [u8]> {
    frames.iter_mut().map(|f| &mut f.bytes()[..]).collect()
}

// --- Монтирование ---------------------------------------------------------

fn list(names: &[String]) -> String {
    if names.is_empty() {
        return "none".into();
    }
    names.join(", ")
}

/// Монтирует хранилище (у программы есть `files = true`): диск с ним, иначе
/// первый пустой; назначенный NVMe — только его. Зовётся после тома `/data`:
/// тот свой диск уже взял.
pub fn init(nvme: crate::nvme::Selection) {
    let given = nvme.is_some();
    let Some((disks, may_format)) = blk::candidates("files", MOUNT, nvme) else {
        return;
    };
    let mut rest = Vec::new();
    let (mut found, mut blank) = (None, None);
    let mut broken: Option<String> = None;
    let mut other: Vec<String> = Vec::new();
    for mut d in disks {
        if found.is_some() {
            rest.push(d);
            continue;
        }
        let open = |id, keys: &[u8]| Some(shared(storage::opened(storage::FILES, id, keys)?));
        match Store::mount_within(&mut d.disk, open, crate::memory::heap_allows_many) {
            Ok(Some(s)) => found = Some((d, s)),
            Ok(None) => {
                let empty = matches!(wsos_store::Store::blank(&mut d.disk), Ok(true));
                if empty && blank.is_none() {
                    blank = Some(d);
                } else {
                    other.push(d.name.clone());
                    rest.push(d);
                }
            }
            Err(NO_KEY) => {
                storage::unopened("files", MOUNT);
                broken = Some(d.name.clone());
                rest.push(d);
            }
            Err(Error::NoMemory) => {
                log!(
                    "files",
                    "ERROR: {}: the kernel heap of this machine is too small for the names in {MOUNT}: the disk is left alone, mount it on a machine with more memory",
                    d.name
                );
                broken = Some(d.name.clone());
                rest.push(d);
            }
            Err(e) => {
                log!("files", "{}: damaged store ({}): left alone", d.name, storage::unread(e));
                broken = Some(d.name.clone());
                rest.push(d);
            }
        }
    }
    if found.is_some() {
        rest.extend(blank.take());
    }
    blank = crate::volume::spared("files", blank, broken.as_deref());
    if !given {
        blk::give_back(rest);
    }
    if !may_format && let Some(d) = blank.take() {
        log!(
            "files",
            "WARNING: {}: blank, but its assignment says mount, not format",
            d.name
        );
    }
    if let Some(mut d) = blank {
        let cipher = match storage::encrypt() {
            true => storage::cipher(storage::FILES).map(|c| Some(shared(c))),
            false => Ok(None),
        };
        match cipher {
            Err(why) => storage::unformatted("files", &d.name, why),
            Ok(cipher) => match Store::format(&mut d.disk, cipher) {
                Ok(s) => {
                    log!("files", "{}: blank disk formatted", d.name);
                    found = Some((d, s));
                }
                Err(e) => log!("files", "{}: format failed: {e:?}", d.name),
            },
        }
    }
    let Some((d, mut store)) = found else {
        log!(
            "files",
            "WARNING: files = true, but there is no file store and no blank disk (not blank and without a store: {}): {MOUNT} answers EIO",
            list(&other)
        );
        return;
    };
    storage::mounted("files", MOUNT, store.cipher().is_some());
    if store.rolled_back() {
        metrics::FILES_ROLLED_BACK.set(1);
        log!(
            "files",
            "ERROR: {}: the newest state is damaged, the previous one is mounted: the last commit is lost",
            d.name
        );
    }
    let was = store.blocks();
    if store.grow(d.disk.blocks()) {
        log!(
            "files",
            "{}: grown from {} to {} MiB",
            d.name,
            mib(was),
            mib(store.blocks())
        );
    }
    let mut areas: BTreeMap<String, Usage> = BTreeMap::new();
    let (mut files, mut blocks) = (0u64, 0);
    let Ok(mut walk) = store.walk("") else {
        log!("files", "ERROR: {}: no memory for the names, not mounted", d.name);
        return;
    };
    while walk.step() {
        let (path, Some(node)) = (walk.path(), walk.node()) else {
            break;
        };
        let area = area_of(path);
        if !areas.contains_key(area) {
            areas.insert(area.into(), Usage::default());
        }
        let Some(u) = areas.get_mut(area) else {
            continue;
        };
        u.names += usize::from(path.len() > area.len());
        if let Node::File(f) = node {
            u.blocks += f.blocks();
            files += 1;
            blocks += f.blocks();
        }
    }
    let (total, _) = crate::memory::usage();
    let limit = (total / 16 / CHUNK as u64).clamp(64, 1 << 16);
    CACHE.lock().limit = limit as usize;
    log!(
        "files",
        "{}: generation {}, {files} files, {} of {} MiB used, cache {} MiB, mounted on {MOUNT}",
        d.name,
        store.generation(),
        mib(blocks),
        mib(store.blocks()),
        (limit * CHUNK as u64) >> 20
    );
    *STATE.lock() = Some(State {
        store,
        dev: d.disk,
        areas,
        drafts: Vec::new(),
        leaving: Vec::new(),
        unsure: Vec::new(),
        kept: Vec::new(),
    });
    publish();
    MOUNTED.store(true, Ordering::Release);
    crate::executor::spawn(committer());
}

fn mib(blocks: u64) -> u64 {
    (blocks * BLOCK as u64) >> 20
}

/// Обновляет показатели занятого.
fn publish() {
    let _ = with(|s| {
        let names: usize = s.areas.values().map(|a| a.names).sum();
        let blocks: u64 = s.areas.values().map(|a| a.blocks).sum();
        metrics::FILES_COUNT.set(names as u64);
        metrics::FILES_BYTES.set(blocks * BLOCK as u64);
        metrics::FILES_FREE_BYTES.set(s.store.free() * BLOCK as u64);
    });
}

/// Заводит область программы и ставит ей пределы; 0 — по умолчанию: поровну
/// между `sharing` областями. Каталог области — её корень `/files`.
pub fn open_area(area: &str, mib: u32, names: u32, sharing: usize) -> Arc<str> {
    let made = with(|s| {
        let made = match s.store.get(area) {
            None => s.store.mkdir(area),
            Some(_) => Ok(()),
        };
        let share = sharing.max(1) as u64;
        // Половина кучи — под каталог.
        let room = (crate::memory::heap_size() / 2 / NAME_HEAP).min(wsos_files::MAX_NAMES as u64);
        let blocks = s.store.blocks();
        let u = s.areas.entry(area.into()).or_default();
        u.max_blocks = match mib {
            0 => blocks / share,
            m => (u64::from(m) << 20) / BLOCK as u64,
        };
        u.max_names = match names {
            0 => (room / share) as usize,
            n => u64::from(n).min(room) as usize,
        };
        made
    });
    if let Ok(Err(e)) = made {
        log!("files", "cannot create the area of {area}: {e:?}");
    }
    Arc::from(area)
}

/// Область пути внутри хранилища.
fn area_of(path: &str) -> &str {
    path.split_once('/').map_or(path, |(a, _)| a)
}

/// Какой предел области исчерпан: ключ манифеста, занято и предел.
pub fn full(area: &str) -> Option<(&'static str, u64, u64)> {
    with(|s| {
        s.settle();
        let u = s.areas.get(area)?;
        if u.names >= u.max_names {
            return Some(("files_count", u.names as u64, u.max_names as u64));
        }
        // Запись занимает место кусками по буферу.
        let step = (BUFFER / BLOCK) as u64;
        if u.blocks.saturating_add(step) > u.max_blocks {
            return Some(("files_mib", mib(u.blocks), mib(u.max_blocks)));
        }
        let used = s.store.blocks() - s.store.free();
        let most = s.blocks_for(area, step);
        (used + step > most).then(|| {
            let what = "the disk of /files without the room kept for other programs, MiB";
            (what, mib(used), mib(most))
        })
    })
    .ok()?
}

impl State {
    /// До скольких занятых блоков растёт область `area`, которой нужно ещё
    /// `more` ([`wsos_store::room`]).
    fn blocks_for(&self, area: &str, more: u64) -> u64 {
        let others = || {
            let others = self.areas.iter().filter(move |(name, _)| name.as_str() != area);
            others.map(|(_, u)| (u.blocks, u.max_blocks))
        };
        let all = self.store.blocks();
        wsos_store::room::limit(all, all - self.store.free(), more, others)
    }

    fn usage(&mut self, path: &str) -> Result<&mut Usage, i64> {
        self.areas.get_mut(area_of(path)).ok_or(EIO)
    }

    /// Можно ли добавить области ещё имя.
    fn name_fits(&mut self, path: &str) -> Result<(), i64> {
        let u = self.usage(path)?;
        if u.names >= u.max_names {
            return Err(ENOSPC);
        }
        self.queue_fits(path, NAME_HEAP + 2 * path.len() as u64)
    }

    /// Доля одной области в очереди изменений имён, байт.
    fn queue_share(&self) -> u64 {
        let most = QUEUE_MOST.min(crate::memory::heap_limit() / 16);
        most / self.areas.len().max(1) as u64
    }

    /// Поместится ли в очередь области пути `path` ещё одно изменение.
    fn queue_open(&mut self, path: &str, bytes: u64) -> Result<bool, i64> {
        let share = self.queue_share();
        Ok(self.usage(path)?.queued + bytes.min(NAMES_MOST) <= share)
    }

    /// Есть ли куча на изменение имён в `bytes` байт и место в очереди до
    /// фиксации. Спрашивается до изменения: нехватка кучи под строку —
    /// паника ядра.
    fn queue_fits(&mut self, path: &str, bytes: u64) -> Result<(), i64> {
        if !self.queue_open(path, bytes)? || !crate::memory::heap_allows_many(bytes) {
            return Err(ENOSPC);
        }
        Ok(())
    }

    /// Меняет имена и записывает рост очереди на область пути `path`. `true` —
    /// её доля занята наполовину: фиксацию пора начинать, не дожидаясь срока.
    fn queueing<R>(&mut self, path: &str, f: impl FnOnce(&mut Self) -> R) -> (R, bool) {
        let before = self.store.queued();
        let r = f(self);
        let (grown, share) = (self.store.queued() - before, self.queue_share());
        let long = self.usage(path).is_ok_and(|u| {
            u.queued += grown;
            u.queued > share / 2
        });
        (r, long)
    }

    fn file_blocks(&self, path: &str) -> Option<u64> {
        match self.store.get(path) {
            Some(Node::File(f)) => Some(f.blocks()),
            _ => None,
        }
    }

    /// Файл `path`, имя которого сейчас снимут. Место под запись о нём — до
    /// снятия: потом отказать уже нельзя.
    fn doomed(&mut self, path: &str) -> Result<Option<Leaving>, i64> {
        self.leaving.try_reserve(1).map_err(|_| ENOMEM)?;
        Ok(match self.store.get(path) {
            Some(Node::File(f)) => Some(Leaving {
                file: Arc::downgrade(f),
                area: area_of(path).into(),
                blocks: f.blocks(),
            }),
            _ => None,
        })
    }

    /// Замена файла `old` не записалась. Под его именем мог уже появиться
    /// другой файл: чужой ошибки он не получает.
    fn keep(&mut self, old: &Weak<File>, error: i64) {
        self.kept.retain(|(f, _)| f.strong_count() > 0);
        let known = self.kept.iter().any(|(f, _)| f.ptr_eq(old));
        if old.strong_count() > 0 && !known && self.kept.try_reserve(1).is_ok() {
            self.kept.push((old.clone(), error));
        }
    }

    /// Имя снято: место вернётся области, когда файл `file` дочитают. Иначе
    /// программа держала бы весь диск удалёнными файлами.
    fn dropped(&mut self, path: &str, file: Option<Leaving>) {
        if let Ok(u) = self.usage(path) {
            u.names = u.names.saturating_sub(1);
        }
        self.leaving.extend(file);
        self.settle();
    }

    /// Возвращает областям место удалённых файлов, которые больше никто не
    /// читает: ссылка осталась только у хранилища, до фиксации.
    fn settle(&mut self) {
        let areas = &mut self.areas;
        self.leaving.retain(|l| {
            let read = l.file.strong_count() > 1;
            if !read && let Some(u) = areas.get_mut(&l.area) {
                u.blocks = u.blocks.saturating_sub(l.blocks);
            }
            read
        });
    }
}

// --- Фиксация ---------------------------------------------------------------

/// Учёт фиксаций, как у тома (`volume.rs`).
struct Ctl {
    wanted: u64,
    started: u64,
    finished: u64,
    ok: u64,
    error: i64,
    waiters: Vec<Waker>,
    committer: Option<Waker>,
}

static CTL: IrqMutex<Ctl> = IrqMutex::new(
    "files commits",
    Ctl {
        wanted: 0,
        started: 0,
        finished: 0,
        ok: 0,
        error: 0,
        waiters: Vec::new(),
        committer: None,
    },
);

/// Просит фиксацию; номер той, что возьмёт всё изменённое до вызова.
fn ask_commit() -> u64 {
    let (seq, waker) = {
        let mut c = CTL.lock();
        let seq = c.started + 1;
        c.wanted = c.wanted.max(seq);
        (seq, c.committer.take())
    };
    if let Some(w) = waker {
        w.wake();
    }
    seq
}

/// Меняет имена области пути `path`; длинная очередь зовёт фиксацию.
fn with_names<R>(path: &str, f: impl FnOnce(&mut State) -> R) -> Result<R, i64> {
    let (r, long) = with(|s| s.queueing(path, f))?;
    if long {
        ask_commit();
    }
    Ok(r)
}

/// Ждёт фиксации всего, что изменено до вызова.
pub async fn commit() -> Result<(), i64> {
    if !mounted() {
        return Err(EIO);
    }
    let seq = ask_commit();
    poll_fn(|cx| {
        let mut c = CTL.lock();
        if c.finished >= seq {
            return Poll::Ready(if c.ok >= seq { Ok(()) } else { Err(c.error) });
        }
        if !c.waiters.iter().any(|w| w.will_wake(cx.waker())) {
            c.waiters.push(cx.waker().clone());
        }
        Poll::Pending
    })
    .await
}

/// `fsync` готового файла: фиксация, а если его данные диск мог потерять до
/// неё — ошибка. Программа могла не узнать о ней при закрытии: Bun о ней молчит.
/// Не записалась замена — по имени открыт прежний файл: он цел, и ошибка
/// возвращается один раз.
pub async fn sync(file: &Arc<File>) -> Result<(), i64> {
    commit().await?;
    let lost = LOST.load(Ordering::Relaxed);
    let this = |f: &Weak<File>| f.as_ptr() == Arc::as_ptr(file);
    with(|s| {
        if let Some(i) = s.kept.iter().position(|(f, _)| this(f)) {
            return Err(s.kept.swap_remove(i).1);
        }
        match s.unsure.iter().any(|u| u.since != lost && this(&u.file)) {
            true => Err(EIO),
            false => Ok(()),
        }
    })?
}

/// Сохранён ли файл наверняка: без сомнений [`sync`] в его данных.
pub fn sure(file: &Arc<File>) -> bool {
    with(|s| !s.unsure.iter().any(|u| u.file.as_ptr() == Arc::as_ptr(file))).unwrap_or(false)
}

/// Сколько файлов с именем диск мог потерять в прошлой ошибке: [`sync`]
/// каждого из них ответит `EIO`, а [`commit`] — нет.
pub fn doubtful() -> usize {
    let lost = LOST.load(Ordering::Relaxed);
    let bad = |s: &mut State| {
        let named = |f: Arc<File>| !s.store.unnamed(&f);
        let bad = s.unsure.iter().filter(|u| u.since != lost);
        bad.filter_map(|u| u.file.upgrade()).filter(|f| named(f.clone())).count()
    };
    with(bad).unwrap_or(0)
}

async fn committer() {
    loop {
        let wanted = poll_fn(|cx| {
            let mut c = CTL.lock();
            if c.wanted > c.started {
                return Poll::Ready(());
            }
            c.committer = Some(cx.waker().clone());
            Poll::Pending
        });
        embassy_futures::select::select(wanted, crate::timer::sleep_ms(PERIOD_MS)).await;
        let seq = {
            let mut c = CTL.lock();
            c.started += 1;
            c.started
        };
        let result = write_changes().await;
        match result {
            Err(e) => log!("files", "commit failed: {e:?}"),
            Ok(true) => publish(),
            Ok(false) => {}
        }
        if crate::memory::is_tight() {
            CACHE.lock().evict(0);
        }
        let waiters = {
            let mut c = CTL.lock();
            c.finished = seq;
            match result {
                Ok(_) => c.ok = seq,
                Err(e) => c.error = errno(e),
            }
            core::mem::take(&mut c.waiters)
        };
        for w in waiters {
            w.wake();
        }
    }
}

/// Блок внутри буфера в куче.
struct Slice<'a>(&'a mut [u8; BLOCK]);

impl BlockBuf for Slice<'_> {
    fn bytes(&mut self) -> &mut [u8; BLOCK] {
        self.0
    }
}

fn blocks_of(start: u64, data: &mut [u8]) -> impl Iterator<Item = (u64, Slice<'_>)> {
    let blocks = data.as_chunks_mut::<BLOCK>().0.iter_mut();
    (start..).zip(blocks.map(Slice))
}

/// Одна фиксация; `false` — изменений не было.
async fn write_changes() -> Result<bool, Error> {
    // Файлы, имена которых войдут в план: добавляют только в конец, а убирает
    // только эта задача.
    let (plan, named) = with(|s| {
        s.unsure.retain(|u| u.file.strong_count() > 0);
        s.store.reap();
        let plan = s.store.prepare();
        if s.store.queued() == 0 {
            s.areas.values_mut().for_each(|u| u.queued = 0);
        }
        (plan, s.unsure.len())
    })
    .map_err(|_| Error::Io)?;
    let Some(plan) = plan? else {
        return Ok(false);
    };
    // Суммы — без замка: у большого каталога это миллисекунды.
    let mut plan = plan.seal();
    let lost = LOST.load(Ordering::Relaxed);
    let mut sent = false;
    let mut written = write_plan(&mut plan, &mut sent).await;
    // Пока план писался, не записалась порция чьего-то файла: вместе с ней диск
    // мог забыть и блоки каталога.
    if written.is_ok() && LOST.load(Ordering::Relaxed) != lost {
        written = Err(Error::Io);
    }
    with(|s| match written {
        Ok(()) => {
            s.store.applied(plan);
            let mut i = 0;
            s.unsure.retain(|u| {
                i += 1;
                i > named || u.since != lost
            });
        }
        Err(_) if sent => s.store.failed(plan),
        Err(_) => s.store.unsent(plan),
    })
    .map_err(|_| Error::Io)?;
    written.map(|()| true)
}

/// Пишет план; `sent` — суперблок отправлен, и дошёл ли он, при ошибке неизвестно.
async fn write_plan(plan: &mut wsos_files::Plan, sent: &mut bool) -> Result<(), Error> {
    let blocks = plan.writes.iter().map(|(_, data)| data.len() / BLOCK).sum();
    let mut items: Vec<(u64, Slice)> = Vec::new();
    items
        .try_reserve_exact(blocks)
        .map_err(|_| Error::NoMemory)?;
    for (start, data) in &mut plan.writes {
        items.extend(blocks_of(*start, data));
    }
    io(Op::Write, &mut items).await?;
    flush().await?;
    // Обе копии слота: блок в начале диска и на 64 МиБ.
    let [at, copy_at] = plan.places;
    let mut copy = Vec::new();
    copy.try_reserve_exact(BLOCK).map_err(|_| Error::NoMemory)?;
    copy.extend_from_slice(&plan.superblock);
    let mut head: Vec<(u64, Slice)> = blocks_of(at, &mut plan.superblock)
        .chain(blocks_of(copy_at, &mut copy))
        .collect();
    *sent = true;
    io(Op::Write, &mut head).await?;
    flush().await
}

/// Неудачных записей и сбросов кэша диска. Записанное раньше диск после них
/// вправе потерять (ошибка записи — это бывает и сброс контроллера), даже
/// подтвердив следующий сброс, а повторить запись нечем: буферы отданы. Файлу
/// с данными из-под такого сбоя остаётся ошибка ([`sync`]): успехом не ответит уже
/// ни один `fsync`, программе остаётся записать файл заново.
static LOST: AtomicU64 = AtomicU64::new(0);

async fn flush() -> Result<(), Error> {
    let mut dev = with(|s| s.dev.clone()).map_err(|_| Error::Io)?;
    let r = blk::flush_on(&mut dev).await;
    if r.is_err() {
        LOST.fetch_add(1, Ordering::Relaxed);
        metrics::FILES_ERRORS.inc();
    }
    r
}

// --- Каталог --------------------------------------------------------------

/// Что лежит по пути (путь внутри хранилища, с областью).
pub enum Found {
    Dir(u64),
    File(Arc<File>),
}

/// Путь программы `/files…` → путь внутри хранилища; `None` — не в `/files`.
pub fn within(area: &str, path: &str) -> Option<String> {
    let full = crate::fs::normalize("/", path);
    let rest = full.strip_prefix(MOUNT)?;
    (rest.is_empty() || rest.starts_with('/')).then(|| alloc::format!("{area}{rest}"))
}

/// Номера узлов `/files` отдельно от остальных деревьев: программы (`cp`, `mv`,
/// SQLite) узнают файл по `(st_dev, st_ino)`. Биты ниже 2^53 — номер цел и в
/// числах JavaScript.
const FILE_INO: u64 = 1 << 51;
const DIR_INO: u64 = FILE_INO | 1 << 50;

/// Номер узла файла.
pub fn ino(id: u64) -> u64 {
    FILE_INO | id
}

pub fn lookup(path: &str) -> Result<Found, i64> {
    with(|s| match s.store.get(path) {
        Some(Node::Dir) => Ok(Found::Dir(s.store.dir_id(path).ok_or(EIO)?)),
        Some(Node::File(f)) => Ok(Found::File(f.clone())),
        None => Err(missing(&s.store, path)),
    })?
}

/// Номер узла каталога `id`.
pub fn dir_ino(id: u64) -> u64 {
    DIR_INO | id
}

/// Нынешний путь каталога `id`, открытого по пути `was`; `None` — его удалили.
/// Каталог области — всегда на своём месте, хотя загрузка архива и заводит его
/// заново.
pub fn dir_path(id: u64, was: &str) -> Option<String> {
    if !was.contains('/') {
        return Some(was.into());
    }
    let path = with(|s| s.store.dir_path(id, was)).ok()??;
    (area_of(&path) == area_of(was)).then_some(path)
}

/// Номер каталога `path`.
pub fn dir_id(path: &str) -> Option<u64> {
    with(|s| s.store.dir_id(path)).ok()?
}

/// Лежит ли под именем `path` файл `file`.
pub fn is_named(path: &str, file: &Arc<File>) -> bool {
    let same = |n: &Node| matches!(n, Node::File(f) if Arc::ptr_eq(f, file));
    with(|s| s.store.get(path).is_some_and(same)).unwrap_or(false)
}

/// Осталось ли у открытого файла имя.
pub fn has_name(file: &Arc<File>) -> bool {
    with(|s| !s.store.unnamed(file)).unwrap_or(true)
}

/// Код для имени, которого нет: файл вместо каталога в пути — ENOTDIR.
fn missing(store: &Store, path: &str) -> i64 {
    match store.find(path) {
        Err(wsos_files::Gone::NotDir) => -20,
        _ => -2,
    }
}

/// Ждёт файл, который программа уже записала, но ещё не закрыла: Bun
/// закрывает дескриптор в другом потоке и отвечает программе раньше (`await
/// Bun.write(...)`), а имя появляется при закрытии. Файл, который так и не
/// закрыли, вызов задержит не больше чем на [`SETTLE_MS`]. `dir` — все файлы
/// каталога.
pub async fn settle(path: &str, dir: bool) {
    let drafts: Vec<Arc<Writer>> = with(|s| {
        s.drafts.retain(|w| w.strong_count() > 0);
        let all = s.drafts.iter().filter_map(Weak::upgrade);
        all.filter(|w| match w.now(s).as_deref().and_then(|p| p.strip_prefix(path)) {
            Some(rest) => rest.is_empty() || dir && rest.starts_with('/'),
            None => false,
        })
        .collect()
    })
    .unwrap_or_default();
    if drafts.is_empty() {
        return;
    }
    let start = uptime_ms();
    let window = match lookup(path) {
        Err(_) => SETTLE_MS,
        Ok(_) => SETTLE_OLD_MS,
    };
    for w in drafts {
        while !w.ended() {
            let now = uptime_ms();
            let idle = now - w.touched.load(Ordering::Relaxed).min(now);
            // Закрыт один из дубликатов — ждать без срока нельзя: остальные
            // может держать сам ждущий поток.
            let ending = w.ending.load(Ordering::Relaxed);
            if !ending && (idle >= window || now - start >= window) {
                break;
            }
            crate::timer::sleep_ms(1).await;
        }
    }
}

/// Следующее имя каталога `dir`: (имя, каталог ли, номер узла).
pub fn child(dir: &str, after: Option<&str>) -> Option<(String, bool, u64)> {
    with(|s| {
        let dir = s.store.dir_id(dir)?;
        let (name, id, node) = s.store.children(dir, after).next()?;
        Some(match node {
            Node::Dir => (name.into(), true, dir_ino(id)),
            Node::File(f) => (name.into(), false, ino(f.id)),
        })
    })
    .ok()?
}

/// Имя каталога `dir` под номером `n`, с нуля.
pub fn nth(dir: &str, mut n: usize) -> Option<String> {
    /// Имён за один захват: прерывания закрыты, а имён бывает миллион.
    const PART: usize = 4096;
    let mut last: Option<String> = None;
    loop {
        let skip = n.min(PART - 1);
        last = with(|s| {
            let dir = s.store.dir_id(dir)?;
            let mut names = s.store.children(dir, last.as_deref());
            names.nth(skip).map(|c| c.0.into())
        })
        .ok()?;
        last.as_ref()?;
        if n == skip {
            return last;
        }
        n -= skip + 1;
    }
}

pub fn mkdir(path: &str) -> Result<(), i64> {
    with_names(path, |s| {
        s.store.may_create(path).map_err(refusal)?;
        s.name_fits(path)?;
        s.store.mkdir(path).map_err(refusal)?;
        s.usage(path)?.names += 1;
        Ok(())
    })?
}

pub fn remove(path: &str, dir: bool) -> Result<(), i64> {
    with_names(path, |s| {
        let file = s.doomed(path)?;
        s.store.remove(path, dir).map_err(refusal)?;
        s.dropped(path, file);
        Ok(())
    })?
}

/// Перенос в пределах одной области, каталога — за то же время, что и файла.
/// Обходить имена приходится, только когда путь внутри, возможно, выйдет за
/// предел длины; их больше [`wsos_store::room::MOVED`] — `EXDEV`: прерывания
/// закрыты, а программы на этот код копируют по файлу.
pub fn rename(from: &str, to: &str, replace: bool) -> Result<(), i64> {
    const MOST: u64 = wsos_store::room::MOVED as u64;
    with_names(from, |s| {
        let gone = s.store.get(to).is_some() && from != to;
        s.queue_fits(from, 2 * (from.len() + to.len()) as u64 + NAME_HEAP)?;
        // В записи каталога на диск у имени полный путь, и вся она собирается
        // в куче: одним переносом в глубину её не раздуть.
        let names = s.store.size(from).names;
        let grown = names * to.len().saturating_sub(from.len()) as u64;
        if grown > 0 && names > MOST {
            let all = s.store.size(area_of(from)).bytes + grown;
            if all > s.usage(from)?.max_names as u64 * NAME_HEAP / 2 {
                return Err(EXDEV);
            }
        }
        let file = s.doomed(to)?;
        s.store.rename(from, to, replace, MOST).map_err(refusal)?;
        if gone {
            s.dropped(to, file);
        }
        Ok(())
    })?
}

/// Блоков у области (или диска) и свободных: для `statfs`.
pub fn space(area: &str) -> (u64, u64) {
    with(|s| {
        s.settle();
        let (total, free) = (s.store.blocks(), s.store.free());
        match s.areas.get(area) {
            Some(u) if u.max_blocks != 0 => (
                total.min(u.max_blocks),
                free.min(u.max_blocks.saturating_sub(u.blocks)),
            ),
            _ => (total, free),
        }
    })
    .unwrap_or((0, 0))
}

/// Отчёт для консоли.
pub fn status() -> String {
    use core::fmt::Write as _;
    let mut out = String::new();
    let r = with(|s| {
        s.settle();
        let _ = writeln!(
            out,
            "{MOUNT}: {} MiB, {} MiB free, generation {}",
            mib(s.store.blocks()),
            mib(s.store.free()),
            s.store.generation()
        );
        for (name, u) in &s.areas {
            let _ = writeln!(
                out,
                "  {name}: {} names, {} MiB, {} being written (limits: {} names, {} MiB)",
                u.names,
                mib(u.blocks),
                u.drafts,
                u.max_names,
                mib(u.max_blocks)
            );
        }
    });
    if r.is_err() {
        return String::from("the file store is not mounted\n");
    }
    let c = CACHE.lock();
    let _ = writeln!(
        out,
        "  cache: {} KiB, {} without free memory",
        c.ring.len() * CHUNK / 1024,
        c.limit * CHUNK / 1024
    );
    out
}

/// Занимает место, на которое вырос диск.
pub async fn grow() -> Result<String, String> {
    let dev = with(|s| s.dev.clone());
    let mut dev = dev.map_err(|_| String::from("the file store is not mounted"))?;
    dev.rescan()
        .await
        .map_err(|e| alloc::format!("cannot ask the disk for its size: {e:?}"))?;
    // Пока пишется план, размер не меняется.
    commit()
        .await
        .map_err(|e| alloc::format!("commit failed ({e})"))?;
    let grown = with(|s| {
        s.dev = dev;
        let (was, blocks) = (s.store.blocks(), s.dev.blocks());
        s.store.grow(blocks).then_some((was, blocks))
    });
    match grown {
        Ok(Some((was, now))) => {
            commit()
                .await
                .map_err(|e| alloc::format!("commit failed ({e})"))?;
            Ok(alloc::format!(
                "{MOUNT}: {} -> {} MiB\n",
                mib(was),
                mib(now)
            ))
        }
        _ => Ok(String::from("the disk has not grown\n")),
    }
}

// --- Кэш и чтение ---------------------------------------------------------

/// Порция файла в памяти.
pub struct Chunk {
    frames: Vec<Frame>,
    len: usize,
}

impl Chunk {
    /// Данные `at..end` (до конца порции) страницами.
    fn parts(&self, at: usize, end: usize) -> impl Iterator<Item = &[u8]> {
        let end = end.min(self.len);
        (at / BLOCK..end.div_ceil(BLOCK)).map(move |i| {
            let (from, to) = (at.max(i * BLOCK), end.min((i + 1) * BLOCK));
            &self.frames[i].data()[from - i * BLOCK..to - i * BLOCK]
        })
    }
}

type Loaded = Result<Arc<Chunk>, i64>;

/// Порция, которую читают с диска.
struct Pending(IrqMutex<(Option<Loaded>, Vec<Waker>)>);

impl Pending {
    fn set(&self, r: Loaded) {
        let waiters = {
            let mut s = self.0.lock();
            s.0 = Some(r);
            core::mem::take(&mut s.1)
        };
        for w in waiters {
            w.wake();
        }
    }

    async fn get(&self) -> Loaded {
        poll_fn(|cx| {
            let mut s = self.0.lock();
            if let Some(r) = &s.0 {
                return Poll::Ready(r.clone());
            }
            if !s.1.iter().any(|w| w.will_wake(cx.waker())) {
                s.1.push(cx.waker().clone());
            }
            Poll::Pending
        })
        .await
    }
}

enum Slot {
    /// Данные и брали ли их с прошлого круга вытеснения.
    Ready(Arc<Chunk>, bool),
    Loading(Arc<Pending>),
}

type Sums = Arc<Vec<u64>>;

struct Cache {
    /// (номер файла, порция).
    map: BTreeMap<(u64, u64), Slot>,
    /// Готовые порции по кругу (алгоритм «часы»).
    ring: VecDeque<(u64, u64)>,
    limit: usize,
    /// Таблицы сумм недавних файлов.
    sums: VecDeque<(u64, Sums)>,
}

static CACHE: IrqMutex<Cache> = IrqMutex::new(
    "files cache",
    Cache {
        map: BTreeMap::new(),
        ring: VecDeque::new(),
        limit: 0,
        sums: VecDeque::new(),
    },
);

/// Кучи на порцию кэша сверх предела: список её страниц и места в карте и
/// очереди.
const CHUNK_COST: usize = 512;

impl Cache {
    /// Вытесняет до `keep` порций, кроме тех, что сейчас отдаются.
    /// Просматривает не больше стольких за раз: прерывания закрыты.
    fn evict(&mut self, keep: usize) {
        let mut tries = (2 * self.ring.len()).min(crate::reclaim::PART);
        while self.ring.len() > keep && tries > 0 {
            tries -= 1;
            let Some(key) = self.ring.pop_front() else {
                return;
            };
            match self.map.get_mut(&key) {
                Some(Slot::Ready(c, used)) if *used || Arc::strong_count(c) > 1 => {
                    *used = false;
                    self.ring.push_back(key);
                }
                Some(Slot::Ready(..)) => {
                    self.map.remove(&key);
                }
                _ => {}
            }
        }
    }

    fn sums(&mut self, id: u64) -> Option<Sums> {
        let i = self.sums.iter().position(|(f, _)| *f == id)?;
        let found = self.sums.remove(i)?;
        let sums = found.1.clone();
        self.sums.push_back(found);
        Some(sums)
    }

    fn keep_sums(&mut self, id: u64, sums: &Sums) {
        let limit = crate::memory::heap_size() as usize / 32 / 8;
        self.sums.push_back((id, sums.clone()));
        let mut total: usize = self.sums.iter().map(|(_, s)| s.len() + 8).sum();
        // Список короткий: поиск в нём — по порядку.
        while (total > limit || self.sums.len() > 256) && self.sums.len() > 1 {
            let Some((_, s)) = self.sums.pop_front() else {
                return;
            };
            total -= s.len() + 8;
        }
    }
}

enum Want {
    Have(Arc<Chunk>),
    Wait(Arc<Pending>),
}

/// Порции подряд, которые ещё не в кэше: их прочтёт одна задача.
struct Run<'a> {
    file: &'a Arc<File>,
    first: u64,
    waiting: Vec<Arc<Pending>>,
    /// Кто платит за процессор ([`billed`]).
    by: Option<&'a Arc<CpuBudget>>,
}

impl Run<'_> {
    /// Отдаёт накопленное задаче; следующая порция — `next`.
    fn start(&mut self, next: u64) {
        let (first, waiting) = (self.first, core::mem::take(&mut self.waiting));
        self.first = next;
        if !waiting.is_empty() {
            let work = load(self.file.clone(), first, waiting);
            crate::executor::spawn(billed(self.by.cloned(), work));
        }
    }
}

/// Порции `first..end` файла: готовые — из кэша, остальные читают задачи.
/// `count` — их ждёт читатель, а не упреждающее чтение. Второе — сколько
/// порций пошли читать с диска.
fn request(
    file: &Arc<File>,
    first: u64,
    end: u64,
    count: bool,
    by: Option<&Arc<CpuBudget>>,
) -> (Vec<Want>, u64) {
    let mut out = Vec::new();
    let mut missed = 0;
    let mut run = Run {
        file,
        first,
        waiting: Vec::new(),
        by,
    };
    let mut cache = CACHE.lock();
    for i in first..end {
        if run.waiting.len() as u64 >= RUN {
            run.start(i);
        }
        let key = (file.id, i);
        match cache.map.get_mut(&key) {
            Some(Slot::Ready(c, used)) => {
                *used |= count;
                out.push(Want::Have(c.clone()));
                if count {
                    metrics::FILES_CACHE_HITS.inc();
                }
                run.start(i + 1);
            }
            Some(Slot::Loading(p)) => {
                out.push(Want::Wait(p.clone()));
                run.start(i + 1);
            }
            None => {
                let p = Arc::new(Pending(IrqMutex::new("files chunk", (None, Vec::new()))));
                cache.map.insert(key, Slot::Loading(p.clone()));
                missed += 1;
                run.waiting.push(p.clone());
                out.push(Want::Wait(p));
            }
        }
    }
    run.start(end);
    (out, missed)
}

/// Читает порции подряд и кладёт их в кэш.
async fn load(file: Arc<File>, first: u64, waiting: Vec<Arc<Pending>>) {
    let read = read_chunks(&file, first, waiting.len() as u64).await;
    let failed = read.as_ref().err().copied().unwrap_or(EIO);
    let mut chunks = read.unwrap_or_default().into_iter();
    let mut results = Vec::with_capacity(waiting.len());
    {
        let mut cache = CACHE.lock();
        for i in 0..waiting.len() as u64 {
            let key = (file.id, first + i);
            match chunks.next() {
                Some(Some(c)) => {
                    let c = Arc::new(c);
                    cache.map.insert(key, Slot::Ready(c.clone(), false));
                    cache.ring.push_back(key);
                    results.push(Ok(c));
                }
                _ => {
                    cache.map.remove(&key);
                    results.push(Err(failed));
                }
            }
        }
        let limit = cache.limit;
        let keep = crate::memory::cache_keep(&mut cache.ring, limit, CHUNK_COST);
        cache.evict(keep);
    }
    for (p, r) in waiting.iter().zip(results) {
        p.set(r);
    }
}

/// Кэш больше своего предела: занимает свободную память.
pub fn grown() -> bool {
    let cache = CACHE.lock();
    cache.ring.len() > cache.limit
}

/// Отдаёт кэш, кроме порций в работе, пока не станет `enough` (`reclaim`):
/// весь (`keep` — 0) или только сверх `keep` пределов.
pub fn shrink(keep: usize, enough: fn() -> bool) {
    crate::reclaim::in_parts(enough, || {
        let mut cache = CACHE.lock();
        let before = cache.ring.len();
        let keep = keep * cache.limit;
        cache.evict(keep);
        (before, cache.ring.len())
    });
}

fn frame() -> Result<Frame, i64> {
    if let Some(f) = Frame::for_user() {
        return Ok(f);
    }
    {
        let mut cache = CACHE.lock();
        let keep = cache.ring.len() / 2;
        cache.evict(keep);
    }
    Frame::for_user().ok_or(ENOMEM)
}

/// Блоки файла `first..first + n` и память под них.
fn places(file: &File, first: u64, n: u64) -> Result<Vec<(u64, Frame)>, i64> {
    let mut items = Vec::with_capacity(n as usize);
    let (mut at, mut left) = (0, 0);
    for i in first..first + n {
        if left == 0 {
            (at, left) = file.locate(i).ok_or(EIO)?;
        }
        items.push((at, frame()?));
        at += 1;
        left -= 1;
    }
    Ok(items)
}

/// Порции с диска; `None` — не сошлась сумма.
async fn read_chunks(file: &File, first: u64, n: u64) -> Result<Vec<Option<Chunk>>, i64> {
    let by = cipher()?;
    let sums = table(file, by.as_ref()).await?;
    let from = first * PAGES as u64;
    let end = (from + n * PAGES as u64).min(data_blocks(file.size));
    let mut items = places(file, from, end.saturating_sub(from))?;
    io(Op::Read, &mut items).await.map_err(errno)?;
    metrics::FILES_READS.add(n);
    let mut frames = items.into_iter().map(|(_, f)| f);
    let mut out = Vec::with_capacity(n as usize);
    for i in first..first + n {
        let len = file.size.saturating_sub(i * CHUNK as u64).min(CHUNK as u64) as usize;
        let mut c = Chunk {
            frames: frames.by_ref().take(len.div_ceil(BLOCK)).collect(),
            len,
        };
        let w = words(file.wide);
        let sum = sums.get(i as usize * w..(i as usize + 1) * w).ok_or(EIO)?;
        let good = match &by {
            None => sum[0] == hash_pages(0, len, c.parts(0, len)),
            Some(by) => from_words(sum)
                .is_some_and(|seal| by.open(&chunk_at(file.id, i), &seal, &mut pages(&mut c.frames))),
        };
        if !good {
            metrics::FILES_ERRORS.inc();
            log!(
                "files",
                "ERROR: file {}: checksum mismatch in chunk {i}",
                file.id
            );
        }
        out.push(good.then_some(c));
        if out.len() % 4 == 0 {
            crate::user::yield_now().await;
        }
    }
    Ok(out)
}

/// Очереди чтения таблиц сумм, по номеру файла.
static SUMS_TURN: [AsyncLock; 16] = [const { AsyncLock::new("files sums") }; 16];

/// Таблица сумм файла.
async fn table(file: &File, by: Option<&Cipher>) -> Result<Sums, i64> {
    let known = CACHE.lock().sums(file.id);
    if let Some(s) = known {
        return Ok(s);
    }
    // Чтения одного файла приходят сразу помногу, а таблица у него одна: читает
    // первый, остальные берут её из кэша.
    let _turn = SUMS_TURN[file.id as usize % SUMS_TURN.len()].lock().await;
    let known = CACHE.lock().sums(file.id);
    if let Some(s) = known {
        return Ok(s);
    }
    let n = sum_blocks(file.size, file.wide);
    let mut raw = crate::memory::try_zeroed(n as usize * BLOCK).ok_or(ENOMEM)?;
    let mut items = places(file, file.sums_at(), n)?;
    io(Op::Read, &mut items).await.map_err(errno)?;
    for ((_, f), out) in items.iter().zip(raw.as_chunks_mut::<BLOCK>().0) {
        *out = *f.data();
    }
    let sums = file.parse_sums(&raw, by).map_err(|e| {
        metrics::FILES_ERRORS.inc();
        log!("files", "ERROR: file {}: {e:?}", file.id);
        errno(e)
    })?;
    let sums = Arc::new(sums);
    CACHE.lock().keep_sums(file.id, &sums);
    Ok(sums)
}

/// Открытый на чтение файл. Место на диске занято, пока он жив.
pub struct Reader {
    pub file: Arc<File>,
    /// Где кончилось прошлое чтение: следующее оттуда — подряд.
    next: AtomicU64,
    /// Сколько порций просить заранее и до какой уже просили.
    window: AtomicU64,
    asked: AtomicU64,
}

/// Порции, которые держит читатель: из кэша они не уйдут.
pub struct Held {
    first: u64,
    end: u64,
    chunks: Vec<Arc<Chunk>>,
    /// Сколько байт ради этого чтения взяли с диска, с чтением наперёд.
    pub fetched: u64,
}

impl Held {
    /// Данные с места `at` до конца прочитанного, страницами.
    pub fn parts(&self, at: u64) -> impl Iterator<Item = &[u8]> {
        let (first, end) = (self.first, self.end);
        self.chunks.iter().enumerate().flat_map(move |(i, c)| {
            let base = (first + i as u64) * CHUNK as u64;
            let from = at.saturating_sub(base).min(CHUNK as u64) as usize;
            let to = end.saturating_sub(base).min(CHUNK as u64) as usize;
            c.parts(from, to.max(from))
        })
    }
}

impl Reader {
    pub fn new(file: Arc<File>) -> Self {
        Self {
            file,
            next: AtomicU64::new(0),
            window: AtomicU64::new(0),
            asked: AtomicU64::new(0),
        }
    }

    /// Ждёт данных `at..at + len` (до конца файла). `by` — программа, на счёт
    /// которой идёт процессор за чтение с диска.
    pub async fn hold(
        &self,
        at: u64,
        len: u64,
        by: Option<&Arc<CpuBudget>>,
    ) -> Result<Held, i64> {
        let end = at.saturating_add(len).min(self.file.size);
        let first = at / CHUNK as u64;
        if at >= end {
            return Ok(Held {
                first,
                end: at,
                chunks: Vec::new(),
                fetched: 0,
            });
        }
        let last = end.div_ceil(CHUNK as u64);
        let (wants, missed) = request(&self.file, first, last, true, by);
        let fetched = (missed + self.ahead(at, end, last, by)) * CHUNK as u64;
        let mut chunks = Vec::with_capacity(wants.len());
        for w in wants {
            chunks.push(match w {
                Want::Have(c) => c,
                Want::Wait(p) => p.get().await?,
            });
        }
        Ok(Held {
            first,
            end,
            chunks,
            fetched,
        })
    }

    /// Чтение подряд — просит следующие порции заранее; сколько их взяли с
    /// диска.
    fn ahead(&self, at: u64, end: u64, last: u64, by: Option<&Arc<CpuBudget>>) -> u64 {
        let o = Ordering::Relaxed;
        if self.next.swap(end, o) != at {
            self.window.store(0, o);
            self.asked.store(0, o);
            return 0;
        }
        // В маленьком кэше прочитанное заранее вытесняло бы само себя.
        let most = (CACHE.lock().limit as u64 / 64).clamp(1, AHEAD_MAX);
        let window = (self.window.load(o) * 2).max(AHEAD_MIN).min(most);
        self.window.store(window, o);
        let total = chunks(self.file.size);
        let from = self.asked.load(o).max(last);
        let to = (last + window).min(total);
        if to <= from || (to - from) * 2 < window && to < total || crate::memory::is_tight() {
            return 0;
        }
        self.asked.store(to, o);
        request(&self.file, from, to, false, by).1
    }
}

/// Копирует из кэша порции, которые держит вызов ([`Reader::hold`]). Порции
/// нет — короткое чтение.
pub fn cached(file: &File, at: u64, out: &mut [u8]) -> usize {
    let cache = CACHE.lock();
    let end = at.saturating_add(out.len() as u64).min(file.size);
    let mut done = 0;
    while at + (done as u64) < end {
        let pos = at + done as u64;
        let i = pos / CHUNK as u64;
        let Some(Slot::Ready(c, _)) = cache.map.get(&(file.id, i)) else {
            break;
        };
        let base = i * CHUNK as u64;
        let to = (end - base).min(CHUNK as u64) as usize;
        for part in c.parts((pos - base) as usize, to) {
            out[done..done + part.len()].copy_from_slice(part);
            done += part.len();
        }
    }
    done
}

// --- Запись ------------------------------------------------------------------

struct Body {
    draft: Draft,
    size: u64,
    /// Блоков отдано диску; остальное до `size` — в `buf`.
    flushed: u64,
    /// Порций, которые ещё пишутся, и кто ждёт их конца.
    behind: usize,
    waiters: Vec<Waker>,
    /// Порция не записалась.
    failed: Option<i64>,
    /// [`LOST`] перед первой порцией.
    since: Option<u64>,
    buf: Vec<Frame>,
    sums: Vec<u64>,
    mtime: Option<i64>,
    /// Последняя запись не удалась: закрытый в этом состоянии файл был бы
    /// обрезан, а программа могла этого не заметить.
    broken: Option<i64>,
    /// Длину подтвердили `ftruncate`.
    cut: bool,
    end: Option<Result<Arc<File>, i64>>,
    /// Имя в каталоге есть, а фиксация не прошла: `fsync` начнёт новую.
    unsaved: bool,
}

impl Body {
    /// Байт в буфере.
    fn fill(&self) -> usize {
        (self.size - self.flushed * BLOCK as u64) as usize
    }
}

/// Порции всех файлов, которые сейчас пишутся на диск.
static BEHIND: AtomicUsize = AtomicUsize::new(0);

/// Сколько их может быть сразу на этой машине.
fn behind_max() -> usize {
    let share = crate::memory::usage().0 / 64 / BUFFER as u64;
    (share as usize).clamp(BEHIND_MIN, BEHIND_MAX)
}

/// Пишет порцию файла; место под ней занято, пока задача держит `w`.
async fn write_behind(w: Arc<Writer>, mut items: Vec<(u64, Frame)>) {
    let r = io(Op::Write, &mut items).await;
    drop(items);
    BEHIND.fetch_sub(1, Ordering::Relaxed);
    let waiters = {
        let mut b = w.body.lock();
        b.behind -= 1;
        if let Err(e) = r {
            b.failed = Some(errno(e));
        }
        core::mem::take(&mut b.waiters)
    };
    for waker in waiters {
        waker.wake();
    }
}

/// Файл, который пишется. Имя в каталоге появится в [`Writer::finish`].
pub struct Writer {
    /// Путь внутри хранилища, с областью, каким он был при открытии.
    path: String,
    /// Номер каталога: его могли перенести, пока файл писали ([`Writer::now`]).
    dir: u64,
    pub id: u64,
    cipher: Option<Cipher>,
    /// Заменить прежний файл с этим именем.
    replace: bool,
    /// Файл, который был под этим именем при открытии.
    replaced: Option<Weak<File>>,
    /// Заменить только его: другому файлу под этим именем — [`ESTALE`].
    exact: AtomicBool,
    /// Прежний файл открыли без `O_TRUNC`: его длина.
    old: Option<u64>,
    /// Программа закрыла дескриптор: файл дописывается, даже если последний
    /// дескриптор уйдёт сам.
    closed: AtomicBool,
    /// Дескрипторов больше нет, и файл уже дописывают: [`Self::ended`] наступит
    /// само, без программы.
    ending: AtomicBool,
    /// Когда открыт или записан, мс с загрузки.
    touched: AtomicU64,
    /// Записи в один файл — по очереди.
    turn: AsyncLock,
    body: IrqMutex<Body>,
}

impl Writer {
    /// `old` — длина прежнего файла, если его открыли без `O_TRUNC`.
    pub fn open(path: String, replace: bool, old: Option<u64>) -> Result<Arc<Self>, i64> {
        let (dir, id, replaced, cipher) = with(|s| {
            if !(replace && s.file_blocks(&path).is_some()) {
                s.store.may_create(&path).map_err(refusal)?;
                s.name_fits(&path)?;
            }
            let dir = path.rsplit_once('/').and_then(|(dir, _)| s.store.dir_id(dir));
            let dir = dir.ok_or(EIO)?;
            let u = s.usage(&path)?;
            if u.drafts >= MAX_DRAFTS {
                return Err(EMFILE);
            }
            u.drafts += 1;
            let replaced = match s.store.get(&path) {
                Some(Node::File(f)) if replace => Some(Arc::downgrade(f)),
                _ => None,
            };
            Ok((dir, s.store.new_id(), replaced, s.store.cipher().cloned()))
        })??;
        let w = Arc::new(Self {
            path,
            dir,
            id,
            cipher,
            replace,
            replaced,
            exact: AtomicBool::new(false),
            old,
            closed: AtomicBool::new(false),
            ending: AtomicBool::new(false),
            touched: AtomicU64::new(uptime_ms()),
            turn: AsyncLock::new("files write"),
            body: IrqMutex::new(
                "files draft",
                Body {
                    draft: Draft::default(),
                    size: 0,
                    flushed: 0,
                    behind: 0,
                    waiters: Vec::new(),
                    failed: None,
                    since: None,
                    buf: Vec::new(),
                    sums: Vec::new(),
                    mtime: None,
                    broken: None,
                    cut: false,
                    end: None,
                    unsaved: false,
                },
            ),
        });
        with(|s| {
            s.drafts.retain(|w| w.strong_count() > 0);
            s.drafts.push(Arc::downgrade(&w));
        })?;
        Ok(w)
    }

    pub fn size(&self) -> u64 {
        self.body.lock().size
    }

    fn sum_blocks(&self, size: u64) -> u64 {
        sum_blocks(size, self.cipher.is_some())
    }

    /// Имя получит этот файл, только если под ним всё ещё то же, что при
    /// открытии: загрузка архива не затирает записанное программой за это время.
    pub fn only_replaced(&self) {
        self.exact.store(true, Ordering::Relaxed);
    }

    /// Нынешний путь имени, которое получит файл: в том же каталоге, куда бы
    /// его ни перенесли. `None` — каталог удалили.
    fn now(&self, s: &State) -> Option<String> {
        let (dir, name) = self.path.rsplit_once('/')?;
        if !dir.contains('/') {
            return Some(self.path.clone());
        }
        let dir = s.store.dir_path(self.dir, dir)?;
        (area_of(&dir) == area_of(&self.path)).then(|| alloc::format!("{dir}/{name}"))
    }

    fn unchanged(&self, s: &State, path: &str) -> bool {
        match (s.store.get(path), &self.replaced) {
            (Some(Node::File(f)), Some(old)) => old.as_ptr() == Arc::as_ptr(f),
            (None, None) => true,
            _ => false,
        }
    }

    pub fn mark_closed(&self) {
        self.closed.store(true, Ordering::Relaxed);
    }

    pub fn was_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    /// Берётся дописать файл без дескрипторов; `false` — его уже дописывают.
    pub fn begin_end(&self) -> bool {
        !self.ending.swap(true, Ordering::Relaxed)
    }

    pub fn ended(&self) -> bool {
        self.body.lock().end.is_some()
    }

    /// Существующий файл открыли на запись и ничего не записали (`touch`):
    /// прежний остаётся.
    pub fn untouched(&self) -> bool {
        let b = self.body.lock();
        b.size == 0 && !b.cut && b.end.is_none() && self.old.is_some_and(|old| old > 0)
    }

    /// Открыт поверх непустого файла и прежнее содержимое не отрезано: конец
    /// нового — не конец прежнего.
    pub fn replaces(&self) -> bool {
        !self.body.lock().cut && self.old.is_some_and(|old| old > 0)
    }

    /// Дописанный файл (после `fsync`).
    pub fn done(&self) -> Option<Arc<File>> {
        self.body.lock().end.as_ref()?.as_ref().ok().cloned()
    }

    pub fn mtime(&self) -> Option<i64> {
        self.body.lock().mtime
    }

    pub fn set_mtime(&self, ns: i64) -> Result<(), i64> {
        let mut b = self.body.lock();
        if b.end.is_some() {
            return Err(EPERM);
        }
        b.mtime = Some(ns);
        Ok(())
    }

    /// `ftruncate`: до записанной длины или до нуля, пока ничего не ушло на
    /// диск.
    pub fn truncate(&self, len: u64) -> Result<(), i64> {
        let mut b = self.body.lock();
        let allowed = len == b.size || len == 0 && b.flushed == 0;
        if b.end.is_some() || self.turn.busy() || !allowed {
            return Err(EPERM);
        }
        b.size = len;
        b.cut = true;
        Ok(())
    }

    /// Дописывает `data`; `at` — место, если его задали: только конец файла.
    /// Возвращает, сколько принято.
    pub async fn write(self: &Arc<Self>, at: Option<u64>, data: &[u8]) -> Result<usize, i64> {
        let _turn = self.turn.lock().await;
        let r = self.append(at, data).await;
        match r {
            Err(EPERM) => {}
            Ok(n) if n == data.len() => self.body.lock().broken = None,
            Ok(_) => self.body.lock().broken = Some(EIO),
            Err(e) => self.body.lock().broken = Some(e),
        }
        r
    }

    async fn append(self: &Arc<Self>, at: Option<u64>, data: &[u8]) -> Result<usize, i64> {
        self.room(at, data.len())?;
        self.touched
            .store(uptime_ms(), Ordering::Relaxed);
        let mut done = 0;
        while done < data.len() {
            // `None` — нет памяти под буфер, но её вернут порции, которые ещё
            // пишутся.
            let full = {
                let mut b = self.body.lock();
                if b.end.is_some() || done == 0 && at.is_some_and(|a| a != b.size) {
                    return Err(EPERM);
                }
                let fill = b.fill();
                let (page, from) = (fill / BLOCK, fill % BLOCK);
                let mut room = fill < BUFFER;
                if room && page == b.buf.len() {
                    match frame() {
                        Ok(f) => b.buf.push(f),
                        Err(_) if b.behind > 0 => room = false,
                        Err(e) if done == 0 => return Err(e),
                        Err(_) => return Ok(done),
                    }
                }
                if room {
                    let n = (BLOCK - from).min(data.len() - done);
                    b.buf[page].bytes()[from..from + n].copy_from_slice(&data[done..done + n]);
                    b.size += n as u64;
                    done += n;
                }
                (room || fill >= BUFFER).then(|| b.fill() >= BUFFER)
            };
            let r = match full {
                Some(false) => Ok(()),
                Some(true) => self.flush().await,
                None => self.drained(0).await,
            };
            if let Err(e) = r {
                // Принятое в буфер не потеряно: следующий вызов повторит
                // запись на диск или вернёт ошибку.
                return if done == 0 { Err(e) } else { Ok(done) };
            }
        }
        Ok(done)
    }

    /// Занимает место под запись сразу: Bun и Node не сообщают программе об
    /// ошибке `close`, поэтому ENOSPC должна вернуть сама запись.
    fn room(&self, at: Option<u64>, len: usize) -> Result<(), i64> {
        let mut b = self.body.lock();
        if b.end.is_some() || at.is_some_and(|a| a != b.size) {
            return Err(EPERM);
        }
        let size = b.size.checked_add(len as u64).ok_or(EFBIG)?;
        let need = data_blocks(size) + self.sum_blocks(size);
        if need <= b.draft.blocks() {
            return Ok(());
        }
        // С запасом, чтобы файлы, которые пишутся рядом, не чередовались по
        // блоку; лишнее вернёт `finish`.
        let step = (BUFFER / BLOCK) as u64;
        self.reserve(&mut b, need.next_multiple_of(step))
            .or_else(|_| self.reserve(&mut b, need))
    }

    /// Занимает место до `blocks` блоков файла.
    fn reserve(&self, b: &mut Body, blocks: u64) -> Result<(), i64> {
        let more = blocks.saturating_sub(b.draft.blocks());
        if more == 0 {
            return Ok(());
        }
        with(|s| {
            s.settle();
            let u = s.usage(&self.path)?;
            if u.blocks + more > u.max_blocks {
                return Err(ENOSPC);
            }
            let kept = |s: &State| {
                s.store.blocks() - s.store.free() + more > s.blocks_for(area_of(&self.path), more)
            };
            if kept(s) {
                s.store.reap();
                if kept(s) {
                    return Err(ENOSPC);
                }
            }
            if s.store.extend(&mut b.draft, more).is_err() {
                // Место удалённых файлов могло ждать последнего читателя.
                s.store.reap();
                s.store.extend(&mut b.draft, more).map_err(errno)?;
            }
            s.usage(&self.path)?.blocks += more;
            Ok(())
        })?
    }

    /// Отдаёт буфер диску: пишет отдельная задача, а программа готовит
    /// следующий, — сетевой диск с задержкой в миллисекунды иначе принимал бы
    /// по одной порции за ответ. Ошибка диска достанется следующей записи
    /// или закрытию.
    async fn flush(self: &Arc<Self>) -> Result<(), i64> {
        let most = behind_max();
        let allowed = if BEHIND.load(Ordering::Relaxed) >= most {
            0
        } else {
            most / 4 - 1
        };
        self.drained(allowed).await?;
        let items = {
            let mut guard = self.body.lock();
            let b = &mut *guard;
            let fill = b.fill();
            let pages = fill.div_ceil(BLOCK);
            let first = b.flushed;
            self.reserve(b, first + pages as u64)?;
            if !crate::memory::try_grow(&mut b.sums, BUFFER / CHUNK * words(self.cipher.is_some())) {
                return Err(EFBIG);
            }
            let mut places = Vec::with_capacity(pages);
            for i in 0..pages as u64 {
                let place = wsos_files::locate(b.draft.extents(), first + i);
                places.push(place.ok_or(EIO)?.0);
            }
            if !fill.is_multiple_of(BLOCK) {
                b.buf[pages - 1].bytes()[fill % BLOCK..].fill(0);
            }
            // Дальше отказов нет: зашифрованное на месте второй раз не шифруется.
            for (i, pages) in b.buf[..pages].chunks_mut(PAGES).enumerate() {
                if let Some(c) = &self.cipher {
                    let at = chunk_at(self.id, first / PAGES as u64 + i as u64);
                    let seal = c.seal(&at, &mut self::pages(pages));
                    b.sums.extend(to_words(&seal));
                    continue;
                }
                let len = (fill - i * CHUNK).min(CHUNK);
                let parts = pages
                    .iter()
                    .enumerate()
                    .map(|(k, f)| &f.data()[..(len - k * BLOCK).min(BLOCK)]);
                b.sums.push(hash_pages(0, len, parts));
            }
            b.flushed += pages as u64;
            b.behind += 1;
            b.since.get_or_insert(LOST.load(Ordering::Relaxed));
            let frames = core::mem::take(&mut b.buf);
            places.into_iter().zip(frames).collect()
        };
        BEHIND.fetch_add(1, Ordering::Relaxed);
        crate::executor::spawn(write_behind(self.clone(), items));
        Ok(())
    }

    /// Ждёт, пока на диск пишется не больше `left` порций. Ошибка — если
    /// какая-то не записалась: такой файл уже не дописать.
    async fn drained(&self, left: usize) -> Result<(), i64> {
        poll_fn(|cx| {
            let mut b = self.body.lock();
            if b.behind > left {
                if !b.waiters.iter().any(|w| w.will_wake(cx.waker())) {
                    b.waiters.push(cx.waker().clone());
                }
                return Poll::Pending;
            }
            Poll::Ready(b.failed.map_or(Ok(()), Err))
        })
        .await
    }

    /// Последний дескриптор закрыт: дописывает файл. Нетронутый
    /// ([`Self::untouched`]) бросает: прежний остаётся, а ждущие имени узнают
    /// об этом сразу, хотя сами держат ссылку на черновик.
    pub async fn close(self: &Arc<Self>) -> Result<(), i64> {
        {
            let _turn = self.turn.lock().await;
            if self.untouched() {
                self.abandon();
                self.body.lock().end = Some(Err(EPERM));
                return Ok(());
            }
        }
        self.finish().await.map(drop)
    }

    /// Дописан: имя появляется в каталоге, файл с этого момента неизменяем.
    /// Ждёт фиксации. Зовётся отдельной задачей: ожидание не обрывается.
    pub async fn finish(self: &Arc<Self>) -> Result<Arc<File>, i64> {
        let _turn = self.turn.lock().await;
        let (ended, unsaved) = {
            let b = self.body.lock();
            (b.end.clone(), b.unsaved)
        };
        if let Some(r) = ended {
            if let (true, Ok(file)) = (unsaved, &r) {
                self.save(file).await?;
            }
            return r;
        }
        let r = self.complete().await;
        if let Err(e) = r {
            log!("files", "{}: not saved: error {e}", self.path);
            // Место освобождается, когда в него уже никто не пишет.
            let _ = self.drained(0).await;
            self.abandon();
            // EPERM — ошибка самой программы, а не потеря; ESTALE — прежнего
            // файла под этим именем уже нет.
            let lost = e != EPERM && e != ESTALE;
            if let Some(old) = self.replaced.as_ref().filter(|_| lost) {
                let _ = with(|s| s.keep(old, e));
            }
        }
        {
            let mut b = self.body.lock();
            b.end = Some(r.clone());
            b.unsaved = r.is_ok();
            b.buf = Vec::new();
            b.sums = Vec::new();
        }
        let file = r?;
        self.save(&file).await?;
        Ok(file)
    }

    /// Фиксирует дописанный файл.
    async fn save(&self, file: &Arc<File>) -> Result<(), i64> {
        sync(file).await?;
        self.body.lock().unsaved = false;
        Ok(())
    }

    async fn complete(self: &Arc<Self>) -> Result<Arc<File>, i64> {
        let (size, left) = {
            let b = self.body.lock();
            if let Some(e) = b.broken {
                return Err(e);
            }
            // Хвост прежнего файла должен был остаться, а его уже нет.
            if !b.cut && self.old.is_some_and(|old| old > b.size) {
                return Err(EPERM);
            }
            (b.size, b.flushed < data_blocks(b.size))
        };
        if left {
            self.flush().await?;
        }
        let (mut table, sums) = {
            let mut b = self.body.lock();
            if !crate::memory::heap_allows(b.sums.len() as u64 * 16) {
                return Err(ENOMEM);
            }
            self.reserve(&mut b, data_blocks(size) + self.sum_blocks(size))?;
            sum_table(self.id, &b.sums, self.cipher.as_ref())
        };
        let mut items = Vec::new();
        {
            let b = self.body.lock();
            for (i, page) in blocks_of(data_blocks(size), &mut table) {
                let (at, _) = wsos_files::locate(b.draft.extents(), i).ok_or(EIO)?;
                items.push((at, page));
            }
        }
        io(Op::Write, &mut items).await.map_err(errno)?;
        self.drained(0).await?;
        // Очередь имён освободит фиксация: терять из-за неё записанный файл
        // незачем.
        for _ in 0..QUEUE_WAITS {
            if with(|s| s.queue_open(&self.path, 2 * NAMES_MOST))?? {
                break;
            }
            let _ = commit().await;
        }
        let mut b = self.body.lock();
        let mtime = b.mtime.unwrap_or_else(crate::fs::now_ns);
        // Имени такой файл не получит, прежний останется на месте. Проверка —
        // последней: сбой мог случиться и пока очередь ждала фиксации.
        let since = b.since.unwrap_or_else(|| LOST.load(Ordering::Relaxed));
        if since != LOST.load(Ordering::Relaxed) {
            return Err(EIO);
        }
        with_names(&self.path, |s| {
            let path = &*self.now(s).ok_or(ENOENT)?;
            if self.exact.load(Ordering::Relaxed) && !self.unchanged(s, path) {
                return Err(ESTALE);
            }
            s.unsure.try_reserve(1).map_err(|_| ENOMEM)?;
            let file = File {
                id: self.id,
                size,
                mtime,
                sums,
                wide: self.cipher.is_some(),
                extents: Vec::new(),
            };
            let replaced = match self.replace {
                true => s.doomed(path)?,
                false => None,
            };
            match replaced {
                None => s.name_fits(path)?,
                Some(_) => s.queue_fits(path, NAME_HEAP + 2 * path.len() as u64)?,
            }
            let (held, used) = (b.draft.blocks(), file.blocks());
            let file = s
                .store
                .finish(&mut b.draft, path, file, self.replace)
                .map_err(refusal)?;
            s.unsure.push(Unsure {
                file: Arc::downgrade(&file),
                since,
            });
            if replaced.is_some() {
                s.dropped(path, replaced);
            }
            let u = s.usage(path)?;
            u.names += 1;
            u.blocks = u.blocks.saturating_sub(held - used);
            u.drafts = u.drafts.saturating_sub(1);
            Ok(file)
        })?
    }

    /// Бросает недописанное: место свободно.
    fn abandon(&self) {
        let draft = core::mem::take(&mut self.body.lock().draft);
        let _ = with(|s| {
            let blocks = draft.blocks();
            s.store.abandon(draft);
            if let Ok(u) = s.usage(&self.path) {
                u.blocks = u.blocks.saturating_sub(blocks);
                u.drafts = u.drafts.saturating_sub(1);
            }
        });
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        if self.ended() {
            return;
        }
        let (size, untouched) = (self.size(), self.untouched());
        self.abandon();
        if untouched {
            return;
        }
        metrics::FILES_UNFINISHED.inc();
        log!(
            "files",
            "{}: {size} bytes dropped: the file was not closed",
            self.path
        );
    }
}
