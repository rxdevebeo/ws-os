//! Хранилище баз `/db`: файлы с записью по любому месту, в памяти —
//! каталог и кэш страниц с вытеснением. Разметка диска — крейт `wsos-store`,
//! системные вызовы — `user/dbfile.rs`.
//!
//! Состояние в памяти ([`State`]) главное: имена, длины и страницы меняются в
//! нём сразу, а хранилище на диске ([`Store`]) догоняет его фиксацией. Поэтому
//! программы не ждут идущую фиксацию: запись в страницу, которую она пишет,
//! делает копию. `fsync` фиксирует изменения своего файла и все имена; раз в
//! [`PERIOD_MS`] — всё.
//!
//! Фиксация идёт одна, и `fsync` ждёт той, что уже начата. Поэтому массовая
//! запись программы, у которой есть соседи, идёт порциями и оплачивает время
//! диска ожиданием ([`admit`], крейт `wsos-store`, `pace`) — как в `/data`.
//!
//! Меняет хранилище одна задача фиксации, а чтение спрашивает у него только
//! место страницы. Диск с занятым хранилищем не ждут: недостающие узлы
//! деревьев читаются заранее ([`fetch`]).

pub mod archive;
mod changes;
mod groups;
mod owed;
pub mod snapshots;

use crate::blk::{self, Device, Frame, Op};
use crate::metrics;
use crate::storage::{self, Gate, empty_block, guard};
use crate::sync::{AsyncLock, IrqMutex};
use crate::user::cpu::{CpuBudget, billed};
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use archive::NEW;
use changes::{Change, Changes};
use core::future::poll_fn;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::task::{Poll, Waker};
use wsos_store::names::{Gone, Names, Size};
use wsos_store::NO_KEY;
use wsos_store::{
    BLOCK, Block, BlockBuf, Disk, Error, Kind, MAX_FILE, Need, Pending, Place, Probe, ROOT, Row, Store,
    pace, room,
};

pub const MOUNT: &str = "/db";

const PAGE: u64 = BLOCK as u64;
/// Имён в хранилище: каталог в памяти целиком, раньше может кончиться куча.
const MAX_NAMES: usize = 65_536;
/// Кучи на место под имя: ключ в дереве и запись о файле.
const NAME_HEAP: u64 = 512;

/// Мест под имена на этой машине: на них — не больше четверти кучи ядра.
/// Иначе на машине меньше 1 ГиБ одна программа заняла бы именами всю кучу.
fn max_names() -> usize {
    MAX_NAMES.min((crate::memory::heap_limit() / 4 / NAME_HEAP) as usize)
}
const MAX_PATH: usize = 4096;
/// Период фиксации того, для чего не звали `fsync`.
const PERIOD_MS: u64 = 5_000;
/// Страниц в одной фиксации (32 МиБ).
const BATCH: usize = 8192;
/// Страниц в группе (64 КиБ): запись внутри неё попадает в одну фиксацию
/// целиком, и страница базы (у InnoDB — до 64 КиБ) сбоем не рвётся.
const GROUP: u64 = 16;
/// Страниц, которые обрабатываются подряд, не отдавая процессор.
const STEP: usize = 128;
/// Страниц в одном задании чтения и предел упреждающего чтения.
const RUN: usize = 32;
const AHEAD_MAX: u64 = 64;
/// Узлов в одном чтении.
const NODES: usize = 128;
/// Куда уходят удалённые файлы до освобождения места: открытый файл живёт,
/// а большой освобождается частями. Область с таким именем не создать.
const GONE: &str = "#gone";

const ENOENT: i64 = -2;
const EIO: i64 = -5;
const ENOMEM: i64 = -12;
const EEXIST: i64 = -17;
const EXDEV: i64 = -18;
const ENOTDIR: i64 = -20;
const EISDIR: i64 = -21;
const EINVAL: i64 = -22;
const EFBIG: i64 = -27;
const ENOSPC: i64 = -28;
const ENAMETOOLONG: i64 = -36;
const ENOTEMPTY: i64 = -39;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Node {
    Dir,
    File(u64),
}

struct Inode {
    area: String,
    /// Номер в хранилище; `None` — создание ещё не зафиксировано.
    id: Option<u32>,
    len: u64,
    mtime: i64,
    /// Наименьшая длина после последнего снимка: дальше неё хранилище держит
    /// старое, а в файле — нули.
    cut: Option<u64>,
    /// То же из снимка, пока хранилище его не усекло.
    cutting: Option<u64>,
    /// Изменённые страницы и те из них, что ждут начатой фиксации.
    dirty: BTreeSet<u32>,
    queue: BTreeSet<u32>,
    /// Их пишет идущая фиксация. Из кэша такую страницу не вытесняют, даже
    /// если её кадр уже другой: сорвётся фиксация — писать снова её.
    flight: BTreeSet<u32>,
    /// Длина или время изменены после снимка.
    resized: bool,
    opens: u32,
    /// Записи в конец файла — по очереди.
    tail: Arc<AsyncLock>,
    /// Имени нет: место освобождается после последнего закрытия.
    gone: bool,
    /// Где кончилось прошлое чтение и окно упреждающего.
    next: u64,
    window: u64,
    asked: u64,
}

impl Inode {
    fn new(area: &str, now: i64) -> Self {
        Self {
            area: area.into(),
            id: None,
            len: 0,
            mtime: now,
            cut: None,
            cutting: None,
            dirty: BTreeSet::new(),
            queue: BTreeSet::new(),
            flight: BTreeSet::new(),
            resized: false,
            opens: 0,
            tail: Arc::new(AsyncLock::new("db append")),
            gone: false,
            next: 0,
            window: 0,
            asked: 0,
        }
    }

    fn changed(&self) -> bool {
        self.resized || self.cut.is_some() || !self.dirty.is_empty() || !self.queue.is_empty()
    }

    /// Дальше этого места хранилище спрашивать нельзя: там нули.
    fn edge(&self) -> u64 {
        let of = |c: Option<u64>| c.unwrap_or(u64::MAX);
        of(self.cut).min(of(self.cutting))
    }

    /// Имени нет, и файл закрыт: фиксировать нечего.
    fn dead(&self) -> bool {
        self.gone && self.opens == 0
    }
}

struct Page {
    frame: Arc<Frame>,
    dirty: bool,
    /// Брали ли страницу с прошлого круга вытеснения.
    used: bool,
    /// Кадр, который отдан на запись и заменён усечением: пока он не на
    /// диске, прочесть страницу оттуда нельзя.
    behind: Option<Weak<Frame>>,
}

impl Page {
    /// Вытеснять рано: не записана, нужна недавно или сейчас.
    fn busy(&self, zero: &Arc<Frame>) -> bool {
        let shared = Arc::strong_count(&self.frame) > 1 && !Arc::ptr_eq(&self.frame, zero);
        self.dirty || self.used || shared || self.waits()
    }

    /// Прежний кадр ещё ждёт записи или читателя.
    fn waits(&self) -> bool {
        self.behind.as_ref().is_some_and(|b| b.strong_count() > 0)
    }
}

enum Slot {
    Ready(Page),
    Loading(Arc<Waiting>),
}

/// Итог чтения страницы: `None` — её за это время заменили, спросить снова.
type Loaded = Result<Option<Arc<Frame>>, i64>;

struct Waiting(IrqMutex<(Option<Loaded>, Vec<Waker>)>);

impl Waiting {
    fn new() -> Arc<Self> {
        Arc::new(Self(IrqMutex::new("db page", (None, Vec::new()))))
    }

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

#[derive(Default)]
struct Usage {
    /// Страниц в файлах области (по длине).
    pages: u64,
    max_pages: u64,
    /// Изменённых страниц, которых ещё не взяла фиксация.
    fresh: u64,
    /// Когда программа области в последний раз просила фиксацию, мкс (0 — нет).
    synced_us: u64,
    /// До какого времени оплачено занятое время диска ([`pace::paid_until`]).
    paid_us: u64,
}

/// Сосед, просивший фиксацию не раньше этого срока, ждёт её и сейчас.
const SYNC_ACTIVE_US: u64 = 5_000_000;

struct State {
    dev: Device,
    names: Names<Node>,
    inodes: BTreeMap<u64, Inode>,
    next_ino: u64,
    changes: Changes,
    /// Удалённые и закрытые файлы: их место освобождает фиксация.
    reap: VecDeque<u64>,
    areas: BTreeMap<String, Usage>,
    /// Порция несохранённого по скорости диска.
    pace: pace::Pace,
    map: BTreeMap<(u64, u32), Slot>,
    /// Готовые страницы по кругу (алгоритм «часы»).
    ring: VecDeque<(u64, u32)>,
    limit: usize,
    zero: Arc<Frame>,
    /// Изменённых страниц, которых хранилище ещё не видело, и свободных блоков.
    dirty: u64,
    free: u64,
    blocks: u64,
    generation: u64,
    /// Имена снимков, старые впереди.
    snapshots: Vec<String>,
    /// Страниц под одним листом дерева.
    leaf: u64,
}

static STATE: IrqMutex<Option<State>> = IrqMutex::new("db", None);
static MOUNTED: AtomicBool = AtomicBool::new(false);
/// Хранилище на диске: берут по очереди ([`TURN`]) и вынимают на время работы,
/// чтобы не считать суммы с закрытыми прерываниями.
static STORE: IrqMutex<Option<Box<Store>>> = IrqMutex::new("db store", None);
static TURN: AsyncLock = AsyncLock::new("db store turn");
static INFLIGHT: AtomicUsize = AtomicUsize::new(0);
/// Листьев деревьев и файлов, которые перепишет одна контрольная точка.
static LEAVES: AtomicUsize = AtomicUsize::new(256);

pub fn mounted() -> bool {
    MOUNTED.load(Ordering::Acquire)
}

fn with<R>(f: impl FnOnce(&mut State) -> R) -> Result<R, i64> {
    STATE.lock().as_mut().map(f).ok_or(EIO)
}

/// [`with`] для изменения имён: длинная очередь зовёт фиксацию раньше срока,
/// иначе программа, которая только переименовывает, упёрлась бы в предел.
fn with_names<R>(f: impl FnOnce(&mut State) -> R) -> Result<R, i64> {
    let (r, long) = with(|s| (f(s), s.changes.is_long(s.areas.len())))?;
    if long {
        let waker = {
            let mut c = CTL.lock();
            c.next.get_or_insert_with(|| Arc::new(Outcome::new()));
            c.committer.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }
    Ok(r)
}

/// Кучи на страницу кэша сверх предела: её место в карте и очереди.
const PAGE_COST: usize = 128;

/// Кэш больше своего предела: занимает свободную память.
pub fn grown() -> bool {
    with(|s| s.ring.len() > s.limit) == Ok(true)
}

/// Отдаёт чистые страницы кэша, пока не станет `enough` (`reclaim`): все
/// (`keep` — 0) или только сверх `keep` пределов.
pub fn shrink(keep: usize, enough: fn() -> bool) {
    // Порциями: каждый проход держит лок не дольше обычного вытеснения.
    crate::reclaim::in_parts(enough, || {
        with(|s| {
            let before = s.ring.len();
            s.evict(keep * s.limit);
            (before, s.ring.len())
        })
        .unwrap_or((0, 0))
    });
}

/// То же в фиксации: хранилище смонтировано, раз она идёт.
fn state<R>(f: impl FnOnce(&mut State) -> R) -> Result<R, Error> {
    with(f).map_err(|_| Error::Io)
}

fn errno(e: Error) -> i64 {
    match e {
        Error::NoSpace => ENOSPC,
        Error::NoMemory => ENOMEM,
        _ => EIO,
    }
}

fn pages(len: u64) -> u64 {
    len.div_ceil(PAGE)
}

fn mib(blocks: u64) -> u64 {
    (blocks * PAGE) >> 20
}

fn gone_path(ino: u64) -> String {
    alloc::format!("{GONE}/{ino}")
}

/// Каталог в хранилище и имя в нём.
fn place<'a>(s: &Store, path: &'a str) -> Result<(u32, &'a str), Error> {
    match path.rsplit_once('/') {
        Some((dir, name)) => Ok((s.resolve(dir)?, name)),
        None => Ok((ROOT, path)),
    }
}

/// Все имена хранилища, каталог — раньше своего содержимого.
fn walk(s: &Store) -> Result<Vec<(String, u32, Row)>, Error> {
    let mut out: Vec<(String, u32, Row)> = Vec::new();
    let mut next = 0;
    let mut dir = Some((String::new(), ROOT));
    while let Some((path, id)) = dir {
        for (name, id) in s.list(id)? {
            let path = if path.is_empty() {
                String::from(name)
            } else {
                alloc::format!("{path}/{name}")
            };
            out.try_reserve(1).map_err(|_| Error::NoMemory)?;
            out.push((path, id, s.row(id)?));
        }
        let found = out[next..].iter().position(|(.., r)| r.kind == Kind::Dir);
        dir = found.map(|i| {
            next += i + 1;
            let (path, id, _) = &out[next - 1];
            (path.clone(), *id)
        });
    }
    Ok(out)
}

/// Сколько мест, кроме своего, занимает имя в пределе [`MAX_NAMES`]: путь
/// бывает до [`MAX_PATH`] байт, а при загрузке и выгрузке в куче лежат полные
/// пути всех имён.
fn extra(path: &str) -> usize {
    path.len() / 256
}

/// Мест у имён вместе: одно на имя и ещё, если пути в среднем длиннее 255 байт.
fn units(s: Size) -> usize {
    (s.names + s.bytes.saturating_sub(255 * s.names) / 256) as usize
}

/// Копия имени: на удаление кучи может не хватить, а паника — конец всем.
fn owned(path: &str) -> Result<String, i64> {
    let mut s = String::new();
    s.try_reserve_exact(path.len()).map_err(|_| ENOMEM)?;
    s.push_str(path);
    Ok(s)
}

fn area_of(path: &str) -> &str {
    path.split_once('/').map_or(path, |(a, _)| a)
}

// --- Диск -------------------------------------------------------------------

fn disk_error(_: Error) -> Error {
    metrics::DB_ERRORS.inc();
    Error::Io
}

async fn io<B: BlockBuf>(op: Op, items: &mut [(u64, B)]) -> Result<(), Error> {
    struct Count;
    impl Drop for Count {
        fn drop(&mut self) {
            INFLIGHT.fetch_sub(1, Ordering::Relaxed);
        }
    }
    if items.is_empty() {
        return Ok(());
    }
    let mut dev = state(|s| s.dev.clone())?;
    let alone = INFLIGHT.fetch_add(1, Ordering::Relaxed) == 0;
    let _count = Count;
    blk::run_shared(&mut dev, op, items, alone)
        .await
        .map_err(disk_error)
}

async fn flush() -> Result<(), Error> {
    let mut dev = state(|s| s.dev.clone())?;
    blk::flush_on(&mut dev).await.map_err(disk_error)
}

/// Запись страницы на диск: устройству нужен свой буфер, а кадр кэша при
/// этом занят — страницу не вытеснят, пока она не на диске.
struct Outgoing {
    data: Frame,
    cached: Arc<Frame>,
}

impl Outgoing {
    fn new(cached: &Arc<Frame>) -> Result<Self, Error> {
        let mut data = Frame::new().ok_or(Error::NoMemory)?;
        data.bytes().copy_from_slice(cached.data());
        Ok(Self {
            data,
            cached: cached.clone(),
        })
    }
}

impl BlockBuf for Outgoing {
    fn bytes(&mut self) -> &mut [u8; BLOCK] {
        self.data.bytes()
    }
}

/// Записи страниц, уже числящихся в хранилище: пока они не на носителе,
/// фиксации не будет.
type Owed = owed::Owed<Outgoing, Arc<Frame>, Box<Block>>;

/// Вынимает хранилище на время `f`; зовётся с [`TURN`].
fn take_store<R>(f: impl FnOnce(&mut Store) -> R) -> Result<R, Error> {
    let mut s = STORE.lock().take().ok_or(Error::Io)?;
    let r = f(&mut s);
    *STORE.lock() = Some(s);
    Ok(r)
}

/// Работа с хранилищем, которой диск не нужен.
async fn on_store<R>(f: impl FnOnce(&mut Store) -> R) -> Result<R, Error> {
    let _turn = TURN.lock().await;
    take_store(f)
}

/// Операция, которой может понадобиться блок с диска: он читается, и операция
/// начинается снова (читает она до первого изменения — так устроен крейт).
async fn attempt<R>(
    f: impl FnMut(&mut Store, &mut Gate) -> Result<R, Error>,
) -> Result<R, Error> {
    // Кто не меняет хранилище, тот и не пишет.
    let mut none = Owed::new();
    let r = attempt_owing(&mut none, f).await;
    debug_assert!(none.is_empty());
    r
}

/// [`attempt`] для того, что меняет хранилище. Записи доходят до диска раньше,
/// чем хранилище достанется следующему, а не дошли — остаются в `owed`:
/// хранилище их уже учло, и повтор операции их не повторит.
async fn attempt_owing<R>(
    owed: &mut Owed,
    mut f: impl FnMut(&mut Store, &mut Gate) -> Result<R, Error>,
) -> Result<R, Error> {
    let mut gate = Gate::default();
    let mut stale = 0;
    loop {
        {
            let _turn = TURN.lock().await;
            let r = take_store(|s| f(s, &mut gate))?;
            if gate.want.is_none() {
                if !gate.writes.is_empty() {
                    owed.blocks.append(&mut gate.writes);
                    let r = io(Op::Write, &mut owed.blocks).await;
                    owed.written(r)?;
                    owed.blocks_sent();
                }
                // Прочитанный блок могли освободить и занять другим.
                if matches!(r, Err(Error::Corrupt(_))) && !gate.blocks.is_empty() && stale < 3 {
                    stale += 1;
                    gate.blocks.clear();
                    gate.writes.clear();
                    continue;
                }
                return r;
            }
            gate.writes.clear();
        }
        let block = gate.want.take().ok_or(Error::Io)?;
        let mut item = [(block, empty_block())];
        io(Op::Read, &mut item).await?;
        let [(_, data)] = item;
        gate.blocks.insert(block, data);
    }
}

/// Читает в кэш узлы, которые понадобятся операции. Сколько их, ограничено
/// кэшем; не хватит его — остальные по одному прочтёт [`attempt`].
async fn fetch(need: Need<'_>) -> Result<(), Error> {
    let mut stale = 0;
    let mut left = node_cache();
    while left > 0 {
        let list = on_store(|s| s.missing(&need, NODES)).await?;
        if list.is_empty() {
            return Ok(());
        }
        left = left.saturating_sub(list.len());
        let mut items: Vec<(u64, Box<[u8; BLOCK]>)> =
            list.iter().map(|p| (p.block(), empty_block())).collect();
        io(Op::Read, &mut items).await?;
        metrics::DB_NODE_READS.add(items.len() as u64);
        let good = on_store(|s| {
            let mut good = true;
            for (p, (_, data)) in list.into_iter().zip(items) {
                good &= s.offer(p, data);
            }
            good
        })
        .await?;
        if !good {
            stale += 1;
            if stale > 3 {
                return Err(Error::Corrupt("tree node checksum"));
            }
        }
    }
    Ok(())
}

/// Узлов деревьев в памяти. Над листом — до трёх узлов, и половину кэша может
/// занять разбор удалённых деревьев.
fn node_cache() -> usize {
    LEAVES.load(Ordering::Relaxed) * 8
}

/// Прочитанные страницы: сверяет печати и приводит к виду для программ.
async fn unseal(places: &[Option<Place>], items: &mut [(u64, Frame)]) -> Result<(), Error> {
    let good = on_store(|s| {
        let mut all = places.iter().flatten().zip(items);
        all.all(|(p, (_, f))| s.open(p, f.bytes()))
    });
    if good.await? {
        Ok(())
    } else {
        Err(Error::Corrupt("data checksum"))
    }
}

// --- Монтирование -------------------------------------------------------------

/// Монтирует хранилище (у программы есть `db = true`): диск с ним, иначе
/// первый пустой; назначенный NVMe — только его. Зовётся после тома `/data` и
/// `/files`: те свои диски взяли.
pub fn init(nvme: crate::nvme::Selection) {
    let given = nvme.is_some();
    let Some((disks, may_format)) = blk::candidates("db", MOUNT, nvme) else {
        return;
    };
    let mut rest = Vec::new();
    let (mut found, mut blank) = (None, None);
    let mut broken: Option<String> = None;
    for mut d in disks {
        if found.is_some() {
            rest.push(d);
            continue;
        }
        // Том `/data` и чужое хранилище — не наши, даже если целы.
        let ours = match Store::probe(&mut d.disk) {
            Ok(Probe::Store { role, .. }) => role == storage::DB,
            Ok(Probe::Started) => false,
            _ => true,
        };
        if !ours {
            rest.push(d);
            continue;
        }
        match Store::mount_as(&mut d.disk, storage::DB, guard(storage::DB)) {
            Ok(Some(s)) => found = Some((d, s)),
            Ok(None) if blank.is_none() => blank = Some(d),
            Ok(None) => rest.push(d),
            Err(NO_KEY) => {
                storage::unopened("db", MOUNT);
                broken = Some(d.name.clone());
                rest.push(d);
            }
            Err(e) => {
                // Без суперблока или меньше наименьшего — просто чужой диск.
                let foreign = [
                    Error::Corrupt("no valid superblock"),
                    Error::Invalid("disk too small"),
                    wsos_store::FOREIGN_ROLE,
                ];
                if storage::marked(&mut d.disk, b"WSOSDB01") {
                    log!(
                        "db",
                        "WARNING: {}: the format of /db before 2026-12-20 is not supported: export it with the previous release, wipe the disk, import",
                        d.name
                    );
                    broken = Some(d.name.clone());
                } else if !foreign.contains(&e) {
                    log!("db", "{}: damaged store ({}): left alone", d.name, storage::unread(e));
                    broken = Some(d.name.clone());
                }
                rest.push(d);
            }
        }
    }
    if found.is_some() {
        rest.extend(blank.take());
    }
    blank = crate::volume::spared("db", blank, broken.as_deref());
    if !given {
        blk::give_back(rest);
    }
    if !may_format && let Some(d) = blank.take() {
        log!(
            "db",
            "WARNING: {}: blank, but its assignment says mount, not format",
            d.name
        );
    }
    if let Some(mut d) = blank {
        match storage::fresh(storage::DB) {
            Err(why) => storage::unformatted("db", &d.name, why),
            Ok(seals) => match Store::format_as(&mut d.disk, seals, storage::DB) {
                Ok(s) => {
                    log!("db", "{}: blank disk formatted", d.name);
                    found = Some((d, s));
                }
                Err(e) => log!("db", "{}: format failed: {e:?}", d.name),
            },
        }
    }
    let Some((d, mut store)) = found else {
        log!(
            "db",
            "WARNING: db = true, but there is no database store and no blank disk: {MOUNT} answers EIO"
        );
        return;
    };
    storage::mounted("db", MOUNT, store.encrypted());
    if store.rolled_back() {
        metrics::DB_ROLLED_BACK.set(1);
        log!(
            "db",
            "ERROR: {}: the newest state is damaged, the previous one is mounted: the last commit is lost",
            d.name
        );
    }
    let was = store.capacity().0;
    if matches!(store.grow(d.disk.blocks()), Ok(true)) {
        let now = store.capacity().0;
        log!(
            "db",
            "{}: grown from {} to {} MiB",
            d.name,
            mib(was),
            mib(now)
        );
    }
    let Some(mut zero) = Frame::new() else {
        log!("db", "WARNING: no memory: {MOUNT} answers EIO");
        return;
    };
    zero.bytes().fill(0);
    let heap = crate::memory::heap_size() as usize;
    let leaves = (heap / 64 / BLOCK).clamp(128, 1024);
    LEAVES.store(leaves, Ordering::Relaxed);
    store.set_node_cache(node_cache());
    let (total, _) = crate::memory::usage();
    // Страница кэша стоит куче около 128 байт.
    let limit = ((total / 8 / PAGE) as usize).min(heap / 4 / 128).max(1024);
    let mut s = match State::of(&store, d.disk, limit, Arc::new(zero)) {
        Ok(s) => s,
        Err(e) => {
            log!(
                "db",
                "WARNING: cannot load the catalogue ({e:?}): {MOUNT} answers EIO"
            );
            return;
        }
    };
    // Загрузка, оборванная перезагрузкой.
    let left = s.drop_new(usize::MAX);
    log!(
        "db",
        "{}: generation {}, {} files, {} of {} MiB used, cache {} MiB, mounted on {MOUNT}",
        d.name,
        s.generation,
        s.inodes.len(),
        mib(s.blocks - s.free),
        mib(s.blocks),
        mib(limit as u64)
    );
    *STORE.lock() = Some(Box::new(store));
    s.publish();
    *STATE.lock() = Some(s);
    MOUNTED.store(true, Ordering::Release);
    crate::executor::spawn(committer());
    if let Err(e) = left {
        log!("db", "WARNING: the files of an interrupted import are not removed yet (error {e}): trying again");
        archive::clear_later();
    }
}

fn snapshots_of(store: &Store) -> Vec<String> {
    store.snapshots().iter().map(|s| s.name.clone()).collect()
}

impl State {
    /// Состояние, как на диске.
    fn of(store: &Store, dev: Device, limit: usize, zero: Arc<Frame>) -> Result<Self, Error> {
        let mut s = Self {
            dev,
            names: Names::new(),
            inodes: BTreeMap::new(),
            next_ino: 1,
            changes: Changes::new(),
            reap: VecDeque::new(),
            areas: BTreeMap::new(),
            pace: pace::Pace::new(),
            map: BTreeMap::new(),
            ring: VecDeque::new(),
            limit,
            zero,
            dirty: 0,
            free: store.free(),
            blocks: store.capacity().0,
            generation: store.generation(),
            snapshots: snapshots_of(store),
            leaf: store.fan(),
        };
        s.load(store)?;
        Ok(s)
    }

    /// Каталог из хранилища. Удалённое, чьё место не успели освободить, — в
    /// очередь на освобождение.
    fn load(&mut self, store: &Store) -> Result<(), Error> {
        let now = crate::fs::now_ns();
        let names = walk(store)?;
        let inode = |area: &str, id: u32, row: &Row| {
            let mut i = Inode::new(area, if row.mtime == 0 { now } else { row.mtime });
            (i.id, i.len) = (Some(id), row.len);
            i
        };
        // Сначала удалённые: имя у них — прежний номер, и новые номера не
        // должны с ним совпасть.
        for (path, id, row) in names.iter().filter(|n| n.2.kind == Kind::File) {
            if area_of(path) != GONE {
                continue;
            }
            let Some(ino) = path.rsplit('/').next().and_then(|x| x.parse().ok()) else {
                continue;
            };
            let mut i = inode(GONE, *id, row);
            i.gone = true;
            self.inodes.insert(ino, i);
            self.reap.push_back(ino);
            self.next_ino = self.next_ino.max(ino + 1);
        }
        for (path, id, row) in names {
            let area = area_of(&path);
            if area == GONE {
                continue;
            }
            let node = match row.kind {
                Kind::Dir => Node::Dir,
                Kind::File => {
                    let ino = self.next_ino;
                    self.next_ino += 1;
                    self.inodes.insert(ino, inode(area, id, &row));
                    Node::File(ino)
                }
                // Ссылок в /db не бывает.
                Kind::Link => continue,
            };
            let u = self.areas.entry(area.into()).or_default();
            u.pages += pages(row.len);
            self.names.insert(&path, node, node == Node::Dir);
        }
        // Каталог удалённых нужен до первого удаления.
        if store.lookup(ROOT, GONE).is_err() {
            self.changes.push(Change::Mkdir(GONE.into()));
        }
        Ok(())
    }

    fn publish(&self) {
        metrics::DB_BYTES.set(self.blocks.saturating_sub(self.free) * PAGE);
        metrics::DB_FREE_BYTES.set(self.free * PAGE);
        metrics::DB_DIRTY_BYTES.set(self.dirty * PAGE);
        metrics::DB_CACHE_BYTES.set(self.ring.len() as u64 * PAGE);
    }

    /// Блоков, которые данным не отдать: узлы деревьев, журнал и часть,
    /// выделяемая во время фиксации.
    fn reserve(&self) -> u64 {
        (self.blocks / 32).clamp(32, 16384)
    }

    /// Больше файлам не дать: остальное — на копии при перезаписи.
    fn capacity(&self) -> u64 {
        self.blocks.saturating_sub((self.blocks / 10).max(64))
    }
}

/// Заводит область программы; `mib` = 0 — место поровну между `sharing`
/// областями. Больше общего предел быть может, но место, обещанное соседям,
/// область не займёт ([`State::capacity_for`]).
pub fn open_area(area: &str, mib: u32, sharing: usize) -> Arc<str> {
    let _ = with(|s| {
        if !s.names.contains(area) {
            s.names.insert(area, Node::Dir, true);
            s.changes.push(Change::Mkdir(area.into()));
        }
        let share = s.capacity() / sharing.max(1) as u64;
        let u = s.areas.entry(area.into()).or_default();
        u.max_pages = match mib {
            0 => share,
            m => (u64::from(m) << 20) / PAGE,
        };
    });
    Arc::from(area)
}

// --- Имена ----------------------------------------------------------------------

pub enum Found {
    Dir(u64),
    File(Stat),
}

pub struct Stat {
    /// Номер в хранилище; программа видит [`ino`].
    pub ino: u64,
    /// Имя удалили или заняли другим файлом.
    pub gone: bool,
    pub len: u64,
    pub mtime: i64,
}

/// Путь программы `/db…` → путь внутри хранилища; `None` — не в `/db`.
pub fn within(area: &str, path: &str) -> Option<String> {
    let full = crate::fs::normalize("/", path);
    let rest = full.strip_prefix(MOUNT)?;
    (rest.is_empty() || rest.starts_with('/')).then(|| alloc::format!("{area}{rest}"))
}

/// Номера узлов `/db` отдельно от `/data`, `/files` и корня: SQLite различает
/// файлы по `(st_dev, st_ino)`. Биты ниже 2^53 — номер цел и в числах
/// JavaScript. Второй — у общей памяти SQLite (`dbfile.rs`), третий — у
/// каталогов.
const FILE_INO: u64 = 1 << 48;
pub const SHM_INO: u64 = 1 << 49;
const DIR_INO: u64 = 1 << 50;

/// Номер узла файла по его номеру в хранилище.
pub fn ino(id: u64) -> u64 {
    FILE_INO | id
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
    let path = with(|s| s.names.dir_path(id, was)).ok()??;
    (area_of(&path) == area_of(was)).then_some(path)
}

/// Номер каталога `path`.
pub fn dir_id(path: &str) -> Option<u64> {
    with(|s| s.names.dir_id(path)).ok()?
}

impl State {
    fn inode(&mut self, ino: u64) -> Result<&mut Inode, i64> {
        self.inodes.get_mut(&ino).ok_or(EIO)
    }

    fn stat(&self, ino: u64) -> Result<Stat, i64> {
        let i = self.inodes.get(&ino).ok_or(EIO)?;
        Ok(Stat {
            ino,
            gone: i.gone,
            len: i.len,
            mtime: i.mtime,
        })
    }

    /// Код для имени, которого нет: файл вместо каталога в пути — ENOTDIR.
    fn missing(&self, path: &str) -> i64 {
        match self.names.find(path) {
            Err(Gone::NotDir) => ENOTDIR,
            _ => ENOENT,
        }
    }

    /// Годится ли имя `path`. Перенос на него места не требует: прежнее имя
    /// освобождается ([`State::has_name`] — только для нового).
    fn may_create(&self, path: &str) -> Result<(), i64> {
        // Каталог загрузки — не часть имени: в архиве его нет, и путь
        // предельной длины обязан загрузиться обратно.
        let own = path.strip_prefix(archive::NEW).and_then(|p| p.strip_prefix('/'));
        let own = own.unwrap_or(path);
        if own.len() > MAX_PATH || own.split('/').any(|c| c.len() > 255) {
            return Err(ENAMETOOLONG);
        }
        // Тем же правилом, что хранилище: отвергнутое им изменение стояло бы
        // первым в очереди, и не прошла бы ни одна фиксация.
        if !wsos_store::valid_path(own) {
            return Err(EINVAL);
        }
        // Областей программы не заводят.
        match path.contains('/') && self.names.has_parent(path).is_ok() {
            true => Ok(()),
            false => Err(self.missing(path)),
        }
    }

    /// Есть ли место ещё одному имени.
    fn has_name(&mut self, path: &str) -> Result<(), i64> {
        // Имя хранят и дерево, и очередь; узлы — сотни байт.
        let more = 1 + extra(path);
        if self.taken() + more > self.names_for(area_of(path), more)
            || !self.has_room(path, path.len(), path.len() + 1024)
        {
            return Err(ENOSPC);
        }
        Ok(())
    }

    /// Есть ли в очереди место изменению области пути `path` ([`Changes::has_room`]).
    fn has_room(&mut self, path: &str, names: usize, more: usize) -> bool {
        let areas = self.areas.len();
        self.changes.has_room(area_of(path), areas, names, more)
    }

    /// Занято мест под имена ([`units`]).
    fn taken(&self) -> usize {
        units(self.names.total())
    }

    /// Мест у области `area`, без неё самой.
    fn units_of(&self, area: &str) -> usize {
        units(self.names.size(area)).saturating_sub(1)
    }

    /// До скольких имён всех программ заводит новые область `area`: обещанное
    /// соседям она не займёт ([`wsos_store::room`]). Имена идут и без места на
    /// диске, поэтому `db_mib` от этого не спасает.
    fn names_for(&self, area: &str, more: usize) -> usize {
        let others = || {
            let others = self.areas.iter().filter(move |(name, _)| name.as_str() != area);
            others.map(|(name, u)| {
                let most = if u.max_pages > 0 { max_names() } else { 0 };
                (self.units_of(name) as u64, most as u64)
            })
        };
        room::limit(
            max_names() as u64,
            self.taken() as u64,
            more as u64,
            others,
        ) as usize
    }

    fn usage(&mut self, path: &str) -> Result<&mut Usage, i64> {
        self.areas.get_mut(area_of(path)).ok_or(EIO)
    }

    /// Имя файла снято: он живёт, пока открыт, и место до тех пор за
    /// областью. Иначе программа держала бы весь диск удалёнными файлами.
    fn forget(&mut self, path: &str, ino: u64) -> Result<(), i64> {
        if !self.changes.takes_removal() {
            return Err(ENOMEM);
        }
        let name = owned(path)?;
        self.hide(path, ino)?;
        self.changes.push(Change::Rename(name, gone_path(ino)));
        Ok(())
    }

    /// Файл теряет имя; запись об этом в очередь ставит вызывающий.
    fn hide(&mut self, path: &str, ino: u64) -> Result<(), i64> {
        let i = self.inode(ino)?;
        i.gone = true;
        let dead = i.dead();
        self.names.remove(path);
        if dead {
            self.discard(ino);
        }
        Ok(())
    }

    /// Файл без имени закрыт: страницы и место вернёт фиксация.
    fn discard(&mut self, ino: u64) {
        if let Some(i) = self.inodes.get(&ino)
            && let Some(u) = self.areas.get_mut(&i.area)
        {
            u.pages = u.pages.saturating_sub(pages(i.len));
        }
        self.reap.push_back(ino);
    }

    /// Убирает из кэша до `max` страниц файла; `true` — есть ещё.
    fn drop_some(&mut self, ino: u64, max: usize) -> bool {
        let all = self.map.range((ino, 0)..=(ino, u32::MAX));
        let keys: Vec<(u64, u32)> = all.take(max).map(|(k, _)| *k).collect();
        for k in &keys {
            self.map.remove(k);
        }
        if keys.len() < max {
            self.drop_pages(ino, 0);
        }
        keys.len() == max
    }

    /// Убирает из кэша страницы файла с `first`; их записи в `ring` уйдут при
    /// вытеснении.
    fn drop_pages(&mut self, ino: u64, first: u64) {
        let Ok(first) = u32::try_from(first) else {
            return;
        };
        let keys: Vec<(u64, u32)> = self
            .map
            .range((ino, first)..=(ino, u32::MAX))
            .map(|(k, _)| *k)
            .collect();
        for k in keys {
            self.map.remove(&k);
        }
        if let Some(i) = self.inodes.get_mut(&ino) {
            let gone = (i.dirty.split_off(&first).len() + i.queue.split_off(&first).len()) as u64;
            self.dirty = self.dirty.saturating_sub(gone);
            if let Some(u) = self.areas.get_mut(&i.area) {
                u.fresh = u.fresh.saturating_sub(gone);
            }
        }
    }
}

pub fn lookup(path: &str) -> Result<Found, i64> {
    with(|s| match s.names.get(path) {
        Some(Node::Dir) => Ok(Found::Dir(s.names.dir_id(path).ok_or(EIO)?)),
        Some(&Node::File(ino)) => Ok(Found::File(s.stat(ino)?)),
        None => Err(s.missing(path)),
    })?
}

/// Следующее имя каталога `dir`: (имя, каталог ли, номер узла).
pub fn child(dir: u64, after: Option<&str>) -> Option<(String, bool, u64)> {
    with(|s| {
        let (name, id, node) = s.names.children(dir, after).next()?;
        Some(match node {
            Node::Dir => (name.into(), true, dir_ino(id)),
            Node::File(id) => (name.into(), false, ino(*id)),
        })
    })
    .ok()?
}

/// Имя каталога `dir` под номером `n`, с нуля; `extra` — имена по порядку,
/// которых в хранилище нет, а в каталоге они есть.
pub fn nth(dir: u64, n: usize, extra: &[String]) -> Option<String> {
    let mut extra = extra.iter().map(String::as_str).peekable();
    with(|s| {
        let mut names = s.names.children(dir, None).map(|c| c.0).peekable();
        let mut all = core::iter::from_fn(|| match (names.peek(), extra.peek()) {
            (Some(a), Some(b)) if b < a => extra.next(),
            (Some(_), _) => names.next(),
            _ => extra.next(),
        });
        all.nth(n).map(String::from)
    })
    .ok()?
}

pub fn mkdir(path: &str) -> Result<(), i64> {
    with_names(|s| {
        if s.names.contains(path) {
            return Err(EEXIST);
        }
        s.may_create(path)?;
        s.has_name(path)?;
        s.names.insert(path, Node::Dir, true);
        s.changes.push(Change::Mkdir(path.into()));
        Ok(())
    })?
}

impl State {
    fn rmdir(&mut self, path: &str) -> Result<(), i64> {
        if self.names.has_children(path) {
            return Err(ENOTEMPTY);
        }
        if !self.changes.takes_removal() {
            return Err(ENOMEM);
        }
        let name = owned(path)?;
        if self.names.remove(path).is_some() {
            self.changes.push(Change::Rmdir(name));
        }
        Ok(())
    }
}

pub fn remove(path: &str, dir: bool) -> Result<(), i64> {
    with_names(|s| match s.names.get(path).copied() {
        None => Err(s.missing(path)),
        Some(Node::Dir) if !dir => Err(EISDIR),
        Some(Node::Dir) => s.rmdir(path),
        Some(Node::File(_)) if dir => Err(ENOTDIR),
        Some(Node::File(ino)) => s.forget(path, ino),
    })?
}

/// Перенос в пределах одной области, каталога — за то же время, что и файла.
/// Обходить имена приходится, только когда путь внутри, возможно, выйдет за
/// предел длины; их больше [`room::MOVED`] — `EXDEV`: прерывания закрыты, а
/// программы на этот код копируют по файлу.
pub fn rename(from: &str, to: &str, replace: bool) -> Result<(), i64> {
    with_names(|s| {
        let Some(node) = s.names.get(from).copied() else {
            return Err(s.missing(from));
        };
        let target = s.names.get(to).copied();
        if target.is_some() && !replace {
            return Err(EEXIST);
        }
        if from == to {
            return Ok(());
        }
        if to.strip_prefix(from).is_some_and(|r| r.starts_with('/')) {
            return Err(EINVAL);
        }
        match s.names.fits(from, to.len(), MAX_PATH, room::MOVED as u64) {
            Some(true) => {}
            Some(false) => return Err(ENAMETOOLONG),
            None => return Err(EXDEV),
        }
        // Место — до первого изменения.
        if !s.has_room(from, from.len() + to.len(), to.len() + 1024) {
            return Err(ENOSPC);
        }
        // Перенос в каталог с длинным именем удлиняет все имена.
        let mut all = s.names.total();
        let grown = s.names.size(from).names * to.len().saturating_sub(from.len()) as u64;
        all.bytes += grown;
        let more = units(all).saturating_sub(s.taken());
        if more > 0 && units(all) > s.names_for(area_of(from), more) {
            return Err(ENOSPC);
        }
        let change = match (node, target) {
            (_, None) => {
                s.may_create(to)?;
                Change::Rename(from.into(), to.into())
            }
            (Node::File(_), Some(Node::File(old))) => {
                s.hide(to, old)?;
                Change::Replace(from.into(), to.into(), Some(old))
            }
            (Node::File(_), Some(Node::Dir)) => return Err(EISDIR),
            (Node::Dir, Some(Node::File(_))) => return Err(ENOTDIR),
            (Node::Dir, Some(Node::Dir)) => {
                if s.names.has_children(to) {
                    return Err(ENOTEMPTY);
                }
                s.names.remove(to);
                Change::Replace(from.into(), to.into(), None)
            }
        };
        // Имя `from` есть, а `to` уже свободно.
        let moved = s.names.rename(from, to);
        s.changes.push(change);
        moved.then_some(()).ok_or(EIO)
    })?
}

/// Какой предел `/db` исчерпан: ключ манифеста или что кончилось у всех,
/// занято и предел.
pub fn full(area: &str) -> Option<(&'static str, u64, u64)> {
    with(|s| {
        let u = s.areas.get(area)?;
        if u.pages >= u.max_pages {
            return Some(("db_mib", mib(u.pages), mib(u.max_pages)));
        }
        let total: u64 = s.areas.values().map(|u| u.pages).sum();
        let most = s.capacity_for(area, total, 1);
        if total >= most {
            let what = if total < s.capacity() {
                "the disk of /db without the room kept for other programs, MiB"
            } else {
                "the disk of /db, MiB"
            };
            return Some((what, mib(total), mib(most)));
        }
        if !s.spacious(area, 1) {
            let what = "the disk of /db without the room kept for other programs, MiB";
            return Some((what, mib(s.blocks - s.free), mib(s.blocks)));
        }
        let (names, most) = (s.taken(), s.names_for(area, 1));
        let what = if names < max_names() {
            "the number of files in /db without those kept for other programs"
        } else {
            "the number of files in /db"
        };
        (names >= most).then_some((what, names as u64, most as u64))
    })
    .ok()?
}

/// Страниц у области и свободных: для `statfs`.
pub fn space(area: &str) -> (u64, u64) {
    with(|s| {
        let free = s.free.saturating_sub(s.dirty + s.reserve());
        match s.areas.get(area) {
            Some(u) => (
                u.max_pages.min(s.blocks),
                free.min(u.max_pages.saturating_sub(u.pages)),
            ),
            None => (s.blocks, free),
        }
    })
    .unwrap_or((0, 0))
}

/// Отчёт для консоли.
pub fn status() -> String {
    use core::fmt::Write as _;
    let mut out = String::new();
    let r = with(|s| {
        let _ = writeln!(
            out,
            "{MOUNT}: {} MiB, {} MiB free, generation {}, not committed: {} KiB",
            mib(s.blocks),
            mib(s.free),
            s.generation,
            s.dirty * PAGE / 1024
        );
        for (name, u) in &s.areas {
            let _ = writeln!(
                out,
                "  {name}: {} names, {} of {} MiB",
                s.names.size(name).names.saturating_sub(1),
                mib(u.pages),
                mib(u.max_pages)
            );
        }
        let waiting = s.inodes.values().filter(|i| i.gone).count();
        if waiting > 0 {
            let _ = writeln!(out, "  removed, space not returned yet: {waiting} files");
        }
        for name in &s.snapshots {
            let _ = writeln!(out, "  snapshot {name}: holds the space of what changed since");
        }
        let _ = writeln!(
            out,
            "  cache: {} MiB, {} without free memory",
            mib(s.ring.len() as u64),
            mib(s.limit as u64)
        );
    });
    if r.is_err() {
        return String::from("the database store is not mounted\n");
    }
    out
}

/// Занимает место, на которое вырос диск.
pub async fn grow() -> Result<String, String> {
    let dev = with(|s| s.dev.clone());
    let mut dev = dev.map_err(|_| String::from("the database store is not mounted"))?;
    dev.rescan()
        .await
        .map_err(|e| alloc::format!("cannot ask the disk for its size: {e:?}"))?;
    let blocks = dev.blocks();
    let _ = with(|s| s.dev = dev);
    loop {
        let grown = on_store(|s| {
            let was = s.capacity().0;
            s.grow(blocks).map(|g| g.then(|| (was, s.capacity().0)))
        });
        match grown.await {
            // Пока пишется план фиксации, размер не меняется.
            Ok(Err(Error::Busy)) => crate::timer::sleep_ms(1).await,
            Ok(Ok(None)) => return Ok(String::from("the disk has not grown\n")),
            Ok(Ok(Some((was, now)))) => {
                let _ = with(|s| {
                    // Пределы без `db_mib` растут вместе с диском.
                    let sharing = s.areas.len().max(1) as u64;
                    let old = s.capacity() / sharing;
                    s.blocks = now;
                    let new = s.capacity() / sharing;
                    for u in s.areas.values_mut().filter(|u| u.max_pages == old) {
                        u.max_pages = new;
                    }
                });
                commit(Scope::All)
                    .await
                    .map_err(|e| alloc::format!("commit failed ({e})"))?;
                return Ok(alloc::format!(
                    "{MOUNT}: {} -> {} MiB\n",
                    mib(was),
                    mib(now)
                ));
            }
            Ok(Err(e)) | Err(e) => return Err(alloc::format!("cannot grow: {e:?}")),
        }
    }
}

// --- Открытые файлы -------------------------------------------------------------

/// Открытый файл: пока жив, содержимое не исчезнет и без имени.
pub struct Handle {
    pub ino: u64,
    /// Записи в конец файла — по очереди, у всех открывших его.
    pub tail: Arc<AsyncLock>,
}

impl Drop for Handle {
    fn drop(&mut self) {
        let _ = with(|s| {
            let dead = s.inode(self.ino).is_ok_and(|i| {
                i.opens = i.opens.saturating_sub(1);
                i.dead()
            });
            if dead {
                s.discard(self.ino);
            }
        });
    }
}

/// Вытесняет сохранённые страницы файла дальше `len` порциями: усечение
/// убирает оставшиеся сразу, с закрытыми прерываниями, а в кэше их бывают сотни
/// тысяч.
pub async fn shed(ino: u64, len: u64) {
    const PART: usize = 1024;
    let Ok(mut from) = u32::try_from(pages(len)) else {
        return;
    };
    loop {
        let last = with(|s| {
            let part = s.map.range((ino, from)..=(ino, u32::MAX)).take(PART);
            let keys: Vec<(u32, bool)> = part
                .map(|(k, slot)| {
                    // Не изменённая и никем не занятая: на диске — она же.
                    let idle = matches!(slot, Slot::Ready(p) if !p.dirty && !p.waits()
                        && (Arc::strong_count(&p.frame) == 1 || Arc::ptr_eq(&p.frame, &s.zero)));
                    (k.1, idle)
                })
                .collect();
            for (page, _) in keys.iter().filter(|k| k.1) {
                s.map.remove(&(ino, *page));
            }
            keys.last().filter(|_| keys.len() == PART).map(|k| k.0)
        });
        match last {
            Ok(Some(page)) if page < u32::MAX => from = page + 1,
            _ => return,
        }
        crate::user::yield_now().await;
    }
}

/// Открывает файл; `create` — завести, если его нет.
pub fn open(path: &str, create: bool, truncate: bool) -> Result<Handle, i64> {
    with_names(|s| {
        let ino = match s.names.get(path).copied() {
            Some(Node::Dir) => return Err(EISDIR),
            Some(Node::File(ino)) => ino,
            None if !create => return Err(s.missing(path)),
            None => {
                s.may_create(path)?;
                s.has_name(path)?;
                let ino = s.next_ino;
                s.next_ino += 1;
                let i = Inode::new(area_of(path), crate::fs::now_ns());
                s.inodes.insert(ino, i);
                s.names.insert(path, Node::File(ino), false);
                s.changes.push(Change::Create(ino, path.into()));
                ino
            }
        };
        if truncate {
            s.resize(ino, 0)?;
        }
        let i = s.inode(ino)?;
        i.opens += 1;
        Ok(Handle {
            ino,
            tail: i.tail.clone(),
        })
    })?
}

impl Handle {
    pub fn stat(&self) -> Result<Stat, i64> {
        with(|s| s.stat(self.ino))?
    }

    pub fn truncate(&self, len: u64) -> Result<(), i64> {
        with(|s| s.resize(self.ino, len))?
    }

    /// Файл не короче `len`.
    pub fn extend(&self, len: u64) -> Result<(), i64> {
        with(|s| {
            if s.inode(self.ino)?.len < len {
                s.resize(self.ino, len)?;
            }
            Ok(())
        })?
    }

    pub fn set_mtime(&self, ns: i64) {
        // 0 в хранилище — «времени нет»: начало эпохи — наносекундой позже.
        let ns = if ns == 0 { 1 } else { ns };
        let _ = with(|s| s.inode(self.ino).map(|i| (i.mtime, i.resized) = (ns, true)));
    }

    /// `fsync` программы.
    pub async fn sync(&self) -> Result<(), i64> {
        let area = with(|s| s.inode(self.ino).map(|i| i.area.clone()))??;
        sync_for(&area, Scope::File(self.ino)).await
    }

    /// Номер файла: `Scope::File` своего.
    pub fn scope(&self) -> Scope {
        Scope::File(self.ino)
    }
}

/// Фиксация по просьбе программы области `area`. Массовая запись не обходит
/// оплату своим `fsync`; короткие транзакции время диска не тратят и не ждут.
pub async fn sync_for(area: &str, scope: Scope) -> Result<(), i64> {
    let wait = with(|s| {
        let now = crate::time::uptime_us();
        let waiting = s.neighbours(area, now).1;
        let u = s.areas.get_mut(area)?;
        u.synced_us = now.max(1);
        (waiting && u.fresh * PAGE > pace::SMALL).then(|| u.paid_us.saturating_sub(now))
    })?;
    pay_off(wait.unwrap_or(0)).await;
    commit(scope).await
}

async fn pay_off(us: u64) {
    if us != 0 {
        crate::timer::sleep_ms(us.div_ceil(1000)).await;
    }
}

/// Перед записью в файл `ino`. Несохранённого у области набралось на порцию —
/// сначала оно уходит на диск, а пока соседи ждут фиксаций, порция ещё и
/// оплачивается временем. После ожидания — проверка снова: порцию мог занять
/// другой поток. Единственной области ограничений нет.
async fn admit(ino: u64) -> Result<(), i64> {
    let mut held = false;
    while let Some(wait) = with(|s| s.over_step(ino))? {
        if !core::mem::replace(&mut held, true) {
            metrics::DB_WRITES_HELD.inc();
        }
        pay_off(wait).await;
        // Ошибку диска узнает `fsync` самой программы.
        if commit(Scope::All).await.is_err() {
            break;
        }
    }
    Ok(())
}

impl State {
    /// Есть ли у хранилища другие области, и просили ли они недавно фиксацию.
    fn neighbours(&self, area: &str, now: u64) -> (bool, bool) {
        // Предел есть только у областей программ этого выпуска.
        let mut others = self
            .areas
            .iter()
            .filter(|(a, u)| a.as_str() != area && u.max_pages > 0)
            .peekable();
        let any = others.peek().is_some();
        let recent = |u: &Usage| u.synced_us != 0 && now.saturating_sub(u.synced_us) < SYNC_ACTIVE_US;
        (any, others.any(|(_, u)| recent(u)))
    }

    /// Накопила ли область файла порцию; `Some(сколько ждать оплаты, мкс)`.
    fn over_step(&self, ino: u64) -> Option<u64> {
        let area = &self.inodes.get(&ino)?.area;
        let u = self.areas.get(area)?;
        // Меньшей порции не бывает: короткой записи соседи не важны.
        if u.fresh * PAGE < pace::STEP_MIN {
            return None;
        }
        let now = crate::time::uptime_us();
        let (any, waiting) = self.neighbours(area, now);
        let writers = self.areas.values().filter(|u| u.fresh * PAGE > pace::SMALL).count() as u64;
        if !any || u.fresh * PAGE < self.pace.step(waiting, writers, now) {
            return None;
        }
        Some(if waiting { u.paid_us.saturating_sub(now) } else { 0 })
    }

    /// Чьих страниц сколько в снимке фиксации.
    fn shares(&self, parts: &[Part]) -> BTreeMap<String, u64> {
        let mut shares = BTreeMap::new();
        for part in parts.iter().filter(|p| !p.pages.is_empty()) {
            if let Some(i) = self.inodes.get(&part.ino) {
                *shares.entry(i.area.clone()).or_default() += part.pages.len() as u64;
            }
        }
        shares
    }

    /// Фиксация с данными `shares` заняла `us`: порция — по скорости диска,
    /// время — на счёт тех, чьих данных в ней много.
    fn account(&mut self, shares: &BTreeMap<String, u64>, us: u64) {
        let total: u64 = shares.values().sum();
        let now = crate::time::uptime_us();
        self.pace.committed(total * PAGE, us, now);
        for (area, n) in shares {
            if n * PAGE > pace::SMALL
                && let Some(u) = self.areas.get_mut(area)
            {
                u.paid_us = pace::paid_until(u.paid_us, now, us * n / total);
            }
        }
    }
}

impl State {
    /// Хватает ли области места, чтобы файл вырос до `len`.
    fn fits(&self, ino: u64, len: u64) -> Result<(), i64> {
        if len > MAX_FILE {
            return Err(EFBIG);
        }
        let i = self.inodes.get(&ino).ok_or(EIO)?;
        let more = pages(len).saturating_sub(pages(i.len));
        if more == 0 {
            return Ok(());
        }
        let total: u64 = self.areas.values().map(|u| u.pages).sum();
        let u = self.areas.get(&i.area).ok_or(EIO)?;
        if u.pages + more > u.max_pages || total + more > self.capacity_for(&i.area, total, more) {
            return Err(ENOSPC);
        }
        Ok(())
    }

    /// До скольких страниц всех файлов растёт область `area`, которой нужно ещё
    /// `more` при занятых `total` ([`wsos_store::room`]).
    fn capacity_for(&self, area: &str, total: u64, more: u64) -> u64 {
        let others = || {
            let others = self.areas.iter().filter(move |(name, _)| name.as_str() != area);
            others.map(|(_, u)| (u.pages, u.max_pages))
        };
        room::limit(self.capacity(), total, more, others)
    }

    /// Осталось ли на диске место, чтобы файлы области `area` росли ещё на
    /// `more` страниц. Счёт областей служебных блоков не знает: у каждого
    /// файла есть хотя бы один, и тысячи мелких заняли бы обещанное соседям, а
    /// с ним и место на копии при перезаписи.
    fn spacious(&self, area: &str, more: u64) -> bool {
        let others = self.areas.iter().filter(|(name, _)| name.as_str() != area);
        let owed = room::owed(self.capacity(), others.map(|(_, u)| (u.pages, u.max_pages)));
        // Несохранённая страница может быть первой у файла, со своим узлом.
        2 * (self.dirty + more + self.reserve()) + owed <= self.free
    }

    /// Новая длина файла в счёте области.
    fn count(&mut self, ino: u64, len: u64) -> Result<(), i64> {
        let i = self.inodes.get_mut(&ino).ok_or(EIO)?;
        let old = core::mem::replace(&mut i.len, len);
        i.resized = true;
        if !i.dead() {
            let u = self.areas.get_mut(&i.area).ok_or(EIO)?;
            u.pages = (u.pages + pages(len)).saturating_sub(pages(old));
        }
        Ok(())
    }

    fn resize(&mut self, ino: u64, len: u64) -> Result<(), i64> {
        self.fits(ino, len)?;
        let old = self.inode(ino)?.len;
        let (last, tail) = ((ino, (len / PAGE) as u32), (len % PAGE) as usize);
        if len < old && tail != 0 {
            // Хвост последней страницы — нули: иначе он снова виден при росте.
            // На диске его обнулит фиксация, а страницу с диска — чтение.
            let flying = self.inode(ino)?.flight.contains(&last.1);
            match self.map.get_mut(&last) {
                // Страницу держит фиксация, и на диске ещё прежнее — или
                // читатель.
                Some(Slot::Ready(p))
                    if p.dirty || flying || p.waits() || Arc::strong_count(&p.frame) > 1 =>
                {
                    let is_hole = Arc::ptr_eq(&p.frame, &self.zero);
                    let old = Arc::downgrade(&p.frame);
                    writable(p)?.bytes()[tail..].fill(0);
                    if !p.waits() && !is_hole {
                        p.behind = Some(old);
                    }
                }
                // Читатели спросят снова.
                Some(_) => {
                    self.map.remove(&last);
                }
                None => {}
            }
        }
        let i = self.inode(ino)?;
        // Время меняется и у усечения до прежней длины.
        (i.mtime, i.resized) = (crate::fs::now_ns(), true);
        if len != old {
            self.count(ino, len)?;
        }
        if len < old {
            let i = self.inode(ino)?;
            i.cut = Some(i.cut.map_or(len, |c| c.min(len)));
            self.drop_pages(ino, pages(len));
        }
        Ok(())
    }

    /// Вытесняет до `keep` страниц, кроме изменённых и занятых.
    fn evict(&mut self, keep: usize) {
        let mut tries = (2 * self.ring.len()).min(crate::reclaim::PART);
        while self.ring.len() > keep && tries > 0 {
            tries -= 1;
            let Some(key) = self.ring.pop_front() else {
                return;
            };
            let flying = self.inodes.get(&key.0).is_some_and(|i| i.flight.contains(&key.1));
            match self.map.get_mut(&key) {
                Some(Slot::Ready(p)) if flying || p.busy(&self.zero) => {
                    p.used = false;
                    self.ring.push_back(key);
                }
                Some(Slot::Ready(_)) => {
                    self.map.remove(&key);
                }
                _ => {}
            }
        }
    }

    /// Готовая страница — в кэш.
    fn keep(&mut self, key: (u64, u32), frame: Arc<Frame>, dirty: bool) {
        let page = Page {
            frame,
            dirty,
            used: dirty,
            behind: None,
        };
        if !matches!(
            self.map.insert(key, Slot::Ready(page)),
            Some(Slot::Ready(_))
        ) {
            self.ring.push_back(key);
        }
    }
}

/// Кадр страницы для записи: общий с читателем или фиксацией — копия.
fn writable(p: &mut Page) -> Result<&mut Frame, i64> {
    if Arc::get_mut(&mut p.frame).is_none() {
        let mut own = Frame::for_user().ok_or(ENOMEM)?;
        own.bytes().copy_from_slice(p.frame.data());
        p.frame = Arc::new(own);
    }
    Arc::get_mut(&mut p.frame).ok_or(EIO)
}

/// Кадр для программы; при нехватке памяти — за счёт кэша.
fn frame() -> Result<Frame, i64> {
    if let Some(f) = Frame::for_user() {
        return Ok(f);
    }
    with(|s| {
        let keep = s.ring.len() / 2;
        s.evict(keep);
    })?;
    Frame::for_user().ok_or(ENOMEM)
}

// --- Чтение --------------------------------------------------------------------

enum Want {
    Have(Arc<Frame>),
    Wait(Arc<Waiting>),
}

/// Страницы подряд, которые прочтёт одна задача.
struct Run {
    ino: u64,
    first: u32,
    waiting: Vec<Arc<Waiting>>,
}

impl State {
    /// Страницы `first..end`: готовые — из кэша, остальные прочтут задачи
    /// `runs`. `count` — их ждёт читатель, а не упреждающее чтение.
    fn request(
        &mut self,
        ino: u64,
        first: u64,
        end: u64,
        count: bool,
        runs: &mut Vec<Run>,
    ) -> Result<Vec<Want>, i64> {
        let i = self.inodes.get(&ino).ok_or(EIO)?;
        let edge = if i.id.is_some() { i.edge() } else { 0 };
        let mut out = Vec::with_capacity((end - first) as usize);
        // Продолжает ли страница последнее задание.
        let mut open = false;
        for n in first..end {
            let key = (ino, n as u32);
            let want = match self.map.get_mut(&key) {
                Some(Slot::Ready(p)) => {
                    p.used |= count;
                    if count {
                        metrics::DB_CACHE_HITS.inc();
                    }
                    Want::Have(p.frame.clone())
                }
                Some(Slot::Loading(w)) => Want::Wait(w.clone()),
                None if n * PAGE >= edge => Want::Have(self.zero.clone()),
                None => {
                    let w = Waiting::new();
                    self.map.insert(key, Slot::Loading(w.clone()));
                    match runs.last_mut().filter(|r| open && r.waiting.len() < RUN) {
                        Some(r) => r.waiting.push(w.clone()),
                        None => runs.push(Run {
                            ino,
                            first: n as u32,
                            waiting: alloc::vec![w.clone()],
                        }),
                    }
                    open = true;
                    out.push(Want::Wait(w));
                    continue;
                }
            };
            open = false;
            out.push(want);
        }
        Ok(out)
    }

    /// Чтение подряд — следующие страницы просит заранее.
    fn ahead(&mut self, ino: u64, first: u64, end: u64, runs: &mut Vec<Run>) {
        let most = (self.limit as u64 / 64).clamp(4, AHEAD_MAX);
        let Some(i) = self.inodes.get_mut(&ino) else {
            return;
        };
        // Мелкие чтения подряд начинаются и с той же страницы.
        let follows = i.next == first || i.next == first + 1;
        i.next = end;
        if !follows {
            (i.window, i.asked) = (0, 0);
            return;
        }
        i.window = (i.window * 2).clamp(4, most);
        let total = pages(i.len);
        let from = i.asked.max(end);
        let to = (end + i.window).min(total);
        if to <= from || (to - from) * 2 < i.window && to < total || crate::memory::is_tight() {
            return;
        }
        i.asked = to;
        let _ = self.request(ino, from, to, false, runs);
    }
}

/// Чья квота процессора платит за чтение; `None` — читает само ядро.
type Payer<'a> = Option<&'a Arc<CpuBudget>>;

/// Страницы `first..end` файла и сколько страниц ради них взяли с диска, с
/// чтением наперёд. Процессор за чтение — на счёт программы `by`.
async fn frames(
    ino: u64,
    first: u64,
    end: u64,
    by: Payer<'_>,
) -> Result<(Vec<Arc<Frame>>, u64), i64> {
    let mut missed = 0;
    loop {
        let mut runs = Vec::new();
        let wants = with(|s| {
            let w = s.request(ino, first, end, true, &mut runs);
            s.ahead(ino, first, end, &mut runs);
            w
        })?;
        for r in runs {
            missed += r.waiting.len() as u64;
            crate::executor::spawn(billed(by.cloned(), load(r)));
        }
        let mut out = Vec::with_capacity((end - first) as usize);
        for w in wants? {
            match w {
                Want::Have(f) => out.push(f),
                Want::Wait(w) => match w.get().await? {
                    Some(f) => out.push(f),
                    None => break,
                },
            }
        }
        if out.len() as u64 == end - first {
            return Ok((out, missed));
        }
    }
}

/// Читает страницы подряд и кладёт их в кэш.
async fn load(run: Run) {
    let mut result = read_run(&run).await;
    // Блок могли освободить и занять другим, пока его читали: место уже новое.
    for _ in 0..2 {
        if !matches!(result, Err(Error::Corrupt(_))) {
            break;
        }
        result = read_run(&run).await;
    }
    let (mut got, failed) = match result {
        Ok(v) => (v.into_iter(), None),
        Err(e) => {
            log!(
                "db",
                "ERROR: file {}: cannot read from page {}: {e:?}",
                run.ino,
                run.first
            );
            metrics::DB_ERRORS.inc();
            (Vec::new().into_iter(), Some(errno(e)))
        }
    };
    let results = with(|s| {
        let mut out: Vec<Loaded> = Vec::with_capacity(run.waiting.len());
        for (k, w) in run.waiting.iter().enumerate() {
            let key = (run.ino, run.first + k as u32);
            let frame = got.next().flatten();
            // Пока читали, страницу записали целиком или отрезали.
            let mine = matches!(s.map.get(&key), Some(Slot::Loading(x)) if Arc::ptr_eq(x, w));
            out.push(match (mine, failed, frame) {
                (false, ..) => Ok(None),
                (true, Some(e), _) => {
                    s.map.remove(&key);
                    Err(e)
                }
                (true, None, Some(f)) => {
                    let f = Arc::new(f);
                    s.keep(key, f.clone(), false);
                    Ok(Some(f))
                }
                // Дыра: запись в неё начнёт с нулей.
                (true, None, None) => {
                    let zero = s.zero.clone();
                    s.keep(key, zero.clone(), false);
                    Ok(Some(zero))
                }
            });
        }
        let keep = crate::memory::cache_keep(&mut s.ring, s.limit, PAGE_COST);
        s.evict(keep);
        out
    });
    let results = results.unwrap_or_default();
    for (k, w) in run.waiting.iter().enumerate() {
        w.set(results.get(k).cloned().unwrap_or(Err(EIO)));
    }
}

/// Страницы с диска; `None` — нули.
async fn read_run(run: &Run) -> Result<Vec<Option<Frame>>, Error> {
    let list: Vec<u32> = (run.first..run.first + run.waiting.len() as u32).collect();
    let edge = || state(|s| s.inodes.get(&run.ino).map_or(0, Inode::edge));
    let before = edge()?;
    let id = state(|s| s.inodes.get(&run.ino).and_then(|i| i.id))?;
    let Some(id) = id else {
        return Ok(list.iter().map(|_| None).collect());
    };
    fetch(Need::Pages(id, &list)).await?;
    let places: Vec<Option<Place>> = attempt(|s, gate| {
        // Файл мог исчезнуть: читать его уже некому.
        if s.row(id).is_err() {
            return Ok(list.iter().map(|_| None).collect());
        }
        list.iter().map(|&p| s.locate(gate, id, p)).collect()
    })
    .await?;
    let mut items = Vec::with_capacity(places.len());
    for p in places.iter().flatten() {
        items.push((p.block(), frame().map_err(|_| Error::NoMemory)?));
    }
    io(Op::Read, &mut items).await?;
    metrics::DB_READS.add(items.len() as u64);
    unseal(&places, &mut items).await?;
    // Усечение, о котором хранилище могло не знать: хвост страницы — нули.
    let edge = edge()?.min(before);
    let mut read = items.into_iter().map(|(_, f)| f);
    let mut out = Vec::with_capacity(places.len());
    for (n, p) in list.into_iter().zip(places) {
        if p.is_none() {
            out.push(None);
            continue;
        }
        let mut f = read.next().ok_or(Error::Io)?;
        let keep = edge.saturating_sub(u64::from(n) * PAGE).min(PAGE) as usize;
        f.bytes()[keep..].fill(0);
        out.push(Some(f));
    }
    Ok(out)
}

/// Прочитанное место файла: страницы в памяти, пока ответ жив.
pub struct Held {
    pub at: u64,
    pub end: u64,
    frames: Vec<Arc<Frame>>,
    /// Сколько байт ради этого чтения взяли с диска, с чтением наперёд.
    pub fetched: u64,
}

impl Held {
    /// Данные страницами.
    pub fn parts(&self) -> impl Iterator<Item = &[u8]> {
        let first = self.at / PAGE;
        self.frames.iter().enumerate().map(move |(k, f)| {
            let base = (first + k as u64) * PAGE;
            let from = self.at.saturating_sub(base).min(PAGE) as usize;
            let to = self.end.saturating_sub(base).min(PAGE) as usize;
            &f.data()[from..to]
        })
    }
}

// --- Запись ----------------------------------------------------------------------

impl Handle {
    /// Читает `at..at + len`, но не дальше конца файла.
    pub async fn read(&self, at: u64, len: u64, by: Payer<'_>) -> Result<Held, i64> {
        let size = self.stat()?.len;
        let end = at.saturating_add(len).min(size).max(at);
        let (frames, missed) = if end == at {
            (Vec::new(), 0)
        } else {
            frames(self.ino, at / PAGE, end.div_ceil(PAGE), by).await?
        };
        Ok(Held {
            at,
            end,
            frames,
            fetched: missed * PAGE,
        })
    }

    /// Пишет `data` с места `at`; возвращает, сколько записано. На диск данные
    /// уходят фиксацией, часть внутри одной группы страниц ([`GROUP`]) — одной.
    pub async fn write(&self, at: u64, data: &[u8], by: Payer<'_>) -> Result<usize, i64> {
        let mut done = 0;
        while done < data.len() {
            let pos = at.checked_add(done as u64).ok_or(EFBIG)?;
            let room = GROUP * PAGE - pos % (GROUP * PAGE);
            let n = (room as usize).min(data.len() - done);
            admit(self.ino).await?;
            match self.put(pos, &data[done..done + n], by).await {
                Ok(()) => done += n,
                Err(e) if done == 0 => return Err(e),
                Err(_) => break,
            }
        }
        Ok(done)
    }

    /// Пишет часть одной группы страниц.
    async fn put(&self, pos: u64, data: &[u8], by: Payer<'_>) -> Result<(), i64> {
        let mut waits = 0;
        loop {
            match with(|s| s.put(self.ino, pos, data))?? {
                Put::Done => return Ok(()),
                Put::Absent(page) => {
                    frames(self.ino, page, page + 1, by).await?;
                    continue;
                }
                Put::Full => {}
                Put::Memory => {
                    waits += 1;
                    if frame().is_ok() && waits < 8 {
                        continue;
                    }
                    if waits > 8 {
                        return Err(ENOMEM);
                    }
                }
                // Место вернут фиксация и удалённые файлы.
                Put::Space => {
                    if archive::release(true).await {
                        continue;
                    }
                    waits += 1;
                    if waits > 3 && with(|s| s.reap.is_empty())? {
                        if snapshots::yielded().await {
                            waits = 0;
                            continue;
                        }
                        return Err(ENOSPC);
                    }
                    commit(Scope::Space).await?;
                    continue;
                }
            }
            commit(Scope::All).await?;
        }
    }
}

enum Put {
    Done,
    /// Этой страницы нет в памяти, а пишется её часть.
    Absent(u64),
    /// Слишком много изменённых страниц: ждать фиксацию.
    Full,
    Space,
    Memory,
}

impl State {
    /// Предел изменённых страниц.
    fn dirty_max(&self) -> u64 {
        (self.limit as u64 / 4).min(2 * BATCH as u64)
    }

    fn put(&mut self, ino: u64, pos: u64, data: &[u8]) -> Result<Put, i64> {
        let end = pos + data.len() as u64;
        self.fits(ino, end)?;
        let list = pos / PAGE..end.div_ceil(PAGE);
        let i = self.inodes.get(&ino).ok_or(EIO)?;
        let counted = |p: u32| i.dirty.contains(&p) || i.queue.contains(&p);
        let new: Vec<u32> = list
            .clone()
            .map(|p| p as u32)
            .filter(|&p| !counted(p))
            .collect();
        let more = new.len() as u64;
        if more > 0 {
            if self.dirty + more > self.dirty_max() {
                return Ok(Put::Full);
            }
            let grows = pages(end) > pages(i.len);
            if self.dirty + more + self.reserve() > self.free
                || grows && !i.dead() && !self.spacious(&i.area, more)
            {
                return Ok(Put::Space);
            }
        }
        // Сначала кадры всем страницам: отказ ничего не меняет.
        let edge = i.edge().min(i.len);
        let unborn = i.id.is_none();
        for p in list.clone() {
            let key = (ino, p as u32);
            let start = p * PAGE;
            let whole = pos <= start && start + PAGE <= end;
            match self.map.get_mut(&key) {
                Some(Slot::Ready(p)) => {
                    if writable(p).is_err() {
                        return Ok(Put::Memory);
                    }
                }
                // Прежнего содержимого нет или оно не нужно; его читатели
                // спросят снова.
                _ if unborn || start >= edge || whole => {}
                _ => return Ok(Put::Absent(p)),
            }
        }
        let mut fresh = Vec::new();
        for p in list {
            let key = (ino, p as u32);
            if !matches!(self.map.get(&key), Some(Slot::Ready(_))) {
                let Some(mut own) = Frame::for_user() else {
                    return Ok(Put::Memory);
                };
                if pos > p * PAGE || end < (p + 1) * PAGE {
                    own.bytes().fill(0);
                }
                fresh.push((key, own));
            }
        }
        for (key, own) in fresh {
            self.keep(key, Arc::new(own), true);
        }
        for p in (pos / PAGE) as u32..end.div_ceil(PAGE) as u32 {
            if let Some(Slot::Ready(page)) = self.map.get_mut(&(ino, p)) {
                copy_in(p, writable(page)?.bytes(), pos, data);
                (page.dirty, page.used) = (true, true);
            }
        }
        let keep = crate::memory::cache_keep(&mut self.ring, self.limit, PAGE_COST);
        self.evict(keep);
        let i = self.inodes.get_mut(&ino).ok_or(EIO)?;
        i.mtime = crate::fs::now_ns();
        // Соседи по группе уже ждут фиксации — и новые с ними.
        let group = (pos / PAGE / GROUP * GROUP) as u32;
        let joins = i.queue.range(group..group + GROUP as u32).next().is_some();
        if joins {
            i.queue.extend(new);
        } else {
            i.dirty.extend(new);
        }
        self.dirty += more;
        if let Some(u) = self.areas.get_mut(&i.area) {
            u.fresh += more;
        }
        if end > i.len {
            self.count(ino, end)?;
        }
        Ok(Put::Done)
    }
}

/// Кладёт в страницу `page` её часть записи `data` с места `pos`.
fn copy_in(page: u32, to: &mut [u8; BLOCK], pos: u64, data: &[u8]) {
    let start = u64::from(page) * PAGE;
    let from = pos.max(start);
    let end = (pos + data.len() as u64).min(start + PAGE);
    to[(from - start) as usize..(end - start) as usize]
        .copy_from_slice(&data[(from - pos) as usize..(end - pos) as usize]);
}

// --- Фиксация --------------------------------------------------------------------

/// Что зафиксировать.
#[derive(Clone, Copy)]
pub enum Scope {
    /// Изменения имён.
    Names,
    /// Файл и все изменения имён.
    File(u64),
    All,
    /// Всё, и вернуть место удалённого и переписанного.
    Space,
}

/// Итог одной фиксации. Общего номера, как у тома (`volume.rs`), мало:
/// фиксации берут разное, и удачная запись имён ничего не говорит о файле,
/// который не записала предыдущая.
struct Outcome(IrqMutex<Option<Result<(), i64>>>);

impl Outcome {
    const fn new() -> Self {
        Self(IrqMutex::new("db commit", None))
    }
}

/// Учёт фиксаций.
struct Ctl {
    /// Итог следующей фиксации: его ждут те, кто просит сейчас. `None` — не
    /// просил никто.
    next: Option<Arc<Outcome>>,
    all: bool,
    space: bool,
    files: BTreeSet<u64>,
    waiters: Vec<Waker>,
    committer: Option<Waker>,
}

static CTL: IrqMutex<Ctl> = IrqMutex::new(
    "db commits",
    Ctl {
        next: None,
        all: false,
        space: false,
        files: BTreeSet::new(),
        waiters: Vec::new(),
        committer: None,
    },
);

/// Ждёт фиксации всего, что изменено в `scope` до вызова.
pub async fn commit(scope: Scope) -> Result<(), i64> {
    if !mounted() {
        return Err(EIO);
    }
    let (outcome, waker) = {
        let mut c = CTL.lock();
        match scope {
            Scope::Names => {}
            Scope::All => c.all = true,
            Scope::Space => (c.all, c.space) = (true, true),
            Scope::File(ino) => {
                c.files.insert(ino);
            }
        }
        let outcome = c.next.get_or_insert_with(|| Arc::new(Outcome::new())).clone();
        (outcome, c.committer.take())
    };
    if let Some(w) = waker {
        w.wake();
    }
    poll_fn(|cx| {
        let mut c = CTL.lock();
        if let Some(r) = *outcome.0.lock() {
            return Poll::Ready(r);
        }
        if !c.waiters.iter().any(|w| w.will_wake(cx.waker())) {
            c.waiters.push(cx.waker().clone());
        }
        Poll::Pending
    })
    .await
}

async fn committer() {
    let mut owed = Owed::new();
    let (mut reaping, mut dropping) = (false, false);
    loop {
        let wanted = poll_fn(|cx| {
            let mut c = CTL.lock();
            if c.next.is_some() {
                return Poll::Ready(());
            }
            c.committer = Some(cx.waker().clone());
            Poll::Pending
        });
        // Место удалённых файлов возвращается сразу.
        let pause = if reaping || dropping { 1 } else { PERIOD_MS };
        let asked = matches!(
            embassy_futures::select::select(wanted, crate::timer::sleep_ms(pause)).await,
            embassy_futures::select::Either::First(())
        );
        let idle = !asked && !reaping && !dropping;
        let (outcome, all, space, files) = {
            let mut c = CTL.lock();
            let all = core::mem::take(&mut c.all) || idle;
            let space = core::mem::take(&mut c.space) || idle;
            (c.next.take(), all, space, core::mem::take(&mut c.files))
        };
        dropping = snapshots::work(&mut owed).await;
        let start = crate::time::uptime_us();
        let mut result = write_changes(all, &files, &mut owed).await;
        if space
            && result.is_ok()
            && let Err(e) = reclaim(&mut owed).await
        {
            result = Err(e);
        }
        match &result {
            Err(e) => {
                metrics::DB_COMMIT_ERRORS.inc();
                log!("db", "commit failed: {e:?}");
            }
            Ok(Done::Nothing) => {}
            Ok(_) => {
                metrics::DB_COMMITS.inc();
                metrics::DB_COMMIT_US.add(crate::time::uptime_us() - start);
            }
        }
        reaping = matches!(result, Ok(Done::Reaping));
        let _ = with(|s| {
            if crate::memory::is_tight() {
                s.evict(s.limit / 8);
            }
            s.publish();
        });
        let waiters = {
            let mut c = CTL.lock();
            if let Some(outcome) = outcome {
                *outcome.0.lock() = Some(result.map(|_| ()).map_err(errno));
            }
            core::mem::take(&mut c.waiters)
        };
        for w in waiters {
            w.wake();
        }
    }
}

/// Файл в снимке фиксации.
struct Part {
    ino: u64,
    cut: Option<u64>,
    /// Длина, которую получит хранилище.
    len: u64,
    mtime: i64,
    pages: Vec<(u32, Arc<Frame>)>,
}

impl State {
    /// Всё изменённое в этих файлах ждёт начатой фиксации; `false` — нечего.
    fn enqueue(&mut self, all: bool, files: &BTreeSet<u64>) -> bool {
        let mut any = !self.changes.is_empty() || !self.reap.is_empty();
        for ino in self.chosen(all, files) {
            if let Some(i) = self.inodes.get_mut(&ino)
                && i.changed()
                && !i.dead()
            {
                i.queue.append(&mut i.dirty);
                any = true;
            }
        }
        any
    }

    /// Среди каких файлов искать изменённые. Когда фиксируется всё, — только
    /// они сами: копия всех номеров с поиском каждого занимала бы ядро и у
    /// программы, которая изменила один файл из многих тысяч.
    fn chosen(&self, all: bool, files: &BTreeSet<u64>) -> Vec<u64> {
        if all {
            let changed = self.inodes.iter().filter(|(_, i)| i.changed());
            changed.map(|(ino, _)| *ino).collect()
        } else {
            files.iter().copied().collect()
        }
    }

    /// Снимок до [`BATCH`] страниц и `leaves` листьев из очереди; `true` —
    /// осталось ещё. Записей, которые придут позже, снимок не видит.
    fn snapshot(&mut self, all: bool, files: &BTreeSet<u64>, leaves: usize) -> (Vec<Part>, bool) {
        let mut parts = Vec::new();
        let mut quota = groups::Quota::new(BATCH, leaves, self.leaf, GROUP as u32);
        for ino in self.chosen(all, files) {
            let Some(i) = self.inodes.get_mut(&ino).filter(|i| !i.dead()) else {
                continue;
            };
            if i.queue.is_empty() && !i.resized && i.cut.is_none() {
                continue;
            }
            if quota.is_spent() {
                return (parts, true);
            }
            let mut taken: Vec<(u32, Arc<Frame>)> = Vec::new();
            quota.next_file();
            while let Some(&p) = i.queue.first() {
                if !quota.take(p) {
                    break;
                }
                i.queue.pop_first();
                match self.map.get_mut(&(ino, p)) {
                    Some(Slot::Ready(page)) => {
                        page.dirty = false;
                        i.flight.insert(p);
                        taken.push((p, page.frame.clone()));
                    }
                    _ => self.dirty = self.dirty.saturating_sub(1),
                }
            }
            let mut len = i.len;
            if i.queue.is_empty() {
                i.resized = false;
            } else {
                // Длина не обгоняет данные: после сбоя в файле не должно быть
                // нулей на месте ещё не записанного.
                len = len.min(taken.last().map_or(0, |(p, _)| (u64::from(*p) + 1) * PAGE));
            }
            // Усечение без записи тоже читает узлы.
            if taken.is_empty() {
                quota.resize();
            }
            i.cutting = i.cut.take();
            parts.push(Part {
                ino,
                cut: i.cutting,
                len,
                mtime: i.mtime,
                pages: taken,
            });
            if !i.queue.is_empty() {
                return (parts, true);
            }
        }
        (parts, false)
    }

    /// Фиксация не дошла до этих страниц: они снова в очереди.
    fn requeue(&mut self, parts: Vec<Part>) {
        for part in parts {
            let Some(i) = self.inodes.get_mut(&part.ino) else {
                self.dirty = self.dirty.saturating_sub(part.pages.len() as u64);
                continue;
            };
            i.resized = true;
            if let Some(c) = part.cut {
                i.cut = Some(i.cut.map_or(c, |x| x.min(c)));
                i.cutting = None;
            }
            for (p, _) in part.pages {
                i.flight.remove(&p);
                // Судить по кадру нельзя: усечение и запись, которой не
                // хватило памяти, меняют его и у страницы, которую никто не
                // отметил изменённой, — и она терялась.
                let again = i.dirty.contains(&p) || i.queue.contains(&p);
                match self.map.get_mut(&(part.ino, p)) {
                    Some(Slot::Ready(page)) if !again => {
                        page.dirty = true;
                        i.queue.insert(p);
                    }
                    // Её уже записали заново или отрезали.
                    _ => self.dirty = self.dirty.saturating_sub(1),
                }
            }
        }
    }
}

enum Done {
    Nothing,
    All,
    /// Осталось место удалённых файлов.
    Reaping,
}

/// Подмена областей сорвалась на середине (`archive`): состояние в памяти
/// больше не фиксируется, машина перезагружается с тем, что на диске.
static ABANDONED: AtomicBool = AtomicBool::new(false);
/// Суперблок отправлен, а диск о нём не ответил: какое состояние найдёт
/// следующая загрузка, неизвестно. Снимает удачная фиксация.
static UNSURE: AtomicBool = AtomicBool::new(false);
/// Идёт подмена областей: её имена — одной фиксацией или никак. Сбой между
/// двумя оставил бы на диске ни прежних файлов, ни загруженных.
static WHOLE: AtomicBool = AtomicBool::new(false);

fn abandoned() -> Result<(), Error> {
    match ABANDONED.load(Ordering::Acquire) {
        true => Err(Error::Invalid("the import was not completed")),
        false => Ok(()),
    }
}

/// Одна фиксация того, что просили (по частям, если изменений много).
async fn write_changes(all: bool, files: &BTreeSet<u64>, owed: &mut Owed) -> Result<Done, Error> {
    abandoned()?;
    seal().await?;
    let any = state(|s| s.enqueue(all, files))?;
    let pin = all && archive::wanted();
    if !any && !pin && owed.is_empty() && !on_store(|s| s.dirty()).await? {
        if all {
            // Писать нечего — и ждать этого нечего: запись в [`admit`] иначе
            // крутилась бы на неверном счёте вечно.
            state(|s| s.areas.values_mut().for_each(|u| u.fresh = 0))?;
        }
        return Ok(Done::Nothing);
    }
    // Осталось после ошибки: усечённую страницу до записи не прочесть.
    if owed.unwritten() {
        write_out(owed).await?;
    }
    let half = LEAVES.load(Ordering::Relaxed) / 2;
    // Изменений имён за раз: все, а на почти полном диске — сколько поместится.
    let mut portion = usize::MAX;
    loop {
        let mut spent = pace::Spent::new(crate::time::uptime_us());
        let (changes, names, acts, (mut parts, more), shares) = state(|s| {
            // Подмена могла сорваться, пока шла прошлая часть.
            abandoned()?;
            if WHOLE.load(Ordering::Acquire) {
                portion = usize::MAX;
            }
            let changes = core::mem::take(&mut s.changes);
            let names = changes.len().min(portion);
            // Данные — после всех имён: файлу сначала нужна его запись.
            let (parts, more) = match names == changes.len() {
                true => s.snapshot(all, files, half),
                false => (Vec::new(), true),
            };
            let shares = s.shares(&parts);
            for (area, u) in &mut s.areas {
                // Полная фиксация начинает счёт заново.
                u.fresh = match shares.get(area) {
                    _ if all && !more => 0,
                    taken => u.fresh.saturating_sub(taken.copied().unwrap_or(0)),
                };
            }
            let acts = changes.acts(names);
            Ok((changes, names, acts, (parts, more), shares))
        })??;
        let enough = ensure(acts, &parts, owed, &mut spent).await;
        let r = match enough {
            Ok(()) => apply(changes, names, &mut parts, owed).await,
            Err(e) => {
                state(|s| s.changes.put_back(changes))?;
                Err(e)
            }
        };
        if r.is_err() {
            state(|s| s.requeue(parts))?;
        }
        // Иначе очередь, на которую места нет, не дала бы пройти ни одной
        // фиксации: и удаления, которые его вернут, ждут в ней же.
        let whole = WHOLE.load(Ordering::Acquire);
        if matches!(enough, Err(Error::NoSpace)) && names > 1 && !whole {
            portion = names / 2;
            crate::user::yield_now().await;
            continue;
        }
        r?;
        // Очистка места удалённых файлов — не за счёт тех, чьи данные пишутся.
        let begun = crate::time::uptime_us();
        let reaping = reap().await?;
        spent.for_others(begun, crate::time::uptime_us());
        write_plan(half, pin && !more, owed).await?;
        if !shares.is_empty() {
            state(|s| s.account(&shares, spent.own(crate::time::uptime_us())))?;
        }
        match (more, reaping) {
            (true, _) => {}
            (false, true) => return Ok(Done::Reaping),
            (false, false) => return Ok(Done::All),
        }
    }
}

/// Хватает ли хранилищу места на весь снимок; если нет — возвращает место
/// удалённого, затем то, что держит выгрузка: программы важнее. Половина
/// снимка в хранилище попасть не должна: фиксация, которая вернёт место,
/// записала бы и её. Возврат места удалённых файлов — не за счёт пишущих
/// (`spent`), а своего переписанного — за их.
async fn ensure(
    acts: usize,
    parts: &[Part],
    owed: &mut Owed,
    spent: &mut pace::Spent,
) -> Result<(), Error> {
    let leaf = state(|s| s.leaf)?;
    let mut count = 0;
    let mut sizes = Vec::new();
    for part in parts {
        count += part.pages.len() as u64;
        let (mut last, mut leaves) = (None, 0);
        for (p, _) in &part.pages {
            let at = Some(u64::from(*p) / leaf);
            leaves += u64::from(at != last);
            last = at;
        }
        let id = state(|s| s.inodes.get(&part.ino).and_then(|i| i.id))?;
        sizes.push((id, part.len, leaves));
    }
    let files = parts.len() as u64;
    let enough = || {
        on_store(|s| {
            let nodes = sizes.iter().map(|&(id, len, n)| s.fold_cost(id, len, n));
            s.fits(count, nodes.sum(), files, acts as u64)
        })
    };
    if enough().await? {
        return Ok(());
    }
    let begun = crate::time::uptime_us();
    let deleted = on_store(|s| s.deleted() > 0).await?;
    reclaim(owed).await?;
    if deleted {
        spent.for_others(begun, crate::time::uptime_us());
    }
    if enough().await? {
        return Ok(());
    }
    // Место, которое держали выгрузка и снимки, — тоже не за счёт пишущих.
    let begun = crate::time::uptime_us();
    let freed = async {
        if archive::release(true).await {
            reclaim(owed).await?;
            if enough().await? {
                return Ok(());
            }
            // Освобождённое последней фиксацией отдаст следующая.
            write_plan(0, false, owed).await?;
            if enough().await? {
                return Ok(());
            }
        }
        if snapshots::give(owed).await? {
            reclaim(owed).await?;
            write_plan(0, false, owed).await?;
            if enough().await? {
                return Ok(());
            }
        }
        Err(Error::NoSpace)
    }
    .await;
    spent.for_others(begun, crate::time::uptime_us());
    freed
}

/// Возвращает место удалённого и переписанного: контрольные точки, пока есть
/// что разбирать, и ещё одна фиксация — освобождённое ждёт её.
async fn reclaim(owed: &mut Owed) -> Result<(), Error> {
    if !on_store(|s| s.waste()).await? {
        return Ok(());
    }
    while on_store(|s| s.waste()).await? {
        write_plan(0, false, owed).await?;
        crate::user::yield_now().await;
    }
    write_plan(usize::MAX, false, owed).await
}

/// Переносит снимок в хранилище: первые `names` изменений имён, длины,
/// страницы. Перенесённое из `parts` убирается, прочие имена — снова в очереди.
async fn apply(
    mut changes: Changes,
    names: usize,
    parts: &mut Vec<Part>,
    owed: &mut Owed,
) -> Result<(), Error> {
    let mut result = Ok(());
    for _ in 0..names {
        let Some(c) = changes.first() else {
            break;
        };
        result = change_names(c).await;
        if result.is_err() {
            break;
        }
        changes.drop_first();
    }
    if !changes.is_empty() {
        state(|s| s.changes.put_back(changes))?;
    }
    result?;
    while let Some(part) = parts.first_mut() {
        let ino = part.ino;
        let id = state(|s| s.inodes.get(&ino).and_then(|i| i.id))?;
        let id = id.ok_or(Error::Invalid("file without a record"))?;
        if let Some(cut) = part.cut {
            attempt_owing(owed, |s, gate| match s.row(id)?.len > cut {
                true => s.set_len(gate, id, cut),
                false => Ok(()),
            })
            .await?;
        }
        // Хранилище знает об усечении: спрашивать его снова можно.
        part.cut = None;
        state(|s| {
            if let Some(i) = s.inodes.get_mut(&ino) {
                i.cutting = None;
            }
        })?;
        while !part.pages.is_empty() {
            let n = groups::portion(&part.pages, STEP, GROUP as u32);
            // Длина не обгоняет данные, даже если дальше — ошибка.
            let end = (u64::from(part.pages[n - 1].0) + 1) * PAGE;
            stage(id, end.min(part.len), &part.pages[..n], owed).await?;
            let staged: Vec<u32> = part.pages.drain(..n).map(|(p, _)| p).collect();
            state(|s| {
                if let Some(i) = s.inodes.get_mut(&ino) {
                    staged.iter().for_each(|p| _ = i.flight.remove(p));
                }
                s.dirty = s.dirty.saturating_sub(n as u64);
                s.free = s.free.saturating_sub(n as u64);
            })?;
            if owed.pages.len() >= 2 * STEP {
                write_out(owed).await?;
            }
            crate::user::yield_now().await;
        }
        extend(id, part.len).await?;
        let mtime = part.mtime;
        on_store(|s| {
            let mode = s.row(id)?.mode;
            s.set_meta(id, mode, mtime, mtime)
        })
        .await??;
        parts.remove(0);
    }
    Ok(())
}

/// Файл в хранилище — не короче `len`.
async fn extend(id: u32, len: u64) -> Result<(), Error> {
    attempt(|s, gate| match s.row(id)?.len < len {
        true => s.set_len(gate, id, len),
        false => Ok(()),
    })
    .await
}

async fn change_names(c: &Change) -> Result<(), Error> {
    match c {
        Change::Create(ino, path) => {
            let mtime = state(|s| s.inodes.get(ino).map_or(0, |i| i.mtime))?;
            let id = on_store(|s| {
                let (dir, name) = place(s, path)?;
                let id = s.create(dir, name, Kind::File, 0o644)?;
                s.set_meta(id, 0o644, mtime, mtime)?;
                Ok(id)
            })
            .await??;
            state(|s| {
                if let Some(i) = s.inodes.get_mut(ino) {
                    i.id = Some(id);
                }
            })
        }
        Change::Mkdir(path) => {
            on_store(|s| {
                let (dir, name) = place(s, path)?;
                s.create(dir, name, Kind::Dir, 0o755).map(|_| ())
            })
            .await?
        }
        Change::Rename(from, to) => {
            on_store(|s| {
                let (dir, name) = place(s, from)?;
                let (to, new) = place(s, to)?;
                s.rename(dir, name, to, new)
            })
            .await?
        }
        Change::Replace(from, to, old) => {
            on_store(|s| {
                let from = place(s, from)?;
                let to = place(s, to)?;
                let Some(ino) = old else {
                    return s.rename(from.0, from.1, to.0, to.1);
                };
                let hidden = gone_path(*ino);
                let aside = place(s, &hidden)?;
                s.displace(from, to, aside)
            })
            .await?
        }
        Change::Rmdir(path) => {
            on_store(|s| {
                let (dir, name) = place(s, path)?;
                s.remove(dir, name)
            })
            .await?
        }
    }
}

/// Отводит страницам новые блоки, файлу — длину не меньше `len`; сами записи —
/// в `owed`. Диск не нужен: прежние блоки освободит контрольная точка. Отказ
/// ничего не меняет: сделанное наполовину записала бы фиксация другого файла.
async fn stage(
    id: u32,
    len: u64,
    pages: &[(u32, Arc<Frame>)],
    owed: &mut Owed,
) -> Result<(), Error> {
    let mut copies = Vec::with_capacity(pages.len());
    for (p, f) in pages {
        copies.push((*p, Outgoing::new(f)?));
    }
    on_store(|s| {
        let placed = s.stage_all(id, len, &mut copies)?;
        // `None` — страница из нулей: писать нечего.
        let writes = placed.into_iter().zip(copies);
        owed.pages.extend(writes.filter_map(|(b, (_, c))| Some((b?, c))));
        Ok(())
    })
    .await?
}

/// Пишет всё, что ждёт.
async fn write_out(owed: &mut Owed) -> Result<(), Error> {
    let r = write_owed(owed).await;
    owed.written(r)
}

async fn write_owed(owed: &mut Owed) -> Result<(), Error> {
    loop {
        io(Op::Write, &mut owed.blocks).await?;
        owed.blocks_sent();
        io(Op::Write, &mut owed.pages).await?;
        metrics::DB_WRITES.add(owed.pages.len() as u64);
        owed.pages_sent(|o| o.cached);
        if !owed.again(2 * STEP, Outgoing::new)? {
            return Ok(());
        }
    }
}

/// Убирает из хранилища удалённые и закрытые файлы: место вернёт контрольная
/// точка. `true` — остались те, чьё имя ещё не перенесено.
async fn reap() -> Result<bool, Error> {
    for _ in 0..state(|s| s.reap.len())? {
        let Some(ino) = state(|s| s.reap.front().copied())? else {
            break;
        };
        while state(|s| s.drop_some(ino, 1024))? {
            crate::user::yield_now().await;
        }
        // Создание или снятие имени ещё в очереди: прежнее имя на диске должно
        // исчезнуть вместе с содержимым, а не раньше него.
        let removed = on_store(|s| {
            let path = gone_path(ino);
            let (dir, name) = place(s, &path)?;
            match s.remove(dir, name) {
                Err(Error::NotFound) => Ok(false),
                r => r.map(|()| true),
            }
        })
        .await??;
        state(|s| {
            s.reap.pop_front();
            if removed {
                s.inodes.remove(&ino);
            } else {
                s.reap.push_back(ino);
            }
        })?;
    }
    state(|s| !s.reap.is_empty())
}

/// Составляет план фиксации хранилища и пишет его; `pin` — контрольной точкой,
/// которую прочтёт выгрузка.
async fn write_plan(half: usize, pin: bool, owed: &mut Owed) -> Result<(), Error> {
    seal().await?;
    let checkpoint = on_store(|s| pin || s.leaves() + s.changed_files() >= half || s.due()).await?;
    if checkpoint {
        fetch(Need::Checkpoint).await?;
        metrics::DB_CHECKPOINTS.inc();
    }
    let plan = attempt(|s, gate| s.prepare::<_, Box<Block>>(gate, checkpoint)).await?;
    let mut writes = plan.writes;
    let data = async {
        // Порядок между ними не важен: до суперблока их никто не прочтёт.
        let both = embassy_futures::join::join(write_out(owed), io(Op::Write, &mut writes));
        let (pages, plan) = both.await;
        let done = match pages.and(plan) {
            Ok(()) => flush().await,
            e => e,
        };
        owed.flushed(done.is_ok());
        done
    };
    if let Err(e) = data.await {
        on_store(|s| s.abort(plan.next)).await?;
        return Err(e);
    }
    let copy = plan.superblock.clone();
    let [first, second] = plan.supers;
    *UNSEALED.lock() = Some(Unsealed {
        next: plan.next,
        head: [(first, plan.superblock), (second, copy)],
        pin,
    });
    seal().await
}

/// Фиксация, у которой на носителе всё, кроме, может быть, суперблока. До
/// удачного повтора хранилище не меняется: новый план удерживал бы блоки
/// этого, и на почти полном диске место кончилось бы раньше отказов.
struct Unsealed {
    next: Pending,
    head: [(u64, Box<Block>); 2],
    pin: bool,
}

/// Берёт её только [`committer`].
static UNSEALED: IrqMutex<Option<Unsealed>> = IrqMutex::new("db superblock", None);

/// Пишет суперблок последнего плана, если он ещё не на диске; хранилище
/// принимает план.
async fn seal() -> Result<(), Error> {
    let Some(mut u) = UNSEALED.lock().take() else {
        return Ok(());
    };
    let written = async {
        io(Op::Write, &mut u.head).await?;
        flush().await
    };
    let done = written.await;
    UNSURE.store(done.is_err(), Ordering::Release);
    if done.is_err() {
        // Выгрузка получит ошибку: отпустить закреплённое было бы некому.
        u.pin = false;
        *UNSEALED.lock() = Some(u);
        let free = on_store(|s| s.free()).await?;
        state(|s| s.free = free)?;
        return done;
    }
    let (free, generation, snapshots) = on_store(|s| {
        s.apply(u.next);
        if u.pin {
            archive::pin(s);
        }
        (s.free(), s.generation(), snapshots_of(s))
    })
    .await?;
    state(|s| (s.free, s.generation, s.snapshots) = (free, generation, snapshots))
}
