//! Фиксация тома: снимок изменений — сразу и целиком, копирование страниц и
//! запись на диск — пока ядро обслуживает сеть и программы.

use super::names::{self, Capture};
use super::open::Open;
use super::slices::Slices;
use super::{GENERATION, KERNEL_FILES, Loaded, MOUNT, State, mib};
use crate::blk::Frame;
use crate::fs::MemFile;
use crate::storage::Gate;
use crate::sync::{AsyncGuard, AsyncLock, IrqMutex};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use wsos_store::{BLOCK, Block, BlockBuf, Error, Need, NewBuf, Pending, Plan, Store};

/// Блок для диска: страница файла, цель ссылки или узел дерева.
pub(super) struct Buf(pub(super) Frame);

impl BlockBuf for Buf {
    fn bytes(&mut self) -> &mut Block {
        self.0.bytes()
    }
}

/// Узлы контрольной точки — в кадрах: их бывает десятки тысяч (по одному на
/// мелкий файл), и куча ядра столько не вмещает.
impl NewBuf for Buf {
    fn zeroed() -> Option<Self> {
        let mut page = Frame::new()?;
        page.bytes().fill(0);
        Some(Self(page))
    }
}

pub(super) type Writes = Vec<(u64, Buf)>;

/// Фиксация, у которой на носителе всё, кроме, может быть, суперблока. Новый
/// план вместо повтора удерживал бы блоки этого: на диске может оказаться любой
/// из них, и на почти полном томе место кончилось бы раньше отказов.
pub(super) struct Unsealed {
    next: Pending,
    head: [(u64, Box<Block>); 2],
    /// План — из [`commit_capture`] с таким `kernel_only`: с суперблоком
    /// хранилище снова без половины изменений.
    capture: Option<bool>,
}

/// Столько скопированных страниц пишется на диск, не дожидаясь остальных:
/// снимок 400 МиБ не занимает ещё столько же памяти.
pub(super) const BATCH: usize = 2048;
/// Узлов в одном чтении.
const NODES: usize = 128;
/// Кучи на страницу фиксации: место в журнале страниц и списки блоков.
const PAGE_HEAP: u64 = 160;
/// То же на узел над страницами: запись о файле и списки плана. Измерено:
/// `store/tests/weight.rs`; заниженное — паника посреди фиксации.
const LEAF_HEAP: u64 = 896;
/// На удалённое имя: его дерево ждёт разбора в трёх списках.
const GONE_HEAP: u64 = 256;
/// Столько частей удалённого записывает одна фиксация на полном томе.
const PARTS: usize = 32;

/// Подмена файлов программ целиком ([`publish`]), ещё не дошедшая до диска.
static SWAP: AtomicU8 = AtomicU8::new(0);
/// Прежние файлы ещё в памяти: не вышло — их вернёт [`withdraw`].
const SWAP_WHOLE: u8 = 3;
/// Прежних в памяти нет: попытка одна.
const SWAP_TRIED_ONCE: u8 = 1;
/// До перезагрузки записываются только служебные файлы ядра: файлы программ в
/// памяти — не те, что на диске.
const SWAP_ABANDONED: u8 = 2;

/// Идёт фиксация — или подмена файлов: фиксация видит её всю или не видит.
static TURN: AsyncLock = AsyncLock::new("volume commit turn");

/// Служебный файл подмены: имя, новый и прежний.
type Changed = (String, Arc<MemFile>, Option<Arc<MemFile>>);

/// Служебные файлы, подменённые вместе с файлами программ: не вышла фиксация —
/// вернутся прежние.
static UNDO: IrqMutex<Vec<Changed>> = IrqMutex::new("volume swap", Vec::new());

/// Право подменить файлы: начатая фиксация закончена, следующая ждёт.
pub(super) async fn hold() -> AsyncGuard<'static> {
    TURN.lock().await
}

/// Файлы программ подменены целиком, а с ними — служебные файлы `system`. До
/// диска это дойдёт одной фиксацией или не дойдёт вовсе: без отдельной записи
/// удалений и служебных файлов. `last` — прежних в памяти нет: не удастся
/// первая фиксация — на диске до перезагрузки остаются прежние, и дальше
/// записываются только служебные файлы ядра. Вызывать, когда программы
/// остановлены, под тем же [`hold`], что и подмена дерева, без ожиданий между
/// ними.
pub(super) fn publish(_turn: &AsyncGuard<'_>, system: Vec<(String, Arc<MemFile>)>, last: bool) {
    let mut files = KERNEL_FILES.lock();
    let changed = system.into_iter().map(|(name, new)| {
        let old = match files.iter_mut().find(|(n, _)| *n == name) {
            Some((_, m)) => Some(core::mem::replace(m, new.clone())),
            None => {
                files.push((name.clone(), new.clone()));
                None
            }
        };
        (name, new, old)
    });
    let changed: Vec<Changed> = changed.collect();
    drop(files);
    *UNDO.lock() = changed;
    SWAP.store(if last { SWAP_TRIED_ONCE } else { SWAP_WHOLE }, Ordering::Release);
}

/// Возвращает прежние служебные файлы: те, что с подмены никто не переписал.
fn undo() {
    let changed = core::mem::take(&mut *UNDO.lock());
    let mut files = KERNEL_FILES.lock();
    for (name, new, old) in changed {
        let Some(i) = files.iter().position(|(n, m)| *n == name && Arc::ptr_eq(m, &new)) else {
            continue;
        };
        match old {
            Some(old) => files[i].1 = old,
            None => {
                files.remove(i);
            }
        }
    }
}

/// Подмена с прежними файлами в памяти отменяется; дерево сразу за этим
/// возвращает вызывающий, под тем же [`hold`]. `false` — поздно: она уже на
/// диске.
pub(super) fn withdraw(_turn: &AsyncGuard<'_>) -> bool {
    if SWAP.load(Ordering::Acquire) != SWAP_WHOLE {
        return false;
    }
    undo();
    SWAP.store(0, Ordering::Release);
    true
}

/// Одна фиксация; `Ok(false)` — изменений не было.
pub(super) async fn commit(st: &mut State) -> Result<bool, Error> {
    let _turn = TURN.lock().await;
    if !swapping() {
        save_open(st).await?;
    }
    if SWAP.load(Ordering::Acquire) == SWAP_ABANDONED {
        return match st.torn {
            true => {
                STUCK.store(true, Ordering::Release);
                Err(Error::Io)
            }
            false => match finish(st).await {
                Ok(()) => commit_as(st, true).await,
                Err(e) => Err(e),
            },
        };
    }
    let r = match finish(st).await {
        Ok(()) => commit_or_reclaim(st).await,
        Err(e) => Err(e),
    };
    match (SWAP.load(Ordering::Acquire), &r) {
        (SWAP_TRIED_ONCE | SWAP_WHOLE, Ok(_)) => {
            UNDO.lock().clear();
            SWAP.store(0, Ordering::Release);
        }
        (SWAP_TRIED_ONCE, Err(_)) => {
            undo();
            SWAP.store(SWAP_ABANDONED, Ordering::Release);
        }
        _ => {}
    }
    r
}

/// Файлы программ подменены, и до диска это ещё не дошло.
fn swapping() -> bool {
    matches!(SWAP.load(Ordering::Acquire), SWAP_WHOLE | SWAP_TRIED_ONCE)
}

/// Служебные файлы шифрованного тома — в открытую область. Место и куча,
/// занятые данными программ, им не помеха.
async fn save_open(st: &mut State) -> Result<(), Error> {
    if !st.open.as_ref().is_some_and(Open::changed) {
        return Ok(());
    }
    finish(st).await?;
    if let Some(open) = &mut st.open {
        open.save(&mut st.disks, 0).await?;
        st.kernel_saved = true;
    }
    Ok(())
}

/// Файлы программ на диск больше не попадут, и память держит только дерево.
pub(super) async fn forget(st: &mut State) {
    let _turn = TURN.lock().await;
    SWAP.store(SWAP_ABANDONED, Ordering::Release);
    let system: Vec<u32> = KERNEL_FILES.lock().iter().map(|(_, m)| m.id()).collect();
    let mut kept = BTreeMap::new();
    let mut slices = Slices::new();
    while let Some((id, file)) = st.files.pop_first() {
        if system.contains(&id) {
            kept.insert(id, file);
        } else {
            file.set_id(0);
        }
        slices.step().await;
    }
    st.files = kept;
}

/// Хранилище вернули к снимку ([`Store::rewind`]): фиксирует это вместе с
/// нынешними служебными файлами ядра. Без `loaded` файлы программ в памяти —
/// прежние, и на диск они больше не попадут; с ним — уже из снимка, и том
/// работает дальше. Не вышло — на диске прежнее состояние, и до перезагрузки
/// оно не меняется.
pub(super) async fn rewound(st: &mut State, loaded: Option<Loaded>) -> Result<(), Error> {
    let turn = TURN.lock().await;
    SWAP.store(SWAP_ABANDONED, Ordering::Release);
    // Номера файлов теперь — снимка: прежние ничего не значат.
    let mut slices = Slices::new();
    while let Some((_, file)) = st.files.pop_first() {
        file.set_id(0);
        slices.step().await;
    }
    let files = loaded.map(|l| {
        publish(&turn, l.system, true);
        l.files
    });
    let r = commit_as(st, true).await;
    if r.is_err() {
        undo();
        SWAP.store(SWAP_ABANDONED, Ordering::Release);
        st.torn = true;
        STUCK.store(true, Ordering::Release);
        return r.map(|_| ());
    }
    let Some(files) = files else { return Ok(()) };
    UNDO.lock().clear();
    for (id, file) in files {
        // Не помеченный файл следующая фиксация запишет заново.
        if file.set_id(id) {
            st.files.insert(id, file);
        }
        slices.step().await;
    }
    SWAP.store(0, Ordering::Release);
    Ok(())
}

/// Суперблок отправлен, а диск о нём не ответил: какое состояние найдёт
/// следующая загрузка, неизвестно. Снимает удачная фиксация.
static UNSURE: AtomicBool = AtomicBool::new(false);

pub(super) fn unsure() -> bool {
    UNSURE.load(Ordering::Acquire)
}

pub(super) fn abandoned() -> bool {
    SWAP.load(Ordering::Acquire) == SWAP_ABANDONED
}

/// Фиксации подменённого тома отказал диск: до перезагрузки он не принимает и
/// служебные файлы.
static STUCK: AtomicBool = AtomicBool::new(false);

pub(super) fn stuck() -> bool {
    STUCK.load(Ordering::Acquire)
}

/// Удалённое программами можно убрать и без остальных их изменений. Файлы,
/// которых нет в подменённом дереве, никто не удалял.
pub(super) fn may_erase() -> bool {
    SWAP.load(Ordering::Acquire) == 0
}

async fn commit_or_reclaim(st: &mut State) -> Result<bool, Error> {
    // Записи через MAP_SHARED — в карты изменённых страниц (Х6).
    crate::user::harvest_shared().await;
    let error = match commit_as(st, false).await {
        Err(e) => e,
        ok => return ok,
    };
    // Данные программ заполнили том: служебные файлы ядра (счётчик
    // загрузок, правила, сертификаты) фиксируются отдельно, в запас,
    // с прежними данными программ (FAILURES Х3). Так же — без кучи под имена
    // программ и с путём, который том не принимает: иначе одна ошибка в
    // данных программ останавливала бы запись отзывов, секретов и журнала
    // (аудит 2026-12-16, H8).
    if !matches!(error, Error::NoSpace | Error::NoMemory | Error::Invalid(_)) || st.torn {
        return Err(error);
    }
    if error == Error::NoSpace {
        crate::metrics::VOL_FULL.inc();
    }
    // Подмена файлов — вся или никак: ни удалений, ни служебных файлов без
    // остального.
    if may_erase() {
        match commit_as(st, true).await {
            // Не хватило места и на удаления: сначала вернуть то, что
            // освободили прежние фиксации, иначе список удалений только рос бы.
            Err(Error::NoSpace) if !st.torn && reclaim(st).await? => {
                commit_as(st, true).await?;
            }
            r => {
                r?;
            }
        }
        st.kernel_saved = true;
        // Место от каждой части вмещает следующую, большую.
        for _ in 1..PARTS {
            if !st.part {
                break;
            }
            reclaim(st).await?;
            commit_as(st, true).await?;
        }
    }
    // Удалённое программами освобождает место за две контрольные точки.
    if error == Error::NoSpace && reclaim(st).await? {
        return commit_as(st, false).await;
    }
    Err(error)
}

/// Возвращает место удалённого и переписанного; `false` — нечего.
pub(super) async fn reclaim(st: &mut State) -> Result<bool, Error> {
    let before = st.store.free();
    let mut turns = 0;
    while st.store.waste() && turns < 64 {
        write(st, Vec::new(), true).await?;
        turns += 1;
    }
    // Удалённый перед этим снимок мусора не оставил, но блоки ещё держит откат.
    if st.store.retained() > 0 {
        write(st, Vec::new(), true).await?;
    }
    Ok(st.store.free() > before)
}

/// Столько блоков удалённого том возвращает, не дожидаясь своей контрольной
/// точки.
const TIDY: u64 = 1024;

/// Возвращает место удалённого между фиксациями; `idle` — том не меняется:
/// тогда и место переписанного, и то, что держал откат.
pub(super) async fn tidy(st: &mut State, idle: bool) -> Result<(), Error> {
    let s = &st.store;
    let more = match idle {
        true => s.rewritten().max(s.retained()),
        false => 0,
    };
    if st.torn || st.half || st.disks.held() || s.deleted().max(more) < TIDY {
        return Ok(());
    }
    write(st, Vec::new(), true).await
}

/// Запас тома для служебных файлов, блоков: 1 МиБ и 1/1024 тома.
fn kernel_reserve(blocks: u64) -> u64 {
    (1 << 20) / BLOCK as u64 + blocks / 1024
}

/// Фиксация; `kernel_only` — только служебные файлы ядра и удалённое, данные
/// программ остаются несохранёнными.
async fn commit_as(st: &mut State, kernel_only: bool) -> Result<bool, Error> {
    let mut capture = names::gather(st, kernel_only).await?;
    let r = commit_capture(st, &mut capture, kernel_only).await;
    capture.let_go().await;
    r
}

async fn commit_capture(
    st: &mut State,
    capture: &mut Capture,
    kernel_only: bool,
) -> Result<bool, Error> {
    if !names::differs(st, capture) && !st.store.dirty() {
        // Подменили только служебные файлы.
        if !kernel_only {
            save_open(st).await?;
        }
        capture.saved = true;
        st.half = false; // незафиксированного в хранилище нет
        return Ok(false);
    }
    if st.disks.held() {
        return Err(Error::Invalid("mirror writes are held"));
    }
    st.part = false;
    if let Err(e) = room(st, capture, kernel_only).await {
        shorten(st, capture, e).await?;
    }
    // Отсюда часть изменений уже в хранилище: без остальных их не записать.
    st.torn |= !kernel_only;
    st.half = true;
    let r = carry(st, capture, swapping()).await;
    if let Some(u) = &mut st.unsealed {
        u.capture = Some(kernel_only);
    }
    // Список изменений разошёлся с хранилищем: следующая фиксация сверит всё.
    st.lost = matches!(
        r,
        Err(Error::NotFound | Error::Exists | Error::NotEmpty | Error::Kind | Error::Invalid(_))
    );
    if st.lost {
        log!(
            "volume",
            "WARNING: names of {MOUNT} will be compared in full: {r:?}"
        );
    }
    r?;
    capture.saved = true;
    st.torn &= kernel_only;
    st.half = false;
    Ok(true)
}

/// Какой фиксации не хватило кучи: иначе в журнале одно `NoMemory`.
pub(super) fn no_heap(count: u64, what: &str, bytes: u64) {
    log!(
        "volume",
        "commit of {count} {what} needs {} MiB of the kernel heap, {} of {} MiB used, {} MiB kept in reserve",
        bytes >> 20,
        crate::metrics::HEAP_USED.get() >> 20,
        crate::memory::heap_size() >> 20,
        crate::memory::heap_headroom() >> 20
    );
}

/// Хватит ли места и кучи на изменения — до того, как хранилище тронуто.
async fn room(st: &State, c: &Capture, kernel_only: bool) -> Result<(), Error> {
    let fan = st.store.fan();
    let (mut pages, mut leaves, mut nodes) = (0, 0, 0);
    for f in &c.files {
        pages += f.file.pages_to_write();
        let before: u64 = leaves;
        let mut at = f.file.next_changed(0);
        while let Some(i) = at {
            leaves += 1;
            at = f.file.next_changed((i / fan + 1) * fan);
            if leaves % 4096 == 0 {
                crate::user::yield_now().await;
            }
        }
        let id = f.file.id();
        let id = st.holds(Some(id), &f.file).then_some(id);
        nodes += st.store.fold_cost(id, f.seen.len, leaves - before);
    }
    let files = c.files.len() as u64;
    // Удаления — по точному счёту: на полном томе они идут частями, и часть
    // должна быть большой, а убранное прежними частями не стоит ничего.
    let names = 2 * c.entries.iter().filter(|(_, want)| want.is_some()).count() as u64;
    let gone = c.entries.iter().filter(|(_, want)| want.is_none());
    let erased = st.store.erased(gone.map(|(path, _)| path.as_str()));
    let links = c.entries.iter().filter_map(|(_, want)| want.as_ref());
    let links = links.filter(|w| matches!(w.what, names::What::Link(_))).count() as u64;
    pages += links;
    // Данным программ — без запаса служебных файлов; удалениям — половина.
    let whole = kernel_reserve(st.store.capacity().0);
    let reserve = |pages| match (kernel_only, pages) {
        (true, _) => 0,
        (_, 0) => whole / 2,
        _ => whole,
    };
    let fits = |pages| {
        let pages = pages + reserve(pages);
        st.store.fits_erasing(pages, nodes, files, names, erased)
    };
    if !fits(pages) {
        // Нули и дыры места не занимают: сосчитать точно.
        pages = links;
        for f in &c.files {
            let mut from = Some(0);
            while let Some(at) = from {
                // Повтор пишет в те же блоки ([`Store::stage_again`]).
                let id = f.file.id();
                let again = |i| st.store.staged_at(id, i as u32).is_some();
                let (count, next) = f.file.count_data(at, again);
                pages += count;
                from = next;
                crate::user::yield_now().await;
            }
        }
        if !fits(pages) {
            return Err(Error::NoSpace);
        }
    }
    // Мелкая фиксация обходится запасом ядра.
    let gone = c.entries.iter().filter(|(_, want)| want.is_none()).count() as u64;
    let heap = pages * PAGE_HEAP + leaves * LEAF_HEAP + gone * GONE_HEAP;
    if heap > 1 << 20 && !crate::memory::heap_allows_many(heap) {
        no_heap(files, "files", heap);
        return Err(Error::NoMemory);
    }
    let frames = nodes.min(2 * leaves) * BLOCK as u64;
    let free = crate::memory::usage().1;
    if frames > 1 << 20 && free < frames + 2 * crate::memory::user_reserve() {
        log!(
            "volume",
            "commit of {files} files needs {} MiB of memory, {} MiB free",
            frames >> 20,
            free >> 20
        );
        return Err(Error::NoMemory);
    }
    Ok(())
}

/// Оставляет в снимке столько удалённого, сколько помещается: на полном томе
/// сотни удалений разом не записать, а без них не записались бы и служебные
/// файлы ядра.
async fn shorten(st: &mut State, c: &mut Capture, mut error: Error) -> Result<(), Error> {
    while c.erased > 0 && matches!(error, Error::NoSpace | Error::NoMemory) {
        let less = c.erased / 2;
        // С начала: каталог стоит раньше того, что в нём, и без него остаётся
        // удаляемым всё остальное.
        let from = c.entries.len() - c.erased;
        c.entries.drain(from..c.entries.len() - less);
        c.erased = less;
        match room(st, c, true).await {
            Ok(()) => {
                st.part = less > 0;
                return Ok(());
            }
            Err(e) => error = e,
        }
    }
    Err(error)
}

/// Переносит снимок в хранилище и фиксирует его.
async fn carry(st: &mut State, c: &Capture, swap: bool) -> Result<(), Error> {
    let mut writes = names::apply(st, c).await?;
    let mut slices = Slices::new();
    for f in &c.files {
        // И файлы без страниц: их бывают тысячи.
        slices.step().await;
        let id = f.file.id();
        if !st.holds(Some(id), &f.file) {
            continue; // удалён
        }
        let (len, row) = (f.seen.len, st.store.row(id)?);
        // Диск здесь не нужен: страница, на которую пришёлся новый конец,
        // всегда среди изменённых.
        let gate = &mut Gate::default();
        if len < row.len {
            st.store.set_len(gate, id, len - len % BLOCK as u64)?;
        }
        if len != row.len {
            st.store.set_len(gate, id, len)?;
        }
        let times = f.seen.times;
        // Права меняют и по дескриптору, чьё имя уже другое.
        let mode = f.file.names.mode().unwrap_or(row.mode);
        if (row.mode, row.mtime, row.ctime) != (mode, times.mtime, times.ctime) {
            st.store.set_meta(id, mode, times.mtime, times.ctime)?;
        }
        let mut from = 0;
        while let Some(i) = f.file.next_changed(from) {
            from = i + 1;
            let mut page = Frame::new().ok_or(Error::NoMemory)?;
            // `Err` — не хватило памяти сохранить то, что программа
            // переписала.
            let data = f.file.take_page(i, page.bytes());
            if !data.map_err(|()| Error::NoMemory)? {
                if f.fresh {
                    continue;
                }
                page.bytes().fill(0);
            }
            if let Some(b) = st.store.stage_again(id, i as u32, page.bytes())? {
                writes.push((b, Buf(page)));
            }
            if writes.len() >= BATCH {
                st.disks.write(&mut writes).await?;
                writes.clear();
            }
            slices.step().await;
        }
    }
    let due = st.store.leaves() + st.store.changed_files() >= st.leaves;
    write_as(st, writes, due, swap).await
}

/// Фиксация того, что уже в хранилище. `checkpoint` — влить журнал в деревья.
pub(super) async fn store(st: &mut State, checkpoint: bool) -> Result<(), Error> {
    if st.torn || st.half {
        // Часть чужих изменений без остальных: сперва полная фиксация.
        return Err(Error::Io);
    }
    if st.disks.held() {
        return Err(Error::Invalid("mirror writes are held"));
    }
    write(st, Vec::new(), checkpoint).await
}

/// Узлы деревьев, которые перепишет контрольная точка, — в кэш: иначе она
/// читала бы их по одному.
async fn nodes(st: &mut State) -> Result<(), Error> {
    // Над листом — до трёх узлов; половину кэша занимает разбор удалённого.
    let want = 8 * st.store.leaves().max(st.leaves) + 4 * st.store.changed_files();
    let extra = (want - 8 * st.leaves) * BLOCK;
    let most = match crate::memory::heap_allows(extra as u64) {
        true => want,
        false => 8 * st.leaves,
    };
    st.store.set_node_cache(most);
    let mut left = most;
    while left > 0 {
        let list = st.store.missing(&Need::Checkpoint, NODES);
        if list.is_empty() {
            break;
        }
        left = left.saturating_sub(list.len());
        let found = st.disks.fetch(&st.store, &list, false).await?;
        for (p, data) in list.into_iter().zip(found) {
            let data = data.ok_or(Error::Corrupt("tree node"))?;
            st.store.offer(p, data);
        }
    }
    Ok(())
}

/// Повторяет суперблок прошлой фиксации, если диск о нём не ответил. До этого
/// хранилище ничего менять не даёт.
pub(super) async fn finish(st: &mut State) -> Result<(), Error> {
    let Some(u) = &mut st.unsealed else {
        return Ok(());
    };
    if let Err(e) = st.disks.seal(&mut u.head).await {
        UNSURE.store(true, Ordering::Release);
        return Err(e);
    }
    let Some(u) = st.unsealed.take() else {
        return Ok(());
    };
    st.store.apply(u.next);
    if let Some(kernel_only) = u.capture {
        st.torn &= kernel_only;
        st.half = false;
    }
    UNSURE.store(false, Ordering::Release);
    st.disks.committed(st.store.generation());
    if let Some(open) = &mut st.open {
        open.committed(st.store.generation());
    }
    GENERATION.store(st.store.generation(), Ordering::Release);
    crate::metrics::VOL_USED_BLOCKS.set(st.store.capacity().1);
    crate::metrics::VOL_CACHE_BYTES.set((st.store.cached_nodes() * BLOCK) as u64);
    Ok(())
}

async fn write(st: &mut State, writes: Writes, checkpoint: bool) -> Result<(), Error> {
    write_as(st, writes, checkpoint, false).await
}

/// `swap` — этой фиксацией меняются и файлы программ, и служебные.
async fn write_as(
    st: &mut State,
    mut writes: Writes,
    checkpoint: bool,
    swap: bool,
) -> Result<(), Error> {
    finish(st).await?;
    if let Some(open) = &mut st.open {
        open.settle(&mut st.disks).await?;
        if swap && open.changed() {
            open.save(&mut st.disks, st.store.generation() + 1).await?;
        }
    }
    loop {
        let checkpoint = checkpoint || st.store.due();
        if checkpoint {
            nodes(st).await?;
        }
        // Чего не оказалось в кэше, читается по одному.
        let mut gate = Gate::default();
        let mut plan: Plan<Buf> = loop {
            let r = st.store.prepare(&mut gate, checkpoint);
            if let Some(block) = gate.want_other.take() {
                let mut item = [(block, crate::storage::empty_block())];
                let read = st.disks.read(&mut item, true).await.is_ok();
                let [(_, data)] = item;
                gate.others.insert(block, read.then_some(data));
                continue;
            }
            let Some(block) = gate.want.take() else {
                break r?;
            };
            let mut item = [(block, crate::storage::empty_block())];
            if st.disks.read(&mut item, false).await.is_err() {
                st.disks.read(&mut item, true).await?;
            }
            let [(_, data)] = item;
            gate.blocks.insert(block, data);
        };
        if checkpoint {
            st.store.set_node_cache(8 * st.leaves);
        }
        writes.append(&mut plan.writes);
        let data = match st.disks.write(&mut writes).await {
            Ok(()) => st.disks.flush().await,
            e => e,
        };
        if let Err(e) = data {
            st.store.abort(plan.next);
            return Err(e);
        }
        writes.clear();
        if st.disks.lone() {
            plan.go_alone(&st.store);
        }
        let copy = plan.superblock.clone();
        let [first, second] = plan.supers;
        // Не ответит — суперблок мог и дойти: его блоки не занимать (Х5).
        st.unsealed = Some(Unsealed {
            next: plan.next,
            head: [(first, plan.superblock), (second, copy)],
            capture: None,
        });
        finish(st).await?;
        // Половина выпала на суперблоке: отметка о ней — до ответа.
        if !st.disks.lone() || st.store.mirror().is_none_or(|m| m.alone != 0) {
            return Ok(());
        }
        st.store.set_alone(true)?;
    }
}

/// Отмечает, что половина зеркала одна, если это ещё не сказано.
pub(super) async fn settle(st: &mut State) {
    let marked = st.store.mirror().is_none_or(|m| m.alone != 0);
    if marked || !st.disks.lone() || st.disks.held() {
        return;
    }
    let r = match st.store.set_alone(true) {
        Ok(()) => store(st, false).await,
        e => e,
    };
    if let Err(e) = r {
        log!("volume", "cannot mark the only mirror member: {e:?}");
    }
}

/// Заполнение тома, о котором пора сказать, и ниже которого скажем снова, %.
const SPACE_WARN_PCT: u64 = 80;
const SPACE_REARM_PCT: u64 = 75;
static SPACE_TOLD: AtomicBool = AtomicBool::new(false);

pub(super) fn space(s: &Store) {
    let (total, used) = s.capacity();
    let pct = used * 100 / total.max(1);
    if pct >= SPACE_WARN_PCT && !SPACE_TOLD.swap(true, Ordering::Relaxed) {
        log!(
            "volume",
            "WARNING: the data volume is {pct}% full: {} of {} MiB",
            mib(used),
            mib(total)
        );
    } else if pct < SPACE_REARM_PCT {
        SPACE_TOLD.store(false, Ordering::Relaxed);
    }
}
