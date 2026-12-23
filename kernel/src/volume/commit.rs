//! Фиксация тома: снимок изменений — сразу и целиком, копирование страниц и
//! запись на диск — пока ядро обслуживает сеть и программы.

use super::names::{self, Capture};
use super::slices::Slices;
use super::{GENERATION, MOUNT, State, mib};
use crate::blk::Frame;
use crate::fs;
use crate::storage::Gate;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use wsos_store::{BLOCK, Block, BlockBuf, Error, Need, Store};

/// Блок для диска: страница файла или метаданные.
enum Buf {
    Page(Frame),
    Meta(Box<Block>),
}

impl BlockBuf for Buf {
    fn bytes(&mut self) -> &mut Block {
        match self {
            Self::Page(f) => f.bytes(),
            Self::Meta(b) => b,
        }
    }
}

type Writes = Vec<(u64, Buf)>;

/// Столько скопированных страниц пишется на диск, не дожидаясь остальных:
/// снимок 400 МиБ не занимает ещё столько же памяти.
const BATCH: usize = 2048;
/// Узлов в одном чтении.
const NODES: usize = 128;
/// Кучи на страницу фиксации: место в журнале страниц и списки блоков.
const PAGE_HEAP: u64 = 160;

/// Одна фиксация; `Ok(false)` — изменений не было.
pub(super) async fn commit(st: &mut State) -> Result<bool, Error> {
    // Записи через MAP_SHARED — в карты изменённых страниц (Х6).
    crate::user::harvest_shared();
    st.shares = fs::take_fresh();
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
    commit_as(st, true).await?;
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
    let mut capture = names::gather(st, kernel_only)?;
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
        capture.saved = true;
        st.half = false; // незафиксированного в хранилище нет
        return Ok(false);
    }
    if st.disks.held() {
        return Err(Error::Invalid("mirror writes are held"));
    }
    room(st, capture, kernel_only).await?;
    // Отсюда часть изменений уже в хранилище: без остальных их не записать.
    st.torn |= !kernel_only;
    st.half = true;
    let r = carry(st, capture).await;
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

/// Хватит ли места и кучи на изменения — до того, как хранилище тронуто.
async fn room(st: &State, c: &Capture, kernel_only: bool) -> Result<(), Error> {
    let fan = st.store.fan();
    let (mut pages, mut leaves) = (0, 0);
    for f in &c.files {
        pages += f.file.pages_to_write();
        let mut at = f.file.next_changed(0);
        while let Some(i) = at {
            leaves += 1;
            at = f.file.next_changed((i / fan + 1) * fan);
            if leaves % 4096 == 0 {
                crate::user::yield_now().await;
            }
        }
    }
    let files = c.files.len() as u64;
    let names = 2 * c.entries.len() as u64;
    // Данным программ — без запаса служебных файлов; удалениям — половина.
    let reserve = match (kernel_only, pages) {
        (true, _) => 0,
        (_, 0) => kernel_reserve(st.store.capacity().0) / 2,
        _ => kernel_reserve(st.store.capacity().0),
    };
    if !st.store.fits(pages + reserve, leaves, files, names) {
        // Нули и дыры места не занимают: сосчитать точно.
        pages = 0;
        for f in &c.files {
            let mut from = Some(0);
            while let Some(at) = from {
                let (count, next) = f.file.count_data(at);
                pages += count;
                from = next;
                crate::user::yield_now().await;
            }
        }
        if !st.store.fits(pages + reserve, leaves, files, names) {
            return Err(Error::NoSpace);
        }
    }
    // Мелкая фиксация обходится запасом ядра.
    let heap = pages * PAGE_HEAP + leaves * 2 * BLOCK as u64;
    if heap > 1 << 20 && !crate::memory::heap_allows(heap) {
        return Err(Error::NoMemory);
    }
    Ok(())
}

/// Переносит снимок в хранилище и фиксирует его.
async fn carry(st: &mut State, c: &Capture) -> Result<(), Error> {
    let links = names::apply(st, c).await?;
    let mut writes: Writes = links.into_iter().map(|(b, d)| (b, Buf::Meta(d))).collect();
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
        if (row.mtime, row.ctime) != (times.mtime, times.ctime) {
            st.store.set_meta(id, row.mode, times.mtime, times.ctime)?;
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
            if let Some(b) = st.store.stage(id, i as u32, page.bytes())? {
                writes.push((b, Buf::Page(page)));
            }
            if writes.len() >= BATCH {
                st.disks.write(&mut writes).await?;
                writes.clear();
            }
            slices.step().await;
        }
    }
    let due = st.store.leaves() + st.store.changed_files() >= st.leaves;
    write(st, writes, due).await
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

async fn write(st: &mut State, mut writes: Writes, checkpoint: bool) -> Result<(), Error> {
    loop {
        let checkpoint = checkpoint || st.store.due();
        if checkpoint {
            nodes(st).await?;
        }
        // Чего не оказалось в кэше, читается по одному.
        let mut gate = Gate::default();
        let mut plan = loop {
            let r = st.store.prepare(&mut gate, checkpoint);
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
        let meta = core::mem::take(&mut plan.writes);
        writes.extend(meta.into_iter().map(|(b, d)| (b, Buf::Meta(d))));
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
        let mut head = [(first, plan.superblock), (second, copy)];
        if let Err(e) = st.disks.seal(&mut head).await {
            // Суперблок мог дойти до диска: его блоки не занимать (Х5).
            st.store.hold(plan.next);
            return Err(e);
        }
        st.store.apply(plan.next);
        st.disks.committed(st.store.generation());
        GENERATION.store(st.store.generation(), Ordering::Release);
        crate::metrics::VOL_USED_BLOCKS.set(st.store.capacity().1);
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
