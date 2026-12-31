//! Обслуживание тома между фиксациями: проверка, догоняющая половина
//! зеркала, удаление снимков — порциями, чтобы `fsync` их не ждал; чтение
//! снимков, рост и очистка.

use super::{MOUNT, Reply, Request, SnapshotInfo, State, commit, mib};
use crate::blk::{self, Op};
use crate::fs::Times;
use crate::storage::{Gate, empty_block};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use wsos_store::{BLOCK, Block, Error, Kind, Need, Place, Progress, Row, Store, View, Walk};

/// Блоков за один шаг.
const STEP: usize = 128;

/// Работа, которая идёт порциями.
pub(super) enum Job {
    Scrub {
        walk: Walk,
        repaired: u64,
        lost: u64,
    },
    /// Отставшая половина зеркала догоняет.
    Join {
        walk: Walk,
        floor: u64,
    },
    Drop,
}

/// Такие запросы ждут, пока не кончится начатая работа.
pub(super) fn queued(request: &Request) -> bool {
    matches!(
        request,
        Request::Scrub
            | Request::Replace
            | Request::Join
            | Request::Snapshot(_)
            | Request::Rewind { .. }
            | Request::Forget
            | Request::Drop(_)
    )
}

/// Выполняет запрос или начинает работу.
pub(super) async fn serve(st: &mut State, request: Request) -> Result<Result<Reply, Job>, Error> {
    const NO_MIRROR: Error = Error::Invalid("data volume has no configured mirror");
    let reads = matches!(
        request,
        Request::Open(_) | Request::Pages { .. } | Request::Files { .. } | Request::Snapshots
    );
    if !reads {
        commit::finish(st).await?;
    }
    Ok(Ok(match request {
        Request::Scrub => {
            return Ok(Err(Job::Scrub {
                walk: st.store.scrub()?,
                repaired: 0,
                lost: 0,
            }));
        }
        Request::Replace | Request::Join => {
            let replace = matches!(request, Request::Replace);
            let pair = st.disks.pair_mut().ok_or(NO_MIRROR)?;
            if pair.in_sync() {
                return Ok(Ok(Reply::Done));
            }
            let floor = pair.join(&st.store, replace).await?;
            let walk = st.store.walk(floor);
            return Ok(Err(Job::Join { walk, floor }));
        }
        Request::Accept => {
            st.disks.pair_mut().ok_or(NO_MIRROR)?.accept()?;
            let saved = match st.store.set_alone(true) {
                Ok(()) => commit::store(st, false).await,
                e => e,
            };
            if saved.is_err() {
                // Решение не на диске: записи ждут его снова.
                st.disks.pair_mut().ok_or(NO_MIRROR)?.refuse();
            }
            saved?;
            Reply::Done
        }
        Request::Grow => {
            let before = st.store.capacity().0;
            grow(st).await?;
            Reply::Grown(before, st.store.capacity().0)
        }
        Request::Trim { start } => Reply::Trimmed(trim(st, start).await?),
        Request::Snapshot(name) => {
            snapshot(st, &name).await?;
            Reply::Done
        }
        Request::Rewind {
            name,
            before,
            loaded,
        } => {
            rewind(st, &name, &before, loaded).await?;
            Reply::Done
        }
        Request::Forget => {
            commit::forget(st).await;
            Reply::Done
        }
        Request::Drop(name) => {
            if super::archive::in_use(&name) {
                return Err(Error::Invalid("snapshot is being read"));
            }
            st.store.drop_begin(&name)?;
            return Ok(Err(Job::Drop));
        }
        Request::Open(name) => Reply::Opened(Arc::new(open(st, &name).await?)),
        Request::Pages {
            view,
            id,
            first,
            count,
        } => Reply::Pages(pages(st, &view.view, id, first, count).await?),
        Request::Files { view, ids } => Reply::Files(files(st, &view.view, &ids).await?),
        Request::Snapshots => {
            let info = |s: &wsos_store::Snapshot| SnapshotInfo {
                name: s.name.clone(),
                created: u64::try_from(s.created).unwrap_or(0),
                generation: s.generation,
                blocks: s.blocks,
            };
            Reply::Snapshots(st.store.snapshots().iter().map(info).collect())
        }
    }))
}

/// Порция работы; `None` — не кончена. После ошибки работа брошена.
pub(super) async fn step(st: &mut State, job: &mut Job) -> Result<Option<Reply>, Error> {
    let r = match job {
        Job::Scrub {
            walk,
            repaired,
            lost,
        } => scrub_step(st, walk, repaired, lost).await,
        Job::Join { walk, floor } => join_step(st, walk, *floor).await,
        Job::Drop => drop_step(st).await,
    };
    if r.is_err() {
        match job {
            Job::Scrub { walk, .. } => _ = st.store.scrub_end(walk),
            Job::Join { .. } => {
                if let Some(p) = st.disks.pair_mut() {
                    p.leave();
                }
            }
            Job::Drop => st.store.drop_cancel(),
        }
    }
    r
}

/// Контрольные точки, пока том не станет ровно последней из них.
async fn rest(st: &mut State) -> Result<(), Error> {
    while !st.store.at_checkpoint() {
        commit::store(st, true).await?;
    }
    Ok(())
}

/// Разбор большого удалённого файла — десятки контрольных точек: по одной за
/// шаг, иначе `fsync` ждал бы всех. `false` — разбирать нечего.
async fn digest(st: &mut State) -> Result<bool, Error> {
    let more = !st.store.settled();
    if more {
        commit::store(st, true).await?;
    }
    Ok(more)
}

async fn snapshot(st: &mut State, name: &str) -> Result<(), Error> {
    let created = crate::clock::now_unix_us() / 1_000_000;
    rest(st).await?;
    st.store.snapshot(name, created as i64)?;
    let r = commit::store(st, false).await;
    if r.is_err() {
        // Следующая фиксация записала бы снимок, в котором отказано.
        super::post(Request::Drop(String::from(name)), None);
    }
    r
}

/// Возврат к снимку без чтения файлов: блоки снимка уже на диске, пишутся
/// суперблок и служебные файлы ядра — нынешние, одной фиксацией.
async fn rewind(
    st: &mut State,
    name: &str,
    before: &str,
    loaded: Option<super::Loaded>,
) -> Result<(), Error> {
    let created = crate::clock::now_unix_us() / 1_000_000;
    rest(st).await?;
    let view = look(st, name).await?;
    if cfg!(feature = "restore-pause-test") {
        log!("volume", "test: the files are about to be replaced");
        crate::timer::sleep_ms(6_000).await;
    }
    st.store.rewind(view, before, created as i64)?;
    commit::rewound(st, loaded).await
}

async fn drop_step(st: &mut State) -> Result<Option<Reply>, Error> {
    // Суперблок обычной фиксации мог не записаться: сначала он.
    commit::finish(st).await?;
    match st.store.drop_next(STEP)? {
        Progress::Blocks(_) => Ok(None),
        Progress::Read(list) => {
            let found = st.disks.fetch(&st.store, &list, false).await?;
            for (p, data) in list.into_iter().zip(found) {
                st.store.drop_feed(p, data)?;
            }
            Ok(None)
        }
        Progress::Done => {
            commit::store(st, true).await?;
            Ok((!st.store.dropping()).then_some(Reply::Done))
        }
    }
}

// --- Проверка -----------------------------------------------------------------

async fn scrub_step(
    st: &mut State,
    walk: &mut Walk,
    repaired: &mut u64,
    lost: &mut u64,
) -> Result<Option<Reply>, Error> {
    match st.store.walk_next(walk, STEP)? {
        Progress::Read(list) => {
            let found = st.disks.fetch(&st.store, &list, false).await?;
            for (p, data) in list.into_iter().zip(found) {
                st.store.walk_feed(walk, p, data)?;
            }
            return Ok(None);
        }
        Progress::Blocks(list) => {
            check(st, &list, repaired, lost).await?;
            return Ok(None);
        }
        Progress::Done => {}
    }
    if digest(st).await? {
        return Ok(None);
    }
    // Занятое, на что никто не ссылается, видно только в покое.
    rest(st).await?;
    for part in st.store.spine(0)?.chunks(STEP) {
        check(st, part, repaired, lost).await?;
    }
    heads(st, repaired).await?;
    let unused = st.store.scrub_end(walk)?.unwrap_or(0);
    if unused > 0 {
        log!(
            "volume",
            "scrub: {unused} blocks belonged to nothing and are free again"
        );
        while st.store.dropping() {
            commit::store(st, true).await?;
        }
    }
    crate::metrics::VOL_SCRUB_LOST.set(*lost);
    if *lost > 0 {
        log!(
            "volume",
            "ERROR: scrub: {lost} blocks have no readable copy"
        );
        return Err(Error::Corrupt("blocks without a readable copy"));
    }
    Ok(Some(Reply::Repaired(*repaired)))
}

/// Сверяет блоки на каждом диске; испорченный на одном пишется с другого.
async fn check(
    st: &mut State,
    places: &[Place],
    repaired: &mut u64,
    lost: &mut u64,
) -> Result<(), Error> {
    let copies = st.disks.copies();
    let mut found: Vec<Vec<Option<Box<Block>>>> = Vec::new();
    for copy in 0..copies {
        let item = |p: &Place| (p.block(), empty_block());
        let mut items: Vec<_> = places.iter().map(item).collect();
        let whole = st.disks.read(&mut items, copy > 0).await.is_ok();
        let mut good = Vec::new();
        for (p, mut item) in places.iter().zip(items) {
            let one = core::slice::from_mut(&mut item);
            let read = whole || st.disks.read(one, copy > 0).await.is_ok();
            let mut opened = item.1.clone();
            good.push((read && st.store.open(p, &mut opened)).then_some(item.1));
        }
        found.push(good);
    }
    for (i, p) in places.iter().enumerate() {
        let Some(data) = found.iter().find_map(|f| f[i].clone()) else {
            *lost += 1;
            continue;
        };
        for (copy, f) in found.iter().enumerate() {
            if f[i].is_none() {
                repair(st, copy > 0, alloc::vec![(p.block(), data.clone())]).await?;
                *repaired += 1;
            }
        }
    }
    Ok(())
}

/// Пишет блоки на один диск пары.
async fn repair(
    st: &mut State,
    peer: bool,
    mut items: Vec<(u64, Box<Block>)>,
) -> Result<(), Error> {
    let pair = st.disks.pair_mut().ok_or(Error::Io)?;
    let disk = pair.half(peer).ok_or(Error::Io)?;
    blk::run_on(disk, Op::Write, &mut items).await?;
    blk::flush_on(disk).await
}

/// Новейший суперблок — на всех своих местах.
async fn heads(st: &mut State, repaired: &mut u64) -> Result<(), Error> {
    let (head, places) = st.store.superblock();
    for copy in 0..st.disks.copies() {
        for at in places {
            let mut item = [(at, empty_block())];
            let read = st.disks.read(&mut item, copy > 0).await.is_ok();
            if read && item[0].1 == head {
                continue;
            }
            match st.disks.pair() {
                Some(_) => repair(st, copy > 0, alloc::vec![(at, head.clone())]).await?,
                None => blk::run(Op::Write, &mut [(at, head.clone())]).await?,
            }
            *repaired += 1;
        }
    }
    Ok(())
}

// --- Зеркало ------------------------------------------------------------------

async fn join_step(st: &mut State, walk: &mut Walk, floor: u64) -> Result<Option<Reply>, Error> {
    // Отказала, пока шли фиксации.
    let pair = st.disks.pair().ok_or(Error::Io)?;
    if !pair.joining() {
        return Err(Error::Io);
    }
    match st.store.walk_next(walk, STEP)? {
        Progress::Read(list) => {
            let found = st.disks.fetch(&st.store, &list, false).await?;
            for (p, data) in list.into_iter().zip(found) {
                let data = data.ok_or(Error::Corrupt("tree node"))?;
                st.store.walk_feed(walk, p, Some(data))?;
            }
            return Ok(None);
        }
        Progress::Blocks(list) => {
            copy(st, &list).await?;
            return Ok(None);
        }
        Progress::Done => {}
    }
    if digest(st).await? {
        return Ok(None);
    }
    // Источник перестаёт называть себя одиноким раньше, чем вторая половина
    // станет пригодной: в строю обе, и писать в одиночку не вправе ни одна.
    if let Some(p) = st.disks.pair_mut() {
        p.close();
    }
    st.store.set_alone(false)?;
    loop {
        let checkpoint = !st.store.settled();
        commit::store(st, checkpoint).await?;
        if st.store.settled() && !st.store.dirty() {
            break;
        }
    }
    let spine = st.store.spine(floor)?;
    for part in spine.chunks(STEP) {
        copy(st, part).await?;
    }
    let (head, places) = st.store.superblock();
    let mut items = places.map(|at| (at, head.clone()));
    let pair = st.disks.pair_mut().ok_or(Error::Io)?;
    pair.flush_copy().await?;
    pair.copy(&mut items, true).await?;
    log!("volume", "the mirror member has caught up");
    Ok(Some(Reply::Done))
}

async fn copy(st: &mut State, places: &[Place]) -> Result<(), Error> {
    let found = st.disks.fetch(&st.store, places, false).await?;
    let mut items = Vec::new();
    for (p, data) in places.iter().zip(found) {
        items.push((p.block(), data.ok_or(Error::Corrupt("block checksum"))?));
    }
    let pair = st.disks.pair_mut().ok_or(Error::Io)?;
    pair.copy(&mut items, false).await
}

// --- Чтение снимков -----------------------------------------------------------

/// Снимок, открытый для чтения.
pub struct Contents {
    view: View,
    names: Vec<Name>,
}

pub struct Name {
    pub path: String,
    pub id: u32,
    pub mode: u32,
    pub kind: Entry,
}

#[derive(PartialEq, Eq)]
pub enum Entry {
    Dir,
    Link(String),
    File,
}

impl Contents {
    /// Имена снимка; каталог — раньше своего содержимого.
    pub fn names(&self) -> &[Name] {
        &self.names
    }

    pub fn len(&self, id: u32) -> u64 {
        self.view.row(id).map_or(0, |r| r.len)
    }

    pub fn times(&self, id: u32) -> Times {
        self.view.row(id).map_or(Times::default(), |r| times(&r))
    }
}

pub(super) fn times(r: &Row) -> Times {
    Times {
        mtime: r.mtime,
        ctime: r.ctime,
    }
}

/// Каталог снимка, прочитанный с диска.
async fn look(st: &mut State, name: &str) -> Result<View, Error> {
    let mut view = st.store.view(name)?;
    loop {
        let list = st.store.view_next(&mut view, STEP)?;
        if list.is_empty() {
            break;
        }
        let found = st.disks.fetch(&st.store, &list, false).await?;
        for (p, data) in list.into_iter().zip(found) {
            let data = data.ok_or(Error::Corrupt("catalogue page"))?;
            if !st.store.view_feed(&mut view, p, data)? {
                return Err(Error::Corrupt("catalogue page"));
            }
        }
    }
    Ok(view)
}

async fn open(st: &mut State, name: &str) -> Result<Contents, Error> {
    let view = look(st, name).await?;
    let mut names = Vec::new();
    let mut dirs = alloc::vec![(String::new(), wsos_store::ROOT)];
    while let Some((path, dir)) = dirs.pop() {
        for (name, id) in view.list(dir)? {
            if !crate::memory::heap_allows(2 * (path.len() + name.len()) as u64 + 256) {
                return Err(Error::NoMemory);
            }
            let path = if path.is_empty() {
                String::from(name)
            } else {
                alloc::format!("{path}/{name}")
            };
            let r = view.row(id)?;
            let kind = match r.kind {
                Kind::Dir => {
                    dirs.push((path.clone(), id));
                    Entry::Dir
                }
                Kind::Link => Entry::Link(String::new()),
                Kind::File => Entry::File,
            };
            // Каталог служебных файлов — устройство тома, а не чьё-то имя.
            if path == super::KERNEL_DIR.trim_end_matches('/') {
                continue;
            }
            names.push(Name {
                path,
                id,
                mode: r.mode,
                kind,
            });
        }
    }
    names.sort_by(|a, b| a.path.cmp(&b.path));
    let links = names.iter().filter(|n| n.kind != Entry::File && n.kind != Entry::Dir);
    let links: Vec<u32> = links.map(|n| n.id).collect();
    let (mut seen, mut ahead) = (0, BTreeMap::new());
    let mut link = 0;
    for n in &mut names {
        let Entry::Link(to) = &mut n.kind else {
            continue;
        };
        let len = view.row(n.id)?.len as usize;
        if len > wsos_store::MAX_PATH {
            return Err(Error::Corrupt("link"));
        }
        if link == seen {
            let next = links[link..].iter().copied();
            let (count, list) = together(next, |id| view.row(id).map_or(0, |r| r.len));
            seen += count.max(1);
            ahead = files(st, &view, &list).await.unwrap_or_default();
        }
        link += 1;
        // Испорченная ссылка — как в работающем томе: остальное открывается.
        let data = match ahead.remove(&n.id) {
            Some(data) => data,
            None => match pages(st, &view, n.id, 0, 1).await {
                Ok(data) => data,
                Err(Error::Corrupt(_)) => Vec::new(),
                Err(e) => return Err(e),
            },
        };
        let data = data.first().and_then(Option::as_ref);
        let text = data.and_then(|d| core::str::from_utf8(&d[..len]).ok());
        if text.is_none() {
            log!("volume", "WARNING: snapshot: link {} is damaged on the disk", n.path.escape_debug());
        }
        *to = String::from(text.unwrap_or(super::DAMAGED_LINK));
    }
    Ok(Contents { view, names })
}

/// Пачка чтения нескольких файлов: столько файлов, страниц во всех и страниц
/// в одном. Страницы до разбора лежат в куче (2 МиБ), узлы — в кэше: их
/// меньше, чем вмещает самый малый ([`State::leaves`]).
const AHEAD_FILES: usize = 256;
const AHEAD_PAGES: u64 = 512;
const AHEAD_FILE: u64 = 128;

/// Файлы из начала `ids`, которые читать одной пачкой; `len` — длина файла.
/// Первое число — сколько номеров разобрано: пустые, повторные и большие
/// (они читаются сами, по [`STEP`]) в список не входят.
pub(super) fn together(
    ids: impl Iterator<Item = u32>,
    len: impl Fn(u32) -> u64,
) -> (usize, Vec<u32>) {
    let (mut seen, mut pages) = (0, 0);
    let mut list = Vec::new();
    for id in ids {
        let own = Some(len(id).div_ceil(BLOCK as u64)).filter(|&n| n <= AHEAD_FILE);
        let own = own.unwrap_or(0);
        if list.len() >= AHEAD_FILES || pages + own > AHEAD_PAGES {
            break;
        }
        seen += 1;
        pages += own;
        // Второе имя того же файла стоит рядом с первым.
        if own > 0 && list.last() != Some(&id) {
            list.push(id);
        }
    }
    (seen, list)
}

/// Файлы снимка целиком: узлы, затем данные, каждое — одной пачкой. Файла,
/// который не прочёлся, в ответе нет.
async fn files(
    st: &mut State,
    view: &View,
    ids: &[u32],
) -> Result<BTreeMap<u32, Vec<Option<Box<Block>>>>, Error> {
    let mut lists: Vec<(u32, Vec<u32>)> = Vec::new();
    for &id in ids {
        let n = view.row(id)?.len.div_ceil(BLOCK as u64) as u32;
        lists.push((id, (0..n).collect()));
    }
    // Узлы, которые кэш не удержал, прочтёт чтение по одному.
    for _ in 0..8 {
        let nodes = lists.iter().flat_map(|(id, list)| {
            let need = Need::View(view, *id, list);
            st.store.missing(&need, list.len())
        });
        let mut nodes: Vec<Place> = nodes.collect();
        if nodes.is_empty() {
            break;
        }
        nodes.sort_unstable_by_key(Place::block);
        let found = st.disks.fetch(&st.store, &nodes, false).await?;
        for (p, data) in nodes.into_iter().zip(found) {
            let ok = data.is_some_and(|data| st.store.offer(p, data));
            if !ok {
                lists.retain(|(id, _)| *id != p.file());
            }
        }
    }
    let mut out = BTreeMap::new();
    let mut wanted: Vec<(Place, usize)> = Vec::new();
    let mut gate = Gate::default();
    for (id, list) in &lists {
        let own: Result<Vec<_>, Error> = list
            .iter()
            .map(|&page| st.store.locate_view(&mut gate, view, *id, page))
            .collect();
        // Узел вытеснен или снимка уже нет.
        let Ok(own) = own else { continue };
        let blank: Vec<Option<Box<Block>>> = own.iter().map(|_| None).collect();
        out.insert(*id, blank);
        let own = own.into_iter().enumerate();
        wanted.extend(own.filter_map(|(i, p)| Some((p?, i))));
    }
    wanted.sort_unstable_by_key(|(p, _)| p.block());
    let places: Vec<Place> = wanted.iter().map(|(p, _)| *p).collect();
    let found = st.disks.fetch(&st.store, &places, true).await?;
    for ((p, i), data) in wanted.into_iter().zip(found) {
        match (data, out.get_mut(&p.file())) {
            (Some(data), Some(own)) => own[i] = Some(data),
            _ => _ = out.remove(&p.file()),
        }
    }
    Ok(out)
}

/// Страницы файла в снимке; `None` — нули.
async fn pages(
    st: &mut State,
    view: &View,
    id: u32,
    first: u32,
    count: u32,
) -> Result<Vec<Option<Box<Block>>>, Error> {
    let list: Vec<u32> = (first..first.saturating_add(count)).collect();
    let mut gate = Gate::default();
    let places = 'again: loop {
        loop {
            let need = Need::View(view, id, &list);
            let nodes = st.store.missing(&need, STEP);
            if nodes.is_empty() {
                break;
            }
            let found = st.disks.fetch(&st.store, &nodes, false).await?;
            for (p, data) in nodes.into_iter().zip(found) {
                st.store.offer(p, data.ok_or(Error::Corrupt("tree node"))?);
            }
        }
        let mut places = Vec::new();
        for &page in &list {
            let place = st.store.locate_view(&mut gate, view, id, page);
            if gate.want.take().is_some() {
                continue 'again;
            }
            places.push(place?);
        }
        break places;
    };
    let wanted: Vec<Place> = places.iter().flatten().copied().collect();
    let mut found = st.disks.fetch(&st.store, &wanted, true).await?.into_iter();
    let mut out = Vec::new();
    for p in places {
        out.push(match p {
            None => None,
            Some(_) => Some(
                found
                    .next()
                    .flatten()
                    .ok_or(Error::Corrupt("data checksum"))?,
            ),
        });
    }
    Ok(out)
}

// --- Рост и очистка -------------------------------------------------------------

/// Меньший прирост не стоит фиксации.
const MIN_GROWTH: u64 = (1 << 20) / BLOCK as u64;

/// Диск увеличен у провайдера — том занимает новое место. Сбой посреди роста
/// оставляет прежний размер.
pub(super) async fn grow(st: &mut State) -> Result<(), Error> {
    let blocks = st.disks.rescan().await?;
    let before = st.store.capacity().0;
    if blocks < before + MIN_GROWTH || !st.store.grow(blocks)? {
        return Ok(());
    }
    commit::store(st, true).await?;
    let now = st.store.capacity().0;
    crate::metrics::VOL_BLOCKS.set(now);
    commit::space(&st.store);
    log!(
        "volume",
        "the disk has grown: {} MiB instead of {} on {MOUNT}",
        mib(now),
        mib(before)
    );
    Ok(())
}

/// Одна порция очистки: участков и блоков (64 МиБ) не больше. Пока диск её
/// выполняет, фиксации ждут: их новые блоки могли бы попасть под команду.
const TRIM_RANGES: usize = 128;
const TRIM_BLOCKS: u64 = (64 << 20) / BLOCK as u64;
/// Очистка кончилась ошибкой: до перезагрузки больше не пробовать, каждая
/// попытка стоила бы тому порции блоков.
static TRIM_FAILED: AtomicBool = AtomicBool::new(false);

/// Сообщает диску о свободных блоках тома (TRIM): тонкий диск провайдера и
/// его снимки не растут, а SSD не переносит ненужное. Возвращает, о скольких;
/// 0 — обо всех сказано.
async fn trim(st: &mut State, start: bool) -> Result<u64, Error> {
    if TRIM_FAILED.load(Ordering::Relaxed) {
        return Err(Error::Invalid(
            "an earlier trim failed; reboot to try again",
        ));
    }
    if !st.disks.can_discard() {
        return Err(Error::Invalid("the disk does not support discard"));
    }
    // Вторая половина может быть новее: эту не трогать ничем.
    if st.disks.held() {
        return Err(Error::Invalid("mirror writes are held"));
    }
    if start {
        if !st.torn && !st.half {
            commit::reclaim(st).await?;
            // Диску — только то, что не нужно и прежнему состоянию.
            if st.store.fresh() {
                commit::store(st, true).await?;
            }
        }
        st.store.trim_begin()?;
    }
    let ranges = st.store.trim_next(TRIM_RANGES, TRIM_BLOCKS)?;
    if ranges.is_empty() {
        return Ok(0);
    }
    let result = st.disks.discard(&ranges).await;
    let blocks: u64 = ranges.iter().map(|r| r.1).sum();
    st.store.trim_done(&ranges, result.is_ok());
    if let Err(error) = result {
        TRIM_FAILED.store(true, Ordering::Relaxed);
        crate::metrics::VOL_TRIM_ERRORS.inc();
        log!(
            "volume",
            "WARNING: trim failed: {error:?}; {} KiB stay unused until a reboot",
            (blocks * BLOCK as u64) >> 10
        );
        return Err(error);
    }
    crate::metrics::VOL_TRIMMED_BLOCKS.add(blocks);
    Ok(blocks)
}

// --- Загрузка ----------------------------------------------------------------

/// Содержимое файла тома — в память, до исполнителя.
pub(super) fn load(
    store: &mut Store,
    disks: &mut super::disks::Disks,
    id: u32,
    mut put: impl FnMut(u64, &Block) -> Result<(), Error>,
) -> Result<(), Error> {
    use wsos_store::Disk as _;
    // Чтение пачками (FAILURES Х4): по блоку с ожиданием каждого ответа
    // большой том монтировался минутами до запуска сети.
    let pages = store.row(id)?.len.div_ceil(BLOCK as u64) as u32;
    for first in (0..pages).step_by(STEP) {
        let list: Vec<u32> = (first..pages.min(first + STEP as u32)).collect();
        let nodes = store.missing(&Need::Pages(id, &list), STEP);
        if !nodes.is_empty() {
            let mut items: Vec<_> = nodes.iter().map(|p| (p.block(), empty_block())).collect();
            // Не прочлись сразу — прочтёт по одному `locate`.
            if disks.read_many(&mut items).is_ok() {
                for (p, (_, data)) in nodes.into_iter().zip(items) {
                    store.offer(p, data);
                }
            }
        }
        let mut places = Vec::new();
        for &page in &list {
            places.extend(store.locate(disks, id, page)?.map(|p| (page, p)));
        }
        let mut items: Vec<_> = places
            .iter()
            .map(|(_, p)| (p.block(), empty_block()))
            .collect();
        disks.read_many(&mut items)?;
        for ((page, p), (_, mut data)) in places.into_iter().zip(items) {
            if !store.open(&p, &mut data) {
                disks.reread(&p, &mut data)?;
                if !store.open(&p, &mut data) {
                    return Err(Error::Corrupt("data checksum"));
                }
            }
            put(u64::from(page), &data)?;
        }
    }
    Ok(())
}
