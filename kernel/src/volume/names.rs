//! Что изменилось под `/data` после прошлой фиксации и как перенести это в
//! хранилище.
//!
//! Дерево имён помнит изменённые пути (`Tree::take_changes`), файлы — что их
//! писали (`fs::take_changed`): фиксация смотрит только на них, и её время не
//! зависит от числа файлов тома. Сверка ([`apply`]) приводит хранилище к
//! дереву и повторяема: после ошибки посередине следующая доделает начатое.
//!
//! Имена смотрятся порциями ([`PART`]): под замком дерева запрещены прерывания
//! и ждут все программы. Что изменилось за время обхода, дерево помнит снова,
//! и следующий круг смотрит только это. Последний круг ([`FEW`]) идёт без
//! уступок вместе со снимком файлов: имена и содержимое — одного мгновения.

use super::commit::{BATCH, Buf, Writes};
use super::slices::{self, Slices};
use super::{KERNEL_DIR, KERNEL_FILES, MOUNT, State};
use crate::blk::Frame;
use crate::fs::{self, MemFile, Times};
use crate::storage::Gate;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::task::{Context, Poll, Waker};
use wsos_store::{BLOCK, BlockBuf, Error, Kind, ROOT, Store, valid_path};
use wsos_tmpfs::{Changes, Kind as TreeKind};

pub(super) enum What {
    Dir,
    Link(String),
    File(Arc<MemFile>),
}

/// Что должно быть под именем.
pub(super) struct Want {
    pub what: What,
    pub mode: u32,
    pub times: Times,
}

/// Путь в томе и что под ним; `None` — ничего.
pub(super) type Entry = (String, Option<Want>);

/// Файл фиксации и его снимок ([`MemFile::freeze`]).
pub(super) struct Captured {
    pub file: Arc<MemFile>,
    pub seen: fs::Seen,
    /// Файл создан этой фиксацией: дыры в нём писать незачем.
    pub fresh: bool,
}

/// Изменения одной фиксации. Не дошедшие до диска (`saved` не выставлен)
/// возвращаются файлам и дереву и войдут в следующую.
pub(super) struct Capture {
    pub entries: Vec<Entry>,
    pub files: Vec<Captured>,
    pub saved: bool,
    /// Сколько последних `entries` — удалённое программами, которое можно
    /// отложить: эти имена остались и в списке дерева.
    pub erased: usize,
    /// Имена программ взяты из списка дерева: вернуть, если не записаны.
    names: Option<Changes>,
}

impl Capture {
    /// То же, что при удалении, но по частям.
    pub async fn let_go(mut self) {
        let mut slices = Slices::new();
        while let Some(f) = self.files.pop() {
            f.file.thaw(self.saved);
            drop(f);
            slices.step().await;
        }
        if let Some(names) = self.names.take() {
            match self.saved {
                true => {
                    slices::free(names.paths).await;
                    slices::free(names.trees).await;
                }
                false => put_back(names),
            }
        }
        slices::free(core::mem::take(&mut self.entries)).await;
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        for f in &self.files {
            f.file.thaw(self.saved);
        }
        if let Some(names) = self.names.take()
            && !self.saved
        {
            put_back(names);
        }
    }
}

fn put_back(names: Changes) {
    let _ = fs::with(crate::apps::live(), |t| t.restore_changes(names));
}

/// Путь служебных файлов ядра: имена программ под ним на диск не попадают.
fn reserved(path: &str) -> bool {
    path.starts_with(KERNEL_DIR) || path == KERNEL_DIR.trim_end_matches('/')
}

/// Все имена хранилища, каталог — раньше своего содержимого.
pub(super) fn walk(s: &Store) -> Result<Vec<(String, u32)>, Error> {
    let mut out = Vec::new();
    let mut dirs = alloc::vec![(String::new(), ROOT)];
    while let Some(dir) = dirs.pop() {
        walk_dir(s, dir, &mut dirs, |path, id| out.push((path, id)))?;
    }
    Ok(out)
}

/// Имена каталога хранилища (его путь и номер) — в `out`, каталоги в нём — ещё
/// и в `dirs`.
fn walk_dir(
    s: &Store,
    (path, dir): (String, u32),
    dirs: &mut Vec<(String, u32)>,
    mut out: impl FnMut(String, u32),
) -> Result<(), Error> {
    for (name, id) in s.list(dir)? {
        if !crate::memory::heap_allows(2 * (path.len() + name.len()) as u64 + 128) {
            return Err(Error::NoMemory);
        }
        let path = if path.is_empty() {
            String::from(name)
        } else {
            alloc::format!("{path}/{name}")
        };
        if s.row(id)?.kind == Kind::Dir {
            dirs.push((path.clone(), id));
        }
        out(path, id);
    }
    Ok(())
}

/// Имён за один захват дерева.
const PART: usize = 128;
/// Столько имён последний круг смотрит без уступок.
const FEW: u64 = 256;
/// Кругов с уступками: программа, которая создаёт имена без остановки, не
/// отложит фиксацию навсегда.
const ROUNDS: u32 = 8;

/// Уступает исполнителю, если работа идёт порциями (`Some`).
async fn pace(slices: &mut Option<Slices>) {
    if let Some(s) = slices {
        s.step().await;
    }
}

/// Имена программ, которые могли измениться, и что под ними теперь.
#[derive(Default)]
struct Found {
    names: BTreeMap<String, Option<Want>>,
    /// Куча, которая ещё понадобится фиксации на эти имена.
    bill: u64,
}

impl Found {
    /// Под путём `path` тома — узел `node`.
    fn put(&mut self, st: &State, path: String, node: Option<&fs::Node>) -> Result<(), Error> {
        if reserved(&path) {
            return Ok(());
        }
        let want = node.and_then(|n| {
            let (what, times) = match &n.kind {
                TreeKind::Dir => (What::Dir, n.times),
                TreeKind::Symlink(to) => (What::Link(to.clone()), n.times),
                TreeKind::Mem(m) => (What::File(m.clone()), m.times()),
                // Файлов архива под `/data` нет.
                TreeKind::File(_) => return None,
            };
            Some(Want {
                what,
                mode: n.mode(),
                times,
            })
        });
        if want.is_some() && !valid_path(&path) {
            return Err(Error::Invalid("file name"));
        }
        // Имя — и здесь, и в указателе хранилища, и в журнале. Программа,
        // создавшая тысячи длинных имён, не роняет ядро нехваткой кучи (аудит
        // 2026-12-14, п. 2.2).
        let more = match st.store.resolve(&path) {
            // Имя уже в хранилище: только запись о нём.
            Ok(_) => 128,
            Err(_) => 2 * path.len() as u64 + 384,
        };
        if self.names.insert(path, want).is_none() {
            self.bill += more;
        }
        Ok(())
    }

    /// Хватит ли кучи на найденное и ещё `count` имён, вместе длиной `bytes`.
    fn fits(&self, count: usize, bytes: usize) -> Result<(), Error> {
        let need = self.bill + (count * 512 + bytes * 3) as u64;
        if crate::memory::heap_allows_many(need) {
            return Ok(());
        }
        super::commit::no_heap((self.names.len() + count) as u64, "names", need);
        Err(Error::NoMemory)
    }

    /// Смотрит в дереве на пути тома `paths`.
    async fn look(
        &mut self,
        st: &State,
        paths: &[String],
        slices: &mut Option<Slices>,
    ) -> Result<(), Error> {
        for part in paths.chunks(PART) {
            self.fits(part.len(), part.iter().map(String::len).sum())?;
            tree(|t| {
                part.iter().try_for_each(|path| {
                    let node = t.get(&alloc::format!("{MOUNT}/{path}"));
                    self.put(st, path.clone(), node)
                })
            })?;
            pace(slices).await;
        }
        Ok(())
    }

    /// Смотрит на всё, что в дереве под каталогом тома `top` («» — сам том).
    async fn look_inside(
        &mut self,
        st: &State,
        top: String,
        slices: &mut Option<Slices>,
    ) -> Result<(), Error> {
        let mut dirs = alloc::vec![top];
        while let Some(dir) = dirs.pop() {
            let full = match dir.as_str() {
                "" => String::from(MOUNT),
                dir => alloc::format!("{MOUNT}/{dir}"),
            };
            let mut after: Option<String> = None;
            loop {
                self.fits(PART, PART * dir.len())?;
                // Каталога уже может и не быть: это увидит следующий круг.
                let last = tree(|t| {
                    let list = t.entries(&full, after.as_deref());
                    let list = list.ok_or(Error::Invalid("order of names"))?;
                    let mut last = None;
                    for (i, (name, node)) in list.take(PART).enumerate() {
                        let path = match dir.as_str() {
                            "" => String::from(name),
                            dir => alloc::format!("{dir}/{name}"),
                        };
                        if matches!(node.kind, TreeKind::Dir) {
                            dirs.push(path.clone());
                        }
                        self.put(st, path, Some(node))?;
                        last = (i + 1 == PART).then(|| String::from(name));
                    }
                    Ok(last)
                })?;
                pace(slices).await;
                after = last;
                if after.is_none() {
                    break;
                }
            }
        }
        Ok(())
    }

    /// Смотрит на всё, что могло измениться: `names`.
    async fn learn(
        &mut self,
        st: &State,
        names: &Changes,
        slices: &mut Option<Slices>,
    ) -> Result<(), Error> {
        let inner = |path: &String| {
            let path = path.strip_prefix(MOUNT)?;
            let ours = path.is_empty() || path.starts_with('/');
            ours.then(|| String::from(path.trim_start_matches('/')))
        };
        // Перенесённый каталог дерево помнит одним путём: прежние имена в нём
        // знают хранилище и прошлые круги, новые — дерево.
        let tops: Vec<String> = match names.all {
            true => alloc::vec![String::new()],
            false => names.trees.iter().filter_map(inner).collect(),
        };
        for top in &tops {
            let old = stored(st, top, slices).await?;
            self.look(st, &old, slices).await?;
            let under = match top.as_str() {
                "" => String::new(),
                top => alloc::format!("{top}/"),
            };
            let seen = self.names.range(under.clone()..).map(|(path, _)| path);
            let seen: Vec<String> = seen.take_while(|p| p.starts_with(&under)).cloned().collect();
            self.look(st, &seen, slices).await?;
        }
        if !names.all {
            let logged = names.paths.iter().filter_map(inner);
            let logged: Vec<String> = logged.filter(|p| !p.is_empty()).collect();
            self.look(st, &logged, slices).await?;
        }
        for top in tops {
            self.look_inside(st, top, slices).await?;
        }
        Ok(())
    }
}

/// Дерево глазами ядра.
fn tree<R>(f: impl FnOnce(&mut fs::Tree) -> Result<R, Error>) -> Result<R, Error> {
    fs::with(crate::apps::live(), f).map_err(|_| Error::Invalid("no root tree"))?
}

/// Все имена хранилища под каталогом `top` («» — под корнем).
async fn stored(st: &State, top: &str, slices: &mut Option<Slices>) -> Result<Vec<String>, Error> {
    let mut out = Vec::new();
    let id = match top {
        "" => ROOT,
        top => match st.store.resolve(top) {
            Ok(id) if st.store.row(id)?.kind == Kind::Dir => id,
            _ => return Ok(out),
        },
    };
    let mut dirs = alloc::vec![(String::from(top), id)];
    while let Some(dir) = dirs.pop() {
        walk_dir(&st.store, dir, &mut dirs, |path, _| out.push(path))?;
        pace(slices).await;
    }
    Ok(out)
}

/// Служебные файлы ядра, которые не такие, как в хранилище.
fn kernel(st: &State) -> Result<Vec<Entry>, Error> {
    let dir = KERNEL_DIR.trim_end_matches('/');
    // Файл на месте каталога заменяется каталогом: содержимого у него нет, и
    // каждая фиксация тома кончалась бы ошибкой (аудит 25 декабря 2026, VOL-3).
    let is_dir = |id: &u32| st.store.row(*id).is_ok_and(|r| r.kind == Kind::Dir);
    let have = st.store.resolve(dir).ok().filter(is_dir);
    let want = |what, mode| {
        Some(Want {
            what,
            mode,
            times: Times::default(),
        })
    };
    let mut out = Vec::new();
    let mut files = KERNEL_FILES.lock().clone();
    if st.open.is_some() {
        files.retain(|(name, _)| super::open::logged(name));
    }
    if have.is_none() && !files.is_empty() {
        out.push((String::from(dir), want(What::Dir, 0o40700)));
    }
    for (name, m) in files.iter() {
        let id = have.and_then(|d| st.store.lookup(d, name).ok());
        if id.is_none() || !st.holds(id, m) {
            let path = alloc::format!("{KERNEL_DIR}{name}");
            if !valid_path(&path) {
                return Err(Error::Invalid("file name"));
            }
            out.push((path, want(What::File(m.clone()), 0o100600)));
        }
    }
    if let Some(d) = have {
        for (name, _) in st.store.list(d)? {
            if !files.iter().any(|(n, _)| n == name) {
                out.push((alloc::format!("{KERNEL_DIR}{name}"), None));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Имена, которые программы удалили: только они освобождают место, когда
/// остальному его не хватает (FAILURES Х3). Переименованное остаётся под
/// прежним именем — данные не теряются. Каталог — только вместе со всем, что в
/// нём есть, и после него в списке: с конца список остаётся цельным.
fn deleted(st: &State, entries: Vec<Entry>) -> Vec<Entry> {
    let mut kept: BTreeSet<u32> = BTreeSet::new();
    // У каталога и ссылки номера нет: переименованы они или удалены, не
    // узнать, пока среди изменений есть новые такие же.
    let (mut dirs, mut links) = (true, true);
    for (path, want) in &entries {
        let Some(w) = want else { continue };
        let new = |kind| {
            let row = st.store.resolve(path).and_then(|id| st.store.row(id));
            !row.is_ok_and(|r| r.kind == kind)
        };
        match &w.what {
            What::File(m) => _ = kept.insert(m.id()),
            What::Dir => dirs &= !new(Kind::Dir),
            What::Link(_) => links &= !new(Kind::Link),
        }
    }
    // Сколько имён каталога уже в списке.
    let mut left: BTreeMap<u32, usize> = BTreeMap::new();
    let mut gone = |(path, want): &Entry| {
        let Ok(id) = st.store.resolve(path) else {
            return false;
        };
        let all = || {
            let names = st.store.list(id).map(|l| l.count());
            names.is_ok_and(|n| n == left.get(&id).copied().unwrap_or(0))
        };
        let gone = want.is_none()
            && st.store.row(id).is_ok_and(|r| match r.kind {
                Kind::File => !kept.contains(&id),
                Kind::Dir => dirs && all(),
                Kind::Link => links,
            });
        if gone && let Ok(dir) = st.store.resolve(parent(path).0) {
            *left.entry(dir).or_default() += 1;
        }
        gone
    };
    let mut out: Vec<Entry> = entries.into_iter().rev().filter(|e| gone(e)).collect();
    out.reverse();
    out
}

/// Всё, что изменили программы, кроме последнего круга. Взятое у дерева — в
/// `names`, найденное — в `found`.
async fn rounds(st: &State, names: &mut Changes, found: &mut Found) -> Result<(), Error> {
    let mut slices = Some(Slices::new());
    // Полная сверка — одна: что изменится за её время, дерево помнит.
    let mut whole = st.lost;
    for _ in 0..ROUNDS {
        let now = tree(|t| Ok((whole || t.changes() > FEW).then(|| t.take_changes())))?;
        let Some(mut now) = now else { break };
        now.all |= core::mem::take(&mut whole);
        let r = found.learn(st, &now, &mut slices).await;
        names.merge(now);
        r?;
        #[cfg(feature = "save-race-test")]
        if fs::race_test("pause-names") {
            log!("volume", "save-race-test: names are read");
            crate::timer::sleep_ms(3000).await;
        }
    }
    Ok(())
}

/// Результат работы, которая не уступает: ей не дали [`Slices`].
fn at_once(work: impl Future<Output = Result<(), Error>>) -> Result<(), Error> {
    let mut cx = Context::from_waker(Waker::noop());
    match core::pin::pin!(work).poll(&mut cx) {
        Poll::Ready(r) => r,
        Poll::Pending => Err(Error::Busy),
    }
}

/// Последний круг: то, что осталось, без уступок.
fn rest(st: &State, names: &mut Changes, found: &mut Found) -> Result<(), Error> {
    let now = tree(|t| Ok(t.take_changes()))?;
    let r = at_once(found.learn(st, &now, &mut None));
    names.merge(now);
    r?;
    found.fits(0, 0)
}

/// Снимок изменений: имена и содержимое файлов. `kernel_only` — только
/// служебные файлы ядра и удалённое программами.
pub(super) async fn gather(st: &mut State, kernel_only: bool) -> Result<Capture, Error> {
    let mut names = Changes::default();
    let mut found = Found::default();
    let mut programs = rounds(st, &mut names, &mut found).await;
    // Отсюда до конца — ни одной уступки.
    if programs.is_ok() {
        programs = rest(st, &mut names, &mut found);
    }
    let mut names_found = found.names;
    let mut entries = kernel(st);
    let mut erased = 0;
    if let Ok(entries) = &mut entries {
        match programs {
            Ok(()) if !kernel_only => {}
            Ok(()) if super::commit::may_erase() => {
                let list = core::mem::take(&mut names_found).into_iter().collect();
                let list = deleted(st, list);
                erased = list.len();
                entries.extend(list);
            }
            // Служебным файлам имена программ не помеха.
            _ if kernel_only => names_found.clear(),
            Ok(()) => {}
            Err(e) => {
                put_back(names);
                return Err(e);
            }
        }
    }
    let mut capture = Capture {
        entries: Vec::new(),
        files: Vec::new(),
        saved: false,
        erased,
        names: None,
    };
    if kernel_only {
        put_back(names);
    } else {
        capture.names = Some(names);
    }
    capture.entries = entries?;
    // Дальше программы меняют файлы свободно: снимок берётся сразу весь.
    // Файл, который в томе уже есть, под новым именем писать не нужно; если его
    // изменили, он в списке изменённых ниже.
    let mut seen: BTreeSet<usize> = BTreeSet::new();
    let wanted = capture.entries.iter().map(|(_, want)| want);
    for want in wanted.chain(names_found.values()) {
        if let Some(Want {
            what: What::File(m),
            ..
        }) = want
            && !st.holds(Some(m.id()), m)
            && seen.insert(Arc::as_ptr(m) as usize)
        {
            capture.files.push(Captured {
                file: m.clone(),
                seen: m.freeze(true),
                fresh: true,
            });
        }
    }
    // Файлам программ служебная фиксация памяти не просит: из-за их числа она
    // и идёт отдельно.
    let ids = match kernel_only {
        true => {
            let ours: Vec<u32> = KERNEL_FILES.lock().iter().map(|(_, m)| m.id()).collect();
            fs::take_changed_of(ours)
        }
        false => {
            // Счёт несохранённого — с того же места, что и снимок страниц.
            fs::take_fresh(&mut st.shares);
            fs::take_changed().ok_or(Error::NoMemory)?
        }
    };
    for id in ids {
        let Some(m) = st.files.get(&id) else { continue };
        if seen.insert(Arc::as_ptr(m) as usize) {
            capture.files.push(Captured {
                file: m.clone(),
                seen: m.freeze(false),
                fresh: false,
            });
        } else if m.is_listed() {
            // Записан другим процессором уже после своего снимка: из списка он
            // только что взят, и без этого следующая фиксация о записи не
            // узнала бы.
            m.relist();
        }
    }
    // Снимок взят: остальное — снова порциями.
    let entries = &mut capture.entries;
    let more = entries.try_reserve_exact(names_found.len());
    more.map_err(|_| Error::NoMemory)?;
    let mut slices = Slices::new();
    for entry in names_found {
        entries.push(entry);
        slices.step().await;
    }
    Ok(capture)
}

/// Есть ли что записать.
pub(super) fn differs(st: &State, c: &Capture) -> bool {
    let name = |(path, want): &Entry| {
        let have = st.store.resolve(path).ok();
        match (have, want) {
            (None, None) => false,
            (Some(id), Some(w)) => {
                !same(st, id, &w.what) || st.store.row(id).is_ok_and(|r| !described(&r, w))
            }
            _ => true,
        }
    };
    let file = |f: &Captured| {
        f.seen.changed
            || st.store.row(f.file.id()).is_ok_and(|r| {
                r.len != f.seen.len
                    || (r.mtime, r.ctime) != (f.seen.times.mtime, f.seen.times.ctime)
            })
    };
    c.entries.iter().any(name) || c.files.iter().any(file)
}

fn described(r: &wsos_store::Row, w: &Want) -> bool {
    r.mode == w.mode
        && (matches!(w.what, What::File(_)) || (r.mtime, r.ctime) == (w.times.mtime, w.times.ctime))
}

/// Под номером `id` — то, что нужно? Цель ссылки лежит на диске, а не в
/// памяти: ссылка создаётся заново.
fn same(st: &State, id: u32, what: &What) -> bool {
    match what {
        What::Dir => st.store.row(id).is_ok_and(|r| r.kind == Kind::Dir),
        What::Link(_) => false,
        What::File(m) => st.holds(Some(id), m),
    }
}

fn parent(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

/// Приводит имена хранилища к снимку; возвращает записи целей ссылок, которых
/// ещё нет на диске. Ссылок в `/data` бывают тысячи, по блоку на каждую: они —
/// в кадрах и пишутся порциями, как страницы файлов.
pub(super) async fn apply(st: &mut State, c: &Capture) -> Result<Writes, Error> {
    let mut writes = Writes::new();
    let mut modes: BTreeMap<u32, u32> = BTreeMap::new();
    let mut slices = Slices::new();
    // Лишнее — от детей к родителям: каталог убирают пустым.
    for (path, want) in c.entries.iter().rev() {
        slices.step().await;
        let Ok(id) = st.store.resolve(path) else {
            continue;
        };
        if want.as_ref().is_some_and(|w| same(st, id, &w.what)) {
            continue;
        }
        let (dir, name) = parent(path);
        let dir = st.store.resolve(dir)?;
        if st.store.row(id)?.kind == Kind::Dir {
            st.store.remove(dir, name)?;
        } else {
            st.store.unname(dir, name)?;
        }
    }
    // Нужное — от родителей к детям.
    for (path, want) in &c.entries {
        slices.step().await;
        let Some(w) = want else { continue };
        let (dir, name) = parent(path);
        let dir = st.store.resolve(dir)?;
        let id = match (st.store.lookup(dir, name), &w.what) {
            (Ok(id), _) => id,
            (Err(_), What::Dir) => st.store.create(dir, name, Kind::Dir, w.mode)?,
            (Err(_), What::Link(to)) => {
                let id = st.store.create(dir, name, Kind::Link, w.mode)?;
                st.store
                    .set_len(&mut Gate::default(), id, to.len() as u64)?;
                for (i, part) in (0u32..).zip(to.as_bytes().chunks(BLOCK)) {
                    let mut b = Frame::new().ok_or(Error::NoMemory)?;
                    b.bytes().fill(0);
                    b.bytes()[..part.len()].copy_from_slice(part);
                    if let Some(at) = st.store.stage_again(id, i, b.bytes())? {
                        writes.push((at, Buf(b)));
                    }
                }
                if writes.len() >= BATCH {
                    st.disks.write(&mut writes).await?;
                    writes.clear();
                }
                id
            }
            (Err(_), What::File(m)) if st.holds(Some(m.id()), m) => {
                st.store.link(m.id(), dir, name)?;
                m.id()
            }
            (Err(_), What::File(m)) => {
                let id = st.store.create(dir, name, Kind::File, w.mode)?;
                if !m.set_id(id) {
                    st.store.remove(dir, name)?;
                    return Err(Error::NoMemory);
                }
                st.files.insert(id, m.clone());
                // Записанное после снимка, пока номера не было, никто не
                // отметил: посмотрит следующая фиксация.
                m.relist();
                id
            }
        };
        match &w.what {
            What::File(_) => _ = modes.insert(id, w.mode),
            _ => {
                let r = st.store.row(id)?;
                if !described(&r, w) {
                    st.store
                        .set_meta(id, w.mode, w.times.mtime, w.times.ctime)?;
                }
            }
        }
    }
    for (id, mode) in modes {
        let r = st.store.row(id)?;
        if r.mode != mode {
            st.store.set_meta(id, mode, r.mtime, r.ctime)?;
        }
    }
    let mut gone = Vec::new();
    let erased = st.store.erase(&mut gone);
    #[cfg(feature = "save-race-test")]
    let erased = match !gone.is_empty() && fs::race_test("fault-erase") {
        true => Err(Error::NoMemory),
        false => erased,
    };
    // И при ошибке: номер уже свободен, и повтор искал бы по нему файл,
    // которого в хранилище нет.
    for id in gone {
        if let Some(m) = st.files.remove(&id) {
            m.set_id(0);
        }
    }
    erased?;
    Ok(writes)
}
