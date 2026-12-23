//! Что изменилось под `/data` после прошлой фиксации и как перенести это в
//! хранилище.
//!
//! Дерево имён помнит изменённые пути (`Tree::take_changes`), файлы — что их
//! писали (`fs::take_changed`): фиксация смотрит только на них, и её время не
//! зависит от числа файлов тома. Сверка ([`apply`]) приводит хранилище к
//! дереву и повторяема: после ошибки посередине следующая доделает начатое.

use super::slices::{self, Slices};
use super::{KERNEL_DIR, KERNEL_FILES, MOUNT, State};
use crate::fs::{self, MemFile, Times};
use crate::storage::Gate;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use wsos_store::{BLOCK, Error, Kind, ROOT, Store, valid_path};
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
    walk_dir(s, String::new(), ROOT)
}

/// Все имена хранилища под каталогом `top` (его путь и номер).
fn walk_dir(s: &Store, top: String, id: u32) -> Result<Vec<(String, u32)>, Error> {
    let mut out: Vec<(String, u32)> = Vec::new();
    let mut dirs: Vec<(String, u32)> = alloc::vec![(top, id)];
    while let Some((path, dir)) = dirs.pop() {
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
            out.push((path, id));
        }
    }
    Ok(out)
}

/// Имена программ, которые могли измениться, и что под ними теперь.
fn programs(st: &State, names: &Changes) -> Result<Vec<Entry>, Error> {
    let mut stored = BTreeSet::new();
    if names.all {
        let all = walk(&st.store)?.into_iter().map(|(path, _)| path);
        stored.extend(all.filter(|p| !reserved(p)));
    }
    let prefix = alloc::format!("{MOUNT}/");
    // Перенесённый каталог дерево помнит одним путём: прежние имена в нём знает
    // хранилище, новые — дерево.
    let trees = || names.trees.iter().filter(|_| !names.all);
    for top in trees().filter_map(|p| p.strip_prefix(&prefix)) {
        if let Ok(id) = st.store.resolve(top)
            && st.store.row(id)?.kind == Kind::Dir
        {
            let inside = walk_dir(&st.store, String::from(top), id)?;
            stored.extend(inside.into_iter().map(|(path, _)| path));
        }
    }
    fs::with(crate::apps::live(), |t| {
        let mut found: Vec<String> = Vec::new();
        let tops = trees().map(String::as_str);
        for top in tops.chain(names.all.then_some(MOUNT)) {
            for (path, _) in t.inside(top) {
                if !crate::memory::heap_allows(2 * path.len() as u64 + 128) {
                    super::commit::no_heap(found.len() as u64, "names", path.len() as u64);
                    return Err(Error::NoMemory);
                }
                found.push(path);
            }
        }
        let mut paths: BTreeSet<&str> = stored.iter().map(String::as_str).collect();
        let logged = names.paths.iter().filter(|_| !names.all);
        paths.extend(found.iter().chain(logged).filter_map(|p| p.strip_prefix(&prefix)));
        // Программа, создавшая тысячи длинных имён, не роняет ядро нехваткой
        // кучи (аудит 2026-12-14, п. 2.2): имя здесь, в указателе хранилища и
        // в журнале.
        let cost = |p: &&str| match st.store.resolve(p) {
            // Имя уже в хранилище: копия здесь и запись о нём.
            Ok(_) => p.len() as u64 + 256,
            Err(_) => p.len() as u64 * 3 + 512,
        };
        let bytes: u64 = paths.iter().map(cost).sum();
        if !crate::memory::heap_allows_many(bytes) {
            super::commit::no_heap(paths.len() as u64, "names", bytes);
            return Err(Error::NoMemory);
        }
        let mut out = Vec::new();
        out.try_reserve_exact(paths.len())
            .map_err(|_| Error::NoMemory)?;
        for path in paths.into_iter().filter(|p| !reserved(p)) {
            let node = t.get(&alloc::format!("{prefix}{path}"));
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
                    mode: n.mode,
                    times,
                })
            });
            if want.is_some() && !valid_path(path) {
                return Err(Error::Invalid("file name"));
            }
            out.push((String::from(path), want));
        }
        Ok(out)
    })
    .map_err(|_| Error::Invalid("no root tree"))?
}

/// Служебные файлы ядра, которые не такие, как в хранилище.
fn kernel(st: &State) -> Result<Vec<Entry>, Error> {
    let dir = KERNEL_DIR.trim_end_matches('/');
    let have = st.store.resolve(dir).ok();
    let want = |what, mode| {
        Some(Want {
            what,
            mode,
            times: Times::default(),
        })
    };
    let mut out = Vec::new();
    let files = KERNEL_FILES.lock();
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

/// Файлы, которые программы удалили: только они освобождают место, когда
/// остальному его не хватает (FAILURES Х3). Переименованный остаётся под
/// прежним именем — данные не теряются.
fn deleted(st: &State, entries: Vec<Entry>) -> Vec<Entry> {
    let file = |w: &Option<Want>| match w {
        Some(Want {
            what: What::File(m),
            ..
        }) => Some(m.id()),
        _ => None,
    };
    let kept: BTreeSet<u32> = entries.iter().filter_map(|(_, w)| file(w)).collect();
    let gone = |(path, want): &Entry| {
        want.is_none()
            && st.store.resolve(path).is_ok_and(|id| {
                let r = st.store.row(id);
                r.is_ok_and(|r| r.kind == Kind::File) && !kept.contains(&id)
            })
    };
    entries.into_iter().filter(gone).collect()
}

/// Снимок изменений: имена и содержимое файлов. `kernel_only` — только
/// служебные файлы ядра и удалённое программами.
pub(super) fn gather(st: &mut State, kernel_only: bool) -> Result<Capture, Error> {
    let mut names = fs::with(crate::apps::live(), |t| t.take_changes())
        .map_err(|_| Error::Invalid("no root tree"))?;
    names.all |= st.lost;
    let mut entries = kernel(st);
    if let Ok(entries) = &mut entries {
        match programs(st, &names) {
            Ok(_) if kernel_only && !super::commit::may_erase() => {}
            Ok(list) if kernel_only => entries.extend(deleted(st, list)),
            Ok(list) => entries.extend(list),
            // Служебным файлам имена программ не помеха.
            Err(_) if kernel_only => {}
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
        names: None,
    };
    if kernel_only {
        put_back(names);
    } else {
        capture.names = Some(names);
    }
    capture.entries = entries?;
    // Дальше программы меняют файлы свободно: снимок берётся сразу весь.
    let mut seen: BTreeSet<usize> = BTreeSet::new();
    for (_, want) in &capture.entries {
        if let Some(Want {
            what: What::File(m),
            ..
        }) = want
            && seen.insert(Arc::as_ptr(m) as usize)
        {
            let fresh = !st.holds(Some(m.id()), m);
            capture.files.push(Captured {
                file: m.clone(),
                seen: m.freeze(fresh),
                fresh,
            });
        }
    }
    let ids = fs::take_changed().ok_or(Error::NoMemory)?;
    let ours: Vec<u32> = match kernel_only {
        true => KERNEL_FILES.lock().iter().map(|(_, m)| m.id()).collect(),
        false => Vec::new(),
    };
    for id in ids {
        let Some(m) = st.files.get(&id) else { continue };
        if kernel_only && !ours.contains(&id) {
            m.relist();
        } else if seen.insert(Arc::as_ptr(m) as usize) {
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

/// Блоки для диска с их местами.
type Blocks = Vec<(u64, Box<[u8; BLOCK]>)>;

/// Приводит имена хранилища к снимку; возвращает записи целей ссылок.
pub(super) async fn apply(st: &mut State, c: &Capture) -> Result<Blocks, Error> {
    let mut writes = Vec::new();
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
                    let mut b = crate::storage::empty_block();
                    b[..part.len()].copy_from_slice(part);
                    if let Some(at) = st.store.stage(id, i, &mut b)? {
                        writes.push((at, b));
                    }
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
    for id in st.store.erase()? {
        if let Some(m) = st.files.remove(&id) {
            m.set_id(0);
        }
    }
    Ok(writes)
}
