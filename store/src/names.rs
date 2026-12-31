//! Имена хранилища в памяти: дерево «каталог → имя в нём», одно на `/files` и
//! `/db`. Перенос каталога переставляет одну запись, сколько бы имён в нём ни
//! было: полные пути нигде не лежат, а их число и длина известны без обхода.

use alloc::collections::{BTreeMap, TryReserveError, btree_map};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::borrow::Borrow;
use core::cmp::Ordering;
use core::ops::Bound;

/// Верхний каталог. Он всегда есть.
const TOP: u64 = 0;
/// Каталог над верхним: его нет.
const NONE: u64 = u64::MAX;
/// Под путь обхода место берётся сразу: длиннее путей в хранилищах нет. Сверх
/// предела имени — каталог загрузки `/db` перед ним.
const PATH: usize = crate::MAX_PATH + 16;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    dir: u64,
    /// Одно с [`Dir::name`].
    name: Arc<str>,
}

/// Поиск по [`Key`] без копии имени.
trait AsKey {
    fn parts(&self) -> (u64, &str);
}

impl AsKey for Key {
    fn parts(&self) -> (u64, &str) {
        (self.dir, &self.name)
    }
}

impl AsKey for (u64, &str) {
    fn parts(&self) -> (u64, &str) {
        *self
    }
}

impl<'a> Borrow<dyn AsKey + 'a> for Key {
    fn borrow(&self) -> &(dyn AsKey + 'a) {
        self
    }
}

impl PartialEq for dyn AsKey + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.parts() == other.parts()
    }
}

impl Eq for dyn AsKey + '_ {}

impl PartialOrd for dyn AsKey + '_ {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Порядок — как у [`Key`].
impl Ord for dyn AsKey + '_ {
    fn cmp(&self, other: &Self) -> Ordering {
        self.parts().cmp(&other.parts())
    }
}

#[derive(Debug, Clone)]
struct Entry<N> {
    /// Номер каталога; 0 — не каталог.
    id: u64,
    node: N,
}

/// Что известно о каталоге без обхода.
#[derive(Debug, Clone)]
struct Dir {
    /// Каталог, в котором он лежит.
    up: u64,
    name: Arc<str>,
    /// Имён внутри, на всю глубину.
    count: u64,
    /// Сумма длин путей внутри, от каталога, без первого `/`.
    bytes: u64,
    /// Не меньше самого длинного из них. После удалений бывает больше.
    deep: usize,
}

/// Имён и сумма длин их путей.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Size {
    pub names: u64,
    pub bytes: u64,
}

/// Почему имени нет.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gone {
    Missing,
    /// Посреди пути — файл.
    NotDir,
}

#[derive(Debug, Clone)]
pub struct Names<N> {
    nodes: BTreeMap<Key, Entry<N>>,
    dirs: BTreeMap<u64, Dir>,
    next: u64,
}

impl<N> Default for Names<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Каталог и имя в нём; каталога в пути нет — `None`.
fn split(path: &str) -> (Option<&str>, &str) {
    match path.rsplit_once('/') {
        Some((dir, name)) => (Some(dir), name),
        None => (None, path),
    }
}

impl<N> Names<N> {
    pub fn new() -> Self {
        let top = Dir { up: NONE, name: Arc::default(), count: 0, bytes: 0, deep: 0 };
        Self {
            nodes: BTreeMap::new(),
            dirs: BTreeMap::from([(TOP, top)]),
            next: TOP + 1,
        }
    }

    /// Имён всего.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    fn at(&self, dir: u64, name: &str) -> Option<&Entry<N>> {
        self.nodes.get(&(dir, name) as &dyn AsKey)
    }

    /// Номер каталога `path`.
    fn dir(&self, path: Option<&str>) -> Result<u64, Gone> {
        let Some(path) = path else {
            return Ok(TOP);
        };
        path.split('/').try_fold(TOP, |dir, name| match self.at(dir, name) {
            None => Err(Gone::Missing),
            Some(e) if e.id == 0 => Err(Gone::NotDir),
            Some(e) => Ok(e.id),
        })
    }

    fn entry(&self, path: &str) -> Result<&Entry<N>, Gone> {
        let (dir, name) = split(path);
        self.at(self.dir(dir)?, name).ok_or(Gone::Missing)
    }

    pub fn find(&self, path: &str) -> Result<&N, Gone> {
        self.entry(path).map(|e| &e.node)
    }

    pub fn get(&self, path: &str) -> Option<&N> {
        self.find(path).ok()
    }

    pub fn contains(&self, path: &str) -> bool {
        self.get(path).is_some()
    }

    /// Есть ли каталог, в котором лежало бы имя `path`.
    pub fn has_parent(&self, path: &str) -> Result<(), Gone> {
        self.dir(split(path).0).map(|_| ())
    }

    /// Есть ли у каталога `path` содержимое.
    pub fn has_children(&self, path: &str) -> bool {
        self.dir(Some(path)).is_ok_and(|d| self.dirs.get(&d).is_some_and(|d| d.count > 0))
    }

    /// Имя `path` со всем, что внутри: сколько имён и какой длины их полные
    /// пути.
    pub fn size(&self, path: &str) -> Size {
        let Ok(e) = self.entry(path) else {
            return Size::default();
        };
        let (count, bytes, _) = self.whole(e.id, path.len());
        Size { names: count, bytes }
    }

    /// То же обо всех именах.
    pub fn total(&self) -> Size {
        let bytes = self.dirs.get(&TOP).map_or(0, |d| d.bytes);
        Size { names: self.nodes.len() as u64, bytes }
    }

    /// Узел с именем длиной `name` и всё внутри — от его каталога: число имён,
    /// сумма длин путей, самый длинный.
    fn whole(&self, id: u64, name: usize) -> (u64, u64, usize) {
        match self.dirs.get(&id).filter(|d| id != 0 && d.count > 0) {
            Some(d) => (
                1 + d.count,
                name as u64 + d.bytes + d.count * (name as u64 + 1),
                name + 1 + d.deep,
            ),
            None => (1, name as u64, name),
        }
    }

    fn grown(&mut self, mut dir: u64, count: u64, mut bytes: u64, mut len: usize) {
        while let Some(d) = self.dirs.get_mut(&dir) {
            d.count += count;
            d.bytes += bytes;
            d.deep = d.deep.max(len);
            bytes += count * (d.name.len() as u64 + 1);
            len += d.name.len() + 1;
            dir = d.up;
        }
    }

    /// Обратное к [`Names::grown`]; самый длинный путь остаётся.
    fn shrunk(&mut self, mut dir: u64, count: u64, mut bytes: u64) {
        while let Some(d) = self.dirs.get_mut(&dir) {
            d.count -= count;
            d.bytes -= bytes;
            bytes += count * (d.name.len() as u64 + 1);
            dir = d.up;
        }
    }

    /// Кладёт имя; каталог для него должен быть, а само оно — свободно.
    pub fn insert(&mut self, path: &str, node: N, is_dir: bool) -> bool {
        let (dir, name) = split(path);
        let Ok(dir) = self.dir(dir) else {
            return false;
        };
        if self.at(dir, name).is_some() {
            return false;
        }
        let mut id = 0;
        let name: Arc<str> = name.into();
        if is_dir {
            id = self.next;
            self.next += 1;
            let new = Dir { up: dir, name: name.clone(), count: 0, bytes: 0, deep: 0 };
            self.dirs.insert(id, new);
        }
        let len = name.len();
        self.nodes.insert(Key { dir, name }, Entry { id, node });
        self.grown(dir, 1, len as u64, len);
        true
    }

    /// Убирает имя; каталог — только пустой.
    pub fn remove(&mut self, path: &str) -> Option<N> {
        let (dir, name) = split(path);
        let dir = self.dir(dir).ok()?;
        let id = self.at(dir, name)?.id;
        if self.whole(id, 0).0 > 1 {
            return None;
        }
        let entry = self.nodes.remove(&(dir, name) as &dyn AsKey)?;
        if id != 0 {
            self.dirs.remove(&id);
        }
        self.shrunk(dir, 1, name.len() as u64);
        Some(entry.node)
    }

    /// Переносит имя на свободное место, каталог — вместе с содержимым.
    /// Перенос в самого себя — отказ.
    pub fn rename(&mut self, from: &str, to: &str) -> bool {
        if to.strip_prefix(from).is_some_and(|r| r.is_empty() || r.starts_with('/')) {
            return false;
        }
        let ((dir, name), (up, new)) = (split(from), split(to));
        let (Ok(dir), Ok(up)) = (self.dir(dir), self.dir(up)) else {
            return false;
        };
        if self.at(up, new).is_some() {
            return false;
        }
        let Some(entry) = self.nodes.remove(&(dir, name) as &dyn AsKey) else {
            return false;
        };
        let (count, bytes, _) = self.whole(entry.id, name.len());
        self.shrunk(dir, count, bytes);
        let new: Arc<str> = new.into();
        if let Some(d) = self.dirs.get_mut(&entry.id).filter(|_| entry.id != 0) {
            (d.up, d.name) = (up, new.clone());
        }
        let (count, bytes, len) = self.whole(entry.id, new.len());
        self.nodes.insert(Key { dir: up, name: new }, entry);
        self.grown(up, count, bytes, len);
        true
    }

    /// Останутся ли пути внутри каталога `path` не длиннее `max`, если его
    /// собственный станет длиной `len`. Обход нужен, только когда ответ неясен
    /// без него; имён больше `most` — `None`.
    pub fn fits(&mut self, path: &str, len: usize, max: usize, most: u64) -> Option<bool> {
        let Ok(id) = self.dir(Some(path)) else {
            return Some(true);
        };
        let d = self.dirs.get(&id)?;
        if d.count == 0 || len + 1 + d.deep <= max {
            return Some(true);
        }
        if d.count > most {
            return None;
        }
        let mut deep = 0;
        let mut walk = self.walk(path, "").ok()?;
        while walk.step() {
            deep = deep.max(walk.path().len() - path.len() - 1);
        }
        self.dirs.get_mut(&id)?.deep = deep;
        Some(len + 1 + deep <= max)
    }

    /// Записи каталога `dir` после имени `name` (и всё, что за ними).
    fn after(&self, dir: u64, name: Option<&str>) -> btree_map::Range<'_, Key, Entry<N>> {
        let key = (dir, name.unwrap_or(""));
        let key = &key as &dyn AsKey;
        let start = match name {
            Some(_) => Bound::Excluded(key),
            None => Bound::Included(key),
        };
        self.nodes.range::<dyn AsKey, _>((start, Bound::Unbounded))
    }

    /// Номер каталога `path`. Он свой у каждого каталога, при переносе не
    /// меняется, а после удаления не достаётся другому.
    pub fn dir_id(&self, path: &str) -> Option<u64> {
        self.dir(Some(path)).ok()
    }

    /// Нынешний путь каталога номер `id`, который был по пути `was`: его или
    /// каталог над ним могли перенести. `None` — каталога больше нет.
    pub fn dir_path(&self, id: u64, was: &str) -> Option<String> {
        if self.dir_id(was) == Some(id) {
            return Some(was.into());
        }
        let mut names = Vec::new();
        let mut dir = self.dirs.get(&id).filter(|_| id != TOP)?;
        while dir.up != NONE {
            names.push(&*dir.name);
            dir = self.dirs.get(&dir.up)?;
        }
        names.reverse();
        Some(names.join("/"))
    }

    /// Имена каталога номер `dir` после `after` по порядку байт: имя, номер
    /// каталога (0 — не каталог), узел.
    pub fn children(&self, dir: u64, after: Option<&str>) -> impl Iterator<Item = (&str, u64, &N)> + use<'_, N> {
        let all = self.after(dir, after).take_while(move |(k, _)| k.dir == dir);
        all.map(|(k, e)| (&*k.name, e.id, &e.node))
    }

    /// Последнее имя внутри каталога, самое глубокое: за ним его имён нет.
    pub fn last(&self, dir: &str) -> Option<(String, &N)> {
        let mut path = String::from(dir);
        let mut id = self.dir(Some(dir)).ok()?;
        let mut found = None;
        loop {
            // Каталоги нумеруются подряд: пустое имя следующего — граница.
            let end = (id + 1, "");
            let range = (Bound::Unbounded, Bound::Excluded(&end as &dyn AsKey));
            let last = self.nodes.range::<dyn AsKey, _>(range).next_back();
            let Some((key, entry)) = last.filter(|(k, _)| k.dir == id) else {
                return found.map(|n| (path, n));
            };
            path.push('/');
            path.push_str(&key.name);
            found = Some(&entry.node);
            if entry.id == 0 {
                return found.map(|n| (path, n));
            }
            id = entry.id;
        }
    }

    /// Обход имён внутри каталога `dir` (пусто — всех), каталог — раньше своего
    /// содержимого. `after` — полный путь, на котором остановился прошлый
    /// обход, или пусто; самого имени уже может не быть.
    pub fn walk(&self, dir: &str, after: &str) -> Result<Walk<'_, N>, TryReserveError> {
        let mut path = String::new();
        path.try_reserve_exact(PATH.max(dir.len()))?;
        path.push_str(dir);
        // Нет каталога — нет и имён в нём.
        let base = self.dir((!dir.is_empty()).then_some(dir)).unwrap_or(NONE);
        let mut walk = Walk {
            names: self,
            base,
            dir: base,
            range: self.after(base, None),
            len: path.len(),
            path,
            enter: None,
            node: None,
        };
        let rest = match dir {
            "" => Some(after),
            dir => after.strip_prefix(dir).and_then(|r| r.strip_prefix('/')),
        };
        for name in rest.unwrap_or("").split('/').filter(|n| !n.is_empty()) {
            let id = self.at(walk.dir, name).map_or(0, |e| e.id);
            if id == 0 {
                walk.range = self.after(walk.dir, Some(name));
                break;
            }
            walk.push(name);
            walk.enter(id);
        }
        Ok(walk)
    }
}

/// Обход имён: [`Walk::step`] переходит к следующему, путь копируется в одно и
/// то же место.
pub struct Walk<'a, N> {
    names: &'a Names<N>,
    base: u64,
    dir: u64,
    range: btree_map::Range<'a, Key, Entry<N>>,
    /// Длина пути каталога `dir`.
    len: usize,
    path: String,
    /// Нынешнее имя — каталог: дальше его содержимое.
    enter: Option<u64>,
    node: Option<&'a N>,
}

impl<'a, N> Walk<'a, N> {
    fn push(&mut self, name: &str) {
        if !self.path.is_empty() {
            self.path.push('/');
        }
        self.path.push_str(name);
    }

    fn enter(&mut self, id: u64) {
        (self.dir, self.len) = (id, self.path.len());
        self.range = self.names.after(id, None);
    }

    /// К следующему имени; `false` — их больше нет.
    pub fn step(&mut self) -> bool {
        match self.enter.take() {
            Some(id) => self.enter(id),
            None => self.path.truncate(self.len),
        }
        loop {
            if let Some((key, entry)) = self.range.next().filter(|(k, _)| k.dir == self.dir) {
                self.push(&key.name);
                self.enter = (entry.id != 0).then_some(entry.id);
                self.node = Some(&entry.node);
                return true;
            }
            self.node = None;
            let up = self.names.dirs.get(&self.dir).map(|d| d.up);
            let Some(up) = up.filter(|_| self.dir != self.base) else {
                return false;
            };
            let (dir, name) = split(&self.path);
            self.range = self.names.after(up, Some(name));
            (self.dir, self.len) = (up, dir.map_or(0, str::len));
            self.path.truncate(self.len);
        }
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn node(&self) -> Option<&'a N> {
        self.node
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec::Vec;

    fn all(n: &Names<u32>, dir: &str, after: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut w = n.walk(dir, after).unwrap();
        while w.step() {
            assert_eq!(n.get(w.path()), w.node());
            out.push(w.path().into());
        }
        assert!(!w.step());
        out
    }

    /// Суммы каталогов — те же, что насчитает обход.
    fn check(n: &Names<u32>) {
        let paths = all(n, "", "");
        assert_eq!(paths.len(), n.len());
        let size = |of: &[&String]| Size {
            names: of.len() as u64,
            bytes: of.iter().map(|p| p.len() as u64).sum(),
        };
        assert_eq!(n.total(), size(&paths.iter().collect::<Vec<_>>()));
        for p in &paths {
            let inside = format!("{p}/");
            let own: Vec<_> = paths.iter().filter(|q| *q == p || q.starts_with(&inside)).collect();
            assert_eq!(n.size(p), size(&own), "{p}");
            assert_eq!(n.has_children(p), own.len() > 1);
            let longest = own.iter().map(|q| q.len()).max().unwrap();
            let e = n.entry(p).unwrap();
            assert!(p.len() - split(p).1.len() + n.whole(e.id, split(p).1.len()).2 >= longest);
        }
        assert_eq!(n.dirs.len(), 1 + n.nodes.values().filter(|e| e.id != 0).count());
    }

    fn tree(paths: &[&str]) -> Names<u32> {
        let mut n = Names::new();
        for (i, p) in paths.iter().enumerate() {
            assert!(n.insert(p.trim_end_matches('/'), i as u32, p.ends_with('/')), "{p}");
        }
        check(&n);
        n
    }

    #[test]
    fn a_directory_moves_with_its_names() {
        let mut n = tree(&["a/", "a/d/", "a/d/x", "a/d/e/", "a/d/e/y", "a/d!", "a/z", "b/"]);
        assert_eq!(n.size("a/d"), Size { names: 4, bytes: 3 + 5 + 5 + 7 });
        assert!(n.rename("a/d", "b/longer"));
        check(&n);
        assert_eq!(n.get("b/longer/e/y"), Some(&4));
        assert_eq!(n.find("a/d/x"), Err(Gone::Missing));
        assert_eq!(n.find("a/z/x"), Err(Gone::NotDir));
        // В себя, на занятое, из ниоткуда и в никуда — отказ без изменений.
        for (from, to) in [("b", "b/c"), ("b", "b"), ("a/z", "a/d!"), ("q", "w"), ("a/z", "q/z"), ("a", "a/z/a")] {
            assert!(!n.rename(from, to), "{from} {to}");
        }
        check(&n);
        assert!(n.remove("b/longer").is_none() && n.remove("b/longer/e/y").is_some());
        assert!(n.remove("b/longer/e").is_some());
        check(&n);
    }

    #[test]
    fn a_walk_goes_on_from_where_it_stopped() {
        let mut n = tree(&["a/", "a/b/", "a/b/c", "a/b/d", "a/b!", "a/e", "f", "g/", "g/h"]);
        let paths = all(&n, "", "");
        assert_eq!(paths, ["a", "a/b", "a/b/c", "a/b/d", "a/b!", "a/e", "f", "g", "g/h"]);
        for i in 0..paths.len() {
            assert_eq!(all(&n, "", &paths[i]), paths[i + 1..], "{}", paths[i]);
        }
        assert_eq!(all(&n, "a/b", ""), ["a/b/c", "a/b/d"]);
        assert_eq!(all(&n, "a/b", "a/b/c"), ["a/b/d"]);
        assert_eq!(all(&n, "nowhere", ""), [""; 0]);
        assert_eq!(all(&n, "f", ""), [""; 0]);
        // Имя, на котором остановились, удалено.
        n.remove("a/b/c");
        assert_eq!(all(&n, "", "a/b/c"), paths[3..]);
        n.remove("a/b/d");
        n.remove("a/b");
        assert_eq!(all(&n, "", "a/b/d"), paths[4..]);
        let a = n.dir_id("a").unwrap();
        let next = |after| n.children(a, after).next();
        assert_eq!(next(None), Some(("b!", 0, &4)));
        assert_eq!(next(Some("b!")), Some(("e", 0, &5)));
        assert_eq!(next(Some("e")), None);
        assert_eq!(n.children(99, None).next(), None);
    }

    #[test]
    fn a_directory_is_found_by_its_number() {
        let mut n = tree(&["a/", "a/d/", "a/d/e/", "a/d/x", "b/"]);
        let [d, e] = ["a/d", "a/d/e"].map(|p| n.dir_id(p).unwrap());
        assert_eq!((n.dir_id("a/d/x"), n.dir_id("a/q")), (None, None));
        assert!(n.rename("a/d", "b/moved") && n.insert("a/d", 9, true) && n.insert("a/d/e", 9, true));
        assert_eq!(n.dir_path(d, "a/d").as_deref(), Some("b/moved"));
        assert_eq!(n.dir_path(e, "a/d/e").as_deref(), Some("b/moved/e"));
        assert_eq!(n.children(d, None).map(|c| c.0).collect::<Vec<_>>(), ["e", "x"]);
        assert_eq!(n.children(d, None).next().map(|c| c.1), Some(e));
        // Удалённый каталог не находится, и номер его больше ничей.
        assert!(n.remove("b/moved/e").is_some() && n.insert("b/moved/e", 9, true));
        assert_eq!(n.dir_path(e, "b/moved/e"), None);
        assert_eq!(n.dir_path(0, "a"), None);
        check(&n);
    }

    #[test]
    fn the_last_name_is_the_deepest() {
        let mut n = tree(&["a/", "a/b/", "a/b/c", "a/d/", "a/d/e/", "b/", "b/x"]);
        let mut left = Vec::new();
        while let Some((p, _)) = n.last("a") {
            assert!(n.remove(&p).is_some(), "{p}");
            left.push(p);
        }
        assert_eq!(left, ["a/d/e", "a/d", "a/b/c", "a/b"]);
        assert!(n.last("b/x").is_none());
        check(&n);
    }

    #[test]
    fn path_length_is_checked_without_a_walk_when_it_can_be() {
        let mut n = tree(&["a/", "a/long-name", "a/b"]);
        assert_eq!(n.fits("a", 10, 19, 0), None);
        assert_eq!(n.fits("a", 10, 19, 2), Some(false));
        assert_eq!(n.fits("a", 10, 19, 9), Some(false));
        assert_eq!(n.fits("a", 10, 19, 0), None);
        // Длинного имени больше нет: обход это узнаёт, дальше он не нужен.
        n.remove("a/long-name");
        assert_eq!(n.fits("a", 10, 19, 0), None);
        assert_eq!(n.fits("a", 10, 19, 1), Some(true));
        assert_eq!(n.fits("a", 10, 19, 0), Some(true));
        assert_eq!(n.fits("a/b", 99, 19, 0), Some(true));
    }

    #[test]
    fn random_changes_keep_the_sums() {
        let mut n = Names::new();
        let mut seed = 7u64;
        let mut rnd = |m: u64| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % m
        };
        for i in 0..4000 {
            let paths = all(&n, "", "");
            let some = |r: u64| paths.get(r as usize).cloned().unwrap_or_default();
            let (a, b) = (some(rnd(60)), some(rnd(60)));
            let new = format!("{b}{}{}", if b.is_empty() { "" } else { "/" }, "n".repeat(1 + rnd(9) as usize));
            match rnd(5) {
                0..=2 if n.len() < 50 => {
                    n.insert(&new, i, rnd(2) == 0);
                }
                3 => {
                    n.rename(&a, &new);
                }
                _ => {
                    n.remove(&a);
                }
            }
            if i % 16 == 0 {
                check(&n);
            }
        }
        check(&n);
    }
}
