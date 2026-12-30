//! Обход деревьев по местам: снимки, удаление снимка, проверка и догон
//! второй половины зеркала.
//!
//! Обход помнит не узлы, а место — файл, страницу и высоту, — и каждый раз
//! спускается от корня. Поэтому между его шагами хранилище можно менять и
//! фиксировать: блок, который всё это время на своём месте, будет пройден, а
//! новые блоки вызывающий видит в фиксациях.
//!
//! Диск читает вызывающий: шаг возвращает [`Progress::Read`], прочитанное
//! отдают `*_feed`. Блоки из ответа читать до следующей фиксации: после неё
//! они могут освободиться.

use crate::journal::Snapshot;
use crate::rows::ROWS;
use crate::store::{
    Index, JOURNAL, MAP, NAMES, Place, Store, TABLE, Table, catalog, fixed, groups,
};
use crate::tree::{MAX_HEIGHT, Nodes};
use crate::{BLOCK, Bitmap, Block, Disk, Error, Ptr, ROOT, Row, pages, push, room};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// Что делать дальше.
#[derive(Debug, PartialEq, Eq)]
pub enum Progress {
    /// Прочитать и отдать в `*_feed`, затем продолжить.
    Read(Vec<Place>),
    /// Очередные блоки; список может быть пуст. Продолжить.
    Blocks(Vec<Place>),
    Done,
}

/// Узлов, которые шаг просит прочитать вперёд: соседей и корней следующих
/// файлов. Мелкие файлы — по узлу на файл, и по одному ожиданию диска на
/// каждый обход десятков тысяч имён шёл бы минутами.
const AHEAD: usize = 128;

/// Открытый снимок: таблица файлов и имена в памяти. Страницы файлов —
/// [`Store::locate_view`], пока снимок не удалён.
pub struct View {
    snapshot: Snapshot,
    tables: [Table; 2],
    /// Прочитанные раньше предыдущих.
    early: BTreeMap<(u8, u32), Box<Block>>,
    index: Option<Index>,
    /// Сколько раз ещё можно попросить чтение ([`Cursor::left`]).
    left: u64,
}

impl View {
    pub(crate) fn new(snapshot: &Snapshot) -> View {
        let mut tables = [Table::new(TABLE), Table::new(NAMES)];
        for (t, i) in tables.iter_mut().zip(&snapshot.inner) {
            t.root = (i.root, i.height);
        }
        View {
            snapshot: snapshot.clone(),
            tables,
            early: BTreeMap::new(),
            index: None,
            left: snapshot
                .inner
                .iter()
                .map(|i| 8 + 4 * u64::from(i.pages))
                .sum(),
        }
    }

    fn loaded(&self) -> bool {
        let mut t = self.tables.iter().zip(&self.snapshot.inner);
        t.all(|(t, i)| t.pages.len() == i.pages as usize)
    }

    fn wanted(&mut self, nodes: &mut Nodes, max: usize) -> Result<Vec<Place>, Error> {
        let mut out: Vec<Place> = Vec::new();
        for (i, t) in self.tables.iter().enumerate() {
            for page in t.pages.len() as u32..self.snapshot.inner[i].pages {
                if out.len() >= max {
                    break;
                }
                if self.early.contains_key(&(i as u8, page)) {
                    continue;
                }
                let place = match nodes.at(t.file, t.root, page.into(), 0)? {
                    Err((at, ptr)) => Place { at, ptr },
                    Ok(p) if p.is_hole() || p.block >= nodes.blocks => {
                        return Err(Error::Corrupt("catalogue page"));
                    }
                    Ok(p) => Place::new(t.file, page, 0, p),
                };
                if out.last() != Some(&place) {
                    push(&mut out, place)?;
                }
            }
        }
        if !out.is_empty() {
            spend(&mut self.left, 1)?;
        }
        Ok(out)
    }

    /// Кладёт открытую страницу каталога.
    fn put(&mut self, place: &Place, data: Box<Block>) -> Result<(), Error> {
        let i = u8::from(place.at.file == NAMES);
        self.early.insert((i, place.at.page), data);
        let t = &mut self.tables[usize::from(i)];
        while let Some(b) = self.early.remove(&(i, t.pages.len() as u32)) {
            push(&mut t.pages, b)?;
        }
        Ok(())
    }

    /// Файлы и корни их деревьев, вместе с внутренними.
    pub(crate) fn roots(&self) -> impl Iterator<Item = (u32, (Ptr, u8))> + '_ {
        (0..).map_while(|n| root(self.tables.each_ref(), n))
    }

    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }

    pub(crate) fn take_index(&mut self) -> Option<Index> {
        self.index.take()
    }

    pub(crate) fn into_tables(self) -> [Table; 2] {
        self.tables
    }

    pub fn row(&self, id: u32) -> Result<Row, Error> {
        self.tables[0].row(id)
    }

    /// Имена каталога по алфавиту.
    pub fn list(&self, dir: u32) -> Result<impl Iterator<Item = (&str, u32)>, Error> {
        let d = self.index.as_ref().and_then(|x| x.get(&dir));
        let d = d.ok_or(Error::Kind)?;
        Ok(d.iter().map(|(n, &(id, _))| (&**n, id)))
    }

    /// Путь от корня, без `/` в начале; ссылки не раскрываются.
    pub fn resolve(&self, path: &str) -> Result<u32, Error> {
        let mut names = path.split('/').filter(|c| !c.is_empty());
        names.try_fold(ROOT, |dir, name| {
            let d = self.index.as_ref().and_then(|x| x.get(&dir));
            let id = d.ok_or(Error::Kind)?.get(name);
            id.map(|&(id, _)| id).ok_or(Error::NotFound)
        })
    }
}

/// Обход испорченного дерева без этого мог бы не кончиться: узлы ведут в одно
/// место или вытесняют друг друга из кэша.
fn spend(left: &mut u64, n: usize) -> Result<(), Error> {
    let rest = left.checked_sub(n as u64);
    *left = rest.ok_or(Error::Corrupt("endless tree"))?;
    Ok(())
}

/// Место обхода.
struct Cursor {
    /// 0 — таблица файлов, 1 — имена, дальше — файлы.
    file: u64,
    page: u64,
    /// Наибольшая высота на этой странице, ещё не пройденная.
    level: u8,
    /// Узел своего дерева, без которого дальше не пойти.
    want: Option<Ptr>,
    /// Узел чужого дерева, без которого шаг не ответит. Прочее из списка
    /// читается вперёд: не прочлось — ещё спросят.
    need: Option<Ptr>,
    /// Непрочитанных узлов: что под ними, неизвестно.
    lost: u64,
    /// Сколько ещё может встретиться блоков и узлов; чтение — за восемь.
    left: u64,
}

impl Cursor {
    fn new(blocks: u64) -> Cursor {
        Cursor {
            file: 0,
            page: 0,
            level: MAX_HEIGHT,
            want: None,
            need: None,
            lost: 0,
            left: 8 * blocks,
        }
    }

    fn jump(&mut self, page: u64) {
        (self.page, self.level) = (page, MAX_HEIGHT);
    }

    /// Прочитать `place` не удалось. Без узла своего дерева обход идёт
    /// дальше, без чужого — нет.
    fn lose(&mut self, place: &Place, span: u64) -> Result<(), Error> {
        if self.want == Some(place.ptr) {
            self.lost += 1;
            self.jump(u64::from(place.at.page) + span);
        } else if self.need == Some(place.ptr) {
            return Err(Error::Corrupt("tree node"));
        }
        Ok(())
    }
}

/// Файл с этим номером обхода и корень его дерева; `None` — файлы кончились.
fn root([table, names]: [&Table; 2], n: u64) -> Option<(u32, (Ptr, u8))> {
    match n {
        0 => Some((TABLE, table.root)),
        1 => Some((NAMES, names.root)),
        _ if n - 2 >= table.pages.len() as u64 * u64::from(ROWS) => None,
        _ => {
            let id = (n - 2) as u32;
            let r = table.row(id);
            Some((id, r.map_or((Ptr::HOLE, 0), |r| (r.root, r.height))))
        }
    }
}

/// Добавляет к чтению корни файлов после `n`: они понадобятся следом.
fn next_roots(
    nodes: &Nodes,
    own: [&Table; 2],
    other: Option<[&Table; 2]>,
    floor: u64,
    n: u64,
    out: &mut Vec<Place>,
) -> Result<(), Error> {
    let most = AHEAD.min(nodes.limit / 4);
    for n in n + 1..n + 1 + 16 * AHEAD as u64 {
        let Some((file, mine)) = root(own, n) else {
            break;
        };
        let there = other.and_then(|o| root(o, n)).map_or((Ptr::HOLE, 0), |r| r.1);
        if out.len() + 1 >= most {
            break;
        }
        if mine.0.is_hole() || mine.0.birth <= floor || mine == there {
            continue;
        }
        for (p, h) in [mine, there] {
            let good = !p.is_hole() && (1..=MAX_HEIGHT).contains(&h) && p.block < nodes.blocks;
            if good && !nodes.has(&p) {
                push(out, Place::new(file, 0, h, p))?;
            }
        }
    }
    Ok(())
}

/// Шаг обхода деревьев `own`: блоки новее `floor`, которых нет на том же
/// месте в `other`, не больше `max` и ещё страниц одного узла.
fn step(
    nodes: &mut Nodes,
    own: [&Table; 2],
    other: Option<[&Table; 2]>,
    floor: u64,
    c: &mut Cursor,
    max: usize,
) -> Result<Progress, Error> {
    let mut out = Vec::new();
    let mut turns = 64 * max;
    'next: while out.len() < max && turns > 0 {
        let Some((file, (top, height))) = root(own, c.file) else {
            if out.is_empty() {
                return Ok(Progress::Done);
            }
            break;
        };
        turns -= 1;
        if top.is_hole() || height > MAX_HEIGHT || c.page >= nodes.span(height) {
            c.file += 1;
            c.jump(0);
            continue;
        }
        spend(&mut c.left, 1)?;
        let there = other.and_then(|o| root(o, c.file));
        let there = there.map_or((Ptr::HOLE, 0), |(_, r)| r);
        let (mut p, mut above) = (top, Vec::new());
        for h in (1..=height).rev() {
            let span = nodes.span(h);
            let start = c.page - c.page % span;
            // Узел, которого нет в кэше: сперва отдать найденное.
            let mut absent = match nodes.at(file, there, start, h)? {
                Ok(q) => Ok(q),
                Err((at, ptr)) => Err(Place { at, ptr }),
            };
            if let Ok(same) = absent {
                if p.is_hole() || p.birth <= floor || p == same {
                    c.jump(start + span);
                    continue 'next;
                }
                if h == 1 && !same.is_hole() && nodes.peek(&same).is_none() {
                    absent = Err(Place::new(file, start as u32, 1, same));
                }
            }
            let same = match absent {
                Ok(same) => same,
                Err(_) if !out.is_empty() => break 'next,
                Err(place) => {
                    (c.want, c.need) = (None, Some(place.ptr));
                    spend(&mut c.left, 8)?;
                    push(&mut out, place)?;
                    next_roots(nodes, own, other, floor, c.file, &mut out)?;
                    return Ok(Progress::Read(out));
                }
            };
            if p.block >= nodes.blocks {
                return Err(Error::Corrupt("pointer out of range"));
            }
            if start == c.page && c.level >= h {
                push(&mut out, Place::new(file, start as u32, h, p))?;
                c.level = h - 1;
            }
            let Some(below) = nodes.children(&p) else {
                if !out.is_empty() {
                    break 'next;
                }
                (c.want, c.need) = (Some(p), None);
                spend(&mut c.left, 8)?;
                push(&mut out, Place::new(file, start as u32, h, p))?;
                // Соседи понадобятся следом.
                let most = AHEAD.min(nodes.limit / 4);
                let first = start - start % nodes.span(h + 1);
                for (i, q) in (0u64..).zip(&above) {
                    let at = first + i * span;
                    let new = !Ptr::is_hole(q) && q.birth > floor && !nodes.has(q);
                    if at > start && new && q.block < nodes.blocks && out.len() < most {
                        push(&mut out, Place::new(file, at as u32, h, *q))?;
                    }
                }
                next_roots(nodes, own, other, floor, c.file, &mut out)?;
                return Ok(Progress::Read(out));
            };
            if h > 1 {
                // Дыры и то, что не новее, — сразу все подряд.
                let span = nodes.span(h - 1);
                let from = ((c.page - start) / span) as usize;
                let skip = |q: &Ptr| q.is_hole() || q.birth <= floor;
                let n = below[from..].iter().take_while(|q| skip(q)).count();
                if n > 0 {
                    c.jump(start + (from + n) as u64 * span);
                }
                let Some(&next) = below.get(from + n) else {
                    continue 'next;
                };
                p = next;
                above = below;
                continue;
            }
            let beside = nodes.children(&same).unwrap_or_default();
            for (i, q) in below.iter().enumerate().skip((c.page - start) as usize) {
                let same = beside.get(i).copied().unwrap_or(Ptr::HOLE);
                if q.is_hole() || q.birth <= floor || *q == same {
                    continue;
                }
                if q.block >= nodes.blocks {
                    return Err(Error::Corrupt("pointer out of range"));
                }
                push(&mut out, Place::new(file, (start + i as u64) as u32, 0, *q))?;
            }
            c.jump(start + span);
        }
    }
    spend(&mut c.left, out.len())?;
    Ok(Progress::Blocks(out))
}

enum Scope {
    /// Все состояния: снимки от старшего, страницы журнала, деревья.
    All { stage: usize, overlay: (u64, u32) },
    /// Блоки снимка, которых нет в `other`.
    Changes { other: Box<View> },
}

/// Обход хранилища ([`Store::walk`], [`Store::scrub`], [`Store::changes`]).
pub struct Walk {
    scope: Scope,
    floor: u64,
    /// Набор снимков, при котором обход начат.
    epoch: u64,
    cursor: Cursor,
    view: Option<Box<View>>,
    done: bool,
}

impl Walk {
    /// Узлы, прочитать которые не удалось: что под ними, не пройдено.
    pub fn lost(&self) -> u64 {
        self.cursor.lost
    }
}

/// Удаление: блоки, которые уйдут с контрольной точкой.
pub(crate) struct Doomed {
    /// Поколение удаляемого снимка; 0 — место, найденное проверкой.
    pub generation: u64,
    /// Поколение снимка, от которого шёл он.
    floor: u64,
    own: Option<Box<View>>,
    /// Снимок, который идёт от него.
    next: Option<Box<View>>,
    /// От него идёт рабочее состояние. Нет и этого — сверять не с кем: всё,
    /// чего не было раньше, только его.
    live: bool,
    cursor: Cursor,
    pub bits: Bitmap,
    pub ready: bool,
}

impl Store {
    pub fn snapshots(&self) -> &[Snapshot] {
        &self.snapshots
    }

    fn find(&self, name: &str) -> Result<usize, Error> {
        let mut all = self.snapshots.iter();
        all.position(|s| s.name == name).ok_or(Error::NotFound)
    }

    // --- чтение снимка

    /// Открывает снимок: звать [`Store::view_next`], пока не вернёт пусто.
    /// Удаляемый — [`Error::NotFound`]: его блоки уйдут посреди чтения.
    pub fn view(&self, name: &str) -> Result<View, Error> {
        let s = &self.snapshots[self.find(name)?];
        if self.doomed.as_ref().is_some_and(|d| d.generation == s.generation) {
            return Err(Error::NotFound);
        }
        Ok(View::new(s))
    }

    /// Что ещё прочитать и отдать в [`Store::view_feed`]; пусто — снимок
    /// открыт.
    pub fn view_next(&mut self, v: &mut View, max: usize) -> Result<Vec<Place>, Error> {
        let out = v.wanted(&mut self.nodes, max)?;
        if out.is_empty() && v.index.is_none() {
            v.index = Some(catalog(&v.tables[0], &v.tables[1])?);
        }
        Ok(out)
    }

    /// `false` — печать не сошлась.
    pub fn view_feed(
        &mut self,
        v: &mut View,
        p: Place,
        mut data: Box<Block>,
    ) -> Result<bool, Error> {
        if p.at.level > 0 {
            return Ok(self.offer(p, data));
        }
        let ok = self.open(&p, &mut data);
        if ok {
            v.put(&p, data)?;
        }
        Ok(ok)
    }

    /// Открывает снимок сразу.
    pub fn open_view<D: Disk + ?Sized>(&mut self, disk: &mut D, name: &str) -> Result<View, Error> {
        let v = self.view(name)?;
        self.load_view(disk, v)
    }

    pub(crate) fn load_view<D: Disk + ?Sized>(&mut self, disk: &mut D, mut v: View) -> Result<View, Error> {
        loop {
            let list = self.view_next(&mut v, 64)?;
            if list.is_empty() {
                return Ok(v);
            }
            for p in list {
                let mut b = Box::new([0u8; BLOCK]);
                disk.read(p.block(), &mut b)?;
                if !self.view_feed(&mut v, p, b)? {
                    return Err(Error::Corrupt("block seal"));
                }
            }
        }
    }

    /// Снимок ещё есть: его блоки на месте.
    pub(crate) fn kept(&self, v: &View) -> bool {
        let g = v.snapshot.generation;
        self.snapshots.iter().any(|s| s.generation == g)
    }

    /// Где лежит страница файла в снимке. Узлы заранее —
    /// [`crate::Need::View`]; снимок удалён — [`Error::NotFound`].
    pub fn locate_view<D: Disk + ?Sized>(
        &mut self,
        disk: &mut D,
        v: &View,
        id: u32,
        page: u32,
    ) -> Result<Option<Place>, Error> {
        if !self.kept(v) {
            return Err(Error::NotFound);
        }
        let r = v.row(id)?;
        if u64::from(page) >= pages(r.len) {
            return Ok(None);
        }
        let p = self.nodes.lookup(disk, id, (r.root, r.height), page)?;
        Ok((!p.is_hole()).then(|| Place::new(id, page, 0, p)))
    }

    // --- удаление

    /// Начинает удаление: искать блоки, которые нужны только этому снимку.
    /// Дальше — [`Store::drop_next`], пока не [`Progress::Done`], и
    /// контрольные точки, пока [`Store::dropping`]: до последней снимок цел и
    /// переживёт сбой. Удаляется по одному.
    ///
    /// Снимок, от которого идут два состояния ([`Store::rewind`]), удалить
    /// нельзя, [`Error::Shared`]: их общие блоки узнаются по его поколению.
    pub fn drop_begin(&mut self, name: &str) -> Result<(), Error> {
        self.idle()?;
        let i = self.find(name)?;
        if self.doomed.is_some() || self.pin.is_some() {
            return Err(Error::Busy);
        }
        let view = |s: &Snapshot| Box::new(View::new(s));
        let own = &self.snapshots[i];
        let live = self.parent == own.generation;
        if self.heirs(own).count() + usize::from(live) > 1 {
            return Err(Error::Shared);
        }
        let next = self.heirs(own).next();
        self.doomed = Some(Doomed {
            generation: own.generation,
            floor: own.parent,
            own: Some(view(own)),
            next: next.map(view),
            live,
            cursor: Cursor::new(self.blocks),
            bits: Bitmap::new(self.blocks)?,
            ready: false,
        });
        Ok(())
    }

    /// Снимки, которые идут от этого.
    pub fn heirs<'a>(&'a self, of: &'a Snapshot) -> impl Iterator<Item = &'a Snapshot> {
        self.snapshots.iter().filter(|s| s.parent == of.generation)
    }

    /// Бросает начатое удаление: снимок остаётся. Поздно, если всё найдено и
    /// фиксация уже идёт: его закончит она или следующая контрольная точка.
    pub fn drop_cancel(&mut self) {
        let late = self.pending && self.doomed.as_ref().is_some_and(|d| d.ready);
        if !late {
            self.doomed = None;
        }
    }

    pub fn dropping(&self) -> bool {
        self.doomed.is_some()
    }

    pub fn drop_next(&mut self, max: usize) -> Result<Progress, Error> {
        self.idle()?;
        let mut d = self.doomed.take().ok_or(Error::NotFound)?;
        let r = self.drop_step(&mut d, max);
        self.doomed = Some(d);
        r
    }

    fn drop_step(&mut self, d: &mut Doomed, max: usize) -> Result<Progress, Error> {
        if d.ready {
            return Ok(Progress::Done);
        }
        for (v, own) in [(&mut d.next, false), (&mut d.own, true)] {
            let Some(v) = v else { continue };
            let list = v.wanted(&mut self.nodes, max)?;
            if !list.is_empty() {
                d.cursor.want = own.then_some(list[0].ptr);
                return Ok(Progress::Read(list));
            }
        }
        let live = [&self.table, &self.names];
        let next = d.next.as_ref().map(|v| v.tables.each_ref());
        let next = next.or(d.live.then_some(live));
        let r = match &d.own {
            Some(v) => {
                let (own, c) = (v.tables.each_ref(), &mut d.cursor);
                step(&mut self.nodes, own, next, d.floor, c, max)?
            }
            None => Progress::Done,
        };
        match &r {
            Progress::Blocks(list) => {
                for p in list {
                    if !self.used.get(p.ptr.block) {
                        return Err(Error::Corrupt("free map"));
                    }
                    d.bits.set(p.ptr.block);
                }
            }
            Progress::Done => {
                (d.ready, d.own, d.next) = (true, None, None);
                self.altered = true;
            }
            Progress::Read(_) => {}
        }
        Ok(r)
    }

    /// Прочитанное для [`Store::drop_next`]; `None` — не читается. Испорчен
    /// сам снимок — он удалится, а место под порчей вернёт
    /// [`Store::scrub`]; испорчен сосед — ошибка, удалять нельзя.
    pub fn drop_feed(&mut self, p: Place, data: Option<Box<Block>>) -> Result<(), Error> {
        let mut d = self.doomed.take().ok_or(Error::NotFound)?;
        let views = [&mut d.next, &mut d.own].into_iter().flatten();
        let v = views.map(|v| &mut **v).find(|v| !v.loaded());
        let r = self.feed(v, &mut d.cursor, p, data);
        if r == Ok(false) {
            // Без таблицы файлов снимка о его блоках не узнать ничего.
            d.own = None;
        }
        self.doomed = Some(d);
        r.map(drop)
    }

    /// `false` — каталог снимка не прочитать.
    fn feed(
        &mut self,
        view: Option<&mut View>,
        c: &mut Cursor,
        p: Place,
        data: Option<Box<Block>>,
    ) -> Result<bool, Error> {
        let Some(v) = view else {
            // Страница каталога, от которого уже отказались, не нужна.
            if p.at.level > 0 && !data.is_some_and(|b| self.offer(p, b)) {
                let span = self.nodes.span(p.at.level);
                c.lose(&p, span)?;
            }
            return Ok(true);
        };
        let ok = match data {
            Some(b) => self.view_feed(v, p, b)?,
            None => false,
        };
        if !ok {
            if c.want.is_none() {
                return Err(Error::Corrupt("catalogue page"));
            }
            c.lost += 1;
        }
        Ok(ok)
    }

    /// Удаляет снимок сразу.
    pub fn drop_snapshot<D: Disk + ?Sized>(
        &mut self,
        disk: &mut D,
        name: &str,
    ) -> Result<(), Error> {
        self.drop_begin(name)?;
        let r = self.drop_all(disk);
        if r.is_err() {
            self.drop_cancel();
        }
        r
    }

    fn drop_all<D: Disk + ?Sized>(&mut self, disk: &mut D) -> Result<(), Error> {
        loop {
            match self.drop_next(256)? {
                Progress::Done => break,
                Progress::Blocks(_) => {}
                Progress::Read(list) => {
                    for p in list {
                        let mut b = Box::new([0u8; BLOCK]);
                        let ok = disk.read(p.block(), &mut b).is_ok();
                        self.drop_feed(p, ok.then_some(b))?;
                    }
                }
            }
        }
        while self.dropping() {
            self.commit(disk, true)?;
        }
        Ok(())
    }

    // --- обходы

    fn new_walk(&self, scope: Scope, floor: u64, view: Option<Box<View>>) -> Walk {
        Walk {
            scope,
            floor,
            epoch: self.epoch,
            cursor: Cursor::new(self.blocks),
            view,
            done: false,
        }
    }

    /// Блоки всех состояний новее поколения `floor`, каждый по разу: данные,
    /// узлы, каталог, но не журнал и не карты ([`Store::spine`]). Снимки
    /// создавать и удалять до конца обхода нельзя: он вернёт [`Error::Busy`].
    pub fn walk(&self, floor: u64) -> Walk {
        let overlay = (0, 0);
        self.new_walk(Scope::All { stage: 0, overlay }, floor, None)
    }

    /// Блоки снимка `new`, которых нет на том же месте в снимке `old`: для
    /// страниц — записанное между ними. Ставшее дырой видно наоборот: `old`
    /// против `new`, у этих мест в `new` блока нет.
    pub fn changes(&self, old: &str, new: &str) -> Result<Walk, Error> {
        let other = Box::new(self.view(old)?);
        let own = Box::new(self.view(new)?);
        Ok(self.new_walk(Scope::Changes { other }, 0, Some(own)))
    }

    /// [`Store::walk`] с начала, который заодно сверяет карту: закончить —
    /// [`Store::scrub_end`].
    pub fn scrub(&mut self) -> Result<Walk, Error> {
        self.idle()?;
        if self.doomed.is_some() || self.pin.is_some() {
            return Err(Error::Busy);
        }
        self.seen = Some(Bitmap::new(self.blocks)?);
        Ok(self.walk(0))
    }

    pub fn walk_next(&mut self, w: &mut Walk, max: usize) -> Result<Progress, Error> {
        if w.epoch != self.epoch {
            return Err(Error::Busy);
        }
        self.idle()?;
        let r = self.walk_step(w, max)?;
        w.done = r == Progress::Done;
        if let (Progress::Blocks(list), Scope::All { .. }) = (&r, &w.scope) {
            for p in list {
                if !self.used.get(p.ptr.block) {
                    return Err(Error::Corrupt("free map"));
                }
                if let Some(s) = &mut self.seen {
                    s.set(p.ptr.block);
                }
            }
        }
        Ok(r)
    }

    fn walk_step(&mut self, w: &mut Walk, max: usize) -> Result<Progress, Error> {
        let (stage, overlay) = match &mut w.scope {
            Scope::Changes { other } => {
                let Some(own) = &mut w.view else {
                    return Ok(Progress::Done);
                };
                for v in [&mut *other, &mut *own] {
                    let list = v.wanted(&mut self.nodes, max)?;
                    if !list.is_empty() {
                        w.cursor.want = None;
                        return Ok(Progress::Read(list));
                    }
                }
                let (own, other) = (own.tables.each_ref(), other.tables.each_ref());
                return step(&mut self.nodes, own, Some(other), 0, &mut w.cursor, max);
            }
            Scope::All { stage, overlay } => (stage, overlay),
        };
        // Не новее снимка, от которого состояние идёт, — уже пройдено с ним.
        let from = self.snapshots.get(*stage).map_or(self.parent, |s| s.parent);
        let floor = w.floor.max(from);
        if let Some(s) = self.snapshots.get(*stage) {
            let mut done = s.generation <= floor;
            if !done {
                let v = w.view.get_or_insert_with(|| Box::new(View::new(s)));
                let list = v.wanted(&mut self.nodes, max)?;
                if !list.is_empty() {
                    w.cursor.want = Some(list[0].ptr);
                    return Ok(Progress::Read(list));
                }
                let (own, c) = (v.tables.each_ref(), &mut w.cursor);
                let r = step(&mut self.nodes, own, None, floor, c, max)?;
                done = r == Progress::Done;
                if !done {
                    return Ok(r);
                }
            }
            *stage += 1;
            w.view = None;
            w.cursor.file = 0;
            w.cursor.jump(0);
            w.cursor.left = 8 * self.blocks;
            return Ok(Progress::Blocks(Vec::new()));
        }
        // Сначала страницы журнала: вольются в дерево раньше, чем до него
        // дойдёт обход, — встретятся там.
        let list = self.overlay_step(w.floor, overlay, max)?;
        if !list.is_empty() {
            return Ok(Progress::Blocks(list));
        }
        let own = [&self.table, &self.names];
        step(&mut self.nodes, own, None, floor, &mut w.cursor, max)
    }

    /// Зафиксированные страницы поверх деревьев; пусто — кончились.
    fn overlay_step(
        &self,
        floor: u64,
        from: &mut (u64, u32),
        max: usize,
    ) -> Result<Vec<Place>, Error> {
        let mut out = Vec::new();
        let inner = [&self.table, &self.names];
        let inner = (0u64..).zip(inner.map(|t| (t.file, &t.overlay)));
        let first = u32::try_from(from.0.saturating_sub(2)).unwrap_or(u32::MAX);
        let live = self.live.range(first..);
        let live = live.map(|(&id, l)| (u64::from(id) + 2, (id, &l.overlay)));
        for (n, (file, over)) in inner.chain(live) {
            if n < from.0 {
                continue;
            }
            if n != from.0 {
                *from = (n, 0);
            }
            for (page, p) in over.since(from.1) {
                if out.len() >= max {
                    return Ok(out);
                }
                from.1 = page.saturating_add(1);
                // Ещё не зафиксированная могла не дойти до диска.
                if !p.is_hole() && p.birth > floor && self.used.get(p.block) {
                    push(&mut out, Place::new(file, page, 0, p))?;
                }
            }
        }
        if out.is_empty() {
            *from = (u64::MAX, 0);
        }
        Ok(out)
    }

    /// Прочитанное для [`Store::walk_next`]; `None` — не читается: обход
    /// пропускает место, [`Walk::lost`] растёт.
    pub fn walk_feed(
        &mut self,
        w: &mut Walk,
        p: Place,
        data: Option<Box<Block>>,
    ) -> Result<(), Error> {
        let other = match &mut w.scope {
            Scope::Changes { other } => Some(other),
            Scope::All { .. } => None,
        };
        let views = other.into_iter().chain(w.view.as_mut());
        let v = views.map(|v| &mut **v).find(|v| !v.loaded());
        let ok = self.feed(v, &mut w.cursor, p, data)?;
        if let Scope::All { stage, .. } = &mut w.scope
            && !ok
        {
            *stage += 1;
            w.view = None;
        }
        Ok(())
    }

    /// Блоки журнала и карты групп новее `floor`: они не в деревьях. Читать
    /// до следующей фиксации.
    pub fn spine(&self, floor: u64) -> Result<Vec<Place>, Error> {
        let mut out = Vec::new();
        room(&mut out, self.chain.len() + self.maps.len())?;
        let chain = self.chain.iter();
        out.extend(chain.map(|&p| Place::new(JOURNAL, 0, 0, p)));
        let maps = (0u32..).zip(&self.maps).filter(|(_, p)| !p.is_hole());
        out.extend(maps.map(|(g, &p)| Place::new(MAP, g, 0, p)));
        out.retain(|p| p.at.birth > floor);
        Ok(out)
    }

    /// Заканчивает [`Store::scrub`]: сколько занятых блоков никому не нужны;
    /// их вернёт следующая фиксация. `None` — сказать нельзя: обход не дошёл
    /// до конца или не всё прочитал. [`Error::Busy`] — сперва зафиксировать
    /// изменения и разобрать удалённое ([`Store::settled`]), затем повторить.
    pub fn scrub_end(&mut self, w: &Walk) -> Result<Option<u64>, Error> {
        self.idle()?;
        if !w.done || w.lost() > 0 || w.epoch != self.epoch || self.doomed.is_some() {
            self.seen = None;
            return Ok(None);
        }
        if self.dirty() || !self.settled() || self.pin.is_some() {
            return Err(Error::Busy);
        }
        let mut bits = Bitmap::new(self.blocks)?;
        let Some(mut seen) = self.seen.take() else {
            return Ok(None);
        };
        for b in (0..groups(self.blocks)).flat_map(|g| fixed(g, self.nodes.wide)) {
            seen.set(b);
        }
        let over = self.live.values().map(|l| &l.overlay);
        let over = over.chain([&self.table.overlay, &self.names.overlay]);
        for p in over
            .flat_map(|o| o.values())
            .chain(self.chain.iter().copied())
        {
            seen.set(p.block);
        }
        bits.merge(&self.used, |_, used| used);
        bits.merge(&seen, |used, seen| used & !seen);
        let n = bits.count;
        if n > 0 {
            self.doomed = Some(Doomed {
                generation: 0,
                floor: 0,
                own: None,
                next: None,
                live: false,
                cursor: Cursor::new(0),
                bits,
                ready: true,
            });
            self.altered = true;
        }
        Ok(Some(n))
    }

    /// Нет удалённых деревьев, которые ещё предстоит разобрать.
    pub fn settled(&self) -> bool {
        self.orphans.is_empty()
    }
}
