//! Хранилище: рабочее состояние, каталог, страницы файлов и монтирование.
//! Фиксация — в `commit.rs`.

use crate::journal::{self, Found, Inner, Op, Orphan, SUPERS, Snapshot, Super};
use crate::pages::{Marks, Pages};
use crate::rows::{self, ROWS};
use crate::tree::{MAX_HEIGHT, Nodes};
use crate::walk::{Doomed, View};
use crate::{
    At, BLOCK, Bitmap, Block, BlockBuf, Disk, Error, GROUP, Guard, Kind, MAX_BLOCKS, MAX_FILE, MIN_BLOCKS,
    Ptr, ROOT, Row, pages, push, room,
};
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

/// Номера внутренних файлов в журнале и печати; номера файлов — меньше.
pub(crate) const TABLE: u32 = u32::MAX;
pub(crate) const NAMES: u32 = u32::MAX - 1;
pub(crate) const JOURNAL: u32 = u32::MAX - 2;
pub(crate) const MAP: u32 = u32::MAX - 3;
const MAX_ID: u32 = u32::MAX - 16;

/// Печать диска не открыть: шифр незнаком или ключ не подошёл.
pub const NO_KEY: Error = Error::Invalid("unknown cipher or another key");
/// Копий карты у группы. Три, а не две: после двух контрольных точек подряд
/// прежняя карта нужна и текущему состоянию, и тому, к которому откатываются.
pub(crate) const COPIES: u64 = 3;
/// Блоков журнала после контрольной точки: монтирование читает их по одному.
pub(crate) const MAX_CHAIN: usize = 512;
/// Страниц поверх деревьев.
pub(crate) const MAX_OVERLAY: usize = 1 << 16;
/// Снимков: столько записей помещается в суперблок.
pub const MAX_SNAPSHOTS: usize = 16;
/// Узлов удалённых деревьев за одну контрольную точку, из них верхних: каждый
/// добавляет в журнал до 170 своих.
const DRAIN: usize = 1024;
const DRAIN_UPPER: usize = 64;
/// Первый мегабайт не занят: сюда пишет тот, кто разметил диск по ошибке, и
/// вторая пара суперблоков не должна вести в затёртое.
const FIRST: u64 = 256;
/// Из них блоки, которых хранилище не касается: ядро держит здесь отчёт о
/// сбое.
pub const SPARE: core::ops::Range<u64> = 2..FIRST;
const READ_BATCH: usize = 256;
/// На диске хранилище другого назначения ([`Store::mount_as`]).
pub const FOREIGN_ROLE: Error = Error::Invalid("a store of another role");

/// Страницы поверх дерева — у файлов, изменённых после контрольной точки.
#[derive(Default)]
pub(crate) struct Live {
    pub overlay: Pages,
    /// Узлы высоты 1 под ними: их перепишет контрольная точка.
    pub leaves: BTreeSet<u32>,
    /// Доля файла в [`Store::folds`].
    pub cost: usize,
}

/// Внутренний файл: страницы в памяти целиком.
pub(crate) struct Table {
    pub file: u32,
    pub pages: Vec<Box<Block>>,
    pub dirty: BTreeSet<u32>,
    pub root: (Ptr, u8),
    pub overlay: Pages,
}

impl Table {
    pub fn new(file: u32) -> Table {
        Table {
            file,
            pages: Vec::new(),
            dirty: BTreeSet::new(),
            root: (Ptr::HOLE, 0),
            overlay: Pages::default(),
        }
    }

    fn grow(&mut self) -> Result<u32, Error> {
        push(&mut self.pages, Box::new([0u8; BLOCK]))?;
        let i = self.pages.len() as u32 - 1;
        self.dirty.insert(i);
        Ok(i)
    }

    pub fn row(&self, id: u32) -> Result<Row, Error> {
        let (page, i) = parts(id);
        let page = self.pages.get(page).ok_or(Error::NotFound)?;
        Row::get(page, i)?.ok_or(Error::NotFound)
    }
}

/// Убираемые имена и страницы таблицы файлов и имён, которые от этого
/// изменятся ([`Store::erased`]).
#[derive(Debug, Clone, Copy, Default)]
pub struct Erased {
    pub names: u64,
    pub pages: u64,
}

/// Каталог и имя → файл и страница имён.
pub(crate) type Index = BTreeMap<u32, BTreeMap<Box<str>, (u32, u32)>>;

/// Изменения файла после последней фиксации.
#[derive(Default)]
pub(crate) struct Change {
    pub cut: Option<u32>,
    pub pages: Marks,
}

pub(crate) struct Pin {
    /// Закреплено состояние этого поколения.
    pub birth: u64,
    /// Его блоки, которые хранилищу больше не нужны.
    pub parked: Vec<u64>,
    /// Из них освобождённые до последней фиксации: состоянию для отката они
    /// уже не нужны.
    pub settled: usize,
}

/// Где лежит страница или узел: читает их сам вызывающий, затем
/// [`Store::open`] или [`Store::offer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    pub(crate) at: At,
    pub(crate) ptr: Ptr,
}

impl Place {
    pub(crate) fn new(file: u32, page: u32, level: u8, ptr: Ptr) -> Place {
        let at = At {
            block: ptr.block,
            birth: ptr.birth,
            file,
            page,
            level,
        };
        Place { at, ptr }
    }

    pub fn block(&self) -> u64 {
        self.ptr.block
    }

    pub fn file(&self) -> u32 {
        self.at.file
    }

    /// Файл и страница, если это данные файла, а не узел и не каталог.
    pub fn data(&self) -> Option<(u32, u32)> {
        let ok = self.at.level == 0 && self.at.file <= MAX_ID;
        ok.then_some((self.at.file, self.at.page))
    }
}

/// Файл закреплённого состояния ([`Store::pin`]).
#[derive(Debug, Clone, Copy)]
pub struct Frozen {
    pub id: u32,
    pub row: Row,
    pin: u64,
}

/// Для чего нужны узлы ([`Store::missing`]).
pub enum Need<'a> {
    /// Страницы файла, по возрастанию.
    Pages(u32, &'a [u32]),
    Checkpoint,
    Frozen(&'a Frozen, &'a [u32]),
    /// Страницы файла в снимке.
    View(&'a View, u32, &'a [u32]),
}

/// Файл и его страницы ([`Store::read_files`]).
pub type FilePages = (u32, Vec<(u32, Box<Block>)>);

/// Что на диске, по суперблокам ([`Store::probe`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// Места суперблоков — нули.
    Blank,
    /// То же, но открытая область ([`crate::open`]) на диске уже есть: разметку
    /// шифрованного хранилища оборвал сбой.
    Started,
    /// Хранилище; поколение новейшего суперблока.
    Store {
        role: u8,
        generation: u64,
        /// Вид печати ([`crate::Guard::id`]).
        guard: u8,
        mirror: Option<Mirror>,
    },
    /// Недописанная половина зеркала: блоки не новее `floor` на ней есть.
    Unfinished { id: [u8; 16], floor: u64 },
    /// Суперблоки наши, но целого нет: чей диск, уже не узнать.
    Damaged,
    /// Чужое.
    Other,
}

/// Половина зеркала.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mirror {
    pub id: [u8; 16],
    /// Осталась одна после этого поколения; 0 — пара в сборе. Половина без
    /// этой отметки могла выпасть первой: одной ей писать нельзя.
    pub alone: u64,
}

impl Super {
    fn half(&self) -> Option<Mirror> {
        (self.mirror != [0; 16]).then_some(Mirror {
            id: self.mirror,
            alone: self.alone,
        })
    }
}

pub struct Store {
    pub(crate) blocks: u64,
    pub(crate) generation: u64,
    /// Наибольшее поколение, чей суперблок мог дойти до диска.
    pub(crate) attempted: u64,
    pub(crate) slot: usize,
    rolled_back: bool,
    /// После монтирования ещё не было фиксации: блоки прежнего состояния
    /// числятся свободными.
    pub(crate) fresh: bool,
    pub(crate) nodes: Nodes,
    pub(crate) table: Table,
    pub(crate) names: Table,
    index: Index,
    /// Ниже свободных мест в таблице файлов нет.
    free_row: u32,
    /// Страница имён, куда добавляли последний раз.
    name_page: u32,
    /// Занято байт на страницах имён, у первых из них ([`Store::add_name`]).
    name_fill: Vec<u16>,
    pub(crate) live: BTreeMap<u32, Live>,
    pub(crate) overlaid: usize,
    pub(crate) leaves: usize,
    /// Сколько блоков под узлы файлов может взять контрольная точка.
    pub(crate) folds: usize,
    /// Усечено страниц после контрольной точки: их место вернёт она.
    pub(crate) cut: u64,
    pub(crate) orphans: Vec<Orphan>,
    /// Из них ещё не в журнале.
    pub(crate) new_orphans: Vec<Orphan>,
    pub(crate) changes: BTreeMap<u32, Change>,
    pub(crate) head: Ptr,
    pub(crate) chain: Vec<Ptr>,
    /// Из них блоков самой контрольной точки.
    pub(crate) base: usize,
    /// Блоки зафиксированного состояния: это и пишут карты групп.
    pub(crate) used: Bitmap,
    /// Не заняты состоянием, но брать нельзя: выделены после фиксации,
    /// остывают, закреплены, удержаны планом.
    pub(crate) busy: Bitmap,
    pub(crate) staged: Vec<u64>,
    /// Блоки, которые рабочее состояние больше не использует: номер и
    /// поколение.
    pub(crate) released: Vec<(u64, u64)>,
    /// Освобождены последней фиксацией: нужны состоянию для отката.
    pub(crate) cooling: Vec<u64>,
    pub(crate) held: Vec<u64>,
    /// Отпущены [`Store::unpin`], но нужны состоянию для отката.
    pub(crate) late: Vec<u64>,
    pub(crate) pin: Option<Pin>,
    pub(crate) maps: Vec<Ptr>,
    /// Группы, чья карта на диске отстала.
    pub(crate) stale: BTreeSet<u32>,
    cursor: u64,
    pub(crate) pending: bool,
    pub(crate) altered: bool,
    pub(crate) grown: bool,
    /// По возрастанию поколения.
    pub(crate) snapshots: Vec<Snapshot>,
    /// Поколение снимка, от которого идёт состояние: общие блоки у состояния
    /// есть с ним и его предками. 0 — такого нет.
    pub(crate) parent: u64,
    /// Меняется вместе с набором снимков.
    pub(crate) epoch: u64,
    pub(crate) doomed: Option<Doomed>,
    /// Блоки удалённого снимка остывают, как `cooling`.
    pub(crate) thaw: Option<Bitmap>,
    /// Блоки, которые встретила проверка или выделили после её начала.
    pub(crate) seen: Option<Bitmap>,
    pub(crate) mirror: Option<Mirror>,
    pub(crate) role: u8,
    /// Файлы, с которых сняли последнее имя ([`Store::unname`]).
    pub(crate) nameless: BTreeSet<u32>,
    /// О ненужности этих блоков диск уже знает, и место, откуда искать
    /// остальные ([`Store::trim_next`]).
    told: Option<(Bitmap, u64)>,
}

pub(crate) fn groups(blocks: u64) -> u64 {
    blocks.div_ceil(GROUP)
}

/// Место копии карты: начало группы, а в группе 0 — после второй пары
/// суперблоков.
pub(crate) fn map_block(group: u64, copy: u64) -> u64 {
    copy + if group == 0 {
        SUPERS[1][1] + 1
    } else {
        group * GROUP
    }
}

/// Постоянные блоки группы; `open` — на диске есть место под открытую область.
pub(crate) fn fixed(group: u64, open: bool) -> impl Iterator<Item = u64> {
    let area = open.then(crate::open::blocks).into_iter().flatten();
    let first = (0..FIRST).chain(SUPERS.map(|s| s[1])).chain(area);
    let first = first.filter(move |_| group == 0);
    first.chain((0..COPIES).map(move |c| map_block(group, c)))
}

/// Страница таблицы и место в ней.
pub(crate) fn parts(id: u32) -> (usize, u32) {
    ((id / ROWS) as usize, id % ROWS)
}

impl Store {
    fn empty(guard: Box<dyn Guard + Send>, blocks: u64) -> Result<Store, Error> {
        let mut s = Store {
            blocks: 0,
            generation: 0,
            attempted: 0,
            slot: 1,
            rolled_back: false,
            fresh: false,
            nodes: Nodes::new(guard, 0),
            table: Table::new(TABLE),
            names: Table::new(NAMES),
            index: BTreeMap::new(),
            free_row: 0,
            name_page: 0,
            name_fill: Vec::new(),
            live: BTreeMap::new(),
            overlaid: 0,
            leaves: 0,
            folds: 0,
            cut: 0,
            orphans: Vec::new(),
            new_orphans: Vec::new(),
            changes: BTreeMap::new(),
            head: Ptr::HOLE,
            chain: Vec::new(),
            base: 0,
            used: Bitmap::new(0)?,
            busy: Bitmap::new(0)?,
            staged: Vec::new(),
            released: Vec::new(),
            cooling: Vec::new(),
            late: Vec::new(),
            held: Vec::new(),
            pin: None,
            maps: Vec::new(),
            stale: BTreeSet::new(),
            cursor: 0,
            pending: false,
            altered: false,
            grown: false,
            snapshots: Vec::new(),
            parent: 0,
            epoch: 0,
            doomed: None,
            thaw: None,
            seen: None,
            mirror: None,
            role: 0,
            nameless: BTreeSet::new(),
            told: None,
        };
        s.extend(blocks)?;
        Ok(s)
    }

    /// Занимает место до `blocks`: карты новых групп и их постоянные блоки.
    fn extend(&mut self, blocks: u64) -> Result<(), Error> {
        let (from, to) = (groups(self.blocks), groups(blocks));
        self.used.grow(blocks)?;
        self.busy.grow(blocks)?;
        let doomed = self.doomed.as_mut().map(|d| &mut d.bits);
        let told = self.told.as_mut().map(|t| &mut t.0);
        let maps = [self.seen.as_mut(), self.thaw.as_mut(), doomed, told];
        maps.into_iter()
            .flatten()
            .try_for_each(|b| b.grow(blocks))?;
        room(&mut self.maps, (to - from) as usize)?;
        for g in from..to {
            self.maps.push(Ptr::HOLE);
            for b in fixed(g, self.nodes.wide) {
                self.used.set(b);
            }
            self.stale.insert(g as u32);
        }
        self.blocks = blocks;
        self.nodes.blocks = blocks;
        Ok(())
    }

    /// Блоков, которыми хранилище может пользоваться: хвост, куда не
    /// помещаются карты группы, отбрасывается.
    fn usable(disk: u64) -> u64 {
        let n = disk.min(MAX_BLOCKS);
        if n % GROUP <= COPIES {
            n - n % GROUP
        } else {
            n
        }
    }

    /// Пусты ли места суперблоков и открытой области: только такой диск можно
    /// размечать.
    pub fn blank<D: Disk + ?Sized>(disk: &mut D) -> Result<bool, Error> {
        let mut b = [0u8; BLOCK];
        for at in SUPERS.into_iter().flatten() {
            if at >= disk.blocks() {
                continue;
            }
            disk.read(at, &mut b)?;
            if b.iter().any(|&x| x != 0) {
                return Ok(false);
            }
        }
        Ok(!crate::open::marked(disk)?)
    }

    /// Новое хранилище с пустым корневым каталогом.
    pub fn format<D: Disk + ?Sized>(
        disk: &mut D,
        guard: Box<dyn Guard + Send>,
    ) -> Result<Store, Error> {
        Self::format_as(disk, guard, 0)
    }

    /// [`Store::format`] с назначением диска: его видно, не монтируя
    /// ([`Probe::Store`]), и диск одного назначения не примут за другой.
    pub fn format_as<D: Disk + ?Sized>(
        disk: &mut D,
        guard: Box<dyn Guard + Send>,
        role: u8,
    ) -> Result<Store, Error> {
        let blocks = Self::usable(disk.blocks());
        if blocks < MIN_BLOCKS {
            return Err(Error::Invalid("disk too small"));
        }
        for b in SUPERS.into_iter().flatten() {
            disk.write(b, &[0u8; BLOCK])?;
        }
        let mut s = Store::empty(guard, blocks)?;
        s.role = role;
        s.table.grow()?;
        s.put_row(ROOT, Some(&Row::new(Kind::Dir, 0o755)));
        s.index.insert(ROOT, BTreeMap::new());
        s.commit(disk, true)?;
        Ok(s)
    }

    /// Монтирует хранилище: `None` — диск пуст. Новейшее состояние испорчено —
    /// берётся прежнее ([`Store::rolled_back`]); ошибка чтения или нехватка
    /// памяти — ошибка монтирования, а не повод откатиться. `guard` — печать
    /// по её виду и закрытому ключу из суперблока; `None` — [`NO_KEY`].
    pub fn mount<D: Disk + ?Sized>(
        disk: &mut D,
        guard: impl Fn(u8, &[u8]) -> Option<Box<dyn Guard + Send>>,
    ) -> Result<Option<Store>, Error> {
        Self::mount_role(disk, None, guard)
    }

    /// [`Store::mount`] диска с назначением `role`; у другого — ошибка.
    /// Назначение берётся из тех же суперблоков, что и состояние: отдельный
    /// опрос до монтирования мог сорваться или прочесть другое.
    pub fn mount_as<D: Disk + ?Sized>(
        disk: &mut D,
        role: u8,
        guard: impl Fn(u8, &[u8]) -> Option<Box<dyn Guard + Send>>,
    ) -> Result<Option<Store>, Error> {
        Self::mount_role(disk, Some(role), guard)
    }

    fn mount_role<D: Disk + ?Sized>(
        disk: &mut D,
        role: Option<u8>,
        guard: impl Fn(u8, &[u8]) -> Option<Box<dyn Guard + Send>>,
    ) -> Result<Option<Store>, Error> {
        if disk.blocks() < MIN_BLOCKS {
            return Err(Error::Invalid("disk too small"));
        }
        let (supers, rest) = Self::supers(disk)?;
        if role.is_some_and(|role| supers.iter().any(|(_, s)| s.role != role)) {
            return Err(FOREIGN_ROLE);
        }
        if supers.is_empty() {
            return match rest {
                Rest::Zero => Ok(None),
                Rest::Unfinished(_) => Err(Error::Invalid("unfinished mirror copy")),
                Rest::Damaged => Err(Error::Corrupt("all superblocks are damaged")),
                Rest::Foreign => Err(Error::Corrupt("no valid superblock")),
            };
        }
        let mut last = Error::Corrupt("no valid superblock");
        for (i, (slot, s)) in supers.iter().enumerate() {
            let cipher = guard(s.guard, &s.keys).ok_or(NO_KEY)?;
            if s.stamped(&*cipher).stamp != s.stamp {
                last = Error::Corrupt("superblock stamp");
                continue;
            }
            match Self::load(disk, *slot, s, cipher) {
                Ok(mut v) => {
                    v.rolled_back = i > 0;
                    if let Some((slot, s)) = supers.get(i + 1)
                        && let Some(cipher) = guard(s.guard, &s.keys)
                        && s.stamped(&*cipher).stamp == s.stamp
                    {
                        v.hold_previous(disk, *slot, s, cipher)?;
                    }
                    return Ok(Some(v));
                }
                Err(e @ Error::Corrupt(_)) => last = e,
                Err(e) => return Err(e),
            }
        }
        Err(last)
    }

    /// Целые суперблоки, от новейшего, и что на остальных местах.
    ///
    /// Нечитаемое место — ошибка, если второе место того же слота не говорит,
    /// что в нём было: там могло лежать состояние новее остальных. Оба места
    /// пишутся одной фиксацией, и до сброса обоих она не подтверждена.
    pub(crate) fn supers<D: Disk + ?Sized>(
        disk: &mut D,
    ) -> Result<(Vec<(usize, Super)>, Rest), Error> {
        let mut supers: Vec<(usize, Super)> = Vec::new();
        let mut rest = Rest::Zero;
        let mut b = [0u8; BLOCK];
        for (slot, places) in SUPERS.into_iter().enumerate() {
            let (mut known, mut unread) = (false, false);
            for at in places {
                match disk.read(at, &mut b) {
                    Ok(()) => {}
                    Err(Error::Io) => {
                        unread = true;
                        continue;
                    }
                    Err(e) => return Err(e),
                }
                let found = Super::decode(&b);
                known |= matches!(found, Found::Super(_));
                rest = match (found, rest) {
                    (Found::Super(s), _) if s.unfinished => Rest::Unfinished(s),
                    (Found::Super(s), rest) => {
                        if !supers.iter().any(|(_, t)| *t == s) {
                            push(&mut supers, (slot, s))?;
                        }
                        rest
                    }
                    (_, r @ Rest::Unfinished(_)) => r,
                    (Found::Damaged, _) | (_, Rest::Damaged) => Rest::Damaged,
                    (Found::Foreign, _) | (_, Rest::Foreign) => Rest::Foreign,
                    (Found::Zero, Rest::Zero) => Rest::Zero,
                };
            }
            if unread && !known {
                return Err(Error::Unread(places));
            }
        }
        supers.sort_by_key(|(_, s)| core::cmp::Reverse(s.generation));
        Ok((supers, rest))
    }

    /// Что на диске, не монтируя.
    pub fn probe<D: Disk + ?Sized>(disk: &mut D) -> Result<Probe, Error> {
        if disk.blocks() < MIN_BLOCKS {
            return Err(Error::Invalid("disk too small"));
        }
        let (supers, rest) = Self::supers(disk)?;
        Ok(match (supers.first(), rest) {
            (Some((_, s)), _) => Probe::Store {
                role: s.role,
                generation: s.generation,
                guard: s.guard,
                mirror: s.half(),
            },
            (None, Rest::Unfinished(s)) => Probe::Unfinished {
                id: s.mirror,
                floor: s.generation,
            },
            (None, Rest::Zero) if crate::open::marked(disk)? => Probe::Started,
            (None, Rest::Zero) => Probe::Blank,
            (None, Rest::Damaged) => Probe::Damaged,
            (None, Rest::Foreign) => Probe::Other,
        })
    }

    /// Блоки прежнего состояния, свободные в этом: до следующей фиксации к
    /// нему ещё можно вернуться, и занимать их нельзя — как и без
    /// перезапуска. Не читается само прежнее состояние — держать нечего.
    fn hold_previous<D: Disk + ?Sized>(
        &mut self,
        disk: &mut D,
        slot: usize,
        s: &Super,
        guard: Box<dyn Guard + Send>,
    ) -> Result<(), Error> {
        let mut old = match Self::outline(disk, slot, s, guard) {
            Ok((old, _)) => old.used,
            Err(Error::NoMemory) => return Err(Error::NoMemory),
            Err(_) => return Ok(()),
        };
        old.grow(self.blocks)?;
        old.merge(&self.used, |old, used| old & !used);
        if old.count > 0 {
            self.busy.merge(&old, |_, old| old);
            self.thaw = Some(old);
        }
        Ok(())
    }

    fn load<D: Disk + ?Sized>(
        disk: &mut D,
        slot: usize,
        s: &Super,
        guard: Box<dyn Guard + Send>,
    ) -> Result<Store, Error> {
        let (mut st, inner) = Self::outline(disk, slot, s, guard)?;
        for (t, i) in [&mut st.table, &mut st.names].into_iter().zip(inner) {
            t.root = (i.root, i.height);
            load_table(t, i.pages, &mut st.nodes, disk)?;
        }
        st.check_catalog()?;
        st.count_live();
        Ok(st)
    }

    /// Журнал и карты состояния: что занято, но ещё без каталога.
    fn outline<D: Disk + ?Sized>(
        disk: &mut D,
        slot: usize,
        s: &Super,
        guard: Box<dyn Guard + Send>,
    ) -> Result<(Store, [Inner; 2]), Error> {
        if s.blocks < MIN_BLOCKS
            || s.blocks > disk.blocks()
            || Self::usable(s.blocks) != s.blocks
            || s.generation > u64::MAX / 2
            || s.alone > s.generation
        {
            return Err(Error::Corrupt("superblock"));
        }
        let mut last = 0;
        for x in &s.snapshots {
            let fine = |i: &Inner| tall(i.height, &i.root) && u64::from(i.pages) < s.blocks;
            let order = last < x.generation && x.generation < s.generation;
            if !order || !x.inner.iter().all(fine) {
                return Err(Error::Corrupt("snapshot"));
            }
            last = x.generation;
        }
        let mut st = Store::empty(guard, s.blocks)?;
        (st.generation, st.attempted, st.slot) = (s.generation, s.generation, slot);
        st.fresh = true;
        st.head = s.head;
        st.mirror = s.half();
        st.role = s.role;
        st.snapshots.clone_from(&s.snapshots);
        st.parent = s.parent;
        st.stale.clear();
        let mut b = [0u8; BLOCK];
        let mut records = Vec::new();
        let mut births = Vec::new();
        let mut next = Some(s.head);
        let mut near = Near::default();
        while let Some(p) = next {
            // Поколения в цепочке не растут: кольца быть не может.
            if births.last().is_some_and(|&b| p.birth > b)
                || st.chain.iter().any(|q| q.block == p.block)
            {
                return Err(Error::Corrupt("journal order"));
            }
            if p.block >= st.blocks {
                return Err(Error::Corrupt("pointer out of range"));
            }
            near.read(disk, p.block, &mut b)?;
            if !st.nodes.open((JOURNAL, 0, 0), &p, &mut b) {
                return Err(Error::Corrupt("journal seal"));
            }
            let r = journal::decode(&b, st.nodes.wide)?;
            push(&mut st.chain, p)?;
            push(&mut births, p.birth)?;
            next = r.prev;
            push(&mut records, r)?;
        }
        st.base = births.iter().filter(|&b| Some(b) == births.last()).count();
        let inner = records[0].inner;
        // От контрольной точки к новейшему: карты групп, затем изменения.
        for r in records.iter().rev() {
            r.ops.iter().try_for_each(|op| st.replay(op))?;
        }
        drop(records);
        st.read_maps(disk)?;
        st.claim_journal()?;
        Ok((st, inner))
    }

    fn replay(&mut self, op: &Op) -> Result<(), Error> {
        match *op {
            Op::Map(g, p) => {
                let slot = self.maps.get_mut(g as usize);
                let slot = slot.ok_or(Error::Corrupt("map group"))?;
                if !(0..COPIES).any(|c| map_block(g.into(), c) == p.block) {
                    return Err(Error::Corrupt("map place"));
                }
                *slot = p;
            }
            Op::Orphan(o) => {
                if !tall(o.height, &o.ptr) || o.ptr.is_hole() {
                    return Err(Error::Corrupt("tree height"));
                }
                push(&mut self.orphans, o)?;
            }
            Op::Cut(file, page) => {
                let l = self.live.entry(file).or_default();
                l.overlay.cut(page);
            }
            Op::Page(file, page, p) => {
                let overlay = match file {
                    TABLE => &mut self.table.overlay,
                    NAMES => &mut self.names.overlay,
                    _ => &mut self.live.entry(file).or_default().overlay,
                };
                overlay.insert(page, p);
            }
        }
        Ok(())
    }

    fn read_maps<D: Disk + ?Sized>(&mut self, disk: &mut D) -> Result<(), Error> {
        for first in (0..self.maps.len()).step_by(READ_BATCH) {
            let n = READ_BATCH.min(self.maps.len() - first);
            let mut batch = Vec::new();
            for p in &self.maps[first..first + n] {
                if p.is_hole() {
                    return Err(Error::Corrupt("group without a map"));
                }
                push(&mut batch, (p.block, Box::new([0u8; BLOCK])))?;
            }
            disk.read_many(&mut batch)?;
            for (i, (_, mut b)) in batch.into_iter().enumerate() {
                let g = first + i;
                if !self.nodes.open((MAP, g as u32, 0), &self.maps[g], &mut b) {
                    return Err(Error::Corrupt("group map seal"));
                }
                for (w, bits) in b.as_chunks::<8>().0.iter().enumerate() {
                    let mut bits = crate::u64_at(bits, 0);
                    while bits != 0 {
                        let bit = u64::from(bits.trailing_zeros());
                        let at = g as u64 * GROUP + w as u64 * 64 + bit;
                        if at >= self.blocks {
                            return Err(Error::Corrupt("group map"));
                        }
                        self.used.set(at);
                        bits &= bits - 1;
                    }
                }
            }
        }
        Ok(())
    }

    /// Занятое после контрольной точки: блоки журнала и страницы поверх.
    fn claim_journal(&mut self) -> Result<(), Error> {
        let over = self.live.values().map(|l| &l.overlay);
        let over = over.chain([&self.table.overlay, &self.names.overlay]);
        let over = over.flat_map(|o| o.values()).map(|p| p.block);
        let chain = self.chain.iter().map(|p| p.block);
        for b in over.filter(|&b| b != 0).chain(chain) {
            if b >= self.blocks {
                return Err(Error::Corrupt("pointer out of range"));
            }
            if self.used.set(b) {
                self.stale.insert((b / GROUP) as u32);
            }
        }
        Ok(())
    }

    /// Имена, таблица файлов и страницы журнала согласованы.
    fn check_catalog(&mut self) -> Result<(), Error> {
        self.index = catalog(&self.table, &self.names)?;
        let bad = Error::Corrupt("page beyond the end of the file");
        for (&id, l) in &self.live {
            // Удалённый файл мог оставить в журнале только усечение.
            let end = self.row(id).map_or(0, |r| pages(r.len));
            let last = l.overlay.last();
            if last.is_some_and(|p| u64::from(p) >= end) {
                return Err(bad);
            }
        }
        Ok(())
    }

    fn count_live(&mut self) {
        let fan = self.nodes.fan() as u32;
        let mut live = core::mem::take(&mut self.live);
        live.retain(|&id, _| self.row(id).is_ok());
        for (&id, l) in &mut live {
            // Не `collect`: он собрал бы весь список во временный `Vec`.
            for p in l.overlay.keys() {
                l.leaves.insert(p / fan);
            }
            self.overlaid += l.overlay.len();
            self.leaves += l.leaves.len();
            l.cost = self.fold_cost(Some(id), 0, l.leaves.len() as u64) as usize;
            self.folds += l.cost;
        }
        self.live = live;
    }

    // --- сведения

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// После монтирования ещё не было фиксации: какие блоки держит прежнее
    /// состояние, неизвестно, и [`Store::trim_begin`] откажет.
    pub fn fresh(&self) -> bool {
        self.fresh
    }

    /// Новейшее состояние оказалось испорчено, смонтировано прежнее:
    /// подтверждённая фиксация потеряна.
    pub fn rolled_back(&self) -> bool {
        self.rolled_back
    }

    /// Есть изменения после последней фиксации.
    pub fn dirty(&self) -> bool {
        self.altered || !self.changes.is_empty() || !self.released.is_empty()
    }

    /// Блоков всего и занятых зафиксированным состоянием.
    pub fn capacity(&self) -> (u64, u64) {
        (self.blocks, self.used.count)
    }

    /// Свободно сейчас; место удалённого и усечённого вернёт сюда
    /// контрольная точка ([`Store::reclaimable`]).
    pub fn free(&self) -> u64 {
        self.blocks - self.used.count - self.busy.count
    }

    /// Освобождённое последней фиксацией ещё нужно для отката на прежнюю:
    /// свободным его сделает следующая.
    pub fn retained(&self) -> u64 {
        self.busy.count
    }

    /// Есть место, которое вернёт контрольная точка: удалённое, усечённое или
    /// переписанное. Свободным оно станет со следующей фиксацией после неё.
    pub fn waste(&self) -> bool {
        self.cut > 0 || self.overlaid > 0 || !self.orphans.is_empty()
    }

    /// Хватит ли места на изменения: `pages` страниц, `nodes` блоков под узлы
    /// (сумма [`Store::fold_cost`]), `files` файлов и `names` действий с
    /// именами. Если да, ни одно из них не откажет посередине.
    pub fn fits(&self, pages: u64, nodes: u64, files: u64, names: u64) -> bool {
        self.fits_erasing(pages, nodes, files, names, Erased::default())
    }

    /// [`Store::fits`] и для имён, которые заодно уберут.
    pub fn fits_erasing(
        &self,
        pages: u64,
        nodes: u64,
        files: u64,
        names: u64,
        erased: Erased,
    ) -> bool {
        // Больше страниц таблицы и имён, чем есть и прибавится, не изменить:
        // строк в странице 32, имён наибольшей длины — 15.
        let inner = (self.table.pages.len() + self.names.pages.len()) as u64;
        let grown = files / u64::from(ROWS) + names / 8 + 3;
        let inner = (3 * names + files + erased.pages).min(inner + grown);
        let ops = pages + 2 * files + names + 2 * erased.names + inner;
        let journal = ops / journal::capacity(self.nodes.wide) as u64 + 2;
        self.free() > self.reserve() + pages + nodes + 4 * inner + journal
    }

    /// Что изменится, если убрать имена `paths`. Страницы — сами, а не худший
    /// случай: удалённые подряд имена обычно и лежат рядом, а на полном томе от
    /// оценки зависит, сколько их поместится в одну фиксацию.
    pub fn erased<'a>(&self, paths: impl Iterator<Item = &'a str>) -> Erased {
        let (mut rows, mut names) = (BTreeSet::new(), BTreeSet::new());
        let mut count = 0;
        for path in paths {
            let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
            let dir = self.resolve(dir).ok().and_then(|d| self.index.get(&d));
            if let Some(&(id, page)) = dir.and_then(|d| d.get(name)) {
                count += 1;
                rows.insert(parts(id).0);
                names.insert(page);
            }
        }
        Erased {
            names: count,
            pages: (rows.len() + names.len()) as u64,
        }
    }

    /// Сколько блоков под узлы оставить файлу длиной `len`, в котором
    /// изменятся страницы под `leaves` узлами; `id` — он уже есть. Файл не
    /// выше одного узла — это он сам и место на повтор неудавшейся фиксации;
    /// у прочих над каждым изменённым — до трёх.
    pub fn fold_cost(&self, id: Option<u32>, len: u64, leaves: u64) -> u64 {
        let old = id.and_then(|id| self.row(id).ok());
        let (height, before) = old.map_or((0, 0), |r| (r.height, r.len));
        if height <= 1 && pages(len.max(before)) <= self.nodes.fan() {
            2
        } else {
            4 * leaves + 4
        }
    }

    /// Пересчитывает долю файла в [`Store::folds`].
    fn weigh(&mut self, id: u32) {
        let Some(l) = self.live.get(&id) else {
            return;
        };
        let cost = self.fold_cost(Some(id), 0, l.leaves.len() as u64) as usize;
        if let Some(l) = self.live.get_mut(&id) {
            self.folds = self.folds + cost - l.cost;
            l.cost = cost;
        }
    }

    /// Контрольная точка освободит место.
    pub fn reclaimable(&self) -> bool {
        !self.orphans.is_empty() || !self.live.is_empty() || self.chain.len() > self.base
    }

    /// Запас, чтобы контрольная точка прошла и на полном диске.
    fn reserve(&self) -> u64 {
        let ops = self.maps.len() + self.orphans.len() + self.overlaid;
        let journal = ops / journal::capacity(self.nodes.wide);
        let inner = 4 * (self.table.dirty.len() + self.names.dirty.len());
        (64 + journal + inner + self.folds) as u64
    }

    pub fn row(&self, id: u32) -> Result<Row, Error> {
        self.table.row(id)
    }

    fn put_row(&mut self, id: u32, row: Option<&Row>) {
        let (page, i) = parts(id);
        Row::put(row, &mut self.table.pages[page], i);
        self.table.dirty.insert(page as u32);
        self.altered = true;
    }

    /// Права и времена.
    pub fn set_meta(&mut self, id: u32, mode: u32, mtime: i64, ctime: i64) -> Result<(), Error> {
        self.idle()?;
        let mut r = self.row(id)?;
        (r.mode, r.mtime, r.ctime) = (mode, mtime, ctime);
        self.put_row(id, Some(&r));
        Ok(())
    }

    pub fn lookup(&self, dir: u32, name: &str) -> Result<u32, Error> {
        let d = self.index.get(&dir).ok_or(Error::Kind)?;
        d.get(name).map(|&(id, _)| id).ok_or(Error::NotFound)
    }

    /// Путь от корня, без `/` в начале; ссылки не раскрываются.
    pub fn resolve(&self, path: &str) -> Result<u32, Error> {
        path.split('/')
            .filter(|c| !c.is_empty())
            .try_fold(ROOT, |dir, name| self.lookup(dir, name))
    }

    /// Имена каталога по алфавиту.
    pub fn list(&self, dir: u32) -> Result<impl Iterator<Item = (&str, u32)>, Error> {
        let d = self.index.get(&dir).ok_or(Error::Kind)?;
        Ok(d.iter().map(|(n, &(id, _))| (&**n, id)))
    }

    // --- узлы для вызывающего, который читает диск сам

    /// Узлов в памяти (по 4 КиБ). Контрольной точке нужны все узлы над
    /// изменёнными страницами ([`Store::leaves`]).
    pub fn set_node_cache(&mut self, nodes: usize) {
        self.nodes.limit = nodes.max(16);
    }

    /// Сколько узлов сейчас в памяти.
    pub fn cached_nodes(&self) -> usize {
        self.nodes.held()
    }

    pub fn leaves(&self) -> usize {
        self.leaves
    }

    /// Изменённых файлов после контрольной точки.
    pub fn changed_files(&self) -> usize {
        self.live.len()
    }

    /// Страниц под одним узлом нижнего уровня.
    pub fn fan(&self) -> u64 {
        self.nodes.fan()
    }

    /// Узлы, которых операции не хватает в кэше, не больше `max`. Узлы ниже
    /// них видны следующему вызову: повторять, пока список не пуст.
    pub fn missing(&self, need: &Need, max: usize) -> Vec<Place> {
        let mut out: Vec<Place> = Vec::new();
        let mut want = |file: u32, root: (Ptr, u8), page: u64| {
            if out.len() < max
                && let Some((at, ptr)) = self.nodes.absent(file, root, page)
                && out.last().is_none_or(|l| l.ptr != ptr)
            {
                let _ = push(&mut out, Place { at, ptr });
            }
        };
        match *need {
            Need::Pages(id, list) => {
                let Ok(r) = self.row(id) else { return out };
                let over = self.live.get(&id).map(|l| &l.overlay);
                for &p in list {
                    if u64::from(p) < r.limit && !over.is_some_and(|o| o.get(&p).is_some()) {
                        want(id, (r.root, r.height), p.into());
                    }
                }
            }
            Need::Frozen(f, list) => {
                for &p in list.iter().filter(|_| self.pinned(f)) {
                    want(f.id, (f.row.root, f.row.height), p.into());
                }
            }
            Need::View(v, id, list) => {
                let Ok(r) = v.row(id) else { return out };
                for &p in list.iter().filter(|_| self.kept(v)) {
                    want(id, (r.root, r.height), p.into());
                }
            }
            Need::Checkpoint => {
                for (&id, l) in &self.live {
                    let Ok(r) = self.row(id) else { continue };
                    let root = (r.root, r.height);
                    // Страница 0 — путь к корню пониже, `limit` — край
                    // усечения.
                    want(id, root, 0);
                    for &leaf in &l.leaves {
                        want(id, root, u64::from(leaf) * self.nodes.fan());
                    }
                    want(id, root, r.limit);
                    want(TABLE, self.table.root, parts(id).0 as u64);
                }
                for t in [&self.table, &self.names] {
                    for p in t.overlay.keys().chain(t.dirty.iter().copied()) {
                        want(t.file, t.root, p.into());
                    }
                }
                for o in &self.orphans[self.orphans.len() - self.drained()..] {
                    if out.len() < max && !self.nodes.has(&o.ptr) {
                        let _ = push(&mut out, Place::new(o.file, o.page, o.height, o.ptr));
                    }
                }
            }
        }
        out
    }

    /// Сколько последних из [`Store::orphans`] разберёт контрольная точка.
    pub(crate) fn drained(&self) -> usize {
        let mut upper = 0;
        // Вызывающий читает их в кэш заранее: он должен их вместить.
        let most = DRAIN.min(self.nodes.limit / 2);
        let last = self.orphans.iter().rev().take(most);
        last.take_while(|o| {
            upper += usize::from(o.height > 1);
            upper <= DRAIN_UPPER
        })
        .count()
    }

    /// Кладёт в кэш прочитанный узел; `false` — печать не сошлась: порча или
    /// узел уже освобождён и перезаписан.
    pub fn offer(&mut self, place: Place, mut data: Box<Block>) -> bool {
        let ok = self.open(&place, &mut data);
        if ok {
            self.nodes.put(place.ptr, place.at.level, data);
        }
        ok
    }

    /// Открывает прочитанный блок на месте; `false` — печать не сошлась.
    pub fn open(&self, p: &Place, data: &mut Block) -> bool {
        self.nodes
            .open((p.at.file, p.at.page, p.at.level), &p.ptr, data)
    }

    /// Где лежит страница; `None` — нули.
    pub fn locate<D: Disk + ?Sized>(
        &mut self,
        disk: &mut D,
        id: u32,
        page: u32,
    ) -> Result<Option<Place>, Error> {
        let r = self.row(id)?;
        if u64::from(page) >= pages(r.len) {
            return Ok(None);
        }
        let over = self.live.get(&id).and_then(|l| l.overlay.get(&page));
        let p = match over {
            Some(&p) => p,
            None if u64::from(page) >= r.limit => Ptr::HOLE,
            None => self.nodes.lookup(disk, id, (r.root, r.height), page)?,
        };
        Ok((!p.is_hole()).then(|| Place::new(id, page, 0, p)))
    }

    /// Страница файла; за концом и в дырах — нули.
    pub fn read_page<D: Disk + ?Sized>(
        &mut self,
        disk: &mut D,
        id: u32,
        page: u32,
        buf: &mut Block,
    ) -> Result<(), Error> {
        match self.locate(disk, id, page)? {
            Some(p) => self.nodes.read(disk, (id, page, 0), &p.ptr, buf),
            None => {
                buf.fill(0);
                Ok(())
            }
        }
    }

    /// Где на диске начинается файл: его первая страница в журнале или корень
    /// дерева; 0 — пуст. Файлы, прочитанные в этом порядке, лежат рядом.
    pub fn place(&self, id: u32) -> u64 {
        let over = self.live.get(&id).and_then(|l| l.overlay.values().next());
        let root = || self.row(id).map_or(0, |r| r.root.block);
        over.map_or_else(root, |p| p.block)
    }

    /// Читает сразу все страницы файлов `ids`: узлы, затем данные, каждое —
    /// одной пачкой по порядку на диске. По одному файлу каждый ждал бы
    /// ответа диска дважды, и том из десятков тысяч имён читался бы минуту.
    ///
    /// Отдаёт файлы, прочитанные целиком (без дыр: их страниц в списке нет).
    /// Остальные — порча, отказ диска — читать по странице
    /// ([`Store::locate`]): там видна причина. Пачка держит в памяти все
    /// свои страницы, а их узлы должны поместиться в кэш.
    pub fn read_files<D: Disk + ?Sized>(&mut self, disk: &mut D, ids: &[u32]) -> Vec<FilePages> {
        let lists: Vec<(u32, Vec<u32>)> = ids
            .iter()
            .filter_map(|&id| Some((id, (0..pages(self.row(id).ok()?.len) as u32).collect())))
            .collect();
        for _ in 0..crate::tree::MAX_HEIGHT {
            let mut nodes: Vec<Place> = lists
                .iter()
                .flat_map(|(id, list)| self.missing(&Need::Pages(*id, list), list.len()))
                .collect();
            if nodes.is_empty() {
                break;
            }
            nodes.sort_unstable_by_key(Place::block);
            let mut items: Vec<_> = nodes
                .iter()
                .map(|p| (p.block(), Box::new([0u8; BLOCK])))
                .collect();
            if disk.read_many(&mut items).is_err() {
                return Vec::new();
            }
            for (p, (_, data)) in nodes.into_iter().zip(items) {
                self.offer(p, data);
            }
        }
        let mut whole = BTreeMap::new();
        let mut places = Vec::new();
        for (id, list) in &lists {
            // Без узла в кэше `locate` пошёл бы на диск сам, по блоку.
            if !self.missing(&Need::Pages(*id, list), 1).is_empty() {
                continue;
            }
            let own: Result<Vec<_>, Error> = list
                .iter()
                .map(|&page| self.locate(disk, *id, page))
                .collect();
            if let Ok(own) = own {
                whole.insert(*id, Vec::new());
                places.extend(own.into_iter().flatten());
            }
        }
        places.sort_unstable_by_key(Place::block);
        let mut items: Vec<_> = places
            .iter()
            .map(|p| (p.block(), Box::new([0u8; BLOCK])))
            .collect();
        if disk.read_many(&mut items).is_err() {
            return Vec::new();
        }
        for (p, (_, mut data)) in places.into_iter().zip(items) {
            if !self.open(&p, &mut data) {
                whole.remove(&p.at.file);
            } else if let Some(own) = whole.get_mut(&p.at.file) {
                own.push((p.at.page, data));
            }
        }
        whole.into_iter().collect()
    }

    // --- закреплённое состояние

    /// Закрепляет зафиксированное состояние для копии: его блоки не
    /// переписываются до [`Store::unpin`]. Только сразу после контрольной
    /// точки и по одному. Монтирование о нём не помнит.
    pub fn pin(&mut self) -> Result<(), Error> {
        self.idle()?;
        let taken = self.pin.is_some() || self.doomed.is_some();
        if taken || self.dirty() || !self.live.is_empty() {
            return Err(Error::Busy);
        }
        self.pin = Some(Pin {
            birth: self.generation,
            parked: Vec::new(),
            settled: 0,
        });
        Ok(())
    }

    /// Файл закреплённого состояния; звать до первых изменений.
    pub fn freeze(&self, id: u32) -> Result<Frozen, Error> {
        let pin = self.pin.as_ref().ok_or(Error::NotFound)?.birth;
        if pin != self.generation || self.dirty() {
            return Err(Error::Busy);
        }
        let row = self.row(id)?;
        Ok(Frozen { id, row, pin })
    }

    /// Отпускает закреплённое. Освобождённое последней фиксацией станет
    /// свободным со следующей: до неё оно нужно состоянию для отката.
    pub fn unpin(&mut self) {
        let Some(mut p) = self.pin.take() else {
            return;
        };
        for b in p.parked.drain(..p.settled) {
            self.busy.clear(b);
        }
        // Без фиксаций после прошлого `unpin` новых блоков нет.
        if !p.parked.is_empty() {
            self.late = p.parked;
        }
    }

    fn pinned(&self, f: &Frozen) -> bool {
        self.pin.as_ref().is_some_and(|p| p.birth == f.pin)
    }

    /// Где лежит страница закреплённого файла. Состояние отпущено —
    /// [`Error::NotFound`].
    pub fn locate_frozen<D: Disk + ?Sized>(
        &mut self,
        disk: &mut D,
        f: &Frozen,
        page: u32,
    ) -> Result<Option<Place>, Error> {
        if !self.pinned(f) {
            return Err(Error::NotFound);
        }
        if u64::from(page) >= pages(f.row.len) {
            return Ok(None);
        }
        let root = (f.row.root, f.row.height);
        let p = self.nodes.lookup(disk, f.id, root, page)?;
        Ok((!p.is_hole()).then(|| Place::new(f.id, page, 0, p)))
    }

    // --- снимки и зеркало

    /// Состояние — ровно последняя контрольная точка, и удалённое разобрано:
    /// можно делать снимок. Иначе — контрольные точки, пока не станет так.
    pub fn at_checkpoint(&self) -> bool {
        !self.dirty() && self.settled() && self.chain.len() == self.base
    }

    /// Снимок зафиксированного состояния; только [`Store::at_checkpoint`]. На
    /// диске он появится со следующей фиксацией, изменения до неё в снимок не
    /// попадут. Имя — `a-z 0-9 - _ .`, до 32 байт.
    pub fn snapshot(&mut self, name: &str, created: i64) -> Result<(), Error> {
        self.idle()?;
        if !journal::named(name) {
            return Err(Error::Invalid("snapshot name"));
        }
        if self.snapshots.iter().any(|s| s.name == name) {
            return Err(Error::Exists);
        }
        if self.snapshots.len() >= MAX_SNAPSHOTS {
            return Err(Error::Invalid("too many snapshots"));
        }
        if !self.at_checkpoint() || self.doomed.is_some() {
            return Err(Error::Busy);
        }
        let inner = [&self.table, &self.names].map(|t| Inner {
            pages: t.pages.len() as u32,
            height: t.root.1,
            root: t.root.0,
        });
        let s = Snapshot {
            name: String::from(name),
            created,
            generation: self.generation,
            blocks: self.used.count,
            parent: self.parent,
            inner,
        };
        push(&mut self.snapshots, s)?;
        self.parent = self.generation;
        self.epoch += 1;
        self.altered = true;
        Ok(())
    }

    /// Делает состоянием открытый снимок `v`, а нынешнее оставляет снимком
    /// `before`. Блоки снимка уже на диске: пишется только суперблок. Условия —
    /// как у [`Store::snapshot`]; закреплённого состояния быть не должно.
    /// Номера файлов — снимка: что вызывающий помнил о прежних, забыть.
    ///
    /// Пока снимок `before` не удалён, диск не откроет ядро, которое этого не
    /// умеет: для него он чужой ([`Store::branched`]).
    pub fn rewind(&mut self, mut v: View, before: &str, created: i64) -> Result<(), Error> {
        if !self.kept(&v) {
            return Err(Error::NotFound);
        }
        let index = v.take_index().ok_or(Error::Invalid("snapshot is not open"))?;
        if self.pin.is_some() {
            return Err(Error::Busy);
        }
        self.snapshot(before, created)?;
        self.parent = v.snapshot().generation;
        [self.table, self.names] = v.into_tables();
        self.index = index;
        (self.free_row, self.name_page) = (0, 0);
        self.name_fill.clear();
        Ok(())
    }

    /// Снимки не идут цепочкой: состояние возвращали ([`Store::rewind`]), и
    /// снимок с оставленным ещё есть.
    pub fn branched(&self) -> bool {
        !self.describe(self.generation, self.head).is_chain()
    }

    /// Поколение ближайшего снимка, от которого идёт состояние и который
    /// остаётся: блоки не новее его место не возвращают.
    pub(crate) fn floor(&self) -> u64 {
        let gone = self.doomed.as_ref().map_or(0, |d| d.generation);
        if self.parent == gone {
            self.parent_of(gone)
        } else {
            self.parent
        }
    }

    fn parent_of(&self, g: u64) -> u64 {
        let s = self.snapshots.iter().find(|s| s.generation == g);
        s.map_or(0, |s| s.parent)
    }

    pub fn mirror(&self) -> Option<Mirror> {
        self.mirror
    }

    /// Делает хранилище половиной зеркала, пока одинокой; на диске — со
    /// следующей фиксацией.
    pub fn set_mirror(&mut self, id: [u8; 16]) -> Result<(), Error> {
        self.idle()?;
        if id == [0; 16] || self.mirror.is_some() {
            return Err(Error::Invalid("mirror identity"));
        }
        let alone = self.generation;
        self.mirror = Some(Mirror { id, alone });
        self.altered = true;
        Ok(())
    }

    /// Вторая половина выпала (`true`) или догнала. На диске — со следующей
    /// фиксацией: до неё одинокой половине подтверждать ничего нельзя.
    pub fn set_alone(&mut self, alone: bool) -> Result<(), Error> {
        self.idle()?;
        let m = self.mirror.as_mut().ok_or(Error::Invalid("not a mirror"))?;
        if alone != (m.alone != 0) {
            m.alone = if alone { self.generation } else { 0 };
            self.altered = true;
        }
        Ok(())
    }

    /// Какая из половин одной пары новее (0 или 1) и с какого поколения
    /// другая отстала: ей не хватает блоков новее его ([`Store::walk`],
    /// [`Store::spine`]). `None` — обе на одной фиксации. Обе работали
    /// поодиночке — решать человеку.
    pub fn choose(a: &Store, b: &Store) -> Result<(usize, Option<u64>), Error> {
        let (Some(x), Some(y)) = (a.mirror, b.mirror) else {
            return Err(Error::Invalid("not a mirror"));
        };
        if x.id != y.id {
            return Err(Error::Invalid("members of different mirrors"));
        }
        if (a.generation, a.head) == (b.generation, b.head) {
            return Ok((usize::from(y.alone != 0), None));
        }
        let from = match (x.alone != 0, y.alone != 0) {
            (true, true) => return Err(Error::Corrupt("both mirror members went on alone")),
            (true, false) if a.generation >= b.generation => 0,
            (false, true) if b.generation >= a.generation => 1,
            (false, false) if a.generation > b.generation => 0,
            (false, false) if b.generation > a.generation => 1,
            // Одинокая старше: она уже догнала вторую, но её последнее состояние
            // испорчено, и осталось прежнее. Разойтись они так не могли: без
            // отметки половина уходит от общей фиксации не дальше чем на одну, а
            // одинокая ушла от неё хотя бы на одну.
            (true, false) => 1,
            (false, true) => 0,
            (false, false) => return Err(Error::Corrupt("divergent mirror members")),
        };
        let (last, behind) = if from == 0 { (x, b) } else { (y, a) };
        // Одинокая ушла своей дорогой, возможно, раньше, чем отстала другая.
        let shared = if last.alone == 0 {
            u64::MAX
        } else {
            last.alone
        };
        Ok((from, Some(behind.generation.min(shared))))
    }

    /// Суперблок для всех мест ([`Store::super_places`]) половины, на которую
    /// копируют: блоки не новее `floor` на ней есть, остальные недописаны.
    /// Писать его и сбросить кэш до первого блока копии; оборванную копию
    /// продолжают с тем же `floor` ([`Probe::Unfinished`]).
    pub fn unfinished(&self, floor: u64) -> Result<Box<Block>, Error> {
        if self.mirror.is_none() {
            return Err(Error::Invalid("not a mirror"));
        }
        let mut s = self.describe(floor, self.head);
        s.unfinished = true;
        s.snapshots.clear();
        s.parent = 0;
        Ok(s.stamped(&*self.nodes.guard).encode())
    }

    /// Места суперблоков.
    pub fn super_places() -> [u64; 4] {
        let [[a, b], [c, d]] = SUPERS;
        [a, b, c, d]
    }

    /// Суперблок последней фиксации и его места: им заканчивают копию.
    pub fn superblock(&self) -> (Box<Block>, [u64; 2]) {
        let s = self.describe(self.generation, self.head);
        (s.stamped(&*self.nodes.guard).encode(), SUPERS[self.slot])
    }

    pub(crate) fn describe(&self, generation: u64, head: Ptr) -> Super {
        Super {
            guard: self.nodes.guard.id(),
            keys: self.nodes.guard.keys().to_vec(),
            stamp: [0; 16],
            role: self.role,
            unfinished: false,
            generation,
            blocks: self.blocks,
            head,
            mirror: self.mirror.map_or([0; 16], |m| m.id),
            alone: self.mirror.map_or(0, |m| m.alone),
            snapshots: self.snapshots.clone(),
            parent: self.parent,
        }
    }

    // --- изменения

    pub(crate) fn idle(&self) -> Result<(), Error> {
        if self.pending {
            Err(Error::Busy)
        } else {
            Ok(())
        }
    }

    pub(crate) fn next_generation(&self) -> u64 {
        self.generation.max(self.attempted) + 1
    }

    /// Свободный блок; занимает его в `busy`.
    pub(crate) fn take(&mut self) -> Result<u64, Error> {
        let from = if self.cursor < self.blocks {
            self.cursor
        } else {
            0
        };
        let b = self
            .free_in(from, self.blocks)
            .or_else(|| self.free_in(0, from))
            .ok_or(Error::NoSpace)?;
        self.busy.set(b);
        if let Some((told, _)) = &mut self.told {
            told.clear(b);
        }
        self.cursor = b + 1;
        Ok(b)
    }

    fn free_in(&self, from: u64, to: u64) -> Option<u64> {
        let mut b = from;
        while b < to {
            let taken = (self.used.word(b) | self.busy.word(b)) >> (b % 64);
            let skip = u64::from(taken.trailing_ones());
            if skip == 0 {
                return Some(b);
            }
            b += skip;
        }
        None
    }

    /// Новое содержимое страницы `page` (внутри длины; байты за концом
    /// файла — нули). Возвращает блок, куда вызывающий пишет `data` — уже в
    /// виде для диска — до сброса перед суперблоком; `None` — нули, писать
    /// нечего. [`Error::NoSpace`] при [`Store::reclaimable`] — нужна
    /// контрольная точка.
    pub fn stage(&mut self, id: u32, page: u32, data: &mut Block) -> Result<Option<u64>, Error> {
        self.put_page(id, page, data, None)
    }

    /// [`Store::stage`] для повтора неудавшейся фиксации: странице, которая
    /// уже перенесена после последней фиксации, достаётся тот же блок. Иначе
    /// каждая попытка занимала бы место заново, и на почти полном диске повтор
    /// отказывал бы и тогда, когда диск снова пишет. Прежних записей в этот
    /// блок быть уже не должно: их порядок с новой неизвестен.
    pub fn stage_again(
        &mut self,
        id: u32,
        page: u32,
        data: &mut Block,
    ) -> Result<Option<u64>, Error> {
        self.put_page(id, page, data, self.staged_at(id, page))
    }

    /// Блок страницы, перенесённой после последней фиксации.
    pub fn staged_at(&self, id: u32, page: u32) -> Option<u64> {
        let p = self.live.get(&id)?.overlay.get(&page)?;
        (!p.is_hole() && p.birth == self.next_generation()).then_some(p.block)
    }

    fn put_page(
        &mut self,
        id: u32,
        page: u32,
        data: &mut Block,
        same: Option<u64>,
    ) -> Result<Option<u64>, Error> {
        self.idle()?;
        let r = self.row(id)?;
        if r.kind == Kind::Dir {
            return Err(Error::Kind);
        }
        let start = u64::from(page) * BLOCK as u64;
        if start >= r.len {
            return Err(Error::Invalid("page beyond the end of the file"));
        }
        let tail = (r.len - start).min(BLOCK as u64) as usize;
        if data[tail..].iter().any(|&b| b != 0) {
            return Err(Error::Invalid("bytes beyond the end of the file"));
        }
        room(&mut self.released, 1)?;
        room(&mut self.staged, 1)?;
        let new = if data.iter().all(|&b| b == 0) {
            Ptr::HOLE
        } else {
            let block = match same {
                Some(block) => block,
                None if self.free() <= self.reserve() => return Err(Error::NoSpace),
                None => {
                    let block = self.take()?;
                    self.staged.push(block);
                    block
                }
            };
            let at = At {
                block,
                birth: self.next_generation(),
                file: id,
                page,
                level: 0,
            };
            self.nodes.seal(at, data)
        };
        let leaf = page / self.nodes.fan() as u32;
        let l = self.live.entry(id).or_default();
        match l.overlay.insert(page, new) {
            Some(old) if old.block == new.block => {}
            Some(old) if !old.is_hole() => self.released.push((old.block, old.birth)),
            Some(_) => {}
            None => self.overlaid += 1,
        }
        if l.leaves.insert(leaf) {
            self.leaves += 1;
            self.weigh(id);
        }
        self.changes.entry(id).or_default().pages.insert(page);
        Ok((!new.is_hole()).then_some(new.block))
    }

    /// [`Store::stage`] для нескольких страниц сразу; файл короче `len`
    /// становится этой длины. Всё или ничего: при отказе и длина, и страницы
    /// прежние. Иначе чужая фиксация записала бы половину — разорванную
    /// страницу базы или нули на месте данных.
    pub fn stage_all<B: BlockBuf>(
        &mut self,
        id: u32,
        len: u64,
        pages: &mut [(u32, B)],
    ) -> Result<Vec<Option<u64>>, Error> {
        self.idle()?;
        let mut r = self.row(id)?;
        if r.kind == Kind::Dir {
            return Err(Error::Kind);
        }
        if len > MAX_FILE {
            return Err(Error::Invalid("file too large"));
        }
        let end = r.len.max(len);
        let live = self.live.get(&id);
        let (mut full, mut leaves, mut last) = (0, 0, None);
        for (page, data) in pages.iter_mut() {
            let start = u64::from(*page) * BLOCK as u64;
            if start >= end {
                return Err(Error::Invalid("page beyond the end of the file"));
            }
            let data = data.bytes();
            let tail = (end - start).min(BLOCK as u64) as usize;
            if data[tail..].iter().any(|&b| b != 0) {
                return Err(Error::Invalid("bytes beyond the end of the file"));
            }
            full += u64::from(data.iter().any(|&b| b != 0));
            let leaf = *page / self.nodes.fan() as u32;
            if last != Some(leaf) && live.is_none_or(|l| !l.leaves.contains(&leaf)) {
                leaves += 1;
            }
            last = Some(leaf);
        }
        let had = live.map_or((0, 0), |l| (l.leaves.len() as u64, l.cost as u64));
        // Наибольший рост запаса от этих же страниц ([`Store::reserve`]):
        // узлы, запись журнала, страница таблицы.
        let nodes = self.fold_cost(Some(id), end, had.0 + leaves).saturating_sub(had.1);
        let journal = pages.len() as u64 / journal::capacity(self.nodes.wide) as u64 + 1;
        if full > 0 && self.free() <= self.reserve() + full + nodes + journal + 4 {
            return Err(Error::NoSpace);
        }
        let mut placed = Vec::new();
        room(&mut placed, pages.len())?;
        room(&mut self.released, pages.len())?;
        room(&mut self.staged, pages.len())?;
        if r.len < len {
            r.len = len;
            self.put_row(id, Some(&r));
            self.weigh(id);
        }
        for (page, data) in pages {
            placed.push(self.stage(id, *page, data.bytes())?);
        }
        Ok(placed)
    }

    /// [`Store::stage`] и запись; байты за концом файла обнуляются.
    pub fn write_page<D: Disk + ?Sized>(
        &mut self,
        disk: &mut D,
        id: u32,
        page: u32,
        data: &Block,
    ) -> Result<(), Error> {
        let len = self.row(id)?.len;
        let tail = len.saturating_sub(u64::from(page) * BLOCK as u64);
        let mut b = *data;
        b[tail.min(BLOCK as u64) as usize..].fill(0);
        match self.stage(id, page, &mut b)? {
            Some(at) => disk.write(at, &b),
            None => Ok(()),
        }
    }

    /// Новая длина: рост — дыра, усечение обнуляет хвост последней страницы.
    /// Место усечённого вернёт контрольная точка.
    pub fn set_len<D: Disk + ?Sized>(
        &mut self,
        disk: &mut D,
        id: u32,
        len: u64,
    ) -> Result<(), Error> {
        self.idle()?;
        if len > MAX_FILE {
            return Err(Error::Invalid("file too large"));
        }
        let mut r = self.row(id)?;
        if r.kind == Kind::Dir {
            return Err(Error::Kind);
        }
        if len < r.len {
            let tail = (len % BLOCK as u64) as usize;
            if tail != 0 {
                let last = (len / BLOCK as u64) as u32;
                let mut b = [0u8; BLOCK];
                self.read_page(disk, id, last, &mut b)?;
                if b[tail..].iter().any(|&x| x != 0) {
                    b[tail..].fill(0);
                    self.write_page(disk, id, last, &b)?;
                }
            }
            let cut = pages(len);
            self.drop_overlay(id, cut as u32)?;
            let leaf = cut.div_ceil(self.nodes.fan()) as u32;
            let l = self.live.entry(id).or_default();
            self.leaves -= l.leaves.split_off(&leaf).len();
            self.cut += pages(r.len).min(r.limit).saturating_sub(cut);
            r.limit = r.limit.min(cut);
            let c = self.changes.entry(id).or_default();
            c.cut = Some(c.cut.map_or(cut as u32, |c| c.min(cut as u32)));
            c.pages.cut(cut as u32);
        }
        r.len = len;
        self.put_row(id, Some(&r));
        self.weigh(id);
        Ok(())
    }

    /// Убирает страницы поверх дерева начиная с `from`.
    fn drop_overlay(&mut self, id: u32, from: u32) -> Result<(), Error> {
        let Some(l) = self.live.get_mut(&id) else {
            return Ok(());
        };
        let count = l.overlay.since(from).count();
        room(&mut self.released, count)?;
        self.overlaid -= count;
        let blocks = l.overlay.since(from).filter(|(_, p)| !p.is_hole());
        self.released
            .extend(blocks.map(|(_, p)| (p.block, p.birth)));
        l.overlay.cut(from);
        Ok(())
    }

    fn check_free(&self, dir: u32, name: &str) -> Result<(), Error> {
        if !rows::valid_name(name) {
            return Err(Error::Invalid("name"));
        }
        match self.lookup(dir, name) {
            Err(Error::NotFound) => Ok(()),
            Ok(_) => Err(Error::Exists),
            Err(e) => Err(e),
        }
    }

    /// Досчитывает занятое на страницах имён. Место ищется по этим числам, а
    /// не по самим страницам: полных бывают тысячи, и каждое имя, которому не
    /// хватило текущей, читало бы их все.
    fn count_fill(&mut self) -> Result<(), Error> {
        for page in &self.names.pages[self.name_fill.len()..] {
            push(&mut self.name_fill, rows::fill(page) as u16)?;
        }
        Ok(())
    }

    fn add_name(&mut self, dir: u32, name: &str, id: u32) -> Result<(), Error> {
        let n = self.names.pages.len() as u32;
        let start = self.name_page.min(n);
        self.count_fill()?;
        let size = rows::size(name);
        let found = (start..n)
            .chain(0..start)
            .find(|&i| usize::from(self.name_fill[i as usize]) + size <= BLOCK);
        let i = match found {
            Some(i) => i,
            None => {
                push(&mut self.name_fill, 0)?;
                self.names
                    .grow()
                    .inspect_err(|_| _ = self.name_fill.pop())?
            }
        };
        let page = &mut self.names.pages[i as usize];
        if !rows::add(page, dir, id, name) {
            return Err(Error::Corrupt("fill of a name page"));
        }
        self.name_fill[i as usize] += size as u16;
        self.name_page = i;
        self.names.dirty.insert(i);
        self.altered = true;
        if let Some(d) = self.index.get_mut(&dir) {
            d.insert(Box::from(name), (id, i));
        }
        Ok(())
    }

    fn cut_name(&mut self, dir: u32, name: &str) {
        if let Some((_, i)) = self.index.get_mut(&dir).and_then(|d| d.remove(name)) {
            rows::cut(&mut self.names.pages[i as usize], dir, name);
            if let Some(fill) = self.name_fill.get_mut(i as usize) {
                *fill -= rows::size(name) as u16;
            }
            self.names.dirty.insert(i);
            self.altered = true;
        }
    }

    /// Новый пустой файл, каталог или ссылка; возвращает номер. Номер
    /// удалённого файла может достаться новому.
    pub fn create(&mut self, dir: u32, name: &str, kind: Kind, mode: u32) -> Result<u32, Error> {
        self.idle()?;
        self.check_free(dir, name)?;
        if self.free() <= self.reserve() {
            return Err(Error::NoSpace);
        }
        let end = self.table.pages.len() as u32 * ROWS;
        let id = (self.free_row..end)
            .find(|&id| self.row(id) == Err(Error::NotFound))
            .unwrap_or(end);
        if id > MAX_ID {
            return Err(Error::NoSpace);
        }
        if id == end {
            self.table.grow()?;
        }
        self.add_name(dir, name, id)?;
        self.free_row = id + 1;
        self.put_row(id, Some(&Row::new(kind, mode)));
        if kind == Kind::Dir {
            self.index.insert(id, BTreeMap::new());
        }
        Ok(id)
    }

    /// Ещё одно имя файла.
    pub fn link(&mut self, id: u32, dir: u32, name: &str) -> Result<(), Error> {
        self.idle()?;
        self.check_free(dir, name)?;
        let mut r = self.row(id)?;
        if r.kind == Kind::Dir {
            return Err(Error::Kind);
        }
        if self.free() <= self.reserve() {
            return Err(Error::NoSpace);
        }
        self.add_name(dir, name, id)?;
        r.links += 1;
        self.put_row(id, Some(&r));
        self.nameless.remove(&id);
        Ok(())
    }

    /// Снимает имя, а файл оставляет, даже если имя было последним: имена
    /// меняются местами, не задевая содержимого. До фиксации у файла должно
    /// появиться имя ([`Store::link`]), или его убирают ([`Store::erase`]).
    pub fn unname(&mut self, dir: u32, name: &str) -> Result<u32, Error> {
        self.idle()?;
        let id = self.lookup(dir, name)?;
        let mut r = self.row(id)?;
        if r.kind == Kind::Dir {
            return Err(Error::Kind);
        }
        self.cut_name(dir, name);
        r.links = r.links.saturating_sub(1);
        if r.links == 0 {
            self.nameless.insert(id);
        }
        self.put_row(id, Some(&r));
        Ok(id)
    }

    /// Убирает файлы, оставшиеся без имени; их номера — в `gone`, и при ошибке
    /// тоже: убранного до неё в хранилище уже нет, а повтор уберёт остальное.
    pub fn erase(&mut self, gone: &mut Vec<u32>) -> Result<(), Error> {
        self.idle()?;
        room(gone, self.nameless.len())?;
        while let Some(&id) = self.nameless.first() {
            self.unref(id)?;
            self.nameless.remove(&id);
            gone.push(id);
        }
        Ok(())
    }

    /// Каталог убирают только пустым.
    fn check_remove(&self, id: u32) -> Result<(), Error> {
        match self.index.get(&id) {
            Some(d) if !d.is_empty() => Err(Error::NotEmpty),
            _ => Ok(()),
        }
    }

    /// У файла стало именем меньше: с последним уходит и он.
    fn unref(&mut self, id: u32) -> Result<(), Error> {
        let mut r = self.row(id)?;
        if r.links > 1 {
            r.links -= 1;
            self.put_row(id, Some(&r));
            return Ok(());
        }
        room(&mut self.orphans, 1)?;
        room(&mut self.new_orphans, 1)?;
        self.drop_overlay(id, 0)?;
        if let Some(l) = self.live.remove(&id) {
            self.leaves -= l.leaves.len();
            self.folds -= l.cost;
        }
        // Дерево из снимка не разбирают: оно ещё нужно целиком.
        if !r.root.is_hole() && r.root.birth > self.floor() {
            let o = Orphan {
                file: id,
                page: 0,
                height: r.height,
                ptr: r.root,
            };
            self.orphans.push(o);
            self.new_orphans.push(o);
        }
        // Прежние страницы журнала не должны достаться новому файлу с тем же
        // номером.
        let gone = Change {
            cut: Some(0),
            pages: Marks::default(),
        };
        self.changes.insert(id, gone);
        self.index.remove(&id);
        self.put_row(id, None);
        self.free_row = self.free_row.min(id);
        Ok(())
    }

    /// Убирает имя; с последним — файл. Каталог — только пустой.
    pub fn remove(&mut self, dir: u32, name: &str) -> Result<(), Error> {
        self.idle()?;
        let id = self.lookup(dir, name)?;
        self.check_remove(id)?;
        self.unref(id)?;
        self.cut_name(dir, name);
        Ok(())
    }

    /// Переименование, атомарно заменяющее файл или пустой каталог.
    pub fn rename(&mut self, dir: u32, name: &str, to: u32, new: &str) -> Result<(), Error> {
        self.idle()?;
        let id = self.lookup(dir, name)?;
        let target = match self.check_free(to, new) {
            Ok(()) => None,
            Err(Error::Exists) => Some(self.lookup(to, new)?),
            Err(e) => return Err(e),
        };
        if target == Some(id) {
            return Ok(());
        }
        if self.index.contains_key(&id) && below(&self.index, id)?.contains(&to) {
            return Err(Error::Invalid("rename into itself"));
        }
        if let Some(t) = target {
            if self.index.contains_key(&t) != self.index.contains_key(&id) {
                return Err(Error::Kind);
            }
            self.check_remove(t)?;
            // Куча под числа — до первого изменения, а место под новую запись
            // освобождает прежняя: дальше не отказать.
            self.count_fill()?;
            self.unref(t)?;
            self.cut_name(to, new);
        }
        self.add_name(to, new, id)?;
        self.cut_name(dir, name);
        Ok(())
    }

    /// Переносит `name` на место файла `new`, а его — под имя `hidden`: оба
    /// имени меняются вместе или не меняется ни одно.
    pub fn displace(
        &mut self,
        (dir, name): (u32, &str),
        (to, new): (u32, &str),
        (aside, hidden): (u32, &str),
    ) -> Result<(), Error> {
        self.lookup(dir, name)?;
        self.rename(to, new, aside, hidden)?;
        self.rename(dir, name, to, new).inspect_err(|_| {
            // Место имени только что освобождено, и вернуть его нечему мешать.
            let back = self.rename(aside, hidden, to, new);
            debug_assert!(back.is_ok());
        })
    }

    /// Занимает место, на которое вырос диск; `false` — не вырос.
    pub fn grow(&mut self, disk: u64) -> Result<bool, Error> {
        self.idle()?;
        let blocks = Self::usable(disk);
        if blocks <= self.blocks {
            return Ok(false);
        }
        self.extend(blocks)?;
        (self.grown, self.altered) = (true, true);
        Ok(true)
    }

    /// Начинает сообщать диску о свободных блоках (TRIM): сначала те, о
    /// которых он ещё не знает; после монтирования — все. Блоков прежнего
    /// состояния среди них нет: они освобождаются через фиксацию. До первой
    /// фиксации после монтирования ([`Store::fresh`]) — [`Error::Busy`].
    pub fn trim_begin(&mut self) -> Result<(), Error> {
        if self.fresh {
            return Err(Error::Busy);
        }
        match &mut self.told {
            Some((_, from)) => *from = 0,
            None => self.told = Some((Bitmap::new(self.blocks)?, 0)),
        }
        Ok(())
    }

    /// Очередная порция: участки (начало, число), не больше `ranges` и
    /// `blocks`. До [`Store::trim_done`] их не занимает ничто. Пусто — всё.
    pub fn trim_next(&mut self, ranges: usize, blocks: u64) -> Result<Vec<(u64, u64)>, Error> {
        let mut out: Vec<(u64, u64)> = Vec::new();
        room(&mut out, ranges)?;
        let Some((told, from)) = &mut self.told else {
            return Ok(out);
        };
        let mut left = blocks;
        while *from < self.blocks && left > 0 {
            let b = *from;
            let taken = self.used.word(b) | self.busy.word(b) | told.word(b);
            let skip = u64::from((taken >> (b % 64)).trailing_ones());
            if skip > 0 {
                *from += skip;
                continue;
            }
            let full = out.len() == ranges;
            match out.last_mut() {
                Some((start, n)) if *start + *n == b => *n += 1,
                _ if full => break,
                _ => out.push((b, 1)),
            }
            *from += 1;
            left -= 1;
        }
        for b in out.iter().flat_map(|&(start, n)| start..start + n) {
            self.busy.set(b);
        }
        Ok(out)
    }

    /// Диск ответил на порцию. После ошибки неизвестно, что он выполнил и
    /// когда: блоки не занимает ничто до следующего монтирования.
    pub fn trim_done(&mut self, ranges: &[(u64, u64)], ok: bool) {
        let Some((told, _)) = self.told.as_mut().filter(|_| ok) else {
            return;
        };
        for b in ranges.iter().flat_map(|&(start, n)| start..start + n) {
            self.busy.clear(b);
            told.set(b);
        }
    }

    /// Шифрует ли печать содержимое.
    pub fn encrypted(&self) -> bool {
        self.nodes.wide
    }

    /// Обходит всё хранилище: печати всех блоков, на каждый — одна ссылка,
    /// карта сходится со ссылками. Только без незафиксированных изменений.
    pub fn verify<D: Disk + ?Sized>(&mut self, disk: &mut D) -> Result<(), Error> {
        self.idle()?;
        if self.dirty() {
            return Err(Error::Busy);
        }
        let mut seen = Bitmap::new(self.blocks)?;
        let mut claim = |b: u64| {
            if b >= self.blocks || !seen.set(b) {
                return Err(Error::Corrupt("block is shared"));
            }
            Ok(())
        };
        for g in 0..groups(self.blocks) {
            fixed(g, self.nodes.wide).try_for_each(&mut claim)?;
        }
        self.chain.iter().try_for_each(|p| claim(p.block))?;
        let mut walk: Vec<Orphan> = Vec::new();
        let mut add = |file: u32, page: u32, height: u8, ptr: Ptr| {
            let o = Orphan {
                file,
                page,
                height,
                ptr,
            };
            if ptr.is_hole() {
                Ok(())
            } else {
                push(&mut walk, o)
            }
        };
        for t in [&self.table, &self.names] {
            add(t.file, 0, t.root.1, t.root.0)?;
            let mut over = t.overlay.iter();
            over.try_for_each(|(p, q)| add(t.file, p, 0, q))?;
        }
        for o in &self.orphans {
            add(o.file, o.page, o.height, o.ptr)?;
        }
        for (&id, l) in &self.live {
            l.overlay.iter().try_for_each(|(p, q)| add(id, p, 0, q))?;
        }
        for id in 0..self.table.pages.len() as u32 * ROWS {
            if let Ok(r) = self.row(id) {
                add(id, 0, r.height, r.root)?;
            }
        }
        let mut b = [0u8; BLOCK];
        while let Some(o) = walk.pop() {
            claim(o.ptr.block)?;
            let who = (o.file, o.page, o.height);
            self.nodes.read(disk, who, &o.ptr, &mut b)?;
            let Some(height) = o.height.checked_sub(1) else {
                continue;
            };
            for i in 0..self.nodes.fan() {
                let child = Orphan {
                    file: o.file,
                    page: (u64::from(o.page) + i * self.nodes.span(height)) as u32,
                    height,
                    ptr: self.nodes.entry(&b, i),
                };
                if !child.ptr.is_hole() {
                    push(&mut walk, child)?;
                }
            }
        }
        for i in (0..self.snapshots.len()).rev() {
            // И удаляемый: до последней фиксации он цел.
            let v = View::new(&self.snapshots[i]);
            let v = self.load_view(disk, v)?;
            for (file, (ptr, height)) in v.roots().filter(|(_, r)| !r.0.is_hole()) {
                let o = Orphan {
                    file,
                    page: 0,
                    height,
                    ptr,
                };
                push(&mut walk, o)?;
            }
            while let Some(o) = walk.pop() {
                if o.ptr.block >= self.blocks {
                    return Err(Error::Corrupt("pointer out of range"));
                }
                // Общее с более новым состоянием уже пройдено.
                if !seen.set(o.ptr.block) {
                    continue;
                }
                let who = (o.file, o.page, o.height);
                self.nodes.read(disk, who, &o.ptr, &mut b)?;
                let Some(height) = o.height.checked_sub(1) else {
                    continue;
                };
                for i in 0..self.nodes.fan() {
                    let child = Orphan {
                        file: o.file,
                        page: (u64::from(o.page) + i * self.nodes.span(height)) as u32,
                        height,
                        ptr: self.nodes.entry(&b, i),
                    };
                    if !child.ptr.is_hole() {
                        push(&mut walk, child)?;
                    }
                }
            }
        }
        let mut words = (0..self.blocks).step_by(64);
        if words.any(|b| seen.word(b) != self.used.word(b)) {
            return Err(Error::Corrupt("free map"));
        }
        Ok(())
    }
}

/// Блоки журнала при монтировании. Где лежит следующий, известно только из
/// предыдущего, но выделяются блоки подряд: он почти всегда чуть ниже.
/// Поэтому читается сразу отрезок перед нужным: на сетевом диске каждое
/// чтение по одному — миллисекунды, а блоков до [`MAX_CHAIN`].
#[derive(Default)]
struct Near(Vec<(u64, Box<Block>)>);

impl Near {
    fn read<D: Disk + ?Sized>(
        &mut self,
        disk: &mut D,
        block: u64,
        out: &mut Block,
    ) -> Result<(), Error> {
        if let Some((_, b)) = self.0.iter().find(|(at, _)| *at == block) {
            *out = **b;
            return Ok(());
        }
        self.0.clear();
        room(&mut self.0, READ_BATCH)?;
        let from = (block + 1).saturating_sub(READ_BATCH as u64);
        let all = (from..=block).map(|b| (b, Box::new([0u8; BLOCK])));
        self.0.extend(all);
        if disk.read_many(&mut self.0).is_ok()
            && let Some((_, b)) = self.0.last()
        {
            *out = **b;
            return Ok(());
        }
        // Не читается сосед, до которого дела нет.
        self.0.clear();
        disk.read(block, out)
    }
}

/// Что на местах без целого суперблока.
pub(crate) enum Rest {
    Zero,
    Foreign,
    Damaged,
    Unfinished(Super),
}

/// Каталог и все каталоги под ним. Кольцо не зациклит: у каталога одно
/// имя, а корень имени не имеет.
pub(crate) fn below(index: &Index, dir: u32) -> Result<Vec<u32>, Error> {
    let mut walk = Vec::new();
    push(&mut walk, dir)?;
    let mut i = 0;
    while let Some(d) = walk.get(i).and_then(|d| index.get(d)) {
        i += 1;
        for &(id, _) in d.values().filter(|(id, _)| index.contains_key(id)) {
            push(&mut walk, id)?;
        }
    }
    Ok(walk)
}

/// Имена согласованы с таблицей файлов: родитель — каталог, достижимый от
/// корня, у каталога одно имя, число имён у файла — как записано.
pub(crate) fn catalog(table: &Table, names: &Table) -> Result<Index, Error> {
    let bad = Error::Corrupt("catalogue");
    if table.row(ROOT).map_err(|_| bad)?.kind != Kind::Dir {
        return Err(bad);
    }
    let mut index = Index::new();
    let mut total = 0usize;
    for id in 0..table.pages.len() as u32 * ROWS {
        let (page, i) = parts(id);
        let Some(r) = Row::get(&table.pages[page], i)? else {
            continue;
        };
        if id > MAX_ID || r.len > MAX_FILE || !tall(r.height, &r.root) {
            return Err(bad);
        }
        if r.kind == Kind::Dir {
            index.insert(id, BTreeMap::new());
        }
        total += 1;
    }
    let mut links: BTreeMap<u32, u32> = BTreeMap::new();
    for (i, page) in names.pages.iter().enumerate() {
        for e in rows::entries(page) {
            let e = e?;
            let dir = index.get_mut(&e.parent).ok_or(bad)?;
            if dir.insert(Box::from(e.name), (e.id, i as u32)).is_some() {
                return Err(bad);
            }
            *links.entry(e.id).or_default() += 1;
        }
    }
    for (&id, &n) in &links {
        let r = table.row(id).map_err(|_| bad)?;
        if id == ROOT || r.links != n || (r.kind == Kind::Dir && n != 1) {
            return Err(bad);
        }
    }
    if links.len() + 1 != total {
        return Err(Error::Corrupt("file without a name"));
    }
    if below(&index, ROOT)?.len() != index.len() {
        return Err(Error::Corrupt("directory cycle"));
    }
    Ok(index)
}

/// Высота дерева с таким корнем возможна.
pub(crate) fn tall(height: u8, root: &Ptr) -> bool {
    height <= MAX_HEIGHT && (root.is_hole() || height > 0)
}

/// Читает внутренний файл целиком, пачками.
fn load_table<D: Disk + ?Sized>(
    t: &mut Table,
    n: u32,
    nodes: &mut Nodes,
    disk: &mut D,
) -> Result<(), Error> {
    let beyond = t.overlay.last().is_some_and(|p| p >= n);
    if beyond || u64::from(n) > nodes.blocks || !tall(t.root.1, &t.root.0) {
        return Err(Error::Corrupt("catalogue page"));
    }
    for first in (0..n).step_by(READ_BATCH) {
        let mut ptrs = Vec::new();
        let mut batch = Vec::new();
        for page in first..n.min(first.saturating_add(READ_BATCH as u32)) {
            let p = match t.overlay.get(&page) {
                Some(&p) => p,
                None => nodes.lookup(disk, t.file, t.root, page)?,
            };
            // Пустая страница каталога тоже пишется: дыра здесь — порча.
            if p.is_hole() || p.block >= nodes.blocks {
                return Err(Error::Corrupt("catalogue page"));
            }
            push(&mut ptrs, (page, p))?;
            push(&mut batch, (p.block, Box::new([0u8; BLOCK])))?;
        }
        disk.read_many(&mut batch)?;
        for ((page, p), (_, mut b)) in ptrs.into_iter().zip(batch) {
            if !nodes.open((t.file, page, 0), &p, &mut b) {
                return Err(Error::Corrupt("catalogue page seal"));
            }
            push(&mut t.pages, b)?;
        }
    }
    Ok(())
}
