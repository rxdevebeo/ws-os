//! Хранилище файлов `/files` (этап 17): файл записывается один
//! раз целиком и дальше только читается. В памяти — каталог (имя → участки
//! диска), содержимое файлов ядро читает с диска по мере надобности.
//!
//! Устройство диска:
//!
//! - блоки по [`BLOCK`] байт; суперблоки — общие с `/data` и `/db`
//!   (`wsos_store::head`): пара в начале диска и пара на 64 МиБ, назначение
//!   [`ROLE`], поколение, размер и ссылка на последнюю запись журнала
//!   ([`Link`]). Первый мегабайт не занят;
//! - журнал — цепочка записей: каждая — непрерывный участок с изменениями
//!   каталога ([`Op`]) и ссылкой на предыдущую. Первая запись цепочки ссылки не
//!   имеет: с неё каталог начинается с пустого. Когда цепочка вдвое больше
//!   самого каталога, фиксация пишет каталог целиком и начинает новую;
//! - файл — участки ([`Extent`]): сначала данные, за ними таблица сумм (8 байт
//!   на [`CHUNK`]). Хеш таблицы — в каталоге. Прочитанная порция, которая не
//!   сошлась с суммой, — ошибка чтения, а не чужие данные.
//!
//! Фиксация: данные файлов и записи журнала → сброс кэша диска → суперблок в
//! другой слот с поколением на 1 больше, в оба его места → сброс. Состояние
//! после сбоя — ровно одно из зафиксированных, недописанные файлы в него не
//! попадают.
//!
//! Откат: если журнал новейшего состояния не читается, монтируется прежнее
//! ([`Store::rolled_back`]). Для этого место, которое освободила фиксация,
//! свободно только после следующей: блоки прежнего состояния не
//! перезаписываются, пока на него можно откатиться. Место удалённого файла
//! свободно, когда это так и закрыты все его дескрипторы ([`File`] живёт,
//! пока есть хоть одна ссылка `Arc`).
//!
//! Диск крейт сам пишет только при разметке; в работе он даёт план
//! ([`Store::prepare`]), а пишет его ядро, асинхронно. Изменения каталога во
//! время записи плана разрешены и входят в следующую фиксацию. Разбор диска не
//! доверяет ничему: испорченный образ — ошибка, не паника (`fuzz/`).

#![no_std]

extern crate alloc;

mod record;
mod space;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::Bound;
use record::Item;
pub use record::{Link, Op};
use space::Space;
pub use wsos_store::{BLOCK, Disk, Error, MIN_BLOCKS};
use wsos_store::head::{self, FIRST, Head, PLACES, Rest};

/// Сумма данных и метаданных.
pub fn hash(data: &[u8]) -> u64 {
    wsos_store::hash(0, data)
}

/// Порция данных со своей суммой: ею ядро и читает файлы.
pub const CHUNK: usize = 64 * 1024;
/// Наибольшее хранилище в блоках (16 ТиБ).
pub const MAX_BLOCKS: u64 = 1 << 32;
/// Наибольший файл (1 ТиБ): таблица сумм — 128 МиБ, ядро ограничивает раньше.
pub const MAX_FILE: u64 = 1 << 40;
/// Наибольшая длина пути внутри хранилища.
pub const MAX_PATH: usize = 1024;
/// Наибольшая длина имени (NAME_MAX).
pub const MAX_NAME: usize = 255;
/// Имён (файлов и каталогов) в хранилище.
pub const MAX_NAMES: usize = 1 << 20;
/// Участков у файла: больше — диск раздроблен, места под файл нет.
pub const MAX_EXTENTS: usize = 2048;
/// Назначение диска в суперблоке: `/data` — 1, `/db` — 2.
pub const ROLE: u8 = 3;
/// Наибольшие номер файла и поколение: следующие — прибавлением единицы.
const MAX_ID: u64 = u64::MAX / 2;
/// Цепочка журнала меньше этого (в блоках) заново не пишется.
const MIN_CHAIN: u64 = 256;
/// Блоков запаса сверх каталога: на записи до и после его переписывания.
const MARGIN: u64 = 32;

/// Участок диска: `len` блоков с блока `start`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub start: u64,
    pub len: u32,
}

/// Файл: неизменяем. Место освобождается, когда файл удалён и ссылок `Arc` на
/// него не осталось.
#[derive(Debug, PartialEq, Eq)]
pub struct File {
    pub id: u64,
    pub size: u64,
    /// Наносекунды Unix.
    pub mtime: i64,
    /// Хеш таблицы сумм.
    pub sums: u64,
    pub extents: Vec<Extent>,
}

/// Блоков под данные файла из `size` байт.
pub fn data_blocks(size: u64) -> u64 {
    size.div_ceil(BLOCK as u64)
}

/// Порций (и сумм) у файла из `size` байт.
pub fn chunks(size: u64) -> u64 {
    size.div_ceil(CHUNK as u64)
}

/// Блоков под таблицу сумм.
pub fn sum_blocks(size: u64) -> u64 {
    (chunks(size) * 8).div_ceil(BLOCK as u64)
}

/// Таблица сумм в том виде, в каком лежит на диске, и её хеш.
pub fn sum_table(sums: &[u64]) -> (Vec<u8>, u64) {
    let mut out = Vec::with_capacity((sums.len() * 8).next_multiple_of(BLOCK));
    for s in sums {
        out.extend_from_slice(&s.to_le_bytes());
    }
    let h = hash(&out);
    out.resize(out.len().next_multiple_of(BLOCK), 0);
    (out, h)
}

impl File {
    /// Блоков всего: данные и суммы.
    pub fn blocks(&self) -> u64 {
        data_blocks(self.size) + sum_blocks(self.size)
    }

    /// Где лежит блок файла `index`: блок диска и сколько блоков файла идут
    /// дальше подряд, считая его.
    pub fn locate(&self, index: u64) -> Option<(u64, u64)> {
        locate(&self.extents, index)
    }

    /// Первый блок таблицы сумм (за данными).
    pub fn sums_at(&self) -> u64 {
        data_blocks(self.size)
    }

    /// Разбирает таблицу сумм, прочитанную с диска.
    pub fn parse_sums(&self, table: &[u8]) -> Result<Vec<u64>, Error> {
        let want = usize::try_from(chunks(self.size) * 8).map_err(|_| Error::NoMemory)?;
        let table = table.get(..want).ok_or(Error::Corrupt("sum table"))?;
        if hash(table) != self.sums {
            return Err(Error::Corrupt("sum table"));
        }
        let mut sums = Vec::new();
        sums.try_reserve_exact(want / 8)
            .map_err(|_| Error::NoMemory)?;
        sums.extend(
            table
                .as_chunks::<8>()
                .0
                .iter()
                .map(|c| u64::from_le_bytes(*c)),
        );
        Ok(sums)
    }
}

/// [`File::locate`] по участкам недописанного файла.
pub fn locate(extents: &[Extent], mut index: u64) -> Option<(u64, u64)> {
    for e in extents {
        let len = u64::from(e.len);
        if index < len {
            return Some((e.start + index, len - index));
        }
        index -= len;
    }
    None
}

/// Узел каталога.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    Dir,
    File(Arc<File>),
}

/// Почему каталог отказал: коды — дело ядра.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Неверный путь.
    Path,
    Missing,
    Exists,
    NotDir,
    IsDir,
    NotEmpty,
    /// Предел имён.
    Full,
    /// Не хватило памяти.
    Memory,
}

/// Файл, который пишется: место занято, в каталоге его ещё нет.
#[derive(Debug, Default)]
pub struct Draft {
    extents: Vec<Extent>,
}

impl Draft {
    pub fn extents(&self) -> &[Extent] {
        &self.extents
    }

    /// Занято блоков.
    pub fn blocks(&self) -> u64 {
        self.extents.iter().map(|e| u64::from(e.len)).sum()
    }
}

/// План фиксации: записать `writes`, сбросить кэш диска, записать
/// `superblock`, сбросить ещё раз — и [`Store::applied`].
pub struct Plan {
    /// Блок диска и данные, целое число блоков.
    pub writes: Vec<(u64, Vec<u8>)>,
    pub superblock: Vec<u8>,
    /// Куда: оба места слота.
    pub places: [u64; 2],
    links: Vec<Link>,
    whole: bool,
}

/// План без сумм и ссылок. Суммы всего каталога — миллисекунды, а хранилище
/// для них не нужно: [`Unsealed::seal`] зовут, отпустив его замок.
pub struct Unsealed {
    writes: Vec<(u64, Vec<u8>)>,
    links: Vec<Link>,
    prev: Option<Link>,
    whole: bool,
    generation: u64,
    blocks: u64,
    slot: usize,
}

impl Unsealed {
    pub fn seal(mut self) -> Plan {
        let mut prev = self.prev;
        for ((_, data), link) in self.writes.iter_mut().zip(&mut self.links) {
            record::seal(data, prev);
            link.hash = hash(&data[..link.len as usize]);
            prev = Some(*link);
        }
        Plan {
            superblock: superblock(self.blocks, self.generation, prev).into(),
            writes: self.writes,
            places: PLACES[self.slot],
            links: self.links,
            whole: self.whole,
        }
    }
}

/// Записи плана и где они лежат.
#[derive(Default)]
struct Placed {
    writes: Vec<(u64, Vec<u8>)>,
    links: Vec<Link>,
}

impl Placed {
    /// `false` — изменениям не хватило места.
    fn fill<'a>(
        &mut self,
        space: &mut Space,
        items: impl Iterator<Item = Item<'a>>,
        mut left: u64,
    ) -> Result<bool, Error> {
        let mut items = items.peekable();
        let mut rest = record::Rest::default();
        loop {
            let max = (space.largest() as usize).saturating_mul(BLOCK);
            let Some(mut data) = record::next(&mut items, &mut rest, &mut left, max)? else {
                return Ok(false);
            };
            let mut link = Link {
                start: 0,
                len: data.len() as u32,
                hash: 0,
            };
            (self.writes.try_reserve(1))
                .and_then(|()| self.links.try_reserve(1))
                .map_err(|_| Error::NoMemory)?;
            let Some(start) = space.take_exact(link.blocks()) else {
                return Ok(false);
            };
            link.start = start;
            data.resize(data.len().next_multiple_of(BLOCK), 0);
            self.writes.push((start, data));
            self.links.push(link);
            if rest.is_empty() && items.peek().is_none() {
                return Ok(true);
            }
        }
    }
}

/// Удалённый файл: место свободно после фиксации, следующей за `generation`;
/// 0 — файла нет ни в одном плане, место свободно, когда его закроют.
struct Limbo {
    file: Arc<File>,
    generation: u64,
}

pub struct Store {
    blocks: u64,
    generation: u64,
    /// Слот суперблока зафиксированного состояния: следующий пишется в другой.
    slot: usize,
    /// Смонтировано прежнее состояние: новейшее не читалось.
    rolled_back: bool,
    /// Освобождено последней фиксацией: свободно после следующей.
    cooling: Vec<(u64, u64)>,
    /// Файлы с номером меньше вошли в какой-то план.
    planned: u64,
    names: BTreeMap<String, Node>,
    next_id: u64,
    space: Space,
    /// Изменения после последнего плана.
    ops: Vec<Op>,
    /// Байт в именах `ops`.
    queued: u64,
    /// Записи журнала зафиксированного состояния, от старых к новым.
    chain: Vec<Link>,
    limbo: Vec<Limbo>,
    /// План отдан и не применён.
    writing: bool,
    /// Прошлый план не записан: следующий — каталог целиком.
    rewrite: bool,
    /// Записи несостоявшихся планов: суперблок мог попасть на диск, поэтому
    /// место держится до удачной фиксации.
    stale: Vec<Link>,
    /// Байт записи каталога целиком.
    live: u64,
}

/// Путь внутри хранилища: части через `/`, без пустых, `.`, `..` и NUL.
pub fn valid_path(path: &str) -> bool {
    path.len() <= MAX_PATH
        && path.split('/').all(|c| {
            !c.is_empty() && c.len() <= MAX_NAME && c != "." && c != ".." && !c.contains('\0')
        })
}

fn parent(path: &str) -> Option<&str> {
    path.rsplit_once('/').map(|(p, _)| p)
}

/// Имена строго внутри каталога `dir`.
fn inside<'a>(
    names: &'a BTreeMap<String, Node>,
    dir: &str,
) -> impl Iterator<Item = (&'a String, &'a Node)> + use<'a> {
    let mut prefix = String::from(dir);
    prefix.push('/');
    names
        .range::<str, _>((Bound::Excluded(prefix.as_str()), Bound::Unbounded))
        .take_while(move |(p, _)| p.starts_with(&prefix))
}

/// Изменение каталога при монтировании: те же правила, что в работе.
fn replay(s: &mut Store, op: Op) -> Result<(), Error> {
    let bad = |_| Error::Corrupt("catalogue");
    match op {
        Op::Dir(path) => {
            check_new(&s.names, &path).map_err(bad)?;
            insert(&mut s.names, &mut s.live, path, Node::Dir);
        }
        Op::File(path, file) => {
            check_new(&s.names, &path).map_err(bad)?;
            if file.id > MAX_ID || file.size > MAX_FILE {
                return Err(Error::Corrupt("file"));
            }
            let blocks: u64 = file.extents.iter().map(|e| u64::from(e.len)).sum();
            if blocks != file.blocks() {
                return Err(Error::Corrupt("file extents"));
            }
            for e in &file.extents {
                s.space
                    .take(e.start, u64::from(e.len))
                    .map_err(|()| Error::Corrupt("file extents"))?;
            }
            s.next_id = s.next_id.max(file.id + 1);
            insert(&mut s.names, &mut s.live, path, Node::File(file));
        }
        Op::Remove(path) => {
            check_remove(&s.names, &path).map_err(bad)?;
            if let Some(Node::File(f)) = take(&mut s.names, &mut s.live, &path) {
                s.space.give_all(&f.extents);
            }
        }
        Op::Rename(from, to) => {
            check_rename(&s.names, &from, &to).map_err(bad)?;
            let moved = moving(&s.names, &from).map_err(|_| Error::NoMemory)?;
            rename(&mut s.names, &mut s.live, moved, &from, &to);
        }
    }
    Ok(())
}

fn check_new(names: &BTreeMap<String, Node>, path: &str) -> Result<(), Refused> {
    if !valid_path(path) {
        return Err(Refused::Path);
    }
    match parent(path).map(|p| names.get(p)) {
        None | Some(Some(Node::Dir)) => {}
        Some(Some(Node::File(_))) => return Err(Refused::NotDir),
        Some(None) => return Err(Refused::Missing),
    }
    if names.contains_key(path) {
        return Err(Refused::Exists);
    }
    if names.len() >= MAX_NAMES {
        return Err(Refused::Full);
    }
    Ok(())
}

fn check_remove(names: &BTreeMap<String, Node>, path: &str) -> Result<(), Refused> {
    match names.get(path) {
        None => Err(Refused::Missing),
        Some(Node::Dir) if inside(names, path).next().is_some() => Err(Refused::NotEmpty),
        Some(_) => Ok(()),
    }
}

fn check_rename(names: &BTreeMap<String, Node>, from: &str, to: &str) -> Result<(), Refused> {
    if !names.contains_key(from) {
        return Err(Refused::Missing);
    }
    // Каталог внутрь самого себя — неверный путь, как EINVAL в Linux.
    if to
        .strip_prefix(from)
        .is_some_and(|rest| rest.starts_with('/'))
    {
        return Err(Refused::Path);
    }
    check_new(names, to)?;
    // Имена внутри каталога после переноса могут перерасти предел.
    let grown = to.len().saturating_sub(from.len());
    if grown > 0 && inside(names, from).any(|(p, _)| p.len() + grown > MAX_PATH) {
        return Err(Refused::Path);
    }
    Ok(())
}

fn insert(names: &mut BTreeMap<String, Node>, live: &mut u64, path: String, node: Node) {
    *live += record::node_len(&path, &node);
    names.insert(path, node);
}

fn take(names: &mut BTreeMap<String, Node>, live: &mut u64, path: &str) -> Option<Node> {
    let node = names.remove(path)?;
    *live -= record::node_len(path, &node);
    Some(node)
}

/// Место ещё под одну запись: следующий `push` кучу не трогает. В ядре отказ
/// растущего `Vec` — паника.
fn room<T>(v: &mut Vec<T>) -> Result<(), Refused> {
    v.try_reserve(1).map_err(|_| Refused::Memory)
}

/// Имена, которые перенесёт переименование `from`.
fn moving(names: &BTreeMap<String, Node>, from: &str) -> Result<Vec<String>, Refused> {
    let mut moved = Vec::new();
    for (path, _) in inside(names, from) {
        room(&mut moved)?;
        moved.push(path.clone());
    }
    room(&mut moved)?;
    moved.push(from.into());
    Ok(moved)
}

fn rename(
    names: &mut BTreeMap<String, Node>,
    live: &mut u64,
    moved: Vec<String>,
    from: &str,
    to: &str,
) {
    for path in moved {
        if let Some(node) = take(names, live, &path) {
            let mut new = String::from(to);
            new.push_str(&path[from.len()..]);
            insert(names, live, new, node);
        }
    }
}

/// Следующее имя в каталоге `dir` после `after` (по порядку байт) среди полных
/// путей `names`. Содержимое вложенных каталогов не обходится: иначе программа
/// с большим каталогом надолго занимала бы ядро одним вызовом.
pub fn child<'a, N>(
    names: &'a BTreeMap<String, N>,
    dir: &str,
    after: Option<&str>,
) -> Option<(&'a str, &'a N)> {
    let base = dir.len() + 1;
    let mut from = String::from(dir);
    from.push('/');
    let prefix = from.clone();
    from.push_str(after.unwrap_or(""));
    let mut skip = Bound::Excluded(from);
    loop {
        let range = (skip.as_ref().map(String::as_str), Bound::<&str>::Unbounded);
        let (path, node) = names.range::<str, _>(range).next()?;
        let rest = path.strip_prefix(prefix.as_str())?;
        let Some(slash) = rest.find('/') else {
            return Some((rest, node));
        };
        // `0` — следующий байт за `/`: первое имя после содержимого.
        let mut next = String::from(&path[..base + slash]);
        next.push('0');
        skip = Bound::Included(next);
    }
}

impl Store {
    /// Размечает диск: пустое хранилище. Прежнее содержимое теряется.
    pub fn format(disk: &mut impl Disk) -> Result<Self, Error> {
        let blocks = disk.blocks().min(MAX_BLOCKS);
        if blocks < MIN_BLOCKS {
            return Err(Error::Invalid("the disk is too small"));
        }
        let store = Self::empty(blocks);
        // Сначала стереть все места: прежний суперблок с большим поколением
        // не должен пережить новый.
        for at in PLACES.into_iter().flatten() {
            disk.write(at, &[0u8; BLOCK])?;
        }
        disk.flush()?;
        let buf = superblock(store.blocks, store.generation, None);
        for at in PLACES[store.slot] {
            disk.write(at, &buf)?;
        }
        disk.flush()?;
        Ok(store)
    }

    fn empty(blocks: u64) -> Self {
        let mut space = Space::new(FIRST, blocks);
        // Вторая пара суперблоков — посреди места данных.
        let _ = space.take(PLACES[0][1], 2);
        Self {
            blocks,
            generation: 1,
            slot: 1,
            rolled_back: false,
            cooling: Vec::new(),
            planned: 1,
            names: BTreeMap::new(),
            next_id: 1,
            space,
            ops: Vec::new(),
            queued: 0,
            chain: Vec::new(),
            limbo: Vec::new(),
            writing: false,
            rewrite: false,
            stale: Vec::new(),
            live: 0,
        }
    }

    /// Суперблок: ссылка на последнюю запись — в его указателе, длина и хеш
    /// записи — в печати.
    /// Последняя запись журнала из суперблока.
    fn last(h: &Head) -> Option<Link> {
        let mut w = [0u8; 8];
        w.copy_from_slice(&h.seal[..8]);
        let hash = u64::from_le_bytes(w);
        let mut w = [0u8; 4];
        w.copy_from_slice(&h.seal[8..12]);
        let len = u32::from_le_bytes(w);
        (len != 0).then_some(Link {
            start: h.block,
            len,
            hash,
        })
    }

    /// Монтирует хранилище; `None` — его на диске нет (пусто, чужое или диск
    /// другого назначения). Метка без целого суперблока — порча, а не чужой
    /// диск. Журнал новейшего состояния не читается — берётся прежнее
    /// ([`Store::rolled_back`]); ошибка чтения или нехватка памяти — ошибка,
    /// а не повод откатиться.
    pub fn mount(disk: &mut impl Disk) -> Result<Option<Self>, Error> {
        if disk.blocks() < MIN_BLOCKS {
            return Ok(None);
        }
        let (heads, rest) = head::read(disk)?;
        if heads.iter().any(|(_, h)| h.role != ROLE) {
            return Ok(None);
        }
        let top = heads.first().map(|(_, h)| h.generation);
        let mut last = match rest {
            _ if !heads.is_empty() => Error::Corrupt("no valid superblock"),
            Rest::Zero | Rest::Foreign | Rest::Unfinished => return Ok(None),
            Rest::Damaged => return Err(Error::Corrupt("no valid superblock")),
        };
        for (i, (slot, h)) in heads.iter().enumerate() {
            match Self::load(disk, h) {
                Ok(mut s) => {
                    // Следующая фиксация — новее и испорченного.
                    s.generation = top.unwrap_or(h.generation);
                    (s.slot, s.rolled_back) = (*slot, i > 0);
                    return Ok(Some(s));
                }
                Err(e @ Error::Corrupt(_)) => last = e,
                Err(e) => return Err(e),
            }
        }
        Err(last)
    }

    fn load(disk: &mut impl Disk, h: &Head) -> Result<Self, Error> {
        let (generation, blocks) = (h.generation, h.blocks);
        if generation > MAX_ID || !(MIN_BLOCKS..=disk.blocks().min(MAX_BLOCKS)).contains(&blocks) {
            return Err(Error::Corrupt("superblock"));
        }
        let mut s = Self::empty(blocks);
        s.generation = generation;
        // Цепочка — от новой записи к старой, изменения — в обратном порядке.
        // Записи не пересекаются, поэтому их сумма не больше диска: испорченная
        // (зацикленная) цепочка конечна.
        let mut next = Self::last(h);
        let mut total = 0;
        while let Some(link) = next {
            total += link.blocks();
            if total > blocks {
                return Err(Error::Corrupt("journal chain"));
            }
            let data = read_record(disk, blocks, link)?;
            next = record::previous(&data)?;
            s.chain.try_reserve(1).map_err(|_| Error::NoMemory)?;
            s.chain.push(link);
        }
        s.chain.reverse();
        let mut part = Vec::new();
        for link in s.chain.clone() {
            let data = read_record(disk, blocks, link)?;
            for op in record::ops(&data, &mut part)? {
                replay(&mut s, op?)?;
            }
        }
        if !part.is_empty() {
            return Err(Error::Corrupt("journal entry is cut"));
        }
        for link in &s.chain {
            s.space
                .take(link.start, link.blocks())
                .map_err(|()| Error::Corrupt("journal overlaps a file"))?;
        }
        s.planned = s.next_id;
        Ok(s)
    }

    /// Смонтировано прежнее состояние: подтверждённая фиксация потеряна.
    pub fn rolled_back(&self) -> bool {
        self.rolled_back
    }

    pub fn blocks(&self) -> u64 {
        self.blocks
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Свободных блоков, без запаса под журнал.
    pub fn free(&self) -> u64 {
        self.space.free().saturating_sub(self.reserve())
    }

    /// Место под журнал: каталог целиком дважды (старый и новый) и запас.
    fn reserve(&self) -> u64 {
        (2 * self.catalogue() + 2 * MARGIN).min(self.blocks / 4)
    }

    /// Блоков под каталог целиком: с заголовками записей и неполными блоками.
    fn catalogue(&self) -> u64 {
        let blocks = self.live.div_ceil(BLOCK as u64);
        blocks + blocks / 8 + 2
    }

    /// На полном диске новое имя забирало бы запас, которым фиксируются
    /// удаления.
    fn check_space(&self) -> Result<(), Refused> {
        match self.free() {
            0 => Err(Refused::Full),
            _ => Ok(()),
        }
    }

    pub fn get(&self, path: &str) -> Option<&Node> {
        self.names.get(path)
    }

    /// Имён всего.
    pub fn count(&self) -> usize {
        self.names.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &Node)> {
        self.names.iter().map(|(p, n)| (p.as_str(), n))
    }

    /// Имена по порядку после `after`: обход каталога порциями.
    pub fn iter_after(&self, after: &str) -> impl Iterator<Item = (&str, &Node)> {
        let from = (Bound::Excluded(after), Bound::Unbounded);
        self.names
            .range::<str, _>(from)
            .map(|(p, n)| (p.as_str(), n))
    }

    /// Следующее имя в каталоге `dir` после `after` (по порядку байт) и его
    /// узел. Содержимое вложенных каталогов не обходится.
    pub fn child(&self, dir: &str, after: Option<&str>) -> Option<(&str, &Node)> {
        child(&self.names, dir, after)
    }

    /// Есть ли что фиксировать: изменения или место, которое освободит
    /// следующая фиксация, даже пустая.
    pub fn dirty(&self) -> bool {
        let now = self.generation;
        !self.ops.is_empty()
            || self.rewrite
            || !self.cooling.is_empty()
            || self.limbo.iter().any(|l| l.generation != 0 && l.generation >= now)
    }

    /// Номер для нового файла (его `st_ino`, пока он пишется).
    pub fn new_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    /// Занимает под файл ещё `blocks` блоков: сначала сразу за последним
    /// участком, дальше — самыми большими кусками. Отказ ничего не меняет.
    pub fn extend(&mut self, draft: &mut Draft, blocks: u64) -> Result<(), Error> {
        if blocks > self.free() {
            return Err(Error::NoSpace);
        }
        let (had, mut left) = (draft.blocks(), blocks);
        while left > 0 {
            let want = left.min(u64::from(u32::MAX));
            let after = draft
                .extents
                .last()
                .map(|e| e.start + u64::from(e.len))
                .and_then(|at| Some((at, self.space.take_at(at, want)?)));
            let Some((start, len)) = after.or_else(|| self.space.take_best(want)) else {
                break;
            };
            match draft.extents.last_mut() {
                Some(e)
                    if e.start + u64::from(e.len) == start
                        && u64::from(e.len) + len <= u64::from(u32::MAX) =>
                {
                    e.len += len as u32;
                }
                _ => draft.extents.push(Extent {
                    start,
                    len: len as u32,
                }),
            }
            left -= len;
        }
        if left == 0 && draft.extents.len() <= MAX_EXTENTS {
            return Ok(());
        }
        self.shrink(draft, had);
        Err(Error::NoSpace)
    }

    /// Оставляет у файла первые `keep` блоков, остальное свободно.
    fn shrink(&mut self, draft: &mut Draft, keep: u64) {
        let mut extra = draft.blocks().saturating_sub(keep);
        while extra > 0 {
            let Some(e) = draft.extents.last_mut() else {
                return;
            };
            let cut = extra.min(u64::from(e.len));
            e.len -= cut as u32;
            self.space.give(e.start + u64::from(e.len), cut);
            if e.len == 0 {
                draft.extents.pop();
            }
            extra -= cut;
        }
    }

    /// Бросает недописанный файл.
    pub fn abandon(&mut self, mut draft: Draft) {
        self.shrink(&mut draft, 0);
    }

    /// Дописанный файл входит в каталог под именем `path`. Данные и таблица
    /// сумм уже записаны в участки `draft` (сброс кэша диска сделает
    /// фиксация); лишнее место освобождается, участки в `file` заполняются
    /// здесь. С `replace` имя прежнего файла переходит к новому в той же
    /// фиксации: прежний живёт, пока его читают. При отказе `draft` цел.
    pub fn finish(
        &mut self,
        draft: &mut Draft,
        path: &str,
        mut file: File,
        replace: bool,
    ) -> Result<Arc<File>, Refused> {
        if file.size > MAX_FILE || draft.blocks() < file.blocks() {
            return Err(Refused::Path);
        }
        // Две: удаление прежнего и новый файл.
        self.ops.try_reserve(2).map_err(|_| Refused::Memory)?;
        match self.names.get(path) {
            Some(Node::File(_)) if replace => self.remove(path, false)?,
            Some(Node::Dir) if replace => return Err(Refused::IsDir),
            _ => check_new(&self.names, path)?,
        }
        self.shrink(draft, file.blocks());
        file.extents = core::mem::take(&mut draft.extents);
        let file = Arc::new(file);
        insert(
            &mut self.names,
            &mut self.live,
            path.into(),
            Node::File(file.clone()),
        );
        self.note(Op::File(path.into(), file.clone()));
        Ok(file)
    }

    /// Можно ли создать `path`.
    pub fn may_create(&self, path: &str) -> Result<(), Refused> {
        check_new(&self.names, path)?;
        self.check_space()
    }

    pub fn mkdir(&mut self, path: &str) -> Result<(), Refused> {
        check_new(&self.names, path)?;
        self.check_space()?;
        room(&mut self.ops)?;
        insert(&mut self.names, &mut self.live, path.into(), Node::Dir);
        self.note(Op::Dir(path.into()));
        Ok(())
    }

    /// Удаляет файл (`dir` — пустой каталог).
    pub fn remove(&mut self, path: &str, dir: bool) -> Result<(), Refused> {
        match (self.names.get(path), dir) {
            (Some(Node::Dir), false) => return Err(Refused::IsDir),
            (Some(Node::File(_)), true) => return Err(Refused::NotDir),
            _ => {}
        }
        check_remove(&self.names, path)?;
        room(&mut self.ops)?;
        room(&mut self.limbo)?;
        if let Some(Node::File(file)) = take(&mut self.names, &mut self.live, path) {
            // Удаление войдёт в следующий план, а не в тот, что пишется.
            let generation = if file.id < self.planned {
                self.generation + 1 + u64::from(self.writing)
            } else {
                0
            };
            self.limbo.push(Limbo { file, generation });
        }
        self.note(Op::Remove(path.into()));
        Ok(())
    }

    fn note(&mut self, op: Op) {
        self.queued += op.cost();
        self.ops.push(op);
    }

    /// Кучи под изменения, которых ещё не взял план: программа выбирает её
    /// сама, повторяя вызов, и предел ставит тот, кто зовёт.
    pub fn queued(&self) -> u64 {
        self.queued
    }

    /// Имён, которые перенесёт переименование `from`, и байт в них. Больше
    /// `max` имён не считает: `None`.
    pub fn moves(&self, from: &str, max: usize) -> Option<(u64, u64)> {
        let (mut names, mut bytes) = (1, from.len() as u64);
        for (path, _) in inside(&self.names, from) {
            if names >= max as u64 {
                return None;
            }
            (names, bytes) = (names + 1, bytes + path.len() as u64);
        }
        Some((names, bytes))
    }

    /// Переносит файл или каталог. С `replace` занятое имя заменяется, как в
    /// Linux (файл — файлом, пустой каталог — каталогом), в одной фиксации.
    pub fn rename(&mut self, from: &str, to: &str, replace: bool) -> Result<(), Refused> {
        if from == to {
            return self.names.get(from).map(|_| ()).ok_or(Refused::Missing);
        }
        // Две: удаление цели и перенос.
        self.ops.try_reserve(2).map_err(|_| Refused::Memory)?;
        match check_rename(&self.names, from, to) {
            Err(Refused::Exists) if replace => {
                let dir = matches!(self.names.get(from), Some(Node::Dir));
                // Длина имён внутри каталога — до удаления цели: отказ
                // ничего не меняет.
                let grown = to.len().saturating_sub(from.len());
                if inside(&self.names, from).any(|(p, _)| p.len() + grown > MAX_PATH) {
                    return Err(Refused::Path);
                }
                let moved = moving(&self.names, from)?;
                self.remove(to, dir)?;
                rename(&mut self.names, &mut self.live, moved, from, to);
            }
            r => {
                r?;
                let moved = moving(&self.names, from)?;
                rename(&mut self.names, &mut self.live, moved, from, to);
            }
        }
        self.note(Op::Rename(from.into(), to.into()));
        Ok(())
    }

    /// Освобождает место удалённых файлов, которые никто не читает. Зовётся
    /// после фиксации и при закрытии последнего дескриптора.
    pub fn reap(&mut self) {
        let (space, generation) = (&mut self.space, self.generation);
        self.limbo.retain(|l| {
            // На состояние до удаления ещё можно откатиться.
            let held = (l.generation != 0 && l.generation >= generation)
                || Arc::strong_count(&l.file) > 1;
            if !held {
                space.give_all(&l.file.extents);
            }
            held
        });
    }

    /// Записи плана по местам, без сумм; `None` — не хватило
    /// места. Запись — не больше самой большой дыры: место,
    /// которое держит откат, дробит свободное, а кодировать каталог заново
    /// записями мельче — под замком — дорого.
    fn place(&mut self, whole: bool) -> Result<Option<Placed>, Error> {
        let Self { names, ops, space, live, .. } = self;
        let mut placed = Placed::default();
        let done = if whole {
            let items = names.iter().map(|(p, n)| match n {
                Node::Dir => Item::Dir(p),
                Node::File(f) => Item::File(p, f),
            });
            placed.fill(space, items, *live)
        } else {
            let bytes = ops.iter().map(|o| o.item().len() as u64).sum();
            placed.fill(space, ops.iter().map(Op::item), bytes)
        };
        // Неудачный план оставит здесь свои записи ([`Store::failed`]).
        let n = placed.links.len();
        let done = done.and_then(|ok| {
            (self.chain.try_reserve(n))
                .and_then(|()| self.stale.try_reserve(n))
                .map_or(Err(Error::NoMemory), |()| Ok(ok))
        });
        if matches!(done, Ok(true)) {
            return Ok(Some(placed));
        }
        for l in &placed.links {
            self.space.give(l.start, l.blocks());
        }
        done.map(|_| None)
    }

    /// План фиксации накопленных изменений; `None` — нечего или прошлый план
    /// ещё пишется.
    pub fn prepare(&mut self) -> Result<Option<Unsealed>, Error> {
        if self.writing || !self.dirty() {
            return Ok(None);
        }
        if self.generation >= MAX_ID {
            return Err(Error::Invalid("generation"));
        }
        let chain: u64 = self.chain.iter().map(Link::blocks).sum();
        let limit = (2 * self.live.div_ceil(BLOCK as u64)).max(MIN_CHAIN);
        // Журнал тратит запас ([`Store::reserve`]): каталог переписывается, пока
        // место под него ещё есть, иначе на полном диске не записать и
        // удаление.
        let catalogue = self.catalogue();
        let low = self.space.free() < catalogue + MARGIN && chain > catalogue + MARGIN / 2;
        let whole = self.rewrite || chain > limit || low;
        let mut short = Error::NoMemory;
        // Так не поместилось — может поместиться иначе: изменения вместо
        // каталога (журнал растёт ещё на запись) или каталог вместо них.
        let ways = [Some(whole), (!self.rewrite).then_some(!whole)];
        let mut placed = None;
        for whole in ways.into_iter().flatten() {
            match self.place(whole) {
                Ok(Some(p)) => {
                    placed = Some((p, whole));
                    break;
                }
                Ok(None) => short = Error::NoSpace,
                Err(Error::NoMemory) if whole => {}
                Err(e) => return Err(e),
            }
        }
        let Some((Placed { writes, links }, whole)) = placed else {
            return Err(short);
        };
        self.writing = true;
        self.planned = self.next_id;
        // Не запишется — следующий план возьмёт каталог целиком.
        self.ops = Vec::new();
        self.queued = 0;
        Ok(Some(Unsealed {
            writes,
            links,
            prev: (!whole).then(|| self.chain.last().copied()).flatten(),
            whole,
            generation: self.generation + 1,
            blocks: self.blocks,
            slot: 1 - self.slot,
        }))
    }

    /// План записан и сброшен на носитель.
    pub fn applied(&mut self, plan: Plan) {
        let Plan { links, whole, .. } = plan;
        self.writing = false;
        self.rewrite = false;
        self.generation += 1;
        self.slot = 1 - self.slot;
        // Освобождённое прошлой фиксацией прежнему состоянию больше не нужно.
        for (start, len) in core::mem::take(&mut self.cooling) {
            self.space.give(start, len);
        }
        let old = if whole {
            core::mem::take(&mut self.chain)
        } else {
            Vec::new()
        };
        let gone = old.iter().chain(&self.stale).map(|l| (l.start, l.blocks()));
        if self.cooling.try_reserve(old.len() + self.stale.len()).is_ok() {
            self.cooling.extend(gone);
        } else {
            // Без памяти — свободно сразу: теряется откат на прежнее
            // состояние, но не нынешнее.
            for (start, len) in gone {
                self.space.give(start, len);
            }
        }
        self.stale.clear();
        self.chain.extend(links);
        self.reap();
    }

    /// План не записан: ошибка диска. Что из него попало на диск, неизвестно,
    /// поэтому место записей не трогается до удачной фиксации, а она пишет
    /// каталог целиком — на случай, если суперблок всё-таки дошёл.
    pub fn failed(&mut self, plan: Plan) {
        self.writing = false;
        self.rewrite = true;
        self.stale.extend(plan.links);
    }

    /// Фиксация сразу: тесты.
    pub fn commit(&mut self, disk: &mut impl Disk) -> Result<bool, Error> {
        let Some(plan) = self.prepare()? else {
            return Ok(false);
        };
        let plan = plan.seal();
        match write_plan(disk, &plan) {
            Ok(()) => {
                self.applied(plan);
                Ok(true)
            }
            Err(e) => {
                self.failed(plan);
                Err(e)
            }
        }
    }

    /// Диск вырос до `blocks`: новый размер войдёт в суперблок следующей
    /// фиксации, она пишет каталог целиком.
    pub fn grow(&mut self, blocks: u64) -> bool {
        let blocks = blocks.min(MAX_BLOCKS);
        if blocks <= self.blocks || self.writing {
            return false;
        }
        self.space.give(self.blocks, blocks - self.blocks);
        self.blocks = blocks;
        self.rewrite = true;
        true
    }
}

fn superblock(blocks: u64, generation: u64, last: Option<Link>) -> [u8; BLOCK] {
    let last = last.unwrap_or_default();
    let mut seal = [0u8; 32];
    seal[..8].copy_from_slice(&last.hash.to_le_bytes());
    seal[8..12].copy_from_slice(&last.len.to_le_bytes());
    let head = Head {
        role: ROLE,
        generation,
        blocks,
        block: last.start,
        birth: generation,
        seal,
    };
    *head.encode()
}

fn write_plan(disk: &mut impl Disk, plan: &Plan) -> Result<(), Error> {
    let mut buf = [0u8; BLOCK];
    for (start, data) in &plan.writes {
        for (i, b) in data.chunks(BLOCK).enumerate() {
            buf.copy_from_slice(b);
            disk.write(start + i as u64, &buf)?;
        }
    }
    disk.flush()?;
    buf.copy_from_slice(&plan.superblock);
    for at in plan.places {
        disk.write(at, &buf)?;
    }
    disk.flush()
}

fn read_record(disk: &mut impl Disk, blocks: u64, link: Link) -> Result<Vec<u8>, Error> {
    let end = link.start.checked_add(link.blocks());
    if link.len as usize > record::MAX_RECORD
        || link.start < FIRST
        || end.is_none_or(|e| e > blocks)
    {
        return Err(Error::Corrupt("journal link"));
    }
    let len = link.blocks() as usize * BLOCK;
    let mut data = Vec::new();
    data.try_reserve_exact(len).map_err(|_| Error::NoMemory)?;
    data.resize(len, 0);
    let mut buf = [0u8; BLOCK];
    for (i, b) in data.chunks_mut(BLOCK).enumerate() {
        disk.read(link.start + i as u64, &mut buf)?;
        b.copy_from_slice(&buf);
    }
    data.truncate(link.len as usize);
    if hash(&data) != link.hash {
        return Err(Error::Corrupt("journal record"));
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Свободны только дыры в один и два блока: изменения ложатся записями по
    /// дырам за один проход, ни одно не теряется. Мест меньше — отказ.
    #[test]
    fn records_follow_the_holes() {
        let names: Vec<String> = (0..2000).map(|i| alloc::format!("name-{i:06}")).collect();
        let bytes = names.iter().map(|n| Item::Dir(n).len() as u64).sum::<u64>();
        let holes = |n: u64| {
            let mut space = Space::new(0, 10_000);
            for i in 0..n {
                space.take(i * 4 + 1 + i % 2, 3 - i % 2).unwrap();
            }
            space.take(n * 4, 10_000 - n * 4).unwrap();
            space
        };
        let mut space = holes(20);
        let free = space.free();
        let mut placed = Placed::default();
        let items = || names.iter().map(|n| Item::Dir(n));
        assert!(placed.fill(&mut space, items(), bytes).unwrap());
        let used: u64 = placed.links.iter().map(Link::blocks).sum();
        assert_eq!(space.free() + used, free);
        let (mut back, mut part) = (Vec::new(), Vec::new());
        for ((start, data), link) in placed.writes.iter().zip(&placed.links) {
            assert_eq!(*start, link.start);
            assert_eq!(data.len() as u64, link.blocks() * BLOCK as u64);
            assert!(link.blocks() <= 2);
            back.extend(record::ops(&data[..link.len as usize], &mut part).unwrap());
        }
        assert!(back.into_iter().map(Result::unwrap).eq(names.iter().map(|n| Op::Dir(n.clone()))));
        let mut placed = Placed::default();
        assert!(!placed.fill(&mut holes(3), items(), bytes).unwrap());
    }

    /// Изменения в несколько блоков ложатся кусками в дыры по одному блоку.
    #[test]
    fn a_long_change_fits_single_blocks() {
        let long = |c: &str| [c.repeat(250).as_str(); 4].join("/");
        let extents = (0..MAX_EXTENTS as u64).map(|i| Extent { start: i, len: 1 });
        let file = File {
            id: 7,
            size: 1,
            mtime: 2,
            sums: 3,
            extents: extents.collect(),
        };
        let ops = [
            Op::Dir(String::from("a")),
            Op::Rename(long("b"), long("c")),
            Op::Remove(String::from("d")),
            Op::File(long("e"), Arc::new(file)),
            Op::Dir(long("f")),
            Op::Remove(String::from("g")),
        ];
        let bytes = ops.iter().map(|o| o.item().len() as u64).sum();
        let mut space = Space::new(0, 1000);
        for i in 0..500 {
            space.take(i * 2, 1).unwrap();
        }
        let mut placed = Placed::default();
        assert!(placed.fill(&mut space, ops.iter().map(Op::item), bytes).unwrap());
        let (mut back, mut part) = (Vec::new(), Vec::new());
        for ((_, data), link) in placed.writes.iter().zip(&placed.links) {
            assert_eq!(link.blocks(), 1);
            let got = record::ops(&data[..link.len as usize], &mut part).unwrap();
            back.extend(got.map(Result::unwrap));
        }
        assert!(part.is_empty());
        assert_eq!(back, ops);
        // Без одной записи посередине изменение не собрать.
        let mut part = Vec::new();
        let cut = placed.writes.iter().zip(&placed.links).enumerate().filter(|(i, _)| *i != 3);
        let wrong = cut.flat_map(|(_, ((_, data), link))| {
            let got = record::ops(&data[..link.len as usize], &mut part).unwrap();
            got.collect::<Vec<_>>()
        });
        assert!(wrong.collect::<Result<Vec<_>, _>>().is_err());
    }

    struct Map(BTreeMap<u64, [u8; BLOCK]>);

    impl Disk for Map {
        fn blocks(&self) -> u64 {
            MIN_BLOCKS
        }
        fn read(&mut self, at: u64, buf: &mut [u8; BLOCK]) -> Result<(), Error> {
            *buf = self.0.get(&at).copied().unwrap_or([0; BLOCK]);
            Ok(())
        }
        fn write(&mut self, at: u64, buf: &[u8; BLOCK]) -> Result<(), Error> {
            self.0.insert(at, *buf);
            Ok(())
        }
        fn flush(&mut self) -> Result<(), Error> {
            Ok(())
        }
    }

    /// Дыры — по одному блоку, а файл лежит в сотнях участков: фиксация
    /// проходит, и хранилище монтируется — и по журналу, и по каталогу.
    #[test]
    fn single_holes_do_not_stop_commits() {
        let mut d = Map(BTreeMap::new());
        let mut s = Store::format(&mut d).unwrap();
        for at in (FIRST..MIN_BLOCKS).step_by(2) {
            let _ = s.space.take(at, 1);
        }
        assert_eq!(s.space.largest(), 1);
        for (i, rewrite) in [false, true].into_iter().enumerate() {
            let mut draft = Draft::default();
            s.extend(&mut draft, 1500).unwrap();
            assert_eq!(draft.extents.len(), 1500);
            let file = File {
                id: s.new_id(),
                size: 1400 * BLOCK as u64,
                mtime: 1,
                sums: 0,
                extents: Vec::new(),
            };
            let name = alloc::format!("file-{i}");
            s.finish(&mut draft, &name, file, false).unwrap();
            s.rewrite = rewrite;
            assert!(s.commit(&mut d).unwrap());
            let back = Store::mount(&mut d).unwrap().unwrap();
            assert!(!back.rolled_back());
            assert!(back.iter().eq(s.iter()));
        }
    }
}
