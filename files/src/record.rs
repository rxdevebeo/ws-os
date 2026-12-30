//! Записи журнала каталога. Запись: ссылка на предыдущую ([`Link`], нули — её
//! нет), затем изменения подряд. Изменение: байт вида, пути (длина u16 и
//! байты), у файла — поля и участки. Изменение, которому нет места подряд,
//! лежит кусками в соседних записях: байт вида ([`MORE`] или [`LAST`]), длина
//! u16 и байты; между кусками других изменений нет.

use crate::{BLOCK, Error, Extent, File, MAX_EXTENTS, MAX_PATH, Node};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use wsos_store::names::Walk;

/// Наибольшая запись: места подряд нужно немного и на раздробленном диске.
pub const MAX_RECORD: usize = 256 * 1024;
/// Ссылка на диске: `start` u64, `len` u32, `hash` u64.
const LINK: usize = 20;
/// Перед шифрованной записью — её печать и нули: остальное кратно 128 байтам.
pub const SEALED: usize = 128;
/// Кусок изменения, за которым есть ещё, и последний.
const MORE: u8 = 5;
const LAST: u8 = 6;
/// Вид и длина куска.
const PIECE: usize = 3;

/// Где лежит запись; `len` — байт.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Link {
    pub start: u64,
    pub len: u32,
    pub hash: u64,
}

impl Link {
    pub fn blocks(&self) -> u64 {
        (self.len as usize).div_ceil(BLOCK) as u64
    }

    pub(crate) fn to_bytes(self) -> [u8; LINK] {
        let mut out = [0u8; LINK];
        out[..8].copy_from_slice(&self.start.to_le_bytes());
        out[8..12].copy_from_slice(&self.len.to_le_bytes());
        out[12..].copy_from_slice(&self.hash.to_le_bytes());
        out
    }

    /// `None` — ссылки нет (или данных меньше, чем на ссылку).
    pub(crate) fn parse(data: &[u8]) -> Option<Self> {
        let mut r = Reader(data);
        let link = Self {
            start: r.u64().ok()?,
            len: r.u32().ok()?,
            hash: r.u64().ok()?,
        };
        (link.len != 0).then_some(link)
    }
}

/// Изменение каталога.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    Dir(String),
    File(String, Arc<File>),
    Remove(String),
    Rename(String, String),
}

/// Байт изменения, которое создаёт узел.
pub fn node_len(path: &str, node: &Node) -> u64 {
    let file = match node {
        Node::Dir => 0,
        Node::File(f) => 8 * 4 + 2 + 12 * f.extents.len(),
    };
    (3 + path.len() + file) as u64
}

fn string(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u16).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

/// Изменение без своих строк: каталог целиком пишется, не копируя имён.
#[derive(Clone, Copy)]
pub enum Item<'a> {
    Dir(&'a str),
    File(&'a str, &'a File),
    Remove(&'a str),
    Rename(&'a str, &'a str),
}

/// Изменения по очереди: имя обхода живёт до следующего шага.
pub trait Items {
    fn item(&self) -> Option<Item<'_>>;
    fn step(&mut self);

    fn next_if(&mut self, out: &mut Vec<u8>, fits: impl Fn(usize) -> bool) -> bool {
        let Some(item) = self.item().filter(|i| fits(i.len())) else {
            return false;
        };
        item.put(out);
        self.step();
        true
    }
}

impl Items for &[Op] {
    fn item(&self) -> Option<Item<'_>> {
        self.first().map(Op::item)
    }

    fn step(&mut self) {
        *self = self.get(1..).unwrap_or_default();
    }
}

/// Каталог целиком. Обход уже стоит на первом имени.
impl Items for Walk<'_, Node> {
    fn item(&self) -> Option<Item<'_>> {
        Some(match self.node()? {
            Node::Dir => Item::Dir(self.path()),
            Node::File(f) => Item::File(self.path(), f),
        })
    }

    fn step(&mut self) {
        Walk::step(self);
    }
}

impl Op {
    /// Кучи на запись.
    pub(crate) fn cost(&self) -> u64 {
        let names = match self {
            Op::File(p, _) | Op::Dir(p) | Op::Remove(p) => p.len(),
            Op::Rename(a, b) => a.len() + b.len(),
        };
        (size_of::<Self>() + names) as u64
    }

    pub fn item(&self) -> Item<'_> {
        match self {
            Op::Dir(p) => Item::Dir(p),
            Op::File(p, f) => Item::File(p, f),
            Op::Remove(p) => Item::Remove(p),
            Op::Rename(a, b) => Item::Rename(a, b),
        }
    }
}

impl Item<'_> {
    /// Байт в записи.
    pub fn len(self) -> usize {
        match self {
            Item::Dir(p) | Item::Remove(p) => 3 + p.len(),
            Item::File(p, f) => 3 + p.len() + 8 * 4 + 2 + 12 * f.extents.len(),
            Item::Rename(a, b) => 5 + a.len() + b.len(),
        }
    }

    fn put(self, out: &mut Vec<u8>) {
        match self {
            Item::Dir(p) => {
                out.push(1);
                string(out, p);
            }
            Item::File(p, f) => {
                out.push(2);
                string(out, p);
                for v in [f.id, f.size, f.mtime as u64, f.sums] {
                    out.extend_from_slice(&v.to_le_bytes());
                }
                out.extend_from_slice(&(f.extents.len() as u16).to_le_bytes());
                for e in &f.extents {
                    out.extend_from_slice(&e.start.to_le_bytes());
                    out.extend_from_slice(&e.len.to_le_bytes());
                }
            }
            Item::Remove(p) => {
                out.push(3);
                string(out, p);
            }
            Item::Rename(a, b) => {
                out.push(4);
                string(out, a);
                string(out, b);
            }
        }
    }
}

/// Изменение, которое пишется кусками: ещё не записанное.
#[derive(Default)]
pub struct Rest {
    bytes: Vec<u8>,
    at: usize,
}

impl Rest {
    fn len(&self) -> usize {
        self.bytes.len() - self.at
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Очередная запись, место под ссылку — нули ([`seal`]): столько изменений,
/// сколько входит в `max` байт; `None` — нет и блока. Изменение больше `max` —
/// кусками, остаток — в `rest`. `left` — байт во всех оставшихся изменениях:
/// куча берётся сразу, с местом до целого блока; не хватило её — ошибка: в ядре
/// отказ растущего `Vec` — паника. `head` — байт перед ссылкой. Проход один: каталог кодируется под замком
/// хранилища.
pub fn next(
    items: &mut impl Items,
    rest: &mut Rest,
    left: &mut u64,
    max: usize,
    head: usize,
) -> Result<Option<Vec<u8>>, Error> {
    let link = head + LINK;
    if max < BLOCK {
        return Ok(None);
    }
    let max = max.min(MAX_RECORD);
    if rest.is_empty()
        && let Some(len) = items.item().map(Item::len).filter(|n| link + n > max)
    {
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(len).map_err(|_| Error::NoMemory)?;
        items.next_if(&mut bytes, |_| true);
        *left = left.saturating_sub(bytes.len() as u64);
        *rest = Rest { bytes, at: 0 };
    }
    let first = match rest.len() {
        0 => link,
        n => link + PIECE + n,
    };
    let size = max.min(first.saturating_add(*left as usize));
    let mut cur = Vec::new();
    cur.try_reserve_exact(size.next_multiple_of(BLOCK))
        .map_err(|_| Error::NoMemory)?;
    cur.resize(link, 0);
    if !rest.is_empty() {
        let n = rest.len().min(size - link - PIECE);
        cur.push(if n < rest.len() { MORE } else { LAST });
        cur.extend_from_slice(&(n as u16).to_le_bytes());
        cur.extend_from_slice(&rest.bytes[rest.at..rest.at + n]);
        rest.at += n;
    }
    if rest.is_empty() {
        let start = cur.len();
        loop {
            let used = cur.len();
            if !items.next_if(&mut cur, |n| used + n <= size) {
                break;
            }
        }
        *left = left.saturating_sub((cur.len() - start) as u64);
    }
    // Каталог может быть пуст: запись из одной ссылки.
    Ok(Some(cur))
}

/// Записывает ссылку на предыдущую запись.
pub fn seal(record: &mut [u8], prev: Option<Link>) {
    record[..LINK].copy_from_slice(&prev.unwrap_or_default().to_bytes());
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (a, b) = self
            .0
            .split_at_checked(n)
            .ok_or(Error::Corrupt("journal record is cut"))?;
        self.0 = b;
        Ok(a)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.bytes(N)?);
        Ok(a)
    }

    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u16(&mut self) -> Result<usize, Error> {
        Ok(usize::from(u16::from_le_bytes(self.array()?)))
    }

    fn path(&mut self) -> Result<String, Error> {
        let n = self.u16()?;
        if n > MAX_PATH {
            return Err(Error::Corrupt("path"));
        }
        core::str::from_utf8(self.bytes(n)?)
            .map(String::from)
            .map_err(|_| Error::Corrupt("path"))
    }

    fn file(&mut self) -> Result<File, Error> {
        let (id, size) = (self.u64()?, self.u64()?);
        let (mtime, sums) = (self.u64()? as i64, self.u64()?);
        let n = self.u16()?;
        if n > MAX_EXTENTS {
            return Err(Error::Corrupt("file extents"));
        }
        let mut extents = Vec::new();
        extents.try_reserve_exact(n).map_err(|_| Error::NoMemory)?;
        for _ in 0..n {
            extents.push(Extent {
                start: self.u64()?,
                len: self.u32()?,
            });
        }
        Ok(File {
            id,
            size,
            mtime,
            sums,
            wide: false,
            extents,
        })
    }

    /// Следующее изменение, собранное из кусков; `None` — последний ещё в
    /// следующей записи.
    fn whole(&mut self, part: &mut Vec<u8>) -> Result<Option<Op>, Error> {
        let kind = self.0.first().copied();
        if !matches!(kind, Some(MORE | LAST)) {
            return match part.is_empty() {
                true => self.op().map(Some),
                false => Err(Error::Corrupt("journal entry is cut")),
            };
        }
        self.bytes(1)?;
        let n = self.u16()?;
        let piece = self.bytes(n)?;
        // Кусок — последнее в своей записи, если за ним есть ещё.
        if kind == Some(MORE) && !self.0.is_empty() || part.len() + n > MAX_RECORD {
            return Err(Error::Corrupt("journal entry"));
        }
        part.try_reserve_exact(n).map_err(|_| Error::NoMemory)?;
        part.extend_from_slice(piece);
        if kind == Some(MORE) {
            return Ok(None);
        }
        let bytes = core::mem::take(part);
        let mut r = Reader(&bytes);
        let op = r.op()?;
        match r.0.is_empty() {
            true => Ok(Some(op)),
            false => Err(Error::Corrupt("journal entry")),
        }
    }

    fn op(&mut self) -> Result<Op, Error> {
        Ok(match self.array::<1>()?[0] {
            1 => Op::Dir(self.path()?),
            2 => Op::File(self.path()?, Arc::new(self.file()?)),
            3 => Op::Remove(self.path()?),
            4 => Op::Rename(self.path()?, self.path()?),
            _ => return Err(Error::Corrupt("journal entry")),
        })
    }
}

/// Предыдущая запись цепочки.
pub fn previous(record: &[u8]) -> Result<Option<Link>, Error> {
    if record.len() < LINK {
        return Err(Error::Corrupt("journal record is cut"));
    }
    Ok(Link::parse(record))
}

/// Изменения записи по порядку, до первой ошибки. `part` — начало изменения,
/// которое не кончилось в прошлой записи; после последней оно пусто.
pub fn ops<'a>(
    record: &'a [u8],
    part: &'a mut Vec<u8>,
) -> Result<impl Iterator<Item = Result<Op, Error>> + use<'a>, Error> {
    let mut r = Reader(record);
    r.bytes(LINK)?;
    let mut failed = false;
    Ok(core::iter::from_fn(move || {
        if r.0.is_empty() || failed {
            return None;
        }
        let op = r.whole(part).transpose()?;
        failed = op.is_err();
        Some(op)
    }))
}
