//! Записи журнала каталога. Запись: ссылка на предыдущую ([`Link`], нули — её
//! нет), затем изменения подряд. Изменение: байт вида, пути (длина u16 и
//! байты), у файла — поля и участки.

use crate::{BLOCK, Error, Extent, File, MAX_EXTENTS, MAX_PATH, Node};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

/// Наибольшая запись: места подряд нужно немного и на раздробленном диске.
pub const MAX_RECORD: usize = 256 * 1024;
/// Ссылка на диске: `start` u64, `len` u32, `hash` u64.
const LINK: usize = 20;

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
    fn len(self) -> usize {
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

/// Записи с этими изменениями, место под ссылку — нули ([`seal`]). Хотя бы
/// одна: каталог может быть пуст. Каждая — сразу с местом до целого блока; не
/// хватило кучи — ошибка: в ядре отказ растущего `Vec` — паника. Запись не
/// больше `max` байт, если в неё входит хоть одно изменение.
pub fn encode<'a>(
    ops: impl Iterator<Item = Item<'a>> + Clone,
    max: usize,
) -> Result<Vec<Vec<u8>>, Error> {
    let max = max.min(MAX_RECORD);
    let mut out = Vec::new();
    let mut rest = ops.peekable();
    loop {
        let mut size = LINK;
        let mut count = 0;
        for op in rest.clone() {
            let n = op.len();
            if count > 0 && size + n > max {
                break;
            }
            size += n;
            count += 1;
        }
        let mut cur = Vec::new();
        cur.try_reserve_exact(size.next_multiple_of(BLOCK))
            .map_err(|_| Error::NoMemory)?;
        cur.resize(LINK, 0);
        for op in rest.by_ref().take(count) {
            op.put(&mut cur);
        }
        debug_assert_eq!(cur.len(), size);
        out.try_reserve(1).map_err(|_| Error::NoMemory)?;
        out.push(cur);
        if rest.peek().is_none() {
            return Ok(out);
        }
    }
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
            extents,
        })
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

/// Изменения записи по порядку, до первой ошибки.
pub fn ops(record: &[u8]) -> Result<impl Iterator<Item = Result<Op, Error>> + use<'_>, Error> {
    let mut r = Reader(record);
    r.bytes(LINK)?;
    let mut failed = false;
    Ok(core::iter::from_fn(move || {
        if r.0.is_empty() || failed {
            return None;
        }
        let op = r.op();
        failed = op.is_err();
        Some(op)
    }))
}
