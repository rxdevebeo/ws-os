//! Таблица файлов и имена: записи в страницах внутренних файлов.

use crate::{BLOCK, Block, Error, Ptr, u32_at, u64_at};
use core::str;

/// Записей таблицы в странице.
pub(crate) const ROWS: u32 = (BLOCK / ROW) as u32;
const ROW: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    /// Символьная ссылка: цель — содержимое.
    Link,
}

/// Свойства файла.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row {
    pub kind: Kind,
    pub mode: u32,
    /// Имён у файла.
    pub links: u32,
    pub len: u64,
    pub mtime: i64,
    pub ctime: i64,
    pub(crate) root: Ptr,
    pub(crate) height: u8,
    /// Страницы дерева с этой усечены и читаются нулями; `u64::MAX` — нет.
    pub(crate) limit: u64,
}

impl Row {
    pub(crate) fn new(kind: Kind, mode: u32) -> Row {
        Row {
            kind,
            mode,
            links: 1,
            len: 0,
            mtime: 0,
            ctime: 0,
            root: Ptr::HOLE,
            height: 0,
            limit: u64::MAX,
        }
    }

    /// `None` — место свободно.
    pub(crate) fn get(page: &Block, i: u32) -> Result<Option<Row>, Error> {
        let b = &page[i as usize * ROW..][..ROW];
        let kind = match b[0] {
            0 => return Ok(None),
            1 => Kind::File,
            2 => Kind::Dir,
            3 => Kind::Link,
            _ => return Err(Error::Corrupt("file kind")),
        };
        Ok(Some(Row {
            kind,
            height: b[1],
            mode: u32_at(b, 4),
            links: u32_at(b, 8),
            len: u64_at(b, 16),
            limit: u64_at(b, 24),
            mtime: u64_at(b, 32) as i64,
            ctime: u64_at(b, 40) as i64,
            root: Ptr::get(&b[48..], true),
        }))
    }

    pub(crate) fn put(row: Option<&Row>, page: &mut Block, i: u32) {
        let b = &mut page[i as usize * ROW..][..ROW];
        b.fill(0);
        let Some(r) = row else { return };
        b[0] = match r.kind {
            Kind::File => 1,
            Kind::Dir => 2,
            Kind::Link => 3,
        };
        b[1] = r.height;
        b[4..8].copy_from_slice(&r.mode.to_le_bytes());
        b[8..12].copy_from_slice(&r.links.to_le_bytes());
        b[16..24].copy_from_slice(&r.len.to_le_bytes());
        b[24..32].copy_from_slice(&r.limit.to_le_bytes());
        b[32..40].copy_from_slice(&r.mtime.to_le_bytes());
        b[40..48].copy_from_slice(&r.ctime.to_le_bytes());
        r.root.put(&mut b[48..], true);
    }
}

/// Запись имени: каталог, файл, длина, байты. Записи идут подряд, длина 0 —
/// конец.
const NAME: usize = 9;

pub(crate) struct Entry<'a> {
    pub parent: u32,
    pub id: u32,
    pub name: &'a str,
    at: usize,
}

/// Записи страницы; порча — ошибка последним элементом.
pub(crate) fn entries(page: &Block) -> impl Iterator<Item = Result<Entry<'_>, Error>> {
    let mut at = 0;
    core::iter::from_fn(move || {
        if at + NAME > BLOCK || page[at + 8] == 0 {
            return None;
        }
        let end = at + NAME + usize::from(page[at + 8]);
        let name = page
            .get(at + NAME..end)
            .and_then(|b| str::from_utf8(b).ok())
            .filter(|n| valid_name(n));
        let Some(name) = name else {
            at = BLOCK;
            return Some(Err(Error::Corrupt("name")));
        };
        let e = Entry {
            parent: u32_at(page, at),
            id: u32_at(page, at + 4),
            name,
            at,
        };
        at = end;
        Some(Ok(e))
    })
}

pub(crate) fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= crate::MAX_NAME && n != "." && n != ".." && !n.contains(['/', '\0'])
}

/// Занято байт.
pub(crate) fn fill(page: &Block) -> usize {
    entries(page)
        .filter_map(Result::ok)
        .last()
        .map_or(0, |e| e.at + NAME + e.name.len())
}

/// Сколько байт страницы займёт имя.
pub(crate) fn size(name: &str) -> usize {
    NAME + name.len()
}

/// `false` — не помещается.
pub(crate) fn add(page: &mut Block, parent: u32, id: u32, name: &str) -> bool {
    let at = fill(page);
    let end = at + size(name);
    if end > BLOCK {
        return false;
    }
    page[at..at + 4].copy_from_slice(&parent.to_le_bytes());
    page[at + 4..at + 8].copy_from_slice(&id.to_le_bytes());
    page[at + 8] = name.len() as u8;
    page[at + NAME..end].copy_from_slice(name.as_bytes());
    true
}

/// Убирает запись, сдвигая следующие.
pub(crate) fn cut(page: &mut Block, parent: u32, name: &str) {
    let found = entries(page)
        .filter_map(Result::ok)
        .find(|e| e.parent == parent && e.name == name)
        .map(|e| (e.at, e.at + NAME + e.name.len()));
    if let Some((from, to)) = found {
        page.copy_within(to.., from);
        page[BLOCK - (to - from)..].fill(0);
    }
}
