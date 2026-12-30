//! Блоки журнала и суперблок. Блок журнала самостоятелен: ссылка на
//! предыдущий, состояние внутренних файлов и изменения. Фиксация — один или
//! несколько таких блоков, цепочка начинается с контрольной точки.

use crate::{BLOCK, Block, Error, Guard, Ptr, hash, push, u32_at, u64_at};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

const HEAD: usize = 192;

/// Корень внутреннего файла (таблица файлов, имена). Они не усекаются.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Inner {
    pub pages: u32,
    pub height: u8,
    pub root: Ptr,
}

/// Байт в записи.
const INNER: usize = 56;

impl Inner {
    fn put(&self, b: &mut [u8]) {
        b[..4].copy_from_slice(&self.pages.to_le_bytes());
        b[4] = self.height;
        self.root.put(&mut b[8..], true);
    }
    fn get(b: &[u8]) -> Inner {
        Inner {
            pages: u32_at(b, 0),
            height: b[4],
            root: Ptr::get(&b[8..], true),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Op {
    /// Карта группы (только в контрольной точке).
    Map(u32, Ptr),
    /// Поддерево, которое никому не нужно, но ещё не разобрано.
    Orphan(Orphan),
    /// Страницы файла с этой больше не поверх дерева.
    Cut(u32, u32),
    /// Новый блок страницы.
    Page(u32, u32, Ptr),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Orphan {
    pub file: u32,
    pub page: u32,
    pub height: u8,
    pub ptr: Ptr,
}

pub(crate) struct Record {
    /// `None` — начало контрольной точки.
    pub prev: Option<Ptr>,
    pub inner: [Inner; 2],
    pub ops: Vec<Op>,
}

/// Изменений в одном блоке.
pub(crate) fn capacity(wide: bool) -> usize {
    (BLOCK - HEAD) / (12 + Ptr::size(wide))
}

pub(crate) fn encode(prev: Option<Ptr>, inner: &[Inner; 2], ops: &[Op], wide: bool) -> Box<Block> {
    let mut b = Box::new([0u8; BLOCK]);
    b[0] = 1 + u8::from(prev.is_some());
    b[2..4].copy_from_slice(&(ops.len() as u16).to_le_bytes());
    prev.unwrap_or(Ptr::HOLE).put(&mut b[8..], true);
    for (i, n) in inner.iter().enumerate() {
        n.put(&mut b[56 + i * INNER..]);
    }
    let size = 12 + Ptr::size(wide);
    for (op, b) in ops.iter().zip(b[HEAD..].chunks_exact_mut(size)) {
        let (kind, height, file, page, ptr) = match *op {
            Op::Map(g, p) => (1, 0, g, 0, p),
            Op::Orphan(o) => (2, o.height, o.file, o.page, o.ptr),
            Op::Cut(f, page) => (3, 0, f, page, Ptr::HOLE),
            Op::Page(f, page, p) => (4, 0, f, page, p),
        };
        b[0] = kind;
        b[1] = height;
        b[4..8].copy_from_slice(&file.to_le_bytes());
        b[8..12].copy_from_slice(&page.to_le_bytes());
        ptr.put(&mut b[12..], wide);
    }
    b
}

pub(crate) fn decode(b: &Block, wide: bool) -> Result<Record, Error> {
    let bad = Error::Corrupt("journal block");
    let prev = match b[0] {
        1 => None,
        2 => Some(Ptr::get(&b[8..], true)),
        _ => return Err(bad),
    };
    let inner = [0, 1].map(|i| Inner::get(&b[56 + i * INNER..]));
    let n = usize::from(u16::from_le_bytes([b[2], b[3]]));
    if n > capacity(wide) {
        return Err(bad);
    }
    let mut ops = Vec::new();
    for b in b[HEAD..].chunks_exact(12 + Ptr::size(wide)).take(n) {
        let (file, page, ptr) = (u32_at(b, 4), u32_at(b, 8), Ptr::get(&b[12..], wide));
        let op = match b[0] {
            1 => Op::Map(file, ptr),
            2 => Op::Orphan(Orphan {
                file,
                page,
                height: b[1],
                ptr,
            }),
            3 => Op::Cut(file, page),
            4 => Op::Page(file, page, ptr),
            _ => return Err(bad),
        };
        push(&mut ops, op)?;
    }
    Ok(Record { prev, inner, ops })
}

const MAGIC: &[u8; 8] = b"WSOSST01";
/// Состояние вернули к старому снимку ([`crate::Store::rewind`]), и снимки
/// больше не идут цепочкой. Ядро, которое об этом не знает, считало бы место
/// неверно: такой том для него чужой.
const BRANCHED: &[u8; 8] = b"WSOSST02";

/// Суперблоки: пара в начале и пара на 64 МиБ. Слот — место в паре.
pub(crate) const SUPERS: [[u64; 2]; 2] = [[0, 16384], [1, 16385]];

/// Снимок: состояние на контрольной точке.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub name: String,
    /// Время создания, как его задал вызывающий.
    pub created: i64,
    pub generation: u64,
    /// Блоков, занятых хранилищем при создании.
    pub blocks: u64,
    /// Поколение снимка, от которого пошло это состояние; 0 — такого нет.
    pub(crate) parent: u64,
    pub(crate) inner: [Inner; 2],
}

const MAX_SNAPSHOT_NAME: usize = 32;
/// Место снимков в суперблоке и байт на каждый.
const SNAPSHOTS: usize = 1168;
const SNAPSHOT: usize = 176;

impl Snapshot {
    fn put(&self, b: &mut [u8]) {
        b[0] = self.name.len() as u8;
        b[8..8 + self.name.len()].copy_from_slice(self.name.as_bytes());
        b[40..48].copy_from_slice(&self.created.to_le_bytes());
        b[48..56].copy_from_slice(&self.generation.to_le_bytes());
        b[56..64].copy_from_slice(&self.blocks.to_le_bytes());
        for (i, n) in self.inner.iter().enumerate() {
            n.put(&mut b[64 + i * INNER..]);
        }
    }

    fn get(b: &[u8]) -> Option<Snapshot> {
        let name = b[8..40].get(..usize::from(b[0]))?;
        let name = core::str::from_utf8(name).ok().filter(|n| named(n))?;
        Some(Snapshot {
            name: String::from(name),
            created: u64_at(b, 40) as i64,
            generation: u64_at(b, 48),
            blocks: u64_at(b, 56),
            parent: 0,
            inner: [0, 1].map(|i| Inner::get(&b[64 + i * INNER..])),
        })
    }
}

/// Годится ли имя снимка: `a-z 0-9 - _ .`, не с точки и не с минуса.
pub(crate) fn named(name: &str) -> bool {
    let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b);
    (1..=MAX_SNAPSHOT_NAME).contains(&name.len())
        && name.bytes().all(ok)
        && !name.starts_with(['-', '.'])
}

/// Закрытый ключ диска и метка суперблока; без шифра — нули.
const KEY_PLACE: core::ops::Range<usize> = 128..128 + crate::KEYS;
const STAMP: core::ops::Range<usize> = KEY_PLACE.end..KEY_PLACE.end + 16;
const _: () = assert!(STAMP.end == SNAPSHOTS);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Super {
    pub guard: u8,
    /// Место закрытого ключа целиком; пусто — его нет.
    pub keys: Vec<u8>,
    pub stamp: [u8; 16],
    /// Назначение диска, как его задали при разметке.
    pub role: u8,
    /// Не состояние, а метка недописанной половины зеркала: блоки не новее
    /// `generation` на ней есть.
    pub unfinished: bool,
    pub generation: u64,
    pub blocks: u64,
    pub head: Ptr,
    /// Метка пары; нули — не зеркало.
    pub mirror: [u8; 16],
    /// Половина осталась одна после этого поколения; 0 — нет.
    pub alone: u64,
    pub snapshots: Vec<Snapshot>,
    /// Поколение снимка, от которого идёт состояние; 0 — такого нет.
    pub parent: u64,
}

pub(crate) enum Found {
    Super(Super),
    /// Метка есть, содержимое не сходится.
    Damaged,
    Foreign,
    Zero,
}

/// Место снимка поколения `g` в списке, с единицы; 0 — такого нет.
fn place(all: &[Snapshot], g: u64) -> u8 {
    let i = all.iter().position(|s| s.generation == g);
    i.map_or(0, |i| i as u8 + 1)
}

impl Super {
    /// Каждый снимок — продолжение предыдущего, а состояние — последнего.
    pub fn is_chain(&self) -> bool {
        let mut before = 0;
        let all = self.snapshots.iter().map(|s| (s.parent, s.generation));
        all.chain([(self.parent, 0)]).all(|(parent, g)| {
            let ok = parent == before;
            before = g;
            ok
        })
    }

    /// Убирает снимок поколения `gone`: его продолжения идут теперь от того,
    /// от которого шёл он.
    pub fn forget(&mut self, gone: u64) {
        let parent = self.snapshots.iter().find(|s| s.generation == gone);
        let Some(parent) = parent.map(|s| s.parent) else {
            return;
        };
        self.snapshots.retain(|s| s.generation != gone);
        let all = self.snapshots.iter_mut().map(|s| &mut s.parent);
        for p in all.chain([&mut self.parent]).filter(|p| **p == gone) {
            *p = parent;
        }
    }

    /// Метка под ключом диска: от всего блока, где на её месте нули.
    pub fn stamped(&self, guard: &dyn Guard) -> Super {
        let mut s = self.clone();
        s.stamp = [0; 16];
        s.stamp = guard.stamp(&s.encode());
        s
    }

    pub fn encode(&self) -> Box<Block> {
        let mut b = Box::new([0u8; BLOCK]);
        let chain = self.is_chain();
        b[..8].copy_from_slice(if chain { MAGIC } else { BRANCHED });
        b[8] = self.guard;
        b[9] = self.unfinished.into();
        b[10] = self.snapshots.len() as u8;
        b[11] = self.role;
        b[16..24].copy_from_slice(&self.generation.to_le_bytes());
        b[24..32].copy_from_slice(&self.blocks.to_le_bytes());
        self.head.put(&mut b[32..], true);
        b[80..96].copy_from_slice(&self.mirror);
        b[96..104].copy_from_slice(&self.alone.to_le_bytes());
        b[KEY_PLACE][..self.keys.len()].copy_from_slice(&self.keys);
        b[STAMP].copy_from_slice(&self.stamp);
        let places = b[SNAPSHOTS..].as_chunks_mut::<SNAPSHOT>().0;
        self.snapshots.iter().zip(places).for_each(|(s, b)| {
            s.put(b);
            if !chain {
                b[1] = place(&self.snapshots, s.parent);
            }
        });
        if !chain {
            b[12] = place(&self.snapshots, self.parent);
        }
        let h = hash(0, &b[..BLOCK - 8]);
        b[BLOCK - 8..].copy_from_slice(&h.to_le_bytes());
        b
    }

    pub fn decode(b: &Block) -> Found {
        let chain = &b[..8] == MAGIC;
        if !chain && &b[..8] != BRANCHED {
            return if b.iter().all(|&x| x == 0) {
                Found::Zero
            } else {
                Found::Foreign
            };
        }
        if hash(0, &b[..BLOCK - 8]) != u64_at(b, BLOCK - 8) {
            return Found::Damaged;
        }
        let snapshots = b[SNAPSHOTS..].as_chunks::<SNAPSHOT>().0.iter();
        let snapshots = snapshots.take(b[10].into()).map(|b| Snapshot::get(b));
        let Some(mut snapshots) = snapshots.collect::<Option<Vec<_>>>() else {
            return Found::Damaged;
        };
        let mut parent = 0;
        for i in 0..=snapshots.len() {
            let from = match (chain, i == snapshots.len()) {
                (true, _) => i,
                (_, true) => b[12].into(),
                _ => b[SNAPSHOTS + i * SNAPSHOT + 1].into(),
            };
            if from > i {
                return Found::Damaged;
            }
            let g = from.checked_sub(1).map_or(0, |i| snapshots[i].generation);
            match snapshots.get_mut(i) {
                Some(s) => s.parent = g,
                None => parent = g,
            }
        }
        let mut mirror = [0; 16];
        mirror.copy_from_slice(&b[80..96]);
        let mut stamp = [0; 16];
        stamp.copy_from_slice(&b[STAMP]);
        let keys = &b[KEY_PLACE];
        let keyed = keys.iter().any(|&x| x != 0);
        Found::Super(Super {
            guard: b[8],
            keys: if keyed { keys.to_vec() } else { Vec::new() },
            stamp,
            role: b[11],
            unfinished: b[9] != 0,
            mirror,
            alone: u64_at(b, 96),
            snapshots,
            parent,
            generation: u64_at(b, 16),
            blocks: u64_at(b, 24),
            head: Ptr::get(&b[32..], true),
        })
    }
}
