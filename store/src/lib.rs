//! Хранилище WS-OS: один движок для `/data` и `/db`.
//!
//! - Всё — файлы с деревом блоков, в том числе таблица файлов и имена.
//!   В указателе: номер блока, поколение записи, печать содержимого
//!   ([`Guard`]: сумма или метка шифра).
//! - Фиксация пишет изменённые страницы в свободные блоки, затем блоки
//!   журнала, затем суперблок — в оба места. Объём зависит от изменённого, а
//!   не от размера файлов и числа имён.
//! - Контрольная точка вливает страницы журнала в деревья и пишет
//!   изменённые карты групп. Только она освобождает блоки прежних деревьев:
//!   усечение и удаление диск не читают.
//! - Снимок — корни внутренних файлов на контрольной точке. Блок не новее
//!   последнего снимка при замене не освобождается; что отдать при удалении,
//!   находит обход деревьев ([`Walk`] — он же для проверки и зеркала).
//! - Блок, на который ссылалось прежнее состояние, занимают через одну
//!   фиксацию: откат на прежний суперблок остаётся возможным.
//!
//! Изменения идут через [`Store`]: [`Store::stage`] выделяет блок, вызывающий
//! пишет его сам; [`Store::prepare`] — план фиксации, затем [`Store::apply`],
//! [`Store::abort`] или [`Store::hold`]. Синхронно — [`Store::commit`].

#![no_std]

extern crate alloc;

mod commit;
pub mod fresh;
mod journal;
pub mod head;
pub mod names;
pub mod open;
pub mod pace;
pub mod room;
mod pages;
mod rows;
mod store;
mod tree;
mod walk;

use alloc::boxed::Box;
use alloc::vec::Vec;

pub use commit::{Pending, Plan};
pub use journal::Snapshot;
pub use rows::{Kind, Row};
pub use store::{Erased, FOREIGN_ROLE, FilePages, Frozen, MAX_SNAPSHOTS, Mirror, NO_KEY, Need, Place, Probe, SPARE, Store};
pub use walk::{Progress, View, Walk};

/// Размер блока и страницы файла.
pub const BLOCK: usize = 4096;
pub type Block = [u8; BLOCK];
/// Блоков в группе: одна карта — один блок.
pub const GROUP: u64 = (BLOCK * 8) as u64;
/// Наименьшее хранилище — одна группа, 128 МиБ.
pub const MIN_BLOCKS: u64 = GROUP;
/// Наибольшее: карта занятости в памяти — две по 128 МиБ.
pub const MAX_BLOCKS: u64 = 1 << 30;
/// Наибольший файл: номер страницы — `u32`.
pub const MAX_FILE: u64 = u32::MAX as u64 * BLOCK as u64;
/// Наибольшая длина имени.
pub const MAX_NAME: usize = 255;
/// Корневой каталог.
pub const ROOT: u32 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Io,
    /// Не читаются обе копии одного суперблока (номера блоков): состояние в
    /// нём могло быть новее остальных.
    Unread([u64; 2]),
    NoSpace,
    NoMemory,
    /// Испорченное хранилище: печать, ссылки за пределы, несогласованность.
    Corrupt(&'static str),
    Invalid(&'static str),
    /// План фиксации ещё не применён, или закреплять нельзя.
    Busy,
    /// От снимка идут два состояния: сперва удалить одно из них.
    Shared,
    NotFound,
    Exists,
    NotEmpty,
    /// Каталог вместо файла или наоборот.
    Kind,
}

/// Блочное устройство. `flush` возвращается, когда всё записанное до него —
/// на постоянном носителе.
pub trait Disk {
    fn blocks(&self) -> u64;
    fn read(&mut self, block: u64, buf: &mut Block) -> Result<(), Error>;
    fn write(&mut self, block: u64, buf: &Block) -> Result<(), Error>;
    fn flush(&mut self) -> Result<(), Error>;
    /// Несколько блоков; диск с очередью читает их сразу.
    fn read_many(&mut self, items: &mut [(u64, Box<Block>)]) -> Result<(), Error> {
        items.iter_mut().try_for_each(|(b, buf)| self.read(*b, buf))
    }
    /// Другая копия блока, чья печать не сошлась: у зеркала — со второй
    /// половины. `Err` — копия одна.
    fn read_other(&mut self, _block: u64, _buf: &mut Block) -> Result<(), Error> {
        Err(Error::Io)
    }
}

/// Длиннее пути не бывает, байт.
pub const MAX_PATH: usize = 4096;

/// Путь внутри хранилища: непустые имена через `/`, без `.` и `..`.
pub fn valid_path(p: &str) -> bool {
    p.len() <= MAX_PATH && p.split('/').all(rows::valid_name)
}

/// Буфер блока: в ядре — кадр памяти, который читает само устройство, на
/// хосте — `Box`.
pub trait BlockBuf {
    fn bytes(&mut self) -> &mut Block;
}

impl BlockBuf for Box<Block> {
    fn bytes(&mut self) -> &mut Block {
        self
    }
}

/// Буфер, который хранилище берёт само: блоки плана фиксации. Узлов в нём —
/// по одному на каждый изменённый мелкий файл, десятки тысяч.
pub trait NewBuf: BlockBuf + Sized {
    /// Буфер из нулей; `None` — нет памяти.
    fn zeroed() -> Option<Self>;
}

impl NewBuf for Box<Block> {
    fn zeroed() -> Option<Self> {
        Some(Box::new([0; BLOCK]))
    }
}

pub(crate) fn new_buf<B: NewBuf>() -> Result<B, Error> {
    B::zeroed().ok_or(Error::NoMemory)
}

/// Место блока: входит в печать, поэтому блок, прочитанный не оттуда или
/// переставленный, не сойдётся.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct At {
    pub block: u64,
    pub birth: u64,
    pub file: u32,
    /// Первая страница файла под блоком.
    pub page: u32,
    /// 0 — данные, дальше — высота узла.
    pub level: u8,
}

pub type Seal = [u8; 32];

/// Печать блоков: сумма ([`Sum`]) или шифр.
pub trait Guard {
    /// Вид: пишется в суперблок, чужой — отказ монтировать.
    fn id(&self) -> u8;
    /// Печать занимает в указателе 32 байта, а не 8.
    fn wide(&self) -> bool;
    /// Приводит содержимое к виду на диске.
    fn seal(&mut self, at: &At, data: &mut Block) -> Seal;
    /// Обратно; `false` — печать не сошлась.
    fn open(&self, at: &At, seal: &Seal, data: &mut Block) -> bool;
    /// Закрытый ключ диска для суперблока, до [`KEYS`] байт.
    fn keys(&self) -> &[u8] {
        &[]
    }
    /// Метка суперблока: кто не знает ключа диска, своего не подложит.
    fn stamp(&self, _superblock: &Block) -> [u8; 16] {
        [0; 16]
    }
}

/// Место в суперблоке под закрытый ключ диска.
pub const KEYS: usize = 1024;

/// Без шифра: 64-битная сумма содержимого и места.
pub struct Sum;

impl Sum {
    fn of(at: &At, data: &Block) -> Seal {
        let mut place = [0u8; 25];
        place[..8].copy_from_slice(&at.block.to_le_bytes());
        place[8..16].copy_from_slice(&at.birth.to_le_bytes());
        place[16..20].copy_from_slice(&at.file.to_le_bytes());
        place[20..24].copy_from_slice(&at.page.to_le_bytes());
        place[24] = at.level;
        let mut s = [0u8; 32];
        s[..8].copy_from_slice(&hash(hash(0, &place), data).to_le_bytes());
        s
    }
}

impl Guard for Sum {
    fn id(&self) -> u8 {
        0
    }
    fn wide(&self) -> bool {
        false
    }
    fn seal(&mut self, at: &At, data: &mut Block) -> Seal {
        Sum::of(at, data)
    }
    fn open(&self, at: &At, seal: &Seal, data: &mut Block) -> bool {
        Sum::of(at, data) == *seal
    }
}

/// Хеш целостности: от оборванной записи и порчи, не от злоумышленника.
pub fn hash(seed: u64, data: &[u8]) -> u64 {
    hash_pages(seed, data.len(), core::iter::once(data))
}

/// [`hash`] данных, которые лежат кусками: `len` байт всего, длина каждого
/// куска, кроме последнего, кратна 8.
pub fn hash_pages<'a>(seed: u64, len: usize, pages: impl Iterator<Item = &'a [u8]>) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ seed ^ len as u64;
    let mut mix = |w: [u8; 8]| {
        h ^= u64::from_le_bytes(w);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        h ^= h >> 29;
    };
    for page in pages {
        // Слова целиком — отдельно от хвоста: копия куска переменной длины —
        // вызов `memcpy` на каждые 8 байт, и сумма шла медленнее диска.
        let (words, tail) = page.as_chunks::<8>();
        words.iter().for_each(|w| mix(*w));
        if !tail.is_empty() {
            let mut w = [0u8; 8];
            w[..tail.len()].copy_from_slice(tail);
            mix(w);
        }
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^ (h >> 33)
}

/// Указатель на блок; блок 0 — дыра.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Ptr {
    pub block: u64,
    pub birth: u64,
    pub seal: Seal,
}

impl Ptr {
    pub const HOLE: Ptr = Ptr {
        block: 0,
        birth: 0,
        seal: [0; 32],
    };
    /// Байт в указателе шифрованного диска; в таблице файлов — всегда столько.
    pub const WIDE: usize = 48;

    pub fn size(wide: bool) -> usize {
        if wide { Self::WIDE } else { 24 }
    }

    pub fn is_hole(&self) -> bool {
        self.block == 0
    }

    pub fn get(b: &[u8], wide: bool) -> Ptr {
        let mut p = Ptr {
            block: u64_at(b, 0),
            birth: u64_at(b, 8),
            seal: [0; 32],
        };
        if p.is_hole() {
            return Ptr::HOLE;
        }
        let n = Self::size(wide) - 16;
        p.seal[..n].copy_from_slice(&b[16..16 + n]);
        p
    }

    pub fn put(&self, b: &mut [u8], wide: bool) {
        b[..8].copy_from_slice(&self.block.to_le_bytes());
        b[8..16].copy_from_slice(&self.birth.to_le_bytes());
        let n = Self::size(wide) - 16;
        b[16..16 + n].copy_from_slice(&self.seal[..n]);
    }
}

pub(crate) fn u64_at(b: &[u8], i: usize) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&b[i..i + 8]);
    u64::from_le_bytes(w)
}

pub(crate) fn u32_at(b: &[u8], i: usize) -> u32 {
    let mut w = [0u8; 4];
    w.copy_from_slice(&b[i..i + 4]);
    u32::from_le_bytes(w)
}

/// Нехватка кучи на растущих списках — ошибка, а не паника ядра. Мелкие
/// выделения (узлы `BTreeMap`, блоки) прикрывает запас кучи.
pub(crate) fn room<T>(v: &mut Vec<T>, n: usize) -> Result<(), Error> {
    v.try_reserve(n).map_err(|_| Error::NoMemory)
}

pub(crate) fn push<T>(v: &mut Vec<T>, x: T) -> Result<(), Error> {
    room(v, 1)?;
    v.push(x);
    Ok(())
}

pub(crate) fn pages(len: u64) -> u64 {
    len.div_ceil(BLOCK as u64)
}

/// Карта блоков и число занятых.
pub(crate) struct Bitmap {
    words: Vec<u64>,
    pub count: u64,
}

impl Bitmap {
    pub fn new(n: u64) -> Result<Self, Error> {
        let mut b = Bitmap {
            words: Vec::new(),
            count: 0,
        };
        b.grow(n)?;
        Ok(b)
    }
    pub fn grow(&mut self, n: u64) -> Result<(), Error> {
        let n = n.div_ceil(64) as usize;
        let more = n.saturating_sub(self.words.len());
        self.words
            .try_reserve_exact(more)
            .map_err(|_| Error::NoMemory)?;
        self.words.resize(n, 0);
        Ok(())
    }
    pub fn get(&self, i: u64) -> bool {
        self.words[(i / 64) as usize] >> (i % 64) & 1 == 1
    }
    /// `false` — бит уже стоял.
    pub fn set(&mut self, i: u64) -> bool {
        let new = !self.get(i);
        self.words[(i / 64) as usize] |= 1 << (i % 64);
        self.count += u64::from(new);
        new
    }
    pub fn clear(&mut self, i: u64) {
        self.count -= u64::from(self.get(i));
        self.words[(i / 64) as usize] &= !(1 << (i % 64));
    }
    pub fn word(&self, i: u64) -> u64 {
        self.words[(i / 64) as usize]
    }
    /// Меняет слова карты: `f` — прежнее и слово другой карты.
    pub fn merge(&mut self, other: &Bitmap, f: impl Fn(u64, u64) -> u64) {
        self.count = 0;
        for (w, &o) in self.words.iter_mut().zip(&other.words) {
            *w = f(*w, o);
            self.count += u64::from(w.count_ones());
        }
    }
}
