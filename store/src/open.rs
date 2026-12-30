//! Открытая область шифрованного диска: небольшие файлы, которые нужны раньше
//! ключа диска (у ядра — его служебные файлы и копии самого ключа).
//!
//! - Два слота, пишутся по очереди, каждый — все файлы целиком. Оборванная
//!   запись портит один слот, прежний цел.
//! - Слот лежит в двух местах, оба — вне первого мегабайта: чужая разметка в
//!   начале диска или один плохой блок не отнимают ключ у всех данных.
//! - Слот, записанный вместе с заменой данных, действует с поколения
//!   хранилища, в котором замена зафиксирована ([`Area::plan`]): до суперблока
//!   — прежние файлы, после него — новые.
//!
//! Сумма здесь — от порчи. Подлинность файлов проверяет тот, кто их пишет.

use crate::{BLOCK, Block, Disk, Error, hash, push, room, u32_at, u64_at};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

/// Блоков в слоте: заголовок и файлы.
pub const SLOT: u64 = 1024;
/// Места слотов; в хранилище с шифром они заняты.
pub const PLACES: [[u64; 2]; 2] = [[16400, 24576], [16400 + SLOT, 24576 + SLOT]];
/// Байт на все файлы, с именами.
pub const MOST: usize = (SLOT as usize - 1) * BLOCK;

const MAGIC: &[u8; 8] = b"WSOSOPEN";
const VERSION: u32 = 1;
const SUM: usize = BLOCK - 8;

pub(crate) fn blocks() -> impl Iterator<Item = u64> {
    PLACES.into_iter().flatten().flat_map(|at| at..at + SLOT)
}

/// Имя и содержимое.
pub type File = (String, Vec<u8>);

#[derive(Clone, Copy, PartialEq, Eq)]
struct Header {
    number: u64,
    after: u64,
    len: u32,
    data: u64,
}

impl Header {
    fn encode(&self) -> Box<Block> {
        let mut b = Box::new([0u8; BLOCK]);
        b[..8].copy_from_slice(MAGIC);
        b[8..12].copy_from_slice(&VERSION.to_le_bytes());
        b[12..16].copy_from_slice(&self.len.to_le_bytes());
        b[16..24].copy_from_slice(&self.number.to_le_bytes());
        b[24..32].copy_from_slice(&self.after.to_le_bytes());
        b[32..40].copy_from_slice(&self.data.to_le_bytes());
        let sum = hash(0, &b[..SUM]);
        b[SUM..].copy_from_slice(&sum.to_le_bytes());
        b
    }

    fn decode(b: &Block) -> Result<Option<Self>, Error> {
        if &b[..8] != MAGIC || hash(0, &b[..SUM]) != u64_at(b, SUM) {
            return Ok(None);
        }
        if u32_at(b, 8) != VERSION {
            return Err(Error::Invalid("a newer open area"));
        }
        let h = Self {
            number: u64_at(b, 16),
            after: u64_at(b, 24),
            len: u32_at(b, 12),
            data: u64_at(b, 32),
        };
        Ok((h.len as usize <= MOST && h.number <= u64::MAX / 2).then_some(h))
    }
}

/// Что записать, и чем область станет, когда всё это на носителе.
pub struct Plan {
    pub writes: Vec<(u64, Box<Block>)>,
    slot: usize,
    number: u64,
}

/// Состояние области на диске.
#[derive(Debug)]
pub struct Area {
    /// Слот с действующими файлами; запись идёт в другой.
    slot: usize,
    number: u64,
    /// В другом слоте — файлы, которым действовать нельзя, пока он не стёрт:
    /// замена, которая не зафиксирована.
    stray: bool,
}

/// Есть ли на диске метка области, даже испорченной.
pub fn marked<D: Disk + ?Sized>(disk: &mut D) -> Result<bool, Error> {
    let mut b = [0u8; BLOCK];
    let blocks = disk.blocks();
    for at in PLACES.into_iter().flatten().filter(|&at| at < blocks) {
        disk.read(at, &mut b)?;
        if &b[..8] == MAGIC {
            return Ok(true);
        }
    }
    Ok(false)
}

impl Default for Area {
    fn default() -> Self {
        Self { slot: 1, number: 0, stray: false }
    }
}

impl Area {
    /// Читает действующие файлы; `None` — области на диске нет. `generation` —
    /// поколение хранилища на этом диске, 0 — его ещё нет.
    pub fn read<D: Disk + ?Sized>(
        disk: &mut D,
        generation: u64,
    ) -> Result<Option<(Self, Vec<File>)>, Error> {
        let mut found: Vec<(usize, Header, Vec<File>)> = Vec::new();
        let (mut marked, mut unread) = (false, false);
        for (slot, places) in PLACES.into_iter().enumerate() {
            let mut b = [0u8; BLOCK];
            for at in places {
                match disk.read(at, &mut b) {
                    Ok(()) => {}
                    Err(Error::Io) => {
                        unread = true;
                        continue;
                    }
                    Err(e) => return Err(e),
                }
                marked |= &b[..8] == MAGIC;
                let Some(h) = Header::decode(&b)? else { continue };
                match body(disk, at, &h) {
                    Ok(files) => {
                        push(&mut found, (slot, h, files))?;
                        break;
                    }
                    Err(Error::Io) => unread = true,
                    Err(Error::Corrupt(_)) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        let newest = found.iter().map(|(_, h, _)| h.number).max().unwrap_or(0);
        // Замена без своей фиксации не действует. Если кроме неё ничего не
        // уцелело, лучше она, чем ничего.
        found.sort_by_key(|(_, h, _)| (h.after <= generation, h.number));
        match found.pop() {
            Some((slot, h, files)) => {
                let stray = h.number < newest;
                Ok(Some((Self { slot, number: newest, stray }, files)))
            }
            None if unread => Err(Error::Io),
            None if marked => Err(Error::Corrupt("open area")),
            None => Ok(None),
        }
    }

    /// Запись файлов в другой слот; затем сброс и [`Area::written`]. `after` —
    /// поколение хранилища, с которого они действуют; 0 — сразу. Не записалось —
    /// в слоте может быть что угодно: [`Area::failed`].
    pub fn plan<'a>(
        &self,
        files: impl Iterator<Item = (&'a str, &'a [u8])>,
        after: u64,
    ) -> Result<Plan, Error> {
        let mut data = Vec::new();
        for (name, bytes) in files {
            let more = 6 + name.len() + bytes.len();
            if data.len() + more > MOST || name.len() > crate::MAX_NAME {
                return Err(Error::NoSpace);
            }
            room(&mut data, more)?;
            data.extend_from_slice(&(name.len() as u16).to_le_bytes());
            data.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            data.extend_from_slice(name.as_bytes());
            data.extend_from_slice(bytes);
        }
        let h = Header {
            number: self.number + 1,
            after,
            len: data.len() as u32,
            data: hash(0, &data),
        };
        let slot = 1 - self.slot;
        let mut writes = Vec::new();
        for at in PLACES[slot] {
            push(&mut writes, (at, h.encode()))?;
            for (i, part) in data.chunks(BLOCK).enumerate() {
                let mut b = Box::new([0u8; BLOCK]);
                b[..part.len()].copy_from_slice(part);
                push(&mut writes, (at + 1 + i as u64, b))?;
            }
        }
        Ok(Plan { writes, slot, number: h.number })
    }

    /// Файлы плана на носителе и действуют.
    pub fn written(&mut self, plan: &Plan) {
        *self = Self { slot: plan.slot, number: plan.number, stray: false };
    }

    /// План записан, может быть, частью, а действуют прежние файлы.
    pub fn failed(&mut self, plan: &Plan) {
        self.number = plan.number;
        self.stray = true;
    }

    /// Нужно ли стереть чужой слот раньше следующей фиксации хранилища.
    pub fn stray(&self) -> bool {
        self.stray
    }

    /// Стирает его; затем сброс и [`Area::erased`].
    pub fn erase(&self) -> [(u64, Box<Block>); 2] {
        PLACES[1 - self.slot].map(|at| (at, Box::new([0u8; BLOCK])))
    }

    pub fn erased(&mut self) {
        self.stray = false;
    }

    /// Запись сразу: до исполнителя и в тестах.
    pub fn write<'a, D: Disk + ?Sized>(
        &mut self,
        disk: &mut D,
        files: impl Iterator<Item = (&'a str, &'a [u8])>,
    ) -> Result<(), Error> {
        let plan = self.plan(files, 0)?;
        let r = plan.writes.iter().try_for_each(|(at, b)| disk.write(*at, b));
        match r.and_then(|()| disk.flush()) {
            Ok(()) => self.written(&plan),
            Err(e) => {
                self.failed(&plan);
                return Err(e);
            }
        }
        Ok(())
    }
}

fn body<D: Disk + ?Sized>(disk: &mut D, at: u64, h: &Header) -> Result<Vec<File>, Error> {
    const CUT: Error = Error::Corrupt("open area");
    let len = h.len as usize;
    let mut data = Vec::new();
    room(&mut data, len.next_multiple_of(BLOCK))?;
    let mut b = [0u8; BLOCK];
    for i in 0..len.div_ceil(BLOCK) as u64 {
        disk.read(at + 1 + i, &mut b)?;
        data.extend_from_slice(&b);
    }
    data.truncate(len);
    if hash(0, &data) != h.data {
        return Err(CUT);
    }
    let mut files = Vec::new();
    let mut rest = &data[..];
    while !rest.is_empty() {
        let (head, tail) = rest.split_at_checked(6).ok_or(CUT)?;
        let name = usize::from(u16::from_le_bytes([head[0], head[1]]));
        let (name, tail) = tail.split_at_checked(name).ok_or(CUT)?;
        let (bytes, tail) = tail.split_at_checked(u32_at(head, 2) as usize).ok_or(CUT)?;
        let name = core::str::from_utf8(name).map_err(|_| CUT)?;
        let mut copy = Vec::new();
        room(&mut copy, bytes.len())?;
        copy.extend_from_slice(bytes);
        push(&mut files, (String::from(name), copy))?;
        rest = tail;
    }
    Ok(files)
}
