//! Суперблок для других разметок (`/files`): те же места, метка, назначение
//! диска и правило выбора, что у хранилища. Содержимое за ним — своё, на него
//! ведёт [`Head::block`] с поколением и печатью.

use crate::journal::{SUPERS, Super};
use crate::store::Store;
use crate::{Block, Disk, Error, Ptr};
use alloc::boxed::Box;
use alloc::vec::Vec;

/// Места суперблоков: пара в начале и пара на 64 МиБ; слот — место в паре.
pub const PLACES: [[u64; 2]; 2] = SUPERS;
/// Первый мегабайт не занят: блоки до этого — места суперблоков и запас.
pub const FIRST: u64 = 256;

/// Суперблок: назначение, поколение, размер и ссылка на содержимое.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Head {
    /// Вид печати, закрытый ключ диска и метка под ним, как у хранилища.
    pub guard: u8,
    pub keys: Vec<u8>,
    pub stamp: [u8; 16],
    pub role: u8,
    pub generation: u64,
    pub blocks: u64,
    /// Начало содержимого; 0 — его нет.
    pub block: u64,
    pub birth: u64,
    /// Печать содержимого: как её понимать, решает разметка.
    pub seal: [u8; 32],
}

/// Что на местах без целого суперблока.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rest {
    Zero,
    /// Чужие данные.
    Foreign,
    /// Метка есть, содержимое не сходится.
    Damaged,
    /// Недописанная половина зеркала хранилища.
    Unfinished,
}

impl Head {
    pub fn encode(&self) -> Box<Block> {
        let head = Ptr {
            block: self.block,
            birth: self.birth,
            seal: self.seal,
        };
        Super {
            guard: self.guard,
            keys: self.keys.clone(),
            stamp: self.stamp,
            role: self.role,
            unfinished: false,
            generation: self.generation,
            blocks: self.blocks,
            head,
            mirror: [0; 16],
            alone: 0,
            snapshots: Vec::new(),
            parent: 0,
        }
        .encode()
    }

    /// Метка: от всего блока, где на её месте нули.
    pub fn stamped(mut self, stamp: impl FnOnce(&Block) -> [u8; 16]) -> Self {
        self.stamp = [0; 16];
        self.stamp = stamp(&self.encode());
        self
    }

    fn from(s: &Super) -> Self {
        Self {
            guard: s.guard,
            keys: s.keys.clone(),
            stamp: s.stamp,
            role: s.role,
            generation: s.generation,
            blocks: s.blocks,
            block: s.head.block,
            birth: s.head.birth,
            seal: s.head.seal,
        }
    }
}

/// Целые суперблоки от новейшего (слот и суперблок, одинаковые — один раз) и
/// что на остальных местах. Места за концом диска пропускаются.
pub fn read<D: Disk + ?Sized>(disk: &mut D) -> Result<(Vec<(usize, Head)>, Rest), Error> {
    let (supers, rest) = Store::supers(disk)?;
    let rest = match rest {
        crate::store::Rest::Zero => Rest::Zero,
        crate::store::Rest::Foreign => Rest::Foreign,
        crate::store::Rest::Damaged => Rest::Damaged,
        crate::store::Rest::Unfinished(_) => Rest::Unfinished,
    };
    let mut out = Vec::new();
    out.try_reserve(supers.len()).map_err(|_| Error::NoMemory)?;
    out.extend(supers.iter().map(|(slot, s)| (*slot, Head::from(s))));
    Ok((out, rest))
}
