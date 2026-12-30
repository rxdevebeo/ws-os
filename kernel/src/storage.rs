//! Общее у хранилищ `/data`, `/db` и `/files`: назначение дисков,
//! печать блоков и диск, который не ждёт.

use crate::blk::Device;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use wsos_store::{BLOCK, Block, Disk, Error, Guard, Sum};

/// Назначение диска в его суперблоке: диск `/db` не примут за том `/data`.
pub const DATA: u8 = 1;
pub const DB: u8 = 2;
/// Суперблок `/files` — тот же формат, хранилище своё (`wsos-files`).
pub const FILES: u8 = wsos_files::ROLE;
const _: () = assert!(FILES != DATA && FILES != DB);

/// Печать блоков по её виду из суперблока.
pub fn guard(id: u8, _keys: &[u8]) -> Option<Box<dyn Guard + Send>> {
    (id == 0).then(|| Box::new(Sum) as Box<dyn Guard + Send>)
}

pub fn empty_block() -> Box<Block> {
    Box::new([0; BLOCK])
}

/// Начинается ли диск с метки прежнего формата.
pub fn marked(d: &mut Device, magic: &[u8; 8]) -> bool {
    let mut b = empty_block();
    (0..2).any(|at| d.read(at, &mut b).is_ok() && b.starts_with(magic))
}

/// Диск для операций хранилища: на месте не читает, а запоминает, чего не
/// хватило; записи копит.
#[derive(Default)]
pub struct Gate {
    pub blocks: BTreeMap<u64, Box<Block>>,
    pub want: Option<u64>,
    pub writes: Vec<(u64, Box<Block>)>,
}

impl Disk for Gate {
    fn blocks(&self) -> u64 {
        u64::MAX
    }
    fn read(&mut self, block: u64, buf: &mut Block) -> Result<(), Error> {
        match self.blocks.get(&block) {
            Some(b) => {
                *buf = **b;
                Ok(())
            }
            None => {
                self.want = Some(block);
                Err(Error::Io)
            }
        }
    }
    fn write(&mut self, block: u64, buf: &Block) -> Result<(), Error> {
        self.writes.push((block, Box::new(*buf)));
        Ok(())
    }
    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}
