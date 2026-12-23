//! Заглушка драйвера storvsc: ядро собрано без фичи `drv-storvsc`. Интерфейс —
//! как у `blk/storvsc.rs`; `StorvscDisk` без значений, поэтому ветки
//! `Device::Storvsc` компилируются, но не исполняются, а кода драйвера и шины
//! VMBus в ядре нет.

use super::{Found, Op};
use alloc::vec::Vec;
use wsos_store::{BLOCK, BlockBuf, Error};

#[derive(Clone)]
pub enum StorvscDisk {}

impl StorvscDisk {
    pub fn blocks(&self) -> u64 {
        match *self {}
    }

    pub fn read(&self, _block: u64, _buf: &mut [u8; BLOCK]) -> Result<(), Error> {
        match *self {}
    }

    pub fn write(&self, _block: u64, _buf: &[u8; BLOCK]) -> Result<(), Error> {
        match *self {}
    }

    pub fn flush(&self) -> Result<(), Error> {
        match *self {}
    }

    pub fn idle(&self) -> bool {
        match *self {}
    }

    pub async fn rescan(&mut self) -> Result<(), Error> {
        match *self {}
    }

    pub fn sync_batch<B: BlockBuf>(&self, _op: Op, _items: &mut [(u64, B)]) -> Result<(), Error> {
        match *self {}
    }

    pub async fn run<B: BlockBuf>(
        &self,
        _op: Op,
        _items: &mut [(u64, B)],
        _spin_us: u64,
    ) -> Result<(), Error> {
        match *self {}
    }
}

pub fn poll() {}

pub fn waiting() -> bool {
    false
}

pub fn disks() -> Vec<Found> {
    Vec::new()
}
