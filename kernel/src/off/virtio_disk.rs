//! Заглушка драйвера virtio-blk и virtio-scsi: ядро собрано без фичи
//! `drv-virtio-disk`. Интерфейс — как у `blk/virtio.rs`; `VirtioDevice` без
//! значений, поэтому ветки `Device::Virtio` в общем слое дисков
//! компилируются, но не исполняются, а код драйвера в ядро не попадает.

use super::{Found, Op};
use alloc::vec::Vec;
use wsos_store::{BLOCK, BlockBuf, Disk, Error};

#[derive(Clone)]
pub enum VirtioDevice {}

impl VirtioDevice {
    pub fn skips(&self, _op: Op) -> bool {
        match *self {}
    }

    /// # Safety
    /// Как у драйвера; значения этого типа не существует.
    pub unsafe fn fill<B: BlockBuf>(
        &mut self,
        _op: Op,
        _items: &mut [(u64, B)],
        _next: &mut usize,
        _ids: &mut Vec<u64>,
        _error: &mut Option<Error>,
    ) {
        match *self {}
    }

    pub fn has_room(&self) -> bool {
        match *self {}
    }

    pub fn ready_for(&self, _ids: &[u64]) -> bool {
        match *self {}
    }

    pub fn reap(&mut self, _tokens: &mut Vec<u64>, _error: &mut Option<Error>) {
        match *self {}
    }

    pub fn sync_batch<B: BlockBuf>(
        &mut self,
        _op: Op,
        _items: &mut [(u64, B)],
    ) -> Result<(), Error> {
        match *self {}
    }

    pub async fn run_on<B: BlockBuf>(
        &mut self,
        _op: Op,
        _items: &mut [(u64, B)],
        _spin_us: u64,
    ) -> Result<(), Error> {
        match *self {}
    }

    pub async fn rescan(&mut self) -> Result<(), Error> {
        match *self {}
    }

    pub fn can_discard(&self) -> bool {
        match *self {}
    }

    pub async fn discard(&mut self, _ranges: &[(u64, u64)]) -> Result<(), Error> {
        match *self {}
    }

    pub fn idle(&self) -> bool {
        match *self {}
    }

    /// # Safety
    /// Как у драйвера; значения этого типа не существует.
    pub unsafe fn seize(&mut self) -> bool {
        match *self {}
    }

    /// # Safety
    /// Как у драйвера; значения этого типа не существует.
    pub unsafe fn request_seized(&mut self, _write: Option<(u64, &[u8; BLOCK])>) -> bool {
        match *self {}
    }
}

impl Disk for VirtioDevice {
    fn blocks(&self) -> u64 {
        match *self {}
    }

    fn read(&mut self, _block: u64, _buf: &mut [u8; BLOCK]) -> Result<(), Error> {
        match *self {}
    }

    fn write(&mut self, _block: u64, _buf: &[u8; BLOCK]) -> Result<(), Error> {
        match *self {}
    }

    fn flush(&mut self) -> Result<(), Error> {
        match *self {}
    }
}

pub fn poll() {}

pub fn answered() -> bool {
    false
}

pub fn waiting() -> bool {
    false
}

pub fn may_halt() -> bool {
    true
}

/// Дисков virtio нет: драйвер не собран (устройства на шине отмечает
/// `drivers::report`).
pub fn probe() -> Vec<Found> {
    Vec::new()
}
