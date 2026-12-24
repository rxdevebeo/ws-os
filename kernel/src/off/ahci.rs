//! Заглушка драйвера AHCI: ядро собрано без фичи `drv-ahci`. Интерфейс —
//! как у `ahci.rs`; `AhciDisk` и `AhciError` без значений, сайт ищется на
//! NVMe или в ramdisk образа.

use core::fmt;
use wsos_fat::BlockDevice;

pub enum AhciDisk {}

#[derive(Debug, Clone, Copy)]
pub enum AhciError {}

impl fmt::Display for AhciError {
    fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {}
    }
}

impl BlockDevice for AhciDisk {
    type Error = AhciError;

    async fn read_blocks(&self, _lba: u64, _buf: &mut [u8]) -> Result<(), AhciError> {
        match *self {}
    }

    fn num_blocks(&self) -> u64 {
        match *self {}
    }
}

impl AhciDisk {
    pub async fn write_blocks(&self, _lba: u64, _buf: &[u8]) -> Result<(), AhciError> {
        match *self {}
    }

    pub const MAX_TRANSFER: usize = 0;

    pub async fn write_gather(&self, _lba: u64, _bufs: &[&[u8]]) -> Result<(), AhciError> {
        match *self {}
    }

    pub async fn read_scatter(&self, _lba: u64, _bufs: &mut [&mut [u8]]) -> Result<(), AhciError> {
        match *self {}
    }

    pub async fn flush(&self) -> Result<(), AhciError> {
        match *self {}
    }

    pub fn write_polled(&self, _lba: u64, _buf: &[u8]) -> Result<(), AhciError> {
        match *self {}
    }

    pub fn flush_polled(&self) -> Result<(), AhciError> {
        match *self {}
    }

    pub fn idle(&self) -> bool {
        match *self {}
    }
}

impl Clone for AhciDisk {
    fn clone(&self) -> Self {
        match *self {}
    }
}

pub fn poll() {}

pub fn waiting() -> bool {
    false
}

pub fn disks() -> alloc::vec::Vec<(alloc::string::String, AhciDisk)> {
    alloc::vec::Vec::new()
}

/// Контроллера нет: драйвер не собран (устройство на шине отмечает
/// `drivers::report`).
pub fn init(_port_no: usize) -> Result<Option<AhciDisk>, AhciError> {
    Ok(None)
}
