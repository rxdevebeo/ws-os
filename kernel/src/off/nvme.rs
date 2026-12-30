//! Заглушка драйвера NVMe: ядро собрано без фичи `drv-nvme`. Интерфейс —
//! как у `nvme.rs`; `Disk` без значений, поэтому ветки `Device::Nvme` и
//! `Disk::Nvme` в слоях дисков, выпусков и сайта компилируются, но не
//! исполняются, а код драйвера в ядро не попадает.

use crate::blk::Op;
use alloc::string::String;
use wsos_store::{BLOCK, BlockBuf, Error};

const IO_PAIRS: usize = 7; // как в драйвере: /data, слоты, сайт, два зеркала, /files и /db

#[derive(Clone)]
pub enum Disk {}

/// Как в драйвере: `None` — назначения нет, `Some(Err)` — назначение есть,
/// но диска не будет (подстановка другого диска запрещена).
pub type Selection = Option<Result<(Disk, bool), &'static str>>;

impl Disk {
    pub fn blocks(&self) -> u64 {
        match *self {}
    }

    pub async fn rescan(&mut self) -> Result<(), Error> {
        match *self {}
    }

    pub fn can_discard(&self) -> bool {
        match *self {}
    }

    pub async fn discard(&self, _ranges: &[(u64, u64)]) -> Result<(), Error> {
        match *self {}
    }

    pub fn idle(&self) -> bool {
        match *self {}
    }

    /// # Safety
    /// Как у драйвера; значения этого типа не существует.
    pub unsafe fn seize(&self) -> bool {
        match *self {}
    }

    /// # Safety
    /// Как у драйвера; значения этого типа не существует.
    pub unsafe fn request_seized(&self, _write: Option<(u64, &[u8; BLOCK])>) -> bool {
        match *self {}
    }

    pub fn sync(
        &self,
        _op: Op,
        _block: u64,
        _write: Option<&[u8; BLOCK]>,
        _read: Option<&mut [u8; BLOCK]>,
    ) -> Result<(), Error> {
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

/// Назначенный диск NVMe (`storage/nvme-*`) без драйвера — ошибка
/// назначения, а не его отсутствие: иначе том или слоты молча уехали бы на
/// другой диск.
pub fn select_boot_disks() -> [Selection; IO_PAIRS] {
    [
        "storage/nvme-data",
        "storage/nvme-releases",
        "storage/nvme-site",
        "storage/nvme-mirror",
        "storage/nvme-releases-mirror",
        "storage/nvme-files",
        "storage/nvme-db",
    ]
    .map(|name| {
        crate::secrets::get(name).map(|_| {
            log!(
                "nvme",
                "ERROR: {name} is set, but the kernel is built without drv-nvme"
            );
            Err("NVMe driver not built")
        })
    })
}

pub fn interrupt() {}

pub fn interrupt_pending() -> bool {
    false
}

pub fn poll_interrupt() {}

pub(crate) mod smart {
    pub(crate) fn render(_out: &mut super::String) {}
}
