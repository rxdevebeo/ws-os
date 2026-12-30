//! Содержимое сайта: FAT32 на назначенном NVMe, диске AHCI или ramdisk.

use crate::ahci::{self, AhciDisk, AhciError};
use crate::blk::Op;
use crate::cache::{self, Cached};
use crate::{config, metrics, time};
use alloc::boxed::Box;
use wsos_fat::{BLOCK_SIZE, BlockDevice, DateTime, FileReader, Volume};
use wsos_web::conditional::HttpDate;
use wsos_web::site::{ShortName, Site, SiteFile, StorageError};

/// Образ диска в памяти, отображённый загрузчиком.
pub struct RamDisk {
    base: *const u8,
    len: u64,
}

// SAFETY: образ только читается, а ядро однопоточное.
unsafe impl Sync for RamDisk {}
unsafe impl Send for RamDisk {}

#[derive(Debug)]
pub struct OutOfRange;

impl BlockDevice for RamDisk {
    type Error = OutOfRange;

    async fn read_blocks(&self, lba: u64, buf: &mut [u8]) -> Result<(), OutOfRange> {
        let count = (buf.len() / BLOCK_SIZE) as u64;
        // Неполный блок в счёт не попал бы, а копируется вся длина.
        if !buf.len().is_multiple_of(BLOCK_SIZE) {
            return Err(OutOfRange);
        }
        if lba
            .checked_add(count)
            .is_none_or(|end| end > self.num_blocks())
        {
            return Err(OutOfRange);
        }
        // SAFETY: целые блоки внутри отображённого образа, проверено выше.
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.base.add(lba as usize * BLOCK_SIZE),
                buf.as_mut_ptr(),
                buf.len(),
            );
        }
        Ok(())
    }

    fn num_blocks(&self) -> u64 {
        self.len / BLOCK_SIZE as u64
    }
}

/// Источник блоков сайта.
pub enum Disk {
    Ram(RamDisk),
    Ahci(AhciDisk),
    Nvme(crate::nvme::Disk),
}

pub enum DiskError {
    Ram(OutOfRange),
    Ahci(AhciError),
    Nvme(wsos_store::Error),
}

// Ошибка попадает в лог через Debug из wsos_fat::Error, поэтому выводим её читаемо.
impl core::fmt::Debug for DiskError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            DiskError::Ram(OutOfRange) => write!(f, "ramdisk: block out of range"),
            DiskError::Ahci(err) => write!(f, "AHCI: {err}"),
            DiskError::Nvme(err) => write!(f, "NVMe: {err:?}"),
        }
    }
}

impl BlockDevice for Disk {
    type Error = DiskError;

    async fn read_blocks(&self, lba: u64, buf: &mut [u8]) -> Result<(), DiskError> {
        match self {
            Disk::Ram(disk) => disk.read_blocks(lba, buf).await.map_err(DiskError::Ram),
            Disk::Ahci(disk) => disk.read_blocks(lba, buf).await.map_err(DiskError::Ahci),
            Disk::Nvme(disk) => read_nvme(disk, lba, buf).await.map_err(DiskError::Nvme),
        }
    }

    fn num_blocks(&self) -> u64 {
        match self {
            Disk::Ram(disk) => disk.num_blocks(),
            Disk::Ahci(disk) => disk.num_blocks(),
            Disk::Nvme(disk) => disk.blocks() * SECTORS_PER_NVME_BLOCK,
        }
    }
}

const SECTORS_PER_NVME_BLOCK: u64 = (wsos_store::BLOCK / BLOCK_SIZE) as u64;

async fn read_nvme(
    disk: &crate::nvme::Disk,
    mut lba: u64,
    mut buf: &mut [u8],
) -> Result<(), wsos_store::Error> {
    let count = (buf.len() / BLOCK_SIZE) as u64;
    if !buf.len().is_multiple_of(BLOCK_SIZE)
        || lba
            .checked_add(count)
            .is_none_or(|end| end > disk.blocks() * SECTORS_PER_NVME_BLOCK)
    {
        return Err(wsos_store::Error::Invalid("site sector outside NVMe disk"));
    }
    if buf.is_empty() {
        return Ok(());
    }
    let mut page = [(0, Box::new([0; wsos_store::BLOCK]))];
    while !buf.is_empty() {
        page[0].0 = lba / SECTORS_PER_NVME_BLOCK;
        // Отдельной задачей: клиент уходит посреди запроса, а брошенный запрос
        // к диску ждал бы ответа на месте вместе со всем ядром.
        let disk = disk.clone();
        page = crate::executor::detached(async move {
            disk.run(Op::Read, &mut page, crate::blk::SPIN_US).await.map(|()| page)
        })
        .await?;
        let offset = (lba % SECTORS_PER_NVME_BLOCK) as usize * BLOCK_SIZE;
        let bytes = buf.len().min(wsos_store::BLOCK - offset);
        buf[..bytes].copy_from_slice(&page[0].1[offset..offset + bytes]);
        buf = &mut buf[bytes..];
        lba += (bytes / BLOCK_SIZE) as u64;
    }
    Ok(())
}

pub struct KernelSite {
    volume: Option<Volume<Cached<Disk>>>,
}

/// Открывает назначенный NVMe или использует прежний выбор AHCI и ramdisk.
pub fn init(ramdisk: Option<(u64, u64)>, nvme: crate::nvme::Selection) -> &'static KernelSite {
    let disk = match nvme {
        Some(Ok((disk, _))) => Some(("NVMe disk", Disk::Nvme(disk))),
        Some(Err(err)) => {
            log!("site", "ERROR: NVMe: {err}");
            None
        }
        None => legacy_disk(ramdisk),
    };
    let volume = match disk {
        None => {
            log!("site", "no usable content disk, site is empty");
            None
        }
        Some((source, disk)) => {
            let pages = match disk {
                Disk::Ahci(_) | Disk::Nvme(_) => {
                    config::CACHE_SIZE_MIB * 1024 * 1024 / cache::PAGE_SIZE
                }
                Disk::Ram(_) => 0,
            };
            open_volume(source, Cached::new(disk, pages))
        }
    };
    Box::leak(Box::new(KernelSite { volume }))
}

fn legacy_disk(ramdisk: Option<(u64, u64)>) -> Option<(&'static str, Disk)> {
    let disk = match ahci::init(config::CONTENT_PORT) {
        Ok(Some(disk)) => Some(("AHCI disk", Disk::Ahci(disk))),
        Ok(None) => None,
        Err(err) => {
            log!("site", "ERROR: AHCI: {err}");
            None
        }
    };
    disk.or_else(|| {
        ramdisk.map(|(addr, len)| {
            log!("site", "ramdisk {} KiB at {addr:#x}", len / 1024);
            (
                "ramdisk",
                Disk::Ram(RamDisk {
                    base: addr as *const u8,
                    len,
                }),
            )
        })
    })
}

fn open_volume(source: &str, disk: Cached<Disk>) -> Option<Volume<Cached<Disk>>> {
    match crate::executor::block_on(Volume::open(disk)) {
        Ok(volume) => {
            log!(
                "site",
                "content from {source}: FAT32 with {} clusters of {} bytes",
                volume.cluster_count(),
                volume.cluster_size()
            );
            Some(volume)
        }
        Err(err) => {
            log!("site", "ERROR: {source}: {err}");
            None
        }
    }
}

pub struct KernelFile {
    volume: &'static Volume<Cached<Disk>>,
    reader: FileReader,
    read_bytes: u64,
    modified: Option<HttpDate>,
    first_cluster: u32,
}

/// С фичей `disk-fault-test` чтение файлов длиннее 2 МиБ ломается после 1 МиБ.
#[cfg(feature = "disk-fault-test")]
const FAULT_AFTER: u64 = 1024 * 1024;

impl Site for KernelSite {
    type File = KernelFile;

    async fn open(&'static self, path: &[ShortName]) -> Result<Option<KernelFile>, StorageError> {
        let Some(volume) = &self.volume else {
            return Ok(None);
        };
        match volume.lookup(path).await {
            Ok(Some(entry)) if !entry.is_dir => {
                metrics::RES_OPEN.inc();
                Ok(Some(KernelFile {
                    volume,
                    reader: volume.reader(&entry),
                    read_bytes: 0,
                    modified: DateTime::from_fat(entry.modified).map(|t| HttpDate {
                        year: t.year,
                        month: t.month,
                        day: t.day,
                        hour: t.hour,
                        minute: t.minute,
                        second: t.second,
                    }),
                    first_cluster: entry.first_cluster,
                }))
            }
            Ok(_) => Ok(None),
            Err(err) => {
                metrics::DISK_ERRORS.inc();
                log!("site", "lookup failed: {err}");
                Err(StorageError)
            }
        }
    }
}

impl SiteFile for KernelFile {
    fn size(&self) -> u64 {
        u64::from(self.reader.size())
    }

    fn modified(&self) -> Option<HttpDate> {
        self.modified
    }

    fn id(&self) -> u64 {
        u64::from(self.first_cluster)
    }

    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, StorageError> {
        // Пока диск выполняет команду, исполнитель обслуживает другие задачи;
        // время включает ожидание очереди к порту.
        let start = time::uptime_us();
        let result = self.volume.read(&mut self.reader, buf).await;
        metrics::DISK_READS.inc();
        metrics::DISK_READ_US_MAX.max(time::uptime_us() - start);
        #[cfg(feature = "disk-fault-test")]
        let result =
            if self.read_bytes >= FAULT_AFTER && u64::from(self.reader.size()) > 2 * FAULT_AFTER {
                Err(wsos_fat::Error::Format("injected fault (disk-fault-test)"))
            } else {
                result
            };
        match result {
            Ok(n) => {
                self.read_bytes += n as u64;
                Ok(n)
            }
            Err(err) => {
                metrics::DISK_ERRORS.inc();
                log!("site", "read failed after {} bytes: {err}", self.read_bytes);
                // Заголовки ответа уже отправлены, и сменить статус нельзя.
                // Соединение сбрасывается, чтобы клиент сразу увидел обрыв, а не
                // ждал недостающие до Content-Length байты.
                crate::net::tcp::abort_current();
                Err(StorageError)
            }
        }
    }
}

impl Drop for KernelFile {
    fn drop(&mut self) {
        metrics::RES_OPEN.sub(1);
    }
}
