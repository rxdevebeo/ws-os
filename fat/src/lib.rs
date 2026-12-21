//! Чтение FAT32 для WS-OS.
//!
//! Только чтение и только короткие имена 8.3: записи длинных имён (LFN)
//! пропускаются. Том неизменяемый, поэтому `Volume` разделяется между
//! соединениями по ссылке, а каждый открытый файл — независимая позиция чтения.
//! Один файл можно читать сколькими угодно соединениями одновременно.
//!
//! Блочное устройство асинхронное: пока диск выполняет команду, исполнитель
//! обслуживает другие задачи. Все операции тома — `async`.

#![no_std]

use core::fmt;

pub const BLOCK_SIZE: usize = 512;
pub type Block = [u8; BLOCK_SIZE];

/// Имя 8.3 в формате записи каталога: 8 байт имени и 3 байта расширения,
/// дополненные пробелами, в верхнем регистре.
pub type ShortName = [u8; 11];

/// Устройство из блоков по 512 байт.
// Ядро однопоточное, Send для future не нужен.
#[allow(async_fn_in_trait)]
pub trait BlockDevice {
    type Error: fmt::Debug;

    /// Читает блоки подряд с `lba`; длина `buf` кратна размеру блока.
    async fn read_blocks(&self, lba: u64, buf: &mut [u8]) -> Result<(), Self::Error>;

    fn num_blocks(&self) -> u64;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error<E> {
    Device(E),
    /// Повреждённая или неподдерживаемая файловая система.
    Format(&'static str),
}

impl<E: fmt::Debug> fmt::Display for Error<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Device(err) => write!(f, "device error: {err:?}"),
            Error::Format(msg) => write!(f, "bad FAT32 volume: {msg}"),
        }
    }
}

type FatResult<T, D> = Result<T, Error<<D as BlockDevice>::Error>>;

/// Запись каталога: файл или подкаталог.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub first_cluster: u32,
    pub size: u32,
    pub is_dir: bool,
    /// Время последней записи из каталога: дата FAT в старших 16 битах,
    /// время в младших (см. `DateTime::from_fat`). 0 — не задано.
    pub modified: u32,
}

/// Дата и время из записи каталога FAT. Часовой пояс FAT не хранит;
/// `tools/content.sh` записывает время в UTC. Секунды чётные (шаг FAT — 2 с).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DateTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

/// Дней в месяце `month` (1–12) года `year`.
fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

impl DateTime {
    /// Разбирает дату и время FAT (`Entry::modified`); `None` для 0 и
    /// недопустимых значений.
    pub fn from_fat(raw: u32) -> Option<Self> {
        let date = (raw >> 16) as u16;
        let time = raw as u16;
        let t = Self {
            year: 1980 + (date >> 9),
            month: ((date >> 5) & 0x0F) as u8,
            day: (date & 0x1F) as u8,
            hour: (time >> 11) as u8,
            minute: ((time >> 5) & 0x3F) as u8,
            second: ((time & 0x1F) * 2) as u8,
        };
        let valid = (1..=12).contains(&t.month)
            && (1..=days_in_month(t.year, t.month)).contains(&t.day)
            && t.hour < 24
            && t.minute < 60
            && t.second < 60;
        valid.then_some(t)
    }
}

/// Последний прочитанный блок FAT: соседние кластеры цепочки обычно
/// описаны в одном блоке, и повторно читать его с диска не нужно.
#[derive(Clone)]
struct FatCache {
    lba: Option<u64>,
    block: Block,
}

impl FatCache {
    const fn new() -> Self {
        Self {
            lba: None,
            block: [0; BLOCK_SIZE],
        }
    }
}

/// Позиция чтения файла. Читается через `Volume::read`.
#[derive(Clone)]
pub struct FileReader {
    size: u32,
    pos: u32,
    /// Кластер, в котором лежит байт `pos`.
    cluster: u32,
    fat: FatCache,
}

impl FileReader {
    pub fn size(&self) -> u32 {
        self.size
    }
}

/// Открытый том FAT32.
pub struct Volume<D> {
    device: D,
    /// Абсолютный номер первого блока первой копии FAT.
    fat_start: u64,
    /// Абсолютный номер первого блока кластера 2.
    data_start: u64,
    sectors_per_cluster: u32,
    root_cluster: u32,
    cluster_count: u32,
}

const MBR_PARTITION_TABLE: usize = 446;
const PARTITION_TYPES_FAT32: [u8; 2] = [0x0B, 0x0C];
const MIN_FAT32_CLUSTERS: u32 = 65_525;
const END_OF_CHAIN: u32 = 0x0FFF_FFF8;
const DIR_ENTRY_SIZE: usize = 32;
const ATTR_VOLUME_LABEL: u8 = 0x08;
const ATTR_DIRECTORY: u8 = 0x10;
const ATTR_LONG_NAME: u8 = 0x0F;
const ENTRY_FREE: u8 = 0xE5;

fn le16(b: &[u8], at: usize) -> u32 {
    u32::from(u16::from_le_bytes([b[at], b[at + 1]]))
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Похож ли блок на загрузочный сектор FAT (а не на MBR).
fn is_boot_sector(block: &Block) -> bool {
    let jump = (block[0] == 0xEB && block[2] == 0x90) || block[0] == 0xE9;
    jump && le16(block, 11) == BLOCK_SIZE as u32
}

impl<D: BlockDevice> Volume<D> {
    /// Открывает FAT32 в первом разделе MBR или, если MBR нет, с нулевого блока.
    pub async fn open(device: D) -> FatResult<Self, D> {
        let mut block = [0u8; BLOCK_SIZE];
        device
            .read_blocks(0, &mut block)
            .await
            .map_err(Error::Device)?;
        if block[510..512] != [0x55, 0xAA] {
            return Err(Error::Format("no boot signature in block 0"));
        }
        let start = if is_boot_sector(&block) {
            0
        } else {
            let entry = &block[MBR_PARTITION_TABLE..MBR_PARTITION_TABLE + 16];
            if !PARTITION_TYPES_FAT32.contains(&entry[4]) {
                return Err(Error::Format("first MBR partition is not FAT32"));
            }
            let start = u64::from(le32(entry, 8));
            device
                .read_blocks(start, &mut block)
                .await
                .map_err(Error::Device)?;
            if block[510..512] != [0x55, 0xAA] || !is_boot_sector(&block) {
                return Err(Error::Format("no FAT boot sector at partition start"));
            }
            start
        };

        let sectors_per_cluster = u32::from(block[13]);
        let reserved = le16(&block, 14);
        let num_fats = u32::from(block[16]);
        let root_entries = le16(&block, 17);
        let total = match le16(&block, 19) {
            0 => le32(&block, 32),
            n => n,
        };
        let fat_size16 = le16(&block, 22);
        let fat_size = le32(&block, 36);
        let root_cluster = le32(&block, 44);

        if !sectors_per_cluster.is_power_of_two() {
            return Err(Error::Format("bad sectors per cluster"));
        }
        if reserved == 0 || num_fats == 0 {
            return Err(Error::Format("bad reserved sectors or FAT count"));
        }
        if root_entries != 0 || fat_size16 != 0 || fat_size == 0 {
            return Err(Error::Format("not FAT32 (FAT12/16 layout)"));
        }
        let meta = num_fats
            .checked_mul(fat_size)
            .and_then(|n| n.checked_add(reserved))
            .ok_or(Error::Format("FAT larger than volume"))?;
        let data_sectors = total
            .checked_sub(meta)
            .ok_or(Error::Format("FAT larger than volume"))?;
        let cluster_count = data_sectors / sectors_per_cluster;
        if cluster_count < MIN_FAT32_CLUSTERS {
            return Err(Error::Format("too few clusters for FAT32"));
        }
        if start + u64::from(total) > device.num_blocks() {
            return Err(Error::Format("volume extends past end of device"));
        }
        // Запись каждого кластера — внутри FAT (128 записей на сектор):
        // иначе цепочку брали бы из области данных (аудит 2026-12-14,
        // п. 3.5).
        if u64::from(fat_size) * (BLOCK_SIZE as u64 / 4) < u64::from(cluster_count) + 2 {
            return Err(Error::Format("FAT too small for the clusters"));
        }

        let volume = Self {
            fat_start: start + u64::from(reserved),
            data_start: start + u64::from(meta),
            sectors_per_cluster,
            root_cluster,
            cluster_count,
            device,
        };
        volume.check_cluster(root_cluster)?;
        Ok(volume)
    }

    pub fn cluster_count(&self) -> u32 {
        self.cluster_count
    }

    pub fn cluster_size(&self) -> u32 {
        self.sectors_per_cluster * BLOCK_SIZE as u32
    }

    pub fn device(&self) -> &D {
        &self.device
    }

    fn check_cluster(&self, cluster: u32) -> FatResult<(), D> {
        if (2..self.cluster_count + 2).contains(&cluster) {
            Ok(())
        } else {
            Err(Error::Format("cluster number out of range"))
        }
    }

    async fn read_block(&self, lba: u64, block: &mut Block) -> FatResult<(), D> {
        self.device
            .read_blocks(lba, block)
            .await
            .map_err(Error::Device)
    }

    /// Следующий кластер цепочки или `None` в конце.
    async fn next_cluster(&self, cluster: u32, cache: &mut FatCache) -> FatResult<Option<u32>, D> {
        self.check_cluster(cluster)?;
        let offset = u64::from(cluster) * 4;
        let lba = self.fat_start + offset / BLOCK_SIZE as u64;
        if cache.lba != Some(lba) {
            cache.lba = None;
            self.read_block(lba, &mut cache.block).await?;
            cache.lba = Some(lba);
        }
        let next = le32(&cache.block, (offset % BLOCK_SIZE as u64) as usize) & 0x0FFF_FFFF;
        if next >= END_OF_CHAIN {
            return Ok(None);
        }
        self.check_cluster(next)?;
        Ok(Some(next))
    }

    fn cluster_lba(&self, cluster: u32) -> u64 {
        self.data_start + u64::from(cluster - 2) * u64::from(self.sectors_per_cluster)
    }

    /// Ищет запись по пути из имён 8.3 от корня. Пустой путь — корневой каталог.
    /// `None`, если любого компонента нет или промежуточный компонент — файл.
    pub async fn lookup(&self, path: &[ShortName]) -> FatResult<Option<Entry>, D> {
        let mut entry = Entry {
            first_cluster: self.root_cluster,
            size: 0,
            is_dir: true,
            modified: 0,
        };
        for name in path {
            if !entry.is_dir {
                return Ok(None);
            }
            // В записях подкаталогов ссылка на корень хранится как кластер 0.
            let dir = match entry.first_cluster {
                0 => self.root_cluster,
                cluster => cluster,
            };
            match self.find_in_dir(dir, name).await? {
                Some(found) => entry = found,
                None => return Ok(None),
            }
        }
        Ok(Some(entry))
    }

    async fn find_in_dir(
        &self,
        first_cluster: u32,
        name: &ShortName,
    ) -> FatResult<Option<Entry>, D> {
        let mut block = [0u8; BLOCK_SIZE];
        let mut fat = FatCache::new();
        let mut cluster = first_cluster;
        // Ограничение защищает от зацикленной цепочки: каталог FAT32 — не
        // больше 65536 записей (2 МиБ), а не все кластеры тома.
        let max_dir = ((65_536 * DIR_ENTRY_SIZE as u32) / self.cluster_size())
            .max(1)
            .min(self.cluster_count);
        for _ in 0..max_dir {
            for sector in 0..self.sectors_per_cluster {
                self.read_block(self.cluster_lba(cluster) + u64::from(sector), &mut block)
                    .await?;
                for raw in block.as_chunks::<DIR_ENTRY_SIZE>().0 {
                    let attr = raw[11];
                    match raw[0] {
                        0 => return Ok(None),
                        ENTRY_FREE => continue,
                        _ if attr == ATTR_LONG_NAME || attr & ATTR_VOLUME_LABEL != 0 => continue,
                        _ if raw[0..11] != name[..] => continue,
                        _ => {}
                    }
                    let first_cluster = (le16(raw, 20) << 16) | le16(raw, 26);
                    let size = le32(raw, 28);
                    let is_dir = attr & ATTR_DIRECTORY != 0;
                    // Кластер 0 — у пустого файла и у ссылки на корень.
                    if (is_dir && first_cluster != 0) || (!is_dir && size > 0) {
                        self.check_cluster(first_cluster)?;
                    }
                    return Ok(Some(Entry {
                        first_cluster,
                        size,
                        is_dir,
                        modified: (le16(raw, 24) << 16) | le16(raw, 22),
                    }));
                }
            }
            match self.next_cluster(cluster, &mut fat).await? {
                Some(next) => cluster = next,
                None => return Ok(None),
            }
        }
        Err(Error::Format("directory cluster chain loops"))
    }

    /// Позиция чтения в начале файла.
    pub fn reader(&self, entry: &Entry) -> FileReader {
        FileReader {
            size: if entry.is_dir { 0 } else { entry.size },
            pos: 0,
            cluster: entry.first_cluster,
            fat: FatCache::new(),
        }
    }

    /// Читает следующие байты файла. Возвращает 0 в конце файла.
    ///
    /// Целые блоки из подряд идущих кластеров читаются одним запросом к устройству.
    pub async fn read(&self, file: &mut FileReader, buf: &mut [u8]) -> FatResult<usize, D> {
        let cluster_size = self.cluster_size();
        let mut done = 0;
        while done < buf.len() && file.pos < file.size {
            self.check_cluster(file.cluster)?;
            let in_cluster = file.pos % cluster_size;
            let lba = self.cluster_lba(file.cluster) + u64::from(in_cluster) / BLOCK_SIZE as u64;
            let in_block = in_cluster as usize % BLOCK_SIZE;
            let want = (buf.len() - done).min((file.size - file.pos) as usize);

            if in_block != 0 || want < BLOCK_SIZE {
                // Часть блока: через промежуточный буфер.
                let n = (BLOCK_SIZE - in_block).min(want);
                let mut block = [0u8; BLOCK_SIZE];
                self.read_block(lba, &mut block).await?;
                buf[done..done + n].copy_from_slice(&block[in_block..in_block + n]);
                done += n;
                file.pos += n as u32;
                self.advance_cluster(file).await?;
                continue;
            }

            // Целые блоки: набираем непрерывный участок, пока кластеры идут подряд.
            let max_blocks = want / BLOCK_SIZE;
            let mut blocks = 0;
            loop {
                let left_in_cluster =
                    (cluster_size - file.pos % cluster_size) as usize / BLOCK_SIZE;
                let take = left_in_cluster.min(max_blocks - blocks);
                blocks += take;
                file.pos += (take * BLOCK_SIZE) as u32;
                let previous = file.cluster;
                if !self.advance_cluster(file).await?
                    || blocks == max_blocks
                    || file.cluster != previous + 1
                {
                    break;
                }
            }
            let bytes = blocks * BLOCK_SIZE;
            self.device
                .read_blocks(lba, &mut buf[done..done + bytes])
                .await
                .map_err(Error::Device)?;
            done += bytes;
        }
        Ok(done)
    }

    /// Переходит к следующему кластеру, если `pos` дошёл до границы кластера
    /// и файл не кончился. Возвращает, был ли переход.
    async fn advance_cluster(&self, file: &mut FileReader) -> FatResult<bool, D> {
        if !file.pos.is_multiple_of(self.cluster_size()) || file.pos >= file.size {
            return Ok(false);
        }
        file.cluster = self
            .next_cluster(file.cluster, &mut file.fat)
            .await?
            .ok_or(Error::Format("cluster chain shorter than file"))?;
        Ok(true)
    }
}
