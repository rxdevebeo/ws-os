//! FAT32 на произвольных байтах: разбор не паникует и не читает бесконечно
//! по петле каталога или цепочки кластеров.
//!
//! Вход задаёт таблицу FAT, записи корневого каталога и данные файла в томе
//! с корректной геометрией; отдельно проверяются произвольные поля
//! загрузочного сектора и MBR раздела.
//!
//! `tools/fuzz.sh fat 60` — минута фаззинга.

#![no_main]

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use libfuzzer_sys::fuzz_target;
use wsos_fat::{BLOCK_SIZE, BlockDevice, Entry, ShortName, Volume};

const RESERVED: u64 = 1;
const FAT_BLOCKS: u64 = 600;
const DATA_START: u64 = RESERVED + FAT_BLOCKS;
const BLOCKS: u32 = 70_000;
const END_OF_CHAIN: u32 = 0x0FFF_FFFF;

fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
    }
}

/// Синтетический том: блок 0 — загрузочный, блок 1 — начало FAT, далее
/// несколько кластеров данных; остальные блоки нулевые.
struct Disk {
    boot: [u8; BLOCK_SIZE],
    fat: [u8; BLOCK_SIZE],
    data: Vec<[u8; BLOCK_SIZE]>,
    blocks: u64,
    fail_at: Option<u64>,
}

impl BlockDevice for &Disk {
    type Error = ();

    async fn read_blocks(&self, lba: u64, buf: &mut [u8]) -> Result<(), ()> {
        if !buf.len().is_multiple_of(BLOCK_SIZE) {
            return Err(());
        }
        let count = (buf.len() / BLOCK_SIZE) as u64;
        if lba.checked_add(count).is_none_or(|end| end > self.blocks) {
            return Err(());
        }
        for (i, out) in buf.chunks_exact_mut(BLOCK_SIZE).enumerate() {
            let block = lba + i as u64;
            if self.fail_at == Some(block) {
                return Err(());
            }
            if block == 0 {
                out.copy_from_slice(&self.boot);
            } else if block == 1 {
                out.copy_from_slice(&self.fat);
            } else if let Some(i) = block
                .checked_sub(DATA_START)
                .filter(|&i| (i as usize) < self.data.len())
            {
                out.copy_from_slice(&self.data[i as usize]);
            } else {
                out.fill(0);
            }
        }
        Ok(())
    }

    fn num_blocks(&self) -> u64 {
        self.blocks
    }
}

fn base_boot() -> [u8; BLOCK_SIZE] {
    let mut b = [0u8; BLOCK_SIZE];
    b[0] = 0xEB;
    b[2] = 0x90;
    b[11..13].copy_from_slice(&(BLOCK_SIZE as u16).to_le_bytes());
    b[13] = 1;
    b[14..16].copy_from_slice(&(RESERVED as u16).to_le_bytes());
    b[16] = 1;
    b[32..36].copy_from_slice(&BLOCKS.to_le_bytes());
    b[36..40].copy_from_slice(&(FAT_BLOCKS as u32).to_le_bytes());
    b[44..48].copy_from_slice(&2u32.to_le_bytes());
    b[82..90].copy_from_slice(b"FAT32   ");
    b[510..512].copy_from_slice(&[0x55, 0xAA]);
    b
}

fn put_fat(fat: &mut [u8; BLOCK_SIZE], cluster: u32, value: u32) {
    let off = cluster as usize * 4;
    if let Some(slot) = fat.get_mut(off..off + 4) {
        slot.copy_from_slice(&value.to_le_bytes());
    }
}

fn put_entry(
    block: &mut [u8; BLOCK_SIZE],
    slot: usize,
    name: &ShortName,
    attr: u8,
    first_cluster: u32,
    size: u32,
    modified: u32,
) {
    let off = slot * 32;
    let e = &mut block[off..off + 32];
    e.fill(0);
    e[..11].copy_from_slice(name);
    e[11] = attr;
    e[20..22].copy_from_slice(&((first_cluster >> 16) as u16).to_le_bytes());
    e[22..24].copy_from_slice(&(modified as u16).to_le_bytes());
    e[24..26].copy_from_slice(&((modified >> 16) as u16).to_le_bytes());
    e[26..28].copy_from_slice(&(first_cluster as u16).to_le_bytes());
    e[28..32].copy_from_slice(&size.to_le_bytes());
}

const TARGET: ShortName = *b"FILE    TXT";
const MISSING: ShortName = *b"MISSING BIN";

/// Том с корректной геометрией: вход задаёт FAT, каталог и данные.
fn synthetic(data: &[u8]) -> Disk {
    let get = |i: usize| data.get(i).copied().unwrap_or(0);
    let mut fat = [0u8; BLOCK_SIZE];
    // Корневой каталог обычно из одного кластера, иногда продолжается.
    put_fat(
        &mut fat,
        2,
        match get(0) % 4 {
            0 | 3 => END_OF_CHAIN,
            1 => 3,
            _ => 4,
        },
    );
    for cluster in 3..=9u32 {
        let b = get(cluster as usize);
        let next = match b % 8 {
            0 => END_OF_CHAIN,
            1 => 3 + u32::from((b >> 3) % 7),
            2 => 3 + u32::from(get(cluster as usize + 8) % 7),
            3 => 0,
            4 => 1,
            5 => 0x1000_0000 | (3 + u32::from((b >> 2) % 7)),
            6 => 0x0FFF_FFF8 | u32::from(b & 7),
            _ => 3 + u32::from(b % 7),
        };
        put_fat(&mut fat, cluster, next);
    }

    let mut root = [0u8; BLOCK_SIZE];
    // Слоты, которые поиск обязан пропустить: свободный, LFN, метка тома.
    root[0] = 0xE5;
    root[32] = 0x41;
    root[32 + 11] = 0x0F;
    root[64] = 0x56;
    root[64 + 11] = 0x08;
    put_entry(&mut root, 3, b"OTHER   TXT", 0x20, 0, 0, get(31) as u32);
    let first_cluster = 3 + u32::from(get(1) % 7);
    let size = if data.len() >= 9 {
        u32::from_le_bytes([get(2), get(3), get(4), get(5)])
    } else {
        BLOCK_SIZE as u32
    };
    let modified = u32::from_le_bytes([get(6), get(7), get(8), get(26)]);
    put_entry(&mut root, 4, &TARGET, 0x20, first_cluster, size, modified);
    for slot in 5..16 {
        let off = slot * 32;
        for j in 0..32 {
            root[off + j] = get(32 + off + j);
        }
    }

    let mut blocks = vec![[0u8; BLOCK_SIZE]; 8];
    blocks[0] = root;
    if !data.is_empty() {
        for (i, block) in blocks.iter_mut().enumerate().skip(1) {
            for (j, byte) in block.iter_mut().enumerate() {
                *byte = data[(i * BLOCK_SIZE + j) % data.len()];
            }
        }
    }
    let fail_at = if get(16) % 32 == 0 {
        Some(u64::from(get(17)) % 620)
    } else {
        None
    };
    Disk {
        boot: base_boot(),
        fat,
        data: blocks,
        blocks: u64::from(BLOCKS),
        fail_at,
    }
}

/// Произвольные поля геометрии загрузочного сектора; переход и подпись
/// верные, чтобы разбор дошёл до проверок геометрии.
fn raw_boot(data: &[u8]) -> [u8; BLOCK_SIZE] {
    let get = |i: usize| data.get(i).copied().unwrap_or(0);
    let mut boot = base_boot();
    boot[13] = [0, 1, 2, 3, 4, 128][get(0) as usize % 6];
    boot[14..16].copy_from_slice(&[0u16, 1, 2, 32][get(1) as usize % 4].to_le_bytes());
    boot[16] = [0, 1, 2, 255][get(2) as usize % 4];
    if get(3) & 1 != 0 {
        boot[17..19].copy_from_slice(&u16::from(get(4)).to_le_bytes());
    }
    if get(3) & 2 != 0 {
        boot[22..24].copy_from_slice(&u16::from(get(5)).to_le_bytes());
    }
    let total = [0u32, 10, 610, 70_000, 6_000_000, u32::MAX][get(6) as usize % 6];
    if get(7) & 1 != 0 {
        boot[19..21].copy_from_slice(&u16::from(get(8)).to_le_bytes());
    } else {
        boot[32..36].copy_from_slice(&total.to_le_bytes());
    }
    let fat = [0u32, 1, 512, 600, u32::MAX][get(9) as usize % 5];
    boot[36..40].copy_from_slice(&fat.to_le_bytes());
    let root_cluster = [0u32, 1, 2, 3, BLOCKS + 1, BLOCKS, u32::MAX][get(10) as usize % 7];
    boot[44..48].copy_from_slice(&root_cluster.to_le_bytes());
    boot
}

fn raw_mbr(data: &[u8]) -> [u8; BLOCK_SIZE] {
    let get = |i: usize| data.get(i).copied().unwrap_or(0);
    let mut mbr = [0u8; BLOCK_SIZE];
    mbr[510..512].copy_from_slice(&[0x55, 0xAA]);
    mbr[446 + 4] = [0x0B, 0x0C, 0x07, 0x00, 0xFF][get(11) as usize % 5];
    let start = match get(12) % 4 {
        0 => 1,
        1 => 0,
        2 => 2,
        _ => u32::MAX,
    };
    mbr[446 + 8..446 + 12].copy_from_slice(&start.to_le_bytes());
    mbr[446 + 12..446 + 16].copy_from_slice(&BOOT_SECTORS.to_le_bytes());
    mbr
}

const BOOT_SECTORS: u32 = 70_000;

fn exercise(disk: &Disk) {
    let Ok(volume) = block_on(Volume::open(disk)) else {
        return;
    };
    let _ = (volume.cluster_count(), volume.cluster_size());
    if let Ok(Some(entry)) = block_on(volume.lookup(&[TARGET])) {
        check_entry(&volume, &entry);
    }
    // Отсутствующее имя проходит по всей цепочке каталога (в том числе
    // возможной петле) до ошибки или конца.
    let _ = block_on(volume.lookup(&[MISSING]));
}

fn check_entry(volume: &Volume<&Disk>, entry: &Entry) {
    let _ = wsos_fat::DateTime::from_fat(entry.modified);
    let mut reader = volume.reader(entry);
    let _ = reader.size();
    let mut buf = [0u8; 1024];
    for _ in 0..8 {
        match block_on(volume.read(&mut reader, &mut buf)) {
            Ok(0) => break,
            Ok(n) if n <= buf.len() => {}
            Ok(_) => panic!("read returned more bytes than the buffer"),
            Err(_) => break,
        }
    }
}

fuzz_target!(|data: &[u8]| {
    exercise(&synthetic(data));

    // Некорректная геометрия и MBR: открытие не должно паниковать.
    let boot = raw_boot(data);
    let direct = Disk {
        boot,
        fat: boot,
        data: Vec::new(),
        blocks: u64::from(BLOCKS),
        fail_at: None,
    };
    exercise(&direct);

    let mbr = raw_mbr(data);
    let partitioned = Disk {
        boot: mbr,
        fat: boot,
        data: Vec::new(),
        blocks: u64::from(BLOCKS),
        fail_at: None,
    };
    exercise(&partitioned);
});
