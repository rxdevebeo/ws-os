//! Испорченный образ: разбор отвечает ошибкой, а не паникой и не чтением по
//! чужому номеру блока.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use wsos_fat::{BLOCK_SIZE, BlockDevice, DateTime, Error, ShortName, Volume};

fn block_on<F: Future>(future: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let Poll::Ready(output) = pin!(future).poll(&mut cx) else {
        panic!("the memory image answers at once")
    };
    output
}

/// Заголовок, таблица FAT и корневой каталог; остальное читается нулями.
struct Image {
    head: Vec<u8>,
    blocks: u64,
    unreadable: Option<u64>,
}

impl BlockDevice for &Image {
    type Error = ();

    async fn read_blocks(&self, lba: u64, buf: &mut [u8]) -> Result<(), ()> {
        let end = lba + (buf.len() / BLOCK_SIZE) as u64;
        if end > self.blocks
            || self
                .unreadable
                .is_some_and(|block| (lba..end).contains(&block))
        {
            return Err(());
        }
        let start = lba as usize * BLOCK_SIZE;
        for (i, b) in buf.iter_mut().enumerate() {
            *b = self.head.get(start + i).copied().unwrap_or(0);
        }
        Ok(())
    }

    fn num_blocks(&self) -> u64 {
        self.blocks
    }
}

const RESERVED: usize = 1;
const FAT_BLOCKS: usize = 600;
const BLOCKS: u32 = 70_000;
const DATA_START: usize = (RESERVED + FAT_BLOCKS) * BLOCK_SIZE;

/// Том с одним каталогом `DIR` в корне, его первый кластер — `dir_cluster`.
fn image(num_fats: u8, fat_size: u32, dir_cluster: u32) -> Image {
    let root = (RESERVED + FAT_BLOCKS) * BLOCK_SIZE;
    let mut head = vec![0u8; root + BLOCK_SIZE];
    head[0] = 0xEB;
    head[2] = 0x90;
    head[11..13].copy_from_slice(&512u16.to_le_bytes());
    head[13] = 1;
    head[14..16].copy_from_slice(&(RESERVED as u16).to_le_bytes());
    head[16] = num_fats;
    head[32..36].copy_from_slice(&BLOCKS.to_le_bytes());
    head[36..40].copy_from_slice(&fat_size.to_le_bytes());
    head[44..48].copy_from_slice(&2u32.to_le_bytes());
    head[82..90].copy_from_slice(b"FAT32   ");
    head[510..512].copy_from_slice(&[0x55, 0xAA]);
    // Корень — кластер 2, последний в цепочке.
    head[BLOCK_SIZE + 8..BLOCK_SIZE + 12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
    let entry = &mut head[root..root + 32];
    entry[..11].copy_from_slice(b"DIR        ");
    entry[11] = 0x10;
    entry[20..22].copy_from_slice(&((dir_cluster >> 16) as u16).to_le_bytes());
    entry[26..28].copy_from_slice(&(dir_cluster as u16).to_le_bytes());
    Image {
        head,
        blocks: u64::from(BLOCKS),
        unreadable: None,
    }
}

fn short(name: &str) -> ShortName {
    let mut out = [b' '; 11];
    let (base, ext) = name.split_once('.').unwrap_or((name, ""));
    out[..base.len()].copy_from_slice(base.as_bytes());
    out[8..8 + ext.len()].copy_from_slice(ext.as_bytes());
    out
}

fn dir_offset(cluster: u32) -> usize {
    DATA_START + (cluster as usize - 2) * BLOCK_SIZE
}

fn fat_offset(cluster: u32) -> usize {
    RESERVED * BLOCK_SIZE + cluster as usize * 4
}

fn set_fat(img: &mut Image, cluster: u32, value: u32) {
    let off = fat_offset(cluster);
    img.head[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

fn clear_dir(img: &mut Image, cluster: u32) {
    let off = dir_offset(cluster);
    if img.head.len() < off + BLOCK_SIZE {
        img.head.resize(off + BLOCK_SIZE, 0);
    }
    img.head[off..off + BLOCK_SIZE].fill(0);
}

fn fill_free(img: &mut Image, cluster: u32) {
    let off = dir_offset(cluster);
    if img.head.len() < off + BLOCK_SIZE {
        img.head.resize(off + BLOCK_SIZE, 0);
    }
    img.head[off..off + BLOCK_SIZE].fill(0xE5);
}

fn write_data(img: &mut Image, cluster: u32, data: &[u8]) {
    let off = dir_offset(cluster);
    if img.head.len() < off + BLOCK_SIZE {
        img.head.resize(off + BLOCK_SIZE, 0);
    }
    img.head[off..off + BLOCK_SIZE].fill(0);
    img.head[off..off + data.len()].copy_from_slice(data);
}

#[allow(clippy::too_many_arguments)]
fn put_entry(
    img: &mut Image,
    cluster: u32,
    slot: usize,
    name: &ShortName,
    attr: u8,
    first_cluster: u32,
    size: u32,
    modified: u32,
) {
    let off = dir_offset(cluster) + slot * 32;
    if img.head.len() < off + 32 {
        img.head.resize(off + 32, 0);
    }
    let e = &mut img.head[off..off + 32];
    e.fill(0);
    e[..11].copy_from_slice(name);
    e[11] = attr;
    e[20..22].copy_from_slice(&((first_cluster >> 16) as u16).to_le_bytes());
    e[22..24].copy_from_slice(&(modified as u16).to_le_bytes());
    e[24..26].copy_from_slice(&((modified >> 16) as u16).to_le_bytes());
    e[26..28].copy_from_slice(&(first_cluster as u16).to_le_bytes());
    e[28..32].copy_from_slice(&size.to_le_bytes());
}

fn open_format_error(disk: &Image) -> &'static str {
    match block_on(Volume::open(disk)) {
        Err(Error::Format(msg)) => msg,
        Err(Error::Device(())) => panic!("unexpected device error"),
        Ok(_) => panic!("unexpected successful open"),
    }
}

fn assert_open_format(edit: impl FnOnce(&mut Image), expected: &str) {
    let mut disk = image(1, FAT_BLOCKS as u32, 3);
    edit(&mut disk);
    assert_eq!(open_format_error(&disk), expected);
}

fn file_image(size: u32, first_cluster: u32) -> Image {
    let mut disk = image(1, FAT_BLOCKS as u32, 3);
    clear_dir(&mut disk, 2);
    put_entry(
        &mut disk,
        2,
        0,
        &short("FILE.TXT"),
        0x20,
        first_cluster,
        size,
        0,
    );
    disk
}

fn read_all(volume: &Volume<&Image>, entry: &wsos_fat::Entry, chunk: usize) -> Vec<u8> {
    let mut reader = volume.reader(entry);
    let mut out = Vec::new();
    let mut buf = vec![0u8; chunk];
    loop {
        let n = block_on(volume.read(&mut reader, &mut buf)).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    out
}

#[test]
fn fat_sizes_do_not_overflow() {
    let good = image(1, FAT_BLOCKS as u32, 3);
    assert!(block_on(Volume::open(&good)).is_ok());
    // 255 копий по 2^32 / 255 + 1 блоков: произведение переполняет u32.
    for (n, size) in [
        (255, u32::MAX / 255 + 1),
        (2, 1 << 31),
        (255, u32::MAX),
        (1, u32::MAX),
    ] {
        let bad = image(n, size, 3);
        assert!(matches!(
            block_on(Volume::open(&bad)),
            Err(Error::Format(_))
        ));
    }
}

#[test]
fn volume_must_fit_the_device() {
    let mut disk = image(1, FAT_BLOCKS as u32, 3);
    disk.blocks -= 1;
    assert!(matches!(
        block_on(Volume::open(&disk)),
        Err(Error::Format("volume extends past end of device"))
    ));
}

#[test]
fn read_error_is_distinguished_from_a_missing_file() {
    let mut disk = image(1, FAT_BLOCKS as u32, 3);
    let path = [*b"ABSENT  TXT"];
    assert!(
        block_on(block_on(Volume::open(&disk)).unwrap().lookup(&path))
            .unwrap()
            .is_none()
    );
    disk.unreadable = Some((RESERVED + FAT_BLOCKS) as u64);
    let volume = block_on(Volume::open(&disk)).unwrap();
    assert!(matches!(
        block_on(volume.lookup(&path)),
        Err(Error::Device(()))
    ));
}

#[test]
fn valid_fat32_partition_can_start_after_the_mbr() {
    let mut disk = image(1, FAT_BLOCKS as u32, 3);
    let mut mbr = vec![0; BLOCK_SIZE];
    mbr[450] = 0x0c;
    mbr[454..458].copy_from_slice(&1u32.to_le_bytes());
    mbr[458..462].copy_from_slice(&BLOCKS.to_le_bytes());
    mbr[510..512].copy_from_slice(&[0x55, 0xAA]);
    mbr.append(&mut disk.head);
    disk.head = mbr;
    disk.blocks += 1;
    let volume = block_on(Volume::open(&disk)).unwrap();
    assert!(
        block_on(volume.lookup(&[*b"DIR        "]))
            .unwrap()
            .is_some()
    );
}

#[test]
fn directory_cluster_is_checked() {
    let path: [ShortName; 2] = [*b"DIR        ", *b"FILE    TXT"];
    for cluster in [1, BLOCKS, 0x0FFF_FFFF, u32::MAX] {
        let bad = image(1, FAT_BLOCKS as u32, cluster);
        let volume = block_on(Volume::open(&bad)).unwrap();
        assert!(
            matches!(block_on(volume.lookup(&path)), Err(Error::Format(_))),
            "cluster {cluster}"
        );
    }
    // 0 — ссылка на корень.
    let link = image(1, FAT_BLOCKS as u32, 0);
    let volume = block_on(Volume::open(&link)).unwrap();
    assert!(block_on(volume.lookup(&path)).unwrap().is_none());
}

#[test]
fn impossible_dates_are_no_dates() {
    let raw = |year: u32, month: u32, day: u32| ((year - 1980) << 9 | month << 5 | day) << 16;
    assert!(DateTime::from_fat(raw(2024, 2, 29)).is_some());
    assert!(DateTime::from_fat(raw(2000, 2, 29)).is_some());
    for (y, m, d) in [(2023, 2, 29), (2100, 2, 29), (2024, 2, 30), (2024, 4, 31)] {
        assert!(DateTime::from_fat(raw(y, m, d)).is_none(), "{y}-{m}-{d}");
    }
    assert_eq!(
        DateTime::from_fat(raw(1980, 1, 1)),
        Some(DateTime {
            year: 1980,
            month: 1,
            day: 1,
            hour: 0,
            minute: 0,
            second: 0,
        })
    );
    assert_eq!(DateTime::from_fat(0), None);
    let date = raw(2024, 2, 29);
    assert_eq!(DateTime::from_fat(date | (24 << 11)), None);
    assert_eq!(DateTime::from_fat(date | (60 << 5)), None);
    assert_eq!(DateTime::from_fat(date | 30), None);
    assert_eq!(DateTime::from_fat(raw(2024, 0, 1)), None);
    assert_eq!(DateTime::from_fat(raw(2024, 13, 1)), None);
    assert_eq!(DateTime::from_fat(raw(2024, 1, 0)), None);
    assert_eq!(DateTime::from_fat(raw(2024, 1, 32)), None);
}

#[test]
fn rejects_missing_boot_signature_and_bad_mbr() {
    assert_open_format(
        |disk| disk.head[510..512].fill(0),
        "no boot signature in block 0",
    );
    // Не загрузочный сектор и не FAT32 в первом разделе MBR.
    assert_open_format(|disk| disk.head[0] = 0, "first MBR partition is not FAT32");
    // MBR указывает на блок без загрузочной подписи FAT.
    assert_open_format(
        |disk| {
            disk.head[0] = 0;
            disk.head[450] = 0x0B;
            disk.head[454..458].copy_from_slice(&1u32.to_le_bytes());
        },
        "no FAT boot sector at partition start",
    );
    // Вариант E9 загрузочного перехода тоже принимается.
    let mut disk = image(1, FAT_BLOCKS as u32, 3);
    disk.head[0] = 0xE9;
    assert!(block_on(Volume::open(&disk)).is_ok());
}

#[test]
fn rejects_bad_geometry_and_device_errors() {
    assert_open_format(|disk| disk.head[13] = 3, "bad sectors per cluster");
    assert_open_format(
        |disk| disk.head[14..16].fill(0),
        "bad reserved sectors or FAT count",
    );
    assert_open_format(
        |disk| disk.head[16] = 0,
        "bad reserved sectors or FAT count",
    );
    assert_open_format(
        |disk| disk.head[17..19].copy_from_slice(&1u16.to_le_bytes()),
        "not FAT32 (FAT12/16 layout)",
    );
    assert_open_format(
        |disk| disk.head[22..24].copy_from_slice(&1u16.to_le_bytes()),
        "not FAT32 (FAT12/16 layout)",
    );
    assert_open_format(
        |disk| disk.head[36..40].fill(0),
        "not FAT32 (FAT12/16 layout)",
    );
    assert_open_format(
        |disk| disk.head[32..36].copy_from_slice(&10u32.to_le_bytes()),
        "FAT larger than volume",
    );
    // Ненулевой total16 вместо total32.
    assert_open_format(
        |disk| {
            disk.head[19..21].copy_from_slice(&u16::MAX.to_le_bytes());
        },
        "too few clusters for FAT32",
    );
    assert_open_format(
        |disk| disk.head[32..36].copy_from_slice(&610u32.to_le_bytes()),
        "too few clusters for FAT32",
    );
    // Кластеров достаточно, но записи в таблице не помещаются в FAT.
    assert_open_format(
        |disk| {
            disk.head[36..40].copy_from_slice(&512u32.to_le_bytes());
        },
        "FAT too small for the clusters",
    );
    for bad_root in [0u32, 1, BLOCKS, u32::MAX] {
        assert_open_format(
            |disk| disk.head[44..48].copy_from_slice(&bad_root.to_le_bytes()),
            "cluster number out of range",
        );
    }
    // Ошибка чтения нулевого блока и блока раздела MBR — не формат.
    let mut disk = image(1, FAT_BLOCKS as u32, 3);
    disk.unreadable = Some(0);
    assert!(matches!(
        block_on(Volume::open(&disk)),
        Err(Error::Device(()))
    ));
    let mut disk = image(1, FAT_BLOCKS as u32, 3);
    disk.head[0] = 0;
    disk.head[450] = 0x0C;
    disk.head[454..458].copy_from_slice(&1u32.to_le_bytes());
    disk.unreadable = Some(1);
    assert!(matches!(
        block_on(Volume::open(&disk)),
        Err(Error::Device(()))
    ));
}

#[test]
fn directory_entries_skip_specials_and_decode_metadata() {
    let mut disk = image(1, FAT_BLOCKS as u32, 3);
    clear_dir(&mut disk, 2);
    let target = short("FILE.TXT");
    let after_zero = short("AFTER.BIN");
    let modified = (22621u32 << 16) | 25692; // 2024-02-29 12:34:56
    // Свободная, длинная (LFN) и метка тома записи с тем же именем.
    put_entry(&mut disk, 2, 0, &target, 0x20, 3, 5, 0);
    disk.head[dir_offset(2)] = 0xE5;
    put_entry(&mut disk, 2, 1, &target, 0x0F, 3, 5, 0);
    put_entry(&mut disk, 2, 2, &target, 0x08, 3, 5, 0);
    put_entry(&mut disk, 2, 3, &target, 0x20, 3, 5, modified);
    // Нулевая запись заканчивает каталог; запись после неё не видна.
    put_entry(&mut disk, 2, 5, &after_zero, 0x20, 9, 1, 0);
    let volume = block_on(Volume::open(&disk)).unwrap();
    let entry = block_on(volume.lookup(&[target])).unwrap().unwrap();
    assert_eq!(
        entry,
        wsos_fat::Entry {
            first_cluster: 3,
            size: 5,
            is_dir: false,
            modified,
        }
    );
    let t = DateTime::from_fat(entry.modified).unwrap();
    assert_eq!(
        (t.year, t.month, t.day, t.hour, t.minute, t.second),
        (2024, 2, 29, 12, 34, 56)
    );
    assert_eq!(block_on(volume.lookup(&[after_zero])).unwrap(), None);

    // Пустой путь — корень; пустой файл, каталог и ссылка на корень (0).
    let root = block_on(volume.lookup(&[])).unwrap().unwrap();
    assert!(root.is_dir && root.first_cluster == 2 && root.size == 0);
    let empty = short("EMPTY.TXT");
    let dir = short("DIR");
    let rootlink = short("ROOT");
    let badfile = short("BAD.TXT");
    clear_dir(&mut disk, 2);
    put_entry(&mut disk, 2, 0, &empty, 0x20, 0, 0, 0);
    put_entry(&mut disk, 2, 1, &dir, 0x10, 0, 123, 0);
    put_entry(&mut disk, 2, 2, &rootlink, 0x10, 0, 0, 0);
    put_entry(&mut disk, 2, 3, &target, 0x20, 3, 2, 0);
    put_entry(&mut disk, 2, 4, &badfile, 0x20, 0, 1, 0);
    let volume = block_on(Volume::open(&disk)).unwrap();
    let empty_entry = block_on(volume.lookup(&[empty])).unwrap().unwrap();
    let mut reader = volume.reader(&empty_entry);
    let mut buf = [0u8; 8];
    assert_eq!(block_on(volume.read(&mut reader, &mut buf)).unwrap(), 0);
    let dir_entry = block_on(volume.lookup(&[dir])).unwrap().unwrap();
    assert!(dir_entry.is_dir && dir_entry.size == 123);
    let mut reader = volume.reader(&dir_entry);
    assert_eq!(reader.size(), 0);
    assert_eq!(block_on(volume.read(&mut reader, &mut buf)).unwrap(), 0);
    // Каталог с кластером 0 ссылается на корень.
    let via_root = block_on(volume.lookup(&[rootlink, target]))
        .unwrap()
        .unwrap();
    assert_eq!(via_root.first_cluster, 3);
    // Файл не может быть промежуточным каталогом.
    assert_eq!(block_on(volume.lookup(&[target, dir])).unwrap(), None);
    // Непустой файл с нулевым кластером отвергается при поиске.
    assert!(matches!(
        block_on(volume.lookup(&[badfile])),
        Err(Error::Format("cluster number out of range"))
    ));
}

#[test]
fn directory_chains_span_clusters_and_detect_loops() {
    let target = short("TARGET.BIN");
    let missing = short("MISSING.BIN");

    // Цепочка 2 -> 3 со старшими битами в записи FAT: маска 0x0FFFFFFF.
    let mut disk = image(1, FAT_BLOCKS as u32, 3);
    fill_free(&mut disk, 2);
    clear_dir(&mut disk, 3);
    put_entry(&mut disk, 3, 0, &target, 0x20, 3, 1, 0);
    set_fat(&mut disk, 2, 0x1000_0003);
    set_fat(&mut disk, 3, 0x0FFF_FFFF);
    let volume = block_on(Volume::open(&disk)).unwrap();
    let entry = block_on(volume.lookup(&[target])).unwrap().unwrap();
    assert_eq!(entry.first_cluster, 3);

    // Конец цепочки без нулевой записи — файла нет.
    let mut disk = image(1, FAT_BLOCKS as u32, 3);
    fill_free(&mut disk, 2);
    fill_free(&mut disk, 3);
    set_fat(&mut disk, 2, 3);
    set_fat(&mut disk, 3, 0x0FFF_FFFF);
    let volume = block_on(Volume::open(&disk)).unwrap();
    assert_eq!(block_on(volume.lookup(&[missing])).unwrap(), None);

    // Петля каталога ограничена и даёт ошибку формата, а не зависание.
    let mut disk = image(1, FAT_BLOCKS as u32, 3);
    fill_free(&mut disk, 2);
    fill_free(&mut disk, 3);
    set_fat(&mut disk, 2, 3);
    set_fat(&mut disk, 3, 2);
    let volume = block_on(Volume::open(&disk)).unwrap();
    assert!(matches!(
        block_on(volume.lookup(&[missing])),
        Err(Error::Format("directory cluster chain loops"))
    ));

    // Указатель цепочки на недопустимый кластер.
    let mut disk = image(1, FAT_BLOCKS as u32, 3);
    fill_free(&mut disk, 2);
    set_fat(&mut disk, 2, 1);
    let volume = block_on(Volume::open(&disk)).unwrap();
    assert!(matches!(
        block_on(volume.lookup(&[missing])),
        Err(Error::Format("cluster number out of range"))
    ));
}

#[test]
fn file_reading_handles_chains_partial_blocks_and_failures() {
    let expected = |clusters: &[u32], size: usize| {
        let mut out = Vec::with_capacity(size);
        for (i, cluster) in clusters.iter().enumerate() {
            for j in 0..512 {
                if out.len() == size {
                    break;
                }
                out.push(((*cluster as usize * 37 + i * 11 + j) % 251) as u8);
            }
        }
        out
    };

    // Непрерывная цепочка 3 -> 4 -> 5, размер не кратен кластеру.
    let mut disk = file_image(1300, 3);
    set_fat(&mut disk, 3, 4);
    set_fat(&mut disk, 4, 5);
    set_fat(&mut disk, 5, 0x0FFF_FFFF);
    let data = expected(&[3, 4, 5], 1300);
    write_data(&mut disk, 3, &data[..512]);
    write_data(&mut disk, 4, &data[512..1024]);
    write_data(&mut disk, 5, &data[1024..]);
    let volume = block_on(Volume::open(&disk)).unwrap();
    let entry = block_on(volume.lookup(&[short("FILE.TXT")]))
        .unwrap()
        .unwrap();
    assert_eq!(read_all(&volume, &entry, 2048), data);
    // Мелкие порции проходят невыровненный путь части блока.
    assert_eq!(read_all(&volume, &entry, 300), data);
    let mut reader = volume.reader(&entry);
    let mut buf = [0u8; 2048];
    assert_eq!(block_on(volume.read(&mut reader, &mut buf)).unwrap(), 1300);
    assert_eq!(&buf[..1300], &data[..]);
    assert_eq!(block_on(volume.read(&mut reader, &mut buf)).unwrap(), 0);

    // Непрерывные кластеры, порция 1024: сборка останавливается на пределе буфера.
    let mut disk = file_image(2048, 3);
    for (cluster, next) in [(3, 4), (4, 5), (5, 6), (6, 0x0FFF_FFFF)] {
        set_fat(&mut disk, cluster, next);
    }
    let data = expected(&[3, 4, 5, 6], 2048);
    for (i, cluster) in [3u32, 4, 5, 6].into_iter().enumerate() {
        write_data(&mut disk, cluster, &data[i * 512..(i + 1) * 512]);
    }
    let volume = block_on(Volume::open(&disk)).unwrap();
    let entry = block_on(volume.lookup(&[short("FILE.TXT")]))
        .unwrap()
        .unwrap();
    assert_eq!(read_all(&volume, &entry, 1024), data);

    // Разрыв цепочки 3 -> 5 -> 6 -> 7: непрерывная сборка блока прекращается.
    let mut disk = file_image(2048, 3);
    for (cluster, next) in [(3, 5), (5, 6), (6, 7), (7, 0x0FFF_FFFF)] {
        set_fat(&mut disk, cluster, next);
    }
    let data = expected(&[3, 5, 6, 7], 2048);
    for (i, cluster) in [3u32, 5, 6, 7].into_iter().enumerate() {
        write_data(&mut disk, cluster, &data[i * 512..(i + 1) * 512]);
    }
    let volume = block_on(Volume::open(&disk)).unwrap();
    let entry = block_on(volume.lookup(&[short("FILE.TXT")]))
        .unwrap()
        .unwrap();
    assert_eq!(read_all(&volume, &entry, 1200), data);

    // Цепочка короче файла.
    let mut disk = file_image(1024, 3);
    set_fat(&mut disk, 3, 0x0FFF_FFFF);
    let volume = block_on(Volume::open(&disk)).unwrap();
    let entry = block_on(volume.lookup(&[short("FILE.TXT")]))
        .unwrap()
        .unwrap();
    let mut reader = volume.reader(&entry);
    let mut buf = [0u8; 1024];
    assert!(matches!(
        block_on(volume.read(&mut reader, &mut buf)),
        Err(Error::Format("cluster chain shorter than file"))
    ));

    // Следующий кластер цепочки вне тома.
    let mut disk = file_image(1024, 3);
    set_fat(&mut disk, 3, 1);
    let volume = block_on(Volume::open(&disk)).unwrap();
    let entry = block_on(volume.lookup(&[short("FILE.TXT")]))
        .unwrap()
        .unwrap();
    let mut reader = volume.reader(&entry);
    assert!(matches!(
        block_on(volume.read(&mut reader, &mut buf)),
        Err(Error::Format("cluster number out of range"))
    ));

    // Ошибка устройства на первом блоке данных файла.
    let mut disk = file_image(10, 3);
    set_fat(&mut disk, 3, 0x0FFF_FFFF);
    disk.unreadable = Some((DATA_START / BLOCK_SIZE + 1) as u64);
    let volume = block_on(Volume::open(&disk)).unwrap();
    let entry = block_on(volume.lookup(&[short("FILE.TXT")]))
        .unwrap()
        .unwrap();
    let mut reader = volume.reader(&entry);
    let mut small = [0u8; 10];
    assert!(matches!(
        block_on(volume.read(&mut reader, &mut small)),
        Err(Error::Device(()))
    ));

    // Ошибка устройства при чтении FAT во время продолжения цепочки.
    let mut disk = file_image(1024, 3);
    disk.unreadable = Some(RESERVED as u64);
    let volume = block_on(Volume::open(&disk)).unwrap();
    let entry = block_on(volume.lookup(&[short("FILE.TXT")]))
        .unwrap()
        .unwrap();
    let mut reader = volume.reader(&entry);
    let mut big = [0u8; 1024];
    assert!(matches!(
        block_on(volume.read(&mut reader, &mut big)),
        Err(Error::Device(()))
    ));
}

#[test]
fn errors_display_as_text() {
    assert_eq!(Error::<()>::Device(()).to_string(), "device error: ()");
    assert_eq!(
        Error::<()>::Format("broken").to_string(),
        "bad FAT32 volume: broken"
    );
}
