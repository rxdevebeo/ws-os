//! Образ ядра выпуска: раскладка сегментов, перемещения, права, порча.

use wsos_elf::image::{Access, image, place, section};

const CODE: u64 = 0x1000;
const DATA: u64 = 0x2000;

struct Seg(u32, u32, u64, u64, u64); // тип, права, адрес, в файле, в памяти

fn put(file: &mut [u8], at: usize, bytes: &[u8]) {
    file[at..at + bytes.len()].copy_from_slice(bytes);
}

/// Файл, где смещение сегмента равно его адресу: данные с таблицей
/// перемещений на 0x2100, `.dynamic` на 0x2200, раздел `.mark` на 0x2300.
fn sample(segments: &[Seg]) -> Vec<u8> {
    let mut f = vec![0u8; 0x4000];
    put(&mut f, 0, b"\x7fELF\x02\x01\x01");
    put(&mut f, 16, &3u16.to_le_bytes());
    put(&mut f, 18, &62u16.to_le_bytes());
    put(&mut f, 24, &(CODE + 0x10).to_le_bytes());
    put(&mut f, 32, &64u64.to_le_bytes());
    put(&mut f, 40, &0x3000u64.to_le_bytes());
    put(&mut f, 54, &56u16.to_le_bytes());
    put(&mut f, 56, &(segments.len() as u16).to_le_bytes());
    put(&mut f, 58, &64u16.to_le_bytes());
    put(&mut f, 60, &3u16.to_le_bytes());
    put(&mut f, 62, &2u16.to_le_bytes());
    for (i, s) in segments.iter().enumerate() {
        let at = 64 + i * 56;
        put(&mut f, at, &s.0.to_le_bytes());
        put(&mut f, at + 4, &s.1.to_le_bytes());
        for (k, v) in [s.2, s.2, s.2, s.3, s.4].into_iter().enumerate() {
            put(&mut f, at + 8 + k * 8, &v.to_le_bytes());
        }
    }
    put(&mut f, CODE as usize, &[0x90; 0x100]);
    for (i, v) in [DATA + 8, 8, 0x1010].into_iter().enumerate() {
        put(&mut f, 0x2100 + i * 8, &v.to_le_bytes());
    }
    for (i, v) in [7, 0x2100, 8, 24, 9, 24, 0, 0u64].into_iter().enumerate() {
        put(&mut f, 0x2200 + i * 8, &v.to_le_bytes());
    }
    // Разделы: пустой, .mark, таблица имён.
    put(&mut f, 0x3040, &1u32.to_le_bytes());
    put(&mut f, 0x3050, &0x2300u64.to_le_bytes());
    put(&mut f, 0x3060, &32u64.to_le_bytes());
    put(&mut f, 0x3080 + 24, &0x3100u64.to_le_bytes());
    put(&mut f, 0x3100, b"\0.mark\0");
    f
}

fn good() -> Vec<u8> {
    sample(&[
        Seg(1, 4, 0, 0x200, 0x200),
        Seg(1, 5, CODE, 0x100, 0x100),
        Seg(1, 6, DATA, 0x400, 0x2800),
        Seg(2, 6, 0x2200, 64, 64),
        Seg(0x6474_e552, 4, DATA, 0x400, 0x1000),
    ])
}

#[test]
fn layout_relocations_and_access() {
    let f = good();
    let i = image(&f).unwrap();
    assert_eq!(i.entry, CODE + 0x10);
    assert_eq!(
        i.pages,
        [Access::Read, Access::Execute, Access::Read, Access::Write, Access::Write]
    );
    let mut memory = vec![0u8; i.pages.len() * 4096];
    place(&f, &mut memory, 0xffff_8000_0000_0000).unwrap();
    assert_eq!(memory[CODE as usize], 0x90);
    let slot = DATA as usize + 8;
    assert_eq!(memory[slot..slot + 8], 0xffff_8000_0000_1010u64.to_le_bytes());
    assert!(memory[0x2400..].iter().all(|&b| b == 0));
    assert_eq!(section(&f, ".mark"), Some((0x2300, 32)));
    assert_eq!(section(&f, ".none"), None);
    assert!(place(&f, &mut vec![0; 0x2000], 0).is_err());
}

#[test]
fn refused_images() {
    let refuse = |segments: &[Seg]| image(&sample(segments)).unwrap_err();
    let code = || Seg(1, 5, CODE, 0x100, 0x100);
    refuse(&[]);
    refuse(&[Seg(1, 7, CODE, 0x100, 0x100)]);
    refuse(&[code(), Seg(1, 6, CODE + 0x200, 8, 8)]);
    refuse(&[code(), Seg(7, 4, 0, 8, 8)]);
    refuse(&[code(), Seg(1, 6, u64::MAX - 4, 8, 8)]);
    refuse(&[code(), Seg(1, 6, 1 << 40, 8, 8)]);
    refuse(&[code(), Seg(1, 6, DATA, 0x400, 0x100)]);
    refuse(&[code(), Seg(0x6474_e552, 4, 0x9000, 0, 0x1000)]);
    // Вход в данных.
    refuse(&[Seg(1, 6, CODE, 0x100, 0x100)]);
}

/// Любая порча — ошибка или образ, но не паника и не выход за буфер.
#[test]
fn damaged_files_do_not_panic() {
    let f = good();
    let mut seed = 1u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..200_000 {
        let mut d = f.clone();
        for _ in 0..1 + next() % 4 {
            let at = match next() % 4 {
                0 => next() % 64,
                1 => 64 + next() % 300,
                2 => 0x2100 + next() % 0x180,
                _ => 0x3000 + next() % 0x110,
            };
            d[at as usize] = next() as u8;
        }
        let _ = section(&d, ".mark");
        if let Ok(i) = image(&d)
            && i.pages.len() < 64
        {
            let _ = place(&d, &mut vec![0; i.pages.len() * 4096], next());
        }
    }
}

#[test]
fn a_test_kernel_says_so() {
    use wsos_elf::image::{BUILD_SECTION, holds_host_key, is_test_build, seals_drivers};
    let kernel = |mode: u64| {
        let mut f = good();
        put(&mut f, 0x3060, &8u64.to_le_bytes());
        put(&mut f, 0x3100, format!("\0{BUILD_SECTION}\0").as_bytes());
        put(&mut f, 0x2300, &mode.to_le_bytes());
        f
    };
    assert!(is_test_build(&kernel(1)));
    assert!(!is_test_build(&kernel(0)));
    assert!(!is_test_build(&good()), "a kernel before the mark");
    let both = |mode| (is_test_build(&kernel(mode)), holds_host_key(&kernel(mode)));
    assert_eq!([both(0), both(1), both(2), both(3)], [(false, false), (true, false), (false, true), (true, true)]);
    assert_eq!([0, 3, 4, 7].map(|mode| seals_drivers(&kernel(mode))), [false, false, true, true]);
    assert!(!seals_drivers(&good()), "a kernel before the mark");
}

/// Выпуск принимает только ядро WS-OS: по этой отметке его отличают от любого
/// другого файла ELF и узнают эпоху безопасности.
#[test]
fn chain_marker_names_a_kernel() {
    use wsos_elf::image::{CHAIN_MAGIC, CHAIN_SECTION, chain_marker};
    let kernel = |len: u64, epoch: u64| {
        let mut f = good();
        put(&mut f, 0x3060, &len.to_le_bytes());
        put(&mut f, 0x3100, format!("\0{CHAIN_SECTION}\0").as_bytes());
        put(&mut f, 0x2300, &CHAIN_MAGIC);
        put(&mut f, 0x2308, &3u64.to_le_bytes());
        put(&mut f, 0x2320, &epoch.to_le_bytes());
        f
    };
    assert_eq!(chain_marker(&kernel(40, 7)), Ok((3, 7)));
    assert_eq!(chain_marker(&kernel(32, 7)), Ok((3, 0)), "a kernel before epochs");
    assert!(chain_marker(&kernel(40, 1 << 32)).is_err());
    assert!(chain_marker(&good()).is_err(), "no marker");
    assert!(chain_marker(b"#!/bin/sh").is_err());
    let mut f = kernel(40, 7);
    put(&mut f, 0x2300, b"X");
    assert!(chain_marker(&f).is_err(), "another marker");
    let mut f = kernel(40, 7);
    put(&mut f, 0x3050, &u64::MAX.to_le_bytes());
    assert!(chain_marker(&f).is_err(), "outside the image");
}
