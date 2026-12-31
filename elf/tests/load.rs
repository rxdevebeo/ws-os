//! Проверка сегментов, заголовков и перемещений загрузчика ELF на хосте:
//! испорченные смещения, размеры, `PT_INTERP`, `AT_PHDR`, `DT_RELA` и W^X.

use wsos_elf::load::{self, Permissions, Relocation};
use wsos_elf::{ET_DYN, Error, Header, Phdr, parse};

const PHENT: usize = 56;
const LOAD: u32 = 1;
const DYNAMIC: u32 = 2;
const INTERP: u32 = 3;
const PHDR: u32 = 6;
const READ_EXEC: u32 = 5;
const READ_WRITE: u32 = 6;
const PIE_BASE: u64 = 0x5555_5555_4000;
const HIGH_PAGE: u64 = !(load::PAGE - 1);

#[derive(Clone, Copy)]
struct Seg {
    kind: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
}

fn put16(file: &mut [u8], at: usize, value: u16) {
    file[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(file: &mut [u8], at: usize, value: u32) {
    file[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put64(file: &mut [u8], at: usize, value: u64) {
    file[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn build_at(
    kind: u16,
    entry: u64,
    phoff: usize,
    segments: &[Seg],
    writes: &[(usize, &[u8])],
    len: usize,
) -> Vec<u8> {
    let len = len.max(phoff + segments.len() * PHENT).max(64);
    let mut file = vec![0u8; len];
    for (at, bytes) in writes {
        file[*at..*at + bytes.len()].copy_from_slice(bytes);
    }
    file[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    put16(&mut file, 16, kind);
    put16(&mut file, 18, 62);
    put32(&mut file, 20, 1);
    put64(&mut file, 24, entry);
    put64(&mut file, 32, phoff as u64);
    put16(&mut file, 52, 64);
    put16(&mut file, 54, PHENT as u16);
    put16(&mut file, 56, segments.len() as u16);
    for (i, seg) in segments.iter().enumerate() {
        let at = phoff + i * PHENT;
        put32(&mut file, at, seg.kind);
        put32(&mut file, at + 4, seg.flags);
        put64(&mut file, at + 8, seg.offset);
        put64(&mut file, at + 16, seg.vaddr);
        put64(&mut file, at + 32, seg.filesz);
        put64(&mut file, at + 40, seg.memsz);
        put64(&mut file, at + 48, load::PAGE);
    }
    file
}

fn build(
    kind: u16,
    entry: u64,
    segments: &[Seg],
    writes: &[(usize, &[u8])],
    len: usize,
) -> Vec<u8> {
    build_at(kind, entry, 64, segments, writes, len)
}

fn load_seg(flags: u32, offset: u64, vaddr: u64, filesz: u64, memsz: u64) -> Seg {
    Seg {
        kind: LOAD,
        flags,
        offset,
        vaddr,
        filesz,
        memsz,
    }
}

fn dynamic(entries: &[(u64, u64)]) -> Vec<u8> {
    entries
        .iter()
        .flat_map(|&(tag, value)| [tag.to_le_bytes(), value.to_le_bytes()].concat())
        .collect()
}

fn rela(entries: &[(u64, u64, u64)]) -> Vec<u8> {
    entries
        .iter()
        .flat_map(|&(offset, info, addend)| {
            [
                offset.to_le_bytes(),
                info.to_le_bytes(),
                addend.to_le_bytes(),
            ]
            .concat()
        })
        .collect()
}

fn base_segments() -> Vec<Seg> {
    vec![
        load_seg(READ_EXEC, 0, 0, 0x200, 0x200),
        load_seg(READ_WRITE, 0x1000, 0x2000, 0x400, 0x600),
        Seg {
            kind: DYNAMIC,
            flags: READ_WRITE,
            offset: 0x1000,
            vaddr: 0x2000,
            filesz: 0x40,
            memsz: 0x40,
        },
    ]
}

fn sample() -> Vec<u8> {
    let dyn_bytes = dynamic(&[(7, 0x2100), (8, 72), (9, 24), (0, 0)]);
    let rel_bytes = rela(&[
        (0x2200, 8, 0x1234),
        (0x2210, 37, 0),
        (0x2220, (5u64 << 32) | 8, 0x5678),
    ]);
    build(
        ET_DYN,
        0x10,
        &base_segments(),
        &[(0x1000, &dyn_bytes), (0x1100, &rel_bytes)],
        0x2000,
    )
}

fn parse_header(file: &[u8]) -> Header {
    parse(file).unwrap()
}

#[test]
fn layout_places_segments_and_program_headers() {
    let file = sample();
    let header = parse_header(&file);
    let plan = load::layout(&file, &header, 0).unwrap();
    assert_eq!(plan.phdr_addr, 0x40);
    assert_eq!(plan.end, 0x3000);
    assert_eq!(plan.segments.len(), 2);
    let first = &plan.segments[0];
    assert_eq!(first.index, 0);
    assert_eq!(first.vaddr, 0);
    assert_eq!(first.offset, 0);
    assert_eq!(first.filesz, 0x200);
    assert_eq!(first.memsz, 0x200);
    assert_eq!(
        first.permissions,
        Permissions {
            read: true,
            write: false,
            exec: true,
        }
    );
    assert_eq!((first.page_start, first.page_end), (0, 0x1000));
    assert_eq!(first.file_offset, 0);
    assert_eq!(first.data, &file[..0x200]);

    let second = &plan.segments[1];
    assert_eq!(second.index, 1);
    assert_eq!(second.vaddr, 0x2000);
    assert_eq!(
        second.permissions,
        Permissions {
            read: true,
            write: true,
            exec: false,
        }
    );
    assert_eq!((second.page_start, second.page_end), (0x2000, 0x3000));
    assert_eq!(second.file_offset, 0x1000);
    assert_eq!(second.data, &file[0x1000..0x1400]);

    let pie = load::layout(&file, &header, PIE_BASE).unwrap();
    assert_eq!(pie.phdr_addr, PIE_BASE + 0x40);
    assert_eq!(pie.end, PIE_BASE + 0x3000);
    assert_eq!(pie.segments[0].vaddr, PIE_BASE);
    assert_eq!(pie.segments[1].vaddr, PIE_BASE + 0x2000);
    assert_eq!(pie.segments[1].page_start, PIE_BASE + 0x2000);
}

#[test]
fn layout_keeps_first_page_bytes_and_bss() {
    let data = vec![0xaa; 0x110];
    let segments = [load_seg(READ_EXEC, 0x1010, 0x2010, 0x100, 0x200)];
    let file = build(ET_DYN, 0x2010, &segments, &[(0x1000, &data)], 0x2000);
    let plan = load::layout(&file, &parse_header(&file), 0).unwrap();
    let seg = &plan.segments[0];
    assert_eq!(seg.file_offset, 0x1000);
    assert_eq!((seg.page_start, seg.page_end), (0x2000, 0x3000));
    assert_eq!(seg.data, &data[..]);
    assert_eq!(plan.phdr_addr, 0);

    let bss = [load_seg(READ_WRITE, 0x1010, 0x2010, 0, 0x100)];
    let file = build(ET_DYN, 0x2010, &bss, &[], 0x2000);
    let plan = load::layout(&file, &parse_header(&file), 0).unwrap();
    let seg = &plan.segments[0];
    assert_eq!(seg.data.len(), 0x10);
    assert_eq!(seg.data, &file[0x1000..0x1010]);
    assert_eq!(seg.filesz, 0);
    assert_eq!(seg.memsz, 0x100);
}

fn segment_error(seg: Seg, len: usize) -> Error {
    let file = build(ET_DYN, 0, &[seg], &[], len);
    load::segments(&file, &parse_header(&file), 0).unwrap_err()
}

#[test]
fn segments_reject_malformed_loads() {
    assert_eq!(
        segment_error(load_seg(READ_EXEC, 0x1000, 0x2001, 0x100, 0x100), 0x2000),
        Error::Format("segment offset and address are not congruent")
    );
    assert_eq!(
        segment_error(load_seg(READ_EXEC, 0x1000, 0x2000, 0x300, 0x200), 0x2000),
        Error::Format("segment file size exceeds its memory size")
    );
    assert_eq!(
        segment_error(load_seg(READ_EXEC, 0x1000, 0x2000, 0, 0), 0x2000),
        Error::Format("segment outside user memory")
    );
    assert_eq!(
        segment_error(load_seg(READ_EXEC, 0, HIGH_PAGE, 0, 1), 0x2000),
        Error::Format("segment outside user memory")
    );
    assert_eq!(
        segment_error(
            load_seg(
                READ_EXEC,
                0x1000,
                load::USER_END - load::PAGE,
                0,
                load::PAGE + 1
            ),
            0x2000
        ),
        Error::Format("segment outside user memory")
    );
    assert_eq!(
        segment_error(load_seg(READ_EXEC, u64::MAX, 0xfff, 1, 1), 0x2000),
        Error::Format("segment outside file")
    );
    assert_eq!(
        segment_error(load_seg(READ_EXEC, 0x3000, 0x3000, 0x2000, 0x2000), 0x4000),
        Error::Format("segment outside file")
    );

    // Одна страница на двоих — можно, одни и те же байты — нет.
    for (vaddr, clash) in [(0x1100, false), (0x10ff, true), (0x1010, true), (0x0fff, true)] {
        let list = [
            load_seg(READ_WRITE, 0x1000, 0x1000, 0x100, 0x100),
            load_seg(READ_WRITE, vaddr, vaddr, 0x10, 0x10),
        ];
        let file = build(ET_DYN, 0, &list, &[], 0x2000);
        let got = load::segments(&file, &parse_header(&file), 0);
        assert_eq!(got.err(), clash.then_some(Error::Format("segments overlap")), "{vaddr:#x}");
    }

    let file = build(
        ET_DYN,
        0,
        &[load_seg(READ_EXEC, 0x1000, 0x1000, 0, 0x100)],
        &[],
        0x2000,
    );
    let header = parse_header(&file);
    assert_eq!(
        load::segments(&file, &header, 1).unwrap_err(),
        Error::Format("load bias is not page-aligned")
    );
    let high_bias = HIGH_PAGE;
    assert_eq!(
        load::segments(&file, &header, high_bias).unwrap_err(),
        Error::Format("segment address overflows")
    );
}

#[test]
fn layout_finds_phdr_in_second_segment_and_pt_phdr() {
    let segments = [load_seg(READ_WRITE, 0x1000, 0x2000, 0x100, 0x100)];
    let file = build_at(ET_DYN, 0x2000, 0x1080, &segments, &[], 0x2000);
    let plan = load::layout(&file, &parse_header(&file), 0).unwrap();
    assert_eq!(plan.phdr_addr, 0x2080);

    let mut segments = base_segments();
    segments.push(Seg {
        kind: PHDR,
        flags: 4,
        offset: 0,
        vaddr: 0x3000,
        filesz: 0,
        memsz: 0,
    });
    let file = build(ET_DYN, 0x10, &segments, &[], 0x2000);
    let header = parse_header(&file);
    let plan = load::layout(&file, &header, PIE_BASE).unwrap();
    assert_eq!(plan.phdr_addr, PIE_BASE + 0x3000);

    segments.last_mut().unwrap().vaddr = u64::MAX;
    let file = build(ET_DYN, 0x10, &segments, &[], 0x2000);
    assert_eq!(
        load::layout(&file, &parse_header(&file), 0x1000).unwrap_err(),
        Error::Format("PT_PHDR address overflows")
    );
}

#[test]
fn span_entry_and_wx_are_checked() {
    let file = sample();
    let header = parse_header(&file);
    assert_eq!(load::span(&header), Ok(0x3000));
    assert_eq!(load::entry(0x1010, 0, load::USER_END), Ok(0x1010));
    assert_eq!(
        load::entry(0x1010, PIE_BASE, load::USER_END),
        Ok(PIE_BASE + 0x1010)
    );
    assert_eq!(
        load::entry(load::USER_END - 1, 0, load::USER_END),
        Ok(load::USER_END - 1)
    );
    assert_eq!(
        load::entry(load::USER_END, 0, load::USER_END),
        Err(Error::Format("entry point outside user memory"))
    );
    assert_eq!(
        load::entry(u64::MAX, 1, load::USER_END),
        Err(Error::Format("entry point outside user memory"))
    );

    let overflow = build(
        ET_DYN,
        0,
        &[load_seg(READ_EXEC, 0, u64::MAX, 1, 1)],
        &[],
        0x1000,
    );
    assert_eq!(
        load::span(&parse_header(&overflow)),
        Err(Error::Format("segment near end of address space"))
    );
    let rounding = build(
        ET_DYN,
        0,
        &[load_seg(READ_EXEC, 0, HIGH_PAGE, 0, 0xfff)],
        &[],
        0x1000,
    );
    assert_eq!(
        load::span(&parse_header(&rounding)),
        Err(Error::Format("segment near end of address space"))
    );
    let no_loads = build(
        ET_DYN,
        0,
        &[Seg {
            kind: DYNAMIC,
            flags: READ_WRITE,
            offset: 0x100,
            vaddr: 0x100,
            filesz: 0,
            memsz: 0,
        }],
        &[],
        0x200,
    );
    assert_eq!(load::span(&parse_header(&no_loads)), Ok(0));

    let rw = Permissions {
        read: true,
        write: true,
        exec: false,
    };
    let rx = Permissions {
        read: true,
        write: false,
        exec: true,
    };
    let rwx = Permissions {
        read: true,
        write: true,
        exec: true,
    };
    assert!(load::wx_conflict(rx, rw));
    assert!(load::wx_conflict(rw, rx));
    assert!(load::wx_conflict(rwx, rwx));
    assert!(!load::wx_conflict(rx, rx));
    assert!(!load::wx_conflict(rw, rw));
    assert!(!load::wx_conflict(
        Permissions {
            read: true,
            write: false,
            exec: false,
        },
        rwx
    ));
}

fn interp_file(offset: u64, filesz: u64, bytes: &[u8]) -> (Vec<u8>, Header) {
    let segments = [Seg {
        kind: INTERP,
        flags: 4,
        offset,
        vaddr: offset,
        filesz,
        memsz: filesz,
    }];
    let file = build(ET_DYN, 0, &segments, &[(0x100, bytes)], 0x200);
    let header = parse_header(&file);
    (file, header)
}

#[test]
fn interp_reads_path_and_rejects_bad_ranges() {
    let file = sample();
    let header = parse_header(&file);
    assert_eq!(load::interp(&file, &header), Ok(None));

    let (file, header) = interp_file(0x100, 0x20, b"/lib/ld.so\0junk");
    assert_eq!(load::interp(&file, &header), Ok(Some("/lib/ld.so")));

    let (file, header) = interp_file(0x100, 4, b"/ld\0");
    assert_eq!(load::interp(&file, &header), Ok(Some("/ld")));

    let (file, header) = interp_file(0x100, 3, b"/ld");
    assert_eq!(load::interp(&file, &header), Ok(Some("/ld")));

    let (file, header) = interp_file(0x100, 2, b"\xff\0");
    assert_eq!(
        load::interp(&file, &header).unwrap_err(),
        Error::Format("PT_INTERP is not UTF-8")
    );

    let (file, header) = interp_file(0x200, 1, b"x");
    assert_eq!(
        load::interp(&file, &header).unwrap_err(),
        Error::Format("PT_INTERP")
    );

    let (file, header) = interp_file(u64::MAX, 2, b"");
    assert_eq!(
        load::interp(&file, &header).unwrap_err(),
        Error::Format("PT_INTERP")
    );

    let (file, header) = interp_file(0x100, 0, b"");
    assert_eq!(load::interp(&file, &header), Ok(Some("")));
}

fn relocation_file(tags: &[(u64, u64)], entries: &[(u64, u64, u64)]) -> (Vec<u8>, Header) {
    let mut tags = tags.to_vec();
    tags.push((0, 0));
    let dyn_bytes = dynamic(&tags);
    let rel_bytes = rela(entries);
    let size = dyn_bytes.len() as u64;
    let segments = [
        load_seg(READ_EXEC, 0, 0, 0x200, 0x200),
        load_seg(READ_WRITE, 0x1000, 0x2000, 0x400, 0x600),
        Seg {
            kind: DYNAMIC,
            flags: READ_WRITE,
            offset: 0x1000,
            vaddr: 0x2000,
            filesz: size,
            memsz: size,
        },
    ];
    let file = build(
        ET_DYN,
        0x10,
        &segments,
        &[(0x1000, &dyn_bytes), (0x1100, &rel_bytes)],
        0x2000,
    );
    let header = parse_header(&file);
    (file, header)
}

fn collected(file: &[u8], header: &Header, bias: u64) -> Result<Vec<Relocation>, Error> {
    let dynamic = header.phdrs.iter().find(|p| p.kind == DYNAMIC).unwrap();
    load::relocations(file, header, dynamic, bias)?.collect()
}

#[test]
fn relocations_apply_relative_and_skip_irelative() {
    let (file, header) = relocation_file(
        &[(7, 0x2100), (8, 72), (9, 24)],
        &[
            (0x2200, 8, 0x1234),
            (0x2210, 37, 0),
            (0x2220, (5u64 << 32) | 8, 0x5678),
        ],
    );
    assert_eq!(
        collected(&file, &header, PIE_BASE).unwrap(),
        vec![
            Relocation {
                target: PIE_BASE + 0x2200,
                value: PIE_BASE + 0x1234,
            },
            Relocation {
                target: PIE_BASE + 0x2220,
                value: PIE_BASE + 0x5678,
            },
        ]
    );
    let (file, header) = relocation_file(&[(7, 0x2100), (8, 24)], &[(0x2200, 8, u64::MAX)]);
    assert_eq!(
        collected(&file, &header, PIE_BASE).unwrap(),
        vec![Relocation {
            target: PIE_BASE + 0x2200,
            value: PIE_BASE.wrapping_add(u64::MAX),
        }]
    );
    let (file, header) = relocation_file(&[(7, 0x2100), (8, 24)], &[(u64::MAX, 8, 0)]);
    assert_eq!(
        collected(&file, &header, PIE_BASE).unwrap_err(),
        Error::Format("relocation target overflows")
    );
    let (file, header) = relocation_file(&[(7, 0x2100), (8, 24)], &[(0x2200, 1, 0)]);
    assert_eq!(
        collected(&file, &header, PIE_BASE).unwrap_err(),
        Error::Unsupported("relocation other than RELATIVE")
    );
    let (file, header) = relocation_file(&[(8, 0)], &[]);
    assert_eq!(collected(&file, &header, 0).unwrap(), vec![]);
}

#[test]
fn relocations_reject_malformed_tables() {
    let (file, header) = relocation_file(&[(7, 0x2100), (8, u64::MAX)], &[]);
    assert_eq!(
        collected(&file, &header, 0).unwrap_err(),
        Error::Format("DT_RELASZ is larger than the file")
    );
    let (file, header) = relocation_file(&[(7, 0x2100), (8, 25)], &[]);
    assert_eq!(
        collected(&file, &header, 0).unwrap_err(),
        Error::Format("DT_RELASZ is not a multiple of 24")
    );
    let (file, header) = relocation_file(&[(8, 24)], &[]);
    assert_eq!(
        collected(&file, &header, 0).unwrap_err(),
        Error::Format("DT_RELASZ without DT_RELA")
    );
    let (file, header) = relocation_file(&[(7, 0x2100), (8, 24), (9, 16)], &[]);
    assert_eq!(
        collected(&file, &header, 0).unwrap_err(),
        Error::Unsupported("relocation entry size")
    );
    let (file, header) = relocation_file(&[(7, 0x2500), (8, 24)], &[(0x2200, 8, 0)]);
    assert_eq!(
        collected(&file, &header, 0).unwrap_err(),
        Error::Format("relocation table outside loaded file data")
    );
    let (file, header) = relocation_file(&[(7, 0x9000), (8, 24)], &[(0x2200, 8, 0)]);
    assert_eq!(
        collected(&file, &header, 0).unwrap_err(),
        Error::Format("relocation table outside loaded file data")
    );

    let dyn_bytes = dynamic(&[(7, 0x2100), (8, 24)]);
    let size = dyn_bytes.len() as u64;
    let segments = [
        load_seg(READ_EXEC, 0, 0, 0x200, 0x200),
        Seg {
            kind: DYNAMIC,
            flags: READ_WRITE,
            offset: 0x1000,
            vaddr: 0x2000,
            filesz: size,
            memsz: size,
        },
    ];
    let file = build(ET_DYN, 0x10, &segments, &[(0x1000, &dyn_bytes)], 0x2000);
    let header = parse_header(&file);
    assert_eq!(
        collected(&file, &header, 0).unwrap_err(),
        Error::Format("dynamic section without DT_NULL")
    );
    let load_phdr = &header.phdrs[0];
    assert_eq!(
        load::relocations(&file, &header, load_phdr, 0).unwrap_err(),
        Error::Format("not a dynamic section")
    );
    let outside = Phdr {
        kind: DYNAMIC,
        flags: 0,
        offset: 0x2000,
        vaddr: 0,
        filesz: 16,
        memsz: 0,
    };
    assert_eq!(
        load::relocations(&file, &header, &outside, 0).unwrap_err(),
        Error::Format("dynamic section outside file")
    );
    let overflow = Phdr {
        kind: DYNAMIC,
        flags: 0,
        offset: u64::MAX,
        vaddr: 0,
        filesz: 2,
        memsz: 0,
    };
    assert_eq!(
        load::relocations(&file, &header, &overflow, 0).unwrap_err(),
        Error::Format("dynamic section outside file")
    );
}

#[test]
fn a_segment_writable_and_executable_is_seen() {
    let seen = |kind, flags| {
        let mut segments = base_segments();
        segments.push(Seg {
            kind,
            flags,
            offset: 0,
            vaddr: 0x10_0000,
            filesz: 0,
            memsz: load::PAGE,
        });
        load::has_wx(&parse(&build(ET_DYN, 0x10, &segments, &[], 0x2000)).unwrap())
    };
    assert!(!seen(LOAD, READ_WRITE));
    assert!(!seen(LOAD, READ_EXEC));
    assert!(seen(LOAD, READ_WRITE | READ_EXEC));
    // Только загружаемый: `PT_GNU_STACK` с теми же правами памяти не даёт.
    assert!(!seen(0x6474_e551, READ_WRITE | READ_EXEC));
}

#[test]
fn check_model_survives_truncated_and_mutated_files() {
    let mut segments = base_segments();
    let path = b"/lib/ld-musl-x86_64.so.1\0";
    segments.push(Seg {
        kind: INTERP,
        flags: 4,
        offset: 0x180,
        vaddr: 0x180,
        filesz: path.len() as u64,
        memsz: path.len() as u64,
    });
    segments.push(Seg {
        kind: PHDR,
        flags: 4,
        offset: 0x40,
        vaddr: 0x40,
        filesz: 0,
        memsz: 0,
    });
    let dyn_bytes = dynamic(&[(7, 0x2100), (8, 72), (9, 24), (0, 0)]);
    let rel_bytes = rela(&[(0x2200, 8, 0x1234), (0x2210, 37, 0), (0x2220, 8, 0x5678)]);
    let file = build(
        ET_DYN,
        0x10,
        &segments,
        &[(0x180, path), (0x1000, &dyn_bytes), (0x1100, &rel_bytes)],
        0x2000,
    );
    wsos_elf::check::run(&file);
    for cut in [
        0,
        1,
        7,
        16,
        32,
        63,
        64,
        100,
        0x180,
        0x1000,
        0x1100,
        file.len() - 1,
    ] {
        wsos_elf::check::run(&file[..cut]);
    }
    for at in [
        0, 16, 18, 24, 32, 54, 56, 64, 72, 88, 0x1000, 0x1100, 0x1180,
    ] {
        for value in [0u8, 1, 0x7f, 0xff] {
            let mut mutated = file.clone();
            mutated[at] = value;
            wsos_elf::check::run(&mutated);
        }
    }
}
