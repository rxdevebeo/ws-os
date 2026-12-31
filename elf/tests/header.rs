use wsos_elf::{ET_DYN, ET_EXEC, Error, Phdr, parse};

fn fixture(kind: u16) -> [u8; 192] {
    let mut bytes = [0; 192];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[16..18].copy_from_slice(&kind.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    bytes[24..32].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
    bytes[54..56].copy_from_slice(&64u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&2u16.to_le_bytes());
    for (at, flags, address) in [(64, 5u32, 0x0040_0000u64), (128, 6, 0x0040_1000)] {
        bytes[at..at + 4].copy_from_slice(&1u32.to_le_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&flags.to_le_bytes());
        bytes[at + 8..at + 16].copy_from_slice(&((at + 4096) as u64).to_le_bytes());
        bytes[at + 16..at + 24].copy_from_slice(&address.to_le_bytes());
        bytes[at + 32..at + 40].copy_from_slice(&32u64.to_le_bytes());
        bytes[at + 40..at + 48].copy_from_slice(&64u64.to_le_bytes());
    }
    bytes
}

#[test]
fn executable_and_pie_tables_respect_entry_stride() {
    for kind in [ET_EXEC, ET_DYN] {
        let header = parse(&fixture(kind)).unwrap();
        assert_eq!(
            (header.kind, header.entry, header.phoff, header.phentsize),
            (kind, 0x0040_0000, 64, 64)
        );
        assert_eq!(header.phdrs.len(), 2);
        assert_eq!(
            header.phdrs[0],
            Phdr {
                kind: 1,
                flags: 5,
                offset: 4160,
                vaddr: 0x0040_0000,
                filesz: 32,
                memsz: 64
            }
        );
        assert_eq!(
            header.phdrs[1],
            Phdr {
                kind: 1,
                flags: 6,
                offset: 4224,
                vaddr: 0x0040_1000,
                filesz: 32,
                memsz: 64
            }
        );
    }
}

#[test]
fn diagnoses_unsupported_and_incomplete_headers() {
    assert_eq!(
        parse(b"not an ELF file"),
        Err(Error::Format("not ELF64 little-endian"))
    );
    let valid = fixture(ET_EXEC);
    assert_eq!(parse(&valid[..32]), Err(Error::Format("truncated")));
    assert_eq!(parse(&valid[..128]), Err(Error::Format("truncated")));
    let mut other_machine = valid;
    other_machine[18..20].copy_from_slice(&183u16.to_le_bytes());
    assert_eq!(parse(&other_machine), Err(Error::Unsupported("not x86-64")));
    assert_eq!(
        parse(&fixture(1)),
        Err(Error::Unsupported("not an executable"))
    );
    // Таблица в 64 КиБ разбирается, длиннее — отказ, даже если она вся в файле.
    let mut long = valid.to_vec();
    long.resize(1 << 20, 0);
    for (count, fits) in [(1024u16, true), (1025, false), (u16::MAX, false)] {
        long[56..58].copy_from_slice(&count.to_le_bytes());
        assert_eq!(parse(&long).is_ok(), fits, "{count}");
    }
}
