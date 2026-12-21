//! Read the primary GPT to resolve a PARTUUID to an aligned namespace range.

use super::{Disk, Op, PAGE, Result};
use alloc::{boxed::Box, vec};

const HEADER_MIN: usize = 92;
const ENTRY_MIN: usize = 128;
const MAX_ARRAY_BYTES: usize = 512 * 1024;
const EFI_SYSTEM: [u8; 16] = [
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
];

#[derive(Clone)]
pub(super) struct Range {
    pub start: u64,
    pub blocks: u64,
}

pub(super) fn parse_guid(value: &str) -> Option<[u8; 16]> {
    let value = value.as_bytes();
    if value.len() != 36 || [8, 13, 18, 23].iter().any(|&i| value[i] != b'-') {
        return None;
    }
    let hex = |b| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    let mut guid = [0; 16];
    let mut digits = value
        .iter()
        .copied()
        .enumerate()
        .filter_map(|(i, b)| (!matches!(i, 8 | 13 | 18 | 23)).then_some(b));
    for byte in &mut guid {
        *byte = (hex(digits.next()?)? << 4) | hex(digits.next()?)?;
    }
    guid[..4].reverse();
    guid[4..6].reverse();
    guid[6..8].reverse();
    (guid != [0; 16]).then_some(guid)
}

pub(super) fn find(disk: &Disk, guid: [u8; 16]) -> Result<Range> {
    let sector = PAGE / disk.namespace.lbas_per_block as usize;
    let mut block = Box::new([0; PAGE]);
    let read = |block_no, out: &mut [u8; PAGE]| {
        disk.sync(Op::Read, block_no, None, Some(out))
            .map_err(|_| "cannot read GPT")
    };
    read((sector / PAGE) as u64, &mut block)?;
    let offset = sector % PAGE;
    let header = &mut block[offset..offset + sector];
    // Запасной заголовок — в последнем секторе, но после увеличения диска у
    // провайдера он остаётся на прежнем месте: разделы при этом целы.
    let backup = field64(header, 32);
    if &header[..8] != b"EFI PART"
        || field32(header, 8) != 0x10000
        || field64(header, 24) != 1
        || backup >= disk.namespace.sectors
    {
        return Err("invalid primary GPT header");
    }
    let header_len = field32(header, 12) as usize;
    let expected_crc = field32(header, 16);
    header[16..20].fill(0);
    if !(HEADER_MIN..=sector).contains(&header_len) || crc32(&header[..header_len]) != expected_crc
    {
        return Err("invalid GPT header checksum");
    }
    let first = field64(header, 40);
    let last = field64(header, 48);
    let array_lba = field64(header, 72);
    let count = field32(header, 80) as usize;
    let entry_size = field32(header, 84) as usize;
    let array_crc = field32(header, 88);
    let array_len = count
        .checked_mul(entry_size)
        .filter(|&len| len != 0 && len <= MAX_ARRAY_BYTES)
        .ok_or("invalid GPT entry array size")?;
    if !entry_size.is_power_of_two()
        || entry_size < ENTRY_MIN
        || array_lba < 2
        || array_lba
            .checked_add(array_len.div_ceil(sector) as u64)
            .is_none_or(|end| end > first)
        || first > last
        || last >= backup
    {
        return Err("invalid GPT geometry");
    }

    let mut entries = vec![0; array_len];
    let lbas = u64::from(disk.namespace.lbas_per_block);
    let mut position = (array_lba % lbas) as usize * sector;
    let mut block_no = array_lba / lbas;
    let mut rest = entries.as_mut_slice();
    while !rest.is_empty() {
        read(block_no, &mut block)?;
        let len = rest.len().min(PAGE - position);
        rest[..len].copy_from_slice(&block[position..position + len]);
        rest = &mut rest[len..];
        position = 0;
        block_no += 1;
    }
    if crc32(&entries) != array_crc {
        return Err("invalid GPT entry array checksum");
    }
    let used = || {
        entries
            .chunks_exact(entry_size)
            .filter(|entry| entry[..16] != [0; 16])
    };
    let mut matches = used().filter(|entry| entry[16..32] == guid);
    let found = matches.next().ok_or("configured GPT partition not found")?;
    let start = field64(found, 32);
    let end = field64(found, 40);
    if matches.next().is_some()
        || found[..16] == EFI_SYSTEM
        || start < first
        || end > last
        || start > end
        || !start.is_multiple_of(lbas)
        || !(end + 1).is_multiple_of(lbas)
        || (end + 1) / lbas > disk.blocks()
    {
        return Err("invalid, protected or unaligned GPT partition");
    }
    for other in used().filter(|entry| !core::ptr::eq(*entry, found)) {
        let other_start = field64(other, 32);
        let other_end = field64(other, 40);
        if other_start > other_end || (start <= other_end && other_start <= end) {
            return Err("overlapping or invalid GPT entries");
        }
    }
    Ok(Range {
        start: start / lbas,
        blocks: (end - start + 1) / lbas,
    })
}

fn field32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn field64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}
