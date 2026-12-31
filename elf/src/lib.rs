//! ELF64 little-endian x86-64: заголовок файла и таблица сегментов.
#![no_std]

extern crate alloc;

#[cfg(feature = "check")]
pub mod check;
pub mod image;
pub mod load;

use alloc::vec::Vec;

pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Format(&'static str),
    Unsupported(&'static str),
}

#[derive(Debug, Eq, PartialEq)]
pub struct Phdr {
    pub kind: u32,
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Header {
    pub kind: u16,
    pub entry: u64,
    pub phoff: usize,
    pub phentsize: usize,
    pub phdrs: Vec<Phdr>,
}

fn bytes<const N: usize>(input: &[u8], offset: usize) -> Result<[u8; N], Error> {
    input
        .get(offset..)
        .and_then(|rest| rest.first_chunk())
        .copied()
        .ok_or(Error::Format("truncated"))
}

/// Байт таблицы заголовков не больше, как в Linux. Сегменты сверяются каждый с
/// каждым: 65 535 заголовков заняли бы ядро процессора на секунды.
pub const MAX_PHDRS: usize = 64 * 1024;

pub fn parse(elf: &[u8]) -> Result<Header, Error> {
    if !elf.starts_with(b"\x7fELF\x02\x01") {
        return Err(Error::Format("not ELF64 little-endian"));
    }
    let kind = u16::from_le_bytes(bytes(elf, 16)?);
    if u16::from_le_bytes(bytes(elf, 18)?) != 62 {
        return Err(Error::Unsupported("not x86-64"));
    }
    if kind != ET_EXEC && kind != ET_DYN {
        return Err(Error::Unsupported("not an executable"));
    }
    let phoff = usize::try_from(u64::from_le_bytes(bytes(elf, 32)?))
        .map_err(|_| Error::Format("program headers outside file"))?;
    let phentsize = usize::from(u16::from_le_bytes(bytes(elf, 54)?));
    let phnum = usize::from(u16::from_le_bytes(bytes(elf, 56)?));
    if phentsize < 56 {
        return Err(Error::Format("program header size"));
    }
    if phnum * phentsize > MAX_PHDRS {
        return Err(Error::Unsupported("program headers longer than 64 KiB"));
    }

    let mut phdrs = Vec::new();
    for n in 0..phnum {
        let offset = n
            .checked_mul(phentsize)
            .and_then(|delta| phoff.checked_add(delta))
            .ok_or(Error::Format("program headers outside file"))?;
        let ph = elf.get(offset..).ok_or(Error::Format("truncated"))?;
        phdrs.push(Phdr {
            kind: u32::from_le_bytes(bytes(ph, 0)?),
            flags: u32::from_le_bytes(bytes(ph, 4)?),
            offset: u64::from_le_bytes(bytes(ph, 8)?),
            vaddr: u64::from_le_bytes(bytes(ph, 16)?),
            filesz: u64::from_le_bytes(bytes(ph, 32)?),
            memsz: u64::from_le_bytes(bytes(ph, 40)?),
        });
    }
    Ok(Header {
        kind,
        entry: u64::from_le_bytes(bytes(elf, 24)?),
        phoff,
        phentsize,
        phdrs,
    })
}
