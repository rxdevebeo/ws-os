//! Образ позиционно-независимой программы в памяти: ядро выпуска, которое
//! запускает ядро образа (`kernel/src/chain.rs`). Сегменты раскладываются в
//! один непрерывный буфер, относительные перемещения применяются сразу, права
//! считаются по страницам.

use crate::{ET_DYN, Error, Header, bytes, parse};
use alloc::vec::Vec;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_TLS: u32 = 7;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PAGE: u64 = 4096;
const R_X86_64_RELATIVE: u64 = 8;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_RELAENT: u64 = 9;
/// Образа больше быть не может: ядро с запасом на порядок.
const MAX_SPAN: u64 = 64 << 20;

/// Права страницы образа. Страниц «запись и исполнение» не бывает: это
/// ошибка разбора.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Ни один сегмент страницу не занимает.
    None,
    Read,
    Write,
    Execute,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Image {
    /// Точка входа от начала образа.
    pub entry: u64,
    /// Права страниц образа по порядку.
    pub pages: Vec<Access>,
}

fn load_segments(header: &Header) -> impl Iterator<Item = &crate::Phdr> {
    header.phdrs.iter().filter(|p| p.kind == PT_LOAD && p.memsz > 0)
}

fn pages(start: u64, size: u64) -> Result<core::ops::Range<usize>, Error> {
    let end = start
        .checked_add(size)
        .filter(|&e| e <= MAX_SPAN)
        .ok_or(Error::Format("segment outside the image"))?;
    Ok((start / PAGE) as usize..end.div_ceil(PAGE) as usize)
}

/// Разбор образа `file`: размер, вход, права страниц.
pub fn image(file: &[u8]) -> Result<Image, Error> {
    let header = parse(file)?;
    if header.kind != ET_DYN {
        return Err(Error::Unsupported("not position-independent"));
    }
    if header.phdrs.iter().any(|p| matches!(p.kind, PT_INTERP | PT_TLS)) {
        return Err(Error::Unsupported("needs an interpreter or TLS"));
    }
    let mut out: Vec<Access> = Vec::new();
    for p in load_segments(&header) {
        if p.filesz > p.memsz {
            return Err(Error::Format("segment file size"));
        }
        let access = match (p.flags & PF_W != 0, p.flags & PF_X != 0) {
            (true, true) => return Err(Error::Unsupported("writable code")),
            (true, false) => Access::Write,
            (false, true) => Access::Execute,
            (false, false) => Access::Read,
        };
        let range = pages(p.vaddr, p.memsz)?;
        if out.len() < range.end {
            out.resize(range.end, Access::None);
        }
        for page in &mut out[range] {
            *page = match *page {
                Access::None => access,
                same if same == access => same,
                _ => return Err(Error::Unsupported("segments share a page")),
            };
        }
    }
    // Данные, которые после перемещений не меняются.
    for p in header.phdrs.iter().filter(|p| p.kind == PT_GNU_RELRO) {
        let end = p
            .vaddr
            .checked_add(p.memsz)
            .ok_or(Error::Format("RELRO outside the image"))?;
        for page in p.vaddr.div_ceil(PAGE)..end / PAGE {
            match out.get_mut(page as usize) {
                Some(a @ Access::Write) => *a = Access::Read,
                _ => return Err(Error::Format("RELRO outside the data")),
            }
        }
    }
    if out.get((header.entry / PAGE) as usize) != Some(&Access::Execute) {
        return Err(Error::Format("entry point outside the code"));
    }
    Ok(Image {
        entry: header.entry,
        pages: out,
    })
}

/// Раскладывает `file` в `memory` (обнулённую, длиной в страницы [`Image`])
/// для адреса `base`.
pub fn place(file: &[u8], memory: &mut [u8], base: u64) -> Result<(), Error> {
    let header = parse(file)?;
    for p in load_segments(&header) {
        let from = usize::try_from(p.offset)
            .ok()
            .and_then(|o| file.get(o..)?.get(..usize::try_from(p.filesz).ok()?))
            .ok_or(Error::Format("segment outside file"))?;
        let at = usize::try_from(p.vaddr).map_err(|_| Error::Format("segment outside the image"))?;
        memory
            .get_mut(at..)
            .and_then(|m| m.get_mut(..from.len()))
            .ok_or(Error::Format("segment outside the image"))?
            .copy_from_slice(from);
    }
    let Some(dynamic) = header.phdrs.iter().find(|p| p.kind == PT_DYNAMIC) else {
        return Ok(());
    };
    let (mut rela, mut size, mut entry) = (0u64, 0u64, 24u64);
    for n in 0..dynamic.filesz / 16 {
        let at = dynamic
            .offset
            .checked_add(n * 16)
            .and_then(|o| usize::try_from(o).ok())
            .ok_or(Error::Format("dynamic section"))?;
        let value = u64::from_le_bytes(bytes(file, at.saturating_add(8))?);
        match u64::from_le_bytes(bytes(file, at)?) {
            0 => break,
            DT_RELA => rela = value,
            DT_RELASZ => size = value,
            DT_RELAENT => entry = value,
            _ => {}
        }
    }
    if entry != 24 || size > MAX_SPAN || size % 24 != 0 {
        return Err(Error::Format("relocation table"));
    }
    for n in 0..size / 24 {
        let at = rela
            .checked_add(n * 24)
            .and_then(|a| usize::try_from(a).ok())
            .ok_or(Error::Format("relocation table"))?;
        let word = |i: usize| bytes(memory, at.saturating_add(i * 8)).map(u64::from_le_bytes);
        let (target, info, addend) = (word(0)?, word(1)?, word(2)?);
        if info != R_X86_64_RELATIVE {
            return Err(Error::Unsupported("relocation type"));
        }
        usize::try_from(target)
            .ok()
            .and_then(|t| memory.get_mut(t..)?.first_chunk_mut())
            .map(|slot: &mut [u8; 8]| *slot = base.wrapping_add(addend).to_le_bytes())
            .ok_or(Error::Format("relocation outside the image"))?;
    }
    Ok(())
}

/// Раздел, по которому узнаётся ядро WS-OS, способное запускаться из выпуска:
/// [`CHAIN_MAGIC`], версия соглашения (u64), два поля передачи и эпоха
/// безопасности (u64).
pub const CHAIN_SECTION: &str = ".wsos-chain";
pub const CHAIN_MAGIC: [u8; 8] = *b"WSOSCHN\0";

/// Версия соглашения и эпоха безопасности ядра `file`, полностью проверенного:
/// так же его разложит ядро образа. У ядра без эпохи она 0.
pub fn chain_marker(file: &[u8]) -> Result<(u64, u32), Error> {
    let plan = image(file)?;
    let mut memory = alloc::vec![0u8; plan.pages.len() * PAGE as usize];
    place(file, &mut memory, 0)?;
    let (at, len) = section(file, CHAIN_SECTION).ok_or(Error::Unsupported("not a WS-OS kernel that can start from a release"))?;
    let at = usize::try_from(at).map_err(|_| Error::Format("section address"))?;
    if bytes(&memory, at)? != CHAIN_MAGIC {
        return Err(Error::Format("kernel marker"));
    }
    let word = |offset: usize| bytes(&memory, at.saturating_add(offset)).map(u64::from_le_bytes);
    let epoch = if len < 40 { 0 } else { word(32)? };
    let epoch = u32::try_from(epoch).map_err(|_| Error::Format("kernel marker"))?;
    Ok((word(8)?, epoch))
}

/// Раздел ядра с режимом сборки (u64, 0 — рабочая): тестовое ядро не отличить
/// иначе от рабочего. У ядер, собранных раньше, раздела нет.
pub const BUILD_SECTION: &str = ".wsos-build";
/// Биты режима: ядро для тестов; в ядре лежит закрытый ключ хоста SSH; ядро
/// запечатывает ключ хранилища и под драйверы UEFI (PCR 2).
pub const BUILD_TEST: u64 = 1;
pub const BUILD_HOST_KEY: u64 = 2;
pub const BUILD_DRIVERS: u64 = 4;

/// Собрано ли ядро `file` для тестов.
pub fn is_test_build(file: &[u8]) -> bool {
    build_mode(file) & BUILD_TEST != 0
}

/// Лежит ли в ядре `file` закрытый ключ хоста: выпуск раздал бы его всем, кто
/// получил файл.
pub fn holds_host_key(file: &[u8]) -> bool {
    build_mode(file) & BUILD_HOST_KEY != 0
}

/// Открывает ли ядро `file` ключ, запечатанный под драйверы UEFI.
pub fn seals_drivers(file: &[u8]) -> bool {
    build_mode(file) & BUILD_DRIVERS != 0
}

fn build_mode(file: &[u8]) -> u64 {
    let read = || {
        let plan = image(file).ok()?;
        let mut memory = alloc::vec![0u8; plan.pages.len() * PAGE as usize];
        place(file, &mut memory, 0).ok()?;
        let (at, _) = section(file, BUILD_SECTION)?;
        bytes(&memory, usize::try_from(at).ok()?).ok().map(u64::from_le_bytes)
    };
    read().unwrap_or(0)
}

/// Адрес и длина раздела `name` от начала образа. Разделы остаются и после
/// `strip`.
pub fn section(file: &[u8], name: &str) -> Option<(u64, u64)> {
    parse(file).ok()?;
    let word = |at: usize| bytes(file, at).ok().map(u64::from_le_bytes);
    let half = |at: usize| bytes(file, at).ok().map(u16::from_le_bytes);
    let table = usize::try_from(word(40)?).ok()?;
    let (entry, count, names) = (half(58)?, half(60)?, half(62)?);
    if entry < 64 {
        return None;
    }
    let header = |n: u16| table.checked_add(usize::from(n) * usize::from(entry));
    let strings = usize::try_from(word(header(names)?.checked_add(24)?)?).ok()?;
    (0..count).find_map(|n| {
        let h = header(n)?;
        let at = u32::from_le_bytes(bytes(file, h).ok()?) as usize;
        let text = file.get(strings.checked_add(at)?..)?;
        let end = text.iter().position(|&b| b == 0)?;
        (&text[..end] == name.as_bytes())
            .then(|| Some((word(h.checked_add(16)?)?, word(h.checked_add(32)?)?)))?
    })
}
