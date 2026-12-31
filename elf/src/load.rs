//! Проверка и подготовка ELF64 к загрузке в память программы.
//!
//! Ядро (`kernel/src/user/elf.rs`) отображает сегменты и строит стек, а
//! разбор недоверенных байтов файла — диапазоны сегментов, `PT_INTERP`,
//! смещения, таблица `RELA` — живёт здесь. Тот же код собирается на хосте
//! для тестов и фаззера (`check::run`).

use crate::{Error, Header, Phdr};
use alloc::vec::Vec;

pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_PHDR: u32 = 6;
pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PAGE: u64 = 4096;
/// Конец памяти программы: нижняя половина без последней страницы (как
/// `USER_END` в `wsos-vmarea`). Сегменты и точка входа должны оставаться
/// ниже него.
pub const USER_END: u64 = 0x0000_7fff_ffff_f000;

const DT_NULL: u64 = 0;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_RELAENT: u64 = 9;
const R_X86_64_RELATIVE: u32 = 8;
const R_X86_64_IRELATIVE: u32 = 37;

/// Права сегмента или области, как их задают флаги `PT_LOAD`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Permissions {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

impl Permissions {
    fn from_flags(flags: u32) -> Self {
        Self {
            read: true,
            write: flags & PF_W != 0,
            exec: flags & PF_X != 0,
        }
    }
}

/// Сегменты делят страницу: права не должны смешивать запись и исполнение.
pub fn wx_conflict(previous: Permissions, next: Permissions) -> bool {
    (previous.exec && next.write) || (previous.write && next.exec)
}

/// Есть ли сегмент сразу и записываемый, и исполняемый: такой памяти профиль
/// без права на новый код не даёт и загрузчику.
pub fn has_wx(header: &Header) -> bool {
    const WX: u32 = PF_W | PF_X;
    header.phdrs.iter().any(|p| p.kind == PT_LOAD && p.flags & WX == WX)
}

/// Проверенный сегмент `PT_LOAD` с байтами файла для отображения.
#[derive(Debug, PartialEq, Eq)]
pub struct Segment<'a> {
    /// Номер заголовка в [`Header::phdrs`].
    pub index: usize,
    /// Виртуальный адрес сегмента со сдвигом загрузки.
    pub vaddr: u64,
    /// Смещение начала сегмента в файле.
    pub offset: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub permissions: Permissions,
    /// Первая и следующая за последней страницы сегмента.
    pub page_start: u64,
    pub page_end: u64,
    /// Смещение в файле, с которого начинается первая страница сегмента
    /// (включая байты до `vaddr`, если он не выровнен).
    pub file_offset: u64,
    /// Байты файла для отображения: от `file_offset` до `offset + filesz`.
    pub data: &'a [u8],
}

/// План отображения сегментов без таблиц страниц.
#[derive(Debug, PartialEq, Eq)]
pub struct Layout<'a> {
    pub segments: Vec<Segment<'a>>,
    /// Адрес таблицы заголовков программы в памяти (для `AT_PHDR`); 0, если
    /// таблица не найдена ни в одном сегменте и нет `PT_PHDR`.
    pub phdr_addr: u64,
    /// Конец загруженных сегментов, округлённый вверх до страницы (начало
    /// кучи до случайного сдвига).
    pub end: u64,
}

/// Проверяет сегменты `PT_LOAD` и раскладывает их со сдвигом загрузки `bias`.
pub fn segments<'a>(file: &'a [u8], header: &Header, bias: u64) -> Result<Vec<Segment<'a>>, Error> {
    if !bias.is_multiple_of(PAGE) {
        return Err(Error::Format("load bias is not page-aligned"));
    }
    let mut out = Vec::new();
    for (index, p) in header.phdrs.iter().enumerate() {
        if p.kind != PT_LOAD {
            continue;
        }
        let vaddr = p
            .vaddr
            .checked_add(bias)
            .ok_or(Error::Format("segment address overflows"))?;
        // Соответствие смещения и адреса по модулю страницы — требование
        // ELF: иначе первая страница сегмента не может быть отображена из
        // файла.
        if p.offset % PAGE != vaddr % PAGE {
            return Err(Error::Format(
                "segment offset and address are not congruent",
            ));
        }
        // Инвариант ELF: данных файла не больше памяти сегмента.
        if p.filesz > p.memsz {
            return Err(Error::Format("segment file size exceeds its memory size"));
        }
        if p.memsz == 0 {
            return Err(Error::Format("segment outside user memory"));
        }
        let mem_end = vaddr
            .checked_add(p.memsz)
            .ok_or(Error::Format("segment outside user memory"))?;
        let page_end = mem_end
            .checked_next_multiple_of(PAGE)
            .filter(|&end| end <= USER_END)
            .ok_or(Error::Format("segment outside user memory"))?;
        // Соответствие смещения и адреса по модулю страницы гарантирует
        // `offset >= delta`, но проверка вычитания не даёт испорченному
        // заголовку вызвать панику в отладочной сборке.
        let delta = vaddr % PAGE;
        let file_offset = p
            .offset
            .checked_sub(delta)
            .ok_or(Error::Format("segment outside file"))?;
        let file_end = p
            .offset
            .checked_add(p.filesz)
            .ok_or(Error::Format("segment outside file"))?;
        let data = usize::try_from(file_offset)
            .ok()
            .and_then(|start| {
                usize::try_from(file_end)
                    .ok()
                    .and_then(|end| file.get(start..end))
            })
            .ok_or(Error::Format("segment outside file"))?;
        // Общая страница у соседей бывает, общие байты — нет: данные одного
        // легли бы поверх другого.
        let clash = |s: &Segment| vaddr < s.vaddr + s.memsz && s.vaddr < mem_end;
        if out.iter().any(clash) {
            return Err(Error::Format("segments overlap"));
        }
        out.push(Segment {
            index,
            vaddr,
            offset: p.offset,
            filesz: p.filesz,
            memsz: p.memsz,
            permissions: Permissions::from_flags(p.flags),
            page_start: vaddr & !(PAGE - 1),
            page_end,
            file_offset,
            data,
        });
    }
    Ok(out)
}

/// Проверяет сегменты и вычисляет адрес `AT_PHDR` и конец образа.
pub fn layout<'a>(file: &'a [u8], header: &Header, bias: u64) -> Result<Layout<'a>, Error> {
    let segments = segments(file, header, bias)?;
    let mut phdr_addr = 0;
    let mut end = 0;
    for seg in &segments {
        let file_end = seg
            .offset
            .checked_add(seg.filesz)
            .ok_or(Error::Format("segment outside file"))?;
        let phoff = header.phoff as u64;
        if seg.offset <= phoff && phoff < file_end {
            phdr_addr = seg
                .vaddr
                .checked_add(phoff - seg.offset)
                .ok_or(Error::Format("program headers address overflows"))?;
        }
        end = end.max(seg.page_end);
    }
    if let Some(p) = header.phdrs.iter().find(|p| p.kind == PT_PHDR) {
        phdr_addr = p
            .vaddr
            .checked_add(bias)
            .ok_or(Error::Format("PT_PHDR address overflows"))?;
    }
    Ok(Layout {
        segments,
        phdr_addr,
        end,
    })
}

/// Наибольший конец сегментов, округлённый до страницы: размер места для
/// интерпретатора.
pub fn span(header: &Header) -> Result<u64, Error> {
    let mut end = 0u64;
    for p in header.phdrs.iter().filter(|p| p.kind == PT_LOAD) {
        let p_end = p
            .vaddr
            .checked_add(p.memsz)
            .ok_or(Error::Format("segment near end of address space"))?;
        end = end.max(p_end);
    }
    end.checked_next_multiple_of(PAGE)
        .ok_or(Error::Format("segment near end of address space"))
}

/// Адрес входа со сдвигом загрузки, если он остаётся ниже `limit`.
pub fn entry(entry: u64, bias: u64, limit: u64) -> Result<u64, Error> {
    entry
        .checked_add(bias)
        .filter(|&address| address < limit)
        .ok_or(Error::Format("entry point outside user memory"))
}

/// Путь интерпретатора из `PT_INTERP`, если он есть.
pub fn interp<'a>(file: &'a [u8], header: &Header) -> Result<Option<&'a str>, Error> {
    let Some(p) = header.phdrs.iter().find(|p| p.kind == PT_INTERP) else {
        return Ok(None);
    };
    let end = p
        .offset
        .checked_add(p.filesz)
        .ok_or(Error::Format("PT_INTERP"))?;
    let raw = usize::try_from(p.offset)
        .ok()
        .and_then(|start| {
            usize::try_from(end)
                .ok()
                .and_then(|end| file.get(start..end))
        })
        .ok_or(Error::Format("PT_INTERP"))?;
    let raw = raw.split(|&b| b == 0).next().unwrap_or(raw);
    let path = core::str::from_utf8(raw).map_err(|_| Error::Format("PT_INTERP is not UTF-8"))?;
    Ok(Some(path))
}

/// Относительное перемещение `R_X86_64_RELATIVE` с уже готовым значением.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Relocation {
    pub target: u64,
    pub value: u64,
}

/// Проверенная таблица `DT_RELA`; итератор пропускает `R_X86_64_IRELATIVE`
/// и отвечает ошибкой на остальные типы.
#[derive(Debug)]
pub struct Relocations<'a> {
    table: &'a [u8],
    bias: u64,
}

/// Находит таблицу перемещений в `PT_LOAD` и проверяет её заголовки.
pub fn relocations<'a>(
    file: &'a [u8],
    header: &Header,
    dynamic: &Phdr,
    bias: u64,
) -> Result<Relocations<'a>, Error> {
    if dynamic.kind != PT_DYNAMIC {
        return Err(Error::Format("not a dynamic section"));
    }
    let start = usize::try_from(dynamic.offset)
        .map_err(|_| Error::Format("dynamic section outside file"))?;
    let end = dynamic
        .offset
        .checked_add(dynamic.filesz)
        .ok_or(Error::Format("dynamic section outside file"))?;
    let end = usize::try_from(end).map_err(|_| Error::Format("dynamic section outside file"))?;
    let bytes = file
        .get(start..end)
        .ok_or(Error::Format("dynamic section outside file"))?;
    let (mut rela, mut relasz, mut relaent, mut terminated) = (None, 0u64, None, false);
    for entry in bytes.as_chunks::<16>().0 {
        let tag = u64::from_le_bytes(entry[0..8].try_into().unwrap());
        let value = u64::from_le_bytes(entry[8..16].try_into().unwrap());
        if tag == DT_NULL {
            terminated = true;
            break;
        }
        match tag {
            DT_RELA => rela = Some(value),
            DT_RELASZ => relasz = value,
            DT_RELAENT => relaent = Some(value),
            _ => {}
        }
    }
    if !terminated {
        return Err(Error::Format("dynamic section without DT_NULL"));
    }
    if let Some(entry) = relaent
        && entry != 24
    {
        return Err(Error::Unsupported("relocation entry size"));
    }
    if relasz == 0 {
        return Ok(Relocations { table: &[], bias });
    }
    // Таблица — часть файла: длиннее файла она быть не может. Без этого
    // предела `DT_RELASZ` до 2^64 крутил бы цикл по всей отображённой памяти
    // без уступки исполнителю (аудит 9 декабря 2026, А5).
    if relasz > file.len() as u64 {
        return Err(Error::Format("DT_RELASZ is larger than the file"));
    }
    if !relasz.is_multiple_of(24) {
        return Err(Error::Format("DT_RELASZ is not a multiple of 24"));
    }
    let rela = rela.ok_or(Error::Format("DT_RELASZ without DT_RELA"))?;
    let range = loaded_file_range(header, file.len(), rela, relasz)
        .ok_or(Error::Format("relocation table outside loaded file data"))?;
    Ok(Relocations {
        table: &file[range],
        bias,
    })
}

/// Диапазон файла, соответствующий `[vaddr, vaddr + len)` внутри данных
/// одного `PT_LOAD`.
fn loaded_file_range(
    header: &Header,
    file_len: usize,
    vaddr: u64,
    len: u64,
) -> Option<core::ops::Range<usize>> {
    let end_vaddr = vaddr.checked_add(len)?;
    for p in header.phdrs.iter().filter(|p| p.kind == PT_LOAD) {
        let Some(segment_end) = p.vaddr.checked_add(p.filesz) else {
            continue;
        };
        if !(p.vaddr <= vaddr && end_vaddr <= segment_end) {
            continue;
        }
        let Some(start) = p.offset.checked_add(vaddr - p.vaddr) else {
            continue;
        };
        let Some(end) = start.checked_add(len) else {
            continue;
        };
        let (Ok(start), Ok(end)) = (usize::try_from(start), usize::try_from(end)) else {
            continue;
        };
        if end <= file_len {
            return Some(start..end);
        }
    }
    None
}

impl Iterator for Relocations<'_> {
    type Item = Result<Relocation, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let (entry, rest) = self.table.split_first_chunk::<24>()?;
            self.table = rest;
            let r_offset = u64::from_le_bytes(entry[0..8].try_into().unwrap());
            let r_info = u64::from_le_bytes(entry[8..16].try_into().unwrap());
            let addend = u64::from_le_bytes(entry[16..24].try_into().unwrap());
            match r_info as u32 {
                R_X86_64_IRELATIVE => continue,
                R_X86_64_RELATIVE => {
                    let Some(target) = r_offset.checked_add(self.bias) else {
                        return Some(Err(Error::Format("relocation target overflows")));
                    };
                    return Some(Ok(Relocation {
                        target,
                        value: self.bias.wrapping_add(addend),
                    }));
                }
                _ => {
                    return Some(Err(Error::Unsupported("relocation other than RELATIVE")));
                }
            }
        }
    }
}
