//! Загрузка ELF64 для Linux x86-64 и начальный стек по System V.
//!
//! Статические `ET_EXEC`, static-pie (`ET_DYN` без интерпретатора, база
//! 0x5555_5555_4000, как у Linux; относительные перемещения применяет ядро) и
//! динамические программы (PT_INTERP): интерпретатор (`ld-musl`, `ld-linux`)
//! берётся из rootfs, загружается ниже `MMAP_TOP` и сам перемещает себя и
//! загружает библиотеки.

use super::files::Data;
use super::uaddr::Pages;
use super::vm::{AddressSpace, Prot, VmError};
use crate::memory::PAGE_SIZE;
use alloc::vec::Vec;
use wsos_elf::load::{self, Permissions};
use wsos_elf::{ET_DYN, Header, Phdr, parse};

const _: () = assert!(load::USER_END == super::vm::USER_END);

/// База загрузки PIE (как у Linux для ET_DYN) — до случайного сдвига.
const PIE_BASE: u64 = 0x5555_5555_4000;
/// Вершина и размер стека главного потока (страницы — по обращению). Bun
/// просит 12,2 МиБ (PT_GNU_STACK), поэтому 16 МиБ.
pub const STACK_TOP: u64 = 0x7fff_ffff_f000;
const STACK_SIZE: u64 = 16 * 1024 * 1024;

/// ASLR (находка 13), бит случайности в страницах — как у Linux x86-64 по
/// умолчанию: база PIE и верх `mmap` — 28 бит (до 1 ТиБ), вершина стека —
/// 22 бита (до 16 ГиБ) и ещё сдвиг внутри страницы, начало кучи (`brk`) —
/// 13 бит (до 32 МиБ). Адреса кода, библиотек, стека и кучи у каждого
/// процесса свои: адрес, узнанный из утечки в одном процессе, не годится для
/// следующего, а перезапуск после падения не даёт перебирать с той же
/// раскладкой. Исполняемый файл без PIE (ET_EXEC) остаётся по своему адресу.
const PIE_RANDOM_BITS: u32 = 28;
const MMAP_RANDOM_BITS: u32 = 28;
const STACK_RANDOM_BITS: u32 = 22;
const BRK_RANDOM_BITS: u32 = 13;

// Ключи вектора auxv.
const AT_NULL: u64 = 0;
const AT_PHDR: u64 = 3;
const AT_PHENT: u64 = 4;
const AT_PHNUM: u64 = 5;
const AT_PAGESZ: u64 = 6;
const AT_BASE: u64 = 7;
const AT_ENTRY: u64 = 9;
const AT_UID: u64 = 11;
const AT_EUID: u64 = 12;
const AT_GID: u64 = 13;
const AT_EGID: u64 = 14;
const AT_SECURE: u64 = 23;
const AT_RANDOM: u64 = 25;
const AT_EXECFN: u64 = 31;
const AT_SYSINFO_EHDR: u64 = 33;

#[derive(Debug)]
pub enum ElfError {
    Format(&'static str),
    Unsupported(&'static str),
    Vm(VmError),
}

impl From<VmError> for ElfError {
    fn from(e: VmError) -> Self {
        Self::Vm(e)
    }
}

impl From<wsos_elf::Error> for ElfError {
    fn from(e: wsos_elf::Error) -> Self {
        match e {
            wsos_elf::Error::Format(message) => Self::Format(message),
            wsos_elf::Error::Unsupported(message) => Self::Unsupported(message),
        }
    }
}

impl core::fmt::Display for ElfError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Format(m) => write!(f, "bad ELF: {m}"),
            Self::Unsupported(m) => write!(f, "unsupported ELF: {m}"),
            Self::Vm(e) => write!(f, "memory: {e:?}"),
        }
    }
}

/// Загруженная программа: точка входа и начальный указатель стека.
pub struct Loaded {
    pub entry: u64,
    pub stack_pointer: u64,
    /// Конец загруженных сегментов: начало кучи (`brk`).
    pub brk: u64,
}

/// Права сегмента в виде, ожидаемом `wsos-vmarea`.
fn permissions(prot: Prot) -> Permissions {
    Permissions {
        read: prot.read,
        write: prot.write,
        exec: prot.exec,
    }
}

/// Отображает сегменты PT_LOAD со сдвигом `bias`. Сегменты — отображения
/// файла: страница копируется из данных при первом обращении (программа в
/// 100 МБ не копируется целиком при запуске). Срез данных кончается на
/// `filesz`, поэтому `.bss` за ним — нули. Возвращает адрес заголовков
/// программы в памяти (для AT_PHDR) и конец сегментов (начало кучи).
fn map_segments(
    space: &mut AddressSpace,
    elf: &'static [u8],
    path: &str,
    h: &Header,
    bias: u64,
) -> Result<(u64, u64), ElfError> {
    let plan = load::layout(elf, h, bias)?;
    for seg in &plan.segments {
        let va = seg.vaddr;
        let prot = Prot {
            read: seg.permissions.read,
            write: seg.permissions.write,
            exec: seg.permissions.exec,
        };
        let bad = ElfError::Format("segment outside user memory");
        let pages = Pages::between(seg.page_start, seg.page_end).ok_or(bad)?;
        let data = seg.data;
        let delta = (va - seg.page_start) as usize;
        if space.is_free(pages) {
            let backing = super::vm::Backing::Data(Data::Static(data), true);
            space.add_vma_file(pages, prot, Some((backing, 0)))?;
            space.note_image(pages.start(), pages.end(), seg.file_offset, path);
        } else {
            // Сегмент делит страницу с предыдущим: эта страница остаётся у
            // предыдущего (с его правами), данные дописываются в неё. Не
            // если права смешали бы запись и исполнение (W^X): код в
            // записываемой странице или данные — в исполняемой (проход 3, M2).
            if let Some(prev) = space.vma_at(pages.start())
                && load::wx_conflict(permissions(prev.prot), seg.permissions)
            {
                return Err(ElfError::Format(
                    "a writable and an executable segment share a page",
                ));
            }
            // Общей бывает только эта страница; остаток — такое же
            // отображение файла по обращению, как у прочих сегментов: сразу
            // выделенный и обнулённый `memsz` в сотни мегабайт держал бы
            // CPU 0 (аудит 2026-12-21, К3-4).
            let shared = data.len().min(PAGE_SIZE as usize);
            if let Some(rest) = pages.sub(pages.start() + PAGE_SIZE, pages.end()) {
                if !space.is_free(rest) {
                    return Err(ElfError::Format("segments overlap by more than a page"));
                }
                let backing = super::vm::Backing::Data(Data::Static(data), true);
                space.add_vma_file(rest, prot, Some((backing, PAGE_SIZE)))?;
                space.note_image(rest.start(), rest.end(), seg.file_offset + PAGE_SIZE, path);
            }
            space.write_init(va, &data[delta.min(shared)..shared])?;
            log!(
                "user",
                "ELF segment at {va:#x} shares a page with the previous one"
            );
        }
    }
    Ok((plan.phdr_addr, plan.end))
}

/// Загружает `elf` в `space` и строит стек с `argv`, `envp` и auxv. Программа
/// с интерпретатором (PT_INTERP, например `/lib/ld-musl-x86_64.so.1`): он
/// берётся из rootfs и загружается ниже `MMAP_TOP`; управление получает он, а
/// программу ему описывают AT_PHDR, AT_ENTRY и AT_BASE. `exec` — профиль даёт
/// исполняемую память.
pub fn load(
    space: &mut AddressSpace,
    elf: &'static [u8],
    path: &str,
    argv: &[&str],
    envp: &[&str],
    generation: u32,
    exec: bool,
) -> Result<Loaded, ElfError> {
    let allowed = |h: &Header| {
        if exec || !load::has_wx(h) {
            return Ok(());
        }
        Err(ElfError::Unsupported(
            "a segment is both writable and executable, and the profile gives no executable memory",
        ))
    };
    let h = parse(elf)?;
    allowed(&h)?;
    let interp = load::interp(elf, &h)?;
    // Один вызов генератора на запуск. Первые 16 байт идут только в AT_RANDOM,
    // у каждого сдвига свой 32-битный фрагмент. Для ET_EXEC пятый не нужен.
    let mut entropy = [0u8; 36];
    let used = if h.kind == ET_DYN { 36 } else { 32 };
    crate::rng::fill(&mut entropy[..used])
        .map_err(|()| ElfError::Unsupported("no entropy for ASLR"))?;
    let (random, layout) = entropy.split_at(16);
    let offsets = layout.as_chunks::<4>().0;
    let pages = |slot: usize, bits: u32| {
        let word = u32::from_le_bytes(offsets[slot]);
        u64::from(word & ((1u32 << bits) - 1)) * PAGE_SIZE
    };
    let bias = if h.kind == ET_DYN {
        PIE_BASE + pages(4, PIE_RANDOM_BITS)
    } else {
        0
    };
    space.set_mmap_top(super::vm::MMAP_TOP - pages(0, MMAP_RANDOM_BITS));
    let (phdr_addr, brk) = map_segments(space, elf, path, &h, bias)?;
    let brk = brk + pages(1, BRK_RANDOM_BITS);
    let main_entry = load::entry(h.entry, bias, load::USER_END)?;
    let (entry, interp_base) = match interp {
        None => {
            // static-pie без интерпретатора: перемещения применяет ядро.
            if bias != 0
                && let Some(d) = h.phdrs.iter().find(|p| p.kind == load::PT_DYNAMIC)
            {
                relocate(space, elf, &h, d, bias)?;
            }
            (main_entry, 0)
        }
        Some(path) => {
            let (_, node) = crate::fs::lookup(generation, "/", path, true)
                .map_err(|_| ElfError::Unsupported("interpreter not found"))?;
            let crate::fs::Kind::File(ld) = node.kind else {
                return Err(ElfError::Unsupported("interpreter is not a file"));
            };
            let lh = parse(ld)?;
            allowed(&lh)?;
            if lh.kind != ET_DYN {
                return Err(ElfError::Unsupported("interpreter is not ET_DYN"));
            }
            let span =
                load::span(&lh).map_err(|_| ElfError::Format("interpreter segments overflow"))?;
            let base = space
                .find_free(span)
                .ok_or(ElfError::Vm(VmError::NoSpace))?
                .start();
            map_segments(space, ld, path, &lh, base)?;
            log!("user", "interpreter {path} at {base:#x}");
            (load::entry(lh.entry, base, load::USER_END)?, base)
        }
    };
    let phentsize = h.phentsize;
    let phnum = h.phdrs.len();
    let entry_for_aux = main_entry;

    // Стек: область STACK_SIZE (страницы по обращению); сверху строки и
    // AT_RANDOM, ниже — выровненные указатели.
    let stack_top = STACK_TOP - pages(2, STACK_RANDOM_BITS);
    let stack =
        Pages::new(stack_top - STACK_SIZE, STACK_SIZE).ok_or(ElfError::Vm(VmError::NoSpace))?;
    space.add_vma(stack, Prot::RW)?;
    // Сдвиг внутри страницы (кратный 16), как у Linux.
    let mut sp = stack_top - ((pages(3, 12) / PAGE_SIZE) & !15);
    let mut push = |space: &mut AddressSpace, bytes: &[u8]| -> Result<u64, ElfError> {
        sp -= bytes.len() as u64;
        space.write_init(sp, bytes)?;
        Ok(sp)
    };
    // argc, два списка с завершающими нулями и пары ключ/значение auxv.
    const AUX_COUNT: usize = 15;
    let mut bytes = Vec::with_capacity((3 + argv.len() + envp.len() + 2 * AUX_COUNT) * 8);
    let mut word = |value: u64| bytes.extend_from_slice(&value.to_le_bytes());
    word(argv.len() as u64);
    // Порядок строк — как у Linux: путь для AT_EXECFN, ниже — окружение, ниже —
    // `argv`; `argv` и окружение идут подряд по возрастанию. На это
    // полагаются все, кто меняет заголовок процесса: libuv
    // (`process.title`), `setproctitle`, PHP, Ruby и PostgreSQL пишут от
    // `argv[0]` до конца последней строки.
    push(space, &[0])?;
    let execfn = push(space, argv.first().unwrap_or(&"").as_bytes())?;
    let size = |list: &[&str]| list.iter().map(|s| s.len() + 1).sum::<usize>();
    let block = alloc::vec![0u8; size(argv) + size(envp)];
    let mut at = push(space, &block)?;
    for list in [argv, envp] {
        for s in list {
            space.write_init(at, s.as_bytes())?;
            word(at);
            at += s.len() as u64 + 1;
        }
        word(0);
    }
    let random_ptr = push(space, random)?;

    // vDSO (часы без системного вызова); не вышло — программа зовёт ядро.
    let vdso = match super::vdso::map(space) {
        Ok(a) => a,
        Err(e) => {
            log!("user", "vdso is not mapped: {e:?}");
            0
        }
    };
    let auxv: [(u64, u64); AUX_COUNT] = [
        (AT_PHDR, phdr_addr),
        (AT_PHENT, phentsize as u64),
        (AT_PHNUM, phnum as u64),
        (AT_PAGESZ, PAGE_SIZE),
        (AT_BASE, interp_base),
        (AT_ENTRY, entry_for_aux),
        (AT_UID, 0),
        (AT_EUID, 0),
        (AT_GID, 0),
        (AT_EGID, 0),
        (AT_SECURE, 0),
        (AT_RANDOM, random_ptr),
        (AT_EXECFN, execfn),
        if vdso != 0 {
            (AT_SYSINFO_EHDR, vdso)
        } else {
            (AT_NULL, 0)
        },
        (AT_NULL, 0),
    ];
    for (k, v) in auxv {
        word(k);
        word(v);
    }
    let start = (sp - bytes.len() as u64) & !15;
    space.write_init(start, &bytes)?;
    Ok(Loaded {
        entry,
        stack_pointer: start,
        brk,
    })
}

/// Применяет R_X86_64_RELATIVE из DT_RELA (static-pie без самоперемещения).
/// R_X86_64_IRELATIVE (функции с выбором реализации по процессору, glibc)
/// ядро не исполняет: их применяет сама программа при старте — static-pie
/// glibc перемещает себя (`_dl_relocate_static_pie`); RELATIVE при этом
/// пишутся повторно тем же значением.
fn relocate(
    space: &mut AddressSpace,
    elf: &[u8],
    h: &Header,
    dynamic: &Phdr,
    bias: u64,
) -> Result<(), ElfError> {
    for relocation in load::relocations(elf, h, dynamic, bias)? {
        let relocation = relocation?;
        space.write_init(relocation.target, &relocation.value.to_le_bytes())?;
    }
    Ok(())
}
