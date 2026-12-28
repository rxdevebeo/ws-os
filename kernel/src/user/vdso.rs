//! vDSO: часы без входа в ядро (этап 11а).
//!
//! Bun на каждый короткий запрос спрашивает время 4–5 раз
//! (`clock_gettime`) — две трети всех его системных вызовов. Здесь эти
//! вызовы выполняются в самой программе: ядро отображает каждому процессу
//! две общие страницы только на чтение — параметры часов (`vvar`) и
//! крошечную разделяемую библиотеку `linux-vdso.so.1`, адрес которой
//! программа получает в auxv (`AT_SYSINFO_EHDR`). glibc, musl и рантайм Go
//! находят в ней `__vdso_clock_gettime`, `__vdso_gettimeofday` и
//! `__vdso_time` и зовут их вместо `syscall`.
//!
//! Время считается той же формулой, что и в ядре (`time::uptime_us`,
//! `clock::now_unix_us`): такты TSC от точки отсчёта, умноженные на
//! микросекунды за такт с фиксированной точкой 2^-32, плюс время в этой
//! точке. Прямых две: монотонная — от старта, `CLOCK_REALTIME` — от последней
//! подстройки, со своим ходом (её ядро меняет раз в секунду). Поэтому значения из vDSO и из системного вызова не
//! расходятся, и монотонные часы не идут назад при смене пути. Точность, как
//! и у системного вызова, — микросекунда. Часы процессора
//! (`CLOCK_*_CPUTIME_ID`) и неизвестные часы — обычный системный вызов из
//! кода vDSO.
//!
//! Страница параметров (`vvar`) — за счётчиком `seq`: ядро делает его
//! нечётным на время записи, код vDSO повторяет чтение, если счётчик
//! нечётный или изменился. Код находит страницу по своему адресу: она
//! лежит на странице раньше заголовка ELF.
//!
//! ELF собирается при первом запуске программы: заголовок, два заголовка
//! программы (`PT_LOAD` и `PT_DYNAMIC`), `DT_HASH` с одной корзиной,
//! версии символов, таблица символов и строк, затем машинный код из
//! `global_asm!` ниже (он не зависит от адреса). Версии — как у Linux:
//! `DT_VERDEF` с базовой `linux-vdso.so.1` и `LINUX_2.6`, у каждого символа в
//! `DT_VERSYM` — `LINUX_2.6`. glibc и musl обходятся и без них, а рантайм Go
//! (1.26, 1.27) разбирает `DT_VERDEF` без проверки на NULL: без версий
//! программа на Go падала при старте (segfault в `runtime.vdsoFindVersion`).

use super::uaddr::Pages;
use super::vm::{AddressSpace, Backing, Prot, SharedMap, VmError};
use crate::fs::MemFile;
use crate::memory::{self, PAGE_SIZE};
use crate::sync::IrqMutex;
use alloc::sync::Arc;
use alloc::vec;
use core::arch::global_asm;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Где в странице ELF начинается код.
const CODE_OFF: usize = 0x400;
/// От начала кода назад до страницы параметров.
const VVAR_BACK: usize = PAGE_SIZE as usize + CODE_OFF;
/// Длина первой инструкции кода, `lea r9, [rip + disp32]`.
const LEA_LEN: usize = 7;

// Поля страницы параметров (смещения — и в коде ниже).
const VVAR_SEQ: usize = 0;
/// Прямая монотонных часов, за ней — `CLOCK_REALTIME`; в каждой: такт,
/// микросекунды за такт, время.
const VVAR_LINES: usize = 8;
const VVAR_LINE: usize = 24;
const VVAR_TSC: usize = VVAR_LINES;
const VVAR_US_PER_TICK: usize = VVAR_LINES + 8;
const VVAR_TIME: usize = VVAR_LINES + 16;

// Код vDSO. Регистры — только те, что вызываемая функция может портить
// (rax, rcx, rdx, rsi, rdi, r8–r11); стек — только адрес возврата
// внутреннего вызова. Метки — именованные: числовые из 0 и 1 в синтаксисе
// Intel читаются как двоичные числа.
global_asm!(
    r#"
.pushsection .rodata.wsos_vdso, "a"
.balign 16
.global wsos_vdso_code
.global wsos_vdso_code_end
.global wsos_vdso_clock_gettime
.global wsos_vdso_gettimeofday
.global wsos_vdso_time
wsos_vdso_code:
// Микросекунды в rax: r8d = 0 — от старта, иначе время Unix. Если TSC не
// откалиброван — rax = -1. Портит rcx, rdx, r9, r10, r11. Первая инструкция кода
// (7 байт, смещение от следующей): адрес страницы параметров.
.Lvdso_now:
    lea r9, [rip - {back7}]
    imul r11, r8, {line}
    add r11, r9
.Lvdso_retry:
    mov ecx, dword ptr [r9 + {seq}]
    test ecx, 1
    jnz .Lvdso_busy
    mov r10, qword ptr [r11 + {mult}]
    test r10, r10
    jz .Lvdso_none
    rdtsc
    shl rdx, 32
    or rax, rdx
    // Точка отсчёта новее этого чтения TSC (другое ядро): ноль тактов.
    sub rax, qword ptr [r11 + {tsc}]
    sbb rdx, rdx
    not rdx
    and rax, rdx
    mul r10
    shrd rax, rdx, 32
    add rax, qword ptr [r11 + {time}]
    cmp ecx, dword ptr [r9 + {seq}]
    jne .Lvdso_retry
    ret
.Lvdso_busy:
    pause
    jmp .Lvdso_retry
.Lvdso_none:
    mov rax, -1
    ret

// int clock_gettime(clockid_t edi, struct timespec *rsi)
wsos_vdso_clock_gettime:
    test rsi, rsi
    jz .Lcgt_sys
    xor r8d, r8d
    cmp edi, 1
    je .Lcgt_now
    cmp edi, 4
    je .Lcgt_now
    cmp edi, 6
    je .Lcgt_now
    cmp edi, 7
    je .Lcgt_now
    mov r8d, 1
    test edi, edi
    je .Lcgt_now
    cmp edi, 5
    je .Lcgt_now
    jmp .Lcgt_sys
.Lcgt_now:
    call .Lvdso_now
    cmp rax, -1
    je .Lcgt_sys
    xor edx, edx
    mov ecx, 1000000
    div rcx
    mov qword ptr [rsi], rax
    imul rdx, rdx, 1000
    mov qword ptr [rsi + 8], rdx
    xor eax, eax
    ret
.Lcgt_sys:
    mov eax, 228
    syscall
    ret

// int gettimeofday(struct timeval *rdi, struct timezone *rsi)
wsos_vdso_gettimeofday:
    test rsi, rsi
    jnz .Lgtod_sys
    test rdi, rdi
    jz .Lgtod_ok
    mov r8d, 1
    call .Lvdso_now
    cmp rax, -1
    je .Lgtod_sys
    xor edx, edx
    mov ecx, 1000000
    div rcx
    mov qword ptr [rdi], rax
    mov qword ptr [rdi + 8], rdx
.Lgtod_ok:
    xor eax, eax
    ret
.Lgtod_sys:
    mov eax, 96
    syscall
    ret

// time_t time(time_t *rdi)
wsos_vdso_time:
    mov r8d, 1
    call .Lvdso_now
    cmp rax, -1
    je .Ltime_sys
    xor edx, edx
    mov ecx, 1000000
    div rcx
    test rdi, rdi
    jz .Ltime_ret
    mov qword ptr [rdi], rax
.Ltime_ret:
    ret
.Ltime_sys:
    mov eax, 201
    syscall
    ret
wsos_vdso_code_end:
.popsection
"#,
    back7 = const VVAR_BACK + LEA_LEN,
    seq = const VVAR_SEQ,
    mult = const VVAR_US_PER_TICK,
    tsc = const VVAR_TSC,
    time = const VVAR_TIME,
    line = const VVAR_LINE,
);

unsafe extern "C" {
    static wsos_vdso_code: u8;
    static wsos_vdso_code_end: u8;
    static wsos_vdso_clock_gettime: u8;
    static wsos_vdso_gettimeofday: u8;
    static wsos_vdso_time: u8;
}

/// Страница параметров и страница ELF — один файл в памяти: его кадры
/// отображаются всем процессам (`Backing::Shared`, без права записи).
static FILE: IrqMutex<Option<Arc<MemFile>>> = IrqMutex::new("vdso", None);

fn addr(s: &u8) -> usize {
    s as *const u8 as usize
}

/// Образ `linux-vdso.so.1` (страница).
fn image() -> alloc::vec::Vec<u8> {
    // SAFETY: метки из global_asm выше.
    let (code, end, cgt, gtod, time) = unsafe {
        (
            addr(&wsos_vdso_code),
            addr(&wsos_vdso_code_end),
            addr(&wsos_vdso_clock_gettime),
            addr(&wsos_vdso_gettimeofday),
            addr(&wsos_vdso_time),
        )
    };
    let mut p = vec![0u8; PAGE_SIZE as usize];
    let put16 = |p: &mut [u8], o: usize, v: u16| p[o..o + 2].copy_from_slice(&v.to_le_bytes());
    let put32 = |p: &mut [u8], o: usize, v: u32| p[o..o + 4].copy_from_slice(&v.to_le_bytes());
    let put64 = |p: &mut [u8], o: usize, v: u64| p[o..o + 8].copy_from_slice(&v.to_le_bytes());

    const DYN: usize = 0x100;
    const HASH: usize = 0x1c0;
    const VERSYM: usize = 0x1e0;
    const VERDEF: usize = 0x1f0;
    const SYM: usize = 0x230;
    const STR: usize = 0x290;
    let names: [&str; 5] = [
        "linux-vdso.so.1",
        "__vdso_clock_gettime",
        "__vdso_gettimeofday",
        "__vdso_time",
        "LINUX_2.6",
    ];
    let mut name_off = [0u32; 5];
    let mut o = 1; // строка 0 — пустая
    for (i, n) in names.iter().enumerate() {
        name_off[i] = o as u32;
        p[STR + o..STR + o + n.len()].copy_from_slice(n.as_bytes());
        o += n.len() + 1;
    }
    let strsz = o;
    assert!(STR + strsz <= CODE_OFF && CODE_OFF + (end - code) <= PAGE_SIZE as usize);

    // Заголовок ELF.
    p[..8].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    put16(&mut p, 16, 3); // ET_DYN
    put16(&mut p, 18, 62); // EM_X86_64
    put32(&mut p, 20, 1);
    put64(&mut p, 32, 64); // e_phoff
    put16(&mut p, 52, 64); // e_ehsize
    put16(&mut p, 54, 56); // e_phentsize
    put16(&mut p, 56, 2); // e_phnum
    put16(&mut p, 58, 64); // e_shentsize
    // PT_LOAD: вся страница, R+X.
    put32(&mut p, 64, 1);
    put32(&mut p, 68, 5);
    put64(&mut p, 64 + 32, PAGE_SIZE);
    put64(&mut p, 64 + 40, PAGE_SIZE);
    put64(&mut p, 64 + 48, PAGE_SIZE);
    // PT_DYNAMIC.
    let dynamic: [(u64, u64); 10] = [
        (4, HASH as u64),             // DT_HASH
        (5, STR as u64),              // DT_STRTAB
        (6, SYM as u64),              // DT_SYMTAB
        (10, strsz as u64),           // DT_STRSZ
        (11, 24),                     // DT_SYMENT
        (14, u64::from(name_off[0])), // DT_SONAME
        (0x6fff_fff0, VERSYM as u64), // DT_VERSYM
        (0x6fff_fffc, VERDEF as u64), // DT_VERDEF
        (0x6fff_fffd, 2),             // DT_VERDEFNUM
        (0, 0),                       // DT_NULL
    ];
    assert!(DYN + dynamic.len() * 16 <= HASH);
    put32(&mut p, 120, 2);
    put32(&mut p, 124, 4);
    put64(&mut p, 120 + 8, DYN as u64);
    put64(&mut p, 120 + 16, DYN as u64);
    put64(&mut p, 120 + 32, (dynamic.len() * 16) as u64);
    put64(&mut p, 120 + 40, (dynamic.len() * 16) as u64);
    put64(&mut p, 120 + 48, 8);
    for (i, (tag, val)) in dynamic.iter().enumerate() {
        put64(&mut p, DYN + i * 16, *tag);
        put64(&mut p, DYN + i * 16 + 8, *val);
    }
    // DT_HASH: одна корзина, цепочка 3 → 2 → 1.
    let nsyms = 4u32;
    for (i, v) in [1, nsyms, 3, 0, 0, 1, 2].iter().enumerate() {
        put32(&mut p, HASH + i * 4, *v);
    }
    // Версии: символ 0 — локальный (0), символы 1–3 — `LINUX_2.6` (2).
    for i in 1..nsyms as usize {
        put16(&mut p, VERSYM + i * 2, 2);
    }
    // Elf64_Verdef (20 байт: version, flags, ndx, cnt, hash, aux, next) и по
    // одному Elf64_Verdaux (8 байт: name, next) сразу за ним. Первая —
    // базовая (VER_FLG_BASE, имя библиотеки).
    for (i, (flags, name)) in [(1u16, name_off[0]), (0, name_off[4])]
        .into_iter()
        .enumerate()
    {
        let d = VERDEF + i * 28;
        put16(&mut p, d, 1);
        put16(&mut p, d + 2, flags);
        put16(&mut p, d + 4, i as u16 + 1);
        put16(&mut p, d + 6, 1);
        put32(
            &mut p,
            d + 8,
            elf_hash(names[if i == 0 { 0 } else { 4 }].as_bytes()),
        );
        put32(&mut p, d + 12, 20);
        put32(&mut p, d + 16, if i == 0 { 28 } else { 0 });
        put32(&mut p, d + 20, name);
    }
    assert!(
        VERSYM + nsyms as usize * 2 <= VERDEF
            && VERDEF + 2 * 28 <= SYM
            && SYM + nsyms as usize * 24 <= STR
    );
    // Символы 1–3 (0 — пустой): STB_GLOBAL, STT_FUNC, раздел 1 (не SHN_UNDEF:
    // musl пропускает неопределённые).
    for (i, f) in [cgt, gtod, time].iter().enumerate() {
        let s = SYM + (i + 1) * 24;
        put32(&mut p, s, name_off[i + 1]);
        p[s + 4] = 0x12;
        put16(&mut p, s + 6, 1);
        put64(&mut p, s + 8, (CODE_OFF + (f - code)) as u64);
        put64(&mut p, s + 16, 64);
    }
    // SAFETY: код между метками global_asm.
    let bytes = unsafe { core::slice::from_raw_parts(code as *const u8, end - code) };
    // Адрес страницы параметров считается от конца первой инструкции.
    assert_eq!(
        bytes[..3],
        [0x4c, 0x8d, 0x0d],
        "vdso: first instruction is not lea r9, [rip + disp32]"
    );
    p[CODE_OFF..CODE_OFF + bytes.len()].copy_from_slice(bytes);
    p
}

/// Хеш имени ELF (System V ABI): `DT_HASH` и `vd_hash` версий.
fn elf_hash(name: &[u8]) -> u32 {
    let mut h: u32 = 0;
    for &c in name {
        h = (h << 4).wrapping_add(u32::from(c));
        let g = h & 0xf000_0000;
        if g != 0 {
            h ^= g >> 24;
        }
        h &= !g;
    }
    h
}

/// Пишет параметры часов в страницу `vvar` (кадр `phys`).
fn write_vvar(phys: u64) {
    let base = memory::phys_to_virt(phys) as usize;
    // SAFETY: кадр файла vDSO, выровненные поля внутри страницы; программы
    // только читают его.
    let seq = unsafe { &*((base + VVAR_SEQ) as *const AtomicU32) };
    let put = |offset: usize, value: u64| {
        // SAFETY: то же.
        unsafe { &*((base + offset) as *const AtomicU64) }.store(value, Ordering::Relaxed);
    };
    let (boot_tsc, per_tick) = crate::time::vdso_params();
    let real = crate::clock::vdso_params();
    seq.fetch_add(1, Ordering::AcqRel);
    core::sync::atomic::fence(Ordering::Release);
    for (i, (tsc, per_tick, time)) in [(boot_tsc, per_tick, 0), real].into_iter().enumerate() {
        put(i * VVAR_LINE + VVAR_TSC, tsc);
        put(i * VVAR_LINE + VVAR_US_PER_TICK, per_tick);
        put(i * VVAR_LINE + VVAR_TIME, time);
    }
    seq.fetch_add(1, Ordering::Release);
}

fn file() -> Option<Arc<MemFile>> {
    let mut f = FILE.lock();
    if f.is_none() {
        let mut data = vec![0u8; 2 * PAGE_SIZE as usize];
        data[PAGE_SIZE as usize..].copy_from_slice(&image());
        let file = MemFile::new(&data).ok()?;
        write_vvar(file.frame_for_map(0, None)?);
        *f = Some(file);
    }
    f.clone()
}

/// Прямая времени изменилась: новые параметры программам. Прерывания
/// запрещены: страницу пишет только CPU 0 (и первый запуск программы).
pub fn update() {
    let file = FILE.lock().clone();
    if let Some(phys) = file.and_then(|f| f.frame_for_map(0, None)) {
        write_vvar(phys);
    }
}

/// Отображает vDSO в `space`; возвращает адрес заголовка ELF (`AT_SYSINFO_EHDR`).
pub fn map(space: &mut AddressSpace) -> Result<u64, VmError> {
    let file = file().ok_or(VmError::NoMemory)?;
    let both = space.find_free(2 * PAGE_SIZE).ok_or(VmError::NoSpace)?;
    let vvar = Pages::new(both.start(), PAGE_SIZE).ok_or(VmError::NoSpace)?;
    let elf = Pages::new(both.start() + PAGE_SIZE, PAGE_SIZE).ok_or(VmError::NoSpace)?;
    let read = Prot {
        read: true,
        write: false,
        exec: false,
    };
    let exec = Prot {
        read: true,
        write: false,
        exec: true,
    };
    space.add_vma_file(
        vvar,
        read,
        Some((Backing::Shared(SharedMap::new(file.clone(), false, None, None)), 0)),
    )?;
    space.add_vma_file(
        elf,
        exec,
        Some((Backing::Shared(SharedMap::new(file, false, None, None)), PAGE_SIZE)),
    )?;
    Ok(elf.start())
}
