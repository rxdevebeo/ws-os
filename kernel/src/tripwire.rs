//! Растяжки: ядро замечает, что его изменили во время работы.
//!
//! Перед запуском остальных ядер процессора [`arm`] снимает эталон: хеши кода
//! и данных только для чтения, права и кадры их страниц, IDT, верхняя
//! половина таблицы страниц и управляющие регистры. Дальше прерывание
//! таймера на каждом ядре сверяет с ним:
//! - раз в [`CHUNK_US`] — очередной кусок образа ядра ([`CHUNK_PAGES`]
//!   страниц), кто успел первым; весь образ — за несколько секунд;
//! - раз в [`REGISTERS_US`] — свои регистры: их у каждого ядра видно только с
//!   него самого.
//!
//! Расхождение — взлом ядра или сбой памяти: запись `EXCEPTION kernel
//! tampering` в отчёт о сбое и перезагрузка. После неё событие попадает в
//! журнал, как любой сбой ядра (`crash.rs`).
//!
//! Это растяжка, а не доказательство: кто уже исполняет свой код в ядре и
//! знает о проверке, выключит её. Она ловит чужую запись, которая о ней не
//! знает, и порчу памяти. Эталон и IDT лежат в страницах, закрытых от записи
//! ([`memory::seal`]), ключ хешей — случайный, таймеров — по числу ядер.

use crate::{memory, metrics, time};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use x86_64::instructions::tables::{sgdt, sidt};
use x86_64::registers::control::{Cr0, Cr0Flags, Cr3, Cr4};
use x86_64::registers::model_specific::Msr;

const PAGE: u64 = memory::PAGE_SIZE;
/// Страниц образа за одну проверку: несколько микросекунд.
const CHUNK_PAGES: u64 = 4;
const CHUNK_US: u64 = 10_000;
const REGISTERS_US: u64 = 1_000_000;
/// Кусков образа не больше: 16 МиБ кода и данных только для чтения.
const MAX_CHUNKS: usize = 1024;
/// Участков образа без права записи: заголовки с `.rodata`, код, `RELRO`.
pub const MAX_RANGES: usize = 8;

const MSR_EFER: u32 = 0xC000_0080;
const MSR_STAR: u32 = 0xC000_0081;
const MSR_LSTAR: u32 = 0xC000_0082;
const MSR_SFMASK: u32 = 0xC000_0084;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Registers {
    /// Без TS: его меняет сам процессор ядра.
    cr0: u64,
    cr4: u64,
    efer: u64,
    star: u64,
    lstar: u64,
    sfmask: u64,
    idt: u64,
    idt_limit: u64,
    gdt_limit: u64,
    /// Сегменты ядра и программ: в GDT каждого ядра одни и те же.
    segments: u64,
    /// Верхняя половина действующей таблицы 4-го уровня.
    upper_half: u64,
}

#[repr(C, align(4096))]
struct Baseline {
    key: u64,
    ranges: [(u64, u64); MAX_RANGES],
    chunks: usize,
    hashes: [u64; MAX_CHUNKS],
    registers: Registers,
}

struct Sealed(UnsafeCell<Baseline>);
// SAFETY: пишет только `arm` на CPU 0 до запуска остальных ядер, затем
// страницы закрыты от записи; читатели смотрят на `ARMED`.
unsafe impl Sync for Sealed {}

static BASELINE: Sealed = Sealed(UnsafeCell::new(Baseline {
    key: 0,
    ranges: [(0, 0); MAX_RANGES],
    chunks: 0,
    hashes: [0; MAX_CHUNKS],
    registers: Registers {
        cr0: 0,
        cr4: 0,
        efer: 0,
        star: 0,
        lstar: 0,
        sfmask: 0,
        idt: 0,
        idt_limit: 0,
        gdt_limit: 0,
        segments: 0,
        upper_half: 0,
    },
}));
static ARMED: AtomicBool = AtomicBool::new(false);

/// Какой кусок следующий и когда.
static NEXT_CHUNK: AtomicUsize = AtomicUsize::new(0);
static NEXT_CHUNK_AT: AtomicU64 = AtomicU64::new(0);
static NEXT_REGISTERS_AT: [AtomicU64; crate::smp::MAX_CPUS] =
    [const { AtomicU64::new(0) }; crate::smp::MAX_CPUS];
static TRIPPED: AtomicBool = AtomicBool::new(false);

/// Одно слово в хеш. Не криптография: ключ случайный, и подобрать правку с
/// тем же хешем может только тот, кто уже читает память ядра.
#[inline]
fn mix(hash: u64, word: u64) -> u64 {
    (hash ^ word).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(29)
}

fn baseline() -> &'static Baseline {
    // SAFETY: после `arm` эталон не меняется; до — зовёт только он сам.
    unsafe { &*BASELINE.0.get() }
}

/// Адрес страницы `n` среди участков эталона.
fn page_at(b: &Baseline, mut n: u64) -> Option<u64> {
    for &(start, end) in &b.ranges {
        let pages = (end - start) / PAGE;
        if n < pages {
            return Some(start + n * PAGE);
        }
        n -= pages;
    }
    None
}

/// Хеш куска: содержимое страниц, их кадры и права — по обоим адресам.
fn chunk(b: &Baseline, index: usize) -> u64 {
    let mut hash = b.key;
    let first = index as u64 * CHUNK_PAGES;
    for at in (first..first + CHUNK_PAGES).map_while(|n| page_at(b, n)) {
        let (phys, rights) = memory::rights(at);
        let (_, alias) = memory::rights(memory::phys_to_virt(phys));
        hash = mix(mix(mix(hash, phys), rights), alias);
        // SAFETY: страница образа ядра, отображена всё время работы.
        let words = unsafe { core::slice::from_raw_parts(at as *const u64, PAGE as usize / 8) };
        hash = words.iter().fold(hash, |h, &w| mix(h, w));
    }
    hash
}

fn registers(key: u64) -> Registers {
    // SAFETY: чтение регистров, которые ядро само настроило при загрузке.
    let msr = |n| unsafe { Msr::new(n).read() };
    let (idt, gdt) = (sidt(), sgdt());
    // SAFETY: GDT загружена и живёт всё время; пять первых дескрипторов —
    // пустой, код и данные ядра, данные и код программ (`gdt.rs`).
    let segments = unsafe { core::slice::from_raw_parts(gdt.base.as_ptr::<u64>(), 5) };
    // SAFETY: действующая таблица доступна через отображение памяти.
    let table = unsafe {
        let root = Cr3::read().0.start_address().as_u64();
        core::slice::from_raw_parts((memory::phys_to_virt(root) as *const u64).add(256), 256)
    };
    // Биты «было обращение» и «была запись» ставит процессор.
    const TOUCHED: u64 = 0b11 << 5;
    // ET у процессора всегда 1 и ничего не значит, но OpenVMM на KVM
    // показывает его у CPU 0 нулём, а у остальных единицей.
    const IGNORED: Cr0Flags = Cr0Flags::TASK_SWITCHED.union(Cr0Flags::EXTENSION_TYPE);
    Registers {
        cr0: (Cr0::read() - IGNORED).bits(),
        cr4: Cr4::read_raw(),
        efer: msr(MSR_EFER),
        star: msr(MSR_STAR),
        lstar: msr(MSR_LSTAR),
        sfmask: msr(MSR_SFMASK),
        idt: idt.base.as_u64(),
        idt_limit: idt.limit.into(),
        gdt_limit: gdt.limit.into(),
        segments: segments.iter().fold(key, |h, &w| mix(h, w)),
        upper_half: table.iter().fold(key, |h, &w| mix(h, w & !TOUCHED)),
    }
}

/// Имя и значения первого расхождения.
fn difference(want: &Registers, got: &Registers) -> Option<(&'static str, u64, u64)> {
    [
        ("CR0", want.cr0, got.cr0),
        ("CR4", want.cr4, got.cr4),
        ("EFER", want.efer, got.efer),
        ("STAR", want.star, got.star),
        ("LSTAR", want.lstar, got.lstar),
        ("SFMASK", want.sfmask, got.sfmask),
        ("the IDT address", want.idt, got.idt),
        ("the IDT size", want.idt_limit, got.idt_limit),
        ("the GDT size", want.gdt_limit, got.gdt_limit),
        ("GDT segments", want.segments, got.segments),
        ("the kernel half of the page table", want.upper_half, got.upper_half),
    ]
    .into_iter()
    .find(|(_, want, got)| want != got)
}

/// Снимает эталон. На CPU 0, когда регистры уже настроены, до запуска
/// остальных ядер: их TLB ещё пусты, и закрытые страницы закрыты для всех.
pub fn arm() {
    let (idt, size) = crate::interrupts::idt();
    if let Err(why) = memory::seal(idt, size) {
        log!("tripwire", "WARNING: the IDT stays writable: {why}");
    }
    let ranges = memory::read_only_image(idt, size);
    // SAFETY: до `ARMED` эталон не читает никто другой.
    let b = unsafe { &mut *BASELINE.0.get() };
    b.key = crate::rng::layout_u64();
    b.ranges = ranges;
    let pages: u64 = ranges.iter().map(|(start, end)| (end - start) / PAGE).sum();
    b.chunks = pages.div_ceil(CHUNK_PAGES) as usize;
    if b.chunks == 0 || b.chunks > MAX_CHUNKS {
        log!("tripwire", "WARNING: off: {pages} read-only pages of the kernel image");
        return;
    }
    for i in 0..b.chunks {
        b.hashes[i] = chunk(b, i);
    }
    b.registers = registers(b.key);
    if let Err(why) = memory::seal(BASELINE.0.get() as u64, size_of::<Baseline>() as u64) {
        log!("tripwire", "WARNING: the reference stays writable: {why}");
    }
    ARMED.store(true, Ordering::Release);
    log!(
        "tripwire",
        "armed: {pages} read-only kernel pages every {} s, registers every {} s on each CPU",
        (b.chunks as u64 * CHUNK_US).div_ceil(1_000_000),
        REGISTERS_US / 1_000_000
    );
}

/// Из прерывания таймера любого ядра: без блокировок и кучи.
pub fn tick(cpu: usize) {
    if !ARMED.load(Ordering::Acquire) {
        return;
    }
    let now = time::uptime_us();
    let b = baseline();
    let own = &NEXT_REGISTERS_AT[cpu];
    if now >= own.load(Ordering::Relaxed) {
        own.store(now + REGISTERS_US, Ordering::Relaxed);
        if let Some((what, want, got)) = difference(&b.registers, &registers(b.key)) {
            trip(format_args!("{what} on CPU {cpu} is {got:#x}, not {want:#x}"));
        }
    }
    let at = NEXT_CHUNK_AT.load(Ordering::Relaxed);
    if now < at
        || NEXT_CHUNK_AT
            .compare_exchange(at, now + CHUNK_US, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
    {
        return;
    }
    let index = NEXT_CHUNK.fetch_add(1, Ordering::Relaxed) % b.chunks;
    if chunk(b, index) != b.hashes[index] {
        let at = page_at(b, index as u64 * CHUNK_PAGES).unwrap_or(0);
        trip(format_args!("read-only kernel memory at {at:#x} (+{} KiB) changed", CHUNK_PAGES * PAGE / 1024));
    }
    if index + 1 == b.chunks {
        metrics::TRIPWIRE_ROUNDS.inc();
    }
    metrics::TRIPWIRE_US_MAX.max(time::uptime_us() - now);
}

fn trip(what: core::fmt::Arguments) {
    if TEST && SOFT.load(Ordering::Relaxed) {
        if !CAUGHT.swap(true, Ordering::AcqRel) {
            log_raw!("test", "tripwire-test: caught: {what}");
        }
        return;
    }
    if TRIPPED.swap(true, Ordering::AcqRel) {
        return;
    }
    log_raw!("tripwire", "EXCEPTION kernel tampering: {what}: rebooting");
    crate::interrupts::fatal(false)
}

/// Сборка проверки (`WSOS_TRIPWIRE_TEST=1`).
const TEST: bool = option_env!("WSOS_TRIPWIRE_TEST").is_some();
/// Только проверка: поймано, но не перезагружаемся.
static SOFT: AtomicBool = AtomicBool::new(false);
static CAUGHT: AtomicBool = AtomicBool::new(false);

/// Портит одно место ядра так, как это сделал бы захвативший его, и
/// возвращает, чем вернуть прежнее.
///
/// # Safety
/// Только в сборке проверки, без программ: испорченное не используется.
unsafe fn tamper(kind: &str, undo: bool) {
    use x86_64::registers::control::Cr4Flags;
    static SAVED: AtomicU64 = AtomicU64::new(0);
    let target = arm as fn() as usize as u64;
    let write = |at: u64, value: u64| {
        // SAFETY: страница ядра; право записи даёт снятый CR0.WP.
        unsafe {
            Cr0::update(|f| f.remove(Cr0Flags::WRITE_PROTECT));
            let old = (at as *mut u64).read_unaligned();
            (at as *mut u64).write_unaligned(if undo { SAVED.load(Ordering::Relaxed) } else { value });
            SAVED.store(old, Ordering::Relaxed);
            Cr0::update(|f| f.insert(Cr0Flags::WRITE_PROTECT));
        }
    };
    x86_64::instructions::interrupts::without_interrupts(|| {
        // SAFETY: контракт функции.
        unsafe {
            match kind {
                // Уже отработавшая функция.
                "code" => write(target, 0xcc),
                // Свободный вектор.
                "idt" => write(crate::interrupts::idt().0 + 200 * 16, 1),
                "wp" => Cr0::update(|f| f.set(Cr0Flags::WRITE_PROTECT, undo)),
                "smep" => Cr4::update(|f| f.set(Cr4Flags::SUPERVISOR_MODE_EXECUTION_PROTECTION, undo)),
                "lstar" => {
                    let mut msr = Msr::new(MSR_LSTAR);
                    let old = msr.read();
                    msr.write(if undo { SAVED.load(Ordering::Relaxed) } else { target });
                    SAVED.store(old, Ordering::Relaxed);
                }
                _ => memory::set_writable_for_test(target, !undo),
            }
        }
    });
}

/// Проверка растяжек: через 3 с ядро портит себя по очереди в разных местах
/// и ждёт, что его заметят; последняя порча — уже с перезагрузкой.
pub fn spawn_test() {
    if !TEST {
        return;
    }
    crate::executor::spawn(async {
        crate::timer::sleep_ms(3000).await;
        for kind in ["wp", "smep", "lstar", "idt", "rights", "code"] {
            CAUGHT.store(false, Ordering::Release);
            SOFT.store(true, Ordering::Release);
            log!("test", "tripwire-test: {kind}");
            // SAFETY: сборка проверки.
            unsafe { tamper(kind, false) };
            let since = time::uptime_us();
            while !CAUGHT.load(Ordering::Acquire) && time::uptime_us() - since < 30_000_000 {
                crate::timer::sleep_ms(50).await;
            }
            let ms = (time::uptime_us() - since) / 1000;
            // SAFETY: возвращает прежнее.
            unsafe { tamper(kind, true) };
            if CAUGHT.load(Ordering::Acquire) {
                log!("test", "tripwire-test: {kind} noticed in {ms} ms");
            } else {
                log!("test", "FAIL tripwire-test: {kind} not noticed");
            }
        }
        // Проверка этого же куска могла уже начаться до возврата.
        crate::timer::sleep_ms(1500).await;
        log!("test", "tripwire-test: code again, for real");
        SOFT.store(false, Ordering::Release);
        // SAFETY: сборка проверки.
        unsafe { tamper("code", false) };
    });
}
