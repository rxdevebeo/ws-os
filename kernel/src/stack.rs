//! Пиковый расход стека ядра: при старте свободная часть стека заполняется
//! меткой, позже ищется самый глубокий затёртый адрес.
//!
//! Переполнение стека в ядре заканчивается double fault без понятной причины,
//! поэтому запас виден в счётчике `stack_peak` и в логе.

use core::sync::atomic::{AtomicU64, Ordering};

const PATTERN: u64 = 0x5753_4f53_5354_4b21;
/// Запас под текущие кадры функции, которая метит стек.
const MARGIN: u64 = 16 * 1024;

static TOP: AtomicU64 = AtomicU64::new(0);
static BOTTOM: AtomicU64 = AtomicU64::new(0);

fn rsp() -> u64 {
    let rsp: u64;
    // SAFETY: чтение регистра RSP.
    unsafe { core::arch::asm!("mov {}, rsp", out(reg) rsp) };
    rsp
}

/// Метит стек ядра `[bottom, bottom + len)` — границы от загрузчика
/// (`BootInfo::kernel_stack_bottom`, `kernel_stack_len`). Вызывается в
/// начале `kernel_main`: метится всё ниже текущих кадров (минус [`MARGIN`]).
///
/// Вершину нельзя оценивать по RSP: RSP здесь — уже под кадром
/// `kernel_main`, а в него встраивается инициализация. С `codegen-units = 1`
/// кадр вырос до 113 КиБ, вершина-оценка ушла на столько же вниз, и разметка
/// начиналась под дном стека, в защитной странице — тройная ошибка на входе
/// в ядро (раньше её закрывал запас 64 КиБ у дна, этап 11а).
pub fn init(bottom: u64, len: u64) {
    let top = bottom + len;
    let current = rsp();
    TOP.store(top, Ordering::Relaxed);
    BOTTOM.store(bottom, Ordering::Relaxed);
    // RSP вне стека от загрузчика — не метить ничего (`peak` вернёт 0).
    if !(bottom..top).contains(&current) {
        BOTTOM.store(top, Ordering::Relaxed);
        return;
    }
    let mut addr = bottom;
    while addr < current.saturating_sub(MARGIN) {
        // SAFETY: адреса внутри стека ядра ниже текущих кадров.
        unsafe { (addr as *mut u64).write_volatile(PATTERN) };
        addr += 8;
    }
}

/// Границы стека ядра CPU 0: (низ, вершина).
pub fn bounds() -> (u64, u64) {
    (BOTTOM.load(Ordering::Relaxed), TOP.load(Ordering::Relaxed))
}

/// Сколько байт стека было занято на пике с момента `init`.
pub fn peak() -> u64 {
    let (top, bottom) = (TOP.load(Ordering::Relaxed), BOTTOM.load(Ordering::Relaxed));
    let mut addr = bottom;
    // SAFETY: читаем только размеченный диапазон стека.
    while addr + 8 <= top && unsafe { (addr as *const u64).read_volatile() } == PATTERN {
        addr += 8;
    }
    top - addr
}
