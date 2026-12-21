//! Заглушка генератора случайных чисел: предсказуемые байты или отказ.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static OK: AtomicBool = AtomicBool::new(true);
static CALLS: AtomicU64 = AtomicU64::new(0);

#[allow(clippy::result_unit_err)] // API ядра: ошибка без подробностей.
pub fn fill(out: &mut [u8]) -> Result<(), ()> {
    CALLS.fetch_add(1, Ordering::Relaxed);
    if !OK.load(Ordering::Relaxed) {
        return Err(());
    }
    out.fill(0x42);
    Ok(())
}

pub fn set_ok(ok: bool) {
    OK.store(ok, Ordering::Relaxed);
}

pub fn calls() -> u64 {
    CALLS.load(Ordering::Relaxed)
}

pub fn reset() {
    OK.store(true, Ordering::Relaxed);
    CALLS.store(0, Ordering::Relaxed);
}
