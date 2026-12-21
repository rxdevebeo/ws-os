//! Порты ввода-вывода: вместо устройств — CMOS из памяти.

/// # Safety
/// Заглушка: безопасна.
pub unsafe fn inb(port: u16) -> u8 {
    match port {
        0x71 => cmos::read(),
        _ => 0xFF,
    }
}

/// # Safety
/// Заглушка: безопасна.
pub unsafe fn outb(port: u16, value: u8) {
    match port {
        0x70 => cmos::select(value),
        0x71 => cmos::write(value),
        _ => {}
    }
}

/// CMOS: 128 регистров. После [`reset`] устройства нет — всюду единицы.
pub mod cmos {
    use std::sync::{Mutex, MutexGuard, PoisonError};

    struct Cmos {
        index: u8,
        regs: [u8; 128],
        reads: u64,
    }

    static CMOS: Mutex<Cmos> = Mutex::new(Cmos {
        index: 0,
        regs: [0xFF; 128],
        reads: 0,
    });
    static TESTS: Mutex<()> = Mutex::new(());

    fn lock() -> MutexGuard<'static, Cmos> {
        CMOS.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Устройство одно: тесты с ним идут по очереди.
    pub fn exclusive() -> MutexGuard<'static, ()> {
        TESTS.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn reset() {
        let mut cmos = lock();
        cmos.regs = [0xFF; 128];
        cmos.reads = 0;
    }

    pub fn set(reg: u8, value: u8) {
        lock().regs[usize::from(reg)] = value;
    }

    /// Чтений порта 0x71 с последнего [`reset`].
    pub fn reads() -> u64 {
        lock().reads
    }

    pub(super) fn select(index: u8) {
        lock().index = index & 0x7F;
    }

    pub(super) fn read() -> u8 {
        let mut cmos = lock();
        cmos.reads += 1;
        cmos.regs[usize::from(cmos.index)]
    }

    pub(super) fn write(value: u8) {
        let mut cmos = lock();
        let index = usize::from(cmos.index);
        cmos.regs[index] = value;
    }
}
