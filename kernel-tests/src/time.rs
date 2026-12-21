use core::sync::atomic::{AtomicU64, Ordering};

static NOW_US: AtomicU64 = AtomicU64::new(0);

pub fn uptime_us() -> u64 {
    NOW_US.load(Ordering::Relaxed)
}

pub fn set(us: u64) {
    NOW_US.store(us, Ordering::Relaxed);
}

pub fn advance(us: u64) {
    NOW_US.fetch_add(us, Ordering::Relaxed);
}

/// Детерминированный TSC для запасного секрета `net::isn::init`.
pub fn rdtsc() -> u64 {
    0x0102_0304_0506_0708
}
