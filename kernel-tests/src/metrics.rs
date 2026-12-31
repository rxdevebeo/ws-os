use core::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug)]
pub struct Counter(AtomicU64);

impl Default for Counter {
    fn default() -> Self {
        Self::new()
    }
}

impl Counter {
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    pub fn inc(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add(&self, value: u64) {
        self.0.fetch_add(value, Ordering::Relaxed);
    }

    pub fn sub(&self, value: u64) {
        self.0.fetch_sub(value, Ordering::Relaxed);
    }

    pub fn set(&self, value: u64) {
        self.0.store(value, Ordering::Relaxed);
    }

    pub fn max(&self, value: u64) {
        self.0.fetch_max(value, Ordering::Relaxed);
    }
}

pub static RX_BANNED: Counter = Counter::new();
pub static RX_FILTERED: Counter = Counter::new();
pub static BANS_ACTIVE: Counter = Counter::new();
pub static BANS_EVICTED: Counter = Counter::new();
pub static BAN_SIGNALS: Counter = Counter::new();
pub static BAN_SIGNALS_LIMITED: Counter = Counter::new();
pub static DNS_NAMES: Counter = Counter::new();
pub static DNS_NAMES_SCOPED: Counter = Counter::new();
pub static SYN_COOKIES_SENT: Counter = Counter::new();
pub static SYN_COOKIES_OK: Counter = Counter::new();
pub static SYN_COOKIES_BAD: Counter = Counter::new();
pub static CACHE_CAPACITY: Counter = Counter::new();
pub static CACHE_HITS: Counter = Counter::new();
pub static CACHE_COALESCED: Counter = Counter::new();
pub static CACHE_MISSES: Counter = Counter::new();
pub static CACHE_FETCHES: Counter = Counter::new();
pub static CACHE_PAGES: Counter = Counter::new();
pub static CACHE_EVICTIONS: Counter = Counter::new();

pub static BLK_RESETS: Counter = Counter::new();
pub static BLK_REVIVED: Counter = Counter::new();
pub static STORVSC_ODD_STATUS: Counter = Counter::new();
pub static VOL_ERRORS: Counter = Counter::new();

pub static PIPE_GROWN: Counter = Counter::new();
pub static TX_BUFFERS_SPARE: Counter = Counter::new();
pub static TX_BUFFERS_ALLOCATED: Counter = Counter::new();
pub static TX_BUFFERS_OUT: Counter = Counter::new();
pub static TX_BUFFERS_OUT_PEAK: Counter = Counter::new();
pub static TX_GROW_DENIED: Counter = Counter::new();
pub static TX_WIDENED: Counter = Counter::new();
pub static TX_GROWN: Counter = Counter::new();
pub static RX_GROW_DENIED: Counter = Counter::new();
pub static RX_WIDENED: Counter = Counter::new();
pub static RX_GROWN: Counter = Counter::new();
pub static TX_FULL_DENIED: Counter = Counter::new();
pub static USER_CPU_STOLEN_US: Counter = Counter::new();
pub static USER_CPU_THROTTLES: Counter = Counter::new();
pub static USER_CPU_THROTTLED_US: Counter = Counter::new();
pub static USER_CPU_DISK_US: Counter = Counter::new();
pub static USER_CPU_LENT_US: Counter = Counter::new();

pub fn reset() {
    for counter in [
        &PIPE_GROWN,
        &TX_BUFFERS_SPARE,
        &TX_BUFFERS_ALLOCATED,
        &TX_BUFFERS_OUT,
        &TX_BUFFERS_OUT_PEAK,
        &TX_GROW_DENIED,
        &TX_WIDENED,
        &TX_GROWN,
        &RX_GROW_DENIED,
        &RX_WIDENED,
        &RX_GROWN,
        &TX_FULL_DENIED,
        &USER_CPU_STOLEN_US,
        &USER_CPU_THROTTLES,
        &USER_CPU_THROTTLED_US,
        &USER_CPU_DISK_US,
        &USER_CPU_LENT_US,
        &BLK_RESETS,
        &BLK_REVIVED,
        &STORVSC_ODD_STATUS,
        &VOL_ERRORS,
        &RX_BANNED,
        &RX_FILTERED,
        &BANS_ACTIVE,
        &BANS_EVICTED,
        &BAN_SIGNALS,
        &BAN_SIGNALS_LIMITED,
        &DNS_NAMES,
        &DNS_NAMES_SCOPED,
        &SYN_COOKIES_SENT,
        &SYN_COOKIES_OK,
        &SYN_COOKIES_BAD,
        &CACHE_CAPACITY,
        &CACHE_HITS,
        &CACHE_COALESCED,
        &CACHE_MISSES,
        &CACHE_FETCHES,
        &CACHE_PAGES,
        &CACHE_EVICTIONS,
    ] {
        counter.set(0);
    }
}
