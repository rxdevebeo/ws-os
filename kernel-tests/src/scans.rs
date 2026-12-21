use core::net::IpAddr;
use core::sync::atomic::{AtomicU64, Ordering};

static SYN: AtomicU64 = AtomicU64::new(0);
static UDP: AtomicU64 = AtomicU64::new(0);

pub fn syn(_addr: IpAddr, _dport: u16) {
    SYN.fetch_add(1, Ordering::Relaxed);
}

pub fn udp(_addr: IpAddr) {
    UDP.fetch_add(1, Ordering::Relaxed);
}

pub fn counts() -> (u64, u64) {
    (SYN.load(Ordering::Relaxed), UDP.load(Ordering::Relaxed))
}

pub fn reset() {
    SYN.store(0, Ordering::Relaxed);
    UDP.store(0, Ordering::Relaxed);
}
