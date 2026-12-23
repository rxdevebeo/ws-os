use core::net::IpAddr;
use core::sync::atomic::{AtomicBool, Ordering};

static SEEN: AtomicBool = AtomicBool::new(false);

pub fn seen_within(_addr: IpAddr, _port: u16, _window_us: u64) -> bool {
    SEEN.load(Ordering::Relaxed)
}

pub fn set_seen(seen: bool) {
    SEEN.store(seen, Ordering::Relaxed);
}
