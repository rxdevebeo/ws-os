//! Заглушка манифеста: имена, разрешённые правилами `outbound`.

use std::sync::Mutex;

static OUTBOUND_NAMES: Mutex<Vec<String>> = Mutex::new(Vec::new());

pub fn set_outbound_names(names: &[&str]) {
    *OUTBOUND_NAMES.lock().unwrap() = names.iter().map(|n| n.to_ascii_lowercase()).collect();
}

pub fn outbound_name(name: &str) -> bool {
    OUTBOUND_NAMES.lock().unwrap().iter().any(|n| n == name)
}

pub fn reset() {
    OUTBOUND_NAMES.lock().unwrap().clear();
}
