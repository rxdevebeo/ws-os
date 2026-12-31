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
    CLAIMED.lock().unwrap().clear();
}

static CLAIMED: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());

/// Порты из манифеста.
pub fn set_claimed(ports: &[u16]) {
    *CLAIMED.lock().unwrap() = ports.to_vec();
}

pub fn is_claimed(port: u16) -> bool {
    CLAIMED.lock().unwrap().contains(&port)
}

/// Политика программы — то, что видит счёт процессора.
pub struct Policy {
    pub name: String,
    pub manifest: Option<()>,
    pub control: Option<()>,
    pub budget: Budget,
}

pub struct Budget {
    pub cpu_percent: u32,
}

pub struct Spec {
    pub tls: bool,
    pub acme: bool,
}

impl Policy {
    pub fn test(name: &str, cpu_percent: u32) -> Self {
        Self { name: name.into(), manifest: Some(()), control: None, budget: Budget { cpu_percent } }
    }

    pub fn is_http(&self) -> bool {
        false
    }

    pub fn is_ssh(&self) -> bool {
        false
    }

    pub fn spec(&self) -> Option<&Spec> {
        None
    }
}

pub fn known_names() -> Vec<&'static str> {
    Vec::new()
}
