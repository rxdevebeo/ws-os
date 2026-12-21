//! Заглушка пробного выпуска: отказы, которые ядро относит к пробе.

use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrialDenial {
    Syscall,
    Outbound,
}

static DENIALS: Mutex<Vec<(String, TrialDenial)>> = Mutex::new(Vec::new());

pub fn trial_denial(name: &str, kind: TrialDenial) {
    DENIALS.lock().unwrap().push((name.to_owned(), kind));
}

pub fn denials() -> Vec<(String, TrialDenial)> {
    DENIALS.lock().unwrap().clone()
}

pub fn reset() {
    DENIALS.lock().unwrap().clear();
}
