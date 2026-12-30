#[path = "../../kernel/src/audit/accesses.rs"]
pub mod accesses;

use core::net::IpAddr;
use std::sync::Mutex;

static RECORDS: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

pub fn ip(addr: IpAddr) -> String {
    format!("{addr}")
}

pub fn record(kind: &str, text: &str) {
    RECORDS
        .lock()
        .unwrap()
        .push((kind.to_owned(), text.to_owned()));
}

pub fn records() -> Vec<(String, String)> {
    RECORDS.lock().unwrap().clone()
}

pub fn reset() {
    RECORDS.lock().unwrap().clear();
}
