//! `wsos backups` на настоящих архивах и базах SQLite: их делает Python.
#![cfg(unix)]

#[test]
fn copies_with_history() {
    let sqlite = std::process::Command::new("python3").args(["-I", "-c", "import sqlite3"]).status();
    if !sqlite.is_ok_and(|s| s.success()) {
        eprintln!("skip: no python3 with sqlite3");
        return;
    }
    let status = std::process::Command::new("python3")
        .args(["-I", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/backups.py")])
        .env("WSOS", env!("CARGO_BIN_EXE_wsos"))
        .status()
        .unwrap();
    assert!(status.success());
}
