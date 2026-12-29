//! `tools/files-backup.py`: копии `/files` на приёмнике, сервер — сценарий.
#![cfg(unix)]

#[test]
fn copies_of_files() {
    let python = std::process::Command::new("python3").arg("--version").status();
    if !python.is_ok_and(|s| s.success()) {
        eprintln!("skip: no python3");
        return;
    }
    let here = env!("CARGO_MANIFEST_DIR");
    let status = std::process::Command::new("python3")
        .args(["-I", &format!("{here}/tests/files_backup.py")])
        .env("SCRIPT", format!("{here}/../tools/files-backup.py"))
        .status()
        .unwrap();
    assert!(status.success());
}
