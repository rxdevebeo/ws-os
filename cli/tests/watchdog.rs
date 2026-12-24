//! `wsos watchdog` на подписанном логе и местном ответчике: их делает Python.
#![cfg(unix)]

#[test]
fn a_server_from_outside() {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/watchdog.py");
    let status = std::process::Command::new("python3")
        .args(["-I", script])
        .env("WSOS", env!("CARGO_BIN_EXE_wsos"))
        .status();
    match status {
        Ok(s) => assert!(s.success()),
        Err(e) => eprintln!("skip: python3: {e}"),
    }
}
