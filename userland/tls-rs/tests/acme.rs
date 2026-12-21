//! Хостовые сценарии запуска `wsos-acme`: занятый порт проверки HTTP-01 и
//! недоступный файл корня завершают процесс с сообщением и кодом 1.

#![cfg(unix)]

use std::net::TcpListener;
use std::process::Command;

/// Профилировка llvm-cov: дочерний процесс получает тот же файл счётчиков
/// (после `env_clear`), иначе оставляет `default_*.profraw` в рабочем каталоге.
fn command() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wsos-acme"));
    cmd.env_clear();
    if let Some(path) = std::env::var_os("LLVM_PROFILE_FILE") {
        cmd.env("LLVM_PROFILE_FILE", path);
    }
    cmd
}

#[test]
fn exits_with_error_when_challenge_port_is_busy() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let output = command().env("PORT", port.to_string()).output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(&format!("wsos-acme: cannot listen on 127.0.0.1:{port}: ")),
        "{stdout}"
    );
    drop(listener);
}

#[test]
fn exits_with_error_when_ca_file_is_missing() {
    let missing =
        std::env::temp_dir().join(format!("wsos-acme-missing-ca-{}.pem", std::process::id()));
    let _ = std::fs::remove_file(&missing);
    let output = command()
        .env("PORT", "0")
        .env("ACME_CA_FILE", &missing)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(&format!("wsos-acme: ACME_CA_FILE {}: ", missing.display())),
        "{stdout}"
    );
}
