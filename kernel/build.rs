//! Процессы SSH (`sshd`) и HTTP (`httpd`) — программы кольца 3, встроенные в
//! ядро: консоль работает и в режиме восстановления, без rootfs. Собираются здесь, чтобы
//! любая сборка ядра (`cargo check`, clippy, tools/build.sh) была полной.
//! Свой каталог сборки: каталог ядра занят внешним cargo.
use std::path::{Path, PathBuf};
use std::process::Command;

const TARGET: &str = "x86_64-unknown-none";

fn main() {
    println!("cargo:rustc-check-cfg=cfg(wsos_retpoline)");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    for path in [
        "sshd",
        "sshmon",
        "httpd",
        "gateway/src",
        "http1/src",
        "h2/src",
        "manifest/src",
        "respcache/src",
        "web/src",
        "control/src",
        "runq/src",
        "userland/src/lib.rs",
        "vendor/sunset/src",
        "Cargo.lock",
    ] {
        println!("cargo:rerun-if-changed={}", root.join(path).display());
    }
    // <target>/<тройка>/<профиль>/build/wsos-kernel-…/out
    let out = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let dir = out.ancestors().nth(5).unwrap().join("ring3");
    // Другая программа вместо sshd — для tools/test-ssh-hostile.sh, вместо
    // процесса HTTP — так же.
    embed(root, &dir, "wsos-sshd", "WSOS_SSHD");
    embed(root, &dir, "wsos-httpd", "WSOS_HTTPD");
}

/// Собирает программу кольца 3 `package` и отдаёт её путь ядру в переменной
/// `name`; `<name>_ELF` — взять готовую.
fn embed(root: &Path, dir: &Path, package: &str, name: &str) {
    println!("cargo:rerun-if-env-changed={name}_ELF");
    if let Ok(elf) = std::env::var(format!("{name}_ELF")) {
        println!("cargo:rerun-if-changed={elf}");
        println!("cargo:rustc-env={name}={elf}");
        return;
    }
    let mut cargo = Command::new(std::env::var_os("CARGO").unwrap());
    cargo
        .current_dir(root)
        .args(["build", "--quiet", "--locked", "--release", "-p", package])
        .args(["--target", TARGET])
        // Отладочные данные (профиль release их включает) в ядро не нужны.
        .args(["--config", "profile.release.strip=true"])
        .arg("--target-dir")
        .arg(dir);
    // Обёртка clippy и флаги внешней сборки относятся к ядру.
    for name in [
        "RUSTC",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "CLIPPY_ARGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "RUSTFLAGS",
        "CARGO_BUILD_TARGET",
        "CARGO_TARGET_DIR",
    ] {
        cargo.env_remove(name);
    }
    let status = cargo.status().expect("cargo runs");
    assert!(status.success(), "{package} does not build");
    let elf = dir.join(TARGET).join("release").join(package);
    println!("cargo:rustc-env={name}={}", elf.display());
}
