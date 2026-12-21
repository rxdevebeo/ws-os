//! Host-утилита:
//! `wsos-image [--bios | --secure-boot <ключи>] <ядро.elf> <образ.img> [ramdisk.img]`.
//! Создаёт загрузочный образ с загрузчиком, ядром и, если указан, ramdisk:
//! по умолчанию GPT с разделом EFI (UEFI), с `--bios` — MBR для BIOS.
//! Многие VPS на KVM (SeaBIOS) грузятся только через BIOS.
//!
//! `--secure-boot` — каталог с `db.key` и `db.crt` (`tools/secure-boot-keys.sh`):
//! загрузчик UEFI с суммами ядра и ramdisk внутри подписывает `sbsign`.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use anyhow::{Context, bail};

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let bios = args.first().is_some_and(|a| a == "--bios");
    if bios {
        args.remove(0);
    }
    let mut keys = None;
    if !bios && args.len() >= 2 && args[0] == "--secure-boot" {
        keys = Some(PathBuf::from(args.remove(1)));
        args.remove(0);
    }
    let (kernel, out, ramdisk) = match args.as_slice() {
        [kernel, out] => (kernel, out, None),
        [kernel, out, ramdisk] => (kernel, out, Some(PathBuf::from(ramdisk))),
        _ => {
            eprintln!(
                "использование: wsos-image [--bios | --secure-boot <ключи>] <ядро.elf> <образ.img> [ramdisk.img]"
            );
            return ExitCode::from(2);
        }
    };
    let (kernel, out) = (PathBuf::from(kernel), PathBuf::from(out));
    let result = if bios {
        build_bios(&kernel, &out, ramdisk.as_deref())
    } else {
        build_uefi(&kernel, &out, ramdisk.as_deref(), keys)
    };
    if let Err(err) = result {
        eprintln!("не удалось создать образ {}: {err:#}", out.display());
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn build_uefi(
    kernel: &Path,
    out: &Path,
    ramdisk: Option<&Path>,
    keys: Option<PathBuf>,
) -> anyhow::Result<()> {
    let mut boot = bootloader::UefiBoot::new(kernel);
    if let Some(ramdisk) = ramdisk {
        boot.set_ramdisk(ramdisk);
    }
    if let Some(keys) = keys {
        let work = out.with_extension("efi");
        boot.set_signer(Box::new(move |loader| sign(&loader, &keys, &work)));
    }
    boot.create_disk_image(out)
}

/// Подписывает загрузчик ключом `db` владельца; `work` — временный файл рядом
/// с образом.
fn sign(loader: &[u8], keys: &Path, work: &Path) -> anyhow::Result<Vec<u8>> {
    std::fs::write(work, loader).with_context(|| format!("{}", work.display()))?;
    let signed = work.with_extension("signed.efi");
    let status = Command::new("sbsign")
        .arg("--key")
        .arg(keys.join("db.key"))
        .arg("--cert")
        .arg(keys.join("db.crt"))
        .arg("--output")
        .arg(&signed)
        .arg(work)
        .status()
        .context("sbsign (пакет sbsigntool)")?;
    if !status.success() {
        bail!("sbsign не подписал загрузчик ключом из {}", keys.display());
    }
    let bytes = std::fs::read(&signed)?;
    std::fs::remove_file(&signed)?;
    std::fs::remove_file(work)?;
    Ok(bytes)
}

fn build_bios(kernel: &Path, out: &Path, ramdisk: Option<&Path>) -> anyhow::Result<()> {
    let mut boot = bootloader::BiosBoot::new(kernel);
    if let Some(ramdisk) = ramdisk {
        boot.set_ramdisk(ramdisk);
    }
    boot.create_disk_image(out)
}
