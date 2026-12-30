//! Пределы частоты ограниченных ключей; правила — в
//! [`wsos_manifest::limits`]. Счёт — в памяти, а перезагрузки — ещё и в файле
//! на томе: иначе каждая сбрасывала бы свой же предел.

use crate::sync::IrqMutex;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use wsos_manifest::commands::{Code, Command, Refusal};
use wsos_manifest::limits::{Class, Limits, WINDOW_S};

const FILE: &str = "reboots";

static LIMITS: IrqMutex<Limits> = IrqMutex::new("key limits", Limits::new());

fn uptime() -> i64 {
    (crate::time::uptime_us() / 1_000_000).cast_signed()
}

fn unix() -> i64 {
    (crate::clock::now_unix_us() / 1_000_000).cast_signed()
}

/// Перезагрузки прошлых загрузок — с тома (`ssh::spawn`).
pub fn init() {
    let Some(text) = crate::volume::kernel_file(FILE) else {
        return;
    };
    let (up, unix) = (uptime(), unix());
    let mut limits = LIMITS.lock();
    for line in String::from_utf8_lossy(&text).lines() {
        let Some((key, at)) = line.split_once(' ') else {
            continue;
        };
        if let (Some(key), Ok(at)) = (crate::keys::unhex(key), at.parse::<i64>()) {
            // Часы ушли назад — считается как только что.
            let ago = unix.saturating_sub(at).clamp(0, WINDOW_S);
            limits.add(key, Class::Reboot, up - ago);
        }
    }
}

/// Засчитывает команду ограниченного ключа.
pub async fn spend(key: &[u8; 32], command: &Command) -> Result<(), Refusal> {
    let Some(class) = Class::of(command) else {
        return Ok(());
    };
    if let Err(after) = LIMITS.lock().take(key, class, uptime()) {
        let text = alloc::format!(
            "this key has used its {} {} {}: try again in {after} s; an admin key has no limit",
            class.limit(),
            class.name(),
            if class == Class::Read { "a minute" } else { "an hour" }
        );
        return Err(Refusal {
            after_s: Some(after),
            ..Code::RateLimited.with(text)
        });
    }
    if class == Class::Reboot {
        // Без тома предел держится до перезагрузки.
        let _ = crate::volume::write_kernel_file(FILE, render).await;
    }
    Ok(())
}

fn render() -> Vec<u8> {
    let (up, unix) = (uptime(), unix());
    let mut t = String::new();
    for (key, at) in LIMITS.lock().of(Class::Reboot) {
        let _ = writeln!(t, "{} {}", crate::keys::hex(key), unix - (up - at));
    }
    t.into_bytes()
}
