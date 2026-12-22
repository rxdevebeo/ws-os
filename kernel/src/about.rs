//! Что это за сборка: версия, коммит, дата, номера соглашений. Коммит и дату
//! даёт `tools/build-id.sh`; ядро, собранное без него, честно говорит
//! `unknown`: по версии одной не видно, из каких исходников машина.
use alloc::string::String;
use core::fmt::Write;
use wsos_manifest::{base, contracts};
use wsos_manifest::json::Json;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

const fn known(value: Option<&'static str>) -> &'static str {
    match value {
        Some(v) if !v.is_empty() => v,
        _ => "unknown",
    }
}

/// Коммит, 40 знаков; `+dirty` — исходники правлены после него.
pub const COMMIT: &str = known(option_env!("WSOS_COMMIT"));
/// День коммита по UTC, а не сборки: одинаковые исходники дают одинаковое ядро.
pub const DATE: &str = known(option_env!("WSOS_COMMIT_DATE"));

/// Эпоха безопасности этого ядра; `WSOS_OS_EPOCH` при сборке — для тестов.
pub const EPOCH: u32 = match option_env!("WSOS_OS_EPOCH") {
    Some(text) if !text.is_empty() => match u32::from_str_radix(text, 10) {
        Ok(n) => n,
        Err(_) => panic!("WSOS_OS_EPOCH is not a number"),
    },
    _ => contracts::EPOCH,
};

/// Откуда работающее ядро: `image` или слот выпуска.
fn origin() -> &'static str {
    match crate::chain::chosen().map(|c| c.slot) {
        None => "image",
        Some(0) => "slot A",
        Some(_) => "slot B",
    }
}

/// Среды базы работающего выпуска ([`base::FILE`]): файл из самого выпуска,
/// а не тот, что программа положила на его место.
fn runtimes() -> alloc::vec::Vec<base::Runtime<'static>> {
    let text: &'static [u8] = match crate::fs::lookup(crate::apps::live(), "/", base::FILE, false) {
        Ok((_, node)) => match node.kind {
            crate::fs::Kind::File(text) => text,
            _ => &[],
        },
        Err(_) => &[],
    };
    base::parse(&text[..text.len().min(base::MAX)]).runtimes
}

/// Поле `build` ответа `status --json`.
pub fn json(j: &mut Json) {
    j.key("commit").str(COMMIT);
    j.key("date").str(DATE);
    j.key("kernel_from").str(origin());
    j.key("epoch").num(EPOCH);
    j.key("base").arr(|j| {
        for r in runtimes() {
            j.obj(|j| {
                j.key("name").str(r.name);
                j.key("version").str(r.version);
                j.key("revision").num(r.revision);
            });
        }
    });
    j.key("contracts").obj(|j| {
        for (name, number) in contracts::ALL {
            j.key(name).num(number);
        }
    });
}

/// Команда `version`.
pub fn text() -> String {
    let mut t = String::new();
    let _ = writeln!(t, "WS-OS {VERSION}");
    let _ = writeln!(t, "kernel: commit {COMMIT}, {DATE}, from {}", origin());
    let _ = writeln!(t, "image: {}", crate::boot::image_id());
    let _ = writeln!(t, "release: {}", crate::release::summary());
    let runtimes = runtimes();
    let _ = write!(t, "base:{}", if runtimes.is_empty() { " no named runtimes" } else { "" });
    for (i, r) in runtimes.iter().enumerate() {
        let sep = if i == 0 { "" } else { "," };
        let _ = write!(t, "{sep} {} {} r{}", r.name, r.version, r.revision);
    }
    t.push('\n');
    let _ = write!(t, "contracts:");
    for (i, (name, number)) in contracts::ALL.into_iter().enumerate() {
        let _ = write!(t, "{} {name} {number}", if i == 0 { "" } else { "," });
    }
    let _ = writeln!(t, "\nsecurity epoch: {EPOCH}");
    let _ = writeln!(t, "drivers: {}", crate::drivers::built());
    t
}
