//! Сужение запечатывания с консоли (FAILURES П7): поверх манифеста, до
//! перезагрузки. Расширить нельзя — `seal_keep` только выпуском.
//!
//! - `seal strict P` — вызов, снятый печатью, завершает процесс, а не
//!   отвечает `ENOSYS`;
//! - `seal P drop ВЫЗОВ` — снять исключение `seal_keep`;
//! - `seal reset` — снова как в манифесте.
//!
//! Действует сразу на запущенные процессы программы и на новые: у процесса
//! свои биты (`Process::seal_dropped`, `seal_strict`), чтобы проверка в
//! обработчике вызова шла без лока.

use super::each_process;
use crate::sync::IrqMutex;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::Ordering;

struct Override {
    program: String,
    strict: bool,
    dropped: Vec<String>,
}

static OVERRIDES: IrqMutex<Vec<Override>> = IrqMutex::new("seal overrides", Vec::new());

/// Для нового процесса программы `program`: (строго, снятые исключения —
/// биты номеров).
pub fn initial(program: &str) -> (bool, [u64; 8]) {
    let o = OVERRIDES.lock();
    let Some(o) = o.iter().find(|o| o.program == program) else {
        return (false, [0; 8]);
    };
    (o.strict, bits(&o.dropped))
}

fn bits(calls: &[String]) -> [u64; 8] {
    let mut b = [0u64; 8];
    for nr in calls
        .iter()
        .filter_map(|c| wsos_manifest::profile::number(c))
    {
        b[usize::from(nr / 64)] |= 1 << (nr % 64);
    }
    b
}

/// Программа с `seal = true`.
fn sealed_program(program: &str) -> Result<&'static wsos_manifest::Program, String> {
    crate::apps::get()
        .and_then(|m| {
            m.programs
                .iter()
                .find(|p| p.process.name == program && p.seal)
        })
        .ok_or_else(|| alloc::format!("{program}: no program with seal = true"))
}

fn apply(program: &str) {
    let (strict, dropped) = initial(program);
    each_process(|p| {
        if p.policy.name == program {
            p.seal_strict.store(strict, Ordering::Release);
            for (w, d) in p.seal_dropped.iter().zip(dropped) {
                w.store(d, Ordering::Release);
            }
        }
    });
}

fn with(program: &str, f: impl FnOnce(&mut Override)) {
    let mut o = OVERRIDES.lock();
    let i = match o.iter().position(|o| o.program == program) {
        Some(i) => i,
        None => {
            o.push(Override {
                program: String::from(program),
                strict: false,
                dropped: Vec::new(),
            });
            o.len() - 1
        }
    };
    f(&mut o[i]);
}

/// `seal strict P`.
pub fn strict(program: &str) -> Result<String, String> {
    sealed_program(program)?;
    with(program, |o| o.strict = true);
    apply(program);
    crate::audit::record("seal-strict", program);
    Ok(alloc::format!(
        "{program}: a call the seal removes now ends the process (until reboot; seal reset)\n"
    ))
}

/// `seal P drop ВЫЗОВ`.
pub fn drop_call(program: &str, call: &str) -> Result<String, String> {
    let p = sealed_program(program)?;
    if !p.seal_keep.iter().any(|k| k == call) {
        return Err(alloc::format!(
            "{program}: {call} is not in seal_keep (only exceptions of the manifest can be dropped)"
        ));
    }
    with(program, |o| {
        if !o.dropped.iter().any(|d| d == call) {
            o.dropped.push(String::from(call));
        }
    });
    apply(program);
    crate::audit::record("seal-drop", &alloc::format!("{program} {call}"));
    Ok(alloc::format!(
        "{program}: {call} after start is refused again (until reboot; seal reset)\n"
    ))
}

/// `seal reset`.
pub fn reset() -> String {
    let programs: Vec<String> = OVERRIDES.lock().drain(..).map(|o| o.program).collect();
    for p in &programs {
        apply(p);
    }
    crate::audit::record("seal-reset", "");
    String::from("seal: as in the manifest\n")
}

/// `seal`: программы с печатью, исключения и сужения.
pub fn text() -> String {
    let mut t = String::new();
    let Some(m) = crate::apps::get() else {
        return String::from("no manifest\n");
    };
    let o = OVERRIDES.lock();
    for p in m.programs.iter().filter(|p| p.seal) {
        let name = &p.process.name;
        let over = o.iter().find(|o| o.program == *name);
        let _ = writeln!(
            t,
            "{name}: sealed after start; removed calls: {}, listen and memfd_create end the process; seal_keep: {}{}",
            if over.is_some_and(|o| o.strict) {
                "end the process (seal strict)"
            } else {
                "ENOSYS"
            },
            if p.seal_keep.is_empty() {
                String::from("-")
            } else {
                p.seal_keep.join(" ")
            },
            over.filter(|o| !o.dropped.is_empty())
                .map(|o| alloc::format!(" (dropped from the console: {})", o.dropped.join(" ")))
                .unwrap_or_default()
        );
    }
    if t.is_empty() {
        t.push_str("no program with seal = true\n");
    }
    t
}
