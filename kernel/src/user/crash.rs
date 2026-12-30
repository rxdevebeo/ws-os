//! Отчёт о падении программы: причина (исключение, сигнал, вызов вне
//! профиля), место и стек вызовов — в лог и в `ps` (п. 1).
//!
//! Из памяти программы в отчёт идут только адреса кода, файлом и смещением
//! (`addr2line -e ФАЙЛ СМЕЩЕНИЕ` на машине сборки): ни регистров, ни данных
//! стека — там могут быть секреты, а лог уходит наружу.

use super::{Fault, Process, Thread};
use crate::sync::IrqMutex;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use wsos_logrec::Level;
use wsos_sigframe::backtrace::{self, Memory};

/// Программ, чьи последние падения помнятся.
const KEEP: usize = 32;

struct Crash {
    name: String,
    unix_us: u64,
    /// Падений с загрузки.
    count: u64,
    cause: String,
    stack: String,
}

/// Последнее падение каждой программы; новые — в конце.
static CRASHES: IrqMutex<Vec<Crash>> = IrqMutex::new("crash reports", Vec::new());

impl Memory for &Process {
    fn word(&mut self, addr: u64) -> Option<u64> {
        let mut b = [0; 8];
        self.space.lock().read(addr, &mut b).ok()?;
        Some(u64::from_le_bytes(b))
    }

    fn is_code(&mut self, addr: u64) -> bool {
        self.space.lock().vma_at(addr).is_some_and(|v| v.prot.exec)
    }

    fn before(&mut self, addr: u64) -> Option<[u8; 8]> {
        let mut b = [0; 8];
        let at = addr.checked_sub(8)?;
        self.space.lock().read(at, &mut b).ok()?;
        Some(b)
    }
}

/// Стек вызовов строкой: `файл+смещение`, `?` — найден просмотром стека.
/// Код вне файлов (JIT) — без адреса: он ничего не скажет.
fn stack(proc: &Process, rip: u64, rsp: u64, rbp: u64) -> String {
    let mut out = String::new();
    let mut mem = proc;
    let mut anonymous = false;
    for f in backtrace::walk(rip, rsp, rbp, &mut mem) {
        let image = proc.space.lock().image_at(f.addr);
        // Подряд идущие кадры JIT — одна запись.
        if image.is_none() && core::mem::replace(&mut anonymous, true) {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        if !f.sure {
            out.push('?');
        }
        match image {
            Some((path, off)) => {
                anonymous = false;
                let _ = write!(out, "{path}+{off:#x}");
            }
            None => out.push_str("[anonymous]"),
        }
    }
    out
}

/// Выход по решению ядра: остановка машины, перезапуск, смена выпуска, срок
/// задания, карантин.
fn expected(proc: &Process) -> bool {
    super::shutting_down()
        || proc.restart_requested()
        || proc.ended_by_kernel()
        || (crate::apps::retired(proc.policy.generation)
            && !crate::apps::kept(&proc.policy.name, proc.policy.generation))
}

/// Падение потока `t`: причина предупреждением в лог, затем [`attach`].
pub fn thread(t: &Thread, cause: &str, code: bool, at: Option<&Fault>) {
    super::serial::record(
        Some(Level::Warning),
        "user",
        format_args!("{}[{}]: {cause}, thread {}", t.proc.name, t.proc.pid, t.tid),
        // В причине — имя отображённого файла, его выбрала программа.
        &[(wsos_logrec::QUOTES, true.into())],
    );
    attach(t, cause, code, at);
}

/// Стек упавшего потока в лог и отчёт для `ps`; причину в лог пишет
/// вызывающий. `at` — исключение, если стек надо брать с его места, а не с
/// текущего; `code` — `false`, если упало не из-за кода программы (сигнал
/// извне) и стек ни о чём не говорит.
pub fn attach(t: &Thread, cause: &str, code: bool, at: Option<&Fault>) {
    let proc = &*t.proc;
    // Стек — один на процесс: остальные потоки падают следом.
    if proc
        .crashed
        .swap(true, core::sync::atomic::Ordering::AcqRel)
        || crate::memory::heap_low()
    {
        return;
    }
    let (rip, rsp, rbp) = match at {
        Some(f) => (f.rip, f.rsp, f.rbp),
        None => (t.ctx.rip, t.ctx.rsp, t.ctx.gprs.rbp),
    };
    let stack = if code {
        stack(proc, rip, rsp, rbp)
    } else {
        String::new()
    };
    if !stack.is_empty() {
        log_quoting!("user", "{}[{}]: stack: {stack}", proc.name, proc.pid);
    }
    note(proc, cause, stack);
}

/// Процесс вышел с кодом `code`: без отчёта — программа решила сама.
/// Процессы SSH ядро снимает само, когда кончилось
/// соединение.
pub fn exited(proc: &Process, code: i32) {
    let service = proc.policy.is_ssh();
    if code != 0
        && !service
        && !proc.crashed.load(core::sync::atomic::Ordering::Acquire)
        && !expected(proc)
    {
        note(
            proc,
            &alloc::format!("exited with code {code}"),
            String::new(),
        );
    }
}

fn note(proc: &Process, cause: &str, stack: String) {
    if expected(proc) {
        return;
    }
    let mut crashes = CRASHES.lock();
    let count = match crashes.iter().position(|c| c.name == proc.name) {
        Some(i) => crashes.remove(i).count + 1,
        None => 1,
    };
    if crashes.len() >= KEEP {
        crashes.remove(0);
    }
    crashes.push(Crash {
        name: proc.name.clone(),
        unix_us: crate::clock::now_unix_us(),
        count,
        cause: String::from(cause),
        stack,
    });
}

/// Причина последнего падения `name`, если оно случилось после `unix_us`.
pub fn since(name: &str, unix_us: u64) -> Option<String> {
    let crashes = CRASHES.lock();
    let c = crashes.iter().find(|c| c.name == name && c.unix_us >= unix_us)?;
    Some(c.cause.clone())
}

/// Хвост `ps`: последнее падение каждой программы с загрузки.
pub fn report(out: &mut String) {
    let crashes = CRASHES.lock();
    if crashes.is_empty() {
        return;
    }
    out.push_str("last crash of each program since boot:\n");
    for c in crashes.iter() {
        let _ = writeln!(
            out,
            "  {} {} (crashes: {}): {}",
            crate::clock::format(c.unix_us),
            c.name,
            c.count,
            c.cause
        );
        if !c.stack.is_empty() {
            let _ = writeln!(out, "    stack: {}", c.stack);
        }
    }
}

/// Имя сигнала, который завершает процесс.
pub fn signal_name(sig: u32) -> &'static str {
    match sig {
        1 => "SIGHUP",
        2 => "SIGINT",
        3 => "SIGQUIT",
        4 => "SIGILL",
        5 => "SIGTRAP",
        6 => "SIGABRT",
        7 => "SIGBUS",
        8 => "SIGFPE",
        9 => "SIGKILL",
        10 => "SIGUSR1",
        11 => "SIGSEGV",
        12 => "SIGUSR2",
        13 => "SIGPIPE",
        14 => "SIGALRM",
        15 => "SIGTERM",
        31 => "SIGSYS",
        _ => "other",
    }
}
