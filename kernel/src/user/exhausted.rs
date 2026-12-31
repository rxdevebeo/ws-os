//! Какой предел сработал: программа видит только `ENOSPC`, `EMFILE`,
//! `ENOMEM`, `EAGAIN` или `ENOLCK` — одинаковые для её бюджета, соседей и машины.
//! Причина — в логе, с ключом манифеста, занятым и пределом.
//!
//! Зовётся после отказа, без блокировок вызова: исчерпанный предел таким и
//! остаётся. Повторы считает [`denials::limit`]: лог не засыпать.

use super::{Process, denials, syscall};
use crate::fs;
use alloc::format;
use alloc::string::String;
use core::cell::Cell;

const PAGE: u64 = crate::memory::PAGE_SIZE;
/// Больше единиц счёта имя не занимает (`wsos_tmpfs`: путь и цель ссылки).
const LONGEST_NAME: u64 = 33;

pub const ENOSPC: i64 = -28;
const EMFILE: i64 = -24;
const ENOMEM: i64 = -12;
const EAGAIN: i64 = -11;
const ENOBUFS: i64 = -105;
const ENOLCK: i64 = -37;

/// Отказ с кодом `ret` вызова `nr`: сказать, чего не хватило.
#[cold]
#[inline(never)]
pub fn explain(p: &Process, nr: u64, ret: i64) {
    // Процессы вне манифеста (SSH, HTTP): пределы впритык нарочно.
    if p.policy.data.is_none() {
        return;
    }
    match ret {
        ENOSPC => space(p),
        EMFILE => {
            let (open, limit) = {
                let files = p.files.lock();
                (files.open_count(), files.limit)
            };
            if open >= limit {
                used_up(p, "fds", &format!("{open} of {limit}"), "EMFILE");
            }
        }
        EAGAIN if syscall::is_clone(nr) => {
            let (now, limit) = p.thread_limit();
            if now >= limit {
                used_up(p, "threads", &format!("{now} of {limit}"), "EAGAIN");
            } else {
                heap(p, "EAGAIN");
            }
        }
        ENOMEM => {
            // Разрез области и новая область: предел один.
            let areas = p.space.lock().areas_full();
            if let Some(n) = areas {
                let numbers = format!("{n} of {}", super::vm::MAX_VMAS);
                used_up(p, "the number of memory areas", &numbers, "ENOMEM");
            }
            heap(p, "ENOMEM");
        }
        ENOLCK => {
            let most = super::locktable::MAX_LOCKS_PER_PROGRAM;
            let all = super::locktable::MAX_LOCKS;
            let numbers = format!("{most} for a program, {all} for the machine");
            used_up(p, "the number of file locks", &numbers, "ENOLCK");
        }
        ENOBUFS => heap(p, "ENOBUFS"),
        _ => {}
    }
}

/// Стоит ли смотреть на ответ: остальные ошибки о пределах не говорят.
pub fn matters(ret: i64) -> bool {
    matches!(ret, ENOSPC | EMFILE | ENOMEM | EAGAIN | ENOBUFS | ENOLCK)
}

/// Память: запрос `len` байт не поместился в `memory_mib`.
pub fn memory(p: &Process, used: u64, limit: u64, len: u64) {
    if p.policy.data.is_none() {
        return;
    }
    let asked = format!(
        "{} of {} MiB, {} more asked for",
        used / 256,
        limit / 256,
        len.div_ceil(1 << 20)
    );
    used_up(p, "memory_mib", &asked, "ENOMEM");
}

/// Память кончилась при обращении к ней: отказать нечему, процесс убит.
pub fn killed(p: &Process, used: u64, limit: u64) {
    if p.policy.data.is_some() {
        used_up(p, "memory_mib", &format!("{} of {} MiB", used / 256, limit / 256), "SIGKILL");
    }
}

/// Куча ядра: последняя запись на процесс, которая не поместилась.
fn heap(p: &Process, code: &str) {
    let Some(why) = p.heap.take_refused() else {
        return;
    };
    let (used, limit) = (p.heap.usage().0 / 1024, p.heap.limit() / 1024);
    used_up(p, why, &format!("the program holds {used} of {limit} KiB"), code);
}

fn space(p: &Process) {
    let found = Cell::new(false);
    let full = |what: &'static str, numbers: String| {
        found.set(true);
        used_up(p, what, &numbers, "ENOSPC");
    };
    let usage = p.usage();
    let own = |key: &str| {
        usage
            .iter()
            .find(|u| u.budget == key)
            .map_or((0, 0), |u| (u.used, u.limit))
    };
    for key in ["data_mib", "tmp_mib"] {
        let (used, limit) = own(key);
        if limit != 0 && used.saturating_add(PAGE) > limit {
            full(key, fs::mib_of(used, limit));
        }
    }
    let (names, most) = own("data_files");
    if most != 0 && names >= most {
        full("data_files", format!("{names} of {most}"));
    }
    if let Some((used, limit)) = fs::tmp_names(p) {
        full("the number of files in /tmp", format!("{used} of {limit}"));
    }
    if let Some(area) = &p.policy.files
        && let Some((key, used, limit)) = crate::filestore::full(area)
    {
        full(key, format!("{used} of {limit}"));
    }
    if let Some(area) = &p.policy.db
        && let Some((key, used, limit)) = crate::dbstore::full(area)
    {
        full(key, format!("{used} of {limit}"));
    }
    if let Some((what, numbers)) = fs::machine_full(p.policy.data.as_deref(), Some(&p.tmp)) {
        full(what, numbers);
    } else if let Some(numbers) = fs::names_heap(p, false) {
        full("the kernel heap of this machine", numbers);
    }
    // Длинное имя занимает несколько единиц: последним местам его мало.
    if !found.get() && most != 0 && names.saturating_add(LONGEST_NAME) > most {
        full("data_files", format!("{names} of {most}, a long name takes more than one"));
    }
    if !found.get()
        && let Some(numbers) = fs::names_heap(p, true)
    {
        full("the kernel heap of this machine", numbers);
    }
    if !found.get() && denials::limit(&p.policy.name, "space") {
        log!(
            "user",
            "{}[{}]: no room for the request, though no limit is used up: it asks for more than is left (ENOSPC)",
            p.name,
            p.pid
        );
    }
}

fn used_up(p: &Process, what: &'static str, numbers: &str, code: &str) {
    if denials::limit(&p.policy.name, what) {
        log!(
            "user",
            "{}[{}]: {what} is used up: {numbers} ({code})",
            p.name,
            p.pid
        );
    }
}
