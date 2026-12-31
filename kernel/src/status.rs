//! Сводка машины одной командой: `status` и `status --json`.
//!
//! В сводке только имена и числа ядра: ни строк посетителей, ни вывода
//! программ. Её читают `wsos`, CI и ИИ-агент, и чужому тексту там не место.
//!
//! `revision` — номер состояния: растёт с каждым изменением, от которого
//! зависит решение человека (выпуск, правила, ключи, секреты, карантин,
//! программы, проблемы). Счётчики, время и номера процессов его не меняют.
//! Номер считается с загрузки, поэтому сравнивают его вместе с `boot_id`.

use crate::sync::IrqMutex;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering};
use wsos_manifest::json::Json;

/// Почему машина нездорова.
pub struct Problem {
    /// Постоянное имя причины — список в docs/technical/CONSOLE.md.
    pub code: &'static str,
    pub program: Option<String>,
    pub text: String,
}

impl Problem {
    pub fn new(code: &'static str, text: impl Into<String>) -> Problem {
        Problem {
            code,
            program: None,
            text: text.into(),
        }
    }

    /// Причина в программе `name`: имя — и в начале текста.
    pub fn of(code: &'static str, name: &str, text: impl core::fmt::Display) -> Problem {
        Problem {
            code,
            program: Some(String::from(name)),
            text: alloc::format!("{name}: {text}"),
        }
    }

    /// С какой команды начать разбор.
    fn next(&self) -> &'static str {
        match self.code {
            "recovery" | "data-format" | "manifest" | "migration" => "boot",
            "error-rate" => "trace errors",
            "trial-held" => "release",
            "volume-full" => "volume snapshots",
            "certificate" => "tls",
            "vault-locked" | "tpm-required" | "disk-encryption" => "vault",
            "not-saved" => "volume status",
            _ => "log",
        }
    }
}

/// Причины одной строкой, для лога и журнала.
pub fn join(problems: &[Problem]) -> String {
    let texts: Vec<&str> = problems.iter().map(|p| p.text.as_str()).collect();
    texts.join("; ")
}

static REVISION: AtomicU64 = AtomicU64::new(1);
/// Отпечаток состояния, для которого посчитан `REVISION`.
static SEEN: IrqMutex<u64> = IrqMutex::new("status revision", 0);
static BOOT_ID: IrqMutex<Option<String>> = IrqMutex::new("boot id", None);

/// Случайное имя этой загрузки.
pub fn boot_id() -> String {
    BOOT_ID
        .lock()
        .get_or_insert_with(|| {
            let mut nonce = [0u8; 16];
            if crate::rng::fill(&mut nonce).is_err() {
                return alloc::format!("{:032x}", crate::clock::now_unix_us());
            }
            alloc::format!("{:032x}", u128::from_be_bytes(nonce))
        })
        .clone()
}

/// Изменяющие команды консоли мимо выполняемого плана (`proposals.rs`).
static ACTS: AtomicU64 = AtomicU64::new(0);

pub fn acted() {
    ACTS.fetch_add(1, Ordering::AcqRel);
}

pub fn acts() -> u64 {
    ACTS.load(Ordering::Acquire)
}

/// Проблемы словами `код/программа`: что было и что добавилось.
pub fn problem_names() -> Vec<String> {
    let name = |p: &Problem| alloc::format!("{}/{}", p.code, p.program.as_deref().unwrap_or("-"));
    problems().iter().map(name).collect()
}

/// Программы, которые ещё запускаются.
pub fn starting() -> Vec<String> {
    let list = programs();
    let busy = list.into_iter().filter(|p| matches!(p.state, "starting" | "waiting"));
    busy.map(|p| p.name).collect()
}

/// Состояние программы: `running`, `not-ready`…
pub fn program_state(name: &str) -> Option<&'static str> {
    programs().iter().find(|p| p.name == name).map(|p| p.state)
}

/// Запись `kind` журнала: изменение состояния — новый номер. Так считаются
/// и изменения, которых в самой сводке не видно (правила, ключи, секреты).
pub fn recorded(kind: &str) {
    if matches!(
        kind,
        "release"
            | "rules"
            | "keys"
            | "audit-key"
            | "vault-key"
            | "env"
            | "config"
            | "state"
            | "secret"
            | "tls"
            | "quarantine"
            | "quarantine-lift"
            | "migrate"
            | "volume"
            | "db"
            | "files"
            | "boot"
            | "signal"
            | "seal-strict"
            | "seal-drop"
            | "seal-reset"
            | "restart-console"
            | "start-console"
            | "stopped"
    ) {
        REVISION.fetch_add(1, Ordering::AcqRel);
    }
}

struct Program {
    name: String,
    state: &'static str,
    port: Option<u16>,
    instances: u16,
    running: u16,
}

fn programs() -> Vec<Program> {
    let Some(m) = crate::apps::get() else {
        return Vec::new();
    };
    let stopped = crate::user::stopped();
    let blocked = crate::apps::blocked();
    let waiting = crate::apps::waiting();
    let down = crate::readiness::down(crate::apps::live());
    m.programs
        .iter()
        .map(|p| {
            let name = &p.process.name;
            let instances = crate::apps::instances_of(p);
            let running = instances
                .iter()
                .filter(|(n, _)| crate::user::find_process(n).is_some())
                .count();
            let state = if crate::quarantine::on(name) {
                "quarantine"
            } else if crate::boot::recovery() {
                "off"
            } else if blocked.contains(name) {
                "job-failed"
            } else if waiting.iter().any(|(n, _)| n == name) {
                "waiting"
            } else if instances.iter().all(|(n, _)| stopped.contains(n)) {
                "stopped"
            } else if running == 0 {
                "starting"
            } else if down.iter().any(|(n, _)| n == name) {
                "not-ready"
            } else if running < instances.len() {
                "partial"
            } else {
                "running"
            };
            Program {
                name: name.clone(),
                state,
                port: p.port,
                instances: instances.len() as u16,
                running: running as u16,
            }
        })
        .collect()
}

fn problems() -> Vec<Problem> {
    let mut bad = crate::boot::monitor_health();
    if crate::metrics::BOOT_TRIAL_HELD.get() != 0 {
        bad.push(Problem::new(
            "trial-held",
            "the trial release is not confirmed automatically (the reason is in the log): then release confirm or release cancel",
        ));
    }
    let unsaved = crate::state::unsaved();
    if !unsaved.is_empty() {
        bad.push(Problem::new(
            "not-saved",
            alloc::format!(
                "changes from the console are not on the data volume and last until reboot: {} (repeat the command to save them)",
                unsaved.join(", ")
            ),
        ));
    } else if crate::quarantine::any() && !crate::volume::mounted() {
        bad.push(Problem::new(
            "not-saved",
            "no data volume: the quarantine lasts until reboot",
        ));
    }
    let damaged = crate::volume::damaged();
    if !damaged.is_empty() {
        let first: Vec<&str> = damaged.iter().take(5).map(String::as_str).collect();
        bad.push(Problem::new(
            "volume-files-damaged",
            alloc::format!(
                "{} files of the volume have damaged blocks and answer EIO: {}{} (restore them from a copy, or delete)",
                damaged.len(),
                first.join(", "),
                if damaged.len() > first.len() { ", ..." } else { "" }
            ),
        ));
    }
    let refused = crate::volume::refused();
    if !refused.is_empty() {
        bad.push(Problem::new(
            "volume-files-refused",
            alloc::format!(
                "system files of the volume without a valid signature are ignored: {} (see log); setting the values again writes them signed",
                refused.join(", ")
            ),
        ));
    }
    bad
}

/// Номер состояния. Что меняется без записи в журнал (упавшая программа,
/// заполненный том), замечается здесь.
fn revision(programs: &[Program], problems: &[Problem]) -> u64 {
    let mut state = Json::default();
    state.obj(crate::release::json);
    state.obj(crate::vaultkey::json);
    let mut text = state.end();
    for p in programs {
        let _ = write!(text, "{}={};", p.name, p.state);
    }
    for p in problems {
        let _ = write!(text, "{}/{};", p.code, p.program.as_deref().unwrap_or("-"));
    }
    // FNV-1a: отличить состояния, а не защититься от подбора.
    let hash = text.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    });
    let mut seen = SEEN.lock();
    if core::mem::replace(&mut *seen, hash) != hash {
        REVISION.fetch_add(1, Ordering::AcqRel);
    }
    REVISION.load(Ordering::Acquire)
}

/// Номер состояния сейчас.
pub fn current_revision() -> u64 {
    revision(&programs(), &problems())
}

/// `program web: running, 2 of 2` — или что такой программы нет.
pub fn program_line(name: &str) -> String {
    match programs().iter().find(|p| p.name == name) {
        Some(p) => alloc::format!(
            "program {}: {}, {} of {} running",
            p.name,
            p.state,
            p.running,
            p.instances
        ),
        None => String::from("there is no such program"),
    }
}

fn health(problems: &[Problem]) -> &'static str {
    if crate::boot::recovery() {
        "recovery"
    } else if problems.is_empty() {
        "ok"
    } else {
        "unhealthy"
    }
}

/// Состояния программ — полем `programs` ответа.
pub fn programs_json(j: &mut Json) {
    list(j, &programs());
}

fn list(j: &mut Json, programs: &[Program]) {
    j.key("programs").arr(|j| {
        for p in programs {
            j.obj(|j| {
                j.key("name").str(&p.name).key("state").str(p.state);
                j.key("instances").num(p.instances);
                j.key("running").num(p.running);
                j.key("port");
                match p.port {
                    Some(port) => j.num(port),
                    None => j.null(),
                };
            });
        }
    });
}

/// `status --json`.
pub fn json() -> String {
    let (programs, problems) = (programs(), problems());
    let mut j = Json::answer();
    j.key("boot_id").str(&boot_id());
    j.key("revision").num(revision(&programs, &problems));
    j.key("version").str(crate::about::VERSION);
    j.key("build").obj(crate::about::json);
    j.key("image").str(&crate::boot::image_id());
    j.key("unix_time")
        .num(crate::clock::now_unix_us() / 1_000_000);
    j.key("uptime_s").num(crate::time::uptime_us() / 1_000_000);
    j.key("health").str(health(&problems));
    j.key("release").obj(crate::release::json);
    j.key("vault").obj(crate::vaultkey::json);
    j.key("journal").str(crate::audit::state_name());
    list(&mut j, &programs);
    j.key("problems").arr(|j| {
        for p in &problems {
            j.obj(|j| {
                j.key("code").str(p.code);
                j.key("program").opt(p.program.as_deref());
                j.key("text").str(&p.text);
                j.key("next").str(p.next());
            });
        }
    });
    j.end()
}

/// `status`: то же для человека.
pub fn text() -> String {
    let (programs, problems) = (programs(), problems());
    let mut t = String::new();
    let _ = writeln!(
        t,
        "health {}, revision {}, up {} s",
        health(&problems),
        revision(&programs, &problems),
        crate::time::uptime_us() / 1_000_000
    );
    let _ = writeln!(t, "release {}", crate::release::summary());
    let _ = writeln!(t, "{}", crate::vaultkey::summary());
    match crate::audit::state_name() {
        "no-key" => t.push_str("journal: WARNING: off, there is no key (audit rekey < KEY)\n"),
        "image-key" => t.push_str("journal: WARNING: its first key is in the image (audit rekey < KEY)\n"),
        _ => {}
    }
    for p in &programs {
        let _ = writeln!(
            t,
            "{:<16} {:<11} {} of {}",
            p.name, p.state, p.running, p.instances
        );
    }
    for p in &problems {
        let _ = writeln!(t, "{}: {} (see {})", p.code, p.text, p.next());
    }
    for line in crate::apps::get().map(crate::configs::notes).unwrap_or_default() {
        let _ = writeln!(t, "config {line} (see config)");
    }
    t
}
