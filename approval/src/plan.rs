//! План задачи: короткая последовательность команд и проверки её итога.
//!
//! ```text
//! plan 1
//! goal Перевести web на новую базу
//! state 9f…e1 42
//! release 0123456789abcdef
//! step env set web DB=db2.internal
//! step restart web
//! step reboot
//! check health ok
//! check program web running
//! check release 0123456789abcdef
//! ```
//!
//! Строка — слово и его значение как есть, поэтому кавычек и экранирования
//! нет. Незнакомая строка и комментарий — ошибка: человек видит всё, что
//! подтверждает. Условий, циклов и переменных нет.
//!
//! - `goal` — слова человека; сервер их показывает, но не толкует.
//! - `state` — `boot_id` и `revision` из `status --json`: план годится только
//!   для этого сервера, этой загрузки и этого состояния.
//! - `release` — начало id или SHA-256 выпуска: обязателен, если план включает
//!   или оставляет выпуск.
//! - `step` — то, что можно предложить ([`proposable`]); перезагружающая
//!   команда — только последней.

use crate::proposals::proposable;
use crate::visible;
use alloc::string::String;
use alloc::vec::Vec;
use wsos_manifest::commands::{Call, Id, Stops};

pub const MAX_BYTES: usize = 8 * 1024;
pub const MAX_STEPS: usize = 16;
pub const MAX_CHECKS: usize = 16;
const GOAL: usize = 400;

/// Проверка итога.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    /// Проблем нет.
    Health,
    /// Программа работает.
    Program(String),
    /// Работает выпуск с таким началом id или SHA-256.
    Release(String),
}

impl Check {
    pub fn text(&self) -> String {
        match self {
            Check::Health => "health ok".into(),
            Check::Program(name) => alloc::format!("program {name} running"),
            Check::Release(id) => alloc::format!("release {id}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub goal: String,
    pub boot_id: String,
    pub revision: u64,
    pub release: Option<String>,
    pub steps: Vec<String>,
    pub checks: Vec<Check>,
}

/// Перезагружает ли машину команда.
fn reboots(call: &Call) -> bool {
    call.command.stops == Stops::Machine
}

/// Включает или оставляет ли команда выпуск.
pub fn takes_release(call: &Call) -> bool {
    matches!(call.command.id, Id::ReleaseLive | Id::ReleaseConfirm)
}

fn release_id(text: &str) -> Result<String, String> {
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    if (16..=64).contains(&text.len()) && text.bytes().all(hex) {
        Ok(text.into())
    } else {
        Err("a release is 16 to 64 hex digits of its id or SHA-256".into())
    }
}

fn check(text: &str) -> Result<Check, String> {
    match text.split_whitespace().collect::<Vec<_>>()[..] {
        ["health", "ok"] => Ok(Check::Health),
        ["program", name, "running"] => Ok(Check::Program(name.into())),
        ["release", id] => release_id(id).map(Check::Release),
        _ => Err("a check is: health ok | program NAME running | release ID".into()),
    }
}

fn state(text: &str) -> Result<(String, u64), String> {
    match text.split_whitespace().collect::<Vec<_>>()[..] {
        [boot, revision] if boot.len() == 32 => {
            let revision = revision.parse().map_err(|_| "a revision is a number")?;
            Ok((boot.into(), revision))
        }
        _ => Err("state BOOT_ID REVISION: take both from status --json".into()),
    }
}

impl Plan {
    /// Разбирает и проверяет план; ошибка — с номером строки.
    pub fn parse(text: &str) -> Result<Plan, String> {
        if text.len() > MAX_BYTES {
            return Err(alloc::format!("a plan is at most {MAX_BYTES} bytes"));
        }
        let mut lines = text.lines().zip(1u32..);
        if lines.next().map(|(l, _)| l.trim_end()) != Some("plan 1") {
            return Err("line 1: a plan starts with: plan 1".into());
        }
        let (mut goal, mut at, mut release) = (None, None, None);
        let mut steps: Vec<(String, bool)> = Vec::new();
        let mut checks: Vec<Check> = Vec::new();
        for (line, n) in lines {
            let line = line.trim_end();
            if line.is_empty() {
                continue;
            }
            let place = |e: String| alloc::format!("line {n}: {e}");
            if !line.chars().all(visible) {
                return Err(place("it has characters that do not show".into()));
            }
            let (word, value) = line.split_once(' ').unwrap_or((line, ""));
            let value = value.trim();
            let again = |there: bool| {
                if there {
                    Err(alloc::format!("line {n}: {word} is given twice"))
                } else {
                    Ok(())
                }
            };
            match word {
                "goal" => {
                    again(goal.is_some())?;
                    if value.is_empty() || value.chars().count() > GOAL {
                        return Err(place(alloc::format!("a goal is 1 to {GOAL} characters")));
                    }
                    goal = Some(String::from(value));
                }
                "state" => {
                    again(at.is_some())?;
                    at = Some(state(value).map_err(place)?);
                }
                "release" => {
                    again(release.is_some())?;
                    release = Some(release_id(value).map_err(place)?);
                }
                "step" => {
                    let call = proposable(value).map_err(|e| place(e.text))?;
                    if !checks.is_empty() {
                        return Err(place("steps go before checks".into()));
                    }
                    if steps.last().is_some_and(|s| s.1) {
                        return Err(place("a step that reboots must be the last one".into()));
                    }
                    if steps.len() >= MAX_STEPS {
                        return Err(place(alloc::format!(
                            "a plan has at most {MAX_STEPS} steps"
                        )));
                    }
                    if takes_release(&call) && release.is_none() {
                        return Err(place(alloc::format!(
                            "{} needs a line before the steps: release ID",
                            call.command.words
                        )));
                    }
                    steps.push((call.line.clone(), reboots(&call)));
                }
                "check" => {
                    if checks.len() >= MAX_CHECKS {
                        return Err(place(alloc::format!(
                            "a plan has at most {MAX_CHECKS} checks"
                        )));
                    }
                    checks.push(check(value).map_err(place)?);
                }
                _ => {
                    return Err(place(alloc::format!(
                        "unknown word \"{word}\": a plan has goal, state, release, step, check"
                    )));
                }
            }
        }
        let (boot_id, revision) = at.ok_or("no line: state BOOT_ID REVISION")?;
        if steps.is_empty() {
            return Err("a plan has at least one step".into());
        }
        // Этот том вернётся к снимку: спросить об итоге будет некого.
        let restore = steps
            .last()
            .is_some_and(|s| s.0.starts_with("volume restore"));
        if restore && !checks.is_empty() {
            return Err("no checks after volume restore: look at the server yourself".into());
        }
        Ok(Plan {
            goal: goal.ok_or("no line: goal TEXT")?,
            boot_id,
            revision,
            release,
            steps: steps.into_iter().map(|s| s.0).collect(),
            checks,
        })
    }

    /// Кончается ли план перезагрузкой.
    pub fn reboots(&self) -> bool {
        self.steps
            .last()
            .and_then(|s| proposable(s).ok())
            .is_some_and(|c| reboots(&c))
    }
}

/// Что стало с шагом или проверкой.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    Waiting,
    Running,
    Done,
    Failed,
    /// До него не дошло.
    Skipped,
}

impl Mark {
    pub fn name(self) -> &'static str {
        match self {
            Mark::Waiting => "waiting",
            Mark::Running => "running",
            Mark::Done => "done",
            Mark::Failed => "failed",
            Mark::Skipped => "skipped",
        }
    }
}

/// Отчёт: шаги и проверки по порядку плана.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub steps: Vec<(Mark, String)>,
    pub checks: Vec<(Mark, String)>,
}

impl Report {
    pub fn new(plan: &Plan) -> Report {
        Report {
            steps: alloc::vec![(Mark::Waiting, String::new()); plan.steps.len()],
            checks: alloc::vec![(Mark::Waiting, String::new()); plan.checks.len()],
        }
    }

    /// Дальше ничего не выполняется.
    pub fn stop(&mut self) {
        for (mark, _) in self.steps.iter_mut().chain(&mut self.checks) {
            match mark {
                Mark::Waiting => *mark = Mark::Skipped,
                Mark::Running => *mark = Mark::Failed,
                _ => {}
            }
        }
    }
}

/// Инварианты разбора: для фаззера и тестов.
pub fn run(data: &[u8]) {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    let Ok(plan) = Plan::parse(text) else { return };
    assert!((1..=MAX_STEPS).contains(&plan.steps.len()) && plan.checks.len() <= MAX_CHECKS);
    let last = plan.steps.len() - 1;
    for (i, step) in plan.steps.iter().enumerate() {
        // Разобранный шаг — та же команда, что и в тексте плана.
        let call = proposable(step).expect("a step is proposable");
        assert_eq!(&call.line, step);
        assert!(text.contains(step.as_str()));
        assert!(i == last || !reboots(&call));
        assert!(!takes_release(&call) || plan.release.is_some());
    }
    for s in plan.steps.iter().chain([&plan.goal]) {
        assert!(s.chars().all(visible));
    }
    for c in &plan.checks {
        assert_eq!(check(&c.text()).as_ref(), Ok(c));
    }
}
