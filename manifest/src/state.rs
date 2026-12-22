//! Желаемое состояние сервера одним файлом (`state export`, `state diff`,
//! `state apply`): всё, что консоль изменила поверх манифеста, — правила
//! доступа, пороги и переменные окружения. Строки — те же команды консоли:
//!
//! ```text
//! wsos state 1
//! allow ssh add 198.51.100.7
//! outbound app del 10.1.0.5:5432
//! signal breach hard_at 3
//! env set app LOG_LEVEL=debug
//! have key SHA256:… admin
//! have secret app DB_PASSWORD
//! end
//! ```
//!
//! Файл описывает состояние целиком: изменения, которого в нём нет, после
//! `state apply` не будет. Поэтому первая и последняя строки обязательны:
//! пустой или оборванный файл — ошибка, а не сброс всех правил. Порядок
//! остальных строк не важен.
//!
//! Строки `have` — то, что файл не меняет: ключи входа, имена секретов,
//! серверы TLS. Их отличия `state diff` показывает, `state apply` не
//! трогает: значения секретов в файле не бывает, а ключи выдаёт только
//! администратор. Файл без таких строк их не сверяет.
//!
//! Правило, которое уже выполнено манифестом (сеть из файла переехала в
//! выпуск), — не ошибка: остаётся замечание ([`Desired::notes`]).

use crate::Manifest;
use crate::envset::{self, Entry};
use crate::overlay::{self, Lists};
use crate::signals::{self, Policies};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

/// Первая строка файла: формат и его версия.
pub const HEADER: &str = "wsos state 1";
/// Последняя строка: файл дошёл целиком.
pub const END: &str = "end";
/// Наибольший файл: все значения `env` наибольшей длины и всё остальное.
pub const MAX_BYTES: usize = 640 * 1024;

/// Изменения поверх манифеста.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    pub lists: Lists,
    /// Путь от списков манифеста к `lists`.
    pub rules: Vec<overlay::Change>,
    pub policies: Policies,
    pub signals: Vec<signals::Change>,
    pub env: Vec<Entry>,
    /// Строки `have`.
    pub facts: Vec<String>,
}

/// Разобранный файл.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Desired {
    pub state: State,
    /// Номера строк, которые уже выполнены манифестом, и сами строки.
    pub notes: Vec<(usize, String)>,
}

/// Чем состояние отличается от желаемого.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Diff {
    /// Строки, которые `state apply` добавит.
    pub add: Vec<String>,
    /// Строки, которые он уберёт.
    pub del: Vec<String>,
    /// Строки `have` файла, которых на сервере нет.
    pub missing: Vec<String>,
    /// То, что на сервере есть, а в файле не названо.
    pub extra: Vec<String>,
    /// Программы, у которых меняется окружение: им нужен перезапуск.
    pub restart: Vec<String>,
}

impl State {
    /// Строки изменений, как в файле.
    fn lines(&self) -> Vec<String> {
        let mut out: Vec<String> = self.rules.iter().map(ToString::to_string).collect();
        out.extend(
            self.signals
                .iter()
                .map(|c| alloc::format!("signal {} {} {}", c.name, c.key, c.value)),
        );
        out.extend(
            self.env
                .iter()
                .map(|e| alloc::format!("env set {} {}={}", e.program, e.name, e.value)),
        );
        out
    }

    /// Текст файла.
    pub fn render(&self) -> String {
        let mut t = alloc::format!(
            "{HEADER}\n# Changes over the manifest; what is not here, state apply removes.\n"
        );
        for line in self.lines() {
            let _ = writeln!(t, "{line}");
        }
        if !self.facts.is_empty() {
            t.push_str("# Compared by state diff, never changed by state apply.\n");
            for fact in &self.facts {
                let _ = writeln!(t, "{fact}");
            }
        }
        let _ = writeln!(t, "{END}");
        t
    }

    /// Что изменит переход к `to`.
    pub fn diff(&self, to: &State) -> Diff {
        let missing_in = |from: &[String], other: &[String]| -> Vec<String> {
            from.iter()
                .filter(|l| !other.contains(l))
                .cloned()
                .collect()
        };
        let (now, then) = (self.lines(), to.lines());
        let mut restart: Vec<String> = Vec::new();
        let changed = |a: &[Entry], b: &[Entry], out: &mut Vec<String>| {
            for e in a.iter().filter(|e| !b.contains(e)) {
                if !out.contains(&e.program) {
                    out.push(e.program.clone());
                }
            }
        };
        changed(&to.env, &self.env, &mut restart);
        changed(&self.env, &to.env, &mut restart);
        let (missing, extra) = if to.facts.is_empty() {
            (Vec::new(), Vec::new())
        } else {
            (
                missing_in(&to.facts, &self.facts),
                missing_in(&self.facts, &to.facts),
            )
        };
        Diff {
            add: missing_in(&then, &now),
            del: missing_in(&now, &then),
            missing,
            extra,
            restart,
        }
    }
}

impl Diff {
    /// `state apply` ничего не изменит.
    pub fn same(&self) -> bool {
        self.add.is_empty() && self.del.is_empty()
    }

    /// Расходятся ли ключи, секреты или серверы TLS.
    pub fn drift(&self) -> bool {
        !self.missing.is_empty() || !self.extra.is_empty()
    }

    /// Для человека: строка на отличие.
    pub fn text(&self) -> String {
        let mut t = String::new();
        for (mark, lines, why) in [
            ("-", &self.del, ""),
            ("+", &self.add, ""),
            ("!", &self.missing, "  (in the file, not on the server)"),
            ("!", &self.extra, "  (on the server, not in the file)"),
        ] {
            for line in lines {
                let _ = writeln!(t, "{mark} {line}{why}");
            }
        }
        if self.same() {
            t.push_str("nothing to change\n");
        }
        if self.drift() {
            t.push_str(
                "keys, secrets and certificates (!) are not changed by state apply: key add, secret set, tls set\n",
            );
        }
        t
    }

    /// Одной строкой — для журнала, не длиннее `max` байт.
    pub fn summary(&self, max: usize) -> String {
        let mut t = alloc::format!("+{} -{}", self.add.len(), self.del.len());
        let del = self.del.iter().map(|l| ("-", l));
        for (mark, line) in del.chain(self.add.iter().map(|l| ("+", l))) {
            if t.len() + line.len() + 4 > max {
                t.push_str("; ...");
                break;
            }
            let _ = write!(t, "; {mark} {line}");
        }
        t
    }
}

/// Разбирает файл целиком над манифестом `m`. Ошибка — все негодные строки
/// с номерами: ни одна не применяется.
pub fn parse(m: &Manifest, text: &str) -> Result<Desired, String> {
    let mut lines = text
        .lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.trim_end_matches('\r')))
        .filter(|(_, l)| !l.trim().is_empty() && !l.starts_with('#'));
    if lines.next().is_none_or(|(_, l)| l.trim() != HEADER) {
        return Err(alloc::format!("the first line must be: {HEADER}"));
    }
    let mut body: Vec<(usize, &str)> = lines.collect();
    if body.pop().is_none_or(|(_, l)| l.trim() != END) {
        return Err(alloc::format!(
            "the last line must be: {END} (is the file cut off?)"
        ));
    }
    let base = Lists::from_manifest(m);
    let mut errors: Vec<(usize, String)> = Vec::new();
    let mut notes = Vec::new();
    let mut rules: Vec<(usize, overlay::Change)> = Vec::new();
    let mut thresholds: Vec<(usize, signals::Change)> = Vec::new();
    let mut env: Vec<Entry> = Vec::new();
    let mut facts: Vec<String> = Vec::new();
    for (n, line) in body {
        let word = line.split_whitespace().next().unwrap_or("");
        let done: Result<(), &'static str> = match word {
            "allow" | "outbound" | "noexec" => overlay::Change::parse(line).and_then(|c| {
                if rules.iter().any(|(_, x)| x.same_item(&c)) {
                    return Err("this rule is already named in the file");
                }
                if base.holds(&c) {
                    notes.push((n, c.to_string()));
                } else {
                    rules.push((n, c));
                }
                Ok(())
            }),
            "signal" => signals::Change::parse(line, &m.signals).and_then(|c| {
                if thresholds
                    .iter()
                    .any(|(_, x)| x.name == c.name && x.key == c.key)
                {
                    return Err("this threshold is already named in the file");
                }
                thresholds.push((n, c));
                Ok(())
            }),
            "env" => {
                let rest = line.trim_start().strip_prefix("env").unwrap_or("");
                envset::Change::parse(rest).and_then(|c| match &c {
                    envset::Change::Del { .. } => {
                        Err("the file names values, not removals: leave the line out")
                    }
                    envset::Change::Set(e)
                        if env
                            .iter()
                            .any(|x| x.program == e.program && x.name == e.name) =>
                    {
                        Err("this variable is already named in the file")
                    }
                    envset::Change::Set(_) => envset::apply(m, &mut env, &c),
                })
            }
            "have" => {
                let fact = line.split_whitespace().collect::<Vec<_>>().join(" ");
                let known = ["have key ", "have secret ", "have tls ", "have config "];
                if known.iter().any(|k| fact.starts_with(k)) {
                    if !facts.contains(&fact) {
                        facts.push(fact);
                    }
                    Ok(())
                } else {
                    Err("have key, have secret, have tls or have config")
                }
            }
            _ => Err("allow, outbound, noexec, signal, env set or have"),
        };
        if let Err(e) = done {
            errors.push((n, alloc::format!("{e}: {line}")));
        }
    }
    let mut lists = base.clone();
    settle(&mut lists, rules, Lists::apply, &mut errors);
    let mut thresholds_now = (m.signals.clone(), Vec::new());
    settle(
        &mut thresholds_now,
        thresholds,
        |(p, changes), c| signals::apply(p, changes, c.clone()),
        &mut errors,
    );
    let (policies, signals) = thresholds_now;
    let rules = overlay::compact(&base, &lists);
    if !errors.is_empty() {
        errors.sort();
        let text: Vec<String> = errors
            .iter()
            .map(|(n, e)| alloc::format!("line {n}: {e}"))
            .collect();
        return Err(text.join("\n"));
    }
    let rules = rules.ok_or("the rules of the file do not form a valid list")?;
    if rules.len() > overlay::MAX_CHANGES {
        return Err(String::from(
            "too many rules over the manifest (256): put them into a release",
        ));
    }
    Ok(Desired {
        state: State {
            lists,
            rules,
            policies,
            signals,
            env,
            facts,
        },
        notes,
    })
}

/// Применяет изменения в том порядке, в котором они принимаются: порядок
/// строк файла не важен (последнюю сеть не убрать, пока не добавлена
/// другая). Что не принимается ни в каком порядке — в `errors`.
fn settle<S: Clone, C: core::fmt::Debug>(
    state: &mut S,
    mut left: Vec<(usize, C)>,
    apply: impl Fn(&mut S, &C) -> Result<(), &'static str>,
    errors: &mut Vec<(usize, String)>,
) {
    loop {
        let before = left.len();
        left.retain(|(_, c)| {
            let mut next = state.clone();
            match apply(&mut next, c) {
                Ok(()) => {
                    *state = next;
                    false
                }
                Err(_) => true,
            }
        });
        if left.is_empty() {
            return;
        }
        if left.len() == before {
            break;
        }
    }
    for (n, c) in &left {
        if let Err(e) = apply(&mut state.clone(), c) {
            errors.push((*n, String::from(e)));
        }
    }
}
