//! Параметры, которые может менять управляющий процесс (этап 8): у каждого
//! границы, наибольший шаг за одно изменение и пауза между изменениями
//! (cooldown). Каждое предложение — запись в журнале: применено, только
//! записано (shadow) или отклонено с причиной.
//!
//! Режимы управляющего процесса:
//! - **shadow** — предложения записываются, но не применяются: видно, что бы
//!   он сделал, без влияния на работу;
//! - **active** — применяются, но только пока прогноз стабильно лучше
//!   базового уровня ([`crate::forecast::Scorer::qualified`]); иначе — как
//!   shadow.
//!
//! **Откат**: управляющий процесс подаёт пульс (любая запись ядру). Нет
//! пульса дольше `heartbeat_timeout_us` или процесс завершился — все
//! параметры возвращаются к статическим значениям, в журнале — запись.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParamSpec {
    pub name: &'static str,
    /// Статическое значение (без управляющего процесса и после отката).
    pub default: u64,
    pub min: u64,
    pub max: u64,
    /// Наибольшее изменение за одно предложение.
    pub step: u64,
    /// Пауза после применённого изменения, мкс.
    pub cooldown_us: u64,
    pub unit: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Shadow,
    Active,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Applied,
    /// Записано, не применено (режим shadow или прогноз ещё не лучше базы).
    Shadow(&'static str),
    Rejected(&'static str),
    /// Откат к статическому значению.
    Rollback(&'static str),
}

/// Запись журнала решений.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub at_us: u64,
    pub param: usize,
    pub from: u64,
    pub to: u64,
    pub verdict: Verdict,
}

pub const JOURNAL_LEN: usize = 256;

#[derive(Debug, Clone)]
pub struct Tuning {
    specs: &'static [ParamSpec],
    values: Vec<u64>,
    /// Когда параметр меняли последний раз (для cooldown).
    changed_at: Vec<Option<u64>>,
    journal: VecDeque<Entry>,
    heartbeat_us: Option<u64>,
    heartbeat_timeout_us: u64,
}

impl Tuning {
    pub fn new(specs: &'static [ParamSpec], heartbeat_timeout_us: u64) -> Self {
        Self {
            specs,
            values: specs.iter().map(|s| s.default).collect(),
            changed_at: alloc::vec![None; specs.len()],
            journal: VecDeque::new(),
            heartbeat_us: None,
            heartbeat_timeout_us,
        }
    }

    pub fn specs(&self) -> &'static [ParamSpec] {
        self.specs
    }

    /// Параметры нового манифеста (подмена выпуска на ходу): действуют его
    /// значения, и откат возвращает к ним же, а не к прежним. Число и порядок
    /// параметров те же; журнал и пульс остаются.
    pub fn adopt(&mut self, specs: &'static [ParamSpec]) {
        assert_eq!(specs.len(), self.specs.len());
        self.specs = specs;
        for (i, s) in specs.iter().enumerate() {
            self.values[i] = s.default;
            self.changed_at[i] = None;
        }
    }

    pub fn value(&self, i: usize) -> u64 {
        self.values[i]
    }

    pub fn index(&self, name: &str) -> Option<usize> {
        self.specs.iter().position(|s| s.name == name)
    }

    pub fn journal(&self) -> impl Iterator<Item = &Entry> {
        self.journal.iter()
    }

    fn record(&mut self, e: Entry) {
        if self.journal.len() >= JOURNAL_LEN {
            self.journal.pop_front();
        }
        self.journal.push_back(e);
    }

    /// Пульс управляющего процесса.
    pub fn heartbeat(&mut self, now: u64) {
        self.heartbeat_us = Some(now);
    }

    /// Предложение `param = value` в момент `now`. `active` — можно ли
    /// применять (режим active и прогноз квалифицирован); `why_not` —
    /// причина, если нельзя.
    pub fn propose(
        &mut self,
        param: usize,
        value: u64,
        now: u64,
        active: Result<(), &'static str>,
    ) -> Verdict {
        self.heartbeat(now);
        let spec = self.specs[param];
        let from = self.values[param];
        let verdict = if value < spec.min || value > spec.max {
            Verdict::Rejected("out of range")
        } else if value.abs_diff(from) > spec.step {
            Verdict::Rejected("larger than step")
        } else if self.changed_at[param].is_some_and(|t| now < t + spec.cooldown_us) {
            Verdict::Rejected("cooldown")
        } else if value == from {
            Verdict::Rejected("no change")
        } else if let Err(why) = active {
            Verdict::Shadow(why)
        } else {
            self.values[param] = value;
            self.changed_at[param] = Some(now);
            Verdict::Applied
        };
        self.record(Entry {
            at_us: now,
            param,
            from,
            to: value,
            verdict,
        });
        verdict
    }

    /// Возвращает все изменённые параметры к статическим значениям.
    /// Номера изменённых — чтобы вызывающий применил их.
    pub fn rollback(&mut self, now: u64, why: &'static str) -> Vec<usize> {
        let mut changed = Vec::new();
        for i in 0..self.specs.len() {
            let from = self.values[i];
            let to = self.specs[i].default;
            if from != to {
                self.values[i] = to;
                self.changed_at[i] = None;
                self.record(Entry {
                    at_us: now,
                    param: i,
                    from,
                    to,
                    verdict: Verdict::Rollback(why),
                });
                changed.push(i);
            }
        }
        changed
    }

    /// Раз в секунду: нет пульса дольше тайм-аута — откат. Пульса не было
    /// вовсе (управляющего процесса нет) — ничего не делается.
    pub fn tick(&mut self, now: u64) -> Vec<usize> {
        match self.heartbeat_us {
            Some(t) if now > t + self.heartbeat_timeout_us => {
                self.heartbeat_us = None;
                self.rollback(now, "no heartbeat from the control process")
            }
            _ => Vec::new(),
        }
    }

    /// Управляющий процесс завершился.
    pub fn lost(&mut self, now: u64) -> Vec<usize> {
        self.heartbeat_us = None;
        self.rollback(now, "control process exited")
    }
}
