//! Предложения: команда, которую один ключ предложил, а другой подтверждает
//! (уровень `approve`).
//!
//! Сервер команду не выполняет, а хранит — в памяти, до [`TERM_US`] или до
//! перезагрузки. Подтверждение привязано к:
//! - самой команде: текст после создания не меняется, номер не повторяется;
//! - этой загрузке этого сервера: код предложения случайный;
//! - состоянию: сменилась `revision` — предложение недействительно.
//!
//! План задачи ([`crate::plan`]) стоит в той же очереди; его код — начало
//! SHA-256 текста.
//!
//! Из команд с данными на stdin предлагают только `config set`: её текст стоит
//! в предложении целиком, и до решения человек видит, что изменится.
//!
//! Подтвердить можно один раз и только другим ключом; права этого ключа на
//! команду проверяет консоль.

use crate::plan::{Plan, Report};
use crate::{shown, visible};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use wsos_manifest::commands::{Call, Code, Id, Level, Refusal, parse};
use wsos_manifest::json::Json;

/// Предложение ждёт не дольше, мкс.
pub const TERM_US: u64 = 30 * 60 * 1_000_000;
/// Ожидающих всего и от одного ключа.
pub const WAITING: usize = 16;
pub const WAITING_PER_KEY: usize = 4;
/// Решённых помнится: предложивший узнаёт итог.
pub const DECIDED: usize = 16;
const LINE: usize = 1024;
const WHY: usize = 200;
const RESULT: usize = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Waiting,
    /// Подтверждено и начато; итог неизвестен, пока не `Done` и не `Failed`.
    Approved,
    Done,
    Failed,
    Rejected,
    Expired,
    /// Состояние сервера изменилось.
    Stale,
}

impl State {
    pub fn name(self) -> &'static str {
        match self {
            State::Waiting => "waiting",
            State::Approved => "approved",
            State::Done => "done",
            State::Failed => "failed",
            State::Rejected => "rejected",
            State::Expired => "expired",
            State::Stale => "stale",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Proposal {
    pub n: u32,
    pub code: String,
    /// Команда, как её выполнит консоль; у плана — сколько в нём шагов.
    pub line: String,
    /// Данные команды: новый текст файла у `config set`. Решённому не нужен.
    pub text: Option<Arc<str>>,
    /// План и его отчёт.
    pub plan: Option<(Plan, Report)>,
    /// Слова предложившего: сервер им не верит и только показывает.
    pub why: String,
    pub by: [u8; 32],
    pub expires_us: u64,
    pub revision: u64,
    pub state: State,
    /// Ответ команды или причина отказа.
    pub result: String,
}

/// Что предлагают.
#[derive(Debug, Clone)]
pub enum Task {
    Command(String),
    /// Команда и её данные.
    WithText(String, Arc<str>),
    Plan(Plan),
}

/// Ожидающие и недавно решённые.
#[derive(Debug, Default)]
pub struct Queue {
    last: u32,
    list: Vec<Proposal>,
}

/// `КОМАНДА --why ПОЯСНЕНИЕ`.
pub fn split(text: &str) -> (&str, &str) {
    match text.split_once(" --why ") {
        Some((line, why)) => (line.trim(), why.trim()),
        None => (text.trim(), ""),
    }
}

/// Предлагают ли команду вместе с её данными.
pub fn takes_text(call: &Call) -> bool {
    call.command.id == Id::ConfigSet
}

/// Можно ли предложить такую строку без данных: шаг плана и простая команда.
pub fn proposable(line: &str) -> Result<Call, Refusal> {
    let call = proposable_with(line)?;
    if takes_text(&call) {
        return Err(Code::Denied.with(
            "config set is proposed on its own, not as a step: propose config set … < FILE",
        ));
    }
    Ok(call)
}

/// [`proposable`] или команда, данные которой придут следом ([`takes_text`]).
pub fn proposable_with(line: &str) -> Result<Call, Refusal> {
    if line.len() > LINE {
        return Err(Code::Usage.with("the command is too long"));
    }
    if !line.chars().all(visible) {
        return Err(Code::Usage.with("the command has characters that do not show"));
    }
    let call = parse(line)?;
    let c = call.command;
    if call.json {
        return Err(Code::Usage.with("propose the command without --json"));
    }
    match c.level {
        Level::Approve => {}
        Level::Agent => {
            return Err(Code::Denied.with(alloc::format!(
                "{} needs no approval: run it, or ask for a key with the group {}",
                c.words,
                c.group.name()
            )));
        }
        Level::Human => {
            return Err(Code::Denied.with(alloc::format!(
                "{} cannot be proposed: a person runs it",
                c.words
            )));
        }
    }
    if c.args.contains('<') && !takes_text(&call) {
        return Err(Code::Denied.with(alloc::format!(
            "{} reads data from stdin and cannot be proposed: a person runs it",
            c.words
        )));
    }
    Ok(call)
}

impl Queue {
    pub const fn new() -> Queue {
        Queue {
            last: 0,
            list: Vec::new(),
        }
    }

    /// Просроченные — решены; решённых — не больше [`DECIDED`]. План, который
    /// ещё идёт, не вытесняется: по записи узнают его итог и не пускают второй.
    /// Команда без итога остаться может (сеанс оборвался) и место уступает.
    fn settle(&mut self, now: u64) {
        for p in &mut self.list {
            if p.state == State::Waiting && now >= p.expires_us {
                p.state = State::Expired;
            }
            if p.state != State::Waiting {
                p.text = None;
            }
        }
        let old = |p: &Proposal| match p.state {
            State::Waiting => false,
            State::Approved => p.plan.is_none(),
            _ => true,
        };
        let decided = self.list.iter().filter(|p| old(p)).count();
        let mut extra = decided.saturating_sub(DECIDED);
        self.list.retain(|p| {
            let drop = extra > 0 && old(p);
            extra -= usize::from(drop);
            !drop
        });
    }

    /// Новое предложение ключа `by`; `code` — случайный.
    pub fn add(
        &mut self,
        by: [u8; 32],
        task: Task,
        why: &str,
        revision: u64,
        code: String,
        now: u64,
    ) -> Result<&Proposal, Refusal> {
        self.settle(now);
        let (line, text, plan) = match task {
            Task::Command(line) => (line, None, None),
            Task::WithText(line, text) => (line, Some(text), None),
            Task::Plan(plan) => {
                let report = Report::new(&plan);
                (
                    alloc::format!("plan of {} steps", plan.steps.len()),
                    None,
                    Some((plan, report)),
                )
            }
        };
        let same = |p: &Proposal| {
            p.line == line
                && p.text == text
                && p.revision == revision
                && p.plan.as_ref().map(|x| &x.0) == plan.as_ref().map(|x| &x.0)
        };
        let waiting = |p: &&Proposal| p.state == State::Waiting;
        let own = |p: &&Proposal| p.by == by;
        if let Some(p) = self
            .list
            .iter()
            .filter(waiting)
            .filter(own)
            .find(|p| same(p))
        {
            return Err(Code::Already.with(alloc::format!("already proposed: proposal {}", p.n)));
        }
        if self.list.iter().filter(waiting).filter(own).count() >= WAITING_PER_KEY
            || self.list.iter().filter(waiting).count() >= WAITING
        {
            return Err(Code::Busy.with(
                "too many proposals are waiting: reject one of yours or wait for a decision",
            ));
        }
        self.last += 1;
        self.list.push(Proposal {
            n: self.last,
            code,
            line,
            text,
            plan,
            why: shown(why, WHY).replace('\n', " "),
            by,
            expires_us: now + TERM_US,
            revision,
            state: State::Waiting,
            result: String::new(),
        });
        Ok(&self.list[self.list.len() - 1])
    }

    pub fn list(&mut self, now: u64) -> &[Proposal] {
        self.settle(now);
        &self.list
    }

    /// Ожидающее предложение `n`.
    fn waiting(&mut self, n: u32, now: u64) -> Result<&mut Proposal, Refusal> {
        self.settle(now);
        let Some(p) = self.list.iter_mut().find(|p| p.n == n) else {
            return Err(Code::NotFound.with(alloc::format!("there is no proposal {n}")));
        };
        if p.state != State::Waiting {
            return Err(Code::Already.with(alloc::format!("proposal {n} is {}", p.state.name())));
        }
        Ok(p)
    }

    pub fn get(&mut self, n: u32, now: u64) -> Result<&Proposal, Refusal> {
        self.waiting(n, now).map(|p| &*p)
    }

    /// Подтверждение ключом `key`: с этого момента предложение использовано.
    pub fn approve(
        &mut self,
        n: u32,
        code: &str,
        key: &[u8; 32],
        revision: u64,
        now: u64,
    ) -> Result<Proposal, Refusal> {
        let p = self.waiting(n, now)?;
        if p.by == *key {
            return Err(Code::Denied.with("a key cannot approve its own proposal"));
        }
        if p.code != code {
            return Err(Code::Denied.with(alloc::format!(
                "the code of proposal {n} is different: read it in proposals"
            )));
        }
        if p.revision != revision {
            p.state = State::Stale;
            return Err(Code::Stale.with(alloc::format!(
                "the server has changed since proposal {n} (revision {} then, {revision} now): it must be proposed again",
                p.revision
            )));
        }
        p.state = State::Approved;
        Ok(p.clone())
    }

    pub fn reject(&mut self, n: u32, now: u64) -> Result<(), Refusal> {
        self.waiting(n, now)?.state = State::Rejected;
        Ok(())
    }

    /// Предложение с любым состоянием.
    pub fn find(&mut self, n: u32) -> Option<&mut Proposal> {
        self.list.iter_mut().find(|p| p.n == n)
    }

    /// План прошлой загрузки, который ждёт проверок после неё.
    pub fn resume(&mut self, p: Proposal) {
        self.last = self.last.max(p.n);
        self.list.push(p);
    }

    /// Итог подтверждённого предложения.
    pub fn finish(&mut self, n: u32, outcome: Result<&str, &Refusal>) {
        if let Some(p) = self.list.iter_mut().find(|p| p.n == n) {
            (p.state, p.result) = match outcome {
                Ok(text) => (State::Done, shown(text, RESULT)),
                Err(e) => (
                    State::Failed,
                    alloc::format!("{}: {}", e.code.name(), shown(&e.text, RESULT)),
                ),
            };
        }
    }
}

/// Последствия команды по таблице — для человека.
pub fn consequences(line: &str) -> Vec<String> {
    use wsos_manifest::commands::{Effect, Stops};
    let mut out = Vec::new();
    let Ok(call) = parse(line) else {
        return out;
    };
    let c = call.command;
    out.push(String::from(match c.effect {
        Effect::Read => "changes nothing",
        Effect::Undo => "can be undone by another command",
        Effect::Final => "CANNOT be undone",
    }));
    match c.stops {
        Stops::Nothing => {}
        Stops::Programs => out.push("restarts programs".into()),
        Stops::Machine => out.push("reboots the machine".into()),
    }
    if let Some(danger) = c.group.danger() {
        out.push(alloc::format!("the group {} {danger}", c.group.name()));
    }
    out
}

impl Proposal {
    /// Все команды, которые выполнит подтверждение.
    pub fn lines(&self) -> Vec<&str> {
        match &self.plan {
            Some((plan, _)) => plan.steps.iter().map(String::as_str).collect(),
            None => alloc::vec![self.line.as_str()],
        }
    }

    /// Поля предложения; `by`, `facts` и `diff` — от ядра.
    pub fn json(
        &self,
        j: &mut Json,
        by: &str,
        own: bool,
        facts: &[String],
        diff: Option<&str>,
        now: u64,
    ) {
        j.key("n").num(self.n);
        j.key("state").str(self.state.name());
        j.key("code").str(&self.code);
        j.key("kind").str(if self.plan.is_some() {
            "plan"
        } else {
            "command"
        });
        j.key("command").str(&self.line);
        j.key("by").str(by).key("own").bool(own);
        j.key("why").str(&self.why);
        j.key("consequences").strs(facts);
        j.key("diff").opt(diff);
        j.key("revision").num(self.revision);
        let left = match self.state {
            State::Waiting => self.expires_us.saturating_sub(now) / 1_000_000,
            _ => 0,
        };
        j.key("expires_in_s").num(left);
        j.key("result").str(&self.result);
    }
}
