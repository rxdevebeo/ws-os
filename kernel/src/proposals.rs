//! Предложения ключей: очередь и ответы консоли; правила — в
//! [`wsos_approval`]. Живут в памяти этой загрузки.
//!
//! Подтверждённую команду выполняет консоль (`console.rs`) от имени ключа,
//! который подтвердил: с его правами и в его сеансе. План выполняет отдельная
//! задача: обрыв сеанса не останавливает его посередине. Перезагрузку в конце
//! плана переживает файл `plan` на томе: после неё идут проверки.

use crate::sync::IrqMutex;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use wsos_approval::plan::{self, Check, Mark, Plan, Report};
use wsos_approval::proposals::{
    Proposal, Queue, State, Task, consequences, proposable, proposable_with, split, takes_text,
};
use wsos_manifest::commands::{Code, Id, Refusal, parse};
use wsos_manifest::json::Json;

static QUEUE: IrqMutex<Queue> = IrqMutex::new("proposals", Queue::new());

/// Таблица сравнения конфигов — не больше 512 КиБ кучи.
const DIFF_CELLS: usize = 1 << 17;

fn now() -> u64 {
    crate::time::uptime_us()
}

/// Запись журнала: кто, что и с каким предложением.
fn audit(n: u32, key: &[u8; 32], what: &str) {
    let who = crate::keys::fingerprint(key);
    crate::audit::record("proposal", &alloc::format!("{n} {who} {what}"));
}

/// Нужны ли команде `propose` данные со stdin.
pub fn wants_text(what: &str) -> bool {
    proposable_with(split(what).0).is_ok_and(|c| takes_text(&c))
}

/// `propose КОМАНДА [--why ПОЯСНЕНИЕ]`; `data` — данные команды.
pub fn propose(key: [u8; 32], text: &str, data: Option<String>) -> Result<String, Refusal> {
    let (line, why) = split(text);
    // В оболочке без `now` это только подсказка.
    let line = if line == "reboot" { "reboot now" } else { line };
    let call = proposable_with(line)?;
    let task = match data {
        None => Task::Command(proposable(line).map(|_| line.into())?),
        Some(text) => {
            crate::configs::acceptable(&call.args(), &text)?;
            Task::WithText(line.into(), text.into())
        }
    };
    let mut code = [0u8; 4];
    crate::rng::fill(&mut code).map_err(|_| "no random numbers for the code")?;
    let code = alloc::format!("{:08x}", u32::from_be_bytes(code));
    let revision = crate::status::current_revision();
    let p = QUEUE
        .lock()
        .add(key, task, why, revision, code, now())?
        .clone();
    let sha = p.text.as_deref().map(crate::configs::sha);
    let sha = sha.map_or(String::new(), |s| alloc::format!(" SHA256:{s}"));
    audit(p.n, &key, &alloc::format!("proposes: {}{sha}", p.line));
    log!(
        "console",
        "proposal {} waits for a decision: {}",
        p.n,
        p.line
    );
    let mut t = show(&p, &key, None);
    let _ = writeln!(
        t,
        "not executed: a person approves it with another key: ssh HOST approve {} {}",
        p.n, p.code
    );
    Ok(t)
}

/// Кому видно предложение: автору и тому, кто мог бы его подтвердить.
fn visible(p: &Proposal, key: Option<&[u8; 32]>, may: &impl Fn(&str) -> bool) -> bool {
    key.is_none_or(|k| p.by == *k) || p.lines().into_iter().all(may)
}

/// Что изменит новый текст файла: строками прежнего и нового. Прежний — только
/// тому, кто вправе его прочитать; автору предложения такого права никто не давал.
fn diff(p: &Proposal, may: &impl Fn(&str) -> bool) -> Option<String> {
    let text = p.text.as_deref()?;
    let call = parse(&p.line).ok()?;
    let args = call.args();
    let [prog, path, ..] = args[..] else {
        return None;
    };
    if !may(&alloc::format!("config get {prog} {path}")) {
        return None;
    }
    let old = crate::configs::get(prog, path, false).ok()?;
    Some(wsos_approval::exact(&wsos_manifest::configs::diff(
        &old, text, DIFF_CELLS,
    )))
}

fn seen(key: Option<&[u8; 32]>, may: &impl Fn(&str) -> bool) -> Vec<Proposal> {
    let all = QUEUE.lock().list(now()).to_vec();
    all.into_iter().filter(|p| visible(p, key, may)).collect()
}

/// `proposals --json`; `may` — может ли этот ключ выполнить команду.
pub fn json(key: Option<[u8; 32]>, may: impl Fn(&str) -> bool) -> String {
    let mut j = Json::answer();
    j.key("boot_id").str(&crate::status::boot_id());
    j.key("revision").num(crate::status::current_revision());
    j.key("proposals").arr(|j| {
        for p in seen(key.as_ref(), &may) {
            let (facts, diff) = (facts(&p), diff(&p, &may));
            let by = crate::keys::fingerprint(&p.by);
            j.obj(|j| p.json(j, &by, key == Some(p.by), &facts, diff.as_deref(), now()));
        }
    });
    j.end()
}

pub fn text(key: Option<[u8; 32]>, may: impl Fn(&str) -> bool) -> String {
    let list = seen(key.as_ref(), &may);
    if list.is_empty() {
        return String::from("no proposals since boot\n");
    }
    let mut t = String::new();
    for p in &list {
        t.push_str(&show(p, key.as_ref().unwrap_or(&[0; 32]), diff(p, &may)));
        if p.state == State::Waiting && key != Some(p.by) {
            let _ = writeln!(t, "  approve:  approve {} {}", p.n, p.code);
        }
        t.push('\n');
    }
    t
}

fn show(p: &Proposal, key: &[u8; 32], diff: Option<String>) -> String {
    let mut t = alloc::format!("proposal {}: {}", p.n, p.state.name());
    if p.state == State::Waiting {
        let left = p.expires_us.saturating_sub(now()) / 60_000_000;
        let _ = write!(t, ", {left} min left");
    }
    let own = if p.by == *key { " (this key)" } else { "" };
    let _ = writeln!(t, "\n  command:  {}", p.line);
    let _ = writeln!(t, "  from:     {}{own}", crate::keys::fingerprint(&p.by));
    if !p.why.is_empty() {
        let _ = writeln!(t, "  it says:  \"{}\"", p.why);
    }
    if p.state == State::Waiting {
        for fact in facts(p) {
            let _ = writeln!(t, "  - {fact}");
        }
        if let Some(text) = p.text.as_deref() {
            let _ = writeln!(
                t,
                "  new file: {} bytes, SHA256 {}",
                text.len(),
                crate::configs::sha(text)
            );
        }
        if p.text.is_some() && diff.is_none() {
            let _ = writeln!(t, "  its changes are shown to a key that may read the file");
        }
        for line in diff.iter().flat_map(|d| d.lines()) {
            let _ = writeln!(t, "    {line}");
        }
    }
    if let Some((plan, report)) = &p.plan {
        show_plan(&mut t, plan, report, p.state == State::Waiting);
    }
    if !p.result.is_empty() {
        let _ = writeln!(
            t,
            "  result:   {}",
            p.result.replace('\n', "\n            ")
        );
    }
    t
}

/// Последствия предложения.
fn facts(p: &Proposal) -> Vec<String> {
    match &p.plan {
        Some((plan, _)) => plan_facts(plan),
        None => command_facts(&p.line),
    }
}

/// Последствия: по таблице команд и по нынешнему состоянию сервера.
fn command_facts(line: &str) -> Vec<String> {
    let mut out = consequences(line);
    let Ok(call) = parse(line) else {
        return out;
    };
    let args = call.args();
    match call.command.id {
        Id::Reboot
        | Id::ReleaseLive
        | Id::ReleaseConfirm
        | Id::ReleaseRollbackData
        | Id::BootConfirm
        | Id::BootClear => out.push(alloc::format!("release now: {}", crate::release::summary())),
        Id::VolumeRestore | Id::DbImport => {
            out.push("data written after the copy is lost".into());
        }
        Id::Restart
        | Id::Start
        | Id::Quarantine
        | Id::QuarantineLift
        | Id::Noexec
        | Id::Outbound
        | Id::EnvSet
        | Id::ConfigSet
        | Id::ConfigReset
        | Id::EnvDel => {
            if let Some(name) = args.first() {
                out.push(crate::status::program_line(name));
            }
        }
        _ => {}
    }
    out
}

/// Команды предложения `n`: проверить права до подтверждения.
pub fn lines(n: u32) -> Result<Vec<String>, Refusal> {
    let mut queue = QUEUE.lock();
    let p = queue.get(n, now())?;
    Ok(p.lines().into_iter().map(String::from).collect())
}

/// Подтверждает предложение; что в нём — выполняет консоль.
pub fn approve(key: [u8; 32], n: u32, code: &str) -> Result<Proposal, Refusal> {
    let revision = crate::status::current_revision();
    let running = {
        let mut queue = QUEUE.lock();
        let plan = queue.get(n, now())?.plan.is_some();
        plan && queue
            .list(now())
            .iter()
            .any(|p| p.plan.is_some() && p.state == State::Approved)
    };
    if running {
        return Err(Code::Busy.with("another plan is running"));
    }
    let p = QUEUE.lock().approve(n, code, &key, revision, now())?;
    audit(n, &key, &alloc::format!("approves: {}", p.line));
    Ok(p)
}

pub fn finish(n: u32, outcome: Result<&str, &Refusal>) {
    QUEUE.lock().finish(n, outcome);
}

/// `reject N`: автор отзывает своё, остальные — то, что могли бы подтвердить.
pub fn reject(key: [u8; 32], n: u32, may: impl Fn(&str) -> bool) -> Result<String, Refusal> {
    let p = QUEUE.lock().get(n, now())?.clone();
    if !visible(&p, Some(&key), &may) {
        return Err(Code::NotFound.with(alloc::format!("there is no proposal {n}")));
    }
    QUEUE.lock().reject(n, now())?;
    audit(n, &key, &alloc::format!("rejects: {}", p.line));
    Ok(alloc::format!("proposal {n} rejected: {}\n", p.line))
}

/// Файл плана, который ждёт проверок после перезагрузки.
const FILE: &str = "plan";
/// Программы возвращаются после шага или перезагрузки не дольше, мс.
const SETTLE_MS: u64 = 120_000;
/// После перезагрузки — дольше: миграции и запуск программ.
const BOOT_SETTLE_MS: u64 = 300_000;
const POLL_MS: u64 = 1000;

fn parse_plan(text: &str) -> Result<Plan, Refusal> {
    let plan = Plan::parse(text).map_err(|e| Code::Usage.with(e))?;
    if plan.boot_id != crate::status::boot_id() {
        return Err(Code::Stale.with("the plan is for another server or an earlier boot: take boot_id and revision from status --json"));
    }
    let revision = crate::status::current_revision();
    if plan.revision != revision {
        return Err(Code::Stale.with(alloc::format!(
            "the plan is for revision {}, the server is at {revision}: look at what changed",
            plan.revision
        )));
    }
    if let Some(id) = &plan.release
        && !crate::release::matches(id, false)
    {
        return Err(Code::NoRelease.with(alloc::format!(
            "the release to run next is not {id}: see release"
        )));
    }
    if plan.reboots() {
        if plan.release.is_none() && crate::release::next_boot_differs() {
            return Err(Code::Usage
                .with("the reboot starts another release: name it with a line release ID"));
        }
        if !plan.checks.is_empty() && !crate::volume::mounted() {
            return Err(Code::Failed
                .with("checks after a reboot need a data volume: the plan is kept there"));
        }
    }
    Ok(plan)
}

/// `plan check`: разобрать и показать последствия, ничего не сохраняя.
pub fn check_plan(text: &str) -> Result<String, Refusal> {
    let plan = parse_plan(text)?;
    let mut t = String::from("the plan is valid; nothing is stored: plan propose < FILE\n");
    for fact in plan_facts(&plan) {
        let _ = writeln!(t, "  - {fact}");
    }
    show_plan(&mut t, &plan, &Report::new(&plan), true);
    Ok(t)
}

/// `plan propose`.
pub fn propose_plan(key: [u8; 32], text: &str) -> Result<String, Refusal> {
    use sha2::Digest;
    let plan = parse_plan(text)?;
    let hash = sha2::Sha256::digest(text.as_bytes());
    let code: String = hash[..8]
        .iter()
        .map(|b| alloc::format!("{b:02x}"))
        .collect();
    let revision = plan.revision;
    let p = QUEUE
        .lock()
        .add(key, Task::Plan(plan), "", revision, code, now())?
        .clone();
    audit(
        p.n,
        &key,
        &alloc::format!("proposes: {}, sha256={}", p.line, p.code),
    );
    for (line, i) in p.lines().iter().zip(1..) {
        audit(p.n, &key, &alloc::format!("step {i}: {line}"));
    }
    log!(
        "console",
        "proposal {} waits for a decision: {}",
        p.n,
        p.line
    );
    let mut t = show(&p, &key, None);
    let _ = writeln!(
        t,
        "not executed: a person approves it with another key: ssh HOST approve {} {}",
        p.n, p.code
    );
    Ok(t)
}

fn plan_facts(plan: &Plan) -> Vec<String> {
    let mut out = alloc::vec![String::from(
        "steps run in order and stop at the first failure; what is done stays done",
    )];
    if let Some(id) = &plan.release {
        out.push(alloc::format!("release {id}: the one the next boot runs"));
    }
    if plan.checks.is_empty() {
        out.push("NO checks of the outcome".into());
    }
    out
}

/// Цель, шаги и проверки; `ahead` — ещё не начат: с последствиями шагов.
fn show_plan(t: &mut String, plan: &Plan, report: &Report, ahead: bool) {
    let _ = writeln!(t, "  goal:     \"{}\"", plan.goal);
    for (i, (step, (mark, said))) in plan.steps.iter().zip(&report.steps).enumerate() {
        let _ = write!(t, "  step {:<2}   {step}", i + 1);
        if ahead {
            let _ = writeln!(t);
            for fact in command_facts(step) {
                let _ = writeln!(t, "            - {fact}");
            }
        } else {
            mark_line(t, *mark, said);
        }
    }
    for (check, (mark, said)) in plan.checks.iter().zip(&report.checks) {
        let _ = write!(t, "  check     {}", check.text());
        if ahead {
            let _ = writeln!(t);
        } else {
            mark_line(t, *mark, said);
        }
    }
}

fn mark_line(t: &mut String, mark: Mark, said: &str) {
    let _ = writeln!(t, "  [{}]", mark.name());
    for line in said.lines() {
        let _ = writeln!(t, "            {line}");
    }
}

/// `plan [N]`: последний план или план `n`; `json` — документом.
pub fn plan_text(
    key: Option<[u8; 32]>,
    n: Option<u32>,
    json: bool,
    may: impl Fn(&str) -> bool,
) -> Result<String, Refusal> {
    let list = seen(key.as_ref(), &may);
    let p = list
        .iter()
        .rev()
        .find(|p| p.plan.is_some() && n.is_none_or(|n| p.n == n))
        .ok_or_else(|| Code::NotFound.with("there is no such plan"))?;
    if !json {
        return Ok(show(p, key.as_ref().unwrap_or(&[0; 32]), None));
    }
    let mut j = Json::answer();
    let by = crate::keys::fingerprint(&p.by);
    p.json(&mut j, &by, key == Some(p.by), &facts(p), None, now());
    if let Some((plan, report)) = &p.plan {
        j.key("goal").str(&plan.goal);
        j.key("release").opt(plan.release.as_deref());
        let list = |j: &mut Json, items: Vec<String>, marks: &[(Mark, String)]| {
            j.arr(|j| {
                for (text, (mark, said)) in items.iter().zip(marks) {
                    j.obj(|j| {
                        j.key("text").str(text);
                        j.key("state").str(mark.name());
                        j.key("result").str(said);
                    });
                }
            });
        };
        list(j.key("steps"), plan.steps.clone(), &report.steps);
        let checks = plan.checks.iter().map(Check::text).collect();
        list(j.key("checks"), checks, &report.checks);
    }
    Ok(j.end())
}

/// Отчёт плана `n`.
fn with_report(n: u32, f: impl FnOnce(&mut Report)) {
    if let Some(p) = QUEUE.lock().find(n)
        && let Some((_, report)) = &mut p.plan
    {
        f(report);
    }
}

/// Итог плана: состояние, слова и запись журнала.
fn end_plan(n: u32, key: &[u8; 32], outcome: Result<(), Refusal>) {
    with_report(n, Report::stop);
    let text = match &outcome {
        Ok(()) => String::from("done"),
        Err(e) => alloc::format!("stopped: {}", e.text.trim_end()),
    };
    audit(n, key, &alloc::format!("plan {text}"));
    log!("console", "plan {n} {text}");
    match &outcome {
        Ok(()) => finish(n, Ok("all steps and checks are done")),
        Err(e) => finish(n, Err(e)),
    }
}

/// Выполняет план `p`: `step` — одна команда от имени ключа `key`. До
/// перезагрузки в конце плана возвращается сразу: проверки — после неё.
pub async fn run_plan(
    p: Proposal,
    key: [u8; 32],
    mut step: impl AsyncFnMut(&str) -> Result<String, Refusal>,
) {
    let Some((plan, _)) = &p.plan else { return };
    let before = crate::status::problem_names();
    let acts = crate::status::acts();
    let foreign = || {
        let more = crate::status::acts().wrapping_sub(acts);
        if more == 0 {
            Ok(())
        } else {
            Err(Code::Stale.with(alloc::format!(
                "someone else changed the server meanwhile ({more} commands): the rest is not run"
            )))
        }
    };
    let last = plan.steps.len() - 1;
    for (i, line) in plan.steps.iter().enumerate() {
        let reboot = i == last && plan.reboots();
        let ready = foreign().and_then(|()| {
            let call = proposable(line)?;
            match &plan.release {
                Some(id)
                    if (plan::takes_release(&call) || reboot)
                        && !crate::release::matches(id, false) =>
                {
                    Err(Code::NoRelease.with(alloc::format!("the release to run next is not {id}")))
                }
                _ => Ok(()),
            }
        });
        if let Err(e) = ready {
            return end_plan(p.n, &key, Err(e));
        }
        with_report(p.n, |r| r.steps[i].0 = Mark::Running);
        let failed = crate::metrics::RESTART_FAILED.get();
        if reboot && !plan.checks.is_empty() && !keep(&p, &key).await {
            let e = "the plan is not saved on the volume: no reboot";
            return end_plan(p.n, &key, Err(e.into()));
        }
        let done = step(line).await;
        let (mark, said) = match &done {
            Ok(text) => (Mark::Done, wsos_approval::shown(text, 300)),
            Err(e) => (
                Mark::Failed,
                alloc::format!("{}: {}", e.code.name(), wsos_approval::shown(&e.text, 300)),
            ),
        };
        with_report(p.n, |r| r.steps[i] = (mark, said));
        if let Err(e) = done {
            if reboot {
                forget().await;
            }
            let e = e.code.with(alloc::format!("step {}: {}", i + 1, e.text));
            return end_plan(p.n, &key, Err(e));
        }
        if reboot {
            audit(p.n, &key, "plan reboots the machine");
            if plan.checks.is_empty() {
                end_plan(p.n, &key, Ok(()));
            }
            return;
        }
        // Перезапуск идёт своей задачей: пока она не остановила прежний
        // экземпляр, программа выглядит работающей. Свой срок у него есть.
        while crate::apps::restarting_any() {
            crate::timer::sleep_ms(POLL_MS).await;
        }
        // Неудачный возвращает прежние значения, и новых проблем нет.
        let settled = if crate::metrics::RESTART_FAILED.get() == failed {
            settle(&before).await
        } else {
            Err("the restart failed, see log".into())
        };
        if let Err(e) = settled {
            let e = Code::Unhealthy.with(alloc::format!("after step {}: {e}", i + 1));
            return end_plan(p.n, &key, Err(e));
        }
    }
    let outcome = checks(p.n, plan, SETTLE_MS).await.and_then(|()| foreign());
    end_plan(p.n, &key, outcome);
}

/// Ждёт, пока программы запустятся и не останется новых проблем.
async fn settle(before: &[String]) -> Result<(), String> {
    let deadline = now() + SETTLE_MS * 1000;
    loop {
        let mut bad = crate::status::problem_names();
        bad.retain(|p| !before.contains(p));
        bad.extend(
            crate::status::starting()
                .iter()
                .map(|p| alloc::format!("starting/{p}")),
        );
        if bad.is_empty() {
            return Ok(());
        }
        if now() >= deadline {
            return Err(alloc::format!("new problems: {}", bad.join(", ")));
        }
        crate::timer::sleep_ms(POLL_MS).await;
    }
}

fn passes(check: &Check) -> Result<(), String> {
    match check {
        Check::Health => {
            let bad = crate::status::problem_names();
            if !bad.is_empty() {
                return Err(alloc::format!("problems: {}", bad.join(", ")));
            }
            let starting = crate::status::starting();
            if !starting.is_empty() {
                return Err(alloc::format!("still starting: {}", starting.join(", ")));
            }
            Ok(())
        }
        Check::Program(name) => match crate::status::program_state(name) {
            Some("running") => Ok(()),
            Some(state) => Err(alloc::format!("it is {state}")),
            None => Err("there is no such program".into()),
        },
        Check::Release(id) if crate::release::matches(id, true) => Ok(()),
        Check::Release(_) => Err(alloc::format!("running: {}", crate::release::summary())),
    }
}

/// Проверки итога: все вместе, два раза подряд, не дольше `wait_ms`.
async fn checks(n: u32, plan: &Plan, wait_ms: u64) -> Result<(), Refusal> {
    if plan.checks.is_empty() {
        return Ok(());
    }
    let deadline = now() + wait_ms * 1000;
    let mut held = false;
    loop {
        let results: Vec<_> = plan.checks.iter().map(passes).collect();
        let failed = results.iter().position(Result::is_err);
        with_report(n, |r| {
            for (slot, result) in r.checks.iter_mut().zip(&results) {
                *slot = match result {
                    Ok(()) => (Mark::Done, String::new()),
                    Err(e) => (Mark::Failed, e.clone()),
                };
            }
        });
        match failed {
            None if held => return Ok(()),
            None => held = true,
            Some(i) if now() >= deadline => {
                let why = results[i].as_ref().err().map_or("", String::as_str);
                return Err(Code::Unhealthy.with(alloc::format!(
                    "the steps are done, but the check fails: {}: {why}",
                    plan.checks[i].text()
                )));
            }
            Some(_) => held = false,
        }
        crate::timer::sleep_ms(POLL_MS).await;
    }
}

/// План — на том перед перезагрузкой: номер, код, кто предложил и
/// подтвердил, затем поля плана.
async fn keep(p: &Proposal, key: &[u8; 32]) -> bool {
    let Some((plan, _)) = &p.plan else {
        return false;
    };
    let mut t = alloc::format!(
        "{} {} {} {}\n",
        p.n,
        p.code,
        crate::keys::hex(&p.by),
        crate::keys::hex(key)
    );
    let _ = writeln!(
        t,
        "plan 1\ngoal {}\nstate {} {}",
        plan.goal, plan.boot_id, plan.revision
    );
    if let Some(id) = &plan.release {
        let _ = writeln!(t, "release {id}");
    }
    for s in &plan.steps {
        let _ = writeln!(t, "step {s}");
    }
    for c in &plan.checks {
        let _ = writeln!(t, "check {}", c.text());
    }
    crate::volume::write_kernel_file(FILE, || t.into_bytes())
        .await
        .is_ok()
}

async fn forget() {
    let _ = crate::volume::write_kernel_file(FILE, Vec::new).await;
}

/// План, прерванный своей перезагрузкой: дальше — проверки. Зовётся при
/// запуске, когда том смонтирован.
pub fn resume() {
    let Some(text) = crate::volume::kernel_file(FILE).filter(|t| !t.is_empty()) else {
        return;
    };
    let Some((p, key)) = read_kept(&String::from_utf8_lossy(&text)) else {
        log!("console", "the plan on the volume is not readable: dropped");
        crate::executor::spawn(forget());
        return;
    };
    let n = p.n;
    let plan = p.plan.as_ref().map(|(plan, _)| plan.clone());
    QUEUE.lock().resume(p);
    crate::executor::spawn(async move {
        // Программы запускает задача загрузки: до неё список пуст.
        crate::timer::sleep_ms(5000).await;
        let Some(plan) = plan else { return };
        // Одна попытка: вторая перезагрузка — уже не часть плана.
        forget().await;
        let outcome = checks(n, &plan, BOOT_SETTLE_MS).await;
        end_plan(n, &key, outcome);
    });
}

fn read_kept(text: &str) -> Option<(Proposal, [u8; 32])> {
    let (head, plan) = text.split_once('\n')?;
    let mut words = head.split(' ');
    let n = words.next()?.parse().ok()?;
    let code = String::from(words.next()?);
    let (by, key) = (
        crate::keys::unhex(words.next()?)?,
        crate::keys::unhex(words.next()?)?,
    );
    let plan = Plan::parse(plan).ok()?;
    let mut report = Report::new(&plan);
    for s in &mut report.steps {
        s.0 = Mark::Done;
    }
    let p = Proposal {
        n,
        code,
        line: alloc::format!("plan of {} steps", plan.steps.len()),
        text: None,
        why: String::new(),
        by,
        expires_us: 0,
        revision: plan.revision,
        state: State::Approved,
        result: String::new(),
        plan: Some((plan, report)),
    };
    Some((p, key))
}

/// Ждёт итога плана `n`; `None` — машина сейчас перезагрузится.
pub async fn plan_end(n: u32) -> Option<Result<(), Refusal>> {
    loop {
        {
            let mut queue = QUEUE.lock();
            let p = queue.find(n)?;
            match p.state {
                State::Approved => {}
                State::Done => return Some(Ok(())),
                _ => return Some(Err(Code::Failed.with(p.result.clone()))),
            }
            let (plan, report) = p.plan.as_ref()?;
            if plan.reboots() && report.steps.last().is_some_and(|s| s.0 == Mark::Done) {
                return None;
            }
        }
        crate::timer::sleep_ms(100).await;
    }
}
