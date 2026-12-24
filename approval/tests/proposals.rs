//! Предложения и подтверждения (`proposals.rs`).

use wsos_approval::plan::Plan;
use wsos_approval::proposals::{
    DECIDED, Queue, State, TERM_US, Task, WAITING, WAITING_PER_KEY, consequences, proposable,
    proposable_with, split, takes_text,
};
use wsos_manifest::commands::{COMMANDS, Code, Effect, Id, Level};
use wsos_manifest::json::Json;

const AGENT: [u8; 32] = [1; 32];
const OWNER: [u8; 32] = [2; 32];

fn add(q: &mut Queue, by: [u8; 32], line: &str, now: u64) -> Result<u32, Code> {
    q.add(by, Task::Command(line.into()), "", 7, "c0de".into(), now)
        .map(|p| p.n)
        .map_err(|e| e.code)
}

fn approve(
    q: &mut Queue,
    n: u32,
    code: &str,
    key: &[u8; 32],
    revision: u64,
    now: u64,
) -> Result<String, Code> {
    q.approve(n, code, key, revision, now)
        .map(|p| p.line)
        .map_err(|e| e.code)
}

#[test]
fn another_key_approves_once() {
    let mut q = Queue::new();
    let n = add(&mut q, AGENT, "restart web", 0).unwrap();
    assert_eq!(
        approve(&mut q, n, "c0de", &AGENT, 7, 1),
        Err(Code::Denied),
        "свой ключ"
    );
    assert_eq!(
        approve(&mut q, n, "beef", &OWNER, 7, 1),
        Err(Code::Denied),
        "чужой код"
    );
    assert_eq!(
        approve(&mut q, n, "c0de", &OWNER, 7, 1).unwrap(),
        "restart web"
    );
    assert_eq!(
        approve(&mut q, n, "c0de", &OWNER, 7, 2),
        Err(Code::Already),
        "повтор"
    );
    q.finish(n, Ok("restarted\n"));
    let p = &q.list(3)[0];
    assert_eq!((p.state, p.result.as_str()), (State::Done, "restarted"));
}

#[test]
fn changed_server_and_time_void_it() {
    let mut q = Queue::new();
    let n = add(&mut q, AGENT, "restart web", 0).unwrap();
    assert_eq!(approve(&mut q, n, "c0de", &OWNER, 8, 1), Err(Code::Stale));
    // Состояние вернулось — предложение всё равно недействительно.
    assert_eq!(approve(&mut q, n, "c0de", &OWNER, 7, 1), Err(Code::Already));
    let n = add(&mut q, AGENT, "restart web", 10).unwrap();
    assert_eq!(
        approve(&mut q, n, "c0de", &OWNER, 7, 10 + TERM_US),
        Err(Code::Already)
    );
    assert_eq!(q.list(10 + TERM_US)[1].state, State::Expired);
    assert_eq!(
        approve(&mut q, 99, "c0de", &OWNER, 7, 1),
        Err(Code::NotFound)
    );
}

#[test]
fn numbers_are_limited_and_never_repeat() {
    let mut q = Queue::new();
    for i in 0..WAITING_PER_KEY {
        add(&mut q, AGENT, &format!("restart web{i}"), 0).unwrap();
    }
    assert_eq!(add(&mut q, AGENT, "restart more", 0), Err(Code::Busy));
    assert_eq!(add(&mut q, AGENT, "restart web0", 0), Err(Code::Already));
    for k in 10..10 + (WAITING - WAITING_PER_KEY) as u8 {
        add(&mut q, [k; 32], "restart web", 0).unwrap();
    }
    assert_eq!(
        add(&mut q, [99; 32], "restart web", 0),
        Err(Code::Busy),
        "очередь полна"
    );
    q.reject(1, 1).unwrap();
    let mut last = add(&mut q, AGENT, "restart more", 1).unwrap();
    for _ in 0..100 {
        q.reject(last, 1).unwrap();
        let n = add(&mut q, AGENT, "restart more", 1).unwrap();
        assert!(n > last);
        last = n;
    }
    assert!(q.list(1).len() <= WAITING + DECIDED);
}

#[test]
fn only_what_a_person_may_delegate() {
    for ok in [
        "restart web",
        "release confirm",
        "reboot",
        "env set web A=1  2",
        "outbound web add db.test:5432",
    ] {
        assert!(proposable(ok).is_ok(), "{ok}");
    }
    for (no, code) in [
        ("status", Code::Denied),
        ("key add ssh-ed25519 AAAA", Code::Denied),
        ("release key revoke", Code::Denied),
        ("secret set web KEY", Code::Denied),
        ("release set --live", Code::Denied),
        ("volume import --replace", Code::Denied),
        ("propose restart web", Code::Denied),
        ("approve 1 c0de", Code::Denied),
        ("restart web --json", Code::Usage),
        ("restart web\u{1b}[2K", Code::Usage),
        ("restart web\u{202e}", Code::Usage),
        ("nonsense", Code::UnknownCommand),
    ] {
        assert_eq!(proposable(no).unwrap_err().code, code, "{no}");
    }
    // По всей таблице: предложить можно только уровень «готовит», а с данными на
    // stdin — одну `config set`, и не шагом плана.
    for c in COMMANDS {
        let expected = c.level == Level::Approve && !c.args.contains('<');
        assert_eq!(proposable(c.words).is_ok(), expected, "{}", c.words);
        let with_text = proposable_with(c.words).is_ok_and(|call| takes_text(&call));
        assert_eq!(with_text, c.words == "config set", "{}", c.words);
    }
}

#[test]
fn foreign_words_stay_words() {
    assert_eq!(
        split("restart web --why it hangs"),
        ("restart web", "it hangs")
    );
    assert_eq!(split(" reboot "), ("reboot", ""));
    let mut q = Queue::new();
    let p = q
        .add(
            AGENT,
            Task::Command("reboot".into()),
            "a\u{1b}[31m\nb\u{202e}",
            7,
            "c0de".into(),
            0,
        )
        .unwrap();
    assert_eq!(p.why, "a?[31m b?");
    assert!(
        consequences("reboot")
            .iter()
            .any(|c| c == "reboots the machine")
    );
    let reboot = COMMANDS.iter().find(|c| c.id == Id::Reboot).unwrap();
    assert_eq!(reboot.effect, Effect::Final);
    assert!(consequences("reboot")[0].contains("CANNOT"));
}

#[test]
fn plan_waits_in_the_same_queue() {
    let text =
        "plan 1\ngoal G\nstate 0123456789abcdef0123456789abcdef 7\nstep restart web\nstep reboot";
    let plan = Plan::parse(text).unwrap();
    let mut q = Queue::new();
    let p = q
        .add(AGENT, Task::Plan(plan.clone()), "", 7, "c0de".into(), 0)
        .unwrap();
    assert_eq!(p.lines(), ["restart web", "reboot"]);
    let n = p.n;
    let again = q.add(AGENT, Task::Plan(plan), "", 7, "c0de".into(), 0);
    assert_eq!(again.unwrap_err().code, Code::Already);
    let p = q.approve(n, "c0de", &OWNER, 7, 1).unwrap();
    assert!(p.plan.is_some());
    // План прошлой загрузки: номера продолжаются за ним.
    let mut q = Queue::new();
    q.resume(p);
    assert_eq!(add(&mut q, AGENT, "reboot", 0).unwrap(), n + 1);
}

/// Что консоль отдаёт о предложении `n` (`proposals --json`).
fn shown(q: &mut Queue, n: u32, facts: &[String], now: u64) -> String {
    let p = q.list(now).iter().find(|p| p.n == n).unwrap().clone();
    let mut j = Json::answer();
    p.json(&mut j, "agent key", true, facts, None, now);
    j.end()
}

#[test]
fn the_answer_names_every_state() {
    let mut q = Queue::new();
    let s = 1_000_000;
    let command = Task::Command("restart web".into());
    let p = q.add(AGENT, command, "it \"hangs\"", 7, "c0de".into(), 0);
    let first = p.unwrap().n;
    let facts = consequences("restart web");
    assert_eq!(
        shown(&mut q, first, &facts, TERM_US - 5 * s),
        "{\"schema\":1,\"n\":1,\"state\":\"waiting\",\"code\":\"c0de\",\"kind\":\"command\",\
         \"command\":\"restart web\",\"by\":\"agent key\",\"own\":true,\"why\":\"it \\\"hangs\\\"\",\
         \"consequences\":[\"can be undone by another command\",\"restarts programs\"],\
         \"diff\":null,\"revision\":7,\"expires_in_s\":5,\"result\":\"\"}\n"
    );
    // Решённое больше не истекает.
    q.approve(first, "c0de", &OWNER, 7, 1).unwrap();
    let text = shown(&mut q, first, &[], 1);
    assert!(text.contains("\"state\":\"approved\""), "{text}");
    assert!(text.contains("\"expires_in_s\":0,"), "{text}");
    q.finish(first, Ok("restarted\n"));
    let text = shown(&mut q, first, &[], 1);
    assert!(text.contains("\"state\":\"done\"") && text.contains("\"result\":\"restarted\""));

    // Отказ команды — с кодом, чужие символы в нём не проходят.
    let failed = add(&mut q, AGENT, "restart api", 1).unwrap();
    q.approve(failed, "c0de", &OWNER, 7, 1).unwrap();
    q.finish(failed, Err(&Code::NotFound.with("no program \u{1b}[2K")));
    let p = q.find(failed).unwrap();
    assert_eq!(p.state, State::Failed);
    assert_eq!(
        p.result,
        format!("{}: no program ?[2K", Code::NotFound.name())
    );
    // Итог несуществующего ничего не меняет.
    q.finish(99, Ok("x"));
    assert!(q.find(99).is_none());

    let rejected = add(&mut q, AGENT, "restart db", 1).unwrap();
    q.reject(rejected, 1).unwrap();
    let stale = add(&mut q, AGENT, "restart db", 1).unwrap();
    approve(&mut q, stale, "c0de", &OWNER, 8, 1).unwrap_err();
    let expired = add(&mut q, AGENT, "restart db", 1).unwrap();
    for (n, state) in [
        (failed, "failed"),
        (rejected, "rejected"),
        (stale, "stale"),
        (expired, "expired"),
    ] {
        let text = shown(&mut q, n, &[], 1 + TERM_US);
        assert!(text.contains(&format!("\"state\":\"{state}\"")), "{text}");
        // Решённое не подтвердить и не отклонить, и причина названа.
        let e = q.get(n, 1 + TERM_US).unwrap_err();
        assert_eq!(
            (e.code, e.text),
            (Code::Already, format!("proposal {n} is {state}"))
        );
        assert_eq!(q.reject(n, 1 + TERM_US).unwrap_err().code, Code::Already);
    }
    assert_eq!(q.get(99, 1).unwrap_err().code, Code::NotFound);
}

#[test]
fn old_decisions_give_way_and_waiting_ones_stay() {
    let mut q = Queue::new();
    let kept = add(&mut q, OWNER, "reboot", 0).unwrap();
    for i in 0..DECIDED as u32 + 3 {
        let n = add(&mut q, AGENT, "restart web", 0).unwrap();
        assert_eq!(n, kept + 1 + i);
        q.reject(n, 0).unwrap();
    }
    // Забыты самые старые из решённых.
    let numbers: Vec<u32> = q.list(0).iter().map(|p| p.n).collect();
    assert_eq!(numbers.len(), 1 + DECIDED);
    assert_eq!(numbers[..2], [kept, kept + 4]);
    assert_eq!(q.get(kept, 0).unwrap().line, "reboot");
}

/// Аудит 2026-12-23, С-2: ключ с правом предлагать вытеснял план, который
/// выполняется, и рядом с ним запускался второй.
#[test]
fn a_running_plan_is_not_pushed_out() {
    let mut q = Queue::new();
    let text = "plan 1\ngoal G\nstate 0123456789abcdef0123456789abcdef 7\nstep restart web";
    let task = Task::Plan(Plan::parse(text).unwrap());
    let plan = q.add(AGENT, task, "", 7, "c0de".into(), 0).unwrap().n;
    approve(&mut q, plan, "c0de", &OWNER, 7, 0).unwrap();
    let command = add(&mut q, AGENT, "restart web", 0).unwrap();
    approve(&mut q, command, "c0de", &OWNER, 7, 0).unwrap();
    for _ in 0..DECIDED + 3 {
        let n = add(&mut q, AGENT, "restart web", 0).unwrap();
        q.reject(n, 0).unwrap();
    }
    assert_eq!(q.list(0).len(), 1 + DECIDED);
    assert_eq!(q.find(plan).unwrap().state, State::Approved);
    // Команда, об итоге которой никто не сказал, места не держит.
    assert!(q.find(command).is_none());
    // Законченный план — обычная решённая запись.
    q.finish(plan, Ok("done"));
    let n = add(&mut q, AGENT, "restart web", 0).unwrap();
    q.reject(n, 0).unwrap();
    q.list(0);
    assert!(q.find(plan).is_none());
}

#[test]
fn a_plan_is_named_as_a_plan() {
    let text =
        "plan 1\ngoal G\nstate 0123456789abcdef0123456789abcdef 7\nstep restart web\nstep reboot";
    let mut q = Queue::new();
    let plan = Task::Plan(Plan::parse(text).unwrap());
    let n = q.add(AGENT, plan, "", 7, "c0de".into(), 0).unwrap().n;
    let text = shown(&mut q, n, &[], 0);
    assert!(
        text.contains("\"kind\":\"plan\",\"command\":\"plan of 2 steps\""),
        "{text}"
    );
    // Команда с тем же текстом — не этот план.
    add(&mut q, AGENT, "plan of 2 steps", 0).unwrap();
}

#[test]
fn the_person_sees_what_a_command_does() {
    assert_eq!(consequences("status"), ["changes nothing"]);
    assert_eq!(consequences("nonsense"), [""; 0]);
    let danger = consequences("env set web A=1");
    assert!(
        danger
            .iter()
            .any(|c| c == "the group env can take control of programs"),
        "{danger:?}"
    );
    let long = format!("env set web A={}", "x".repeat(1024));
    let e = proposable(&long).unwrap_err();
    assert_eq!(
        (e.code, e.text.as_str()),
        (Code::Usage, "the command is too long")
    );
}

#[test]
fn text_of_a_file_waits_and_goes_with_the_decision() {
    let mut q = Queue::new();
    let set = |text: &str| Task::WithText("config set web /app/a.conf".into(), text.into());
    let add = |q: &mut Queue, text| {
        q.add(AGENT, set(text), "", 7, "c0de".into(), 1)
            .map(|p| p.n)
    };
    let first = add(&mut q, "one\n").unwrap();
    // Тот же файл с другим текстом — другое предложение.
    let second = add(&mut q, "two\n").unwrap();
    assert_eq!(add(&mut q, "two\n").unwrap_err().code, Code::Already);
    let p = q.approve(first, "c0de", &OWNER, 7, 2).unwrap();
    assert_eq!(p.text.as_deref(), Some("one\n"));
    q.finish(first, Ok("done"));
    q.reject(second, 3).unwrap();
    assert!(q.list(4).iter().all(|p| p.text.is_none()));
}

#[test]
fn a_file_is_shown_whole() {
    assert_eq!(
        wsos_approval::exact("a\tb\n\u{202e}x\r\u{1b}[2K я\n"),
        "a\tb\n\\u{202e}x\\u{d}\\u{1b}[2K я\n"
    );
}
