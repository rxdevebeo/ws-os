//! Предложения и подтверждения (`proposals.rs`).

use wsos_approval::plan::Plan;
use wsos_approval::proposals::{
    DECIDED, Queue, State, TERM_US, Task, WAITING, WAITING_PER_KEY, consequences, proposable, split,
};
use wsos_manifest::commands::{COMMANDS, Code, Effect, Id, Level};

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
    // По всей таблице: предложить можно только уровень «готовит» без stdin.
    for c in COMMANDS {
        let expected = c.level == Level::Approve && !c.args.contains('<');
        assert_eq!(proposable(c.words).is_ok(), expected, "{}", c.words);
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
