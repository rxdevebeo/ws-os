//! Разбор плана задачи (`plan.rs`).

use wsos_approval::plan::{Check, Mark, Plan, Report, run};

const HEAD: &str = "plan 1\ngoal Новая база\nstate 0123456789abcdef0123456789abcdef 42\n";

fn refused(body: &str) -> String {
    let text = format!("{HEAD}{body}");
    run(text.as_bytes());
    Plan::parse(&text).expect_err(body)
}

#[test]
fn whole_plan() {
    let text = format!(
        "{HEAD}release 0123456789abcdef\r\n\nstep env set web DB=a  b=c\nstep restart web\nstep reboot\n\
         check health ok\ncheck program web running\ncheck release 0123456789abcdef\n"
    );
    run(text.as_bytes());
    let p = Plan::parse(&text).unwrap();
    assert_eq!((p.goal.as_str(), p.revision), ("Новая база", 42));
    assert_eq!(p.steps, ["env set web DB=a  b=c", "restart web", "reboot"]);
    assert_eq!(p.checks[1], Check::Program("web".into()));
    assert!(p.reboots());
    let mut r = Report::new(&p);
    r.steps[0].0 = Mark::Done;
    r.steps[1].0 = Mark::Running;
    r.stop();
    let marks: Vec<Mark> = r.steps.iter().map(|s| s.0).collect();
    assert_eq!(marks, [Mark::Done, Mark::Failed, Mark::Skipped]);
    assert_eq!(r.checks[0].0, Mark::Skipped);
}

#[test]
fn bad_plans() {
    for (body, why) in [
        ("", "at least one step"),
        ("# note\nstep reboot", "unknown word"),
        ("step reboot\nstep restart web", "must be the last"),
        (
            "step volume restore nightly\nstep restart web",
            "must be the last",
        ),
        (
            "step volume restore nightly\ncheck health ok",
            "no checks after",
        ),
        ("check health ok\nstep reboot", "before checks"),
        ("step key add ssh-ed25519 AAAA", "a person runs it"),
        ("step secret set web KEY", "a person runs it"),
        ("step release set --live", "stdin"),
        ("step approve 1 abc", "a person runs it"),
        ("step status", "needs no approval"),
        ("step release live", "release ID"),
        ("step release confirm", "release ID"),
        ("release 0123", "16 to 64"),
        ("release 0123456789ABCDEF", "16 to 64"),
        ("goal again\nstep reboot", "twice"),
        ("step restart web\u{202e}", "do not show"),
        ("step reboot\ncheck web is fine", "a check is"),
        ("step if health ok", "unknown command"),
    ] {
        let e = refused(body);
        assert!(e.contains(why), "{body}: {e}");
    }
    let e = refused("step restart web\nstep nonsense");
    assert!(e.starts_with("line 5: "), "{e}");
    assert!(refused(&"step restart web\n".repeat(17)).contains("at most 16 steps"));
    assert!(Plan::parse("goal x").unwrap_err().contains("plan 1"));
    assert!(
        Plan::parse("plan 1\ngoal x\nstep reboot")
            .unwrap_err()
            .contains("state")
    );
    assert!(
        Plan::parse(&format!("plan 1\n{}", "\n".repeat(9000)))
            .unwrap_err()
            .contains("bytes")
    );
}
