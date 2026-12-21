//! Расписание заданий (`schedule`, `retries`).

use wsos_manifest::schedule::Schedule;
use wsos_manifest::tls::days_from_civil;
use wsos_manifest::{Manifest, When};

fn at(y: i64, mo: i64, d: i64, h: i64, mi: i64) -> i64 {
    days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60
}

fn next(text: &str, from: i64) -> i64 {
    Schedule::parse(text).unwrap().next_after(from).unwrap()
}

#[test]
fn next_time() {
    // 15 декабря 2026 — вторник.
    let now = at(2026, 12, 15, 22, 1);
    assert_eq!(next("* * * * *", now), now + 60);
    assert_eq!(next("* * * * *", now + 59), now + 60);
    assert_eq!(next("0 3 * * *", now), at(2026, 12, 16, 3, 0));
    assert_eq!(
        next("1 22 * * *", now),
        at(2026, 12, 16, 22, 1),
        "строго после"
    );
    assert_eq!(next("*/15 * * * *", now), at(2026, 12, 15, 22, 15));
    assert_eq!(next("10-40/15 9,17 * * *", now), at(2026, 12, 16, 9, 10));
    assert_eq!(next("0 0 1 1 *", now), at(2027, 1, 1, 0, 0));
    assert_eq!(next("0 0 29 2 *", now), at(2028, 2, 29, 0, 0));
    assert_eq!(
        next("0 0 29 2 *", at(2096, 2, 29, 0, 0)),
        at(2104, 2, 29, 0, 0)
    );
}

#[test]
fn weekdays() {
    let now = at(2026, 12, 15, 22, 1);
    assert_eq!(next("0 0 * * 0", now), at(2026, 12, 20, 0, 0));
    assert_eq!(next("0 0 * * 7", now), at(2026, 12, 20, 0, 0));
    assert_eq!(next("0 0 * * 5-7", now), at(2026, 12, 18, 0, 0));
    // Оба дня ограничены — любой из двух; `*/2` ограничением не считается.
    assert_eq!(next("0 0 25 * 4", now), at(2026, 12, 17, 0, 0));
    assert_eq!(next("0 0 17 * 5", now), at(2026, 12, 17, 0, 0));
    assert_eq!(next("0 0 */2 * 5", now), at(2026, 12, 25, 0, 0));
}

#[test]
fn rejects() {
    for bad in [
        "",
        "* * * *",
        "* * * * * *",
        "60 * * * *",
        "* 24 * * *",
        "* * 0 * *",
        "* * 32 * *",
        "* * * 0 *",
        "* * * 13 *",
        "* * * * 8",
        "*/0 * * * *",
        "5/10 * * * *",
        "5-1 * * * *",
        "1, * * * *",
        "+1 * * * *",
        "* * * jan *",
        "@daily",
        "0 0 31 2 *",
        "0 0 30-31 2 *",
    ] {
        assert!(Schedule::parse(bad).is_err(), "{bad:?}");
    }
}

const JOB: &str = "[program.app]\ncommand = [\"/a\"]\nprofile = \"bun\"\n[job.j]\ncommand = [\"/j\"]\nprofile = \"bun\"\n";

#[test]
fn manifest_keys() {
    let parse = |extra: &str| Manifest::parse(&format!("{JOB}{extra}"));
    let m = parse("schedule = \"0  3 * * *\"\nretries = 2\n").unwrap();
    let j = &m.jobs[0];
    assert_eq!((j.when, j.retries), (When::Schedule, 2));
    assert_eq!(j.schedule.as_ref().unwrap().to_string(), "0 3 * * *");
    let both = parse("schedule = \"0 3 * * *\"\nconsole = true\n").unwrap();
    assert_eq!(both.jobs[0].when, When::Console);
    assert!(both.jobs[0].schedule.is_some());
    for (extra, line) in [
        ("schedule = \"0 3 * *\"\n", 7),
        ("before = \"app\"\nschedule = \"0 3 * * *\"\n", 8),
        ("console = true\nretries = 1\n", 8),
        ("schedule = \"0 3 * * *\"\nretries = 11\n", 8),
        ("", 4),
    ] {
        assert_eq!(parse(extra).unwrap_err().line, line, "{extra}");
    }
    let later = parse("schedule = \"0 4 * * *\"\n").unwrap();
    assert_eq!(
        m.rights_diff(&later),
        [
            "~ retries j: 2 -> 0",
            "~ schedule j: 0 3 * * * -> 0 4 * * *"
        ]
    );
}
