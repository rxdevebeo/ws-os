//! Ключ `sql` и команды `sql`, `sql write`: кому они открыты.
use wsos_manifest::commands::{Group, allows, parse};
use wsos_manifest::keys::{Rights, Role};
use wsos_manifest::{Manifest, Sql};

fn job(more: &str) -> Result<Manifest, String> {
    let text =
        format!("[job.db-read]\ncommand = [\"/bin/mariadb\"]\nprofile = \"mariadb\"\n{more}\n");
    Manifest::parse(&text).map_err(|e| e.msg.to_string())
}

#[test]
fn a_query_job_is_started_by_the_console_only() {
    let m = job("console = true\nsql = \"read\"").unwrap();
    assert_eq!(m.jobs[0].sql, Some(Sql::Read));
    assert_eq!(
        job("console = true\nsql = \"write\"").unwrap().jobs[0].sql,
        Some(Sql::Write)
    );
    assert_eq!(job("console = true").unwrap().jobs[0].sql, None);
    for bad in [
        "sql = \"read\"",
        "schedule = \"0 3 * * *\"\nsql = \"read\"",
        "console = true\nschedule = \"0 3 * * *\"\nsql = \"read\"",
        "console = true\nsql = \"all\"",
    ] {
        let e = job(bad).unwrap_err();
        assert!(e.contains("sql"), "{bad}: {e}");
    }
}

#[test]
fn reading_and_writing_are_different_rights() {
    let key = |role, group: Option<Group>| Rights {
        can: group.into_iter().fold(
            Default::default(),
            |g: wsos_manifest::commands::Groups, x| g.with(x),
        ),
        ..Rights::from(role)
    };
    for role in [Role::Deploy, Role::Backup, Role::Agent] {
        for line in ["sql db-read", "sql write db-write"] {
            assert!(!allows(key(role, None), line), "{role:?} {line}");
        }
    }
    let reader = key(Role::Agent, Some(Group::Sql));
    assert!(allows(reader, "sql db-read"));
    assert!(!allows(reader, "sql write db-write"));
    assert!(!allows(reader, "volume get .apps/mariadb/x"));
    // Права на перезапуск задание с паролем базы не открывают.
    assert!(!allows(
        key(Role::Custom, Some(Group::Restart)),
        "sql db-read"
    ));
    assert!(allows(
        key(Role::Custom, Some(Group::Data)),
        "sql write db-write"
    ));
    assert_eq!(parse("sql write db-write").unwrap().args(), ["db-write"]);
}

#[test]
fn a_new_query_job_shows_in_the_rights() {
    let (old, new) = (
        job("console = true").unwrap(),
        job("console = true\nsql = \"read\"").unwrap(),
    );
    let diff = old.rights_diff(&new);
    assert!(
        diff.iter().any(|l| l == "+ sql db-read: off -> read"),
        "{diff:?}"
    );
}
