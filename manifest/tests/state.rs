//! Желаемое состояние одним файлом: `state export`, `state diff`, `state apply`.

use wsos_manifest::envset::Entry;
use wsos_manifest::overlay::{self, Lists};
use wsos_manifest::state::{self, Diff, State};
use wsos_manifest::Manifest;

fn manifest() -> Manifest {
    Manifest::parse(
        r#"
ssh_allow = ["203.0.113.0/24"]

[program.app]
command = ["/bin/app"]
profile = "bun"
port = 3000
env = ["LOG_LEVEL=info"]
outbound = ["10.1.0.5:5432", "dns"]

[program.web]
command = ["/bin/web"]
profile = "bun"
port = 80
"#,
    )
    .expect("manifest")
}

/// Состояние без изменений с консоли.
fn clean(m: &Manifest) -> State {
    State {
        lists: Lists::from_manifest(m),
        rules: Vec::new(),
        policies: m.signals.clone(),
        signals: Vec::new(),
        env: Vec::new(),
        facts: Vec::new(),
    }
}

fn file(lines: &str) -> String {
    format!("wsos state 1\n{lines}\nend\n")
}

fn diff(from: &State, lines: &str) -> Diff {
    from.diff(&state::parse(&manifest(), &file(lines)).expect("file").state)
}

#[test]
fn exported_state_reads_back_the_same() {
    let m = manifest();
    let lines = "\
env set app NOTE=two  words, a=b # not a comment
signal breach hard_at 7
noexec app
outbound app del 10.1.0.5:5432
allow ssh del 203.0.113.0/24
allow ssh add 198.51.100.7
allow web add 192.0.2.0/24
have key SHA256:abc role=agent can=log
have secret app DB_PASSWORD";
    let first = state::parse(&m, &file(lines)).expect("file");
    assert!(first.notes.is_empty());
    let text = first.state.render();
    let second = state::parse(&m, &text).expect("own text");
    assert_eq!(first.state, second.state);
    assert_eq!(second.state.render(), text);
    assert!(first.state.diff(&second.state) == Diff::default());
    // Порядок строк не важен: последнюю сеть SSH файл убирает раньше, чем
    // называет новую.
    assert_eq!(first.state.lists.ssh.len(), 1);
    assert_eq!(first.state.env[0].value, "two  words, a=b # not a comment");
}

#[test]
fn every_state_made_by_commands_survives_the_file() {
    let m = manifest();
    let changes = [
        "allow ssh add 198.51.100.7",
        "allow ssh del 203.0.113.0/24",
        "allow http add 10.0.0.0/8",
        "allow web add 2001:db8::/32",
        "outbound app del dns",
        "outbound app del 10.1.0.5:5432",
        "noexec web",
    ];
    for mask in 0u32..1 << changes.len() {
        let base = Lists::from_manifest(&m);
        let mut s = clean(&m);
        for (i, line) in changes.iter().enumerate() {
            if mask >> i & 1 == 1 {
                // Отклонённая команда (последняя сеть) ничего не меняет.
                let _ = s.lists.apply(&overlay::Change::parse(line).expect("line"));
            }
        }
        s.rules = overlay::compact(&base, &s.lists).expect("compact");
        let read = state::parse(&m, &s.render()).expect("own text").state;
        assert!(s.diff(&read).same(), "{mask:b}");
        // Списки — те же с точностью до порядка.
        let back = overlay::compact(&s.lists, &read.lists).expect("same programs");
        assert!(back.is_empty(), "{mask:b}: {back:?}");
    }
}

#[test]
fn cut_or_foreign_file_is_refused() {
    let m = manifest();
    for text in [
        "",
        "\n# only a comment\n",
        "allow ssh add 198.51.100.7\nend\n",
        "wsos state 2\nend\n",
        "wsos state 1\n",
        "wsos state 1\nallow ssh add 198.51.100.7\n",
        "end\n",
    ] {
        assert!(state::parse(&m, text).is_err(), "{text:?}");
    }
    // Без изменений — верный файл: он и сбрасывает всё.
    let empty = state::parse(&m, "wsos state 1\r\nend\r\n").expect("empty");
    assert!(clean(&m).diff(&empty.state).same());
}

#[test]
fn bad_lines_are_all_named_and_nothing_is_taken() {
    let m = manifest();
    let e = state::parse(
        &m,
        &file(
            "allow ssh add 0.0.0.0/0\n\
             outbound app add 10.9.9.9:1\n\
             env set app PORT=1\n\
             env set app LD_PRELOAD=/data/x.so\n\
             env del app LOG_LEVEL\n\
             allow nobody add 192.0.2.1\n\
             signal breach hard_at x\n\
             secret set app DB\n\
             have money\n\
             allow web add 192.0.2.1\n\
             allow web del 192.0.2.1\n\
             env set app A=1\n\
             env set app A=2",
        ),
    )
    .expect_err("bad lines");
    let lines: Vec<&str> = e
        .lines()
        .map(|l| l.split(':').next().unwrap_or(""))
        .collect();
    let expected: Vec<String> = [2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14]
        .iter()
        .map(|n| format!("line {n}"))
        .collect();
    assert_eq!(lines, expected, "{e}");
    // Последнюю сеть SSH файл не уберёт: порт стал бы открыт всем.
    let e = state::parse(&m, &file("allow ssh del 203.0.113.0/24")).expect_err("last net");
    assert!(e.contains("line 2: the last network"), "{e}");
}

#[test]
fn difference_is_what_apply_does() {
    let m = manifest();
    let mut now = clean(&m);
    now.env = vec![
        Entry {
            program: "app".into(),
            name: "LOG_LEVEL".into(),
            value: "debug".into(),
        },
        Entry {
            program: "web".into(),
            name: "B".into(),
            value: "1".into(),
        },
    ];
    now.facts = vec!["have key SHA256:abc admin".into(), "have tls common".into()];
    let d = diff(
        &now,
        "env set web B=1\nenv set app LOG_LEVEL=warn\nhave key SHA256:abc admin\nhave secret app DB",
    );
    assert_eq!(d.add, ["env set app LOG_LEVEL=warn"]);
    assert_eq!(d.del, ["env set app LOG_LEVEL=debug"]);
    assert_eq!(d.restart, ["app"]);
    assert_eq!(d.missing, ["have secret app DB"]);
    assert_eq!(d.extra, ["have tls common"]);
    assert_eq!(
        d.summary(100),
        "+1 -1; - env set app LOG_LEVEL=debug; + env set app LOG_LEVEL=warn"
    );
    assert_eq!(d.summary(50), "+1 -1; - env set app LOG_LEVEL=debug; ...");
    // Файл без `have` ключи и секреты не сверяет.
    let d = diff(&now, "");
    assert!(!d.drift() && d.del.len() == 2);
    // Сеть переехала в манифест: строка файла уже выполнена.
    let d = state::parse(&m, &file("allow ssh add 203.0.113.0/24")).expect("already so");
    assert_eq!(d.notes, [(2, "allow ssh add 203.0.113.0/24".to_string())]);
    assert!(d.state.rules.is_empty());
}
