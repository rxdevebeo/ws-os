//! Правки конфигов с консоли: записи, файл тома и сверка с новым выпуском.

use wsos_manifest::Manifest;
use wsos_manifest::configs::*;

const TEXT: &str = "[program.db]
command = [\"/bin/mariadbd\", \"--defaults-file=/app/my.cnf\"]
profile = \"mariadb\"
listen = [\"3306\"]
config = [\"/app/my.cnf\", \"/app/extra.cnf\"]
config_check = [\"/bin/mariadbd\", \"--help\"]
config_check_error = \"[ERROR]\"

[program.web]
command = [\"/bin/web\"]
profile = \"go\"

[job.init]
command = [\"/bin/init\"]
profile = \"go\"
before = \"db\"
";

/// Вместо SHA-256: для записей важно лишь равенство.
fn hash(data: &[u8]) -> Sha {
    let mut h = [7u8; 32];
    for (i, b) in data.iter().enumerate() {
        h[i % 32] = h[i % 32].wrapping_mul(31).wrapping_add(*b);
    }
    h
}

fn edit(path: &str, base: &str, text: Option<&str>) -> Edit {
    Edit {
        program: "db".into(),
        path: path.into(),
        base: hash(base.as_bytes()),
        text: text.map(|t| Text {
            sha: hash(t.as_bytes()),
            data: t.into(),
        }),
    }
}

fn now(base: &str) -> Vec<(String, String, Sha)> {
    vec![("db".into(), "/app/my.cnf".into(), hash(base.as_bytes()))]
}

#[test]
fn manifest_keys() {
    let m = Manifest::parse(TEXT).unwrap();
    assert_eq!(m.programs[0].config.len(), 2);
    assert!(declared(&m, "db", "/app/my.cnf").is_ok());
    assert!(declared(&m, "db", "/app/other").is_err());
    assert!(declared(&m, "web", "/app/my.cnf").is_err());
    assert_eq!(owner(&m, "init").unwrap().process.name, "db");
    assert_eq!(owner(&m, "web").unwrap().process.name, "web");
    for (from, to) in [
        ("\"/app/my.cnf\", \"/app/extra.cnf\"", "\"/data/my.cnf\""),
        ("\"/app/my.cnf\", \"/app/extra.cnf\"", "\"/app/../my.cnf\""),
        ("\"/app/my.cnf\", \"/app/extra.cnf\"", "\"/bin/mariadbd\""),
        ("\"/app/my.cnf\", \"/app/extra.cnf\"", "\"/app/a b\""),
        ("config = [\"/app/my.cnf\", \"/app/extra.cnf\"]\n", ""),
        ("config_check = [\"/bin/mariadbd\", \"--help\"]\n", ""),
        (
            "config_check = [\"/bin/mariadbd\"",
            "config_check = [\"/data/x\"",
        ),
        ("config = [", "writable = [\"/app\"]\nconfig = ["),
    ] {
        assert!(TEXT.contains(from));
        assert!(Manifest::parse(&TEXT.replace(from, to)).is_err(), "{to}");
    }
}

#[test]
fn rights_show_new_config_files() {
    let new = Manifest::parse(TEXT).unwrap();
    let old = Manifest::parse(
        &TEXT
            .replace(", \"/app/extra.cnf\"", "")
            .replace("[ERROR]", "x"),
    )
    .unwrap();
    let diff = old.rights_diff(&new);
    assert_eq!(
        diff,
        [
            "+ config db: /app/extra.cnf can be changed from the console",
            "~ config_check db"
        ]
    );
    // База с правимым файлом при подмене не остаётся на прежнем.
    assert!(new.kept_programs(&new).is_empty());
}

/// [`put`] одной записи, когда беречь нечего.
fn put_free(entries: &mut Vec<Edit>, new: Edit) -> Result<(), &'static str> {
    put(entries, [new], |_| false)
}

#[test]
fn an_edit_follows_its_release_file() {
    let mut entries = Vec::new();
    put_free(&mut entries, edit("/app/my.cnf", "v1", Some("mine"))).unwrap();
    let text = |entries: &[Edit], base: &str| {
        active(entries, "db", "/app/my.cnf", &hash(base.as_bytes())).map(|t| t.data.to_string())
    };
    assert_eq!(text(&entries, "v1").as_deref(), Some("mine"));
    assert_eq!(text(&entries, "v2"), None);
    // Выбор для нового выпуска прежнего не трогает: откат вернёт правку.
    put_free(&mut entries, edit("/app/my.cnf", "v2", None)).unwrap();
    assert_eq!(text(&entries, "v2"), None);
    assert_eq!(text(&entries, "v1").as_deref(), Some("mine"));
    assert!(remove(&mut entries, "db", "/app/my.cnf", &hash(b"v1")));
    assert_eq!(text(&entries, "v1"), None);
}

#[test]
fn a_new_release_is_compared_with_edits() {
    let entries = [edit("/app/my.cnf", "v1", Some("mine"))];
    let see = |new: Sha| outlook(&entries, &now("v1"), |_, _| new);
    assert_eq!(see(hash(b"v1")).kept, ["db /app/my.cnf"]);
    assert_eq!(see(hash(b"mine")).same, ["db /app/my.cnf"]);
    let other = see(hash(b"v2"));
    assert_eq!(other.conflicts.len(), 1);
    assert!(refusal(&other.conflicts).contains("db /app/my.cnf"));
    assert!(!refusal(&other.conflicts).contains("mine"));
    let kept = settle(&other.conflicts, Choice::Keep).unwrap();
    assert_eq!(kept[0].text.as_ref().unwrap().data.as_ref(), "mine");
    assert_eq!(
        settle(&other.conflicts, Choice::Release).unwrap()[0].text,
        None
    );
    let gone = see(GONE);
    assert!(settle(&gone.conflicts, Choice::Keep).is_err());
    assert!(settle(&gone.conflicts, Choice::Release).is_ok());
    // Решённое второй раз не спрашивается; без правок спрашивать нечего.
    let settled = [entries[0].clone(), edit("/app/my.cnf", "v2", None)];
    assert!(
        outlook(&settled, &now("v1"), |_, _| hash(b"v2"))
            .conflicts
            .is_empty()
    );
    assert_eq!(
        outlook(&entries, &now("v0"), |_, _| hash(b"v2")),
        Outlook::default()
    );
}

/// Файл, который уже работал и был правлен, приходит в новом выпуске снова.
#[test]
fn an_old_edit_does_not_come_back_with_a_release() {
    let old = edit("/app/my.cnf", "v2", Some("old"));
    let to_v2 = |entries: &[Edit]| outlook(entries, &now("v3"), |_, _| hash(b"v2"));
    // Действует более новая правка: решает владелец.
    let mut entries = vec![old.clone(), edit("/app/my.cnf", "v3", Some("mine"))];
    let out = to_v2(&entries);
    assert_eq!((out.conflicts.len(), out.stale.len()), (1, 0));
    for choice in [Choice::Keep, Choice::Release] {
        let mut after = entries.clone();
        for e in settle(&out.conflicts, choice).unwrap() {
            put_free(&mut after, e).unwrap();
        }
        assert_eq!(to_v2(&after), Outlook::default(), "{choice:?}");
        // Правка после выбора — снова вопрос.
        put_free(&mut after, edit("/app/my.cnf", "v3", Some("newer"))).unwrap();
        assert_eq!(to_v2(&after).conflicts.len(), 1);
    }
    // Правки сейчас нет: работает файл выпуска, и это записано.
    for current in [None, Some("v2")] {
        entries = vec![old.clone()];
        entries.extend(current.map(|t| edit("/app/my.cnf", "v3", Some(t))));
        let out = to_v2(&entries);
        assert!(out.conflicts.is_empty());
        assert_eq!(out.stale, [edit("/app/my.cnf", "v2", None)]);
        for e in out.stale {
            put_free(&mut entries, e).unwrap();
        }
        assert!(to_v2(&entries).stale.is_empty());
    }
    // Программы или файла в работающем выпуске нет — то же.
    assert_eq!(
        outlook(std::slice::from_ref(&old), &[], |_, _| hash(b"v2"))
            .stale
            .len(),
        1
    );
    // Тот же файл, что и работает, правку сохраняет.
    let same = outlook(&[old], &now("v2"), |_, _| hash(b"v2"));
    assert_eq!((same.kept.len(), same.stale.len()), (1, 0));
}

#[test]
fn the_file_on_the_volume() {
    let entries = vec![
        edit("/app/my.cnf", "v1", Some("[mysqld]\n# reset x\nedit db\n")),
        edit("/app/my.cnf", "v2", None),
        edit("/app/extra.cnf", "v1", Some("")),
    ];
    let file = render(Some("a"), &entries);
    assert_eq!(
        replay(&file, Some("a"), hash).unwrap(),
        (entries.clone(), vec![])
    );
    assert_eq!(replay(&file, None, hash).unwrap().0, entries);
    let (left, dropped) = replay(&file, Some("b"), hash).unwrap();
    assert!(left.is_empty());
    assert_eq!(dropped, ["db /app/my.cnf", "db /app/extra.cnf"]);
    for cut in 1..file.len() {
        // Обрезанный файл — ошибка или меньше записей, но не паника.
        let _ = replay(&file[..cut], None, hash);
    }
    assert!(replay(b"edit db zz 1 /a\nx\n", None, hash).is_err());
}

#[test]
fn limits() {
    let mut entries = Vec::new();
    for i in 0..6 {
        put_free(&mut entries, edit("/app/my.cnf", &i.to_string(), Some("x"))).unwrap();
    }
    assert_eq!(entries.len(), 4);
    assert_eq!(entries[0].base, hash(b"2"));
    let big = "x".repeat(MAX_FILE);
    let full =
        (0..20).find(|i| put_free(&mut entries, edit(&format!("/f{i}"), "v", Some(&big))).is_err());
    assert_eq!(full, Some(7));
    assert!(check_text(&big).is_ok());
    assert!(check_text(&(big + "x")).is_err());
    assert!(check_text("a\0").is_err());
}

/// Правка работающего выпуска — самая старая, а выкатки одна за другой не
/// удались: она остаётся.
#[test]
fn edits_in_use_are_not_pushed_out() {
    let live = edit("/app/my.cnf", "live", Some("mine"));
    let in_use = |e: &Edit| e.base == live.base;
    let mut entries = vec![live.clone()];
    for i in 0..9 {
        put(&mut entries, [edit("/app/my.cnf", &i.to_string(), None)], in_use).unwrap();
        assert!(entries.contains(&live), "{i}");
    }
    assert_eq!(entries.len(), 4);
    // Беречь надо все: отказ, и ничего не изменилось.
    let before = entries.clone();
    assert!(put(&mut entries, [edit("/app/my.cnf", "x", None)], |_| true).is_err());
    assert_eq!(entries, before);
    // Замена записи о той же версии места не просит.
    put(&mut entries, [edit("/app/my.cnf", "live", Some("new"))], |_| true).unwrap();
    assert_eq!(entries.len(), 4);
}

/// Группа правок одной выкатки: все или ни одной.
#[test]
fn a_group_is_put_whole_or_not_at_all() {
    let mut entries: Vec<Edit> = (0..63).map(|i| edit(&format!("/f{i}"), "v", None)).collect();
    let before = entries.clone();
    let pair = [edit("/a", "v", None), edit("/b", "v", None)];
    assert!(put(&mut entries, pair.clone(), |_| false).is_err());
    assert_eq!(entries, before);
    entries.pop();
    put(&mut entries, pair, |_| false).unwrap();
    assert_eq!(entries.len(), 64);
}

#[test]
fn section_of_the_bundle() {
    let files = vec![
        ("/app/my.cnf".to_string(), hash(b"a")),
        ("/etc/b".to_string(), hash(b"b")),
    ];
    assert_eq!(parse_section(section(&files).as_bytes()), Some(files));
    assert_eq!(parse_section(b"nothing"), None);
}

#[test]
fn a_choice_is_taken_back_and_later_edits_stay() {
    let own = |t| edit("/app/my.cnf", t, Some(t));
    let before = vec![own("a"), own("b"), own("c"), own("d")];
    // Пятая запись о файле вытесняет самую старую, а выбор — прежнюю правку.
    let mut after = before.clone();
    put_free(&mut after, own("e")).unwrap();
    put_free(&mut after, edit("/app/my.cnf", "b", None)).unwrap();
    assert!(!after.contains(&own("a")) && !after.contains(&own("b")));
    let mut entries = after.clone();
    take_back(&mut entries, &before, &after);
    assert_eq!(entries, before);
    // Пока выпуск писался, поправили другой файл и один из этих.
    let mut entries = after.clone();
    let (other, mine) = (edit("/app/extra.cnf", "x", Some("y")), edit("/app/my.cnf", "c", Some("new")));
    put_free(&mut entries, other.clone()).unwrap();
    put_free(&mut entries, mine.clone()).unwrap();
    take_back(&mut entries, &before, &after);
    assert_eq!(entries, [own("a"), own("b"), own("d"), other, mine]);
}

#[test]
fn check_output_is_bounded_and_searched_whole() {
    let mut r = Report::new(Some("[ERROR]".into()));
    r.line(true, b"2026 [ERROR] bad value");
    for i in 0..5000 {
        r.line(false, format!("line {i}").as_bytes());
        r.line(true, format!("warn {i}").as_bytes());
    }
    assert!(r.found());
    let text = r.text();
    assert!(text.contains("bad value") && text.contains("warn 4999"));
    assert!(!text.contains("line ") && text.len() < 10_000);
    let mut quiet = Report::new(None);
    quiet.line(false, b"[ERROR] is not asked for");
    assert!(!quiet.found());
    assert!(quiet.text().contains("not asked for"));
}

#[test]
fn differences() {
    assert_eq!(diff("a\nb\nc\n", "a\nx\nc\n", 1000), "@ line 2\n-b\n+x\n");
    assert_eq!(
        diff("a\nb\nc\nd\n", "b\nc\ne\nd\n", 1000),
        "@ line 1\n-a\n@ line 4\n+e\n"
    );
    assert_eq!(diff("", "a\n", 1000), "@ line 1\n+a\n");
    assert_eq!(
        diff("a\n", "a", 1000),
        "only the end of the file or line ends differ\n"
    );
    // Таблицы не хватило: место целиком, но ни одна строка не потеряна.
    assert_eq!(
        diff("a\nb\nc\nd\n", "b\nc\ne\nd\n", 4),
        "@ line 1\n-a\n-b\n-c\n+b\n+c\n+e\n"
    );
    // Конец строки Windows — тоже отличие.
    assert_eq!(diff("a\nb\n", "a\r\nb\n", 1000), "@ line 1\n-a\n+a\r\n");
}

#[test]
fn a_choice_is_about_the_edit_it_saw() {
    let now = |base: &str| [("db".to_string(), "/app/my.cnf".to_string(), hash(base.as_bytes()))];
    let first = [edit("/app/my.cnf", "a", Some("x"))];
    let was = seen(&first, &now("a"));
    assert_eq!(moved(&was, &was), None);
    // Правка для другой версии файла работающего выпуска не касается.
    let more = [first[0].clone(), edit("/app/my.cnf", "b", Some("y"))];
    assert_eq!(moved(&was, &seen(&more, &now("a"))), None);
    let file = Some(("db", "/app/my.cnf"));
    let other = [edit("/app/my.cnf", "a", Some("y"))];
    assert_eq!(moved(&was, &seen(&other, &now("a"))), file, "changed");
    assert_eq!(moved(&was, &seen(&[], &now("a"))), file, "removed");
    assert_eq!(moved(&seen(&[], &now("a")), &was), file, "added");
    // Выпуск сменился: правленого файла в прежнем списке не было.
    assert_eq!(moved(&seen(&[], &[]), &was), file, "new file");
    assert_eq!(moved(&seen(&[], &[]), &seen(&[], &now("a"))), None, "new file, no edit");
}
