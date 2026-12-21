//! Хранилище файлов `/files`: ключи `files`, `files_mib`, `files_count`.

use wsos_manifest::Manifest;

fn manifest(app: &str, tail: &str) -> Result<Manifest, &'static str> {
    Manifest::parse(&format!(
        "[program.app]\ncommand = [\"/app\"]\nprofile = \"bun\"\n{app}\n{tail}"
    ))
    .map_err(|e| e.msg)
}

const JOB: &str = "[job.backup]\ncommand = [\"/b\"]\nprofile = \"bun\"\nconsole = true\ndata = \"app\"\n";

#[test]
fn files_is_a_right_of_the_process() {
    assert!(manifest("", "").unwrap().files_areas().is_empty());
    let m = manifest("files = true", JOB).unwrap();
    assert_eq!(m.files_areas(), ["app"]);
    assert!(m.programs[0].process.files && !m.jobs[0].process.files);
}

#[test]
fn limits_belong_to_the_area() {
    let m = manifest(
        "files = true\nfiles_mib = 2000\nfiles_count = 100",
        &format!("{JOB}files = true\nfiles_mib = 3000\n"),
    )
    .unwrap();
    assert_eq!(m.files_areas(), ["app"]);
    for b in [m.programs[0].process.budget, m.jobs[0].process.budget] {
        assert_eq!((b.files_mib, b.files_count), (3000, 100));
    }
}

#[test]
fn wrong_limits_are_refused() {
    assert!(manifest("files_mib = 100", "").is_err());
    assert!(manifest("files_count = 100", "").is_err());
    assert!(manifest("files = true\nfiles_mib = 0", "").is_err());
    assert!(manifest("files = true\nfiles_count = 1", "").is_err());
    assert!(manifest("files = 1", "").is_err());
}

#[test]
fn rights_diff_names_the_store() {
    let (off, on) = (
        manifest("", "").unwrap(),
        manifest("files = true\nfiles_mib = 10", "").unwrap(),
    );
    assert_eq!(
        off.rights_diff(&on),
        ["+ files app: the file store /files", "+ files_mib app: 0 -> 10"]
    );
    assert!(on.rights_diff(&off).contains(&"- files app: the file store /files".into()));
}

/// Хранилище баз `/db`: ключи `db`, `db_mib`.
#[test]
fn db_store() {
    let m = manifest("db = true\ndb_mib = 2000", &format!("{JOB}db = true\n")).unwrap();
    assert_eq!(m.db_areas(), ["app"]);
    assert!(m.files_areas().is_empty());
    // Предел один на область.
    for b in [m.programs[0].process.budget, m.jobs[0].process.budget] {
        assert_eq!(b.db_mib, 2000);
    }
    assert!(manifest("db_mib = 100", "").is_err());
    assert!(manifest("db = true\ndb_mib = 0", "").is_err());
    let (on, off) = (
        manifest("db = true\ndb_mib = 10", "").unwrap(),
        manifest("", "").unwrap(),
    );
    assert_eq!(
        off.rights_diff(&on),
        ["+ db app: the database store /db", "+ db_mib app: 0 -> 10"]
    );
}
