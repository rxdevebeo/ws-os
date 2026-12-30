//! Файлы логов в `/data` и журнал запросов: ключи и выбор файлов.

use wsos_manifest::{Manifest, logfiles};

fn parse(top: &str, keys: &str) -> Result<Manifest, wsos_manifest::Error> {
    Manifest::parse(&format!(
        "volume = true\n{top}\n[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"native\"\nport = 3000\n{keys}\n"
    ))
}

#[test]
fn patterns_name_logs_in_data_only() {
    let of = |p: &str| parse("", &format!("log_files = [{p:?}]"));
    for good in ["/data/app.log", "/data/log/*.log", "/data/log/app-*", "/data/a.b/x*y"] {
        let m = of(good).unwrap();
        assert_eq!((m.programs[0].process.log_files.as_slice(), m.programs[0].process.log_files_mib), (&[good.to_string()][..], 32));
    }
    for bad in [
        "/app/app.log", "/data", "/data/", "/data/*", "/data/*/app.log", "/data/../app/x.log", "/data/a*b*.log",
        "/data/a b.log", "/database/app.log", "app.log", "/data//app.log", "",
    ] {
        assert!(of(bad).is_err(), "{bad}");
    }
    assert!(parse("", "log_files_mib = 8").is_err());
    assert!(parse("", "log_files = [\"/data/a.log\", \"/data/a.log\"]").is_err());
}

#[test]
fn an_old_part_is_told_from_a_log() {
    let role = |name| logfiles::role("*.log", name);
    assert_eq!((role("a.log"), role("a.log.1")), (Some(false), Some(true)));
    assert_eq!((role("a.txt"), role("a.log.2"), role("a.log.1.1"), role(".log")), (None, None, None, Some(false)));
    assert_eq!(logfiles::role("app*", "app.log.1"), Some(false));
    // Начало и конец образца не накладываются.
    assert!(!logfiles::matches("aba*aba", "ababa"));
}

#[test]
fn the_oldest_go_first_and_the_newest_stays() {
    let mib = 1 << 20;
    let excess = |files: &[(u64, i64)], most| {
        let log = |&(len, mtime)| logfiles::Log { len, mtime, mapped: false };
        let found = logfiles::excess(&files.iter().map(log).collect::<Vec<_>>(), most);
        assert!(!found.mapped);
        found.delete
    };
    assert_eq!(excess(&[], 1), []);
    assert_eq!(excess(&[(mib, 1), (mib, 2)], 2), []);
    assert_eq!(excess(&[(mib, 3), (mib, 1), (mib, 2)], 2), [1]);
    assert_eq!(excess(&[(mib, 3), (mib, 1), (mib, 2)], 1), [1, 2]);
    assert_eq!(excess(&[(9 * mib, 1)], 1), []);
    // Пустой места не освободит.
    assert_eq!(excess(&[(0, 1), (mib, 2), (mib, 3), (0, 4)], 1), [1]);
}

/// Отображённый файл без имени места не вернёт: он остаётся, а о превышении
/// предела становится известно.
#[test]
fn a_mapped_file_stays() {
    let log = |len: u64, mtime, mapped| logfiles::Log { len: len << 20, mtime, mapped };
    let files = [log(2, 1, true), log(1, 2, false), log(1, 3, false)];
    let found = |most| {
        let e = logfiles::excess(&files, most);
        (e.delete, e.mapped)
    };
    assert_eq!(found(4), (vec![], false));
    assert_eq!(found(3), (vec![1], false));
    assert_eq!(found(2), (vec![1], true));
}

#[test]
fn a_tail_begins_with_a_whole_line() {
    // Хвост файла из `keep` байт, прочитанный кусками по `step`.
    let tail = |file: &[u8], keep: usize, step: usize| {
        let start = file.len().saturating_sub(keep);
        let mut cut = start > 0;
        let mut out = Vec::new();
        for piece in file[start.saturating_sub(1)..].chunks(step) {
            out.extend_from_slice(logfiles::whole_lines(piece, &mut cut));
        }
        out
    };
    for step in 1..9 {
        assert_eq!(tail(b"x\nabc\ndef\n", 8, step), b"abc\ndef\n");
        assert_eq!(tail(b"x\nabc\ndef\n", 7, step), b"def\n");
        assert_eq!(tail(b"x\nabc\ndef\n", 100, step), b"x\nabc\ndef\n");
        assert_eq!(tail(b"one long line", 5, step), b"");
        assert_eq!(tail(b"\n\n\n", 2, step), b"\n\n");
    }
}

#[test]
fn the_request_log_needs_a_volume_and_a_reboot() {
    assert_eq!(parse("", "").unwrap().access_log_mib, 0);
    let on = parse("access_log_mib = 16", "").unwrap();
    assert_eq!(on.access_log_mib, 16);
    assert_eq!(parse("", "").unwrap().live_obstacles(&on), ["access_log_mib changed"]);
    let no_volume = "access_log_mib = 16\n[program.app]\ncommand = [\"/bin/app\"]\nprofile = \"native\"\n";
    assert!(Manifest::parse(no_volume).unwrap_err().msg.contains("needs volume"));
}
