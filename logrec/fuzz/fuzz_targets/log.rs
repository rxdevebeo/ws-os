//! Записи с тома — любые байты; сообщение и поля — любой текст. Разбор не
//! падает, NDJSON и logfmt — всегда одна строка без управляющих символов,
//! закодированная запись разбирается в то же самое.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wsos_logrec::segment::{Header, records};
use wsos_logrec::{Format, MAX_RECORD, Meta, Record, Value, encode};

fn check(r: &Record) {
    for format in [Format::Json, Format::Logfmt, Format::Utc, Format::Uptime] {
        let mut s = String::new();
        r.write(format, &mut s).unwrap();
        assert!(s.ends_with('\n'));
        if matches!(format, Format::Json | Format::Logfmt) {
            assert!(!s[..s.len() - 1].chars().any(char::is_control));
        }
        if format == Format::Json {
            balanced(s.trim_end());
        }
    }
}

/// Объект JSON: вне строк — только разметка и числа, строки закрыты.
fn balanced(s: &str) {
    let (mut inside, mut escaped) = (false, false);
    for c in s.chars() {
        if inside {
            (escaped, inside) = match c {
                _ if escaped => (false, true),
                '\\' => (true, true),
                '"' => (false, false),
                _ => (false, true),
            };
        } else if c == '"' {
            inside = true;
        } else {
            assert!(c.is_ascii_alphanumeric() || "{}:,-".contains(c), "{s}");
        }
    }
    assert!(!inside && s.starts_with('{') && s.ends_with('}'));
}

fuzz_target!(|data: &[u8]| {
    let _ = Header::parse(data);
    records(data).for_each(|r| check(&r));
    let text = String::from_utf8_lossy(data);
    let middle = text.chars().count() / 2;
    let cut = text.char_indices().nth(middle).map_or(0, |c| c.0);
    let (message, value) = text.split_at(cut);
    let mut out = vec![0; MAX_RECORD];
    let meta = Meta {
        level: None,
        uptime_us: 1,
        unix_us: data.len() as u64,
        subsystem: value,
    };
    let fields = [("path", Value::Str(value)), ("n", Value::U64(7))];
    let n = encode(&mut out, &meta, format_args!("{message}"), &fields);
    let (r, len) = Record::parse(&out[..n]).unwrap();
    assert!(len == n && message.starts_with(r.message));
    check(&r);
});
