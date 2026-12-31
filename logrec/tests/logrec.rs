use wsos_logrec::ring::Ring;
use wsos_logrec::segment::{self, Header};
use wsos_logrec::{Fields, Format, Level, MAX_RECORD, Meta, Record, Stamps, Utc, Value, encode, set_unix};

const T: u64 = 1_797_121_981_006_789;

fn record(level: Option<Level>, subsystem: &str, message: &str, fields: Fields) -> Vec<u8> {
    let mut out = vec![0; MAX_RECORD];
    let meta = Meta {
        level,
        uptime_us: 5_374_123,
        unix_us: T,
        subsystem,
    };
    let n = encode(&mut out, &meta, format_args!("{message}"), fields);
    out.truncate(n);
    out
}

fn show(data: &[u8], format: Format) -> String {
    let mut s = String::new();
    Record::parse(data)
        .unwrap()
        .0
        .write(format, &mut s)
        .unwrap();
    s
}

#[test]
fn formats() {
    let r = record(
        None,
        "volume",
        "slow commit",
        &[
            ("ms", 120u64.into()),
            ("disk", "virtio blk".into()),
            ("ok", true.into()),
            ("code", (-5).into()),
        ],
    );
    let text = "volume: slow commit ms=120 disk=\"virtio blk\" ok=true code=-5\n";
    assert_eq!(show(&r, Format::Uptime), format!("[    5374] {text}"));
    assert_eq!(
        show(&r, Format::Utc),
        format!("2026-12-13 00:33:01.006 {text}")
    );
    assert_eq!(
        show(&r, Format::Json),
        "{\"time\":\"2026-12-13T00:33:01.006789Z\",\"level\":\"info\",\"subsystem\":\"volume\",\
         \"msg\":\"slow commit\",\"source\":\"kernel\",\"uptime_ms\":5374,\"ms\":120,\"disk\":\"virtio blk\",\"ok\":true,\"code\":-5}\n"
    );
    assert_eq!(
        show(&r, Format::Logfmt),
        "time=2026-12-13T00:33:01.006789Z level=info subsystem=volume msg=\"slow commit\" \
         source=kernel uptime_ms=5374 ms=120 disk=\"virtio blk\" ok=true code=-5\n"
    );
}

#[test]
fn level_comes_from_the_message_or_the_caller() {
    let r = record(None, "apps", "WARNING: app: no memory_mib", &[]);
    assert_eq!(Record::parse(&r).unwrap().0.level, Level::Warning);
    assert_eq!(
        show(&r, Format::Uptime),
        "[    5374] apps: WARNING: app: no memory_mib\n"
    );
    assert!(show(&r, Format::Json).contains("\"level\":\"warning\""));
    assert!(show(&r, Format::Json).contains("\"msg\":\"app: no memory_mib\""));
    let mut r = record(Some(Level::Error), "panic", "at main.rs", &[]);
    assert_eq!(show(&r, Format::Uptime), "[    5374] panic: at main.rs\n");
    assert!(show(&r, Format::Json).contains("\"level\":\"error\""));
    set_unix(&mut r, 1_000_000);
    assert!(show(&r, Format::Utc).starts_with("1970-01-01 00:00:01.000 panic: "));
}

#[test]
fn program_output_is_prefixed_in_text_and_structured_outside() {
    let fields: Fields = &[
        ("program", "app".into()),
        ("pid", 7u32.into()),
        ("stream", "stderr".into()),
    ];
    let r = record(Some(Level::Info), "user", "WARNING: {\"a\":1}", fields);
    assert_eq!(
        show(&r, Format::Uptime),
        "[    5374] user: app[7]: WARNING: {\"a\":1}\n"
    );
    assert!(show(&r, Format::Json).ends_with(
        "\"msg\":\"WARNING: {\\\"a\\\":1}\",\"source\":\"program\",\"uptime_ms\":5374,\"program\":\"app\",\"pid\":7,\"stream\":\"stderr\"}\n"
    ));
}

#[test]
fn hostile_text_stays_in_its_field() {
    let evil = "a\"b\\c\nd\u{1b}[2J\u{85}\u{2028}=x level=error";
    let r = record(Some(Level::Info), "gw", evil, &[("path", evil.into())]);
    for format in [Format::Json, Format::Logfmt] {
        let s = show(&r, format);
        assert_eq!(s.matches('\n').count(), 1, "{s}");
        assert!(!s.trim_end().chars().any(char::is_control), "{s}");
        assert!(!s.contains('\u{2028}'));
        assert_eq!(s.matches("\\\"").count(), 2, "{s}");
    }
    let s = show(&r, Format::Uptime);
    assert!(!s.contains('\u{1b}'), "{s}");
}

#[test]
fn foreign_words_are_marked() {
    let r = record(None, "breach", "GET /x from 1.2.3.4", &[(wsos_logrec::QUOTES, true.into())]);
    assert!(show(&r, Format::Json).contains("\"source\":\"mixed\",\"uptime_ms\":5374}"));
    assert!(show(&r, Format::Logfmt).contains(" source=mixed "));
    assert_eq!(show(&r, Format::Uptime), "[    5374] breach: GET /x from 1.2.3.4\n");
    // Имя файла с переводом строки второй строки не начинает.
    let r = record(
        None,
        "user",
        "app[7]: write to /data/a\n[    1] gw:\tb\\n refused",
        &[(wsos_logrec::QUOTES, true.into())],
    );
    assert_eq!(
        show(&r, Format::Uptime),
        "[    5374] user: app[7]: write to /data/a\\n[    1] gw:\\tb\\n refused\n"
    );
    // Невидимое: направление письма, нулевая ширина, теги за пределами BMP.
    let r = record(None, "gw", "a\u{202e}b\u{200b}c\u{e0041}d", &[]);
    assert_eq!(show(&r, Format::Uptime), "[    5374] gw: a\\u{202e}b\\u{200b}c\\u{e0041}d\n");
    assert!(show(&r, Format::Json).contains("a\\u202eb\\u200bc\\udb40\\udc41d"));
}

#[test]
fn long_messages_are_cut_on_a_character() {
    let long = "ы".repeat(MAX_RECORD);
    let r = record(None, "x", &long, &[("k", long.as_str().into())]);
    assert!(r.len() <= MAX_RECORD);
    let (parsed, n) = Record::parse(&r).unwrap();
    assert_eq!(n, r.len());
    assert!(parsed.message.len() > 7000 && long.starts_with(parsed.message));
    assert_eq!(parsed.fields().count(), 1);
}

#[test]
fn damaged_records_are_refused() {
    let r = record(None, "volume", "text", &[("k", 1u64.into())]);
    for n in 0..r.len() {
        assert!(Record::parse(&r[..n]).is_none());
    }
    let mut key = r.clone();
    let at = key.len() - 10;
    assert_eq!(key[at], b'k');
    key[at] = b'"';
    assert!(Record::parse(&key).is_none());
}

#[test]
fn ring_keeps_the_newest_whole_records() {
    let mut ring = Box::new(Ring::<{ 2 * MAX_RECORD }>::new());
    let mut buf = vec![0; MAX_RECORD];
    let mut seen = Vec::new();
    let mut follower = 0;
    for i in 0..3000 {
        let r = record(None, "n", &format!("{i}{}", "x".repeat(i * 37 % 500)), &[]);
        ring.push(&r).unwrap();
        if i % 5 == 0 {
            while let Some((n, next)) = ring.read(follower, &mut buf) {
                let (r, _) = Record::parse(&buf[..n]).unwrap();
                seen.push(r.message.trim_end_matches('x').parse::<usize>().unwrap());
                follower = next;
            }
        }
    }
    assert_eq!(seen, (0..=2995).collect::<Vec<_>>());
    assert!(ring.end() - ring.start() > 2 * MAX_RECORD as u64 - 600);
    let (pos, n) = ring.tail(3);
    assert_eq!(n, 3);
    let (n, _) = ring.read(pos, &mut buf).unwrap();
    assert!(
        Record::parse(&buf[..n])
            .unwrap()
            .0
            .message
            .starts_with("2997")
    );
    // Вытесненная позиция — самая старая запись.
    let (n, _) = ring.read(0, &mut buf).unwrap();
    assert!(Record::parse(&buf[..n]).is_some());
    let (pos, all) = ring.tail(usize::MAX);
    assert!(pos == ring.start() && all > 10);
    assert!(ring.read(ring.end(), &mut buf).is_none());
    assert!(ring.push(&[1, 2, 3]).is_none());
}

#[test]
fn segments() {
    let head = Header {
        number: 9,
        boot: T,
        len: 100,
    };
    assert_eq!(Header::parse(&head.encode()), Some(head));
    assert_eq!(Header::parse(&[0; 32]), None);
    let mut big = head.encode();
    big[24..].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(Header::parse(&big), None);
    let (a, b) = (record(None, "a", "1", &[]), record(None, "b", "2", &[]));
    let mut data = [a.clone(), b].concat();
    let names = |d: &[u8]| {
        segment::records(d)
            .map(|r| r.subsystem.to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(names(&data), ["a", "b"]);
    data[a.len()] = 0;
    assert_eq!(names(&data), ["a"]);
    assert!(segment::fits(0, &a));
    assert!(!segment::fits(
        segment::SIZE - segment::HEADER - a.len() + 1,
        &a
    ));
}

#[test]
fn utc() {
    assert_eq!(Utc(0, 3, ' ').to_string(), "1970-01-01 00:00:00.000");
    let leap = 1_709_164_800 + 86_399; // 29 февраля 2024
    assert_eq!(
        Utc(leap * 1_000_000 + 999_999, 6, 'T').to_string(),
        "2024-02-29T23:59:59.999999"
    );
}

#[test]
fn selection() {
    let own = |m: &str| record(None, "apps", m, &[]);
    let about = |data: &[u8], name: &str| Record::parse(data).unwrap().0.about(name);
    for text in [
        "app: ready",
        "app[12]: killed",
        "app.0[7]: exit",
        "job app: exited",
    ] {
        assert!(about(&own(text), "app"), "{text}");
    }
    for text in [
        "apple: x",
        "app.x: y",
        "app. : y",
        "my app: x",
        "app",
        "the app[1]",
    ] {
        assert!(!about(&own(text), "app"), "{text}");
    }
    let warning = record(Some(Level::Warning), "apps", "WARNING: app: bad", &[]);
    assert!(about(&warning, "app"));
    let output = record(
        None,
        "user",
        "web: hello",
        &[
            ("program", "app.1".into()),
            ("pid", 5u64.into()),
            ("stream", "stdout".into()),
        ],
    );
    // Вывод принадлежит тому, кто его написал, а не тому, кто в нём назван.
    assert!(about(&output, "app") && about(&output, "app.1") && !about(&output, "web"));

    let has = |needle: &str| Record::parse(&output).unwrap().0.contains(needle);
    assert!(has("HELLO") && has("stdout") && has("user") && has(""));
    assert!(!has("hello!") && !has("pid"));
}

#[test]
fn error_prefixes_set_the_level_without_a_caller_hint() {
    for message in ["ERROR: panic", "EXCEPTION: trap"] {
        let r = record(None, "kernel", message, &[]);
        assert_eq!(Record::parse(&r).unwrap().0.level, Level::Error);
    }
}

#[test]
fn truncation_keeps_whole_characters_and_whole_fields() {
    let message = "€".repeat(3000);
    let value = "z".repeat(200);
    let keys = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"];
    let fields: Vec<(&str, Value)> = keys.iter().map(|k| (*k, value.as_str().into())).collect();
    let r = record(None, "граница", &message, &fields);
    assert!(r.len() <= MAX_RECORD);
    let (parsed, n) = Record::parse(&r).unwrap();
    assert_eq!(n, r.len());
    assert!(parsed.message.len() > 6000 && message.starts_with(parsed.message));
    assert!(parsed.message.chars().all(|c| c == '€'));
    let kept: Vec<_> = parsed.fields().collect();
    assert!(kept.len() < fields.len(), "part of the fields must not fit");
    assert!(kept.iter().all(|(_, v)| *v == Value::Str(value.as_str())));
    // Длинные подсистема и значение режутся по границе символа.
    let long_value = "€".repeat(200);
    let r = record(
        None,
        &"€".repeat(20),
        "m",
        &[("k", Value::Str(&long_value))],
    );
    let (parsed, _) = Record::parse(&r).unwrap();
    assert_eq!(parsed.subsystem, "€".repeat(10));
    let (key, value) = parsed.fields().next().unwrap();
    assert_eq!(key, "k");
    assert_eq!(value, Value::Str(&"€".repeat(85)));
}

#[test]
fn damaged_header_level_field_kind_and_short_unix_are_rejected() {
    let r = record(None, "volume", "slow commit", &[("k", 1u64.into())]);
    for (offset, value) in [(2, 3u8), (20 + 1 + 6 + 2 + 11 + 2, 9u8)] {
        let mut bad = r.clone();
        bad[offset] = value;
        assert!(Record::parse(&bad).is_none(), "offset {offset}");
    }
    let mut short = [0u8; 10];
    set_unix(&mut short, 99);
    assert_eq!(short, [0; 10]);
    let mut ring: Ring<{ MAX_RECORD }> = Ring::default();
    assert_eq!(ring.start(), 0);
    assert_eq!(ring.end(), 0);
    assert!(ring.push(&r).is_some());
}

/// Болтливый владелец вытесняет свои куски; чужие остаются, пока их не больше
/// равной доли, и свободное место достаётся тому, кому оно нужно.
#[test]
fn a_noisy_owner_evicts_itself() {
    use wsos_logrec::segment::victim;
    let mut slots = vec![None; 16];
    let mut number = 0;
    let mut put = |slots: &mut Vec<Option<(u8, u64)>>, owner: u8| {
        let i = victim(slots, owner).unwrap();
        slots[i] = Some((owner, number));
        number += 1;
    };
    let held = |slots: &Vec<Option<(u8, u64)>>, owner: u8| {
        slots.iter().flatten().filter(|s| s.0 == owner).count()
    };
    for _ in 0..40 {
        put(&mut slots, 1);
    }
    assert_eq!(held(&slots, 1), 16, "один владелец занимает всё");
    for _ in 0..3 {
        put(&mut slots, 0);
    }
    put(&mut slots, 2);
    let kernel: Vec<_> = slots.iter().flatten().filter(|s| s.0 == 0).copied().collect();
    for _ in 0..1000 {
        put(&mut slots, 1);
    }
    assert_eq!(
        slots.iter().flatten().filter(|s| s.0 == 0).copied().collect::<Vec<_>>(),
        kernel
    );
    assert_eq!((held(&slots, 1), held(&slots, 2)), (12, 1));
    for _ in 0..1000 {
        put(&mut slots, 0);
        put(&mut slots, 1);
    }
    assert_eq!(held(&slots, 2), 1, "тихий сосед на месте");
    assert!(held(&slots, 0) >= 5 && held(&slots, 1) >= 5);
    // Владельцев больше, чем мест: кусок всё равно находится.
    let mut few = vec![None; 2];
    for owner in 0..5 {
        put(&mut few, owner);
    }
    assert!(few.iter().all(Option::is_some));
}

/// Сообщение до [`MAX_MESSAGE`] байт доходит целиком: у записи журнала
/// действий в конце тег.
#[test]
fn a_message_within_the_limit_keeps_its_end() {
    let subsystem = "s".repeat(64);
    let text = format!("{}tag", "x".repeat(wsos_logrec::MAX_MESSAGE - 3));
    let data = record(None, &subsystem, &text, &[]);
    let (r, _) = Record::parse(&data).unwrap();
    assert!(r.message.ends_with("tag"));
    assert_eq!(wsos_logrec::cut("яя", 3), "я");
}

/// Делит строки одного потока на сообщения: сколько строк в каждом.
fn blocks(text: &str) -> Vec<usize> {
    use wsos_logrec::block::Block;
    let mut open: Option<Block> = None;
    let mut sizes = Vec::new();
    for line in text.lines() {
        if open.as_mut().is_some_and(|b| b.goes_on(10, line)) {
            *sizes.last_mut().unwrap() += 1;
        } else {
            open = Some(Block::start(10, line));
            sizes.push(1);
        }
    }
    sizes
}

#[test]
fn a_stack_trace_is_one_message() {
    for (name, trace) in [
        (
            "php",
            "PHP Fatal error:  Uncaught Exception: no in /app/index.php:3\nStack trace:\n#0 /app/index.php(7): f()\n#1 {main}\n\nNext RuntimeException: yes in /app/index.php:9\nStack trace:\n#0 {main}\n  thrown in /app/index.php on line 9",
        ),
        (
            "laravel",
            "[2026-12-25 10:00:00] production.ERROR: no {\"exception\":\"[object] (Exception(code: 0): no at /app/a.php:3)\n[stacktrace]\n#0 /app/a.php(7): f()\n#1 {main}\n\"} ",
        ),
        (
            "python",
            "Internal Server Error: /x\nTraceback (most recent call last):\n  File \"/app/a.py\", line 3, in f\n    g()\nKeyError: 'a'\n\nDuring handling of the above exception, another exception occurred:\n\nTraceback (most recent call last):\n  File \"/app/a.py\", line 5, in f\nValueError: no",
        ),
        ("node", "Error: no\n    at f (/app/a.js:3:9)\n    at main (/app/a.js:7:1) {\n  code: 'E_NO'\n}"),
        ("ruby", "/app/a.rb:3:in 'f': no (RuntimeError)\n\tfrom /app/a.rb:7:in '<main>'"),
        ("rails", "RuntimeError (no):\n  \napp/models/user.rb:3:in 'User#name'\napp/controllers/a.rb:5:in 'block in A#show'"),
        ("java", "java.lang.IllegalStateException: no\n\tat A.f(A.java:3)\nCaused by: java.io.IOException: no\n\tat A.g(A.java:9)\n\t... 1 more"),
        (
            "go",
            "panic: no\n\ngoroutine 1 [running]:\nmain.f(...)\n\t/app/a.go:3\nmain.main()\n\t/app/a.go:7 +0x1d\ncreated by main.g in goroutine 1\n\t/app/a.go:9\nexit status 2",
        ),
    ] {
        let n = trace.lines().count();
        assert_eq!(blocks(trace), [n], "{name}");
        // Обычная строка после стека и две подряд — свои сообщения.
        assert_eq!(blocks(&format!("{trace}\nGET / 200\nGET /a 200")), [n, 1, 1], "{name}");
    }
    assert_eq!(blocks("GET / 200\n#tag is not a frame\n{\"a\":1}\nNextcloud started"), [1, 1, 1, 1]);
}

#[test]
fn a_message_ends_after_a_pause_or_at_its_limit() {
    use wsos_logrec::block::Block;
    let mut b = Block::start(5_000_000, "Error: no");
    assert!(b.goes_on(6_000_000, "    at f"));
    assert!(!b.goes_on(7_000_001, "    at g"), "пауза");
    assert!(!b.goes_on(1, "    at g"), "другая загрузка: время пошло назад");
    let endless = " x\n".repeat(1200);
    assert_eq!(blocks(&endless), [500, 500, 200]);
}

#[test]
fn request_records_survive_the_trip_and_damage() {
    use wsos_logrec::access::{Entry, MAX, MAX_PATH, record_len, whole};
    let entry = Entry {
        unix_us: 1_766_656_800_123_456,
        total_us: 12_345,
        server: 7,
        target: 3000,
        port: 443,
        status: 200,
        client: Some("203.0.113.5".parse().unwrap()),
        method: "GET",
        path: b"/a\"b\\\n\xff/\xd1\x8b",
        cut: false,
        h2: true,
        hit: false,
        refresh: false,
        completed: true,
    };
    let mut out = [0; MAX];
    let n = entry.encode(&mut out);
    assert_eq!(Entry::parse(&out[..n]), Some((entry, n)));
    for cut in 0..n {
        assert_eq!(Entry::parse(&out[..cut]), None);
    }
    let (mut text, mut json) = (String::new(), String::new());
    entry.text("shop.example", "app", &mut text).unwrap();
    assert_eq!(
        text,
        "2025-12-25 10:00:00.123 200     12.3 ms  203.0.113.5  GET shop.example/a\\\"b\\\\\\n\\xff/\\xd1\\x8b  app  h2\n"
    );
    entry.json("shop.example", "app", &mut json).unwrap();
    assert_eq!(
        json,
        "{\"time\":\"2025-12-25T10:00:00.123456Z\",\"client\":\"203.0.113.5\",\"method\":\"GET\",\"domain\":\"shop.example\",\"port\":443,\"path\":\"/a\\\"b\\\\\\n\u{fffd}/ы\",\"path_cut\":false,\"status\":200,\"duration_us\":12345,\"program\":\"app\",\"h2\":true,\"cache_hit\":false,\"refresh\":false,\"completed\":true}\n"
    );
    // Путь длиннее предела помечен; кусок делится по целым записям.
    let long = vec![b'a'; MAX_PATH + 1];
    let mut two = out[..n].to_vec();
    let m = Entry { path: &long, client: None, ..entry }.encode(&mut out);
    let (seen, _) = Entry::parse(&out[..m]).unwrap();
    assert!(seen.cut && seen.path.len() == MAX_PATH && seen.client.is_none());
    two.extend_from_slice(&out[..m]);
    assert_eq!((whole(&two, two.len()), whole(&two, two.len() - 1), whole(&two, n - 1)), (n + m, n, 0));
    // Любые байты с тома — без паники.
    for i in 0..two.len() {
        let mut bad = two.clone();
        bad[i] ^= 0xff;
        if let Some((e, len)) = Entry::parse(&bad) {
            assert!(len <= bad.len());
            e.text("", "", &mut text).unwrap();
            e.json("", "", &mut json).unwrap();
        }
    }
    assert_eq!(record_len(&[0, 0]), None);
}

/// Две записи в одну микросекунду и часы, отставшие на другом ядре.
#[test]
fn every_record_has_its_own_time() {
    let mut stamps = Stamps::new();
    let got = [0, 0, 100, 100, 99, 200].map(|now| stamps.next(now));
    assert_eq!(got, [1, 2, 100, 101, 102, 200]);
}
