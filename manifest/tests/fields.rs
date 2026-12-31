//! Таблица ключей (`src/fields.rs`) и разбор говорят об одном: каждая строка
//! читается, границы и умолчания действуют, примеры и `needs` верны.

use wsos_manifest::fields::{DOCS, Doc, FIELDS, Field, Kind, SECTIONS, Without, find};
use wsos_manifest::{Error, Manifest};

/// Строки таблицы по секциям.
fn rows() -> impl Iterator<Item = (&'static str, &'static Field, &'static Doc)> {
    let rows = FIELDS.iter().zip(DOCS);
    rows.flat_map(|(f, d)| f.sections.iter().map(move |s| (*s, f, d)))
}

fn doc(section: &str, key: &str) -> &'static Doc {
    rows().find(|(s, f, _)| *s == section && f.key == key).unwrap().2
}

/// Подходящее значение ключа.
fn sample(section: &str, key: &str) -> String {
    let field = find(section, key).unwrap_or_else(|| panic!("{section}.{key}: no such key"));
    let example = doc(section, key).example;
    match field.kind {
        Kind::Bool => "true".into(),
        Kind::Int { .. } if key == "port" => "3000".into(),
        Kind::Int { min, .. } => min.to_string(),
        Kind::Choice(words) => format!("{:?}", words[0]),
        Kind::Text(_) => {
            assert_eq!(example.len(), 1, "{section}.{key}: one example");
            format!("{:?}", example[0])
        }
        Kind::List { .. } => {
            assert!(!example.is_empty(), "{section}.{key}: no example");
            format!("{example:?}")
        }
    }
}

/// Манифест с ключом `key = value` и всем, что ему нужно; второе — строка ключа.
fn manifest(section: &str, key: &str, value: &str) -> (String, usize) {
    let mut lines = vec![(key, value.to_string())];
    let mut last = key;
    while let Some(needs) = doc(section, last).needs {
        last = needs.split(" | ").next().unwrap();
        lines.push((last, sample(section, last)));
    }
    let add = |lines: &mut Vec<_>, key: &'static str, value: &str| {
        lines.push((key, value.to_string()));
    };
    let has = |lines: &[(&str, String)], keys: &[&str]| lines.iter().any(|l| keys.contains(&l.0));
    match section {
        "program" | "job" => {
            if !has(&lines, &["command"]) {
                add(&mut lines, "command", "[\"/bin/x\"]");
            }
            if !has(&lines, &["profile"]) {
                add(&mut lines, "profile", if key == "jit" { "\"python\"" } else { "\"bun\"" });
            }
            if key == "console" && value == "false" {
                add(&mut lines, "schedule", "\"0 3 * * *\"");
            }
            if section == "job" && !has(&lines, &["before", "schedule", "console"]) {
                add(&mut lines, "console", "true");
            }
        }
        "" if key == "gateway_rate_per_ip" => {
            add(&mut lines, "gateway_burst_per_ip", "2000000");
        }
        "signal" if key == "soft_at" => {
            add(&mut lines, "hard_at", "0");
        }
        "server" => {
            if !has(&lines, &["server_name"]) {
                add(&mut lines, "server_name", "[\"example.com\"]");
            }
            if !has(&lines, &["proxy_pass", "root", "alias", "return"]) {
                add(&mut lines, "proxy_pass", "\"app\"");
            }
        }
        "location" => {
            for (key, value) in [("server", "\"main\""), ("path", "\"/x/\"")] {
                if !has(&lines, &[key]) {
                    add(&mut lines, key, value);
                }
            }
        }
        "network" if !has(&lines, &["ipv4_address"]) => {
            add(&mut lines, "ipv4_address", "\"10.0.0.2/32\"");
        }
        _ => {}
    }
    let own: String = lines.iter().map(|(k, v)| format!("{k} = {v}\n")).collect();
    let program = |name: &str, rest: &str| {
        format!("[program.{name}]\ncommand = [\"/bin/x\"]\nprofile = \"native\"\n{rest}\n")
    };
    let other = program("other", "port = 4000");
    let site = format!("{}{}", program("app", "port = 5000"), program("tls", "tls = true"));
    // Программа входа из примера `auth_request`.
    let site = match key {
        "auth_request" => format!("{site}{}", program("auth", "port = 5100")),
        _ => site,
    };
    match section {
        "" => {
            let acme = "[server.main]\nserver_name = [\"example.com\"]\nssl_certificate = \"acme\"\nproxy_pass = \"app\"\n";
            let rest = match key {
                "acme_directory" => {
                    format!("volume = true\n{site}{}{acme}", program("acme", "port = 6000\nacme = true"))
                }
                _ => other,
            };
            (format!("{own}{rest}"), 1)
        }
        "location" => {
            let main = "[server.main]\nserver_name = [\"example.com\"]\nproxy_pass = \"app\"\n";
            (format!("[location.x]\n{own}{site}{main}"), 2)
        }
        "server" => (format!("[server.x]\n{own}{site}"), 2),
        "signal" => (format!("[signal.login-failed]\n{own}{other}"), 2),
        "network" => (format!("[network.x]\n{own}{other}"), 2),
        "program" if key == "acme" && value == "true" => {
            let server = "[server.main]\nserver_name = [\"example.com\"]\nssl_certificate = \"acme\"\nproxy_pass = \"app\"\n";
            (format!("[program.x]\n{own}{site}{server}"), 2)
        }
        _ => (format!("[{section}.x]\n{own}{other}"), 2),
    }
}

fn error(text: &str) -> Error {
    Manifest::parse(text).expect_err(text)
}

/// Строка таблицы без чтения в разборе дала бы `unknown key`.
#[test]
fn every_key_is_read_as_its_kind() {
    for (section, f, _) in rows() {
        let (value, want) = match f.kind {
            Kind::Bool => ("1", "expected true or false"),
            Kind::Int { .. } => ("true", "expected an integer"),
            Kind::Choice(_) | Kind::Text(_) => ("1", "expected a string"),
            Kind::List { .. } => ("1", "expected a list of strings"),
        };
        let (text, line) = manifest(section, f.key, value);
        assert_eq!(error(&text), Error { line, msg: want }, "{text}");
    }
}

#[test]
fn samples_are_accepted() {
    for (section, f, _) in rows() {
        if section == "server" && f.key == "alias" {
            continue; // только в `location`: так и сказано в описании
        }
        let (mut text, _) = manifest(section, f.key, &sample(section, f.key));
        // Терминатор в манифесте один, `acme` нужен том.
        if f.key == "acme" {
            text = format!("volume = true\n{text}");
        }
        if let Err(e) = Manifest::parse(&text) {
            panic!("line {}: {}\n{text}", e.line, e.msg);
        }
    }
}

#[test]
fn bounds_come_from_the_table() {
    for (section, f, _) in rows() {
        let bad: Vec<String> = match f.kind {
            Kind::Int { min, max } => {
                let below = min.checked_sub(1).map(|v| v.to_string());
                below.into_iter().chain([(u64::from(max) + 1).to_string(), (1u64 << 40).to_string()]).collect()
            }
            Kind::Choice(_) => vec!["\"no-such-word\"".into(), "\"\"".into()],
            Kind::List { min, max, .. } => {
                // Больше 64 строк не бывает ни у какого списка.
                let long = (max < 64).then(|| format!("{:?}", vec!["x"; max + 1]));
                (min > 0).then(|| "[]".to_string()).into_iter().chain(long).collect()
            }
            Kind::Bool | Kind::Text(_) => continue,
        };
        for value in bad {
            let (text, line) = manifest(section, f.key, &value);
            assert_eq!(error(&text), Error { line, msg: f.expect }, "{text}");
        }
        if let Kind::Int { max, .. } = f.kind {
            // Выше порта 65535 экземпляру не хватило бы номера.
            let max = if f.key == "port" { max - 1 } else { max };
            let (text, _) = manifest(section, f.key, &max.to_string());
            assert!(Manifest::parse(&text).is_ok(), "{text}");
        }
    }
}

/// Значение по умолчанию, записанное явно, ничего не меняет.
#[test]
fn defaults_are_what_the_parser_does() {
    for (section, f, _) in rows() {
        let value = match f.default {
            Without::Bool(v) => v.to_string(),
            Without::Int(v) => v.to_string(),
            Without::Unset => continue,
            Without::Required => {
                let (text, _) = manifest(section, f.key, &sample(section, f.key));
                let cut: Vec<&str> = text.lines().filter(|l| !l.starts_with(&format!("{} =", f.key))).collect();
                assert!(Manifest::parse(&cut.join("\n")).is_err(), "{section}.{}", f.key);
                continue;
            }
        };
        let (text, line) = manifest(section, f.key, &value);
        let with = Manifest::parse(&text).unwrap_or_else(|e| panic!("{}: {}\n{text}", e.line, e.msg));
        let mut lines: Vec<&str> = text.lines().collect();
        lines[line - 1] = "";
        let without = lines.join("\n");
        assert_eq!(Manifest::parse(&without).as_ref(), Ok(&with), "{text}");
    }
}

#[test]
fn table_is_consistent() {
    assert_eq!(FIELDS.len(), DOCS.len());
    let mut seen = std::collections::BTreeSet::new();
    for (section, f, d) in rows() {
        assert!(seen.insert((section, f.key)), "{section}.{}: twice", f.key);
        assert!(SECTIONS.iter().any(|s| s.0 == section), "{section}");
        assert!(d.text.is_ascii() && !d.text.is_empty() && !d.text.ends_with('.'), "{}", f.key);
        for key in d.needs.iter().flat_map(|n| n.split(" | ")) {
            assert!(find(section, key).is_some(), "{section}.{} needs {key}", f.key);
        }
    }
}

/// Что показывает сравнение выпусков (`Manifest::rights_diff`), когда ключ
/// появился или исчез. `wsos deploy` не переспрашивает, только если все строки
/// начинаются с `-`: ослабление защиты среди них — ошибка.
#[test]
fn a_weaker_release_is_not_shown_as_narrower() {
    let mut narrower = Vec::new();
    let mut silent = Vec::new();
    for (section, f, _) in rows() {
        let (mut text, line) = manifest(section, f.key, &sample(section, f.key));
        if f.key == "acme" {
            text = format!("volume = true\n{text}");
        }
        let line = line + usize::from(f.key == "acme");
        let rest: String = text.lines().enumerate().filter(|(i, _)| i + 1 != line).map(|(_, l)| format!("{l}\n")).collect();
        let (Ok(with), Ok(without)) = (Manifest::parse(&text), Manifest::parse(&rest)) else {
            continue;
        };
        for (sign, old, new) in [('+', &without, &with), ('-', &with, &without)] {
            let diff = old.rights_diff(new);
            let name = format!("{sign}{section}.{}", f.key);
            if diff.is_empty() {
                silent.push(name);
            } else if diff.iter().all(|l| l.starts_with('-')) {
                narrower.push(name);
            }
        }
    }
    // Проверено по одному. Новый ключ сюда попадает, только если изменение
    // действительно отнимает права.
    let own = [
        "-outbound", "+outbound_conns_to", "-secrets", "+memory_mib", "+cpu_percent", "+threads", "+fds",
        "+kernel_heap_kib", "+outbound_kib_s", "+outbound_conns", "+outbound_conns_min", "+response_kib_s", "+tmp_mib",
        "+data_mib", "+data_files", "-files", "+files_mib", "+files_count", "-db", "+db_mib", "-data",
        "+data_read_only", "+code", "-writable", "+noexec", "-jit", "-file_locks", "-machine_stats",
    ];
    let of = |section: &str, name: &str| format!("{}{section}.{}", &name[..1], &name[1..]);
    let mut want: Vec<String> = own.iter().flat_map(|n| [of("program", n), of("job", n)]).collect();
    want.extend(["+seal", "-seal_keep", "-config", "-notify", "-control"].map(|n| of("program", n)));
    want.sort();
    narrower.sort();
    assert_eq!(narrower, want);
    // Значение примера — то же, что без ключа, или ключ прав не касается.
    silent.sort();
    silent.dedup();
    let same = [
        ".precompress", ".slaac", ".dhcp", ".access_log_mib", ".wsos", "program.instances", "program.restart", "program.replace",
        "job.mode", "job.retries", "server.ssl_certificate", "server.index", "location.index",
        "program.files_sandbox",
    ];
    let mut want: Vec<String> = same.iter().flat_map(|n| [format!("+{n}"), format!("-{n}")]).collect();
    want.sort();
    assert_eq!(silent, want);
}
