use super::*;
use std::io::Cursor;
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("wsos-init-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.0.join(name)).unwrap()
    }

    fn manifest(&self) -> Manifest {
        Manifest::parse(&self.read("wsos.toml")).unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn options(s: &Scratch) -> Options<'static> {
    Options { dir: s.0.clone(), ..Options::default() }
}

/// Мастер с ответами из терминала: что он напечатал.
fn talk(s: &Scratch, lines: &str) -> Result<String, String> {
    let mut out = Vec::new();
    run(&options(s), Some((&mut Cursor::new(lines), &mut out)))?;
    Ok(String::from_utf8(out).unwrap())
}

/// Каждый сценарий с каждой базой, с доменом и без, с внешними адресами
/// проходит разбор ядра, а его приложение на месте.
#[test]
fn every_choice_is_a_valid_manifest() {
    let mut seen = 0;
    for (name, _, scenario) in SCENARIOS {
        for (database, ..) in scenario.databases() {
            for domain in ["", "example.com, www.example.com"] {
                for outbound in ["", "api.example.com https://hooks.example.org/x db.example.com:5432 192.0.2.7:6379"] {
                    if *scenario == Scenario::Static && !outbound.is_empty() {
                        continue;
                    }
                    let s = Scratch::new();
                    let o = Options {
                        scenario: Some(name),
                        database: Some(database),
                        domain: Some(domain),
                        outbound: (*scenario != Scenario::Static).then_some(outbound),
                        ..options(&s)
                    };
                    run(&o, None).unwrap_or_else(|e| panic!("{name} {database} {domain}: {e}"));
                    let m = s.manifest();
                    assert!(m.volume);
                    let app = m.programs.iter().find(|p| p.process.name == "app");
                    assert_eq!(app.is_some(), *scenario != Scenario::Static);
                    if let Some(p) = app {
                        assert!(p.seal && p.port == Some(3000), "{name}");
                    }
                    assert_eq!(m.programs.iter().any(|p| p.tls), !domain.is_empty());
                    assert_eq!(m.programs.iter().any(|p| p.process.name == "out"), !outbound.is_empty());
                    assert_eq!(s.0.join("out.toml").exists(), !outbound.is_empty());
                    assert!(fs::read_dir(&s.0).unwrap().count() >= 2);
                    seen += 1;
                }
            }
        }
    }
    assert_eq!(seen, 2 + 4 * (3 + 2 + 3 + 2 + 2));
}

/// HTTPS — только через шлюз; программе достаются остальные адреса.
#[test]
fn https_goes_through_the_gateway() {
    let s = Scratch::new();
    let o = Options { outbound: Some("https://api.stripe.com/v1, db.example.com:5432"), ..options(&s) };
    run(&o, None).unwrap();
    let text = s.read("wsos.toml");
    assert!(text.contains(r#"outbound = ["127.0.0.1:7001", "dns", "db.example.com:5432"]"#), "{text}");
    assert!(text.contains(r#"outbound = ["dns", "api.stripe.com:443"]"#), "{text}");
    let rules = s.read("out.toml");
    assert!(rules.contains("[channel.api-stripe-com]\nto = \"https://api.stripe.com\"\n"), "{rules}");
}

#[test]
fn answers_from_the_terminal() {
    let s = Scratch::new();
    // Bun, домен, SQLite, адресов нет, 512 МиБ.
    let out = talk(&s, "2\nHTTPS://x\nExample.com\n2\n\n512\n");
    // Схема прописными — не имя: вопрос повторяется.
    let out = out.unwrap();
    assert!(out.contains("server_name"), "{out}");
    assert!(out.contains("From 16 to 1048576."), "{out}");
    let m = s.manifest();
    assert_eq!(m.servers[0].names.len(), 1);
    let app = m.programs.iter().find(|p| p.process.name == "app").unwrap();
    assert!(app.process.outbound.is_empty());
    let text = s.read("wsos.toml");
    assert!(text.contains("memory_mib = 512") && text.contains("file_locks = true"), "{text}");
    assert!(s.read("server.js").contains("bun:sqlite"));
}

#[test]
fn wrong_answers_are_asked_again() {
    let s = Scratch::new();
    let out = talk(&s, "9\nruby\nbun\nnot a domain!\n\n1\nhttp://a.example\n\n5\n64\n").unwrap();
    assert!(out.contains("\"9\": expected static, bun"), "{out}");
    assert!(out.contains("\"ruby\": expected"), "{out}");
    assert!(out.contains("only encrypted"), "{out}");
    assert!(out.contains("memory_mib: 16..1048576"), "{out}");
    assert!(s.read("wsos.toml").contains("memory_mib = 64"));
}

/// Конец ввода — значения по умолчанию, а не вечный вопрос.
#[test]
fn end_of_input_takes_the_defaults() {
    let s = Scratch::new();
    talk(&s, "").unwrap();
    assert_eq!(s.manifest().programs.len(), 1);
}

#[test]
fn bad_flags_name_the_flag() {
    let s = Scratch::new();
    for (o, want) in [
        (Options { scenario: Some("java"), ..options(&s) }, "--scenario: \"java\""),
        (Options { domain: Some("*.example.com"), ..options(&s) }, "--domain: ssl_certificate = \"acme\" needs exact names"),
        (Options { scenario: Some("node"), database: Some("mariadb"), ..options(&s) }, "--database: \"mariadb\""),
        (Options { outbound: Some("db.example.com:x"), ..options(&s) }, "--outbound: outbound"),
        (Options { outbound: Some("192.0.2.1"), ..options(&s) }, "--outbound: 192.0.2.1: an HTTPS service"),
        (Options { memory: Some("5"), ..options(&s) }, "--memory: memory_mib"),
        (Options { memory: Some("lots"), ..options(&s) }, "--memory: \"lots\""),
        (Options { scenario: Some("static"), memory: Some("64"), ..options(&s) }, "a static site has no program"),
    ] {
        let e = run(&o, None).unwrap_err();
        assert!(e.starts_with(want), "{e}");
        assert_eq!(fs::read_dir(&s.0).unwrap().count(), 0, "{want}: files after an error");
    }
}

/// Свой код не трогается, а сценарий узнаётся по нему.
#[test]
fn an_existing_project_is_kept() {
    for (file, scenario, command) in [
        ("package-lock.json", Scenario::Node, "/app/server.mjs"),
        ("src/index.ts", Scenario::Bun, ""),
        ("index.ts", Scenario::Bun, "/app/index.ts"),
        ("main.py", Scenario::Python, "/app/main.py"),
        ("index.php", Scenario::Php, "\"/app\"]"),
        ("public/index.php", Scenario::Php, "\"/app/public\"]"),
        ("go.mod", Scenario::Go, "/app/server"),
        ("public/index.html", Scenario::Static, "root = \"/app/public\""),
    ] {
        let s = Scratch::new();
        create(&s.0.join(file), "mine").unwrap();
        if file == "src/index.ts" {
            assert_eq!(Scenario::guess(&s.0), Some(scenario));
        }
        assert_eq!(Scenario::guess(&s.0), Some(scenario), "{file}");
        run(&options(&s), None).unwrap();
        assert_eq!(s.read(file), "mine");
        let text = s.read("wsos.toml");
        assert!(text.contains(command), "{file}: {text}");
        // Проверку /healthz чужое приложение не обещало.
        assert_eq!(text.contains("health ="), file == "package-lock.json", "{file}");
    }
}

#[test]
fn a_manifest_is_never_overwritten() {
    let s = Scratch::new();
    fs::write(s.0.join("wsos.toml"), "mine").unwrap();
    let e = run(&options(&s), None).unwrap_err();
    assert!(e.contains("already exists"), "{e}");
    assert_eq!(s.read("wsos.toml"), "mine");
    assert_eq!(fs::read_dir(&s.0).unwrap().count(), 1);
}

/// Пароль базы — один в обоих секретах и второй раз не меняется.
#[test]
fn database_password_is_made_once() {
    let s = Scratch::new();
    let o = Options { scenario: Some("php"), ..options(&s) };
    let said = run(&o, None).unwrap();
    assert!(said.contains("secret set mariadb db_init"), "{said}");
    let password = s.read(".wsos/secrets/program/app/db_password");
    let init = s.read(".wsos/secrets/program/mariadb/db_init");
    assert_eq!(password.trim().len(), 32);
    assert!(init.contains(&format!("'{}'", password.trim())) && !init.contains("PASSWORD"), "{init}");
    assert!(!s.read("wsos.toml").contains(password.trim()));
    // У читателя свой пароль, тот же, что в засеве.
    let reader = s.read(".wsos/secrets/program/db-read/db_read");
    let word = reader.lines().find_map(|l| l.strip_prefix("password=")).unwrap();
    assert!(word.len() == 32 && word != password.trim(), "{reader}");
    assert!(init.contains(&format!("'{word}'")) && !init.contains("READER"), "{init}");
    fs::remove_file(s.0.join("wsos.toml")).unwrap();
    run(&o, None).unwrap();
    assert_eq!(s.read(".wsos/secrets/program/app/db_password"), password);
}
