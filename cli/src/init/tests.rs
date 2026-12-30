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
                    assert!(m.volume && m.audit);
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
    assert_eq!(seen, 2 + 4 * (3 + 2 + 3 + 2 + 2 + 1));
}

/// Первая выкатка заменяет `install.toml` из docs/INSTALL.md: журнал остаётся
/// включённым, а `ssh_allow` ждёт сети владельца и, раскрытый, годен как есть.
#[test]
fn the_first_deployment_keeps_the_settings_of_the_image() {
    let image = Manifest::parse("volume = true\naudit = true\n").unwrap();
    let s = Scratch::new();
    run(&options(&s), None).unwrap();
    let m = s.manifest();
    let lost = image.rights_diff(&m);
    assert!(!lost.iter().any(|l| l.contains("audit")), "{lost:?}");
    assert!(m.ssh_allow.is_empty());
    let text = s.read("wsos.toml");
    let filled = text.replace("\n# ssh_allow", "\nssh_allow");
    assert_ne!(text, filled);
    assert_eq!(Manifest::parse(&filled).unwrap().ssh_allow.len(), 1);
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
    let out = talk(&s, "9\njava\nbun\nnot a domain!\n\n1\nhttp://a.example\n\n5\n64\n").unwrap();
    assert!(out.contains("\"9\": expected static, bun"), "{out}");
    assert!(out.contains("\"java\": expected"), "{out}");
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
        ("index.php", Scenario::Php, "\"/app\", \"/app/wsos-router.php\"]"),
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

/// Сайт из корня проекта: что отдавать, оба маршрутизатора решают одинаково.
#[test]
fn root_routers_agree() {
    let rules = |text: &'static str| -> Vec<&str> { text.lines().filter(|l| l.starts_with("$web =") || l.starts_with("$closed =")).collect() };
    let plain = rules(include_str!("wsos-root-router.php"));
    assert_eq!(plain.len(), 2);
    assert_eq!(plain, rules(include_str!("wsos-wordpress-router.php")));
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

/// Имя каркаса, сценарий, файлы проекта и строки манифеста, ради которых он нужен.
type Sample = (&'static str, Scenario, &'static [(&'static str, &'static str)], &'static [&'static str]);
const FRAMEWORKS: &[Sample] = &[
    (
        "Laravel",
        Scenario::Php,
        &[
            ("artisan", ""),
            ("composer.json", r#"{"require":{"php":"^8.4","laravel/framework":"^13.0"}}"#),
            ("package.json", r#"{"dependencies":{"vite":"8"}}"#),
            ("bootstrap/app.php", "->withRouting(health: '/up',)"),
            ("app/Jobs/Send.php", ""),
        ],
        &["\"artisan\", \"migrate\"", "\"artisan\", \"queue:work\"", "health = \"/up\"", "APP_KEY=app_key", "LARAVEL_STORAGE_PATH=/data/storage"],
    ),
    (
        "Symfony",
        Scenario::Php,
        &[
            ("bin/console", ""),
            ("public/index.php", ""),
            ("composer.json", r#"{"require":{"symfony/framework-bundle":"8.1.*","doctrine/doctrine-bundle":"^3","doctrine/doctrine-migrations-bundle":"^4"}}"#),
            ("config/packages/messenger.yaml", "framework:\n  messenger:\n    transports:\n      async: '%env(X)%'\n"),
            (".env", "# x\nAPP_ENV=dev\nAPP_SECRET=mine\nDATABASE_URL=\"sqlite:///x\"\nMAILER_DSN=null://null\nMAPS_API_KEY=k\nAMQP=amqp://u:p@h/x\nstripe_key=k\nDEFAULT_URI=http://localhost\n"),
        ],
        &["doctrine:migrations:migrate", "messenger:consume", "MAILER_DSN=null://null", "# Not copied from .env, set them as secrets: MAPS_API_KEY, AMQP, stripe_key"],
    ),
    (
        "WordPress",
        Scenario::Php,
        &[("wp-load.php", ""), ("wp-includes/version.php", ""), ("index.php", "")],
        &["\"wp-cron.php\"]", "\"wp_salt\"", "[program.mariadb]", "/data/uploads"],
    ),
    (
        "Django",
        Scenario::Python,
        &[("manage.py", "os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'mysite.settings')"), ("mysite/asgi.py", ""), ("app.py", "")],
        &["\"manage.py\", \"migrate\"", "mysite.asgi:application", "DJANGO_SETTINGS_MODULE=wsos_settings"],
    ),
    (
        "FastAPI",
        Scenario::Python,
        &[("app/main.py", "import fastapi\n    x = FastAPI()\napi: FastAPI = FastAPI(title=\"x\")\n"), ("alembic.ini", "")],
        &["\"app.main:api\"", "\"alembic\", \"upgrade\", \"head\""],
    ),
    (
        "Next.js",
        Scenario::Node,
        &[("package.json", r#"{"dependencies":{"next":"16"}}"#), ("next.config.ts", "output: 'standalone'")],
        &["\"/app/server.js\"", "writable = [\"/app/.next\"]"],
    ),
    ("NestJS", Scenario::Node, &[("package.json", r#"{"dependencies":{"@nestjs/core":"11"}}"#)], &["\"/app/dist/main.js\""]),
    (
        "Rails",
        Scenario::Ruby,
        &[
            ("bin/rails", ""),
            ("config/application.rb", ""),
            ("config/routes.rb", "get \"up\" => \"rails/health#show\""),
            ("Gemfile", "gem \"rails\", \"~> 8.1\"\ngem 'solid_queue'\ngem \"solid_cache\"\n"),
            ("package.json", "{}"),
        ],
        &["\"db:prepare\"", "\"bin/jobs\"", "QUEUE_DATABASE_URL=sqlite3:/data/production_queue.sqlite3", "SECRET_KEY_BASE=secret_key_base"],
    ),
];

fn project(files: &[(&str, &str)]) -> Scratch {
    let s = Scratch::new();
    for (path, text) in files {
        create(&s.0.join(path), text).unwrap();
    }
    s
}

/// Каркас узнаётся по своим файлам, его манифест принимает ядро, каждый
/// секрет придуман, а файлы проекта не тронуты.
#[test]
fn frameworks_are_recognised() {
    for (name, scenario, files, wanted) in FRAMEWORKS {
        let f = Framework::find(&project(files).0).unwrap_or_else(|| panic!("{name}"));
        assert_eq!((f.name(), f.scenario()), (*name, *scenario));
        for (i, (database, ..)) in f.databases().iter().enumerate() {
            for domain in ["", "example.com www.example.com"] {
                let s = project(files);
                let o = Options { database: Some(database), domain: Some(domain), outbound: Some("api.example.com, 192.0.2.7:6379"), ..options(&s) };
                let said = run(&o, None).unwrap_or_else(|e| panic!("{name} {database}: {e}"));
                assert!(said.contains(&format!("found   {name}\n")), "{said}");
                let (m, text) = (s.manifest(), s.read("wsos.toml"));
                for w in wanted.iter().filter(|_| i == 0) {
                    assert!(text.contains(w), "{name} {w}: {text}");
                }
                let app = m.programs.iter().find(|p| p.process.name == "app").unwrap();
                assert!(app.seal && app.port == Some(3000) && app.process.outbound.len() >= 2, "{name}");
                assert_eq!(app.process.workdir.as_deref(), Some("/app"));
                let all = m.programs.iter().map(|p| &p.process).chain(m.jobs.iter().map(|j| &j.process));
                for p in all {
                    for secret in &p.secrets {
                        let value = s.read(&format!(".wsos/secrets/program/{}/{secret}", p.name));
                        assert!(value.len() > 16 || name == &"Symfony", "{name} {} {secret}", p.name);
                        assert!(p.name == "mariadb" || p.name == "db-read" || said.contains(&format!("secret set {} {secret} <", p.name)), "{said}");
                        assert!(!text.contains(value.trim()) || value.trim().is_empty(), "{name}: {secret} in the manifest");
                    }
                }
                if let Some(q) = m.programs.iter().find(|p| p.process.name == "queue") {
                    assert_eq!(q.process.after, ["app"], "{name}: the queue before migrations");
                }
                for (path, body) in *files {
                    assert_eq!(s.read(path), *body, "{name} {path}");
                }
            }
        }
        // Назван другой сценарий — каркас ни при чём.
        let s = project(files);
        run(&Options { scenario: Some("bun"), ..options(&s) }, None).unwrap();
        assert!(!s.read("wsos.toml").contains("wsos-router"), "{name}");
    }
}

/// Одно имя — одно значение у всех программ, и второй раз оно не меняется.
#[test]
fn framework_secrets_agree() {
    let s = project(FRAMEWORKS[0].2);
    let o = Options { database: Some("mariadb"), ..options(&s) };
    run(&o, None).unwrap();
    let of = |p: &str, n: &str| s.read(&format!(".wsos/secrets/program/{p}/{n}"));
    let key = of("app", "app_key");
    assert!(key.starts_with("base64:") && key == of("queue", "app_key"), "{key}");
    assert_eq!(of("migrate", "db_password"), of("app", "db_password"));
    assert!(of("mariadb", "db_init").contains(of("queue", "db_password").trim()));
    fs::remove_file(s.0.join("wsos.toml")).unwrap();
    fs::remove_file(s.0.join(".wsos/secrets/program/queue/app_key")).unwrap();
    run(&o, None).unwrap();
    assert_eq!((of("queue", "app_key"), of("app", "app_key")), (key.clone(), key));
}

/// Настройки Rails зашифрованы ключом проекта: он и идёт секретом.
#[test]
fn rails_uses_its_master_key() {
    let s = project(FRAMEWORKS.iter().find(|f| f.0 == "Rails").unwrap().2);
    create(&s.0.join("config/credentials.yml.enc"), "x").unwrap();
    create(&s.0.join("config/master.key"), "0123456789abcdef").unwrap();
    run(&options(&s), None).unwrap();
    for p in ["app", "prepare", "queue"] {
        assert_eq!(s.read(&format!(".wsos/secrets/program/{p}/rails_master_key")), "0123456789abcdef\n");
    }
    let text = s.read("wsos.toml");
    assert!(!text.contains("0123456789abcdef") && !text.contains("SECRET_KEY_BASE="), "{text}");
}

/// Чужой проект ссылкой не уносит в свои файлы содержимое файлов компьютера.
#[test]
fn a_link_out_of_the_project_is_not_read() {
    let s = project(&[("in", "own")]);
    let other = project(&[("private", "id_ed25519")]);
    assert_eq!(super::own_text(&s.0, "in").unwrap(), "own");
    assert!(super::own_text(&s.0, "absent").is_err());
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(other.0.join("private"), s.0.join("out")).unwrap();
        std::os::unix::fs::symlink("in", s.0.join("near")).unwrap();
        assert!(super::own_text(&s.0, "out").unwrap_err().to_string().contains("out of the project"));
        assert_eq!(super::own_text(&s.0, "near").unwrap(), "own");
    }
    let _ = other;
}
