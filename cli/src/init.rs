//! `wsos init` — мастер манифеста в терминале.
//!
//! Спрашивает, на чём сайт, домен, базу, внешние адреса и память; остальное —
//! безопасные значения. Пишет `wsos.toml` и, если своего кода в каталоге ещё
//! нет, небольшое приложение, которое отвечает. Каждый ответ проверяет разбор
//! манифеста ядра ([`Manifest::parse`]), подсказки — из таблицы полей
//! ([`wsos_manifest::fields`]): своих правил у мастера нет.
//!
//! Узнанный каркас (Laravel, Django, Next.js и другие) получает настройки под
//! свои файлы: `init/frameworks.rs`.
//!
//! Без терминала вопросов нет: ответы — ключи команды, остальное — значения
//! по умолчанию. Существующие файлы не меняются.

use crate::{devkeys, openssh};
use frameworks::Framework;
use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use wsos_manifest::Manifest;
use wsos_manifest::fields::{DOCS, FIELDS, Kind};
use wsos_manifest::json::Json;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scenario {
    Static,
    Bun,
    Node,
    Php,
    Python,
    Go,
    Ruby,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Database {
    None,
    Sqlite,
    MariaDb,
}

/// Имя в ключах команды и описание для вопроса.
type Choice<T> = (&'static str, &'static str, T);

const SCENARIOS: &[Choice<Scenario>] = &[
    ("static", "static site: files only, no program", Scenario::Static),
    ("bun", "Bun", Scenario::Bun),
    ("node", "Node.js", Scenario::Node),
    ("php", "PHP", Scenario::Php),
    ("python", "Python", Scenario::Python),
    ("go", "Go", Scenario::Go),
    ("ruby", "Ruby", Scenario::Ruby),
];

const NONE: Choice<Database> = ("none", "no database", Database::None);
const SQLITE: Choice<Database> = ("sqlite", "SQLite, a file on the volume", Database::Sqlite);
const MARIADB: Choice<Database> = ("mariadb", "MariaDB on the same machine", Database::MariaDb);

/// Файлы, по которым узнаётся начало чужого приложения.
const BUN_ENTRY: &[&str] = &["server.js", "server.ts", "index.js", "index.ts", "src/index.js", "src/index.ts"];
const NODE_ENTRY: &[&str] = &["server.js", "server.mjs", "index.js", "index.mjs", "src/index.js", "src/index.mjs"];
const RUBY_ENTRY: &[&str] = &["server.rb", "app.rb", "main.rb"];
const PYTHON_ENTRY: &[&str] = &["server.py", "app.py", "main.py"];

impl Scenario {
    /// Базы, с которыми среда собирается в один образ; первая — по умолчанию.
    fn databases(self) -> &'static [Choice<Database>] {
        match self {
            Scenario::Static | Scenario::Ruby => &[NONE],
            Scenario::Bun => &[NONE, SQLITE, MARIADB],
            Scenario::Php => &[MARIADB, SQLITE, NONE],
            Scenario::Node | Scenario::Python | Scenario::Go => &[NONE, SQLITE],
        }
    }

    /// Память процесса по умолчанию, МиБ.
    fn memory(self) -> u32 {
        match self {
            Scenario::Node => 384,
            Scenario::Php => 320,
            _ => 256,
        }
    }

    /// Что похоже на код в каталоге.
    fn guess(dir: &Path) -> Option<Self> {
        let has = |name: &str| dir.join(name).is_file();
        let any = |names: &[&str]| names.iter().any(|n| has(n));
        if let Some(f) = Framework::find(dir) {
            Some(f.scenario())
        } else if has("go.mod") {
            Some(Scenario::Go)
        } else if has("composer.json") || has("index.php") || has("public/index.php") {
            Some(Scenario::Php)
        } else if has("requirements.txt") || has("pyproject.toml") || any(PYTHON_ENTRY) {
            Some(Scenario::Python)
        } else if has("Gemfile") || any(RUBY_ENTRY) {
            Some(Scenario::Ruby)
        } else if has("package-lock.json") {
            Some(Scenario::Node)
        } else if has("package.json") || any(BUN_ENTRY) {
            Some(Scenario::Bun)
        } else if has("public/index.html") {
            Some(Scenario::Static)
        } else {
            None
        }
    }
}

/// Внешний адрес программы.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outside {
    /// Сервис HTTPS: через шлюз `wsos-out`.
    Https(String),
    /// Правило `outbound` самой программы: база, очередь.
    Direct(String),
}

#[derive(Debug, Clone)]
struct Answers {
    scenario: Scenario,
    domains: Vec<String>,
    database: Database,
    outside: Vec<Outside>,
    memory: u32,
    /// Файл программы от каталога проекта; у PHP — каталог сайта (`""` — сам
    /// проект).
    entry: String,
    /// Кода ещё нет: мастер кладёт своё приложение.
    starter: bool,
    /// Узнанный каркас того же сценария.
    framework: Option<Framework>,
    /// Пакеты Ruby — по `Gemfile` проекта.
    gems: bool,
}

/// Ответы из ключей команды.
#[derive(Default)]
pub struct Options<'a> {
    pub dir: PathBuf,
    pub scenario: Option<&'a str>,
    pub domain: Option<&'a str>,
    pub database: Option<&'a str>,
    pub outbound: Option<&'a str>,
    pub memory: Option<&'a str>,
}

/// Описание ключа без оговорки «Without the key…»: у вопроса есть своё
/// значение по умолчанию.
fn doc(section: &str, key: &str) -> &'static str {
    let text = FIELDS
        .iter()
        .zip(DOCS)
        .find(|(f, _)| f.key == key && f.sections.contains(&section))
        .map_or("", |(_, d)| d.text);
    text.split(". Without").next().unwrap_or(text)
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split([',', ' ', '\t']).filter(|w| !w.is_empty())
}

fn choose<T: Copy>(from: &[Choice<T>], word: &str) -> Result<T, String> {
    let number = word.parse::<usize>().ok().and_then(|n| n.checked_sub(1)).and_then(|n| from.get(n));
    from.iter().find(|c| c.0 == word).or(number).map(|c| c.2).ok_or_else(|| {
        let names: Vec<&str> = from.iter().map(|c| c.0).collect();
        format!("{word:?}: expected {}", names.join(", "))
    })
}

fn domains(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for w in words(text) {
        let w = w.trim_start_matches("https://").trim_start_matches("http://").trim_end_matches('/');
        let name = w.to_ascii_lowercase();
        if !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

fn outside(text: &str) -> Result<Vec<Outside>, String> {
    let mut out = Vec::new();
    for w in words(text) {
        let one = if w.starts_with("http://") || w.ends_with(":80") {
            return Err(format!("{w}: HTTP leaves the machine only encrypted, through the gateway: give an https address"));
        } else if let Some(url) = w.strip_prefix("https://") {
            let host = url.split('/').next().unwrap_or_default();
            Outside::Https(host.trim_end_matches(":443").to_ascii_lowercase())
        } else if let Some(host) = w.strip_suffix(":443") {
            Outside::Https(host.to_ascii_lowercase())
        } else if w.contains(':') {
            Outside::Direct(w.to_ascii_lowercase())
        } else {
            Outside::Https(w.to_ascii_lowercase())
        };
        if let Outside::Https(host) = &one
            && (host.contains(':') || !host.contains(|c: char| c.is_ascii_alphabetic()))
        {
            return Err(format!("{w}: an HTTPS service needs a host name and port 443"));
        }
        if !out.contains(&one) {
            out.push(one);
        }
    }
    Ok(out)
}

fn memory(text: &str) -> Result<u32, String> {
    text.parse().map_err(|_| format!("{text:?}: expected a number of MiB"))
}

/// Начало программы: своё из каталога или то, что напишет мастер.
fn entry(dir: &Path, scenario: Scenario) -> (String, bool) {
    let find = |names: &[&str]| names.iter().find(|n| dir.join(n).is_file()).map(|n| n.to_string());
    let (found, new) = match scenario {
        Scenario::Static => (find(&["public/index.html"]), "public/index.html"),
        Scenario::Bun => (find(BUN_ENTRY), "server.js"),
        Scenario::Node => (find(NODE_ENTRY), "server.mjs"),
        Scenario::Python => (find(PYTHON_ENTRY), "server.py"),
        Scenario::Ruby => (find(RUBY_ENTRY), "server.rb"),
        Scenario::Php => {
            let found = find(&["public/index.php", "index.php"]);
            (found.map(|f| f.trim_end_matches("index.php").trim_end_matches('/').to_string()), "public")
        }
        // Команда — собранная программа, а не исходник.
        Scenario::Go => (find(&["go.mod", "main.go"]).map(|_| "server".to_string()), "server"),
    };
    let starter = found.is_none();
    (found.unwrap_or_else(|| new.to_string()), starter)
}

fn list(items: &[String]) -> String {
    let quoted: Vec<String> = items.iter().map(|i| format!("{i:?}")).collect();
    format!("[{}]", quoted.join(", "))
}

const GATEWAY_PORT: &str = "7001";

impl Answers {
    fn https(&self) -> Vec<&str> {
        self.outside.iter().filter_map(|o| if let Outside::Https(h) = o { Some(h.as_str()) } else { None }).collect()
    }

    /// `wsos.toml`.
    fn manifest(&self) -> String {
        let mut t = String::from(
            "# Every key: wsos schema. Check this file: wsos check wsos.toml\n\
             \n\
             # Data, logs and releases live on the volume and survive restarts.\n\
             volume = true\n\
             # Signed journal of logins, commands and refusals. wsos dev makes the key itself;\n\
             # a server takes audit/key of its image or ssh HOST audit rekey.\n\
             audit = true\n\
             # Networks that may reach the SSH console. Without the line: every address, also\n\
             # when the image of the server had a list. Fill it in before the first deployment;\n\
             # wsos dev also needs \"10.0.2.2/32\" in it.\n\
             # ssh_allow = [\"203.0.113.0/24\"]\n",
        );
        if self.scenario != Scenario::Static {
            self.program(&mut t);
        }
        if self.database == Database::MariaDb {
            self.mariadb(&mut t);
        }
        let https = self.https();
        if !https.is_empty() {
            let mut to = vec!["dns".to_string()];
            to.extend(https.iter().map(|h| format!("{h}:443")));
            let _ = write!(
                t,
                "\n# Outbound HTTPS. The app sends plain HTTP to 127.0.0.1:{GATEWAY_PORT}; what may leave\n\
                 # and with which key is in out.toml. The app itself never has the keys.\n\
                 [program.out]\n\
                 command = [\"/bin/wsos-out\", \"/app/out.toml\"]\n\
                 profile = \"wsos\"\n\
                 listen = [\"{GATEWAY_PORT}\"]\n\
                 memory_mib = 64\n\
                 outbound = {}\n",
                list(&to)
            );
        }
        self.site(&mut t);
        t
    }

    fn program(&self, t: &mut String) {
        if self.framework.is_some() {
            return self.framework_sections(&self.network(), t);
        }
        let file = if self.entry.is_empty() { "/app".to_string() } else { format!("/app/{}", self.entry) };
        let (command, profile) = match self.scenario {
            Scenario::Static => return,
            Scenario::Bun => (vec!["/bin/bun".to_string(), file], "bun"),
            Scenario::Node => (vec!["/bin/node".into(), file], "node"),
            Scenario::Php => {
                let words = ["/bin/php", "-d", "max_execution_time=20", "-q", "-S", "127.0.0.1:{PORT}", "-t", &file];
                let router = self.root_router().map(|(name, _)| format!("/app/{name}"));
                (words.into_iter().map(String::from).chain(router).collect(), "php")
            }
            Scenario::Python => (vec!["/usr/bin/python3".into(), file], "python"),
            Scenario::Go => (vec![file], "go"),
            Scenario::Ruby => (vec!["/usr/bin/ruby".into(), file], "ruby"),
        };
        t.push_str("\n[program.app]\n");
        if self.scenario == Scenario::Go {
            t.push_str("# Build it first: CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o server .\n");
        }
        let _ = write!(t, "command = {}\nprofile = \"{profile}\"\nport = 3000\n", list(&command));
        if self.scenario == Scenario::Php {
            t.push_str("instances = 2                     # one PHP process answers one request at a time\n");
        }
        if self.starter {
            t.push_str("health = \"/healthz\"\n");
        }
        let _ = writeln!(t, "memory_mib = {}", self.memory);
        // Блокировки: SQLite; у PHP — сессии и OPcache.
        if self.database == Database::Sqlite || self.scenario == Scenario::Php {
            t.push_str("file_locks = true\n");
        }
        t.push_str("seal = true                       # nothing new after the start: files, code, rights\n");
        match self.scenario {
            Scenario::Node => t.push_str("env = [\"NODE_ENV=production\"]\n"),
            Scenario::Python => t.push_str(
                "# Packages: python3 -m pip install --target vendor -r requirements.txt\n\
                 env = [\"PYTHONPATH=/app/vendor\", \"PYTHONUNBUFFERED=1\"]\n",
            ),
            Scenario::Ruby if self.gems => t.push_str(
                "# Gems for the image: bundle install in Alpine 3.24 with BUNDLE_PATH=vendor/bundle\n\
                 env = [\"BUNDLE_GEMFILE=/app/Gemfile\", \"BUNDLE_PATH=/app/vendor/bundle\", \"RUBYOPT=-rbundler/setup\"]\n",
            ),
            _ => {}
        }
        if self.database == Database::MariaDb {
            t.push_str("secrets = [\"db_password\"]         # the file /run/secrets/db_password\n");
        }
        t.push_str(&self.network());
    }

    /// Куда программа ходит и чего ждёт: `after`, `outbound`.
    fn network(&self) -> String {
        let mut t = String::new();
        let mut to = Vec::new();
        if self.database == Database::MariaDb {
            t.push_str("after = [\"mariadb\"]\n");
            to.push("127.0.0.1:3306".to_string());
        }
        if !self.https().is_empty() {
            to.push(format!("127.0.0.1:{GATEWAY_PORT}"));
        }
        let direct: Vec<&String> =
            self.outside.iter().filter_map(|o| if let Outside::Direct(r) = o { Some(r) } else { None }).collect();
        // Имени нужен вопрос DNS, адресу — нет.
        let named = |r: &&String| r.rsplit_once(':').is_some_and(|(h, _)| h.contains(|c: char| c.is_ascii_alphabetic()) && !h.contains(':'));
        if direct.iter().any(named) {
            to.push("dns".into());
        }
        to.extend(direct.into_iter().cloned());
        if !to.is_empty() {
            let _ = writeln!(t, "outbound = {}", list(&to));
        }
        t
    }

    /// Сайт PHP — весь каталог проекта: рядом с `index.php` лежат `wsos.toml` и
    /// `composer.lock`, без маршрутизатора `php -S` отдал бы и их.
    fn root_router(&self) -> Option<(&'static str, String)> {
        let root = self.scenario == Scenario::Php && self.framework.is_none() && self.entry.is_empty();
        root.then(|| ("wsos-router.php", include_str!("init/wsos-root-router.php").to_string()))
    }

    fn mariadb(&self, t: &mut String) {
        let (command, profile) = match self.scenario {
            Scenario::Php => ("[\"/bin/php\", \"/share/mariadb/seed.php\"]", "php"),
            _ => ("[\"/bin/bun\", \"/share/mariadb/seed.js\"]", "bun"),
        };
        let _ = write!(
            t,
            "\n# An empty database on the first start.\n\
             [job.mariadb-seed]\n\
             data = \"mariadb\"\n\
             command = {command}\n\
             profile = \"{profile}\"\n\
             file_locks = true\n\
             before = \"mariadb\"\n\
             \n\
             # The secret db_init is SQL that runs at every start: the user and its password.\n\
             [program.mariadb]\n\
             command = [\"/bin/mariadbd\", \"--defaults-file=/share/mariadb/my.cnf\", \"--basedir=/\", \"--lc-messages-dir=/share\", \"--character-sets-dir=/share/charsets\", \"--datadir=/data/mysql\", \"--tmpdir=/tmp\", \"--port=3306\", \"--user=root\", \"--pid-file=/tmp/mariadbd.pid\", \"--init-file=/run/secrets/db_init\"]\n\
             profile = \"mariadb\"\n\
             noexec = true\n\
             secrets = [\"db_init\"]\n\
             file_locks = true\n\
             listen = [\"3306\"]                 # for programs of this machine only\n\
             memory_mib = 768\n\
             threads = 128\n\
             \n\
             # One query from your computer: wsos sql HOST db-read \"SELECT 1\". Its user may only read.\n\
             [job.db-read]\n\
             command = [\"/bin/mariadb\", \"--defaults-file=/run/secrets/db_read\", \"--batch\", \"--sandbox\", \"--skip-local-infile\", \"--skip-ssl\", \"--default-character-set=utf8mb4\"]\n\
             profile = \"mariadb\"\n\
             noexec = true\n\
             outbound = [\"127.0.0.1:3306\"]\n\
             secrets = [\"db_read\"]\n\
             console = true\n\
             sql = \"read\"\n\
             timeout_s = 30\n\
             memory_mib = 64\n"
        );
    }

    fn site(&self, t: &mut String) {
        let files = self.scenario == Scenario::Static;
        if self.domains.is_empty() && !files {
            return;
        }
        let tls = !self.domains.is_empty();
        if tls {
            t.push_str(
                "\n[program.tls]\n\
                 command = [\"/bin/wsos-tls\"]\n\
                 profile = \"tls\"\n\
                 tls = true\n\
                 seal = true\n\
                 \n\
                 # Certificates from Let's Encrypt: point the names to the server, ports 80 and\n\
                 # 443 open. wsos dev uses a certificate of its own and asks nobody.\n\
                 [program.acme]\n\
                 command = [\"/bin/wsos-acme\"]\n\
                 profile = \"wsos\"\n\
                 port = 3900\n\
                 acme = true\n\
                 memory_mib = 64\n\
                 outbound = [\"dns\", \"acme-v02.api.letsencrypt.org:443\"]\n",
            );
        }
        t.push_str("\n[server.site]\n");
        if tls {
            let _ = writeln!(t, "server_name = {}", list(&self.domains));
        }
        t.push_str("default_server = true             # also by address: wsos dev, health checks\n");
        if tls {
            t.push_str("ssl_certificate = \"acme\"\nssl_redirect = true\n");
        }
        t.push_str("security_headers = true\n");
        t.push_str("csrf_protection = true             # false in a [location.*] for forms of other sites\n");
        t.push_str(if files { "root = \"/app/public\"\n" } else { "proxy_pass = \"app\"\n" });
    }

    /// Разбор ядра: ошибка — к последнему ответу, прежние уже прошли.
    fn check(&self) -> Result<(), String> {
        Manifest::parse(&self.manifest()).map(drop).map_err(|e| e.msg.to_string())
    }

    /// `out.toml`: каналы есть, разрешений почти нет — их решает владелец.
    fn gateway(&self) -> String {
        let hosts = self.https();
        let name = |h: &str| h.replace('.', "-");
        let channels: Vec<String> = hosts.iter().map(|h| name(h)).collect();
        let mut t = format!(
            "# What the app may send outside, through program out of wsos.toml.\n\
             # All keys: docs/technical/EGRESS.md, examples: docs/EXTERNAL-APIS.md.\n\
             [app.app]\n\
             listen = {GATEWAY_PORT}\n\
             channels = {}\n",
            list(&channels)
        );
        for h in hosts {
            let n = name(h);
            let _ = write!(
                t,
                "\n# fetch(\"http://127.0.0.1:{GATEWAY_PORT}/{n}/\")\n\
                 [channel.{n}]\n\
                 to = \"https://{h}\"\n\
                 overflow = \"refuse\"\n\
                 # secret = \"api_key\"            # adds Authorization: Bearer; name it in secrets of program out\n\
                 \n\
                 # Only what is listed gets through; * stands for one part of the path.\n\
                 [allow.{n}]\n\
                 channel = \"{n}\"\n\
                 request = \"GET /\"\n\
                 per_minute = 60\n"
            );
        }
        t
    }

    /// Файлы приложения мастера: путь и текст.
    fn starter(&self) -> Vec<(&'static str, String)> {
        let sqlite = self.database == Database::Sqlite;
        let text = match (self.scenario, self.database) {
            (Scenario::Static, _) => vec![("public/index.html", include_str!("init/index.html"))],
            (Scenario::Bun, Database::None) => vec![("server.js", include_str!("init/bun.js"))],
            (Scenario::Bun, Database::Sqlite) => vec![("server.js", include_str!("init/bun-sqlite.js"))],
            (Scenario::Bun, Database::MariaDb) => vec![("server.js", include_str!("init/bun-mariadb.js"))],
            (Scenario::Node, _) if sqlite => vec![("server.mjs", include_str!("init/node-sqlite.mjs"))],
            (Scenario::Node, _) => vec![("server.mjs", include_str!("init/node.mjs"))],
            (Scenario::Php, Database::MariaDb) => vec![("public/index.php", include_str!("init/mariadb.php"))],
            (Scenario::Php, Database::Sqlite) => vec![("public/index.php", include_str!("init/sqlite.php"))],
            (Scenario::Php, Database::None) => vec![("public/index.php", include_str!("init/plain.php"))],
            (Scenario::Python, _) if sqlite => vec![("server.py", include_str!("init/sqlite.py"))],
            (Scenario::Python, _) => vec![("server.py", include_str!("init/plain.py"))],
            (Scenario::Ruby, _) => vec![("server.rb", include_str!("init/ruby.rb"))],
            (Scenario::Go, _) => vec![
                ("go.mod", "module app\n\ngo 1.21\n"),
                ("main.go", if sqlite { include_str!("init/volume.go") } else { include_str!("init/plain.go") }),
            ],
        };
        text.into_iter().map(|(path, text)| (path, text.to_string())).collect()
    }
}

/// Вопросы терминала. Конец ввода — значения по умолчанию.
struct Asker<'a> {
    input: &'a mut dyn BufRead,
    out: &'a mut dyn Write,
}

impl Asker<'_> {
    fn say(&mut self, text: &str) -> Result<(), String> {
        writeln!(self.out, "{text}").map_err(|e| e.to_string())
    }

    /// Вопрос, пока `take` не примет ответ. Пустой ответ — `default`.
    fn ask<T>(&mut self, prompt: &str, default: &str, mut take: impl FnMut(&str) -> Result<T, String>) -> Result<T, String> {
        loop {
            let hint = if default.is_empty() { "empty: none" } else { default };
            write!(self.out, "{prompt} [{hint}]: ").and_then(|()| self.out.flush()).map_err(|e| e.to_string())?;
            let mut line = String::new();
            let read = self.input.read_line(&mut line).map_err(|e| e.to_string())?;
            let line = line.trim();
            match take(if line.is_empty() { default } else { line }) {
                Ok(v) => return Ok(v),
                Err(e) if read == 0 => return Err(e),
                Err(e) => self.say(&format!("  {e}"))?,
            }
        }
    }

    fn pick<T: Copy>(&mut self, title: &str, from: &[Choice<T>], default: &str) -> Result<T, String> {
        self.say(title)?;
        for (i, (_, about, _)) in from.iter().enumerate() {
            self.say(&format!("  {}) {about}", i + 1))?;
        }
        let at = from.iter().position(|c| c.0 == default).unwrap_or(0) + 1;
        self.ask("Number", &at.to_string(), |w| choose(from, w))
    }
}

/// Ответ: ключ команды, иначе вопрос, иначе значение по умолчанию. Принятый
/// ответ проходит разбор манифеста.
fn answers(o: &Options, mut asker: Option<Asker>) -> Result<Answers, String> {
    let flag = |name: &str, e: String| format!("--{name}: {e}");
    let guess = Scenario::guess(&o.dir).unwrap_or(Scenario::Bun);
    let default = SCENARIOS.iter().find(|s| s.2 == guess).map_or("bun", |s| s.0);
    let scenario = match (o.scenario, &mut asker) {
        (Some(w), _) => choose(SCENARIOS, w).map_err(|e| flag("scenario", e))?,
        (None, Some(a)) => a.pick("What does the site run on?", SCENARIOS, default)?,
        (None, None) => guess,
    };
    let framework = Framework::find(&o.dir).filter(|f| f.scenario() == scenario);
    let (entry, starter) = entry(&o.dir, scenario);
    let of = framework.as_ref().map_or(scenario.databases(), Framework::databases);
    let mut a = Answers {
        scenario,
        domains: Vec::new(),
        database: of[0].2,
        outside: Vec::new(),
        memory: framework.as_ref().map_or(scenario.memory(), Framework::memory),
        entry,
        starter: starter && framework.is_none(),
        gems: o.dir.join("Gemfile").is_file(),
        framework,
    };
    if let (Some(q), Some(f)) = (&mut asker, &a.framework) {
        q.say(&format!("\nFound {}: its settings are filled in.", f.name()))?;
    }
    a.check()?;

    let domain = |a: &Answers, w: &str| {
        let next = Answers { domains: domains(w), ..a.clone() };
        next.check().map(|()| next)
    };
    a = match (o.domain, &mut asker) {
        (Some(w), _) => domain(&a, w).map_err(|e| flag("domain", e))?,
        (None, Some(q)) => {
            q.say("\nDomain names of the site. HTTPS certificates come from Let's Encrypt.")?;
            q.ask("Domains, for example example.com, www.example.com", "", |w| domain(&a, w))?
        }
        (None, None) => a,
    };

    let database = match (o.database, &mut asker) {
        (Some(w), _) => choose(of, w).map_err(|e| flag("database", e))?,
        (None, Some(q)) if of.len() > 1 => q.pick("\nDatabase", of, of[0].0)?,
        _ => a.database,
    };
    a.database = database;
    a.check()?;

    if scenario == Scenario::Static {
        if o.outbound.is_some() || o.memory.is_some() {
            return Err("a static site has no program: --outbound and --memory do not apply".into());
        }
        return Ok(a);
    }
    let to = |a: &Answers, w: &str| {
        let next = Answers { outside: outside(w)?, ..a.clone() };
        next.check().map(|()| next)
    };
    a = match (o.outbound, &mut asker) {
        (Some(w), _) => to(&a, w).map_err(|e| flag("outbound", e))?,
        (None, Some(q)) => {
            q.say(&format!(
                "\nOutside services. {}.\nHTTPS services by name go through the gateway, others need a port.",
                doc("program", "outbound")
            ))?;
            q.ask("Addresses, for example api.stripe.com, db.example.com:5432", "", |w| to(&a, w))?
        }
        (None, None) => a,
    };

    let mib = |a: &Answers, w: &str| {
        let next = Answers { memory: memory(w)?, ..a.clone() };
        next.check().map(|()| next)
    };
    a = match (o.memory, &mut asker) {
        (Some(w), _) => mib(&a, w).map_err(|e| flag("memory", e))?,
        (None, Some(q)) => {
            q.say(&format!("\n{}", doc("program", "memory_mib")))?;
            if let Some(Kind::Int { min, max }) = wsos_manifest::fields::find("program", "memory_mib").map(|f| f.kind) {
                q.say(&format!("From {min} to {max}."))?;
            }
            let default = a.memory.to_string();
            q.ask("MiB", &default, |w| mib(&a, w))?
        }
        (None, None) => a,
    };
    Ok(a)
}

/// Новый файл проекта. `false` — уже есть, не тронут.
fn create(path: &Path, text: &str) -> Result<bool, String> {
    let err = |e: std::io::Error| format!("{}: {e}", path.display());
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(err)?;
    }
    match fs::OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(mut f) => f.write_all(text.as_bytes()).map(|()| true).map_err(err),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(err(e)),
    }
}

/// Секреты для разработки в `.wsos/secrets`: случайные, у каждого проекта
/// свои. У базы вход `root` без пароля остаётся только в самом засеве: по сети
/// его нет, иначе захваченная программа вошла бы в базу владельцем.
fn dev_secrets(dir: &Path, a: &Answers, wanted: &[(&str, &str)]) -> Result<bool, String> {
    let keys = dir.join(devkeys::DEFAULT_DIR);
    let programs = keys.join("secrets/program");
    let path = |program: &str, name: &str| programs.join(program).join(name);
    let init = path("mariadb", "db_init");
    let mariadb = a.database == Database::MariaDb;
    let kept = init.exists();
    let missing: Vec<_> = wanted
        .iter()
        // Пароль уже созданной базы здесь не узнать.
        .filter(|(p, n)| !path(p, n).exists() && !(kept && matches!(*n, "db_password" | "database_url")))
        .collect();
    if missing.is_empty() && (kept || !mariadb) {
        return Ok(false);
    }
    devkeys::ensure(&keys)?;
    devkeys::private_dir(&programs)?;
    let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let password = hex(&openssh::random::<16>()?);
    if mariadb && !kept {
        let reader = hex(&openssh::random::<16>()?);
        devkeys::private_dir(&programs.join("mariadb"))?;
        devkeys::private_dir(&programs.join("db-read"))?;
        let sql = include_str!("init/db_init.sql").replace("READER", &reader).replace("PASSWORD", &password);
        devkeys::write(&init, &sql, true)?;
        devkeys::write(&path("db-read", "db_read"), &include_str!("init/db_read.cnf").replace("READER", &reader), true)?;
    }
    for (program, name) in missing {
        // Одно имя — одно значение у всех программ проекта.
        let same = wanted.iter().filter(|(_, n)| n == name).find_map(|(p, n)| fs::read_to_string(path(p, n)).ok());
        let value = match (same, *name) {
            (Some(v), _) => v.trim_end().to_string(),
            (None, "db_password") => password.clone(),
            (None, "database_url") if mariadb => format!("mysql://app:{password}@127.0.0.1:3306/app?serverVersion=12.3.4-MariaDB&charset=utf8mb4"),
            (None, "database_url") => a.framework.as_ref().map(Framework::database_url).unwrap_or_default().to_string(),
            (None, "rails_master_key") => {
                own_text(dir, "config/master.key").map_err(|e| format!("config/master.key: {e}"))?.trim().to_string()
            }
            (None, "app_key") => format!("base64:{}", wsos_manifest::keys::base64_encode(&openssh::random::<32>()?, true)),
            (None, _) => hex(&openssh::random::<32>()?),
        };
        devkeys::private_dir(&programs.join(program))?;
        devkeys::write(&path(program, name), &format!("{value}\n"), true)?;
    }
    Ok(true)
}

/// Файл проекта, содержимое которого попадёт в манифест или секреты. Ссылка
/// наружу унесла бы туда чужой файл этого компьютера.
fn own_text(dir: &Path, name: &str) -> std::io::Result<String> {
    let path = fs::canonicalize(dir.join(name))?;
    if !path.starts_with(fs::canonicalize(dir)?) {
        return Err(std::io::Error::other("a link out of the project"));
    }
    fs::read_to_string(path)
}

/// Выбор мастера данными: по нему форма `wsos ui` задаёт те же вопросы.
pub fn choices(dir: &Path, j: &mut Json) {
    let framework = Framework::find(dir);
    let guess = Scenario::guess(dir).unwrap_or(Scenario::Bun);
    j.key("scenarios").arr(|j| {
        for (name, about, scenario) in SCENARIOS {
            let framework = framework.as_ref().filter(|f| f.scenario() == *scenario);
            let about = framework.map_or(about.to_string(), |f| format!("{about}: {}", f.name()));
            j.obj(|j| {
                j.key("name").str(name).key("text").str(&about);
                j.key("guess").bool(*scenario == guess);
                j.key("program").bool(*scenario != Scenario::Static);
                j.key("memory").num(framework.map_or(scenario.memory(), Framework::memory));
                j.key("databases").arr(|j| {
                    for (name, about, _) in framework.map_or(scenario.databases(), Framework::databases) {
                        j.obj(|j| {
                            j.key("name").str(name).key("text").str(about);
                        });
                    }
                });
            });
        }
    });
}

/// Каталог выпуска проекта `dir`: у Next.js это его сборка, так сказано в
/// манифесте мастера.
pub fn app_dir(dir: &Path) -> &'static str {
    let text = fs::read_to_string(dir.join("wsos.toml")).unwrap_or_default();
    if text.contains(&format!("# The release is the build of Next.js, not the project: give --app {}", frameworks::NEXT_BUILD)) {
        frameworks::NEXT_BUILD
    } else {
        "."
    }
}

/// Имя команды в подсказках: `tools/wsos` называет себя.
pub fn command() -> String {
    std::env::var("WSOS_COMMAND").ok().filter(|c| !c.is_empty()).unwrap_or_else(|| "wsos".into())
}

/// Пишет проект и возвращает, что сделано и что дальше.
pub fn run(o: &Options, terminal: Option<(&mut dyn BufRead, &mut dyn Write)>) -> Result<String, String> {
    let manifest = o.dir.join("wsos.toml");
    if manifest.exists() {
        return Err(format!("{}: already exists, not changed", manifest.display()));
    }
    let a = answers(o, terminal.map(|(input, out)| Asker { input, out }))?;
    let mut files = Vec::new();
    if a.starter {
        files.extend(a.starter());
    }
    files.extend(a.framework.iter().flat_map(Framework::files));
    files.extend(a.root_router());
    if !a.https().is_empty() {
        files.push(("out.toml", a.gateway()));
    }
    let mut said = String::from("\n");
    if let Some(f) = &a.framework {
        let _ = writeln!(said, "found   {}", f.name());
    }
    for (name, text) in &files {
        let state = if create(&o.dir.join(name), text)? { "created" } else { "kept   " };
        let _ = writeln!(said, "{state} {name}");
    }
    let runs = a.runs();
    let mut secrets: Vec<(&str, &str)> = runs.iter().flat_map(|r| r.secrets.iter().map(|s| (r.name(), s.name))).collect();
    if runs.is_empty() && a.database == Database::MariaDb {
        secrets.push(("app", "db_password"));
    }
    if !secrets.is_empty() {
        let state = if dev_secrets(&o.dir, &a, &secrets)? { "created" } else { "kept   " };
        let _ = writeln!(said, "{state} .wsos/secrets (passwords and keys for development, not in Git)");
    }
    // Последним: прерванный мастер можно запустить снова.
    if !create(&manifest, &a.manifest())? {
        return Err(format!("{}: already exists, not changed", manifest.display()));
    }
    said.push_str("created wsos.toml\n");
    if !a.starter && a.framework.is_none() && a.scenario != Scenario::Static {
        let _ = writeln!(said, "\nThe app must listen on 127.0.0.1:3000 (the variable PORT).");
    }
    said.push_str("\nNext:\n");
    if o.dir != Path::new(".") {
        let _ = writeln!(said, "  cd {}", o.dir.display());
    }
    if a.scenario == Scenario::Go {
        said.push_str("  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o server .\n");
    }
    for step in a.framework.iter().flat_map(|f| f.build(!a.https().is_empty())) {
        let _ = writeln!(said, "  {step}");
    }
    let (scheme, port) = match (a.domains.is_empty(), a.scenario) {
        (false, _) => ("https", 443),
        (true, Scenario::Static) => ("http", 80),
        (true, _) => ("http", 3000),
    };
    // Сдвиг `wsos dev`; образ wsos-dev отключает его.
    let shift = std::env::var("WSOS_PORT_OFFSET").ok().and_then(|v| v.parse::<u32>().ok()).unwrap_or(8000);
    let at = format!("{scheme}://127.0.0.1:{}/", port + shift);
    let app = a.framework.as_ref().map_or(".", Framework::app);
    let app = if app == "." { String::new() } else { format!(" --app {app}") };
    let _ = writeln!(said, "  {} dev --manifest wsos.toml{app}\n  then open {at}", command());
    if matches!(a.framework, Some(Framework::WordPress { .. })) {
        said.push_str("  and install the site at once: until then anyone who opens it can\n");
    }
    if !secrets.is_empty() {
        said.push_str(
            "\nOn a server the programs wait for their secrets. After the first deployment set\n\
             values of its own, like the files in .wsos/secrets/program; one name has one value\n\
             in every program",
        );
        said.push_str(if a.database == Database::MariaDb {
            ".\ndb_init is SQL with the passwords of the users app and app_read:\n  ssh HOST secret set mariadb db_init < FILE\n  ssh HOST secret set db-read db_read < FILE\n"
        } else {
            ":\n"
        });
        for (program, name) in &secrets {
            let _ = writeln!(said, "  ssh HOST secret set {program} {name} < FILE");
        }
    }
    Ok(said)
}

#[path = "init/frameworks.rs"]
mod frameworks;

#[cfg(test)]
#[path = "init/tests.rs"]
mod tests;
