//! Готовые настройки по каркасу: `wsos init` узнаёт его по файлам проекта и
//! вписывает то, что иначе пришлось бы подбирать, — запуск, миграции, каталоги
//! для записи, очередь.
//!
//! Файлы проекта не меняются. Чего нельзя задать ключами манифеста, лежит в
//! новых файлах рядом (`wsos-router.php`, `wsos_settings.py`).

use super::{Answers, Choice, Database, MARIADB, NONE, SQLITE, Scenario, list};
use crate::json::Value;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

/// Каталог сборки Next.js, который идёт в выпуск вместо проекта.
pub const NEXT_BUILD: &str = ".next/standalone";
const PHP: &str = "/bin/php";
const PYTHON: &str = "/usr/bin/python3";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Framework {
    /// `up` — есть маршрут проверки `/up`; `queue` — есть что ставить в
    /// очередь: задания, письма, уведомления.
    Laravel { up: bool, queue: bool },
    Symfony(Symfony),
    /// `config` — `wp-config.php` уже есть.
    WordPress { config: bool },
    /// `settings` — модуль настроек из `manage.py`, `package` — пакет с `asgi.py`.
    Django { settings: String, package: String },
    /// `app` — `модуль:имя` для uvicorn.
    FastApi { app: String, alembic: bool },
    /// `standalone` — в настройках уже есть `output: "standalone"`.
    Next { standalone: bool },
    Nest,
    /// `key` — зашифрованные настройки проекта и ключ к ним (`config/master.key`).
    Rails { up: bool, queue: bool, cache: bool, cable: bool, key: bool },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Symfony {
    doctrine: bool,
    migrations: bool,
    /// Сообщения уходят в очередь `async`.
    messenger: bool,
    /// Переменные из `.env`, в которых нет секретов: сам файл в выпуск не идёт.
    env: Vec<String>,
    /// Имена остальных.
    secret: Vec<String>,
    /// `DATABASE_URL` из `.env`.
    url: String,
}

/// Секрет процесса: имя и переменная окружения с ним (или только файл).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Secret {
    pub name: &'static str,
    var: Option<&'static str>,
}

const fn secret(name: &'static str, var: &'static str) -> Secret {
    Secret { name, var: Some(var) }
}

/// Процесс манифеста: программа или задание.
#[derive(Debug, Default)]
pub struct Run {
    /// `program.app`, `job.migrate`.
    section: &'static str,
    about: &'static str,
    command: Vec<String>,
    /// Готовые строки ключей.
    keys: Vec<String>,
    env: Vec<String>,
    pub secrets: Vec<Secret>,
    /// Ходит в базу и наружу.
    net: bool,
    /// Стартует, когда `app` уже отвечает: миграции позади.
    behind: bool,
}

impl Run {
    fn new(section: &'static str, command: &[&str]) -> Self {
        Run { section, command: command.iter().map(|w| w.to_string()).collect(), net: true, ..Run::default() }
    }

    fn about(mut self, text: &'static str) -> Self {
        self.about = text;
        self
    }

    fn keys(mut self, keys: &[&str]) -> Self {
        self.keys.extend(keys.iter().map(|k| k.to_string()));
        self
    }

    fn env(mut self, env: &[String]) -> Self {
        self.env.extend_from_slice(env);
        self
    }

    fn secrets(mut self, secrets: &[Secret]) -> Self {
        self.secrets.extend_from_slice(secrets);
        self
    }

    /// Очередь: те же файлы, что у сайта, и после него.
    fn queue(mut self, env: &[String], secrets: &[Secret]) -> Self {
        self.behind = true;
        self.keys(&[SAME_DATA, AGAIN]).env(env).secrets(secrets)
    }

    pub fn name(&self) -> &'static str {
        self.section.split_once('.').map_or(self.section, |(_, n)| n)
    }

    /// Секция манифеста. `last` — ключи, общие для процессов с сетью.
    fn write(&self, profile: &str, memory: u32, last: &str, t: &mut String) {
        t.push('\n');
        for line in self.about.lines() {
            let _ = writeln!(t, "# {line}");
        }
        let _ = write!(t, "[{}]\ncommand = {}\nworkdir = \"/app\"\nprofile = \"{profile}\"\n", self.section, list(&self.command));
        for key in &self.keys {
            let _ = writeln!(t, "{key}");
        }
        let _ = writeln!(t, "memory_mib = {memory}");
        if !self.env.is_empty() {
            let _ = writeln!(t, "env = {}", list(&self.env));
        }
        if !self.secrets.is_empty() {
            let names: Vec<String> = self.secrets.iter().map(|s| s.name.to_string()).collect();
            let _ = writeln!(t, "secrets = {}", list(&names));
            let vars: Vec<String> = self.secrets.iter().filter_map(|s| s.var.map(|v| format!("{v}={}", s.name))).collect();
            if !vars.is_empty() {
                let _ = writeln!(t, "secret_env = {}", list(&vars));
            }
        }
        // app сам ждёт базу: вместо неё достаточно назвать его.
        let after = "after = [\"mariadb\"]\n";
        if self.behind {
            t.push_str("after = [\"app\"]\n");
        }
        if self.net {
            t.push_str(if self.behind { last.strip_prefix(after).unwrap_or(last) } else { last });
        }
    }
}

const BEFORE: &str = "before = \"app\"";
const PORT: &str = "port = 3000";
const LOCKS: &str = "file_locks = true";
const SEAL: &str = "seal = true                       # nothing new after the start: files, code, rights";
const PAIR: &str = "instances = 2                     # one PHP process answers one request at a time";
const SAME_DATA: &str = "data = \"app\"                      # the same files in /data";
const AGAIN: &str = "restart_always = true             # it ends by itself when the database restarts";

fn strings(all: &[&str]) -> Vec<String> {
    all.iter().map(|e| e.to_string()).collect()
}

impl Framework {
    pub fn find(dir: &Path) -> Option<Self> {
        let has = |name: &str| dir.join(name).exists();
        let text = |name: &str| fs::read_to_string(dir.join(name)).unwrap_or_default();
        let depends = |file: &str, key: &str, name: &str| {
            Value::parse(&text(file)).unwrap_or_default().get(key).get(name).str().is_some()
        };
        let php = |name: &str| depends("composer.json", "require", name);
        let js = |name: &str| depends("package.json", "dependencies", name);
        if has("artisan") && php("laravel/framework") {
            return Some(Framework::Laravel {
                up: text("bootstrap/app.php").contains("health: '/up'"),
                queue: ["Jobs", "Mail", "Notifications", "Listeners"].iter().any(|d| has(&format!("app/{d}"))),
            });
        }
        if has("bin/console") && has("public/index.php") && php("symfony/framework-bundle") {
            let messenger = text("config/packages/messenger.yaml");
            let mut found = Symfony {
                doctrine: php("doctrine/doctrine-bundle"),
                migrations: php("doctrine/doctrine-migrations-bundle"),
                messenger: messenger.lines().any(|l| l.trim_start().starts_with("async:")),
                ..Symfony::default()
            };
            found.read_env(&super::own_text(dir, ".env").unwrap_or_default());
            return Some(Framework::Symfony(found));
        }
        if has("wp-load.php") && has("wp-includes/version.php") {
            return Some(Framework::WordPress { config: has("wp-config.php") });
        }
        if let Some(settings) = settings(&text("manage.py")) {
            let package = settings.split('.').next().unwrap_or_default().to_string();
            if has(&format!("{package}/asgi.py")) {
                return Some(Framework::Django { settings, package });
            }
        }
        if let Some(app) = ["main", "app", "server", "app/main", "app/app", "src/main", "api/main"]
            .iter()
            .find_map(|m| Some(format!("{}:{}", m.replace('/', "."), fastapi(&text(&format!("{m}.py")))?)))
        {
            return Some(Framework::FastApi { app, alembic: has("alembic.ini") });
        }
        if has("bin/rails") && has("config/application.rb") {
            let gems = text("Gemfile");
            let gem = |name: &str| gems.lines().any(|l| l.trim_start().starts_with("gem ") && l.contains(&format!("\"{name}\"")) || l.trim_start().starts_with(&format!("gem '{name}'")));
            return Some(Framework::Rails {
                up: text("config/routes.rb").contains("rails/health#show"),
                queue: gem("solid_queue"),
                cache: gem("solid_cache"),
                cable: gem("solid_cable"),
                key: has("config/credentials.yml.enc") && has("config/master.key"),
            });
        }
        if js("next") {
            let configs = ["next.config.js", "next.config.mjs", "next.config.ts"];
            return Some(Framework::Next { standalone: configs.iter().any(|c| text(c).contains("standalone")) });
        }
        js("@nestjs/core").then_some(Framework::Nest)
    }

    pub fn name(&self) -> &'static str {
        match self {
            Framework::Laravel { .. } => "Laravel",
            Framework::Symfony(_) => "Symfony",
            Framework::WordPress { .. } => "WordPress",
            Framework::Django { .. } => "Django",
            Framework::FastApi { .. } => "FastAPI",
            Framework::Next { .. } => "Next.js",
            Framework::Nest => "NestJS",
            Framework::Rails { .. } => "Rails",
        }
    }

    pub fn scenario(&self) -> Scenario {
        match self {
            Framework::Laravel { .. } | Framework::Symfony(_) | Framework::WordPress { .. } => Scenario::Php,
            Framework::Django { .. } | Framework::FastApi { .. } => Scenario::Python,
            Framework::Next { .. } | Framework::Nest => Scenario::Node,
            Framework::Rails { .. } => Scenario::Ruby,
        }
    }

    /// Базы; первая — та, с которой проект вероятнее всего и написан.
    pub fn databases(&self) -> &'static [Choice<Database>] {
        match self {
            Framework::Laravel { .. } => &[SQLITE, MARIADB, NONE],
            Framework::WordPress { .. } => &[MARIADB],
            Framework::Symfony(s) if s.url.starts_with("sqlite:") => &[SQLITE, MARIADB, NONE],
            Framework::Symfony(s) if s.url.starts_with("mysql:") || s.url.starts_with("mariadb:") => &[MARIADB, SQLITE, NONE],
            // Миграции Doctrine написаны под одну базу: чужую не подставить.
            Framework::Symfony(_) => &[NONE, SQLITE, MARIADB],
            Framework::Django { .. } | Framework::Rails { .. } => &[SQLITE, NONE],
            Framework::FastApi { .. } | Framework::Next { .. } | Framework::Nest => &[NONE, SQLITE],
        }
    }

    pub fn memory(&self) -> u32 {
        match self {
            Framework::Rails { .. } => 768,
            _ => self.scenario().memory(),
        }
    }

    /// Адрес базы из файлов проекта: свою он ждёт там же и при разработке.
    pub fn database_url(&self) -> &str {
        match self {
            Framework::Symfony(s) => &s.url,
            _ => "",
        }
    }

    /// Каталог выпуска от каталога проекта.
    pub fn app(&self) -> &'static str {
        match self {
            Framework::Next { .. } => NEXT_BUILD,
            _ => ".",
        }
    }

    /// Файлы рядом с кодом.
    pub fn files(&self) -> Vec<(&'static str, String)> {
        let visitor = ("wsos-visitor.php", include_str!("wsos-visitor.php").to_string());
        let router = ("wsos-router.php", include_str!("wsos-router.php").to_string());
        match self {
            Framework::Laravel { .. } => vec![router, visitor],
            Framework::Symfony(_) => vec![
                ("wsos-router.php", router.1.replace("require __DIR__ . '/wsos-visitor.php';", "require __DIR__ . '/wsos-symfony.php';\nrequire __DIR__ . '/wsos-visitor.php';")),
                visitor,
                ("wsos-symfony.php", include_str!("wsos-symfony.php").into()),
            ],
            Framework::WordPress { config } => {
                let mut all = vec![
                    ("wsos-router.php", include_str!("wsos-wordpress-router.php").to_string()),
                    visitor,
                    ("wsos-wordpress.php", include_str!("wsos-wordpress.php").into()),
                    ("wp-content/mu-plugins/wsos.php", include_str!("wsos-mu-plugin.php").into()),
                ];
                if !config {
                    all.push(("wp-config.php", include_str!("wp-config.php").into()));
                }
                all
            }
            Framework::Django { settings, .. } => {
                vec![("wsos_settings.py", include_str!("wsos_settings.py").replace("PROJECT", settings))]
            }
            Framework::Rails { .. } => vec![("config/storage/production.yml", include_str!("rails-storage.yml").into())],
            Framework::FastApi { .. } | Framework::Next { .. } | Framework::Nest => Vec::new(),
        }
    }

    /// Что сделать до запуска: команды в каталоге проекта.
    pub fn build(&self, https: bool) -> Vec<String> {
        let one = |s: &str| vec![s.to_string()];
        match self {
            Framework::Laravel { .. } => one("composer install --no-dev --optimize-autoloader"),
            Framework::Symfony(_) => {
                let mut all = one("APP_ENV=prod composer install --no-dev --optimize-autoloader");
                all.push("APP_ENV=prod php bin/console asset-map:compile    # with AssetMapper".into());
                all
            }
            Framework::WordPress { .. } => Vec::new(),
            Framework::Django { .. } => {
                one("python3 -m pip install --target vendor -r requirements.txt uvicorn whitenoise")
            }
            Framework::FastApi { .. } => one("python3 -m pip install --target vendor -r requirements.txt uvicorn"),
            Framework::Next { standalone } => {
                let mut all = Vec::new();
                if !standalone {
                    all.push("add output: \"standalone\" to next.config".to_string());
                }
                all.push("npx next build".into());
                all.push(format!("cp -r .next/static {NEXT_BUILD}/.next/"));
                all.push(format!("cp -r public {NEXT_BUILD}/        # if there is one"));
                if https {
                    all.push(format!("cp out.toml {NEXT_BUILD}/"));
                }
                all
            }
            Framework::Nest => strings(&["npm ci", "npm run build", "npm prune --omit=dev"]),
            // Расширения пакетов — под musl и Ruby образа.
            Framework::Rails { .. } => vec![
                "bundle lock --add-platform x86_64-linux-musl".into(),
                "docker run --rm -v \"$PWD:/app\" -w /app -e RAILS_ENV=production -e SECRET_KEY_BASE_DUMMY=1 \
                 -e BUNDLE_PATH=/app/vendor/bundle -e BUNDLE_WITHOUT=development:test alpine:3.24 sh -c \
                 'apk add -q ruby-dev ruby-bundler build-base yaml-dev tzdata linux-headers git && bundle install && bin/rails assets:precompile'"
                    .into(),
            ],
        }
    }
}

impl Symfony {
    /// Разбор `.env`: имена и значения, без подстановок оболочки.
    fn read_env(&mut self, text: &str) {
        for line in text.lines() {
            let Some((name, value)) = line.trim().split_once('=') else { continue };
            let word = !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
            let value = value.trim();
            let value = ['"', '\''].iter().find_map(|q| value.strip_prefix(*q)?.strip_suffix(*q)).unwrap_or(value);
            let upper = name.to_ascii_uppercase();
            if !word || upper.starts_with("APP_") {
                continue;
            }
            if name == "DATABASE_URL" {
                self.url = value.to_string();
                continue;
            }
            let hidden = ["SECRET", "PASS", "TOKEN", "KEY", "PRIVATE"].iter().any(|w| upper.contains(w));
            let login = value.split_once("://").is_some_and(|(_, rest)| rest.split('/').next().is_some_and(|h| h.contains('@')));
            if hidden || login || value.contains(['$', '\\']) {
                self.secret.push(name.to_string());
            } else {
                self.env.push(format!("{name}={value}"));
            }
        }
    }
}

/// Модуль настроек из `manage.py`: `setdefault('DJANGO_SETTINGS_MODULE', 'ИМЯ')`.
fn settings(manage: &str) -> Option<String> {
    let rest = manage.split_once("DJANGO_SETTINGS_MODULE")?.1.get(1..)?;
    let from = rest.find(['\'', '"'])?;
    let quote = rest.get(from..=from)?;
    let name = rest[from + 1..].split(quote).next()?;
    (name.contains('.') && name.split('.').all(python_name)).then(|| name.to_string())
}

fn python_name(w: &str) -> bool {
    !w.is_empty() && !w.starts_with(|c: char| c.is_ascii_digit()) && w.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Имя приложения: `app = FastAPI(` в начале строки, можно с типом.
fn fastapi(code: &str) -> Option<String> {
    code.lines().find_map(|l| {
        let (left, right) = l.split_once('=')?;
        let name = left.split(':').next()?.trim_end();
        let made = right.trim_start();
        ((made.starts_with("FastAPI(") || made.starts_with("fastapi.FastAPI(")) && python_name(name)).then(|| name.to_string())
    })
}

const DB_PASSWORD: Secret = secret("db_password", "DB_PASSWORD");
const DATABASE_URL: Secret = secret("database_url", "DATABASE_URL");

impl Answers {
    /// Процессы каркаса: задания, очередь, последней — программа `app`.
    pub fn runs(&self) -> Vec<Run> {
        let Some(f) = &self.framework else { return Vec::new() };
        match f {
            Framework::Laravel { up, queue } => self.laravel(*up, *queue),
            Framework::Symfony(s) => self.symfony(s),
            Framework::WordPress { .. } => self.wordpress(),
            Framework::Django { package, .. } => self.django(package),
            Framework::FastApi { app, alembic } => self.fastapi(app, *alembic),
            Framework::Next { .. } => vec![
                Run::new("program.app", &["/bin/node", "/app/server.js"])
                    .about("The release is the build of Next.js, not the project: give --app .next/standalone\nto wsos dev and wsos deploy.")
                    .keys(&[PORT, SEAL, "writable = [\"/app/.next\"]         # pages rebuilt by revalidate; fresh on every start"])
                    .env(&strings(&["NODE_ENV=production", "HOSTNAME=127.0.0.1", "NEXT_TELEMETRY_DISABLED=1"])),
            ],
            Framework::Nest => vec![
                Run::new("program.app", &["/bin/node", "/app/dist/main.js"])
                    .keys(&[PORT, SEAL])
                    .env(&strings(&["NODE_ENV=production"])),
            ],
            Framework::Rails { up, queue, cache, cable, key } => self.rails(*up, *queue, &[(*cache, "cache"), (*queue, "queue"), (*cable, "cable")], *key),
        }
    }

    /// Секции процессов каркаса. `last` — `after` и `outbound`.
    pub fn framework_sections(&self, last: &str, t: &mut String) {
        let Some(f) = &self.framework else { return };
        let steps = f.build(!self.https().is_empty());
        let _ = write!(t, "\n# {}, written for its files by wsos init.\n", f.name());
        if !steps.is_empty() {
            t.push_str("# Before wsos dev and wsos deploy, in the directory of the project:\n");
        }
        for step in steps {
            let _ = writeln!(t, "#   {step}");
        }
        let profile = match f.scenario() {
            Scenario::Php => "php",
            Scenario::Python => "python",
            Scenario::Ruby => "ruby",
            _ => "node",
        };
        for mut run in self.runs() {
            if profile != "node" || self.database == Database::Sqlite {
                run.keys.push(LOCKS.into());
            }
            run.write(profile, self.memory, last, t);
        }
    }

    /// PHP каркаса: код — из выпуска и шаблонов, собранных этим запуском.
    fn php(&self, code: &str, words: &[&str]) -> Vec<String> {
        let mut all = strings(&[PHP, "-d"]);
        all.push(format!("wsos.code_dirs=/app:/usr/share/php84{code}"));
        all.extend(strings(words));
        all
    }

    fn php_site(&self, code: &str, root: &str) -> Run {
        let mut command = self.php(code, &["-d", "max_execution_time=20"]);
        command.extend(strings(&["-q", "-S", "127.0.0.1:{PORT}", "-t", root, "/app/wsos-router.php"]));
        Run { section: "program.app", command, net: true, ..Run::default() }.keys(&[PORT, PAIR, SEAL])
    }

    /// Каталоги на томе, до первого запроса.
    fn directories(&self, dirs: &[&str], touch: &str) -> Run {
        let dirs = dirs.iter().map(|d| format!("'/data/{d}'")).collect::<Vec<_>>().join(", ");
        let code = format!("foreach ([{dirs}] as $d) {{ is_dir($d) || mkdir($d, 0755, true) || exit(1); }}{touch}");
        let mut run = Run::new("job.directories", &[PHP, "-r", &code]).about("Directories of the app on the volume.").keys(&[BEFORE]);
        run.net = false;
        run
    }

    fn laravel(&self, up: bool, queue: bool) -> Vec<Run> {
        const VIEWS: &str = ":/tmp/views";
        let mut env = strings(&[
            "APP_ENV=production",
            "APP_DEBUG=false",
            "LOG_CHANNEL=stderr",
            "LARAVEL_STORAGE_PATH=/data/storage",
            // Собранные шаблоны — код: у каждого запуска они свои.
            "VIEW_COMPILED_PATH=/tmp/views",
        ]);
        if let Some(domain) = self.domains.first() {
            env.push(format!("APP_URL=https://{domain}"));
        }
        env.extend(strings(match self.database {
            Database::None => &["SESSION_DRIVER=cookie", "CACHE_STORE=file"],
            Database::Sqlite => &["DB_CONNECTION=sqlite", "DB_DATABASE=/data/database.sqlite"],
            Database::MariaDb => {
                &["DB_CONNECTION=mariadb", "DB_HOST=127.0.0.1", "DB_PORT=3306", "DB_DATABASE=app", "DB_USERNAME=app"]
            }
        }));
        let with = self.database != Database::None;
        let queue = queue && with;
        env.push(format!("QUEUE_CONNECTION={}", if queue { "database" } else { "sync" }));
        let password: &[Secret] = if self.database == Database::MariaDb { &[DB_PASSWORD] } else { &[] };
        let mut keys = vec![secret("app_key", "APP_KEY")];
        keys.extend(password);
        let storage = ["app/private", "app/public", "framework/cache/data", "framework/sessions", "logs"].map(|d| format!("storage/{d}"));
        let touch = if self.database == Database::Sqlite { " touch('/data/database.sqlite') || exit(1);" } else { "" };
        let mut all = vec![self.directories(&storage.each_ref().map(String::as_str), touch)];
        let artisan = |section, words: &[&str]| Run { command: self.php(VIEWS, words), ..Run::new(section, &[]) };
        if with {
            all.push(artisan("job.migrate", &["artisan", "migrate", "--force", "--no-interaction"]).keys(&[BEFORE]).env(&env).secrets(password));
        }
        if queue {
            all.push(
                artisan("program.queue", &["artisan", "queue:work", "--sleep=3", "--tries=3"])
                    .about("Queued jobs, mail and notifications.")
                    .queue(&env, &keys),
            );
        }
        // Каналы `daily` и `single` проекта пишут сюда, а не в общий лог.
        let site = self.php_site(VIEWS, "/app/public").env(&env).secrets(&keys).keys(&["log_files = [\"/data/storage/logs/*.log\"]"]);
        all.push(if up { site.keys(&["health = \"/up\""]) } else { site });
        all
    }

    fn symfony(&self, s: &Symfony) -> Vec<Run> {
        // Контейнер и шаблоны собираются в /tmp: это код, и он нужен только
        // этому запуску.
        const CACHE: &str = ":/tmp/cache";
        let mut env = strings(&["APP_ENV=prod", "APP_DEBUG=0", "APP_CACHE_DIR=/tmp/cache", "APP_LOG_DIR=/data/log", "APP_SHARE_DIR=/data/share"]);
        env.extend(s.env.iter().filter(|e| !(e.starts_with("DEFAULT_URI=") && !self.domains.is_empty())).cloned());
        if let Some(domain) = self.domains.first() {
            env.push(format!("DEFAULT_URI=https://{domain}"));
        }
        let mut base = Vec::new();
        match self.database {
            Database::Sqlite => env.push("DATABASE_URL=sqlite:////data/app.sqlite".into()),
            _ if s.doctrine || self.database == Database::MariaDb => base.push(DATABASE_URL),
            _ => {}
        }
        let mut keys = vec![secret("app_secret", "APP_SECRET")];
        keys.extend(&base);
        const FIRST: &[&str] = &["-d", "auto_prepend_file=/app/wsos-symfony.php", "bin/console"];
        let console = |section, words: &[&str]| Run { command: self.php(CACHE, &[FIRST, words].concat()), ..Run::new(section, &[]) };
        let mut all = vec![self.directories(&["log", "share"], "")];
        if s.migrations {
            let mut own = env.clone();
            own.push("APP_SECRET=only-the-site-has-the-real-one".into());
            all.push(
                console("job.migrate", &["doctrine:migrations:migrate", "--no-interaction", "--allow-no-migration"])
                    .keys(&[BEFORE])
                    .env(&own)
                    .secrets(&base),
            );
        }
        if s.messenger {
            all.push(
                console("program.queue", &["messenger:consume", "async", "--sleep=3"])
                    .about("Messages of the transport async.")
                    .queue(&env, &keys),
            );
        }
        let mut site = self
            .php_site(CACHE, "/app/public")
            .env(&env)
            .secrets(&keys)
            .keys(&["log_files = [\"/data/log/*.log\"]"]);
        if !s.secret.is_empty() {
            // Заметка живёт в манифесте: `about` — статический текст.
            site.keys.push(format!("# Not copied from .env, set them as secrets: {}", s.secret.join(", ")));
        }
        all.push(site);
        all
    }

    fn wordpress(&self) -> Vec<Run> {
        let mut env = Vec::new();
        if !self.domains.is_empty() {
            env.push(format!("SITE_HOSTS={}", self.domains.join(" ")));
        }
        let secrets = [Secret { name: "db_password", var: None }, Secret { name: "wp_salt", var: None }];
        vec![
            self.directories(&["uploads"], ""),
            Run { command: self.php("", &["-d", "auto_prepend_file=/app/wsos-wordpress.php", "wp-cron.php"]), ..Run::new("job.cron", &[]) }
                .about("Scheduled posts, mail and cleaning.")
                .keys(&["schedule = \"*/5 * * * *\"", SAME_DATA])
                .env(&env)
                .secrets(&secrets),
            self.php_site("", "/app").env(&env).secrets(&secrets),
        ]
    }

    fn django(&self, package: &str) -> Vec<Run> {
        let mut env = strings(&["DJANGO_SETTINGS_MODULE=wsos_settings", "PYTHONPATH=/app/vendor", "PYTHONUNBUFFERED=1"]);
        if !self.domains.is_empty() {
            env.push(format!("SITE_HOSTS={}", self.domains.join(" ")));
        }
        let mut all = Vec::new();
        if self.database != Database::None {
            all.push(Run::new("job.migrate", &[PYTHON, "manage.py", "migrate", "--noinput"]).keys(&[BEFORE]).env(&env));
        }
        all.push(uvicorn(&format!("{package}.asgi:application")).env(&env).secrets(&[secret("django_secret", "DJANGO_SECRET_KEY")]));
        all
    }

    fn fastapi(&self, app: &str, alembic: bool) -> Vec<Run> {
        let mut env = strings(&["PYTHONPATH=/app/vendor", "PYTHONUNBUFFERED=1"]);
        if self.database == Database::Sqlite {
            env.push("DATABASE_URL=sqlite:////data/app.db".into());
        }
        let mut all = Vec::new();
        if alembic {
            all.push(Run::new("job.migrate", &[PYTHON, "-m", "alembic", "upgrade", "head"]).keys(&[BEFORE]).env(&env));
        }
        all.push(uvicorn(app).env(&env));
        all
    }

    fn rails(&self, up: bool, queue: bool, bases: &[(bool, &str)], key: bool) -> Vec<Run> {
        let mut env = strings(&[
            "RAILS_ENV=production",
            "BUNDLE_GEMFILE=/app/Gemfile",
            "BUNDLE_PATH=/app/vendor/bundle",
            "BUNDLE_WITHOUT=development:test",
            "RUBYOPT=-rbundler/setup",
            "BOOTSNAP_CACHE_DIR=/tmp/bootsnap",
            "RAILS_LOG_TO_STDOUT=1",
            "RAILS_SERVE_STATIC_FILES=1",
            // malloc в musl на Rails заметно медленнее.
            "LD_PRELOAD=/usr/lib/libjemalloc.so.2",
        ]);
        if self.database == Database::Sqlite {
            env.push("DATABASE_URL=sqlite3:/data/production.sqlite3".into());
            for (on, name) in bases {
                if *on {
                    env.push(format!("{}_DATABASE_URL=sqlite3:/data/production_{name}.sqlite3", name.to_uppercase()));
                }
            }
        }
        let keys = [if key { secret("rails_master_key", "RAILS_MASTER_KEY") } else { secret("secret_key_base", "SECRET_KEY_BASE") }];
        const RAILS: &[&str] = &["/usr/bin/ruby", "bin/rails"];
        let mut all = Vec::new();
        if self.database != Database::None {
            let prepare = Run::new("job.prepare", &[RAILS, &["db:prepare"]].concat()).keys(&[BEFORE, "timeout_s = 1200"]);
            all.push(if key {
                prepare.env(&env).secrets(&keys)
            } else {
                // Без секрета задание не ждёт его; SECRET_KEY_BASE_DUMMY пишет рядом с кодом.
                prepare.env(&[&env[..], &["SECRET_KEY_BASE=only-the-site-has-the-real-one".into()]].concat())
            });
            if queue {
                all.push(
                    Run::new("program.queue", &["/usr/bin/ruby", "bin/jobs", "start", "--mode", "async"])
                        .about("Active Job: Solid Queue in threads.")
                        .queue(&env, &keys),
                );
            }
        }
        let site = Run::new("program.app", &["/usr/bin/ruby", "-e", "load Gem.bin_path('puma', 'puma')", "--", "-b", "tcp://127.0.0.1:{PORT}"])
            // `rails server` создаёт каталоги рядом с кодом.
            .about("Puma with config/puma.rb.")
            .keys(&[PORT, SEAL])
            .env(&env)
            .secrets(&keys);
        all.push(if up { site.keys(&["health = \"/up\""]) } else { site });
        all
    }
}

fn uvicorn(app: &str) -> Run {
    Run::new("program.app", &[PYTHON, "-m", "uvicorn", app, "--host", "127.0.0.1", "--port", "{PORT}", "--log-level", "warning"]).keys(&[PORT, SEAL])
}
