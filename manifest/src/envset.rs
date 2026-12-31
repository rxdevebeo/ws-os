//! Настройки программ без выпуска (`env set`): переменные окружения поверх
//! манифеста, которые владелец меняет с консоли SSH.
//!
//! ```text
//! env set app LOG_LEVEL=debug       значение поверх манифеста (или новая переменная)
//! env del app LOG_LEVEL             снова значение манифеста
//! env                               имена, источник и значения
//! ```
//!
//! Настройки не секретны (секреты — `secret set`): значения видны в выводе
//! консоли и в журнале. Ядро хранит действующие значения с консоли строками
//! `set ПРОГРАММА ИМЯ=ЗНАЧЕНИЕ` в служебном файле тома (`.wsos/env`) и
//! применяет их при запуске процесса — новое значение программа получает
//! после `restart ПРОГРАММА`. Чего консоль не может:
//! - переменных, которые задаёт ядро ([`crate::env_reserved`]: `PORT`,
//!   `TLS_*`, `UPSTREAM_*`, `WSOS_INSTANCE`), и переменных из секретов
//!   (`secret_env`) — их меняет `secret set`;
//! - переменных, которыми подгружается код или корни доверия
//!   ([`loads_code`]: `LD_*`, `NODE_OPTIONS`, `PYTHON*`, `SSL_CERT_*`...) —
//!   только в манифесте подписанного выпуска;
//! - процесса, которого нет в манифесте;
//! - значений с NUL и переводами строк, длиннее [`MAX_VALUE`]; больше
//!   [`MAX_ENTRIES`] значений.
//!
//! После выкатки с другим манифестом значения применяются к новому; то,
//! что к нему не подходит (процесса нет, переменная стала секретом),
//! пропускается с причиной. Новая метка `rules_reset` манифеста отбрасывает
//! все значения с консоли, как правила и секреты.

use crate::{Manifest, Process};
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Наибольшая длина значения, байт.
pub const MAX_VALUE: usize = 4096;
/// Наибольшее число значений с консоли.
pub const MAX_ENTRIES: usize = 128;
/// Наибольшая длина имени переменной.
pub const MAX_NAME: usize = 64;

/// Значение с консоли.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub program: String,
    pub name: String,
    pub value: String,
}

/// Изменение с консоли.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Set(Entry),
    Del { program: String, name: String },
}

fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= MAX_NAME
        && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !n.as_bytes()[0].is_ascii_digit()
}

impl Change {
    /// Разбирает `set ПРОГРАММА ИМЯ=ЗНАЧЕНИЕ` (значение — до конца строки,
    /// может быть пустым и с пробелами) или `del ПРОГРАММА ИМЯ`.
    pub fn parse(line: &str) -> Result<Change, &'static str> {
        const USAGE: &str = "usage: env set PROGRAM NAME=value, env del PROGRAM NAME";
        let line = line.trim_start();
        let (op, rest) = line.split_once(char::is_whitespace).ok_or(USAGE)?;
        let (program, rest) = rest
            .trim_start()
            .split_once(char::is_whitespace)
            .ok_or(USAGE)?;
        let rest = rest.trim_start();
        match op {
            "set" => {
                let (name, value) = rest.split_once('=').ok_or(USAGE)?;
                if !valid_name(name) {
                    return Err("name: letters, digits and _, not starting with a digit, up to 64");
                }
                if value.len() > MAX_VALUE || value.chars().any(|c| c.is_control() && c != '\t') {
                    return Err("value: up to 4096 bytes without control characters");
                }
                Ok(Change::Set(Entry {
                    program: program.to_string(),
                    name: name.to_string(),
                    value: value.to_string(),
                }))
            }
            "del" => {
                let name = rest.trim_end();
                if !valid_name(name) {
                    return Err(USAGE);
                }
                Ok(Change::Del {
                    program: program.to_string(),
                    name: name.to_string(),
                })
            }
            _ => Err(USAGE),
        }
    }
}

/// Процесс манифеста (программа или задание) по имени.
pub fn process<'a>(m: &'a Manifest, name: &str) -> Option<&'a Process> {
    m.programs
        .iter()
        .map(|p| &p.process)
        .chain(m.jobs.iter().map(|j| &j.process))
        .find(|p| p.name == name)
}

/// Можно ли задать переменную `name` процессу `program` с консоли.
pub fn check(m: &Manifest, program: &str, name: &str) -> Result<(), &'static str> {
    let p = process(m, program).ok_or("no such program or job in the manifest")?;
    if crate::env_reserved(name) {
        return Err("set by the kernel: PORT, TLS_*, UPSTREAM_*, WSOS_INSTANCE");
    }
    if p.secret_env.iter().any(|(v, _)| v == name) {
        return Err("set from a secret (secret_env): change it with secret set");
    }
    if loads_code(name) {
        return Err(
            "loads code or trust roots into the program (LD_*, NODE_OPTIONS, PYTHON*...): set it in the manifest of a signed release",
        );
    }
    Ok(())
}

/// Переменная, которой загрузчик, среда исполнения или библиотека TLS
/// подгружают код, настройки или корни доверия либо шлют обмен через чужой
/// узел (аудит 21 декабря 2026, П-2). С консоли её не задать: ключ SSH
/// без ключа подписи выпусков иначе запускал бы свой код (файл из
/// `volume import`) внутри любой программы и читал бы её секреты (аудит
/// 2026-12-16, H12). В манифесте подписанного выпуска — можно.
pub fn loads_code(name: &str) -> bool {
    const PREFIXES: [&str; 26] = [
        "LD_",
        "PYTHON",
        "PERL",
        "RUBY",
        // Откуда Ruby берёт пакеты и кеш скомпилированного кода.
        "GEM_",
        "BUNDLE",
        "BOOTSNAP_",
        "GLIBC_",
        "MALLOC_",
        "BUN_",
        // Uvicorn: само приложение и файлы настроек.
        "UVICORN_",
        "PHP",
        "OPENSSL_",
        "CADDY_",
        "FRANKENPHP_",
        // .NET: сборки, которые среда загружает до программы, и профилировщик.
        "DOTNET_",
        "CORECLR_",
        "COMPLUS_",
        "COR_",
        // Erlang и Elixir: параметры и пути загрузки кода.
        "ERL_",
        "ELIXIR_ERL_",
        // `LUA_INIT` — сам код, `LUA_PATH` и `LUA_CPATH` — откуда его брать.
        "LUA_",
        // Модули и настройки ImageMagick: кодеки — подгружаемые библиотеки.
        "MAGICK_",
        // Prisma: пути к библиотекам и программам своих движков.
        "PRISMA_",
        // Git: настройки, а в них — команды, и чужие программы вместо его частей.
        "GIT_CONFIG",
        "GIT_SSH",
    ];
    const NAMES: [&str; 72] = [
        "PATH",
        "GCONV_PATH",
        // Подгружаемая библиотека модулей на napi-rs.
        "NAPI_RS_NATIVE_LIBRARY_PATH",
        // Модуль настроек Django исполняется при запуске.
        "DJANGO_SETTINGS_MODULE",
        // Кеши Laravel — файлы PHP, которые он подключает.
        "APP_CONFIG_CACHE",
        "APP_ROUTES_CACHE",
        "APP_EVENTS_CACHE",
        "APP_PACKAGES_CACHE",
        "APP_SERVICES_CACHE",
        "LOCPATH",
        "HOSTALIASES",
        "NODE_OPTIONS",
        "NODE_PATH",
        "NODE_COMPILE_CACHE",
        "NODE_EXTRA_CA_CERTS",
        "NODE_TLS_REJECT_UNAUTHORIZED",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "CURL_CA_BUNDLE",
        "REQUESTS_CA_BUNDLE",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "BASH_ENV",
        "ENV",
        // Среда Go: отключение проверок TLS и прочее поведение библиотек.
        "GODEBUG",
        // Прокси: весь исходящий обмен программы — через чужой узел.
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "CGI_HTTP_PROXY",
        "NODE_USE_ENV_PROXY",
        // Каталоги, где среда ищет свои настройки.
        "XDG_CONFIG_HOME",
        "KRB5_CONFIG",
        // Там же драйверы ODBC — библиотеки.
        "ODBCINI",
        "ODBCSYSINI",
        // Там же my.cnf, а в нём — подгружаемые модули.
        "MYSQL_HOME",
        "MARIADB_HOME",
        "ASPNETCORE_HOSTINGSTARTUPASSEMBLIES",
        "HOME",
        // Параметры командной строки gunicorn: `--config` исполняет файл.
        "GUNICORN_CMD_ARGS",
        // Туда OpenSSL-клиенты пишут ключи сеансов TLS.
        "SSLKEYLOGFILE",
        // Имена узлов: другой домен поиска — другой узел.
        "RES_OPTIONS",
        "LOCALDOMAIN",
        // Подгружаемые модули GLib, GStreamer и Qt.
        "GIO_EXTRA_MODULES",
        "GIO_MODULE_DIR",
        "GST_PLUGIN_PATH",
        "QT_PLUGIN_PATH",
        "GIT_EXEC_PATH",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "GIT_PROXY_COMMAND",
        "GIT_EXTERNAL_DIFF",
        "GIT_TEMPLATE_DIR",
        // Настройки клиента PostgreSQL, его корни доверия и проверка сервера.
        "PGSERVICEFILE",
        "PGSYSCONFDIR",
        "PGSSLROOTCERT",
        "PGSSLMODE",
        // Подгружаемые модули клиентов MySQL и MariaDB и проверка сервера.
        "LIBMYSQL_PLUGIN_DIR",
        "LIBMYSQL_PLUGINS",
        "MARIADB_PLUGIN_DIR",
        "MARIADB_TLS_DISABLE_PEER_VERIFICATION",
        // Корни доверия AWS SDK и gRPC.
        "AWS_CA_BUNDLE",
        "AWS_CONFIG_FILE",
        // Корни доверия и секреты помощников `wsos-acme` и `wsos-out`.
        "ACME_CA_FILE",
        "OUT_CA_FILE",
        "OUT_SECRETS",
        "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",
        // Код для JVM: пути классов и параметры, которые читают скрипты запуска.
        "CLASSPATH",
        "JAVA_OPTS",
        // Оболочка: режимы и команда перед каждым приглашением.
        "SHELLOPTS",
        "BASHOPTS",
        "PROMPT_COMMAND",
    ];
    let upper = name.to_ascii_uppercase();
    PREFIXES.iter().any(|p| upper.starts_with(p)) || NAMES.contains(&upper.as_str())
}

/// Значение переменной в манифесте.
pub fn manifest_value<'a>(p: &'a Process, name: &str) -> Option<&'a str> {
    p.env.iter().find_map(|e| {
        e.split_once('=')
            .filter(|(k, _)| *k == name)
            .map(|(_, v)| v)
    })
}

/// Применяет изменение к значениям с консоли; при ошибке они не меняются.
pub fn apply(m: &Manifest, entries: &mut Vec<Entry>, c: &Change) -> Result<(), &'static str> {
    match c {
        Change::Set(e) => {
            check(m, &e.program, &e.name)?;
            let at = entries
                .iter()
                .position(|x| x.program == e.program && x.name == e.name);
            match at {
                Some(i) => entries[i].value = e.value.clone(),
                None if entries.len() >= MAX_ENTRIES => {
                    return Err("too many console values (128)");
                }
                None => entries.push(e.clone()),
            }
            Ok(())
        }
        Change::Del { program, name } => {
            let before = entries.len();
            entries.retain(|x| !(x.program == *program && x.name == *name));
            if entries.len() == before {
                Err("no value from the console")
            } else {
                Ok(())
            }
        }
    }
}

/// Окружение процесса из манифеста с значениями консоли: значение консоли
/// заменяет значение манифеста на его месте, новые переменные — в конце.
pub fn env(p: &Process, entries: &[Entry]) -> Vec<String> {
    let mine = || entries.iter().filter(|e| e.program == p.name);
    let mut out: Vec<String> = p
        .env
        .iter()
        .map(|kv| {
            let name = kv.split_once('=').map_or(kv.as_str(), |(k, _)| k);
            mine()
                .find(|e| e.name == name)
                .map_or_else(|| kv.clone(), |e| alloc::format!("{}={}", e.name, e.value))
        })
        .collect();
    for e in mine().filter(|e| manifest_value(p, &e.name).is_none()) {
        out.push(alloc::format!("{}={}", e.name, e.value));
    }
    out
}

/// Текст файла значений: метка `rules_reset` манифеста и строка на значение.
pub fn render(reset: Option<&str>, entries: &[Entry]) -> String {
    let mut s = String::from("# WS-OS: program environment set from the console (env set)\n");
    if let Some(r) = reset {
        s.push_str(&alloc::format!("# reset {r}\n"));
    }
    for e in entries {
        s.push_str(&alloc::format!(
            "set {} {}={}\n",
            e.program,
            e.name,
            e.value
        ));
    }
    s
}

/// Значения из текста файла ([`render`]) поверх манифеста `m`: действующие
/// и пропущенные строки с причиной. Новая метка `reset` — всё пропущено.
pub fn replay(
    m: &Manifest,
    text: &str,
    reset: Option<&str>,
) -> (Vec<Entry>, Vec<(String, &'static str)>) {
    let lines = || {
        text.lines()
            .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
    };
    let saved_reset = text
        .lines()
        .find_map(|l| l.strip_prefix("# reset "))
        .map(str::trim);
    if reset.is_some() && saved_reset != reset {
        return (
            Vec::new(),
            lines()
                .map(|l| {
                    (
                        l.to_string(),
                        "rules_reset of the manifest is new: values dropped",
                    )
                })
                .collect(),
        );
    }
    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    for line in lines() {
        match Change::parse(line) {
            Ok(c @ Change::Set(_)) => {
                if let Err(e) = apply(m, &mut entries, &c) {
                    skipped.push((line.to_string(), e));
                }
            }
            Ok(Change::Del { .. }) => skipped.push((line.to_string(), "del in the values file")),
            Err(e) => skipped.push((line.to_string(), e)),
        }
    }
    (entries, skipped)
}
