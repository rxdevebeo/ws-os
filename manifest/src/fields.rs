//! Ключи манифеста одной таблицей: секция, тип с границами, значение без
//! ключа, для кого ключ, версия появления, описание. Отсюда их берут разбор
//! ([`crate::Manifest::parse`]), `needs` и команда `wsos schema`.
//!
//! Новый ключ — строка здесь и его чтение в разборе. Ключ без строки разбор не
//! читает, а строку без чтения находит тест (`tests/fields.rs`).
//!
//! Связи между ключами («`seal` требует `port` или `tls`») проверяет разбор;
//! `needs` в строке — только подсказка для справки и форм.

/// Кому ключ нужен: порядок показа в справке и формах.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Спрашивают у каждого.
    Basic,
    /// Настройка под нагрузку и окружение.
    Advanced,
    /// Меняют, зная устройство системы.
    Expert,
}

/// Что записано в строке или в элементе списка: по нему форма выбирает поле
/// ввода. Проверяет значение разбор.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Просто текст.
    Text,
    /// Одно из слов.
    OneOf(&'static [&'static str]),
    /// Имя профиля вызовов ([`PROFILES`]).
    Profile,
    /// Системный вызов.
    Syscall,
    /// Имя программы, сервера или секрета этого манифеста.
    Program,
    Server,
    Secret,
    /// Слово команды.
    Argument,
    /// Путь к файлу или каталогу выпуска.
    Path,
    /// Путь URL.
    UrlPath,
    Url,
    /// `ИМЯ=значение`.
    Variable,
    /// `Имя: значение`.
    Header,
    /// Правило `outbound`.
    Outbound,
    /// Порт числом в строке.
    Port,
    /// Адрес; с длиной префикса; сеть.
    Ip,
    IpPrefix,
    Network,
    Mac,
    /// Имя узла или адрес, можно с портом.
    Host,
    Domain,
    /// `10m`, `30s`.
    Size,
    Duration,
    /// Пять полей cron.
    Cron,
    Timezone,
    /// `X.Y`.
    Version,
}

impl Format {
    /// Имя для `wsos schema`.
    pub fn name(self) -> &'static str {
        match self {
            Format::Text => "text",
            Format::OneOf(_) => "choice",
            Format::Profile => "profile",
            Format::Syscall => "syscall",
            Format::Program => "program",
            Format::Server => "server",
            Format::Secret => "secret",
            Format::Argument => "argument",
            Format::Path => "path",
            Format::UrlPath => "url-path",
            Format::Url => "url",
            Format::Variable => "variable",
            Format::Header => "header",
            Format::Outbound => "outbound",
            Format::Port => "port",
            Format::Ip => "ip",
            Format::IpPrefix => "ip-prefix",
            Format::Network => "network",
            Format::Mac => "mac",
            Format::Host => "host",
            Format::Domain => "domain",
            Format::Size => "size",
            Format::Duration => "duration",
            Format::Cron => "cron",
            Format::Timezone => "timezone",
            Format::Version => "version",
        }
    }
}

/// Профили, которые принимает ключ `profile`: новый профиль без строки здесь
/// манифесту недоступен.
pub const PROFILES: &[&str] = &[
    "bun", "node", "python", "php", "ruby", "go", "cgo", "native", "frankenphp", "mariadb", "tls", "wsos", "unrestricted",
];

/// Тип значения.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Bool,
    Int { min: u32, max: u32 },
    Choice(&'static [&'static str]),
    Text(Format),
    /// Список строк и сколько их может быть.
    List { of: Format, min: usize, max: usize },
}

/// Что действует, когда ключа нет.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Without {
    /// Без ключа манифест не принимается.
    Required,
    /// Постоянного значения нет: что будет, говорит описание.
    Unset,
    Bool(bool),
    Int(u32),
}

/// Строка таблицы.
#[derive(Debug)]
pub struct Field {
    /// Виды секций, где есть ключ; `""` — начало манифеста.
    pub sections: &'static [&'static str],
    pub key: &'static str,
    pub kind: Kind,
    pub default: Without,
    pub level: Level,
    /// MINOR, с которым ключ появился в этом MAJOR; 0 — был с начала.
    pub since: u32,
    /// Ошибка для значения не того вида: `ключ: что ожидалось`.
    pub expect: &'static str,
}

/// Описание ключа. Отдельно от [`Field`]: ядру тексты не нужны, и в его образ
/// они не попадают.
#[derive(Debug)]
pub struct Doc {
    pub text: &'static str,
    /// Без какого ключа той же секции этот не действует; `a | b` — нужен
    /// любой из них.
    pub needs: Option<&'static str>,
    /// Пример: одно значение, у списка — элементы.
    pub example: &'static [&'static str],
}

macro_rules! kind {
    (bool) => { Kind::Bool };
    (int $min:literal, $max:literal $(, $expect:literal)?) => { Kind::Int { min: $min, max: $max } };
    (choice $($word:literal),+) => { Kind::Choice(&[$($word),+]) };
    (text $of:expr, $expect:literal) => { Kind::Text($of) };
    (list $of:expr, $min:literal, $max:literal, $expect:literal) => {
        Kind::List { of: $of, min: $min, max: $max }
    };
}

macro_rules! expect {
    ($key:literal bool) => { concat!($key, ": true or false") };
    ($key:literal int $min:literal, $max:literal) => { concat!($key, ": ", $min, "..", $max) };
    ($key:literal int $min:literal, $max:literal, $expect:literal) => { $expect };
    ($key:literal choice $a:literal) => { concat!($key, ": \"", $a, "\"") };
    ($key:literal choice $a:literal, $b:literal) => {
        concat!($key, ": \"", $a, "\" or \"", $b, "\"")
    };
    ($key:literal choice $a:literal, $b:literal, $c:literal) => {
        concat!($key, ": \"", $a, "\", \"", $b, "\" or \"", $c, "\"")
    };
    ($key:literal text $of:expr, $expect:literal) => { concat!($key, ": ", $expect) };
    ($key:literal list $of:expr, $min:literal, $max:literal, $expect:literal) => {
        concat!($key, ": ", $expect)
    };
}

macro_rules! needs {
    () => { None };
    ($needs:literal) => { Some($needs) };
}

macro_rules! fields {
    ($($sections:tt {$(
        $key:literal $ty:ident($($arg:tt)*) $default:expr, $level:ident $since:literal, $text:literal
            $(, needs $needs:literal)? $(, like $($example:literal),+)?;
    )*})*) => {
        /// Все ключи манифеста.
        pub static FIELDS: &[Field] = &[$($(Field {
            sections: &$sections,
            key: $key,
            kind: kind!($ty $($arg)*),
            default: $default,
            level: Level::$level,
            since: $since,
            expect: expect!($key $ty $($arg)*),
        },)*)*];

        /// Описания: по одному на строку [`FIELDS`], в том же порядке.
        pub static DOCS: &[Doc] = &[$($(Doc {
            text: $text,
            needs: needs!($($needs)?),
            example: &[$($($example),+)?],
        },)*)*];
    };
}

use Without::{Bool, Int, Required, Unset};
use Format::*;

const NETWORKS: Format = Network;

// Ключ, тип с границами, значение без ключа, уровень, MINOR появления,
// описание; `needs` — нужный ключ той же секции, `like` — пример.
fields! {
[""] {
    "volume" bool() Bool(false), Basic 0, "Keep data on a disk: programs get /data. The first disk with a WS-OS volume is used, or the first empty one";
    "tls_port" int(1, 65535) Int(443), Advanced 0, "Public port of the TLS terminator";
    "ssh_port" int(1, 49151) Int(22), Advanced 0, "Port of the SSH console. Changes only with a release and a reboot";
    "ssh_allow" list(NETWORKS, 1, 64, "1..64 networks \"a.b.c.d/n\" or \"2001:db8::/n\"") Unset, Basic 0,
        "Networks that may reach the SSH console. Without the key: all", like "203.0.113.0/24";
    "ssh_keys" list(OneOf(&["metadata", "disk"]), 1, 2, "\"metadata\", \"disk\" or both") Unset, Advanced 0,
        "Where to take SSH login keys on the first boot if the image has none: from the cloud or from a disk", like "metadata", "disk";
    "http_allow" list(NETWORKS, 1, 64, "1..64 networks \"a.b.c.d/n\" or \"2001:db8::/n\"") Unset, Expert 0,
        "Networks that may reach the kernel's own HTTP server on port 8080. Without the key: all", like "10.0.0.0/8";
    "trusted_proxies" list(NETWORKS, 1, 64, "1..64 networks \"a.b.c.d/n\" or \"2001:db8::/n\"") Unset, Advanced 0,
        "Load balancers and CDNs in front of the machine: PROXY and X-Forwarded-For are accepted from them, limits count the client address", like "10.0.0.0/16";
    "ipv4_address" text(IpPrefix, "\"a.b.c.d/n\" (n 1..32)") Unset, Advanced 0,
        "Static IPv4 address. Used when DHCP does not answer; with dhcp = false it is the only one", like "203.0.113.10/32";
    "ipv4_gateway" text(Ip, "\"a.b.c.d\"") Unset, Advanced 0,
        "IPv4 gateway for the static address; may be outside its network", needs "ipv4_address", like "172.31.1.1";
    "ipv4_extra" list(IpPrefix, 1, 4, "1..4 different host addresses \"a.b.c.d\" or \"a.b.c.d/n\" (n 1..32)") Unset, Advanced 0,
        "More IPv4 addresses on the same interface: floating or failover IPs", like "198.51.100.7";
    "ipv6_address" text(IpPrefix, "\"2001:db8::1/n\" (n 1..128), not link-local") Unset, Advanced 0,
        "Static IPv6 address", like "2001:db8::1/64";
    "ipv6_gateway" text(Ip, "\"fe80::1\" or \"2001:db8::1\"") Unset, Advanced 0,
        "IPv6 gateway for the static address", needs "ipv6_address", like "fe80::1";
    "ipv6_extra" list(IpPrefix, 1, 4, "1..4 different host addresses \"2001:db8::2\" or \"2001:db8::2/n\" (n 1..128)") Unset, Advanced 0,
        "More IPv6 addresses on the same interface", like "2001:db8::2/64";
    "slaac" bool() Unset, Advanced 0,
        "Take an IPv6 address from router advertisements, or from DHCPv6 when the router asks for it. Without the key: yes, unless ipv6_address is set";
    "slaac_router" text(Ip, "a link-local address \"fe80::1\"") Unset, Expert 0,
        "Accept router advertisements only from this router. Without the key: from the first one heard", like "fe80::1";
    "dns" list(Ip, 1, 4, "1..4 addresses \"a.b.c.d\" or \"2001:db8::53\"") Unset, Advanced 0,
        "DNS servers for a machine with a static address", needs "ipv4_address | ipv6_address | slaac", like "185.12.64.1";
    "dhcp" bool() Bool(true), Advanced 0, "Ask DHCP for an IPv4 address";
    "ntp" list(Host, 0, 4, "up to 4 servers \"name\", \"address\" or with \":port\"") Unset, Advanced 0,
        "Time servers. Without the key: from DHCP, the cloud or pool.ntp.org; an empty list turns synchronization off", like "ntp1.example.com", "192.0.2.1:123";
    "log_mib" int(0, 64) Unset, Advanced 0, "Size of the log on the volume, MiB; 0: do not keep it. Without the key: 4 to 32 by the memory of the machine. At most 1/32 of the volume";
    "access_log_mib" int(0, 256) Int(0), Advanced 0, "Log of every request on the volume, MiB: time, address, path without parameters, status, duration. 0: off. At most 1/32 of the volume", needs "volume";
    "cache_mib" int(0, 4096) Unset, Advanced 0, "Response cache of the gateway, MiB; 0: off. Without the key 1/64 of memory, 16 to 1024";
    "audit" bool() Bool(false), Advanced 0, "Signed journal of boots, logins, commands and refusals. Needs the secret audit/key";
    "precompress" bool() Bool(true), Advanced 0, "wsos puts .br and .gz copies of the text files of root and alias into the release; a copy of yours stays";
    "tpm" choice("required") Unset, Advanced 0,
        "Start programs only when the vault key is sealed in the TPM", needs "volume";
    "encrypt" bool() Bool(false), Advanced 0,
        "Encrypt the disks of /data, /db and /files (AES-256-GCM) with a key that the TPM keeps. Programs start once the spare key is taken. Only a blank disk becomes encrypted", needs "tpm";
    "acme_directory" text(Url, "\"https://...\" up to 256") Unset, Expert 0,
        "ACME server that issues certificates. Without the key: Let's Encrypt", like "https://acme-v02.api.letsencrypt.org/directory";
    "gateway_rate_per_ip" int(20, 1_000_000) Unset, Advanced 0, "Requests per second allowed from one address";
    "gateway_burst_per_ip" int(40, 2_000_000) Unset, Advanced 0, "Requests from one address allowed in a burst; not below gateway_rate_per_ip";
    "gateway_conns_per_ip" int(1, 4096) Unset, Advanced 0, "Connections allowed from one address. Without the key: 1/8 of all, 48 to 512";
    "gateway_limit_max" int(4, 4096) Unset, Expert 0, "Upper bound of simultaneous requests to one program. Without the key: 32 per instance, at least 128";
    "gateway_queue_wait_ms" int(200, 10_000) Unset, Expert 0, "How long a request may wait in the gateway queue, ms";
    "gateway_deadline_ms" int(0, 600_000, "gateway_deadline_ms: 0 (off) or 100..600000") Unset, Advanced 0,
        "Time a program has to answer, ms, then 504; 0: an hour. Without the key: 30000, or a longer proxy_read_timeout";
    "gateway_keepalive_s" int(1, 3600) Unset, Advanced 0, "How long an idle client connection stays open, s. Without the key: 75";
    "trace_sample" int(0, 1000) Unset, Expert 0, "Gateway tracing: how many of every 1000 ordinary requests to record";
    "rules_reset" text(Text, "1..64 printable characters without spaces") Unset, Expert 0,
        "A new value drops every change made from the console: firewall rules, SSH keys, thresholds, secrets", like "2026-12-01";
    "data_format" int(1, 4_294_967_294) Unset, Advanced 0,
        "Format of the data on the volume: after a release with a higher number, one with a lower number does not start";
    "release_epoch" int(1, 4_294_967_294) Unset, Advanced 0,
        "Release epoch: once a release is confirmed, releases with a lower epoch do not start. Raise it when fixing a vulnerability";
    "release_target" list(Text, 1, 16, "1..16 names of letters, digits, '.', '_' and '-'") Unset, Advanced 0,
        "Servers this release is for; others refuse it", like "production";
    "wsos" text(Version, "\"MAJOR.MINOR\"") Unset, Expert 0,
        "Lowest WS-OS version for this release. Only needed to ask for more than the keys themselves require", like "0.0";
}
["program", "job"] {
    "command" list(Argument, 1, 64, "absolute path first") Required, Basic 0,
        "Program of the release and its arguments. There is no shell", like "/bin/bun", "/app/server.js";
    "profile" text(Profile, "the name of a profile") Required, Basic 0,
        "Set of system calls the program may use, by runtime. \"unrestricted\" turns the protection off", like "bun";
    "workdir" text(Path, "a directory of the release (\"/app/shop\"), \"/data\" or \"/tmp\"") Unset, Basic 0,
        "Directory the program starts in: relative paths are counted from it. Without the key: /", like "/app";
    "file_locks" bool() Bool(false), Advanced 0, "Allow file locks (flock): databases and some frameworks need them";
    "outbound" list(Outbound, 0, 64, "\"dns\", \"a.b.c.d[/n]:port\", \"[2001:db8::/n]:port\", port \"*\", \"*:port\" or \"name.example:port\", in a [network.NAME] with \"@NAME\"") Unset, Basic 0,
        "Where the program may connect. Without the key: nowhere", like "dns", "api.example.com:443", "127.0.0.1:6379";
    "outbound_conns_to" list(Text, 0, 64, "\"RULE=N\" (\"127.0.0.1:3306=8\")") Unset, Expert 0,
        "Limit of simultaneous connections for single outbound rules", needs "outbound", like "127.0.0.1:6379=8";
    "env" list(Variable, 0, 64, "\"NAME=value\"; PORT, TLS_*, UPSTREAM_*, WSOS_INSTANCE are set by the kernel") Unset, Basic 0,
        "Environment variables. Not for passwords: see secret_env", like "NODE_ENV=production";
    "timezone" text(Timezone, "a zone name like \"Europe/Moscow\" or \"UTC\" (/usr/share/zoneinfo)") Unset, Advanced 0,
        "Time zone of the process. Without the key: UTC", like "Europe/Moscow";
    "secrets" list(Secret, 1, 32, "1..32 names (a-z, 0-9, '_', '-', '.', not starting with '.', up to 64)") Unset, Basic 0,
        "Secrets the program may read as /run/secrets/NAME. The values are set from the console", like "db_password";
    "secret_env" list(Variable, 0, 64, "\"VARIABLE=secret\" with a secret from secrets") Unset, Basic 0,
        "Secrets passed as environment variables", needs "secrets", like "DB_PASSWORD=db_password";
    "memory_mib" int(16, 1_048_576) Unset, Basic 0, "Memory of one process, MiB. Without the key: an equal share of what is free";
    "cpu_percent" int(5, 3200) Unset, Advanced 0, "CPU for all instances together, 100 is one core. Without the key: all cores but the kernel's reserve, and the reserve too while it is idle";
    "threads" int(1, 256) Int(256), Advanced 0, "Threads of one process";
    "fds" int(16, 4096) Int(1024), Advanced 0, "Open files and connections of one process. Without the key: 1024, for the TLS terminator 4096";
    "kernel_heap_kib" int(256, 1_048_576) Unset, Expert 0,
        "Kernel memory for the process (socket buffers and the like), KiB. Without the key: for a program with a port 1/16 of the kernel heap of the machine and at least 8192 if there is room, for one with only `listen` at least 8192 and up to the same 1/16, for background programs and jobs 2048, for a job with `before` 8192, for the TLS terminator a share of the machine";
    "outbound_kib_s" int(16, 16_777_216) Unset, Advanced 0, "Outgoing traffic to other servers, KiB/s; above it the program waits. Without the key: no limit";
    "outbound_conns" int(1, 16_777_216) Unset, Advanced 0, "Simultaneous outgoing connections. Without the key: no limit";
    "outbound_conns_min" int(1, 16_777_216) Unset, Advanced 0, "New outgoing connections per minute. Without the key: no limit";
    "response_kib_s" int(16, 16_777_216) Unset, Advanced 0, "Responses to clients, KiB/s; above it the program waits. Without the key: no limit";
    "tmp_mib" int(1, 65536) Unset, Advanced 0, "Files in /tmp, MiB; cleared on restart. Without the key: half of the common limit";
    "data_mib" int(1, 65536) Unset, Advanced 0, "Files in /data, MiB. Without the key: no limit for a single program, otherwise a share";
    "data_files" int(16, 1_000_000) Unset, Advanced 0, "Number of files and directories in /data";
    "log_files" list(Text, 1, 16, "1..16 files in /data (\"/data/log/app.log\", \"/data/log/*.log\"), one * at most, only in the name") Unset, Advanced 0,
        "Log files the program writes to /data. A long one is moved to NAME.1 and begun anew, the oldest are deleted. What the program prints goes to the common log by itself", like "/data/log/*.log";
    "log_files_mib" int(1, 1024) Int(32), Advanced 0, "Size of all log_files together, MiB", needs "log_files";
    "files" bool() Bool(false), Advanced 0, "Give the program /files: write-once files on a separate disk, for uploads and media";
    "files_mib" int(1, 16_777_216) Unset, Advanced 0, "Files in /files, MiB. Without the key: an equal share", needs "files";
    "files_count" int(16, 1_000_000) Unset, Advanced 0, "Number of files in /files", needs "files";
    "db" bool() Bool(false), Advanced 0, "Give the program /db: database files on a separate disk";
    "db_mib" int(1, 16_777_216) Unset, Advanced 0, "Files in /db, MiB. Without the key: an equal share", needs "db";
    "after" list(Program, 1, 8, "1..8 program names") Unset, Basic 0,
        "Start only when these programs listen on their ports", like "other";
    "data" text(Program, "the name of another program") Unset, Advanced 0,
        "Use /data of another program instead of an own one", like "other";
    "data_read_only" bool() Bool(false), Advanced 0, "Only read the shared /data, /files and /db", needs "data";
    "code" list(Path, 1, 16, "1..16 paths of the release (\"/app/shop\"), each once, not in /data, /tmp, /proc, /sys, /dev, /run") Unset, Advanced 0,
        "Files of the release that only this program sees", like "/app/shop";
    "writable" list(Path, 1, 16, "1..16 directories of the release (\"/app/shop/cache\"), not nested, not in /data, /tmp, /proc, /sys, /dev, /run") Unset, Advanced 0,
        "Directories of the release the program may write to: a private copy, fresh on every start", like "/app/shop/cache";
    "jit" bool() Bool(false), Advanced 0, "Let the program make executable memory and run libraries it wrote, for Numba, PyTorch or ctypes callbacks. Only with profile = \"python\"; the runtimes with an own JIT need no key";
    "noexec" bool() Bool(false), Advanced 0, "Never run code from files the program wrote to /data or /tmp";
    "machine_stats" bool() Bool(false), Expert 0, "Let the program read counters, the journal and address decisions of the whole machine";
}
["program"] {
    "port" int(1, 65535) Unset, Basic 0, "Port where the gateway serves the program. The program itself listens on 127.0.0.1, see PORT";
    "files_sandbox" bool() Bool(true), Advanced 0,
        "Files of /files that the gateway sends cannot run in the browser as a page of the site: HTML, SVG and XML are only downloaded", needs "files";
    "instances" int(1, 16) Int(1), Advanced 0, "Copies of the program; the gateway spreads requests over them", needs "port";
    "listen" list(Port, 0, 64, "ports 1..65535") Unset, Basic 0, "Ports for other programs of this machine only: databases, queues", like "3306";
    "allow" list(NETWORKS, 1, 64, "1..64 networks \"a.b.c.d/n\" or \"2001:db8::/n\"") Unset, Advanced 0,
        "Networks that may reach the public port. Without the key: all", needs "port | tls", like "0.0.0.0/0", "::/0";
    "health" text(UrlPath, "\"/path\" (up to 128 characters) at a program with a port") Unset, Basic 0,
        "Path polled every 10 s: an instance that does not answer 3 times in a row is restarted", needs "port", like "/healthz";
    "ready" text(UrlPath, "\"/path\" (up to 128 characters) at a program with a port") Unset, Advanced 0,
        "Readiness path: while the answer is not 2xx, the instance gets no requests", needs "port", like "/ready";
    "restart" bool() Bool(true), Advanced 0, "Restart after a failure. A program with a port or tls is always restarted";
    "restart_always" bool() Bool(false), Advanced 0,
        "Restart also after a normal exit (code 0): queue workers that end by themselves when the database restarts, after N tasks or on a new release";
    "stop_timeout_s" int(1, 300) Int(10), Advanced 0, "Time to finish before the program is killed on a stop, s";
    "start_timeout_s" int(1, 600) Int(60), Advanced 0,
        "Time to become ready after a start, s: a live release or a restart that takes longer is undone";
    "replace" choice("overlap", "stop-first") Unset, Advanced 0,
        "On a live release: run the old and the new version together, or stop the old one first. Without the key: stop-first for programs with listen, otherwise overlap";
    "seal" bool() Bool(false), Advanced 0, "Drop the system calls needed only at the start once the program listens on its port", needs "port | tls";
    "seal_keep" list(Syscall, 0, 64, "with seal = true, calls the seal removes (profile.rs), each once") Unset, Expert 0,
        "System calls to keep after the seal", needs "seal", like "ioctl";
    "config" list(Path, 1, 16, "1..16 files of the release (\"/app/my.cnf\") without spaces, each once, not in writable, /data, /tmp, /proc, /sys, /dev, /run and not the command") Unset, Advanced 0,
        "Config files the owner may change from the console without a release", like "/app/my.cnf";
    "config_check" list(Argument, 1, 64, "a command of the release (\"/path\", \"arg\"), only with config") Unset, Advanced 0,
        "Command that checks a changed config file; an exit code other than 0 rejects it", needs "config", like "/bin/mariadbd", "--help";
    "config_check_error" text(Text, "1..128 bytes of the output that mean an error, only with config_check") Unset, Expert 0,
        "Text in the output of config_check that also rejects the file", needs "config_check", like "[ERROR]";
    "tls" bool() Bool(false), Advanced 0, "This program is the TLS terminator: it listens on tls_port and gets the certificates";
    "acme" bool() Bool(false), Advanced 0, "This program is the ACME client that issues certificates", needs "port";
    "notify" bool() Bool(false), Advanced 0, "This program is the outbound gateway (wsos-out): it reads the whole log to send alerts";
    "control" choice("shadow", "active") Unset, Expert 0,
        "This program is the control process: shadow only records its proposals, active applies them";
}
["job"] {
    "before" text(Program, "no such program") Unset, Basic 0, "Run before this program starts: migrations, setup", like "other";
    "schedule" text(Cron, "five cron fields") Unset, Basic 0, "Run on a schedule: five cron fields, UTC", like "0 3 * * *";
    "console" bool() Bool(false), Basic 0, "Run by the console command: run NAME";
    "sql" choice("read", "write") Unset, Advanced 0,
        "The job is a database client for the console command sql: it gets the query on stdin and its output goes to that session, not to the log. read or write says what its database user may do: the database enforces it", needs "console";
    "mode" choice("compatible", "exclusive") Unset, Advanced 0,
        "exclusive: the old version is stopped during the job and the volume returns to its snapshot on failure. Without the key: compatible", needs "before";
    "timeout_s" int(1, 86400) Int(600), Advanced 0, "Time for the job, s; after it the job is killed and counts as failed";
    "retries" int(0, 10) Int(0), Advanced 0, "Repeats after a failure: in 10 s, then with doubling pauses", needs "schedule";
}
["signal"] {
    "window_s" int(10, 86400) Unset, Expert 0, "Window in which signals from one address are counted, s. Without the key: 600 (breach: 3600)";
    "soft_at" int(0, 10_000, "soft_at, hard_at: 0 (off)..10000") Unset, Expert 0, "Soft decision at this signal; 0: never. Without the key: 10 (breach: 0)";
    "hard_at" int(0, 10_000, "soft_at, hard_at: 0 (off)..10000") Unset, Expert 0, "Hard decision at this signal, above soft_at; 0: never. Without the key: 50 (breach: 1)";
    "soft_ttl_s" int(1, 86400, "soft_ttl_s, hard_ttl_s: 1..86400") Unset, Expert 0, "How long a soft decision lasts, s. Without the key: 600";
    "hard_ttl_s" int(1, 86400, "soft_ttl_s, hard_ttl_s: 1..86400") Unset, Expert 0, "How long a hard decision lasts, s. Without the key: 3600";
}
["server"] {
    "server_name" list(Domain, 1, 64, "1..64 names \"example.com\" or \"*.example.com\" (lowercase)") Unset, Basic 0,
        "Domain names of the site. Required unless default_server is set", like "example.com", "www.example.com";
    "default_server" bool() Bool(false), Advanced 0, "Answer requests for names no other server has";
    "ssl_certificate" choice("file", "acme", "off") Unset, Basic 0,
        "Where the certificate comes from: the secrets, automatic issue over ACME, or none. Without the key: file if there is a TLS terminator";
    "ssl_redirect" bool() Bool(false), Basic 0, "Redirect http to https", needs "ssl_certificate";
    "ssl_client_keys" list(Text, 1, 32, "1..32 SHA-256 sums of public keys, 64 hex digits each") Unset, Advanced 0,
        "Close the site to everyone without a client certificate for one of these keys", needs "ssl_certificate", like "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
}
["location"] {
    "server" text(Server, "no such server") Required, Basic 0, "The server section this location belongs to", like "main";
    "path" text(UrlPath, "\"/prefix\", \"= /exact\" or \"^~ /prefix\" without ?, #, . and .. segments, up to 256") Required, Basic 0,
        "Requests this section applies to: a prefix, or an exact path after \"= \"", like "/admin/";
    "login_failed" int(400, 499) Unset, Advanced 0,
        "Answer code of the program that means a wrong password on this path. Each one is a signal login-failed against the address";
}
["server", "location"] {
    "proxy_pass" text(Program, "no such program with a port") Unset, Basic 0, "Program that answers the requests", like "app";
    "root" text(Path, "a directory inside /app (\"/app/public\"), not /app itself, up to 256") Unset, Basic 0,
        "Serve files of the release from this directory", like "/app/public";
    "alias" text(Path, "a directory inside /app ending with /") Unset, Advanced 0,
        "Like root, but the path of the location is cut off. Only in a location", like "/app/public/";
    "index" list(Text, 1, 8, "1..8 file names without / (\"index.html\")") Unset, Advanced 0,
        "Files that answer for a directory. Without the key: index.html", needs "root | alias", like "index.html";
    "try_files" text(Text, "\"$uri\", \"$uri.html\", \"$uri/\", then \"=404\", \"/file\" or \"@program\"") Unset, Advanced 0,
        "What to try for a request, in order. Without the key: \"$uri $uri/ =404\"", needs "root | alias", like "$uri $uri/ @app";
    "serve_files" list(Text, 1, 21, "endings from .php .php5 .phtml .phar .inc .py .rb .env .ini .conf .toml .yml .yaml .sql .sqlite .sqlite3 .log .pem .key .p12 .pfx") Unset, Expert 0,
        "Serve files with these endings too. Without the key they are never sent: source code, settings, databases, keys", needs "root | alias", like ".sql";
    "return" text(Text, "\"CODE\" (2xx, 4xx, 5xx) or \"301|302|303|307|308 URL\" with $scheme, $host, $request_uri") Unset, Advanced 0,
        "Answer with a code or a redirect", like "301 https://example.com$request_uri";
    "expires" text(Duration, "\"epoch\", \"max\" or 1s..365d (\"10m\", \"1h\", \"30d\")") Unset, Advanced 0,
        "How long browsers keep the files", needs "root | alias", like "30d";
    "allow" list(NETWORKS, 1, 64, "1..64 networks \"a.b.c.d/n\" or \"2001:db8::/n\"") Unset, Advanced 0,
        "Only these networks get an answer. Without the key: all", like "203.0.113.0/24";
    "deny" list(NETWORKS, 1, 64, "1..64 networks \"a.b.c.d/n\" or \"2001:db8::/n\"") Unset, Advanced 0,
        "These networks are refused; checked before allow", like "198.51.100.0/24";
    "limit_req" text(Text, "\"rate=Nr/s|Nr/m [burst=N] [nodelay]\"") Unset, Advanced 0,
        "Request rate from one address", like "rate=20r/s burst=40 nodelay";
    "limit_conn" int(1, 64) Unset, Advanced 0, "Connections from one address";
    "client_max_body_size" text(Size, "\"0\" (no limit), \"N\", \"Nk\", \"Nm\" or \"Ng\" up to 1024g") Unset, Advanced 0,
        "Largest request body", like "10m";
    "request_buffer" text(Size, "\"16k\" to \"16m\"") Unset, Advanced 0,
        "Receive a request body up to this size before the program gets the request: a slow visitor does not hold a worker of PHP. A body up to 64k is always received whole", like "2m";
    "proxy_read_timeout" text(Duration, "100ms..600s (\"500ms\", \"30s\", \"2m\")") Unset, Advanced 0,
        "Time the program has to answer, then 504", like "30s";
    "proxy_cache" bool() Unset, Advanced 0, "Cache responses of the program when their headers allow it. Without the key: yes";
    "stale_on_error" text(Duration, "1s..168h (\"10m\", \"24h\")") Unset, Advanced 0,
        "Keep a copy of public pages and show it for this time while the program fails. Only for visitors without cookies", like "24h";
    "security_headers" bool() Unset, Basic 0, "Add HSTS, nosniff and Referrer-Policy if the program did not set them. Without the key: no";
    "csrf_protection" bool() Unset, Basic 0,
        "Refuse requests that change something, and WebSockets, when a page of another site sends them. Without the key: no";
    "session_cookies" list(Text, 1, 8, "1..8 cookie names without __Host- and __Secure-") Unset, Advanced 0,
        "Login cookies of the program. The browser keeps them as __Host-NAME, only for this site and over HTTPS, and scripts do not see them", like "sessionid";
    "auth_request" text(Text, "\"PROGRAM/PATH\" or \"off\"") Unset, Advanced 0,
        "Ask this program about every request before the site answers. 2xx lets it through, a redirect, 401 and 403 go to the visitor, a failure closes access", like "auth/api/verify";
    "auth_headers" list(Text, 1, 8, "1..8 header names (not Cookie, Host and other names of the gateway)") Unset, Advanced 0,
        "Headers with the name of the visitor: the gateway takes them from the answer to auth_request and drops them from the visitor", like "Remote-User";
    "error_page" list(Text, 1, 8, "1..8 \"CODES /app/FILE.html\", codes: 429, 502, 503, 504, quarantine, each once") Unset, Advanced 0,
        "Page of the release that a browser gets instead of a short answer of the gateway. Errors that the program answers itself stay", like "502 503 504 quarantine /app/public/down.html";
    "add_header" list(Header, 1, 16, "1..16 \"Name: value\" (not Connection, Content-Length, Transfer-Encoding, Host, Location or other hop-by-hop)") Unset, Advanced 0,
        "Headers added to every response. Headers with one value, such as Permissions-Policy or X-Frame-Options, replace the ones of the program", like "X-Frame-Options: DENY";
}
["network"] {
    "mac" text(Mac, "\"86:00:00:12:34:56\", not a group address") Unset, Advanced 0,
        "Network card of the private network. Without the key: the second one", like "86:00:00:12:34:56";
    "mtu" int(1280, 9216) Unset, Expert 0, "Largest packet of the network";
    "ipv4_address" text(IpPrefix, "\"10.0.0.2/n\" (n 8..32)") Unset, Basic 0, "IPv4 address of the machine in the private network", like "10.0.0.2/32";
    "ipv4_gateway" text(Ip, "\"a.b.c.d\"") Unset, Advanced 0, "IPv4 gateway of the private network", like "10.0.0.1";
    "ipv6_address" text(IpPrefix, "\"fd00::2/n\" (n 16..128), not link-local") Unset, Advanced 0, "IPv6 address of the machine in the private network", like "fd00::2/64";
    "ipv6_gateway" text(Ip, "\"fe80::1\" or \"fd00::1\"") Unset, Advanced 0, "IPv6 gateway of the private network", like "fd00::1";
    "routes" list(NETWORKS, 1, 4, "1..4 networks \"10.0.0.0/16\" (from /8) or \"fd00::/48\" (from /7), not loopback, link-local or multicast") Unset, Advanced 0,
        "Networks reached through the gateway of the private network", needs "ipv4_gateway | ipv6_gateway", like "10.0.0.0/16";
}
}

/// Виды секций: вид и что в ней.
pub static SECTIONS: &[(&str, &str)] = &[
    ("", "The whole machine; these keys go before the first section"),
    ("program", "A program that runs all the time"),
    ("job", "A task: before a program starts, on a schedule or by a console command"),
    ("server", "A site: domain names and what answers them, as in nginx"),
    ("location", "Rules for a part of a site, by path; what is not set here comes from the server section"),
    ("network", "A private network on a second network card"),
    ("signal", "When to act against an address: bad-request, login-failed, breach"),
];

const fn same(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Строка ключа `key` секции вида `section`.
pub const fn find(section: &str, key: &str) -> Option<&'static Field> {
    let mut i = 0;
    while i < FIELDS.len() {
        let field = &FIELDS[i];
        if same(field.key, key) {
            let mut s = 0;
            while s < field.sections.len() {
                if same(field.sections[s], section) {
                    return Some(field);
                }
                s += 1;
            }
        }
        i += 1;
    }
    None
}

/// Границы целого ключа — для констант: ошибка в имени не соберётся.
pub(crate) const fn range(section: &str, key: &'static str) -> (&'static str, u32, u32) {
    match find(section, key) {
        Some(Field { kind: Kind::Int { min, max }, .. }) => (key, *min, *max),
        _ => panic!("not an integer key"),
    }
}

/// Значение целого ключа без него — для констант.
pub(crate) const fn default(section: &str, key: &str) -> u32 {
    match find(section, key) {
        Some(Field { default: Without::Int(n), .. }) => *n,
        _ => panic!("no default"),
    }
}

/// Наибольшее число элементов списка — для констант.
pub(crate) const fn most(section: &str, key: &str) -> usize {
    match find(section, key) {
        Some(Field { kind: Kind::List { max, .. }, .. }) => *max,
        _ => panic!("not a list key"),
    }
}
