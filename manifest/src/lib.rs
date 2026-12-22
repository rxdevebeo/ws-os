//! Манифест образа WS-OS (этап 7):
//! какие программы запускает ядро, с каким профилем системных вызовов,
//! какие порты они слушают, куда им можно подключаться и сколько ресурсов
//! брать. Манифест собирается вместе с образом (раздел `manifest`
//! ramdisk-контейнера) и исполняется ядром; программа не может его поменять.
//!
//! ```toml
//! tls_port = 443                    # порт терминатора TLS (по умолчанию 443)
//! cache_mib = 16                    # кэш ответов входной точки (этап 9);
//!                                   # 0 — выключен, по умолчанию — ядра
//! gateway_rate_per_ip = 200         # лимиты входной точки (этап 4), все —
//! gateway_burst_per_ip = 400        # по желанию, без них — значения ядра;
//! gateway_conns_per_ip = 48         # rate/burst, предел и ожидание в
//! gateway_limit_max = 32            # очереди — исходные значения, к которым
//! gateway_queue_wait_ms = 2000      # возвращается управляющий процесс
//! gateway_keepalive_s = 75          # простой keep-alive клиента между запросами
//! gateway_deadline_ms = 10000       # срок ответа программы: X-WSOS-Deadline,
//!                                   # затем 504 и обрыв; по умолчанию 30000,
//!                                   # 0 — без срока
//! ssh_port = 22                     # порт консоли SSH; меняется только выпуском с
//!                                   # перезагрузкой, новый порт проверяется входом
//! ssh_allow = ["203.0.113.0/24"]    # белые списки портов ядра (этап 5):
//! http_allow = ["10.0.0.0/8"]       # SSH и сервер ядра (8080)
//! ssh_keys = ["metadata", "disk"]   # ключи входа SSH при первой загрузке, если
//!                                   # их нет в образе: от облака, с диска
//! trusted_proxies = ["10.0.0.0/16"] # балансировщик: PROXY и X-Forwarded-For
//!                                   # с этих адресов, лимиты — по клиенту
//! audit = true                      # защищённый журнал (нужен secrets audit/key)
//! trace_sample = 1                  # трассировка шлюза, выборка в промилле (0..1000)
//! ntp = ["ntp1.example.com", "192.0.2.1:123"]  # серверы времени (до 4); без
//!                                   # ключа — от DHCP, облака или pool.ntp.org,
//!                                   # [] — не сверяться
//! log_mib = 4                       # лог на томе, МиБ (0..64, 0 — не хранить);
//!                                   # не больше 1/32 тома
//! volume = true                     # том данных в /data (этап 10): первый диск
//!                                   # с томом WS-OS или первый пустой
//! rules_reset = "2026-12-01"        # новая метка сбрасывает изменения с консоли
//! wsos = "1.4"                      # не ниже этой версии ОС: только выше той,
//!                                   # которую требуют сами ключи (`needs`)
//! release_target = ["production"]  # для каких серверов выпуск
//! release_epoch = 3                 # эпоха выпусков: после подтверждения выпуски
//!                                   # с меньшей не запускаются (исправление уязвимости)
//! data_format = 2                   # формат данных на томе: манифест с меньшим
//!                                   # не запустится после большего (О9)
//! ipv4_address = "203.0.113.10/32"  # свой адрес: запасной без ответа DHCP,
//! ipv4_gateway = "172.31.1.1"       # а с dhcp = false — единственный
//! ipv4_extra = ["198.51.100.7"]     # ещё адреса на том же интерфейсе (Floating
//!                                   # IP, failover IP): отвечают все
//! ipv6_address = "2001:db8::1/64"   # свой адрес IPv6; без него — SLAAC
//! ipv6_gateway = "fe80::1"
//! ipv6_extra = ["2001:db8::2/64"]
//! slaac = false                     # адрес из объявлений маршрутизатора или от
//!                                   # сервера DHCPv6, если так велят они: по
//!                                   # умолчанию да, если нет ipv6_address; без
//!                                   # того и другого IPv6 выключен
//! slaac_router = "fe80::1"          # объявления только от этого маршрутизатора;
//!                                   # без ключа — от первого услышанного, пока
//!                                   # действует его маршрут
//! dns = ["185.12.64.1", "2a01:4ff:ff00::add:1"]
//! dhcp = true
//!
//! [network.private]                 # частная сеть вторым адаптером (links.rs);
//! mac = "86:00:00:12:34:56"         # правила к ней — с `@private`
//! ipv4_address = "10.0.0.2/32"
//! ipv4_gateway = "10.0.0.1"
//! routes = ["10.0.0.0/16"]
//!
//! [program.app]
//! command = ["/bin/bun", "/app/load.js"]
//! profile = "bun"                   # профиль вызовов (profile.rs)
//! port = 3000                       # внешний порт через входную точку ядра
//! instances = 2                     # экземпляры: порты 3000, 3001 на 127.0.0.1
//! listen = [ ]                      # порты только для этой машины
//! replace = "overlap"               # при подмене выпуска; "stop-first" — сначала
//!                                   # остановить прежний (база; так всегда с listen)
//! outbound = ["dns", "203.0.113.5:443", "127.0.0.1:6379",
//!             "10.1.0.0/16:5432", "api.example.com:443",
//!             "[2001:db8::5]:443", "[2001:db8::/32]:443"]
//! allow = ["0.0.0.0/0", "::/0"]     # белый список внешнего порта (этап 5): в
//!                                   # непустом списке без сетей IPv6 клиентов
//!                                   # IPv6 нет
//! env = ["NODE_ENV=production"]
//! timezone = "Europe/Moscow"        # пояс процесса: переменная TZ, файл
//!                                   # /usr/share/zoneinfo/Europe/Moscow в rootfs
//!                                   # (ядро проверяет при старте); без ключа — UTC
//! secrets = ["db_password"]        # секреты: /run/secrets/db_password (vault.rs)
//! secret_env = ["DB_PASSWORD=db_password"]  # и переменная окружения
//! memory_mib = 1024                 # страницы памяти процесса
//! kernel_heap_kib = 8192            # куча ядра на процесс (буферы сокетов и пр.);
//!                                   # по умолчанию 8192 (с port или tls на
//!                                   # малой машине меньше), а программе без
//!                                   # port, tls и listen и заданию — 2048
//! threads = 64
//! fds = 1024
//! cpu_percent = 150                 # процессор на программу (100 — одно
//!                                   # ядро): все её экземпляры и потоки
//!                                   # вместе; сверх — ждёт следующего
//!                                   # периода; по умолчанию — все ядра без
//!                                   # запаса ядра ОС
//! outbound_kib_s = 1024             # отправка наружу (TCP после connect и
//!                                   # UDP), КиБ/с; сверх — ждёт
//! response_kib_s = 8192             # ответы клиентам, КиБ/с; сверх — ждёт
//! outbound_conns = 32               # исходящих соединений TCP сразу
//! outbound_conns_min = 120          # и новых в минуту; сверх — отказ connect
//! outbound_conns_to = ["127.0.0.1:6379=8"] # сразу по одному правилу outbound
//!                                   # (и внутри машины), на все экземпляры
//!                                   # (все четыре — на программу: экземпляры
//!                                   # вместе; по умолчанию — без предела)
//! tmp_mib = 64                      # свои файлы в /tmp (по умолчанию — половина
//!                                   # общего предела /tmp); чистятся при
//!                                   # перезапуске
//! config = ["/app/my.cnf"]          # файлы выпуска, которые владелец меняет с
//!                                   # консоли (config set) без выпуска; сама
//!                                   # программа их только читает (configs.rs)
//! config_check = ["/bin/mariadbd", "--defaults-file=/app/my.cnf", "--verbose", "--help"]
//!                                   # проверка нового файла: видит его на
//!                                   # обычном месте, код не 0 — отказ
//! config_check_error = "[ERROR]"    # и такой текст в её выводе — отказ
//! restart = true                    # у программы с портом или tls — всегда
//! stop_timeout_s = 10               # остановка: дождаться начатых запросов,
//!                                   # SIGTERM, через столько секунд — SIGKILL
//! after = ["db"]                    # старт после того, как все экземпляры db
//!                                   # слушают свои порты (и у job)
//! data = "db"                       # /data программы db вместо своего (и у job);
//!                                   # по умолчанию у каждой программы свой /data
//!                                   # (/data/.apps/ИМЯ на томе), у job с before —
//!                                   # /data той программы
//! data_read_only = true             # вместе с data: чужие /data, /files и /db —
//!                                   # только читать; блокировок файлов нет
//! code = ["/app/shop"]              # файлы и каталоги выпуска, которые видит
//!                                   # только эта программа (и у job; у job с
//!                                   # before по умолчанию — код той программы)
//! writable = ["/app/shop/cache"]    # каталог выпуска, куда можно писать: своя
//!                                   # копия, при каждом запуске — заново (и у job)
//! noexec = true                     # файлы из /data и /tmp не запускаются
//! files = true                      # /files: файлы на отдельном диске, не в
//!                                   # памяти; пишутся один раз (и у job)
//! files_mib = 102400                # объём и число имён в /files
//! files_count = 200000
//! db = true                         # /db: файлы баз на отдельном диске, с
//!                                   # записью по любому месту (и у job)
//! db_mib = 102400                   # объём в /db
//! machine_stats = true              # чтение /sys/wsos: счётчики всей машины,
//!                                   # журнал, решения по адресам (и у job)
//! health = "/healthz"               # опрос экземпляра раз в 10 с: 3 раза подряд
//!                                   # нет ответа за 2 с — мягкий перезапуск;
//!                                   # 5xx — не готов: без запросов, но работает
//! ready = "/ready"                  # готовность (можно проверять базу): не 2xx —
//!                                   # экземпляр без запросов, без перезапуска
//! seal_keep = ["ioctl"]             # вызовы, которые печать оставляет
//! seal = true                       # после начала слушания: профиль уже, файлы — только /data, /tmp
//!
//! [program.tls]
//! command = ["/bin/wsos-tls"]
//! profile = "tls"
//! tls = true                        # слушает tls_port снаружи, получает ключ TLS
//!
//! [program.control]
//! command = ["/bin/bun", "/app/control.js"]
//! profile = "bun"
//! control = "shadow"                # управляющий процесс (этап 8): пишет
//!                                   # прогнозы и предложения в /sys/wsos;
//!                                   # "active" — предложения применяются,
//!                                   # когда прогноз стабильно лучше базы
//!
//! [program.out]
//! command = ["/bin/wsos-out", "/app/out.toml"] # шлюз исходящего HTTP
//! profile = "bun"
//! notify = true                     # читает весь лог (/run/wsos/log)
//! secrets = ["alerts_url"]
//! outbound = ["dns", "hooks.example.com:443"]
//!
//! [signal.login-failed]            # пороги решений по адресам (signals.rs)
//! soft_at = 5                       # мягкое — на 5-м сигнале за окно
//! hard_at = 30                      # жёсткое — на 30-м (0 — нет)
//!
//! [job.migrate]
//! command = ["/bin/bun", "/app/migrate.js"]
//! profile = "bun"
//! before = "app"                    # до запуска app; неуспех — повтор с паузой
//! timeout_s = 600                   # срок задания: дольше — SIGKILL и неуспех
//! mode = "exclusive"                # миграция, на которой старый код ломается:
//!                                   # старые стоят, запросы ждут, при неудаче
//!                                   # том — к снимку
//!
//! [job.createsuperuser]
//! command = ["/bin/bun", "/app/admin.js"]
//! profile = "bun"
//! console = true                    # по команде консоли SSH: run createsuperuser
//!
//! [job.cleanup]
//! command = ["/bin/bun", "/app/cleanup.js"]
//! profile = "bun"
//! schedule = "0 3 * * *"            # cron из пяти полей, UTC (schedule.rs);
//!                                   # пропущенное не догоняется, запуски не
//!                                   # накладываются; можно и console = true
//! retries = 2                       # повторы после неуспеха (0..10): через
//!                                   # 10 с, паузы удваиваются
//! ```
//!
//! Домены (секции `server` и `location`, ключ `acme_directory`) — модуль
//! [`server`].
//!
//! Разбор — [`toml`], проверки — [`Manifest::parse`]; ошибка указывает
//! строку. Крейт собирается и для ядра, и на хосте (тесты, фаззер).

#![no_std]

extern crate alloc;

#[cfg(kani)]
mod proofs;

pub mod base;
pub mod bundle;
pub mod capture;
pub mod commands;
pub mod configs;
pub mod contracts;
pub mod dns;
pub mod envset;
pub mod files;
pub mod firstboot;
pub mod json;
pub mod hardware;
pub mod keys;
pub mod limits;
pub mod links;
pub mod live;
pub mod needs;
pub mod overlay;
pub mod php;
pub mod profile;
pub mod release;
pub mod rights;
pub mod schedule;
pub mod server;
pub mod signals;
pub mod speculation;
pub mod state;
pub mod tls;
pub mod toml;

#[cfg(feature = "check")]
pub mod check;

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv6Addr};
pub use profile::Profile;
use toml::{Entry, Value};

/// Ошибка манифеста: строка (с 1; 0 — весь файл) и описание.
pub type Error = toml::Error;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub tls_port: u16,
    /// Бюджет кэша ответов входной точки, МиБ; `None` — по умолчанию ядра.
    pub cache_mib: Option<u32>,
    pub gateway: GatewayLimits,
    /// Порт консоли SSH.
    pub ssh_port: u16,
    /// Белые списки портов ядра: SSH и сервер ядра (8080); пустой — все.
    pub ssh_allow: Vec<Cidr>,
    /// Откуда взять ключи входа SSH при первой загрузке, если их нет в образе
    /// ([`firstboot`]); пусто — ниоткуда.
    pub ssh_keys: Vec<firstboot::Source>,
    pub http_allow: Vec<Cidr>,
    /// Балансировщики и CDN перед машиной (RESILIENCE Т3): с этих адресов
    /// входная точка принимает PROXY v1/v2 и `X-Forwarded-For`, лимиты и
    /// баны считают адрес клиента, а сам балансировщик не банится.
    pub trusted_proxies: Vec<Cidr>,
    /// Защищённый журнал (этап 5, kernel/src/audit.rs); нужен ключ в секретах.
    pub audit: bool,
    /// Включить идентификаторы на шлюзе и отбирать столько обычных запросов на тысячу.
    pub trace_sample: Option<u16>,
    /// Серверы времени (`ntp`, kernel/src/clock.rs): пусто — время только по
    /// RTC, `None` — серверы по умолчанию.
    pub ntp: Option<Vec<NtpServer>>,
    /// Размер лога на томе, МиБ (kernel/src/logfile.rs).
    pub log_mib: Option<u32>,
    /// Том данных в `/data` (этап 10, kernel/src/volume.rs).
    pub volume: bool,
    /// `tpm = "required"`: программы — только с ключом хранилища,
    /// запечатанным в TPM (kernel/src/vaultkey.rs).
    pub tpm_required: bool,
    /// Метка сброса правил, ключей SSH, порогов, пакета TLS, ключа журнала и секретов во время работы ([`overlay`], [`keys`], [`signals`], [`tls`]): если она не та, с
    /// которой сохранены изменения на томе, ядро их отбрасывает. Сброс без
    /// консоли (консоль скомпрометирована) — новый образ с новой меткой.
    pub rules_reset: Option<String>,
    /// Сеть: статический адрес и DHCP (`ipv4_address`, `ipv4_gateway`,
    /// `dns`, `dhcp`).
    pub network: Network,
    /// Частные сети `[network.ИМЯ]` ([`links`]).
    pub links: Vec<links::Link>,
    /// Пороги решений по адресам (`[signal.ИМЯ]`, [`signals`]).
    pub signals: signals::Policies,
    pub programs: Vec<Program>,
    pub jobs: Vec<Job>,
    /// Домены (`[server.ИМЯ]`, `[location.ИМЯ]`, [`server`]); пусто —
    /// прежний режим: внешний порт программы.
    pub servers: Vec<server::Server>,
    /// Каталог ACME (`acme_directory`); `None` — Let's Encrypt.
    pub acme_directory: Option<String>,
    /// Формат данных на томе (`data_format`, О9): ядро помнит
    /// наибольший запущенный и не запускает программы манифеста с меньшим —
    /// старый код на данных после несовместимой миграции. `None` — без
    /// проверки.
    pub data_format: Option<u32>,
    /// Эпоха выпусков (`release_epoch`): ядро помнит наибольшую из
    /// подтверждённых загрузок и не запускает программы манифеста с меньшей
    /// (`release set` такой выпуск не принимает). Поднимается после
    /// исправления уязвимости: прежние подписанные выпуски — и откат на них —
    /// больше не запускаются. `None` — без проверки.
    pub release_epoch: Option<u32>,
    /// Для каких серверов выпуск (`release_target`): имена серверов или групп.
    /// Свои имена сервер знает из секретов образа ([`target_refusal`]).
    pub release_target: Vec<String>,
    /// Наименьшая версия ОС по слову владельца (`wsos`, см. [`needs`]).
    pub wsos: Option<needs::Version>,
}

/// Имя сервера или группы.
fn is_target(name: &str) -> bool {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
    (1..=64).contains(&name.len()) && name.bytes().all(plain)
}

/// Чужой ли выпуск серверу с именами `own` (секрет образа `release/target`,
/// через пробел или с новой строки; `None` — имён нет). Подпись удостоверяет
/// содержимое, но не сервер: выпуск для теста с тем же ключом встал бы и на
/// рабочий.
pub fn target_refusal(own: Option<&str>, target: &[String]) -> Option<String> {
    let own: Vec<&str> = own.unwrap_or("").split_whitespace().collect();
    match (own.is_empty(), target.is_empty()) {
        (true, true) => None,
        (true, false) => Some(alloc::format!(
            "the release is for {}, and this server has no name (image secret release/target)",
            target.join(", ")
        )),
        (false, true) => Some(alloc::format!(
            "the release names no server (release_target in the manifest), and this one is {}",
            own.join(", ")
        )),
        (false, false) => (!target.iter().any(|t| own.contains(&t.as_str()))).then(|| {
            alloc::format!(
                "the release is for {}, and this server is {}",
                target.join(", "),
                own.join(", ")
            )
        }),
    }
}

/// Раздел памяти машины между процессами манифеста
/// ([`Manifest::memory_plan`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryPlan {
    /// Предел процесса без `memory_mib`, МиБ.
    pub default_mib: u32,
    /// Сколько памяти есть для всех процессов, МиБ.
    pub pool_mib: u64,
    /// Пределы процессов по возрастанию, МиБ: задания — один процесс.
    limits: Vec<u64>,
}

/// Наименьший предел процесса без `memory_mib`, МиБ: меньше не хватит на
/// запуск ни одного рантайма.
pub const MIN_DEFAULT_MEMORY_MIB: u32 = 64;

impl MemoryPlan {
    /// Сколько могут занять все процессы вместе, МиБ.
    pub fn claims_mib(&self) -> u64 {
        self.limits.iter().sum()
    }

    /// Сколько процесс получает наверняка, МиБ (не больше своего предела):
    /// наибольший уровень, при котором `min(предел, уровень)` всех процессов
    /// помещаются в память. Малый предел входит целиком, недостачу делят
    /// большие. `generations` — сколько поколений выпуска работают сразу
    /// (2 — пока идёт `release live`). `None` — помещаются все пределы или
    /// делить не с кем.
    pub fn fair_mib(&self, generations: u64) -> Option<u64> {
        let pool = self.pool_mib / generations.max(1);
        let n = self.limits.len() as u64;
        if self.claims_mib() <= pool || n * generations <= 1 {
            return None;
        }
        let (mut left, mut sharing) = (pool, n);
        for &limit in &self.limits {
            if limit > left / sharing {
                break;
            }
            left -= limit;
            sharing -= 1;
        }
        Some(left / sharing.max(1))
    }
}

/// Бюджеты процесса.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    /// Страницы памяти процесса, МиБ (0 — доля свободной памяти машины:
    /// [`Manifest::memory_plan`]).
    pub memory_mib: u32,
    /// Куча ядра на процесс, КиБ. Без ключа — [`Budget::DEFAULT`], а
    /// программе, которая никого не слушает, и заданию —
    /// [`BACKGROUND_HEAP_KIB`].
    pub kernel_heap_kib: u32,
    /// Ключа не было, а программа отвечает входной точке: на малой машине её
    /// предел меньше ([`Manifest::served_heap_kib`]).
    pub kernel_heap_shared: bool,
    pub threads: u32,
    pub fds: u32,
    /// Процессор на программу (или задание), % одного ядра: один счёт на
    /// все экземпляры, потоки и поколения (как `cpu.max` cgroup v2). 0 —
    /// по умолчанию ядра: все ядра без запаса для ядра ОС и системных
    /// программ.
    pub cpu_percent: u32,
    /// Файлы, созданные процессом под `/tmp`, МиБ (FAILURES П10): у каждого
    /// процесса (экземпляра) свой счёт. 0 — половина общего предела `/tmp`.
    pub tmp_mib: u32,
    /// Файлы области `/data` ([`Process::area`]), МиБ: один счёт на все
    /// процессы области, поэтому и предел у них общий — наибольший из
    /// заданных (заполняет [`Manifest::parse`]). 0 — по умолчанию ядра:
    /// без предела, если область одна, иначе доля, при которой соседям
    /// остаётся место.
    pub data_mib: u32,
    /// Имён (файлов, каталогов, ссылок) в области `/data`; счёт и умолчание
    /// — как у `data_mib`.
    pub data_files: u32,
    /// Файлы области в `/files` ([`Process::files`]), МиБ; предел общий, как
    /// у `data_mib`. 0 — поровну между областями с `/files`.
    pub files_mib: u32,
    /// Имён области в `/files`. 0 — поровну от того, что вмещает каталог.
    pub files_count: u32,
    /// Файлы области в `/db` ([`Process::db`]), МиБ. 0 — поровну между
    /// областями с `/db`.
    pub db_mib: u32,
    /// Отправка программы наружу (TCP после `connect` и UDP), КиБ/с: один
    /// счёт на программу, как `cpu_percent`. 0 — без предела.
    pub outbound_kib_s: u32,
    /// Ответы программы клиентам, КиБ/с; счёт — как у `outbound_kib_s`.
    pub response_kib_s: u32,
    /// Исходящих соединений TCP сразу, на программу. 0 — без предела.
    pub outbound_conns: u32,
    /// Новых исходящих соединений TCP в минуту, на программу. 0 — без
    /// предела.
    pub outbound_conns_min: u32,
}

/// Куча ядра фоновой программы (без `port`, `tls` и `listen`) и задания, КиБ:
/// потоки рантайма и около полутора десятков соединений к базе или брокеру.
/// Они делят половину кучи программ, и с общим умолчанием одна забирала бы
/// у остальных фоновых всё.
pub const BACKGROUND_HEAP_KIB: u32 = 2048;

/// Меньше этого умолчание программы с портом не бывает, КиБ: около восьми
/// соединений с входной точкой и потоки рантайма.
pub const MIN_SERVED_HEAP_KIB: u32 = 1024;

/// Наибольший `cpu_percent`: 16 ядер.
pub const MAX_CPU_PERCENT: u32 = 1600;

impl Manifest {
    /// Пределы памяти процессов при `pool_mib` МиБ, свободных для них: что
    /// не отдано ключами `memory_mib`, делят поровну процессы без ключа,
    /// считая экземпляры. Задания идут по очереди, поэтому в расчёте они
    /// вместе — один процесс, самый большой.
    pub fn memory_plan(&self, pool_mib: u64) -> MemoryPlan {
        let mut keys: Vec<u32> = Vec::new();
        for p in &self.programs {
            keys.extend((0..p.instances).map(|_| p.process.budget.memory_mib));
        }
        let jobs = || self.jobs.iter().map(|j| j.process.budget.memory_mib);
        if let Some(largest) = jobs().max() {
            keys.push(if jobs().any(|mib| mib == 0) {
                0
            } else {
                largest
            });
        }
        let claims: u64 = keys.iter().map(|&mib| u64::from(mib)).sum();
        let unlimited = keys.iter().filter(|&&mib| mib == 0).count() as u64;
        let share = pool_mib.saturating_sub(claims) / unlimited.max(1);
        let default_mib = u32::try_from(share)
            .unwrap_or(u32::MAX)
            .max(MIN_DEFAULT_MEMORY_MIB);
        let mut limits: Vec<u64> = keys
            .iter()
            .map(|&mib| u64::from(if mib == 0 { default_mib } else { mib }))
            .collect();
        limits.sort_unstable();
        MemoryPlan {
            default_mib,
            pool_mib,
            limits,
        }
    }
}

impl Manifest {
    /// Куча ядра экземпляра с портом (или терминатора) без `kernel_heap_kib`,
    /// КиБ: они делят поровну то, что от кучи программ `heap_kib` остаётся
    /// после остальных. Программам без порта больше половины не достаётся.
    pub fn served_heap_kib(&self, heap_kib: u64) -> u32 {
        let (mut fixed, mut background, mut sharing) = (0, 0, 0);
        for p in &self.programs {
            let n = u64::from(p.instances);
            let heap = n * u64::from(p.process.budget.kernel_heap_kib);
            if p.process.budget.kernel_heap_shared {
                sharing += n;
            } else if p.port.is_some() || p.tls {
                fixed += heap;
            } else {
                background += heap;
            }
        }
        let jobs = self.jobs.iter();
        background += jobs
            .map(|j| u64::from(j.process.budget.kernel_heap_kib))
            .sum::<u64>();
        let left = heap_kib.saturating_sub(fixed + background.min(heap_kib / 2));
        u32::try_from(left / sharing.max(1))
            .unwrap_or(u32::MAX)
            .clamp(MIN_SERVED_HEAP_KIB, Budget::DEFAULT.kernel_heap_kib)
    }
}

impl Budget {
    /// Умолчание кучи ядра, если ключа не было.
    fn settle_heap(&mut self, background: bool, served: bool) {
        if self.kernel_heap_kib == 0 {
            self.kernel_heap_shared = served;
            self.kernel_heap_kib = if background {
                BACKGROUND_HEAP_KIB
            } else {
                Self::DEFAULT.kernel_heap_kib
            };
        }
    }

    pub const DEFAULT: Self = Self {
        memory_mib: 0,
        kernel_heap_kib: 8192,
        kernel_heap_shared: false,
        threads: 256,
        fds: 1024,
        cpu_percent: 0,
        tmp_mib: 0,
        data_mib: 0,
        data_files: 0,
        files_mib: 0,
        files_count: 0,
        db_mib: 0,
        outbound_kib_s: 0,
        response_kib_s: 0,
        outbound_conns: 0,
        outbound_conns_min: 0,
    };
}

/// Сеть: `a.b.c.d/n` или `2001:db8::/n` (адрес без префикса — он один:
/// `/32`, `/128`). Биты адреса за префиксом должны быть нулями: `10.0.0.1/8`
/// — скорее опечатка, чем сеть. `0.0.0.0/0` — все адреса IPv4, но не IPv6.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

/// Длина префикса: без знака и ведущих нулей, не больше `max`.
fn prefix(p: &str, max: u8) -> Option<u8> {
    if p.is_empty()
        || p.len() > 3
        || !p.bytes().all(|c| c.is_ascii_digit())
        || (p.len() > 1 && p.starts_with('0'))
    {
        return None;
    }
    p.parse::<u8>().ok().filter(|&n| n <= max)
}

/// Адрес как число и длина адреса семейства в битах.
fn bits(ip: IpAddr) -> (u128, u8) {
    match ip {
        IpAddr::V4(a) => (u128::from(a.to_bits()), 32),
        IpAddr::V6(a) => (a.to_bits(), 128),
    }
}

impl Cidr {
    pub fn parse(s: &str) -> Option<Self> {
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr = parse_ip(a)?;
        let (value, width) = bits(addr);
        let net = Cidr {
            addr,
            prefix: p.map_or(Some(width), |p| prefix(p, width))?,
        };
        (value & net.host_mask() == 0).then_some(net)
    }

    /// Сеть `/prefix`, в которой лежит `addr`.
    pub fn around(addr: IpAddr, prefix: u8) -> Self {
        let net = Cidr { addr, prefix };
        let addr = match addr {
            IpAddr::V4(a) => IpAddr::V4((a.to_bits() & !(net.host_mask() as u32)).into()),
            IpAddr::V6(a) => IpAddr::V6((a.to_bits() & !net.host_mask()).into()),
        };
        Cidr { addr, prefix }
    }

    pub fn overlaps(&self, other: &Cidr) -> bool {
        if self.prefix <= other.prefix {
            self.contains(other.addr)
        } else {
            other.contains(self.addr)
        }
    }

    /// Биты адреса за префиксом.
    fn host_mask(&self) -> u128 {
        let host = u32::from(bits(self.addr).1.saturating_sub(self.prefix));
        u128::MAX.checked_shr(128 - host).unwrap_or(0)
    }

    /// Адрес IPv4 в записи IPv6 (`::ffff:a.b.c.d`) — адрес IPv4.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ((a, wa), (b, wb)) = (bits(self.addr), bits(ip.to_canonical()));
        wa == wb && (a ^ b) & !self.host_mask() == 0
    }

    /// Один адрес, а не сеть.
    pub fn is_host(&self) -> bool {
        self.prefix == bits(self.addr).1
    }
}

/// Для сетей IPv4 — тот же текст, что давал `derive` при `addr: [u8; 4]`:
/// от него зависит `overlay::Lists::fingerprint`, а с ним — применимость
/// изменений, уже сохранённых на томах.
impl core::fmt::Debug for Cidr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut s = f.debug_struct("Cidr");
        match self.addr {
            IpAddr::V4(a) => s.field("addr", &a.octets()),
            IpAddr::V6(a) => s.field("addr", &a),
        };
        s.field("prefix", &self.prefix).finish()
    }
}

impl core::fmt::Display for Cidr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// Правило исходящих соединений (TCP `connect`, UDP `sendto`/`connect`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rule {
    /// DNS-серверы из аренды DHCP (или статические), порт 53 — UDP и только
    /// вопросы об именах из правил [`Rule::Name`] этого же списка
    /// ([`Rule::may_ask`]): в имени можно вынести данные.
    Dns,
    /// `dns:*` — те же серверы с любым содержимым, UDP и TCP.
    DnsAny,
    /// Сеть (`None` — любой адрес) и порт (`None` — любой). `*:*` не допускается.
    Addr {
        net: Option<Cidr>,
        port: Option<u16>,
    },
    /// Имя: адреса, которые оно недавно давало в ответах DNS программам
    /// машины (ядро их запоминает, kernel/src/net/names.rs). Строчными, без
    /// точки в конце.
    Name { host: String, port: Option<u16> },
    /// `ПРАВИЛО@СЕТЬ`: то же по адресам частной сети `[network.СЕТЬ]`
    /// (`10.0.0.5:5432@private`). Остальные правила — только об основной.
    On { network: String, rule: Box<Rule> },
}

/// Область адреса, куда не ведут широкие правила `outbound` и имена из DNS
/// (разбор атак 2026-12-15, п. 1): петля, link-local (там метаданные облака
/// `169.254.169.254`), «этот узел» (`0.0.0.0/8`, `::`), групповые и
/// широковещательный. `None` — обычный адрес. IPv4 в IPv6 (`::ffff:a.b.c.d`)
/// — как IPv4.
pub fn scope(ip: IpAddr) -> Option<Cidr> {
    let ip = ip.to_canonical();
    SCOPES.into_iter().find(|n| n.contains(ip))
}

const fn net4(a: [u8; 4], prefix: u8) -> Cidr {
    Cidr {
        addr: IpAddr::V4(core::net::Ipv4Addr::new(a[0], a[1], a[2], a[3])),
        prefix,
    }
}

const fn net6(a: u128, prefix: u8) -> Cidr {
    Cidr {
        addr: IpAddr::V6(Ipv6Addr::from_bits(a)),
        prefix,
    }
}

/// Области [`scope`].
const SCOPES: [Cidr; 11] = [
    net4([127, 0, 0, 0], 8),
    net4([169, 254, 0, 0], 16),
    net4([0, 0, 0, 0], 8),
    net4([224, 0, 0, 0], 4),
    net4([255, 255, 255, 255], 32),
    // Метаданные облака вне link-local: Alibaba Cloud (`100.100.100.200`)
    // и AWS по IPv6 (`fd00:ec2::254`, аудит 2026-12-16, H9).
    net4([100, 100, 100, 200], 32),
    net6(0xfd00_0ec2 << 96 | 0x254, 128),
    net6(1, 128),
    net6(0, 128),
    net6(0xfe80 << 112, 10),
    net6(0xff00 << 112, 8),
];

/// Имя хоста: метки из букв, цифр и `-`, не числовое (адрес — не имя).
pub(crate) fn hostname(s: &str) -> bool {
    s.len() <= 253
        && s.contains('.')
        && s.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
        && !s
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
}

impl Rule {
    /// Правило без имени сети.
    pub fn base(&self) -> &Rule {
        match self {
            Rule::On { rule, .. } => rule,
            r => r,
        }
    }

    /// Частная сеть, о которой правило; `None` — основная.
    pub fn network(&self) -> Option<&str> {
        match self {
            Rule::On { network, .. } => Some(network),
            _ => None,
        }
    }

    /// [`Self::allows`] для адреса частной сети `network` (`None` — основной):
    /// правило действует только в своей сети. DNS-серверы машины — в любой.
    pub fn allows_on(
        &self,
        network: Option<&str>,
        ip: IpAddr,
        port: u16,
        dns: &[IpAddr],
        resolves: &dyn Fn(&str, IpAddr) -> bool,
    ) -> bool {
        (matches!(self, Rule::Dns | Rule::DnsAny) || self.network() == network)
            && self.allows(ip, port, dns, resolves)
    }

    /// Можно ли по правилам `rules` спросить DNS об имени `name` (без точки
    /// в конце), если к серверу пускает только `dns`.
    pub fn may_ask(rules: &[Self], name: &str) -> bool {
        rules.iter().any(|r| match r.base() {
            Rule::Name { host, .. } => host.eq_ignore_ascii_case(name),
            Rule::DnsAny => true,
            Rule::Dns | Rule::Addr { .. } | Rule::On { .. } => false,
        })
    }

    pub fn parse(s: &str) -> Option<Self> {
        if s == "dns" {
            return Some(Rule::Dns);
        }
        if s == "dns:*" {
            return Some(Rule::DnsAny);
        }
        if let Some((rule, network)) = s.rsplit_once('@') {
            let rule = Rule::parse(rule)
                .filter(|r| matches!(r, Rule::Addr { .. } | Rule::Name { .. }))?;
            return toml::is_name(network).then(|| Rule::On {
                network: network.to_string(),
                rule: Box::new(rule),
            });
        }
        let (host, port) = s.rsplit_once(':')?;
        let port = if port == "*" {
            None
        } else {
            Some(port.parse::<u16>().ok().filter(|&p| p != 0)?)
        };
        if host == "*" {
            return port.map(|p| Rule::Addr {
                net: None,
                port: Some(p),
            });
        }
        // IPv6 — только в скобках: иначе порт не отличить от конца адреса.
        let net = match host.strip_prefix('[') {
            Some(h) => Some(Cidr::parse(h.strip_suffix(']')?).filter(|n| n.addr.is_ipv6())?),
            None => Cidr::parse(host).filter(|n| n.addr.is_ipv4()),
        };
        if net.is_some() {
            return Some(Rule::Addr { net, port });
        }
        // Имя — только с портом: «любой порт имени» шире, чем нужно программе.
        (hostname(host) && port.is_some()).then(|| Rule::Name {
            host: host.to_string(),
            port,
        })
    }

    /// Разрешает ли правило соединение с `ip:port`; `dns` — список
    /// DNS-серверов машины, `resolves(имя, адрес)` — давало ли имя адрес.
    pub fn allows(
        &self,
        ip: IpAddr,
        port: u16,
        dns: &[IpAddr],
        resolves: &dyn Fn(&str, IpAddr) -> bool,
    ) -> bool {
        let ip = ip.to_canonical();
        match self {
            Rule::Dns | Rule::DnsAny => port == 53 && dns.contains(&ip),
            // Адрес петли или link-local — только по правилу, сеть которого
            // целиком внутри такой области (`127.0.0.1:5432`, `[::1]:*`):
            // `*:443` и `0.0.0.0/0` значат «интернет», а не соседей на
            // 127.0.0.1 и метаданные облака на 169.254.169.254.
            Rule::Addr { net, port: p } => {
                let fits = match (net, scope(ip)) {
                    (None, None) => true,
                    (None, Some(_)) => false,
                    (Some(n), None) => n.contains(ip),
                    (Some(n), Some(area)) => n.prefix >= area.prefix && n.contains(ip),
                };
                fits && p.is_none_or(|p| p == port)
            }
            Rule::Name { host, port: p } => p.is_none_or(|p| p == port) && resolves(host, ip),
            Rule::On { rule, .. } => rule.allows(ip, port, dns, resolves),
        }
    }
}

/// Как в манифесте: `Rule::parse(&r.to_string()) == Some(r)`. Сеть из
/// одного адреса пишется адресом.
impl core::fmt::Display for Rule {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let port = |p: &Option<u16>| p.map_or(String::from("*"), |p| p.to_string());
        match self {
            Rule::Dns => f.write_str("dns"),
            Rule::DnsAny => f.write_str("dns:*"),
            Rule::Addr { net: None, port: p } => write!(f, "*:{}", port(p)),
            Rule::Addr {
                net: Some(n),
                port: p,
            } => {
                let net = if n.is_host() {
                    n.addr.to_string()
                } else {
                    n.to_string()
                };
                match n.addr {
                    IpAddr::V4(_) => write!(f, "{net}:{}", port(p)),
                    IpAddr::V6(_) => write!(f, "[{net}]:{}", port(p)),
                }
            }
            Rule::Name { host, port: p } => write!(f, "{host}:{}", port(p)),
            Rule::On { network, rule } => write!(f, "{rule}@{network}"),
        }
    }
}

/// Адрес IPv4 `a.b.c.d` (без ведущих нулей).
pub fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    ipv4(s)
}

/// Адрес IPv6 в записи RFC 4291, без зоны (`%eth0`) и без скобок. Адрес
/// IPv4 в записи IPv6 (`::ffff:a.b.c.d`) не принимается: он пишется как IPv4.
pub fn parse_ipv6(s: &str) -> Option<Ipv6Addr> {
    s.parse::<Ipv6Addr>()
        .ok()
        .filter(|a| a.to_ipv4_mapped().is_none())
}

/// Адрес IPv4 или IPv6.
pub fn parse_ip(s: &str) -> Option<IpAddr> {
    ipv4(s)
        .map(IpAddr::from)
        .or_else(|| parse_ipv6(s).map(IpAddr::V6))
}

/// Сервер времени из ключа `ntp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtpServer {
    /// Имя или адрес.
    pub host: String,
    pub port: u16,
}

/// Серверов в `ntp` не больше.
pub const MAX_NTP: usize = 4;

impl NtpServer {
    /// `имя`, `адрес`, `имя:порт`, `a.b.c.d:порт`, `[IPv6]:порт`.
    fn parse(s: &str) -> Option<Self> {
        let known = |h: &str| parse_ip(h).is_some() || hostname(h);
        let (host, port) = if known(s) {
            (s, 123)
        } else {
            let (host, port) = s.rsplit_once(':')?;
            let bare = match host.strip_prefix('[') {
                Some(h) => h.strip_suffix(']').filter(|h| parse_ipv6(h).is_some())?,
                None if host.contains(':') => return None,
                None => host,
            };
            (bare, port.parse().ok().filter(|&p| p != 0)?)
        };
        known(host).then(|| Self {
            host: host.to_string(),
            port,
        })
    }
}

/// Список сетей ключа `key` (не больше [`MAX_NETS`]).
pub(crate) fn nets(
    keys: &mut Keys,
    key: &'static str,
    msg: &'static str,
) -> Result<Vec<Cidr>, Error> {
    let mut out = Vec::new();
    if let Some((list, line)) = keys.list(key)? {
        if list.is_empty() || list.len() > MAX_NETS {
            return Err(Error { line, msg });
        }
        for n in list {
            out.push(Cidr::parse(&n).ok_or(Error { line, msg })?);
        }
    }
    Ok(out)
}

/// Сеть машины. Без ключей — DHCP, а без ответа за 5 с — адрес NAT QEMU и
/// VirtualBox (`config.rs` ядра); IPv6 — по объявлениям маршрутизатора.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Network {
    /// Статический адрес и длина префикса (`ipv4_address = "a.b.c.d/n"`):
    /// при `dhcp = false` — единственный, иначе — запасной без ответа DHCP.
    pub address: Option<([u8; 4], u8)>,
    /// Шлюз (`ipv4_gateway`); может быть вне сети адреса (у Hetzner адрес
    /// /32 и шлюз 172.31.1.1).
    pub gateway: Option<[u8; 4]>,
    /// Дополнительные адреса IPv4 на том же интерфейсе (`ipv4_extra`:
    /// `"a.b.c.d[/n]"`, без префикса — `/32`; до [`MAX_EXTRA`]): Floating IP,
    /// failover IP. Не зависят от DHCP.
    pub extra: Vec<([u8; 4], u8)>,
    /// Статический адрес IPv6 (`ipv6_address = "2001:db8::1/64"`).
    pub address6: Option<(Ipv6Addr, u8)>,
    /// Шлюз IPv6 (`ipv6_gateway`), обычно link-local: `fe80::1`.
    pub gateway6: Option<Ipv6Addr>,
    /// Дополнительные адреса IPv6 (`ipv6_extra`, без префикса — `/128`).
    pub extra6: Vec<(Ipv6Addr, u8)>,
    /// Адрес и шлюз IPv6 по объявлениям маршрутизатора (`slaac`). По
    /// умолчанию да, если нет статического адреса IPv6; без адресов IPv6 и
    /// SLAAC протокол выключен, и кадры IPv6 отбрасываются. С флагом M в
    /// объявлении адрес берётся у сервера DHCPv6 (если нет `ipv6_address`).
    pub slaac: bool,
    /// Маршрутизатор, чьи объявления принимаются (`slaac_router`,
    /// link-local). Без него — первый услышанный, пока действует его
    /// маршрут: другой узел канала не подменит префикс и шлюз (разбор атак
    /// 2026-12-15, п. 3).
    pub slaac_router: Option<Ipv6Addr>,
    /// DNS-серверы при статическом адресе (`dns`, до 4).
    pub dns: Vec<IpAddr>,
    /// Спрашивать ли DHCP (`dhcp`, по умолчанию да).
    pub dhcp: bool,
}

/// Наибольшее число адресов в `ipv4_extra` и в `ipv6_extra`.
pub const MAX_EXTRA: usize = 4;

impl Network {
    /// Нужен ли протокол IPv6: есть адрес или его дадут объявления.
    pub fn ipv6(&self) -> bool {
        self.slaac || self.address6.is_some() || !self.extra6.is_empty()
    }

    /// Основная сеть из секрета развёртывания `net/ipv4` ([`links::machine`]),
    /// без частных: те же ключи сети, что в начале манифеста. Секрет задаёт
    /// адреса одной машины, не меняя образ и манифест: один образ — разным
    /// серверам без DHCP (`tools/vps-deploy.sh` заполняет его по адресу
    /// работающей системы).
    pub fn parse(text: &str) -> Result<Self, Error> {
        match links::machine(text)? {
            (Some(n), links) if links.is_empty() => Ok(n),
            _ => Err(Error {
                line: 0,
                msg: "net/ipv4: ipv4_address or ipv6_address is required, no sections",
            }),
        }
    }
}

fn network(keys: &mut Keys) -> Result<Network, Error> {
    let mut n = Network {
        dhcp: true,
        ..Network::default()
    };
    if let Some((v, line)) = keys.string("ipv4_address")? {
        let parsed = v
            .split_once('/')
            .and_then(|(a, p)| Some((ipv4(a)?, prefix(p, 32).filter(|&p| p != 0)?)));
        n.address = Some(parsed.ok_or(Error {
            line,
            msg: "ipv4_address: \"a.b.c.d/n\" (n 1..32)",
        })?);
    }
    if let Some((v, line)) = keys.string("ipv4_gateway")? {
        n.gateway = Some(ipv4(&v).ok_or(Error {
            line,
            msg: "ipv4_gateway: \"a.b.c.d\"",
        })?);
    }
    if let Some((list, line)) = keys.list("ipv4_extra")? {
        let msg =
            "ipv4_extra: 1..4 different host addresses \"a.b.c.d\" or \"a.b.c.d/n\" (n 1..32)";
        if list.is_empty() || list.len() > MAX_EXTRA {
            return Err(Error { line, msg });
        }
        for v in list {
            let (a, p) = v.split_once('/').unwrap_or((&v, "32"));
            let own = ipv4(a)
                .filter(|&a| host4(a))
                .zip(prefix(p, 32).filter(|&p| p != 0))
                .ok_or(Error { line, msg })?;
            if n.address.iter().chain(&n.extra).any(|(a, _)| *a == own.0) {
                return Err(Error { line, msg });
            }
            n.extra.push(own);
        }
    }
    if let Some((v, line)) = keys.string("ipv6_address")? {
        let parsed = v.split_once('/').and_then(|(a, p)| {
            Some((
                parse_ipv6(a).filter(host6)?,
                prefix(p, 128).filter(|&p| p != 0)?,
            ))
        });
        n.address6 = Some(parsed.ok_or(Error {
            line,
            msg: "ipv6_address: \"2001:db8::1/n\" (n 1..128), not link-local",
        })?);
    }
    if let Some((v, line)) = keys.string("ipv6_gateway")? {
        let gateway =
            parse_ipv6(&v).filter(|a| !a.is_unspecified() && !a.is_loopback() && !a.is_multicast());
        n.gateway6 = Some(gateway.ok_or(Error {
            line,
            msg: "ipv6_gateway: \"fe80::1\" or \"2001:db8::1\"",
        })?);
        if n.address6.is_none() {
            return Err(Error {
                line,
                msg: "ipv6_gateway needs ipv6_address",
            });
        }
    }
    if let Some((list, line)) = keys.list("ipv6_extra")? {
        let msg = "ipv6_extra: 1..4 different host addresses \"2001:db8::2\" or \"2001:db8::2/n\" (n 1..128)";
        if list.is_empty() || list.len() > MAX_EXTRA {
            return Err(Error { line, msg });
        }
        for v in list {
            let (a, p) = v.split_once('/').unwrap_or((&v, "128"));
            let own = parse_ipv6(a)
                .filter(host6)
                .zip(prefix(p, 128).filter(|&p| p != 0))
                .ok_or(Error { line, msg })?;
            if n.address6.iter().chain(&n.extra6).any(|(a, _)| *a == own.0) {
                return Err(Error { line, msg });
            }
            n.extra6.push(own);
        }
    }
    let slaac = keys.bool("slaac")?;
    n.slaac = slaac.unwrap_or(n.address6.is_none());
    if let Some((v, line)) = keys.string("slaac_router")? {
        let router = parse_ipv6(&v).filter(|a| a.is_unicast_link_local());
        n.slaac_router = Some(router.ok_or(Error {
            line,
            msg: "slaac_router: a link-local address \"fe80::1\"",
        })?);
        if !n.slaac {
            return Err(Error {
                line,
                msg: "slaac_router needs slaac",
            });
        }
    }
    if let Some((list, line)) = keys.list("dns")? {
        let msg = "dns: 1..4 addresses \"a.b.c.d\" or \"2001:db8::53\"";
        if list.is_empty() || list.len() > 4 {
            return Err(Error { line, msg });
        }
        for a in list {
            n.dns.push(parse_ip(&a).ok_or(Error { line, msg })?);
        }
    }
    if let Some(dhcp) = keys.bool("dhcp")? {
        n.dhcp = dhcp;
    }
    if n.address.is_none() && n.gateway.is_some() {
        return Err(Error {
            line: 0,
            msg: "ipv4_gateway needs ipv4_address",
        });
    }
    // Машина только с IPv6: свой адрес IPv6 или явное `slaac = true`.
    if n.address.is_none()
        && n.address6.is_none()
        && slaac != Some(true)
        && (!n.dns.is_empty() || !n.dhcp)
    {
        return Err(Error {
            line: 0,
            msg: "dns and dhcp = false need ipv4_address, ipv6_address or slaac = true",
        });
    }
    Ok(n)
}

/// Может ли адрес быть адресом узла: не сеть 0/8, не loopback, не групповой
/// и не зарезервированный.
fn host4(a: [u8; 4]) -> bool {
    a[0] != 0 && a[0] != 127 && a[0] < 224
}

/// То же для IPv6. Link-local ядро назначает само, в ключах он — опечатка.
fn host6(a: &Ipv6Addr) -> bool {
    !a.is_unspecified() && !a.is_loopback() && !a.is_multicast() && !a.is_unicast_link_local()
}

fn ipv4(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = s.split('.');
    for b in &mut out {
        let p = parts.next()?;
        if p.is_empty()
            || p.len() > 3
            || !p.bytes().all(|c| c.is_ascii_digit())
            || (p.len() > 1 && p.starts_with('0'))
        {
            return None;
        }
        *b = p.parse().ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// Общее у программы и задания.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Process {
    pub name: String,
    /// Путь (абсолютный, в rootfs образа) и аргументы.
    pub command: Vec<String>,
    pub profile: Profile,
    pub outbound: Vec<Rule>,
    /// Исходящих соединений TCP сразу по правилу из `outbound`, на все
    /// экземпляры (`outbound_conns_to`): место в общей базе.
    pub outbound_conns_to: Vec<(Rule, u32)>,
    pub env: Vec<String>,
    /// Имена секретов, которые процесс видит в `/run/secrets/ИМЯ`
    /// (хранилище ядра, `wsos-vault`).
    pub secrets: Vec<String>,
    /// Переменные окружения из секретов: (переменная, имя секрета).
    pub secret_env: Vec<(String, String)>,
    pub budget: Budget,
    /// Программы, которые должны слушать свои порты до старта этой
    /// (`after`): только порядок, не граф зависимостей —
    /// падение такой программы эту не останавливает.
    pub after: Vec<String>,
    /// Чей `/data` видит процесс (`data`): имя программы. Без ключа —
    /// свой у программы, у задания с `before` — той программы, у
    /// остальных заданий — свой.
    pub data: Option<String>,
    /// Чужую область (`data`) процесс только читает (`data_read_only`).
    pub data_read_only: bool,
    /// Область `/data` процесса с учётом умолчаний (заполняет
    /// [`Manifest::parse`]): на томе это `/data/.apps/ОБЛАСТЬ`, процесс видит
    /// её как `/data`.
    pub area: String,
    /// Код этой программы в выпуске (`code`): файлы и каталоги, которых
    /// другие программы не видят. У задания `before` без ключа — код той
    /// программы (заполняет [`Manifest::parse`]).
    pub code: Vec<String>,
    /// Чужой код: `code` других процессов, которого нет в своём (заполняет
    /// [`Manifest::parse`]). Правило видимости — [`wsos_tmpfs::hides`].
    pub foreign_code: Vec<String>,
    /// Каталоги выпуска, в которые процесс пишет (`writable`): своя копия на
    /// каждый запуск, остальное вне `/data` и `/tmp` — только чтение.
    pub writable: Vec<String>,
    /// Видит `/files` — файлы на отдельном диске (`files`).
    pub files: bool,
    /// Видит `/db` — файлы баз на отдельном диске (`db`).
    pub db: bool,
    /// Читает сведения о всей машине в `/sys/wsos` (`machine_stats`).
    pub machine_stats: bool,
    /// Файлы, в которые процесс может писать (`/data`, `/tmp`, `writable`), не
    /// отображаются с `PROT_EXEC` (`noexec`): закладка-библиотека не
    /// переживает выпуск.
    pub noexec: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    pub process: Process,
    /// Внешний порт через входную точку ядра. Экземпляр `i` слушает
    /// `127.0.0.1:(port + i)` (переменная `PORT`).
    pub port: Option<u16>,
    pub instances: u16,
    /// Порты, которые программа слушает только для этой машины.
    pub listen: Vec<u16>,
    /// Терминатор TLS: слушает `tls_port` снаружи, получает ключ TLS.
    pub tls: bool,
    /// Перезапуск после падения (код не 0). Явный перезапуск — `restart`
    /// с консоли, новый сертификат TLS — действует и при `false`. Программа
    /// с портом или терминатор TLS перезапускается всегда, при любом коде
    /// (FAILURES П3, П4): `false` у них — ошибка манифеста.
    pub restart: bool,
    /// Управляющий процесс (этап 8): может писать в `/sys/wsos`.
    pub control: Option<ControlMode>,
    /// Запечатывание после старта (как `pledge`/`unveil`): когда программа
    /// начала слушать свой порт, профиль сужается до [`Profile::sealed`]
    /// (вызов вне него завершает процесс), а файлы вне томов (`/data`) и
    /// `/tmp` — только для чтения. Обратно нельзя.
    pub seal: bool,
    /// Белый список внешнего порта (входной точки или TLS): с других
    /// адресов кадры до него не доходят. Пустой — все.
    pub allow: Vec<Cidr>,
    /// Клиент ACME (этап 14, `/bin/wsos-acme`): выпускает сертификаты
    /// серверам с `ssl_certificate = "acme"`. Его порт получает запросы
    /// `/.well-known/acme-challenge/` этих серверов по HTTP; читает и пишет
    /// `/run/wsos/acme`.
    pub acme: bool,
    /// Шлюз исходящего HTTP (`/bin/wsos-out`, kernel/src/notify.rs): читает
    /// весь лог ядра и программ из `/run/wsos/log` и шлёт его туда, куда
    /// разрешает его `outbound`.
    pub notify: bool,
    /// Срок мягкой остановки, с (`restart` с консоли, штатная перезагрузка,
    /// смена выпуска; FAILURES П14): экземпляр выводится из выбора входной
    /// точки, начатые запросы дорабатывают, затем `SIGTERM`; не вышел за
    /// срок (от начала остановки) — `SIGKILL`.
    pub stop_timeout_s: u32,
    /// Путь проверки живости (`health`): `GET` к каждому экземпляру по
    /// loopback раз в [`HEALTH_INTERVAL_S`]; [`HEALTH_FAILURES`] раз подряд
    /// нет ответа — мягкий перезапуск экземпляра, 5xx — он не готов.
    pub health: Option<String>,
    /// Путь проверки готовности (`ready`): не 2xx — экземпляр не получает
    /// запросов, пока не ответит снова; перезапуска нет.
    pub ready: Option<String>,
    /// Вызовы, которые запечатывание оставляет (`seal_keep`, FAILURES П7):
    /// расширение прав — только выпуском, строка в выводе выкатки.
    pub seal_keep: Vec<String>,
    /// `replace = "stop-first"`: два процесса разом не живут (база на своём
    /// каталоге, порты `listen`) — при подмене выпуска прежний сначала
    /// останавливается, а неизменённую программу подмена не трогает.
    pub stop_first: bool,
    /// Файлы выпуска, которые меняет консоль (`config`, [`configs`]).
    pub config: Vec<String>,
    /// Команда проверки нового файла (`config_check`); пусто — её нет.
    pub config_check: Vec<String>,
    /// Текст в выводе проверки, который тоже считается ошибкой.
    pub config_check_error: Option<String>,
}

/// Проверка живости: период, срок ответа и неудач подряд до перезапуска.
pub const HEALTH_INTERVAL_S: u32 = 10;
pub const HEALTH_TIMEOUT_MS: u32 = 2_000;
pub const HEALTH_FAILURES: u32 = 3;

/// Срок мягкой остановки по умолчанию и предел, с.
pub const STOP_TIMEOUT_S: u32 = 10;
pub const MAX_STOP_TIMEOUT_S: u32 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlMode {
    /// Прогнозы и предложения только записываются.
    Shadow,
    /// Предложения применяются, когда прогноз стабильно лучше базы.
    Active,
}

impl Program {
    /// Порт экземпляра `i` на 127.0.0.1.
    pub fn instance_port(&self, i: u16) -> Option<u16> {
        self.port.map(|p| p + i)
    }

    /// Может ли программа слушать `port`: внешний — один из портов
    /// экземпляров, свой — из `listen`, терминатор — `tls_port`.
    pub fn may_listen(&self, port: u16, tls_port: u16) -> bool {
        self.port
            .is_some_and(|p| (p..p + self.instances).contains(&port))
            || self.listen.contains(&port)
            || (self.tls && port == tls_port)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum When {
    /// До запуска программы с этим индексом в `programs`.
    Before(usize),
    /// По команде консоли SSH.
    Console,
    /// Только по расписанию ([`Job::schedule`]).
    Schedule,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub process: Process,
    pub when: When,
    /// Срок задания, с: дольше — процесс завершается (`SIGKILL`), задание
    /// считается неуспешным (FAILURES П2).
    pub timeout_s: u32,
    /// `mode = "exclusive"` (только с `before`): монопольная миграция
    /// — при выкатке на ходу старые экземпляры
    /// останавливаются до задания, запросы ждут во входной точке; при
    /// неудаче том возвращается к снимку перед миграцией. По умолчанию —
    /// совместимая (`mode = "compatible"`).
    pub exclusive: bool,
    /// Расписание; с `console = true` задание запускается и с консоли.
    pub schedule: Option<schedule::Schedule>,
    /// Повторов запуска по расписанию после неуспеха.
    pub retries: u32,
}

/// Наибольшее число повторов задания по расписанию.
pub const MAX_RETRIES: u32 = 10;

/// Срок задания по умолчанию и наибольший, с.
pub const JOB_TIMEOUT_S: u32 = 600;
pub const MAX_JOB_TIMEOUT_S: u32 = 86_400;

/// Лимиты входной точки (ключи `gateway_*` в начале манифеста); `None` —
/// значение ядра. Границы — [`GATEWAY_RANGES`]: те же, в которых их может
/// менять управляющий процесс (этап 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GatewayLimits {
    /// Запросов в секунду с адреса и всплеск.
    pub rate_per_ip: Option<u32>,
    pub burst_per_ip: Option<u32>,
    /// Соединений с адреса (вместе с обслуживаемыми).
    pub conns_per_ip: Option<u32>,
    /// Верхняя граница адаптивного предела одновременных запросов к программе.
    pub limit_max: Option<u32>,
    /// Ожидание в очереди контура, мс.
    pub queue_wait_ms: Option<u32>,
    /// Срок ответа программы, мс. Программа видит его в заголовке
    /// `X-WSOS-Deadline` (время Unix, мс, от разбора заголовка запроса).
    /// Входная точка держит его жёстко: нет заголовка ответа через срок и
    /// секунду запаса от того, как программа получила весь запрос, —
    /// `504`, соединение с программой сбрасывается, место освобождается.
    /// Такой `504` не считается сбоем экземпляра (не карантин и не
    /// перезапуск). Без ключа — 30000, 0 — без срока (и без заголовка).
    pub deadline_ms: Option<u32>,
    /// Простой keep-alive клиента между запросами, с (`gateway_keepalive_s`,
    /// RESILIENCE Т2): как `keepalive_timeout` у nginx, больше простоя
    /// балансировщика перед машиной. Без ключа — 75.
    pub keepalive_s: Option<u32>,
}

/// Наибольший простой keep-alive клиента, с.
pub const MAX_KEEPALIVE_S: u32 = 3600;

/// Ключ, наименьшее и наибольшее значение.
pub const GATEWAY_RANGES: [(&str, u32, u32); 6] = [
    ("gateway_rate_per_ip", 20, 1_000_000),
    ("gateway_burst_per_ip", 40, 2_000_000),
    ("gateway_conns_per_ip", 1, 64),
    ("gateway_limit_max", 4, 128),
    ("gateway_queue_wait_ms", 200, 10_000),
    ("gateway_deadline_ms", 0, 600_000),
];

/// Порт консоли SSH без ключа `ssh_port`.
pub const SSH_PORT: u16 = 22;
/// Пределы значений.
pub const MAX_PROGRAMS: usize = 32;
pub const MAX_JOBS: usize = 32;
pub const MAX_INSTANCES: u16 = 16;
pub const MAX_CACHE_MIB: u32 = 4096;
/// Секретов у процесса.
pub const MAX_SECRETS: usize = 32;
/// Программ в `after`.
pub const MAX_AFTER: usize = 8;
/// Путей в `code` и в `writable`.
pub const MAX_CODE_PATHS: usize = 16;
/// Сетей в белом списке.
pub const MAX_NETS: usize = 64;

impl Manifest {
    /// Области `/data` (`Process::area`): у программы — `data` или своё
    /// имя; у задания — `data`, иначе у задания `before` — область той
    /// программы, у остальных — своё имя.
    fn resolve_areas(&mut self) {
        for p in &mut self.programs {
            p.process.area = p
                .process
                .data
                .clone()
                .unwrap_or_else(|| p.process.name.clone());
        }
        for j in 0..self.jobs.len() {
            let job = &self.jobs[j];
            let area = match (&job.process.data, &job.when) {
                (Some(d), _) => d.clone(),
                (None, When::Before(i)) => self.programs[*i].process.area.clone(),
                (None, _) => job.process.name.clone(),
            };
            self.jobs[j].process.area = area;
        }
        self.share_data_limits();
    }

    /// Код заданий `before` и чужой код каждого процесса. Команда, которой
    /// процесс сам не видит, — ошибка: он не запустился бы.
    fn resolve_code(&mut self) -> Result<(), Error> {
        for j in &mut self.jobs {
            if let (When::Before(i), true) = (j.when, j.process.code.is_empty()) {
                j.process.code = self.programs[i].process.code.clone();
            }
        }
        let mut all: Vec<String> = Vec::new();
        for c in self.processes().flat_map(|p| &p.code) {
            if !all.contains(c) {
                all.push(c.clone());
            }
        }
        let programs = self.programs.iter_mut().map(|p| &mut p.process);
        for p in programs.chain(self.jobs.iter_mut().map(|j| &mut j.process)) {
            p.foreign_code = all
                .iter()
                .filter(|c| !p.code.contains(c))
                .cloned()
                .collect();
            let hidden = |path: &String| wsos_tmpfs::hides(&p.code, &p.foreign_code, path);
            if p.command.iter().any(hidden) {
                return Err(Error {
                    line: 0,
                    msg: "command: a file in the code of another program (add it to code here too)",
                });
            }
            if p.writable.iter().any(hidden) {
                return Err(Error {
                    line: 0,
                    msg: "writable: a directory in the code of another program",
                });
            }
        }
        for p in &self.programs {
            let Process { code, foreign_code, .. } = &p.process;
            let hidden = |path: &String| wsos_tmpfs::hides(code, foreign_code, path);
            if p.config.iter().any(hidden) {
                return Err(Error {
                    line: 0,
                    msg: "config: a file in the code of another program",
                });
            }
        }
        Ok(())
    }

    /// Программы, чей код видят соседи: программ несколько, а `code` нет.
    /// Терминатор TLS, клиент ACME и помощник оповещений — из поставки WS-OS,
    /// скрывать в них нечего.
    pub fn exposed_code(&self) -> Vec<&str> {
        if self.programs.len() < 2 {
            return Vec::new();
        }
        self.programs
            .iter()
            .filter(|p| p.process.code.is_empty() && !p.tls && !p.acme && !p.notify)
            .map(|p| p.process.name.as_str())
            .collect()
    }

    /// Программы, которым профиль разрешает исполняемую память, а `noexec`
    /// нет: библиотека, записанная в `/data`, запустится и после выпуска.
    pub fn may_run_written(&self) -> Vec<&str> {
        self.processes()
            .filter(|p| p.profile.exec && !p.noexec)
            .map(|p| p.name.as_str())
            .collect()
    }

    /// Пределы области `/data`, `/files` и `/db` — одни у всех её процессов:
    /// задание без `data_mib` не снимает предел программы, с которой делит
    /// файлы.
    fn share_data_limits(&mut self) {
        let keys = |b: &Budget| {
            [
                b.data_mib,
                b.data_files,
                b.files_mib,
                b.files_count,
                b.db_mib,
            ]
        };
        let mut limits: Vec<(String, [u32; 5])> = Vec::new();
        for p in self.processes() {
            let b = p.budget;
            match limits.iter_mut().find(|l| l.0 == p.area) {
                Some(l) => {
                    for (l, b) in l.1.iter_mut().zip(keys(&b)) {
                        *l = (*l).max(b);
                    }
                }
                None => limits.push((p.area.clone(), keys(&b))),
            }
        }
        let programs = self.programs.iter_mut().map(|p| &mut p.process);
        for p in programs.chain(self.jobs.iter_mut().map(|j| &mut j.process)) {
            if let Some((_, l)) = limits.iter().find(|l| l.0 == p.area) {
                let b = &mut p.budget;
                [
                    b.data_mib,
                    b.data_files,
                    b.files_mib,
                    b.files_count,
                    b.db_mib,
                ] = *l;
            }
        }
    }

    /// Процессы манифеста: программы, затем задания.
    pub fn processes(&self) -> impl Iterator<Item = &Process> {
        let programs = self.programs.iter().map(|p| &p.process);
        programs.chain(self.jobs.iter().map(|j| &j.process))
    }

    /// Все области `/data` манифеста, без повторов, в порядке программ.
    pub fn areas(&self) -> Vec<&str> {
        Self::areas_of(self.processes())
    }

    /// Области процессов с `/files`.
    pub fn files_areas(&self) -> Vec<&str> {
        Self::areas_of(self.processes().filter(|p| p.files))
    }

    /// Области процессов с `/db`.
    pub fn db_areas(&self) -> Vec<&str> {
        Self::areas_of(self.processes().filter(|p| p.db))
    }

    fn areas_of<'a>(processes: impl Iterator<Item = &'a Process>) -> Vec<&'a str> {
        let mut out: Vec<&str> = Vec::new();
        for p in processes {
            if !out.contains(&p.area.as_str()) {
                out.push(&p.area);
            }
        }
        out
    }

    /// Разбирает и проверяет манифест.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let sections = toml::parse(text)?;
        let mut m = Manifest {
            tls_port: 443,
            cache_mib: None,
            gateway: GatewayLimits::default(),
            ssh_port: SSH_PORT,
            ssh_allow: Vec::new(),
            ssh_keys: Vec::new(),
            http_allow: Vec::new(),
            trusted_proxies: Vec::new(),
            audit: false,
            trace_sample: None,
            ntp: None,
            log_mib: None,
            volume: false,
            tpm_required: false,
            rules_reset: None,
            signals: signals::Policies::default(),
            network: Network::default(),
            links: Vec::new(),
            programs: Vec::new(),
            jobs: Vec::new(),
            servers: Vec::new(),
            acme_directory: None,
            data_format: None,
            release_epoch: None,
            release_target: Vec::new(),
            wsos: None,
        };
        let mut pend = server::Pend::default();
        let mut befores: Vec<(usize, String, usize)> = Vec::new();
        for section in &sections {
            let err = |line, msg| Error { line, msg };
            let mut keys = Keys {
                entries: &section.entries,
                used: alloc::vec![false; section.entries.len()],
            };
            match section.kind.as_str() {
                "" => {
                    if let Some((v, line)) = keys.int("tls_port")? {
                        m.tls_port = port(v).ok_or(err(line, "tls_port: 1..65535"))?;
                    }
                    if let Some((v, line)) = keys.int("ssh_port")? {
                        // Выше — временные порты исходящих соединений.
                        m.ssh_port = port(v)
                            .filter(|p| *p < 49152)
                            .ok_or(err(line, "ssh_port: 1..49151"))?;
                    }
                    m.ssh_allow = nets(
                        &mut keys,
                        "ssh_allow",
                        "ssh_allow: 1..64 networks \"a.b.c.d/n\" or \"2001:db8::/n\"",
                    )?;
                    if let Some((list, line)) = keys.list("ssh_keys")? {
                        m.ssh_keys = firstboot::sources(&list)
                            .ok_or(err(line, "ssh_keys: \"metadata\", \"disk\" or both"))?;
                    }
                    m.http_allow = nets(
                        &mut keys,
                        "http_allow",
                        "http_allow: 1..64 networks \"a.b.c.d/n\" or \"2001:db8::/n\"",
                    )?;
                    m.trusted_proxies = nets(
                        &mut keys,
                        "trusted_proxies",
                        "trusted_proxies: 1..64 networks \"a.b.c.d/n\" or \"2001:db8::/n\"",
                    )?;
                    m.network = network(&mut keys)?;
                    m.audit = keys.bool("audit")?.unwrap_or(false);
                    if let Some((v, line)) = keys.int("trace_sample")? {
                        if v > 1000 {
                            return Err(err(line, "trace_sample: 0..1000"));
                        }
                        m.trace_sample = Some(v as u16);
                    }
                    if let Some((list, line)) = keys.list("ntp")? {
                        let msg = "ntp: up to 4 servers \"name\", \"address\" or with \":port\"";
                        if list.len() > MAX_NTP {
                            return Err(err(line, msg));
                        }
                        let parsed = list.iter().map(|s| NtpServer::parse(s)).collect();
                        m.ntp = Some(Option::ok_or_else(parsed, || err(line, msg))?);
                    }
                    m.volume = keys.bool("volume")?.unwrap_or(false);
                    if let Some((v, line)) = keys.string("tpm")? {
                        if v != "required" {
                            return Err(err(line, "tpm: \"required\""));
                        }
                        if !m.volume {
                            return Err(err(
                                line,
                                "tpm = \"required\" needs volume = true: the sealed key lives there",
                            ));
                        }
                        m.tpm_required = true;
                    }
                    if let Some((v, line)) = keys.string("acme_directory")? {
                        let ok = v.len() <= 256
                            && v.strip_prefix("https://").is_some_and(|r| !r.is_empty())
                            && v.bytes().all(|b| b.is_ascii_graphic());
                        if !ok {
                            return Err(err(line, "acme_directory: \"https://...\" up to 256"));
                        }
                        m.acme_directory = Some(v);
                    }
                    if let Some((v, line)) = keys.string("rules_reset")? {
                        let ok =
                            (1..=64).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_graphic());
                        if !ok {
                            return Err(err(
                                line,
                                "rules_reset: 1..64 printable characters without spaces",
                            ));
                        }
                        m.rules_reset = Some(v);
                    }
                    // До u32::MAX - 1: заголовок диска выпусков хранит
                    // значение плюс единицу (аудит 2026-12-14, п. 3.4).
                    if let Some((v, line)) = keys.int("data_format")? {
                        let n = u32::try_from(v).ok().filter(|n| (1..u32::MAX).contains(n));
                        m.data_format = Some(n.ok_or(err(line, "data_format: 1..4294967294"))?);
                    }
                    if let Some((v, line)) = keys.int("release_epoch")? {
                        let n = u32::try_from(v).ok().filter(|n| (1..u32::MAX).contains(n));
                        m.release_epoch = Some(n.ok_or(err(line, "release_epoch: 1..4294967294"))?);
                    }
                    if let Some((v, line)) = keys.string("wsos")? {
                        let v = needs::key(&v);
                        m.wsos = Some(v.ok_or(err(line, "wsos: \"MAJOR.MINOR\""))?);
                    }
                    if let Some((list, line)) = keys.list("release_target")? {
                        let ok = (1..=16).contains(&list.len()) && list.iter().all(|s| is_target(s));
                        if !ok {
                            return Err(err(
                                line,
                                "release_target: 1..16 names of letters, digits, '.', '_' and '-'",
                            ));
                        }
                        m.release_target = list;
                    }
                    if let Some((v, line)) = keys.int("log_mib")? {
                        let mib = u32::try_from(v).ok().filter(|&n| n <= 64);
                        m.log_mib = Some(mib.ok_or(err(line, "log_mib: 0..64"))?);
                    }
                    if let Some((v, line)) = keys.int("cache_mib")? {
                        let mib = u32::try_from(v).ok().filter(|&n| n <= MAX_CACHE_MIB);
                        m.cache_mib = Some(mib.ok_or(err(line, "cache_mib: 0..4096"))?);
                    }
                    const MSGS: [&str; 6] = [
                        "gateway_rate_per_ip: 20..1000000",
                        "gateway_burst_per_ip: 40..2000000",
                        "gateway_conns_per_ip: 1..64",
                        "gateway_limit_max: 4..128",
                        "gateway_queue_wait_ms: 200..10000",
                        "gateway_deadline_ms: 0 (off) or 100..600000",
                    ];
                    let g = &mut m.gateway;
                    let slots = [
                        &mut g.rate_per_ip,
                        &mut g.burst_per_ip,
                        &mut g.conns_per_ip,
                        &mut g.limit_max,
                        &mut g.queue_wait_ms,
                        &mut g.deadline_ms,
                    ];
                    for (((key, lo, hi), msg), slot) in GATEWAY_RANGES.iter().zip(MSGS).zip(slots) {
                        if let Some((v, line)) = keys.int(key)? {
                            let ok = u32::try_from(v)
                                .ok()
                                .filter(|n| (lo..=hi).contains(&n))
                                .filter(|&n| *key != "gateway_deadline_ms" || n == 0 || n >= 100);
                            *slot = Some(ok.ok_or(err(line, msg))?);
                        }
                    }
                    if let Some((v, line)) = keys.int("gateway_keepalive_s")? {
                        let s = u32::try_from(v)
                            .ok()
                            .filter(|n| (1..=MAX_KEEPALIVE_S).contains(n));
                        g.keepalive_s = Some(s.ok_or(err(line, "gateway_keepalive_s: 1..3600"))?);
                    }
                    if let (Some(r), Some(b)) = (g.rate_per_ip, g.burst_per_ip)
                        && b < r
                    {
                        return Err(err(0, "gateway_burst_per_ip below gateway_rate_per_ip"));
                    }
                }
                "program" => {
                    if m.programs.len() >= MAX_PROGRAMS {
                        return Err(err(section.line, "more than 32 programs"));
                    }
                    let mut process = process(&section.name, &mut keys, section.line)?;
                    let port_v = match keys.int("port")? {
                        Some((v, line)) => Some(port(v).ok_or(err(line, "port: 1..65535"))?),
                        None => None,
                    };
                    let instances = match keys.int("instances")? {
                        Some((v, line)) => {
                            let n = u16::try_from(v)
                                .ok()
                                .filter(|n| (1..=MAX_INSTANCES).contains(n));
                            n.ok_or(err(line, "instances: 1..16"))?
                        }
                        None => 1,
                    };
                    if instances > 1 && port_v.is_none() {
                        return Err(err(
                            section.line,
                            "instances need a port: the gateway spreads requests over them",
                        ));
                    }
                    // Конец диапазона `port..port + instances` — тоже u16.
                    if port_v.is_some_and(|p| u32::from(p) + u32::from(instances) > 65535) {
                        return Err(err(section.line, "port + instances beyond 65535"));
                    }
                    let mut listen = Vec::new();
                    if let Some((list, line)) = keys.list("listen")? {
                        for p in list {
                            listen.push(
                                p.parse::<u16>()
                                    .ok()
                                    .filter(|&p| p != 0)
                                    .ok_or(err(line, "listen: ports 1..65535"))?,
                            );
                        }
                    }
                    let tls = keys.bool("tls")?.unwrap_or(false);
                    if tls && (port_v.is_some() || instances > 1) {
                        return Err(err(section.line, "the TLS terminator has no gateway port"));
                    }
                    let restart = match keys.bool("restart")? {
                        Some(false) if port_v.is_some() || tls => {
                            return Err(err(
                                section.line,
                                "a program with a port or tls is always restarted: restart = false is for programs without one",
                            ));
                        }
                        v => v.unwrap_or(true),
                    };
                    let control = match keys.string("control")? {
                        None => None,
                        Some((v, _)) if v == "shadow" => Some(ControlMode::Shadow),
                        Some((v, _)) if v == "active" => Some(ControlMode::Active),
                        Some((_, line)) => {
                            return Err(err(line, "control: \"shadow\" or \"active\""));
                        }
                    };
                    if control.is_some() && (tls || instances > 1) {
                        return Err(err(
                            section.line,
                            "the control process is one instance and not the TLS terminator",
                        ));
                    }
                    let seal = keys.bool("seal")?.unwrap_or(false);
                    if seal && port_v.is_none() && !tls {
                        return Err(err(
                            section.line,
                            "seal needs a port or tls: the program is sealed once it listens",
                        ));
                    }
                    if seal && process.profile.sealed().is_none() {
                        return Err(err(section.line, "seal needs a profile (not unrestricted)"));
                    }
                    let mut seal_keep = Vec::new();
                    if let Some((list, kline)) = keys.list("seal_keep")? {
                        let startup = process.profile.startup_only();
                        for k in list {
                            if !seal || !startup.contains(&k.as_str()) || seal_keep.contains(&k) {
                                return Err(err(
                                    kline,
                                    "seal_keep: with seal = true, calls the seal removes (profile.rs), each once",
                                ));
                            }
                            seal_keep.push(k);
                        }
                    }
                    let allow = nets(
                        &mut keys,
                        "allow",
                        "allow: 1..64 networks \"a.b.c.d/n\" or \"2001:db8::/n\"",
                    )?;
                    if !allow.is_empty() && port_v.is_none() && !tls {
                        return Err(err(
                            section.line,
                            "allow is for a program with a port or the TLS terminator",
                        ));
                    }
                    let acme = keys.bool("acme")?.unwrap_or(false);
                    if acme && (port_v.is_none() || instances > 1 || tls || control.is_some()) {
                        return Err(err(
                            section.line,
                            "the ACME client is one instance with a port (for HTTP-01), not tls or control",
                        ));
                    }
                    if acme && m.programs.iter().any(|p| p.acme) {
                        return Err(err(section.line, "one program with acme = true at most"));
                    }
                    let notify = keys.bool("notify")?.unwrap_or(false);
                    if notify && (instances > 1 || tls || acme || control.is_some()) {
                        return Err(err(
                            section.line,
                            "the notifier is one instance, not tls, acme or control",
                        ));
                    }
                    if notify && m.programs.iter().any(|p| p.notify) {
                        return Err(err(section.line, "one program with notify = true at most"));
                    }
                    let stop_timeout_s = match keys.int("stop_timeout_s")? {
                        Some((v, line)) => u32::try_from(v)
                            .ok()
                            .filter(|n| (1..=MAX_STOP_TIMEOUT_S).contains(n))
                            .ok_or(err(line, "stop_timeout_s: 1..300"))?,
                        None => STOP_TIMEOUT_S,
                    };
                    let stop_first = match keys.string("replace")? {
                        None => !tls && !listen.is_empty(),
                        Some((_, line)) if tls => {
                            return Err(err(line, "replace: not for the TLS terminator"));
                        }
                        Some((how, line)) => match how.as_str() {
                            "stop-first" => true,
                            "overlap" if listen.is_empty() => false,
                            "overlap" => {
                                return Err(err(
                                    line,
                                    "replace: two versions cannot share the listen ports: \"stop-first\"",
                                ));
                            }
                            _ => return Err(err(line, "replace: \"overlap\" or \"stop-first\"")),
                        },
                    };
                    let mut check = |key: &str, message: &'static str| match keys.string(key)? {
                        Some((path, line)) => {
                            let ok = path.starts_with('/')
                                && path.len() <= 128
                                && path.bytes().all(|b| b.is_ascii_graphic());
                            if !ok || port_v.is_none() {
                                return Err(err(line, message));
                            }
                            Ok(Some(path))
                        }
                        None => Ok(None),
                    };
                    let health = check(
                        "health",
                        "health: \"/path\" (up to 128 characters) at a program with a port",
                    )?;
                    let ready = check(
                        "ready",
                        "ready: \"/path\" (up to 128 characters) at a program with a port",
                    )?;
                    let config = match keys.list("config")? {
                        Some((list, l)) => release_paths(list)
                            .filter(|c| {
                                c.len() <= configs::MAX_PATHS
                                    && c.iter().all(|p| !p.contains(char::is_whitespace))
                                    && c.iter().all(|p| process.writable.iter().all(|w| !under(p, w)))
                                    && !c.contains(&process.command[0])
                            })
                            .ok_or(err(
                                l,
                                "config: 1..16 files of the release (\"/app/my.cnf\") without spaces, each once, not in writable, /data, /tmp, /proc, /sys, /dev, /run and not the command",
                            ))?,
                        None => Vec::new(),
                    };
                    let config_check = match keys.list("config_check")? {
                        Some((list, l)) => {
                            let ok = !config.is_empty()
                                && list.first().is_some_and(|c| c.starts_with('/'))
                                && list.first().is_some_and(|c| !under(c, "/data") && !under(c, "/tmp"));
                            ok.then_some(list).ok_or(err(
                                l,
                                "config_check: a command of the release (\"/path\", \"arg\"), only with config",
                            ))?
                        }
                        None => Vec::new(),
                    };
                    let config_check_error = match keys.string("config_check_error")? {
                        Some((text, l)) => {
                            let ok = !config_check.is_empty() && (1..=128).contains(&text.len());
                            Some(ok.then_some(text).ok_or(err(
                                l,
                                "config_check_error: 1..128 bytes of the output that mean an error, only with config_check",
                            ))?)
                        }
                        None => None,
                    };
                    let background = port_v.is_none() && !tls && listen.is_empty();
                    process.budget.settle_heap(background, port_v.is_some() || tls);
                    m.programs.push(Program {
                        process,
                        port: port_v,
                        instances,
                        listen,
                        tls,
                        restart,
                        control,
                        seal,
                        allow,
                        acme,
                        notify,
                        stop_timeout_s,
                        health,
                        ready,
                        seal_keep,
                        stop_first,
                        config,
                        config_check,
                        config_check_error,
                    });
                }
                "job" => {
                    if m.jobs.len() >= MAX_JOBS {
                        return Err(err(section.line, "more than 32 jobs"));
                    }
                    let mut process = process(&section.name, &mut keys, section.line)?;
                    process.budget.settle_heap(true, false);
                    let before = keys.string("before")?;
                    let console = keys.bool("console")?.unwrap_or(false);
                    let exclusive = match keys.string("mode")? {
                        None => false,
                        Some((_, line)) if before.is_none() => {
                            return Err(err(line, "mode is for jobs with before = \"program\""));
                        }
                        Some((mode, line)) => match mode.as_str() {
                            "compatible" => false,
                            "exclusive" => true,
                            _ => return Err(err(line, "mode: \"compatible\" or \"exclusive\"")),
                        },
                    };
                    let timeout_s = match keys.int("timeout_s")? {
                        Some((v, line)) => u32::try_from(v)
                            .ok()
                            .filter(|n| (1..=MAX_JOB_TIMEOUT_S).contains(n))
                            .ok_or(err(line, "timeout_s: 1..86400"))?,
                        None => JOB_TIMEOUT_S,
                    };
                    let schedule = match keys.string("schedule")? {
                        Some((_, line)) if before.is_some() => {
                            return Err(err(line, "schedule: not for jobs with before"));
                        }
                        Some((text, line)) => {
                            Some(schedule::Schedule::parse(&text).map_err(|msg| err(line, msg))?)
                        }
                        None => None,
                    };
                    let retries = match keys.int("retries")? {
                        Some((_, line)) if schedule.is_none() => {
                            return Err(err(line, "retries is for jobs with schedule"));
                        }
                        Some((v, line)) => u32::try_from(v)
                            .ok()
                            .filter(|&n| n <= MAX_RETRIES)
                            .ok_or(err(line, "retries: 0..10"))?,
                        None => 0,
                    };
                    let when = match (before, console) {
                        (Some((target, line)), false) => {
                            befores.push((m.jobs.len(), target, line));
                            When::Console // заменяется ниже, когда известны все программы
                        }
                        (None, true) => When::Console,
                        (None, false) if schedule.is_some() => When::Schedule,
                        _ => {
                            return Err(err(
                                section.line,
                                "a job runs before = \"program\", on a schedule or with console = true",
                            ));
                        }
                    };
                    m.jobs.push(Job {
                        process,
                        when,
                        timeout_s,
                        exclusive,
                        schedule,
                        retries,
                    });
                }
                "signal" => {
                    let policy = m
                        .signals
                        .get_mut(&section.name)
                        .ok_or(err(section.line, "signals: bad-request, login-failed, breach"))?;
                    for (key, _, _) in signals::KEYS {
                        if let Some((v, line)) = keys.int(key)? {
                            let v = u32::try_from(v).map_err(|_| err(line, "value too large"))?;
                            policy.set(key, v).map_err(|msg| err(line, msg))?;
                        }
                    }
                }
                "server" => {
                    if m.servers.len() >= server::MAX_SERVERS {
                        return Err(err(section.line, "more than 32 servers"));
                    }
                    let (s, cert, proxy) = server::server(&section.name, &mut keys, section.line)?;
                    if let Some((name, line)) = proxy {
                        pend.proxies.push((m.servers.len(), None, name, line));
                    }
                    pend.servers.push((section.line, cert));
                    m.servers.push(s);
                }
                "location" => {
                    if pend.locations.len() >= server::MAX_LOCATIONS {
                        return Err(err(section.line, "more than 64 locations"));
                    }
                    pend.locations
                        .push(server::location(&section.name, &mut keys, section.line)?);
                }
                "network" => {
                    if m.links.len() >= links::MAX_LINKS {
                        return Err(err(section.line, "more than 3 networks"));
                    }
                    m.links
                        .push(links::link(&section.name, &mut keys, section.line)?);
                }
                _ => {
                    return Err(err(
                        section.line,
                        "section kinds: program, job, signal, server, location, network",
                    ));
                }
            }
            keys.finish()?;
        }
        for (job, target, line) in befores {
            let i = m
                .programs
                .iter()
                .position(|p| p.process.name == target)
                .ok_or(Error {
                    line,
                    msg: "before: no such program",
                })?;
            m.jobs[job].when = When::Before(i);
        }
        server::finish(&mut m, pend)?;
        links::check_manifest(
            &m.network,
            &m.links,
            m.processes().flat_map(|p| p.outbound.iter()),
        )?;
        m.check_after()?;
        m.check()?;
        m.resolve_areas();
        m.resolve_code()?;
        Ok(m)
    }

    /// `after`: названные — программы, которым есть что слушать, без циклов
    /// (с учётом заданий `before`: программа ждёт и то, что ждут они).
    fn check_after(&self) -> Result<(), Error> {
        let whole = |msg| Error { line: 0, msg };
        let index = |name: &str| self.programs.iter().position(|p| p.process.name == name);
        let mut needs: Vec<Vec<usize>> = alloc::vec![Vec::new(); self.programs.len()];
        let processes = self
            .programs
            .iter()
            .enumerate()
            .map(|(i, p)| (Some(i), &p.process))
            .chain(self.jobs.iter().map(|j| match j.when {
                When::Before(i) => (Some(i), &j.process),
                When::Console | When::Schedule => (None, &j.process),
            }));
        for (owner, process) in processes {
            for name in &process.after {
                let t = index(name).ok_or(whole("after: no such program"))?;
                let target = &self.programs[t];
                if target.port.is_none() && target.listen.is_empty() && !target.tls {
                    return Err(whole(
                        "after: the program has no port: nothing tells it is ready",
                    ));
                }
                if let Some(o) = owner {
                    if o == t {
                        return Err(whole(
                            "after: a job of a program waits for the program itself",
                        ));
                    }
                    needs[o].push(t);
                }
            }
        }
        // Обход в глубину: 1 — в пути, 2 — проверено.
        fn visit(i: usize, needs: &[Vec<usize>], state: &mut [u8]) -> bool {
            match state[i] {
                1 => return false,
                2 => return true,
                _ => {}
            }
            state[i] = 1;
            let ok = needs[i].iter().all(|&n| visit(n, needs, state));
            state[i] = 2;
            ok
        }
        let mut state = alloc::vec![0u8; needs.len()];
        if (0..needs.len()).all(|i| visit(i, &needs, &mut state)) {
            Ok(())
        } else {
            Err(whole("after: a cycle"))
        }
    }

    /// Проверки, которым нужен весь манифест.
    fn check(&self) -> Result<(), Error> {
        let whole = |msg| Error { line: 0, msg };
        let mut names: Vec<&str> = self
            .programs
            .iter()
            .map(|p| p.process.name.as_str())
            .collect();
        names.extend(self.jobs.iter().map(|j| j.process.name.as_str()));
        let mut sorted = names.clone();
        sorted.sort_unstable();
        sorted.dedup();
        if sorted.len() != names.len() {
            return Err(whole("program and job names must differ"));
        }
        // `data`: программа, у которой свой `/data` (без цепочек).
        for p in self
            .programs
            .iter()
            .map(|p| &p.process)
            .chain(self.jobs.iter().map(|j| &j.process))
        {
            if let Some(d) = &p.data {
                let target = self.programs.iter().find(|t| &t.process.name == d);
                match target {
                    None => return Err(whole("data: no such program")),
                    Some(t) if t.process.data.is_some() => {
                        return Err(whole(
                            "data: the program uses another program's /data itself",
                        ));
                    }
                    _ => {}
                }
            }
        }
        if self.programs.iter().filter(|p| p.tls).count() > 1 {
            return Err(whole("one TLS terminator at most"));
        }
        if self.programs.iter().filter(|p| p.control.is_some()).count() > 1 {
            return Err(whole("one control process at most"));
        }
        // Порты: внешние (с экземплярами), свои и порт TLS не пересекаются;
        // порт SSH и 8080 (сервер ядра) заняты ядром.
        let mut ports: Vec<u16> = alloc::vec![self.ssh_port, 8080];
        // С доменами входная точка ядра слушает HTTP на 80.
        if !self.servers.is_empty() {
            ports.push(80);
        }
        if self.programs.iter().any(|p| p.tls) {
            ports.push(self.tls_port);
        }
        for p in &self.programs {
            if let Some(base) = p.port {
                ports.extend(base..base + p.instances);
            }
            ports.extend(&p.listen);
        }
        let n = ports.len();
        ports.sort_unstable();
        ports.dedup();
        if ports.len() != n {
            return Err(whole(
                "ports overlap (ssh_port, 8080 and with servers 80 belong to the kernel)",
            ));
        }
        Ok(())
    }

    /// Программа, которой принадлежит порт экземпляра `port`, и номер экземпляра.
    pub fn instance_of(&self, port: u16) -> Option<(usize, u16)> {
        self.programs.iter().enumerate().find_map(|(i, p)| {
            let base = p.port?;
            (base..base + p.instances)
                .contains(&port)
                .then(|| (i, port - base))
        })
    }
}

fn port(v: u64) -> Option<u16> {
    u16::try_from(v).ok().filter(|&p| p != 0)
}

/// Предел сети: от `min` до 2^24.
fn net_limit(v: u64, min: u32) -> Option<u32> {
    u32::try_from(v)
        .ok()
        .filter(|v| (min..=1 << 24).contains(v))
}

/// Общие ключи программы и задания.
fn process(name: &str, keys: &mut Keys, line: usize) -> Result<Process, Error> {
    let err = |line, msg| Error { line, msg };
    let (command, cline) = keys
        .list("command")?
        .ok_or(err(line, "command = [\"/path\", \"arg\", ...] is required"))?;
    if command.first().is_none_or(|p| !p.starts_with('/')) {
        return Err(err(cline, "command: absolute path first"));
    }
    let (pname, pline) = keys
        .string("profile")?
        .ok_or(err(line, "profile is required (see profile.rs)"))?;
    let file_locks = keys.bool("file_locks")?.unwrap_or(false);
    let profile = Profile::named(&pname, file_locks).ok_or(err(pline, "unknown profile"))?;
    let mut outbound = Vec::new();
    if let Some((list, oline)) = keys.list("outbound")? {
        for r in list {
            outbound.push(Rule::parse(&r).ok_or(err(oline, "outbound: \"dns\", \"a.b.c.d[/n]:port\", \"[2001:db8::/n]:port\", port \"*\", \"*:port\" or \"name.example:port\", in a [network.NAME] with \"@NAME\""))?);
        }
    }
    let mut outbound_conns_to: Vec<(Rule, u32)> = Vec::new();
    if let Some((list, l)) = keys.list("outbound_conns_to")? {
        for s in list {
            let (rule, n) = s
                .rsplit_once('=')
                .and_then(|(r, n)| Some((Rule::parse(r)?, n.parse().ok().filter(|&n| n > 0)?)))
                .ok_or(err(l, "outbound_conns_to: \"RULE=N\" (\"127.0.0.1:3306=8\")"))?;
            if !outbound.contains(&rule) || matches!(rule, Rule::Dns | Rule::DnsAny) {
                return Err(err(
                    l,
                    "outbound_conns_to: the rule must be in outbound, written the same way (not dns)",
                ));
            }
            if outbound_conns_to.iter().any(|(r, _)| *r == rule) {
                return Err(err(l, "outbound_conns_to: the rule is given twice"));
            }
            outbound_conns_to.push((rule, n));
        }
    }
    let mut env = Vec::new();
    if let Some((list, eline)) = keys.list("env")? {
        for e in list {
            let ok = e.split_once('=').is_some_and(|(k, _)| {
                !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            });
            // Переменные, которые задаёт ядро, переопределять нельзя.
            if !ok || e.split_once('=').is_some_and(|(k, _)| env_reserved(k)) {
                return Err(err(
                    eline,
                    "env: \"NAME=value\"; PORT, TLS_*, UPSTREAM_*, WSOS_INSTANCE are set by the kernel",
                ));
            }
            let var = e.split_once('=').map_or("", |(k, _)| k);
            if env
                .iter()
                .any(|x: &String| x.split_once('=').is_some_and(|(k, _)| k == var))
            {
                return Err(err(eline, "env: the variable is set twice"));
            }
            env.push(e);
        }
    }
    if let Some((tz, tline)) = keys.string("timezone")? {
        if !timezone_ok(&tz) {
            return Err(err(
                tline,
                "timezone: a zone name like \"Europe/Moscow\" or \"UTC\" (/usr/share/zoneinfo)",
            ));
        }
        if env.iter().any(|x: &String| x.starts_with("TZ=")) {
            return Err(err(tline, "timezone: TZ is also set in env"));
        }
        env.push(alloc::format!("TZ={tz}"));
    }
    // Куча ядра без ключа — 0 до `settle_heap`: умолчание зависит от портов.
    let mut budget = Budget {
        kernel_heap_kib: 0,
        ..Budget::DEFAULT
    };
    if let Some((v, l)) = keys.int("memory_mib")? {
        budget.memory_mib = u32::try_from(v)
            .ok()
            .filter(|&v| (16..=1 << 20).contains(&v))
            .ok_or(err(l, "memory_mib: 16..1048576"))?;
    }
    if let Some((v, l)) = keys.int("kernel_heap_kib")? {
        budget.kernel_heap_kib = u32::try_from(v)
            .ok()
            .filter(|&v| (256..=65536).contains(&v))
            .ok_or(err(l, "kernel_heap_kib: 256..65536"))?;
    }
    if let Some((v, l)) = keys.int("threads")? {
        budget.threads = u32::try_from(v)
            .ok()
            .filter(|&v| (1..=256).contains(&v))
            .ok_or(err(l, "threads: 1..256"))?;
    }
    if let Some((v, l)) = keys.int("fds")? {
        budget.fds = u32::try_from(v)
            .ok()
            .filter(|&v| (16..=1024).contains(&v))
            .ok_or(err(l, "fds: 16..1024"))?;
    }
    if let Some((v, l)) = keys.int("cpu_percent")? {
        budget.cpu_percent = u32::try_from(v)
            .ok()
            .filter(|&v| (5..=MAX_CPU_PERCENT).contains(&v))
            .ok_or(err(l, "cpu_percent: 5..1600"))?;
    }
    if let Some((v, l)) = keys.int("outbound_kib_s")? {
        budget.outbound_kib_s = net_limit(v, 16).ok_or(err(l, "outbound_kib_s: 16..16777216"))?;
    }
    if let Some((v, l)) = keys.int("response_kib_s")? {
        budget.response_kib_s = net_limit(v, 16).ok_or(err(l, "response_kib_s: 16..16777216"))?;
    }
    if let Some((v, l)) = keys.int("outbound_conns")? {
        budget.outbound_conns = net_limit(v, 1).ok_or(err(l, "outbound_conns: 1..16777216"))?;
    }
    if let Some((v, l)) = keys.int("outbound_conns_min")? {
        budget.outbound_conns_min =
            net_limit(v, 1).ok_or(err(l, "outbound_conns_min: 1..16777216"))?;
    }
    if let Some((v, l)) = keys.int("tmp_mib")? {
        budget.tmp_mib = u32::try_from(v)
            .ok()
            .filter(|&v| (1..=65536).contains(&v))
            .ok_or(err(l, "tmp_mib: 1..65536"))?;
    }
    if let Some((v, l)) = keys.int("data_mib")? {
        budget.data_mib = u32::try_from(v)
            .ok()
            .filter(|&v| (1..=65536).contains(&v))
            .ok_or(err(l, "data_mib: 1..65536"))?;
    }
    if let Some((v, l)) = keys.int("data_files")? {
        budget.data_files = u32::try_from(v)
            .ok()
            .filter(|&v| (16..=1_000_000).contains(&v))
            .ok_or(err(l, "data_files: 16..1000000"))?;
    }
    let files = keys.bool("files")?.unwrap_or(false);
    let no_files = "files_mib, files_count: only with files = true";
    if let Some((v, l)) = keys.int("files_mib")? {
        budget.files_mib = u32::try_from(v)
            .ok()
            .filter(|&v| (1..=16_777_216).contains(&v))
            .ok_or(err(l, "files_mib: 1..16777216"))?;
        if !files {
            return Err(err(l, no_files));
        }
    }
    if let Some((v, l)) = keys.int("files_count")? {
        budget.files_count = u32::try_from(v)
            .ok()
            .filter(|&v| (16..=1_000_000).contains(&v))
            .ok_or(err(l, "files_count: 16..1000000"))?;
        if !files {
            return Err(err(l, no_files));
        }
    }
    let db = keys.bool("db")?.unwrap_or(false);
    if let Some((v, l)) = keys.int("db_mib")? {
        budget.db_mib = u32::try_from(v)
            .ok()
            .filter(|&v| (1..=16_777_216).contains(&v))
            .ok_or(err(l, "db_mib: 1..16777216"))?;
        if !db {
            return Err(err(l, "db_mib: only with db = true"));
        }
    }
    let mut secrets = Vec::new();
    if let Some((list, sline)) = keys.list("secrets")? {
        let msg = "secrets: 1..32 names (a-z, 0-9, '_', '-', '.', not starting with '.', up to 64)";
        if list.is_empty() || list.len() > MAX_SECRETS {
            return Err(err(sline, msg));
        }
        for s in list {
            let ok = !s.is_empty()
                && s.len() <= 64
                && !s.starts_with('.')
                && s.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.')
                });
            if !ok || secrets.contains(&s) {
                return Err(err(sline, msg));
            }
            secrets.push(s);
        }
    }
    let mut secret_env = Vec::new();
    if let Some((list, sline)) = keys.list("secret_env")? {
        for e in list {
            let pair = e.split_once('=').filter(|(k, v)| {
                !k.is_empty()
                    && k.bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                    && secrets.iter().any(|s| s == v)
            });
            let Some((var, name)) = pair else {
                return Err(err(
                    sline,
                    "secret_env: \"VARIABLE=secret\" with a secret from secrets",
                ));
            };
            // Как у `env`: переменные ядра секретом не подменить (аудит
            // 2026-12-14, п. 3.4).
            if env_reserved(var) {
                return Err(err(
                    sline,
                    "secret_env: PORT, TLS_*, UPSTREAM_*, WSOS_INSTANCE are set by the kernel",
                ));
            }
            if env
                .iter()
                .any(|x| x.split_once('=').is_some_and(|(k, _)| k == var))
                || secret_env.iter().any(|(k, _)| k == var)
            {
                return Err(err(sline, "secret_env: the variable is already set"));
            }
            secret_env.push((var.to_string(), name.to_string()));
        }
    }
    let mut after = Vec::new();
    if let Some((list, aline)) = keys.list("after")? {
        if list.is_empty() || list.len() > MAX_AFTER {
            return Err(err(aline, "after: 1..8 program names"));
        }
        for a in list {
            if a == name || after.contains(&a) {
                return Err(err(aline, "after: other programs, each once"));
            }
            after.push(a);
        }
    }
    let data = match keys.string("data")? {
        Some((d, dline)) if !toml::is_name(&d) || d == name => {
            return Err(err(dline, "data: the name of another program"));
        }
        Some((d, _)) => Some(d),
        None => None,
    };
    let data_read_only = keys.bool("data_read_only")?.unwrap_or(false);
    if data_read_only && data.is_none() {
        return Err(err(
            line,
            "data_read_only = true: needs data, the name of the program whose files it reads",
        ));
    }
    let code = match keys.list("code")? {
        Some((list, l)) => release_paths(list).ok_or(err(
            l,
            "code: 1..16 paths of the release (\"/app/shop\"), each once, not in /data, /tmp, /proc, /sys, /dev, /run",
        ))?,
        None => Vec::new(),
    };
    let writable = match keys.list("writable")? {
        Some((list, l)) => release_paths(list)
            .filter(|w| {
                // Вложенные: вторая копия закрывала бы часть первой.
                w.iter().all(|a| w.iter().all(|b| a == b || !under(a, b)))
            })
            .ok_or(err(
                l,
                "writable: 1..16 directories of the release (\"/app/shop/cache\"), not nested, not in /data, /tmp, /proc, /sys, /dev, /run",
            ))?,
        None => Vec::new(),
    };
    let machine_stats = keys.bool("machine_stats")?.unwrap_or(false);
    let noexec = keys.bool("noexec")?.unwrap_or(false);
    if noexec
        && command
            .first()
            .is_some_and(|c| c.starts_with("/data/") || c.starts_with("/tmp/"))
    {
        return Err(err(
            line,
            "noexec = true: command is in /data or /tmp, put the program into the release",
        ));
    }
    Ok(Process {
        after,
        data,
        data_read_only,
        area: String::new(),
        code,
        foreign_code: Vec::new(),
        writable,
        files,
        db,
        machine_stats,
        noexec,
        name: name.to_string(),
        command,
        profile,
        outbound,
        outbound_conns_to,
        env,
        secrets,
        secret_env,
        budget,
    })
}

/// `path` — `top` или внутри него.
fn under(path: &str, top: &str) -> bool {
    path.strip_prefix(top)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Пути выпуска (`code`, `writable`): канонические, без повторов и не там,
/// где файлы и так свои или не из выпуска.
fn release_paths(list: Vec<String>) -> Option<Vec<String>> {
    let ok = |p: &String| {
        p != "/"
            && p.len() <= 256
            && wsos_tmpfs::normalize("/", p) == *p
            && !["/data", "/tmp", "/proc", "/sys", "/dev", "/run"]
                .iter()
                .any(|top| under(p, top))
    };
    let unique = list.iter().enumerate().all(|(i, p)| !list[..i].contains(p));
    (!list.is_empty() && list.len() <= MAX_CODE_PATHS && unique && list.iter().all(ok))
        .then_some(list)
}

/// Ключи секции: каждый берётся по имени, неизвестный — ошибка.
pub(crate) struct Keys<'a> {
    entries: &'a [Entry],
    used: Vec<bool>,
}

impl Keys<'_> {
    fn take(&mut self, key: &str) -> Option<&Entry> {
        let i = self.entries.iter().position(|e| e.key == key)?;
        self.used[i] = true;
        Some(&self.entries[i])
    }

    pub(crate) fn int(&mut self, key: &str) -> Result<Option<(u64, usize)>, Error> {
        match self.take(key) {
            None => Ok(None),
            Some(Entry {
                value: Value::Int(v),
                line,
                ..
            }) => Ok(Some((*v, *line))),
            Some(e) => Err(Error {
                line: e.line,
                msg: "expected an integer",
            }),
        }
    }

    pub(crate) fn bool(&mut self, key: &str) -> Result<Option<bool>, Error> {
        match self.take(key) {
            None => Ok(None),
            Some(Entry {
                value: Value::Bool(v),
                ..
            }) => Ok(Some(*v)),
            Some(e) => Err(Error {
                line: e.line,
                msg: "expected true or false",
            }),
        }
    }

    pub(crate) fn string(&mut self, key: &str) -> Result<Option<(String, usize)>, Error> {
        match self.take(key) {
            None => Ok(None),
            Some(Entry {
                value: Value::Str(v),
                line,
                ..
            }) => Ok(Some((v.clone(), *line))),
            Some(e) => Err(Error {
                line: e.line,
                msg: "expected a string",
            }),
        }
    }

    pub(crate) fn list(&mut self, key: &str) -> Result<Option<(Vec<String>, usize)>, Error> {
        match self.take(key) {
            None => Ok(None),
            Some(Entry {
                value: Value::List(v),
                line,
                ..
            }) => Ok(Some((v.clone(), *line))),
            Some(e) => Err(Error {
                line: e.line,
                msg: "expected a list of strings",
            }),
        }
    }

    fn finish(self) -> Result<(), Error> {
        match self.used.iter().position(|u| !u) {
            Some(i) => Err(Error {
                line: self.entries[i].line,
                msg: "unknown key",
            }),
            None => Ok(()),
        }
    }
}

/// Имя пояса базы tz (`Europe/Moscow`, `UTC`, `Etc/GMT+3`): путь внутри
/// `/usr/share/zoneinfo` без `.` и `..`, буквы, цифры, `_`, `+`, `-`.
pub fn timezone_ok(tz: &str) -> bool {
    tz.len() <= 64
        && tz.split('/').all(|c| {
            !c.is_empty()
                && c != "."
                && c != ".."
                && c.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-' | b'.'))
        })
        && tz.as_bytes()[0].is_ascii_alphabetic()
}

/// Переменные окружения, которые задаёт ядро: ни манифест, ни консоль
/// (`env set`) их не переопределяют.
pub fn env_reserved(name: &str) -> bool {
    matches!(
        name,
        "PORT"
            | "TLS_CERT"
            | "TLS_KEY"
            | "TLS_PORT"
            | "TLS_SET"
            | "UPSTREAM_HOST"
            | "UPSTREAM_PORT"
            | "WSOS_INSTANCE"
    )
}
