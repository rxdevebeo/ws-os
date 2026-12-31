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
//!                                   # (или больший proxy_read_timeout блока),
//!                                   # 0 — без срока (не дольше часа)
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
//! access_log_mib = 16               # журнал всех запросов на томе, МиБ; 0 — нет
//! log_mib = 4                       # лог на томе, МиБ (0..64, 0 — не хранить;
//!                                   # без ключа — 4..32 по памяти машины);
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
//! log_files = ["/data/log/*.log"]    # файлы логов в /data: ядро укорачивает и
//!                                   # удаляет старые (logfiles.rs)
//! workdir = "/app"                   # откуда считаются относительные пути; без ключа — /
//! timezone = "Europe/Moscow"        # пояс процесса: переменная TZ, файл
//!                                   # /usr/share/zoneinfo/Europe/Moscow в rootfs
//!                                   # (ядро проверяет при старте); без ключа — UTC
//! secrets = ["db_password"]        # секреты: /run/secrets/db_password (vault.rs)
//! secret_env = ["DB_PASSWORD=db_password"]  # и переменная окружения
//! memory_mib = 1024                 # страницы памяти процесса
//! kernel_heap_kib = 8192            # куча ядра на процесс (буферы сокетов и пр.);
//!                                   # по умолчанию 8192 (на малой машине
//!                                   # меньше, на большой с port — 1/16 кучи),
//!                                   # с tls — 49152, а программе без port, tls
//!                                   # и listen и заданию без before — 2048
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
//! restart_always = true             # и после кода 0: обработчики очередей,
//!                                   # которые сами выходят (Laravel, Celery)
//! stop_timeout_s = 10               # остановка: дождаться начатых запросов,
//!                                   # SIGTERM, через столько секунд — SIGKILL
//! start_timeout_s = 60              # столько подмена на ходу и перезапуск ждут
//!                                   # готовности, дольше — отказ и возврат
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
//! profile = "wsos"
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
//! [job.db-read]                     # запрос к базе: ssh HOST sql db-read < q.sql
//! command = ["/bin/mariadb", "--defaults-file=/run/secrets/db_read", "--batch"]
//! profile = "mariadb"
//! outbound = ["127.0.0.1:3306"]
//! secrets = ["db_read"]
//! console = true
//! sql = "read"                      # stdin — запрос, вывод — в сеанс, не в лог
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
//! Все ключи с типами, границами и значениями по умолчанию — таблица
//! [`fields`]; новый ключ начинается с неё.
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
pub mod components;
pub mod configs;
pub mod logfiles;
pub mod contracts;
pub mod dns;
pub mod envset;
pub mod fields;
pub mod files;
pub mod firstboot;
pub mod gateway;
pub mod json;
pub mod hardware;
pub mod keys;
pub mod limits;
pub mod links;
pub mod live;
pub mod migration;
pub mod needs;
pub mod overlay;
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
use fields::{Field, Kind, Without};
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
    /// `wsos` кладёт в выпуск сжатые копии файлов сайта (`cli/src/packed.rs`).
    pub precompress: bool,
    /// Включить идентификаторы на шлюзе и отбирать столько обычных запросов на тысячу.
    pub trace_sample: Option<u16>,
    /// Серверы времени (`ntp`, kernel/src/clock.rs): пусто — время только по
    /// RTC, `None` — серверы по умолчанию.
    pub ntp: Option<Vec<NtpServer>>,
    /// Размер лога на томе, МиБ (kernel/src/logfile.rs).
    pub log_mib: Option<u32>,
    /// Журнал запросов на томе, МиБ; 0 — не ведётся (`access_log_mib`).
    pub access_log_mib: u32,
    /// Том данных в `/data` (этап 10, kernel/src/volume.rs).
    pub volume: bool,
    /// `tpm = "required"`: программы — только с ключом хранилища,
    /// запечатанным в TPM (kernel/src/vaultkey.rs).
    pub tpm_required: bool,
    /// Диски `/data`, `/db` и `/files` — только шифрованные, ключ — под ключом
    /// хранилища (kernel/src/storage.rs).
    pub encrypt: bool,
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
    /// Пределы остальных заданий по расписанию, МиБ: сроки совпадают, и
    /// тогда они идут вместе. Умолчания от этого не меньше, а гарантированная
    /// доля ([`MemoryPlan::fair_mib`]) их учитывает.
    coinciding: Vec<u64>,
}

/// Наименьший предел процесса без `memory_mib`, МиБ: меньше не хватит на
/// запуск ни одного рантайма.
pub const MIN_DEFAULT_MEMORY_MIB: u32 = 64;

impl MemoryPlan {
    /// Сколько могут занять все процессы вместе, МиБ.
    pub fn claims_mib(&self) -> u64 {
        self.limits.iter().sum()
    }

    /// То же, если совпали сроки всех заданий по расписанию, МиБ.
    pub fn most_mib(&self) -> u64 {
        self.claims_mib() + self.coinciding.iter().sum::<u64>()
    }

    /// Сколько процесс получает наверняка, МиБ (не больше своего предела):
    /// наибольший уровень, при котором `min(предел, уровень)` всех процессов
    /// помещаются в память. Малый предел входит целиком, недостачу делят
    /// большие. `generations` — сколько поколений выпуска работают сразу
    /// (2 — пока идёт `release live`). `None` — помещаются все пределы или
    /// делить не с кем.
    pub fn fair_mib(&self, generations: u64) -> Option<u64> {
        let pool = self.pool_mib / generations.max(1);
        let mut limits = self.limits.clone();
        limits.extend(&self.coinciding);
        limits.sort_unstable();
        let n = limits.len() as u64;
        if self.most_mib() <= pool || n * generations <= 1 {
            return None;
        }
        let (mut left, mut sharing) = (pool, n);
        for limit in limits {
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
    /// предел меньше ([`Manifest::heap_shares`]).
    pub kernel_heap_shared: bool,
    /// Ключа не было, а программа слушает только соседей (`listen`): к её
    /// умолчанию ядро добавляет от оставшегося ([`Manifest::listen_extra_kib`]).
    pub kernel_heap_grows: bool,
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

/// Куча ядра фоновой программы (без `port`, `tls` и `listen`) и задания без
/// `before`, КиБ:
/// потоки рантайма и около трёх десятков соединений к базе или брокеру.
/// Они делят половину кучи программ, и с общим умолчанием одна забирала бы
/// у остальных фоновых всё. Заданию `before` — общее умолчание: миграция
/// запускает приложение целиком, со всеми его потоками, а соседей у неё нет.
pub const BACKGROUND_HEAP_KIB: u32 = 2048;

/// Куча ядра на порт `listen`, КиБ, когда их у программы несколько: шлюз
/// `wsos-out` держит на своём порту каждого приложения 32 запроса, по
/// соединению с приложением и получателем и потоку на каждый (112 КиБ), и
/// очередь порта (1 МиБ).
const LISTEN_HEAP_KIB: u32 = 32 * 112 + 1024;
/// И сверх портов, КиБ: свои потоки процесса и их соединения (у `wsos-out` —
/// отложенная доставка и обновление токенов). Без них последним из 32
/// запросов на соединение с получателем уже не хватало.
const LISTEN_BASE_KIB: u32 = 1024;

/// Умолчание терминатора TLS, КиБ: по ~64 КиБ на соединение — на 160 мест и
/// запас. На машине с малой кучей меньше ([`Manifest::heap_shares`]), с
/// большой ядро даёт больше.
pub const TLS_HEAP_KIB: u32 = 48 * 1024;

/// Дескрипторов терминатора TLS без ключа `fds`: на клиента их два.
pub const TLS_FDS: u32 = 4096;

/// Меньше этого умолчание программы с портом не бывает, КиБ: около восьми
/// соединений с входной точкой и потоки рантайма.
pub const MIN_SERVED_HEAP_KIB: u32 = 1024;

/// Наибольший `kernel_heap_kib`.
pub const MAX_KERNEL_HEAP_KIB: u32 = fields::range("program", "kernel_heap_kib").2;

/// Наибольший `cpu_percent`: 32 ядра.
pub const MAX_CPU_PERCENT: u32 = fields::range("program", "cpu_percent").2;

impl Manifest {
    /// Пределы памяти процессов при `pool_mib` МиБ, свободных для них: что
    /// не отдано ключами `memory_mib`, делят поровну процессы без ключа,
    /// считая экземпляры. Задания идут недолго и редко вместе, поэтому в
    /// расчёте умолчания они — один процесс, самый большой.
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
        let limit = |mib: u32| u64::from(if mib == 0 { default_mib } else { mib });
        let mut limits: Vec<u64> = keys.iter().map(|&mib| limit(mib)).collect();
        limits.sort_unstable();
        // Одно, до размера общего места заданий, уже посчитано.
        let counted = keys.last().map_or(0, |&mib| limit(mib));
        let scheduled = self.jobs.iter().filter(|j| j.schedule.is_some());
        let mut coinciding: Vec<u64> =
            scheduled.map(|j| limit(j.process.budget.memory_mib)).collect();
        coinciding.sort_unstable();
        if let Some(i) = coinciding.iter().rposition(|&mib| mib <= counted) {
            coinciding.remove(i);
        }
        MemoryPlan {
            default_mib,
            pool_mib,
            limits,
            coinciding,
        }
    }
}

impl Manifest {
    /// Сумма `tmp_mib` всех экземпляров и заданий, МиБ.
    pub fn tmp_claims_mib(&self) -> u64 {
        let programs = self.programs.iter().map(|p| (p.instances, &p.process));
        let jobs = self.jobs.iter().map(|j| (1, &j.process));
        let all = programs.chain(jobs);
        all.map(|(n, p)| u64::from(n) * u64::from(p.budget.tmp_mib)).sum()
    }

    /// Куча ядра, которую могут занять задания вместе, КиБ. Задания `before`
    /// одной программы идут по очереди и до её запуска: из них — самое большое.
    pub fn jobs_heap_kib(&self) -> u64 {
        let heap = |before: bool| {
            let of = move |j: &&Job| matches!(j.when, When::Before(_)) == before;
            let jobs = self.jobs.iter().filter(of);
            jobs.map(|j| u64::from(j.process.budget.kernel_heap_kib))
        };
        heap(false).sum::<u64>() + heap(true).max().unwrap_or(0)
    }

    /// Куча ядра экземпляра с портом и терминатора TLS без `kernel_heap_kib`,
    /// КиБ. Они делят то, что от кучи программ `heap_kib` остаётся после
    /// остальных: поровну, но терминатору, через который идут все клиенты, —
    /// до четверти кучи и [`TLS_HEAP_KIB`]. Программам без порта больше
    /// половины не достаётся. Экземпляру — до 1/16 кучи: одна программа
    /// всей не займёт, а на большой машине обслужит больше клиентов.
    pub fn heap_shares(&self, heap_kib: u64) -> (u32, u32) {
        let (mut fixed, mut background, mut sharing, mut tls) = (0, 0, 0, 0);
        for p in &self.programs {
            let n = u64::from(p.instances);
            let heap = n * u64::from(p.process.budget.kernel_heap_kib);
            if p.process.budget.kernel_heap_shared {
                if p.tls {
                    tls += n;
                } else {
                    sharing += n;
                }
            } else if p.port.is_some() || p.tls {
                fixed += heap;
            } else {
                background += heap;
            }
        }
        background += self.jobs_heap_kib();
        let left = heap_kib.saturating_sub(fixed + background.min(heap_kib / 2));
        let most = u32::try_from(heap_kib / 16)
            .unwrap_or(u32::MAX)
            .clamp(Budget::DEFAULT.kernel_heap_kib, MAX_KERNEL_HEAP_KIB);
        let share = |left: u64, n: u64| {
            u32::try_from(left / n.max(1))
                .unwrap_or(u32::MAX)
                .clamp(MIN_SERVED_HEAP_KIB, most)
        };
        if tls == 0 {
            return (share(left, sharing), TLS_HEAP_KIB);
        }
        let quarter = u32::try_from(heap_kib.min(left) / 4 / tls).unwrap_or(u32::MAX);
        let front = share(left, sharing + tls)
            .min(Budget::DEFAULT.kernel_heap_kib)
            .max(quarter.min(TLS_HEAP_KIB));
        let rest = left.saturating_sub(tls * u64::from(front));
        (share(rest, sharing), front)
    }
}

impl Manifest {
    /// Сколько ядро добавляет к умолчанию каждого экземпляра, который слушает
    /// только соседей, КиБ: поровну от того, что в куче `heap_kib` осталось
    /// после долей `share` и `front` ([`Manifest::heap_shares`]). Программы с
    /// портом ничего не теряют.
    pub fn listen_extra_kib(&self, heap_kib: u64, share: u32, front: u32) -> u32 {
        let (mut taken, mut growing) = (self.jobs_heap_kib(), 0);
        for p in &self.programs {
            let (n, b) = (u64::from(p.instances), &p.process.budget);
            let heap = match b.kernel_heap_shared {
                true if p.tls => front,
                true => share,
                false => b.kernel_heap_kib,
            };
            taken += n * u64::from(heap);
            growing += if b.kernel_heap_grows { n } else { 0 };
        }
        let left = heap_kib.saturating_sub(taken) / growing.max(1);
        u32::try_from(left).unwrap_or(u32::MAX)
    }
}

impl Budget {
    /// Куча экземпляра, который слушает только соседей, с добавкой `extra`:
    /// до 1/16 кучи программ `heap_kib`, как у программы с портом.
    pub fn grown_heap_kib(&self, extra: u32, heap_kib: u64) -> u32 {
        let most = u32::try_from(heap_kib / 16).unwrap_or(u32::MAX).min(MAX_KERNEL_HEAP_KIB);
        let own = self.kernel_heap_kib;
        own.saturating_add(extra).min(most.max(own))
    }

    /// Умолчания кучи ядра и дескрипторов, если ключей не было.
    /// `ports` — сколько портов программа слушает для соседей.
    fn settle_heap(&mut self, background: bool, served: bool, tls: bool, ports: usize) {
        if self.kernel_heap_kib == 0 {
            self.kernel_heap_shared = served;
            self.kernel_heap_grows = ports > 0;
            self.kernel_heap_kib = if background {
                BACKGROUND_HEAP_KIB
            } else if tls {
                TLS_HEAP_KIB
            } else {
                (ports as u32 * LISTEN_HEAP_KIB + LISTEN_BASE_KIB)
                    .clamp(Self::DEFAULT.kernel_heap_kib, MAX_KERNEL_HEAP_KIB)
            };
        }
        if self.fds == 0 {
            self.fds = if tls { TLS_FDS } else { Self::DEFAULT.fds };
        }
    }

    pub const DEFAULT: Self = Self {
        memory_mib: 0,
        kernel_heap_kib: 8192,
        kernel_heap_shared: false,
        kernel_heap_grows: false,
        threads: fields::default("program", "threads"),
        fds: fields::default("program", "fds"),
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
    area_of(ip, &SCOPES)
}

/// Частная сеть, в которую широкие правила `outbound` тоже не ведут: `*:443`
/// значит «интернет», а не соседние машины облака, их базы и панели. Адреса из
/// DNS сюда вести могут: имя в правиле владелец назвал сам.
pub fn private(ip: IpAddr) -> Option<Cidr> {
    area_of(ip, &PRIVATE)
}

fn area_of(ip: IpAddr, areas: &[Cidr]) -> Option<Cidr> {
    let ip = ip.to_canonical();
    if let Some(n) = areas.iter().find(|n| n.contains(ip)) {
        return Some(*n);
    }
    // Адрес IPv4 внутри IPv6 доведёт до него шлюз: NAT64 (`64:ff9b::/96`,
    // RFC 6052) и 6to4 (`2002::/16`, RFC 3056).
    let IpAddr::V6(v6) = ip else {
        return None;
    };
    let bits = v6.to_bits();
    let (shift, before) = if bits >> 32 == 0x64_ff9b << 64 {
        (0, 96)
    } else if bits >> 112 == 0x2002 {
        (80, 16)
    } else {
        return None;
    };
    let v4 = core::net::Ipv4Addr::from_bits((bits >> shift) as u32);
    let inner = areas.iter().find(|n| n.contains(v4.into()))?;
    Some(Cidr::around(ip, before + inner.prefix))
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
pub const SCOPES: [Cidr; 14] = [
    net4([127, 0, 0, 0], 8),
    net4([169, 254, 0, 0], 16),
    net4([0, 0, 0, 0], 8),
    net4([224, 0, 0, 0], 4),
    net4([255, 255, 255, 255], 32),
    // Метаданные облака вне link-local: Alibaba Cloud (`100.100.100.200`)
    // и AWS по IPv6 (`fd00:ec2::254`, аудит 2026-12-16, H9).
    net4([100, 100, 100, 200], 32),
    net6(0xfd00_0ec2 << 96 | 0x254, 128),
    // Azure: настройки машины, её сертификаты и DNS (к DNS ведёт своё правило).
    net4([168, 63, 129, 16], 32),
    // Метаданные по IPv6: Google Cloud (`fd20:ce::254`) и Oracle Cloud
    // (`fd00:c1::a9fe:a9fe`).
    net6(0xfd20_00ce << 96 | 0x254, 128),
    net6(0xfd00_00c1 << 96 | 0xa9fe_a9fe, 128),
    net6(1, 128),
    net6(0, 128),
    net6(0xfe80 << 112, 10),
    net6(0xff00 << 112, 8),
];

/// Области [`private`]: RFC 1918, адреса провайдера (RFC 6598), ULA и прежние
/// site-local.
const PRIVATE: [Cidr; 6] = [
    net4([10, 0, 0, 0], 8),
    net4([172, 16, 0, 0], 12),
    net4([192, 168, 0, 0], 16),
    net4([100, 64, 0, 0], 10),
    net6(0xfc00 << 112, 7),
    net6(0xfec0 << 112, 10),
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
        self.fits(false, ip, port, dns, resolves)
    }

    /// `named` — правило назвало свою частную сеть (`@private`): в ней широкое
    /// правило и значит её адреса.
    fn fits(
        &self,
        named: bool,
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
            // 127.0.0.1, метаданные облака на 169.254.169.254 и частную сеть.
            Rule::Addr { net, port: p } => {
                let area = scope(ip).or_else(|| private(ip).filter(|_| !named));
                let fits = match (net, area) {
                    (None, None) => true,
                    (None, Some(_)) => false,
                    (Some(n), None) => n.contains(ip),
                    (Some(n), Some(area)) => n.prefix >= area.prefix && n.contains(ip),
                };
                fits && p.is_none_or(|p| p == port)
            }
            Rule::Name { host, port: p } => p.is_none_or(|p| p == port) && resolves(host, ip),
            Rule::On { rule, .. } => rule.fits(true, ip, port, dns, resolves),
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
pub const MAX_NTP: usize = fields::most("", "ntp");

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

/// Список сетей ключа `key`.
pub(crate) fn nets(
    keys: &mut Keys,
    key: &'static str,
) -> Result<Vec<Cidr>, Error> {
    let mut out = Vec::new();
    let msg = keys.expect(key);
    if let Some((list, line)) = keys.list(key)? {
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
pub const MAX_EXTRA: usize = fields::most("", "ipv4_extra");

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
        n.address = Some(parsed.ok_or(keys.bad("ipv4_address", line))?);
    }
    if let Some((v, line)) = keys.string("ipv4_gateway")? {
        n.gateway = Some(ipv4(&v).ok_or(keys.bad("ipv4_gateway", line))?);
    }
    if let Some((list, line)) = keys.list("ipv4_extra")? {
        let msg = keys.expect("ipv4_extra");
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
        n.address6 = Some(parsed.ok_or(keys.bad("ipv6_address", line))?);
    }
    if let Some((v, line)) = keys.string("ipv6_gateway")? {
        let gateway =
            parse_ipv6(&v).filter(|a| !a.is_unspecified() && !a.is_loopback() && !a.is_multicast());
        n.gateway6 = Some(gateway.ok_or(keys.bad("ipv6_gateway", line))?);
        if n.address6.is_none() {
            return Err(Error {
                line,
                msg: "ipv6_gateway needs ipv6_address",
            });
        }
    }
    if let Some((list, line)) = keys.list("ipv6_extra")? {
        let msg = keys.expect("ipv6_extra");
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
        n.slaac_router = Some(router.ok_or(keys.bad("slaac_router", line))?);
        if !n.slaac {
            return Err(Error {
                line,
                msg: "slaac_router needs slaac",
            });
        }
    }
    if let Some((list, line)) = keys.list("dns")? {
        let msg = keys.expect("dns");
        for a in list {
            n.dns.push(parse_ip(&a).ok_or(Error { line, msg })?);
        }
    }
    n.dhcp = keys.flag("dhcp")?;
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
    /// Каталог, в котором процесс начинает (`workdir`); без ключа — `/`.
    pub workdir: Option<String>,
    /// Файлы логов в `/data` и предел на все вместе ([`logfiles`]).
    pub log_files: Vec<String>,
    pub log_files_mib: u32,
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
    /// Перезапуск и после кода 0: обработчик очереди, потеряв базу, выходит
    /// сам и рассчитывает, что его поднимут.
    pub restart_always: bool,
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
    /// Файлы `/files`, которые шлёт входная точка, браузер не исполняет от
    /// имени сайта: их прислали посетители.
    pub files_sandbox: bool,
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
    /// Срок готовности после запуска, с: подмена выпуска на ходу и перезапуск
    /// ждут не дольше.
    pub start_timeout_s: u32,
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
pub const STOP_TIMEOUT_S: u32 = fields::default("program", "stop_timeout_s");
pub const MAX_STOP_TIMEOUT_S: u32 = fields::range("program", "stop_timeout_s").2;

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

/// Что обещает о своём пользователе базы задание с ключом `sql`. Держит
/// обещание база: текста запроса ядро не разбирает.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sql {
    /// Только чтение: команда `sql`, группа прав `sql`.
    Read,
    /// И запись: команда `sql write`, группа прав `data`.
    Write,
}

impl Sql {
    pub fn name(self) -> &'static str {
        match self {
            Sql::Read => "read",
            Sql::Write => "write",
        }
    }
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
    /// Клиент базы для команды `sql`: запрос — на stdin, вывод — в сеанс.
    /// Команда `run` его не запускает.
    pub sql: Option<Sql>,
}

/// Наибольшее число повторов задания по расписанию.
pub const MAX_RETRIES: u32 = fields::range("job", "retries").2;

/// Срок задания по умолчанию и наибольший, с.
pub const JOB_TIMEOUT_S: u32 = fields::default("job", "timeout_s");
pub const MAX_JOB_TIMEOUT_S: u32 = fields::range("job", "timeout_s").2;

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
    /// перезапуск). Без ключа — 30000, а у блока с большим
    /// `proxy_read_timeout` — он; заданный ключ блок только сокращает.
    /// 0 — без срока (и без заголовка), но не дольше часа.
    pub deadline_ms: Option<u32>,
    /// Простой keep-alive клиента между запросами, с (`gateway_keepalive_s`,
    /// RESILIENCE Т2): как `keepalive_timeout` у nginx, больше простоя
    /// балансировщика перед машиной. Без ключа — 75.
    pub keepalive_s: Option<u32>,
}

/// Наибольший простой keep-alive клиента, с.
pub const MAX_KEEPALIVE_S: u32 = fields::range("", "gateway_keepalive_s").2;

/// Ключ, наименьшее и наибольшее значение.
pub const GATEWAY_RANGES: [(&str, u32, u32); 6] = [
    fields::range("", "gateway_rate_per_ip"),
    fields::range("", "gateway_burst_per_ip"),
    fields::range("", "gateway_conns_per_ip"),
    fields::range("", "gateway_limit_max"),
    fields::range("", "gateway_queue_wait_ms"),
    fields::range("", "gateway_deadline_ms"),
];

/// Порт консоли SSH без ключа `ssh_port`.
pub const SSH_PORT: u16 = fields::default("", "ssh_port") as u16;
/// Пределы значений.
pub const MAX_PROGRAMS: usize = 32;
pub const MAX_JOBS: usize = 32;
pub const MAX_INSTANCES: u16 = fields::range("program", "instances").2 as u16;
pub const MAX_CACHE_MIB: u32 = fields::range("", "cache_mib").2;
/// Секретов у процесса.
pub const MAX_SECRETS: usize = fields::most("program", "secrets");
/// Программ в `after`.
pub const MAX_AFTER: usize = fields::most("program", "after");
/// Путей в `code` и в `writable`.
pub const MAX_CODE_PATHS: usize = fields::most("program", "code");
/// Сетей в белом списке.
pub const MAX_NETS: usize = fields::most("program", "allow");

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
            if p.workdir.iter().any(hidden) {
                return Err(Error {
                    line: 0,
                    msg: "workdir: a directory in the code of another program",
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

    /// Долгие ответы, которые остановка программы оборвёт: срок ответа из
    /// манифеста больше `stop_timeout_s`. Готовые предупреждения.
    pub fn cut_answers(&self) -> Vec<String> {
        let mut longest = alloc::vec![0; self.programs.len()];
        for s in &self.servers {
            for d in s.locations.iter().map(|l| &l.directives).chain([&s.directives]) {
                let ms = d.proxy_read_timeout_ms.or(s.directives.proxy_read_timeout_ms);
                if let (Some(server::Action::Proxy(i)), Some(ms)) =
                    (d.action.as_ref().or(s.directives.action.as_ref()), ms)
                {
                    longest[*i] = ms.max(longest[*i]);
                }
            }
        }
        let common = match self.gateway.deadline_ms {
            Some(0) => 3_600_000,
            ms if self.servers.is_empty() => ms.unwrap_or(0),
            _ => 0,
        };
        let served = self.programs.iter().zip(longest).filter(|(p, _)| p.port.is_some());
        served
            .map(|(p, ms)| (p, ms.max(common) / 1000))
            .filter(|&(p, s)| s > p.stop_timeout_s)
            .map(|(p, s)| {
                let (name, stop) = (&p.process.name, p.stop_timeout_s);
                alloc::format!("{name}: answers may take {s} s, but a stop or a release cuts them after stop_timeout_s = {stop} s")
            })
            .collect()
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
            tls_port: 0,
            cache_mib: None,
            gateway: GatewayLimits::default(),
            ssh_port: SSH_PORT,
            ssh_allow: Vec::new(),
            ssh_keys: Vec::new(),
            http_allow: Vec::new(),
            trusted_proxies: Vec::new(),
            audit: false,
            precompress: true,
            trace_sample: None,
            ntp: None,
            log_mib: None,
            access_log_mib: 0,
            volume: false,
            tpm_required: false,
            encrypt: false,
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
            let mut keys = Keys::new(section);
            match section.kind.as_str() {
                "" => {
                    m.tls_port = keys.number("tls_port")? as u16;
                    m.ssh_port = keys.number("ssh_port")? as u16;
                    m.ssh_allow = nets(&mut keys, "ssh_allow")?;
                    if let Some((list, line)) = keys.list("ssh_keys")? {
                        m.ssh_keys = firstboot::sources(&list).ok_or(keys.bad("ssh_keys", line))?;
                    }
                    m.http_allow = nets(&mut keys, "http_allow")?;
                    m.trusted_proxies = nets(&mut keys, "trusted_proxies")?;
                    m.network = network(&mut keys)?;
                    m.audit = keys.flag("audit")?;
                    m.precompress = keys.flag("precompress")?;
                    m.trace_sample = keys.int("trace_sample")?.map(|(v, _)| v as u16);
                    if let Some((list, line)) = keys.list("ntp")? {
                        let parsed = list.iter().map(|s| NtpServer::parse(s)).collect();
                        m.ntp = Some(Option::ok_or(parsed, keys.bad("ntp", line))?);
                    }
                    m.volume = keys.flag("volume")?;
                    if let Some((_, line)) = keys.choice("tpm")? {
                        if !m.volume {
                            return Err(err(
                                line,
                                "tpm = \"required\" needs volume = true: the sealed key lives there",
                            ));
                        }
                        m.tpm_required = true;
                    }
                    m.encrypt = keys.flag("encrypt")?;
                    if m.encrypt && !m.tpm_required {
                        return Err(err(
                            keys.line("encrypt"),
                            "encrypt = true needs tpm = \"required\": the TPM keeps the key of the disks",
                        ));
                    }
                    if let Some((v, line)) = keys.string("acme_directory")? {
                        let ok = v.len() <= 256
                            && v.strip_prefix("https://").is_some_and(|r| !r.is_empty())
                            && v.bytes().all(|b| b.is_ascii_graphic());
                        if !ok {
                            return Err(keys.bad("acme_directory", line));
                        }
                        m.acme_directory = Some(v);
                    }
                    if let Some((v, line)) = keys.string("rules_reset")? {
                        let ok =
                            (1..=64).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_graphic());
                        if !ok {
                            return Err(keys.bad("rules_reset", line));
                        }
                        m.rules_reset = Some(v);
                    }
                    // До u32::MAX - 1: заголовок диска выпусков хранит
                    // значение плюс единицу (аудит 2026-12-14, п. 3.4).
                    m.data_format = keys.int("data_format")?.map(|(v, _)| v);
                    m.release_epoch = keys.int("release_epoch")?.map(|(v, _)| v);
                    if let Some((v, line)) = keys.string("wsos")? {
                        let v = needs::key(&v);
                        m.wsos = Some(v.ok_or(keys.bad("wsos", line))?);
                    }
                    if let Some((list, line)) = keys.list("release_target")? {
                        if !list.iter().all(|s| is_target(s)) {
                            return Err(keys.bad("release_target", line));
                        }
                        m.release_target = list;
                    }
                    m.log_mib = keys.int("log_mib")?.map(|(v, _)| v);
                    if let Some((v, l)) = keys.int("access_log_mib")? {
                        if v > 0 && !m.volume {
                            return Err(err(l, "access_log_mib: needs volume = true, the log is kept there"));
                        }
                        m.access_log_mib = v;
                    }
                    m.cache_mib = keys.int("cache_mib")?.map(|(v, _)| v);
                    let g = &mut m.gateway;
                    for (key, slot) in [
                        ("gateway_rate_per_ip", &mut g.rate_per_ip),
                        ("gateway_burst_per_ip", &mut g.burst_per_ip),
                        ("gateway_conns_per_ip", &mut g.conns_per_ip),
                        ("gateway_limit_max", &mut g.limit_max),
                        ("gateway_queue_wait_ms", &mut g.queue_wait_ms),
                        ("gateway_deadline_ms", &mut g.deadline_ms),
                        ("gateway_keepalive_s", &mut g.keepalive_s),
                    ] {
                        if let Some((v, line)) = keys.int(key)? {
                            if key == "gateway_deadline_ms" && (1..100).contains(&v) {
                                return Err(keys.bad(key, line));
                            }
                            *slot = Some(v);
                        }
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
                    let port_v = keys.int("port")?.map(|(v, _)| v as u16);
                    let instances = keys.number("instances")? as u16;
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
                                    .ok_or(keys.bad("listen", line))?,
                            );
                        }
                    }
                    let tls = keys.flag("tls")?;
                    if tls && (port_v.is_some() || instances > 1) {
                        return Err(err(section.line, "the TLS terminator has no gateway port"));
                    }
                    let files_sandbox = keys.flag("files_sandbox")?;
                    let restart = keys.flag("restart")?;
                    if !restart && (port_v.is_some() || tls) {
                            return Err(err(
                                section.line,
                                "a program with a port or tls is always restarted: restart = false is for programs without one",
                            ));
                    }
                    let restart_always = keys.flag("restart_always")?;
                    if restart_always && !restart {
                        return Err(err(section.line, "restart_always = true contradicts restart = false"));
                    }
                    let control = keys.choice("control")?.map(|(v, _)| match v {
                        "active" => ControlMode::Active,
                        _ => ControlMode::Shadow,
                    });
                    if control.is_some() && (tls || instances > 1) {
                        return Err(err(
                            section.line,
                            "the control process is one instance and not the TLS terminator",
                        ));
                    }
                    let seal = keys.flag("seal")?;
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
                                return Err(keys.bad("seal_keep", kline));
                            }
                            seal_keep.push(k);
                        }
                    }
                    let allow = nets(&mut keys, "allow")?;
                    if !allow.is_empty() && port_v.is_none() && !tls {
                        return Err(err(
                            section.line,
                            "allow is for a program with a port or the TLS terminator",
                        ));
                    }
                    let acme = keys.flag("acme")?;
                    if acme && (port_v.is_none() || instances > 1 || tls || control.is_some()) {
                        return Err(err(
                            section.line,
                            "the ACME client is one instance with a port (for HTTP-01), not tls or control",
                        ));
                    }
                    if acme && m.programs.iter().any(|p| p.acme) {
                        return Err(err(section.line, "one program with acme = true at most"));
                    }
                    let notify = keys.flag("notify")?;
                    if notify && (instances > 1 || tls || acme || control.is_some()) {
                        return Err(err(
                            section.line,
                            "the notifier is one instance, not tls, acme or control",
                        ));
                    }
                    if notify && m.programs.iter().any(|p| p.notify) {
                        return Err(err(section.line, "one program with notify = true at most"));
                    }
                    let stop_timeout_s = keys.number("stop_timeout_s")?;
                    let start_timeout_s = keys.number("start_timeout_s")?;
                    let stop_first = match keys.choice("replace")? {
                        None => !tls && !listen.is_empty(),
                        Some((_, line)) if tls => {
                            return Err(err(line, "replace: not for the TLS terminator"));
                        }
                        Some(("stop-first", _)) => true,
                        Some(_) if listen.is_empty() => false,
                        Some((_, line)) => {
                            return Err(err(
                                line,
                                "replace: two versions cannot share the listen ports: \"stop-first\"",
                            ));
                        }
                    };
                    let mut check = |key: &str| match keys.string(key)? {
                        Some((path, line)) => {
                            let ok = path.starts_with('/')
                                && path.len() <= 128
                                && path.bytes().all(|b| b.is_ascii_graphic());
                            if !ok || port_v.is_none() {
                                return Err(keys.bad(key, line));
                            }
                            Ok(Some(path))
                        }
                        None => Ok(None),
                    };
                    let health = check("health")?;
                    let ready = check("ready")?;
                    let config = match keys.list("config")? {
                        Some((list, l)) => release_paths(list)
                            .filter(|c| {
                                c.iter().all(|p| !p.contains(char::is_whitespace))
                                    && c.iter().all(|p| process.writable.iter().all(|w| !under(p, w)))
                                    && !c.contains(&process.command[0])
                            })
                            .ok_or(keys.bad("config", l))?,
                        None => Vec::new(),
                    };
                    let config_check = match keys.list("config_check")? {
                        Some((list, l)) => {
                            let ok = !config.is_empty()
                                && list.first().is_some_and(|c| c.starts_with('/'))
                                && list.first().is_some_and(|c| !under(c, "/data") && !under(c, "/tmp"));
                            ok.then_some(list).ok_or(keys.bad("config_check", l))?
                        }
                        None => Vec::new(),
                    };
                    let config_check_error = match keys.string("config_check_error")? {
                        Some((text, l)) => {
                            let ok = !config_check.is_empty() && (1..=128).contains(&text.len());
                            Some(ok.then_some(text).ok_or(keys.bad("config_check_error", l))?)
                        }
                        None => None,
                    };
                    let background = port_v.is_none() && !tls && listen.is_empty();
                    let served = port_v.is_some() || tls;
                    let ports = if served { 0 } else { listen.len() };
                    process.budget.settle_heap(background, served, tls, ports);
                    m.programs.push(Program {
                        process,
                        port: port_v,
                        instances,
                        listen,
                        tls,
                        restart,
                        restart_always,
                        control,
                        seal,
                        allow,
                        acme,
                        notify,
                        stop_timeout_s,
                        start_timeout_s,
                        health,
                        ready,
                        seal_keep,
                        stop_first,
                        config,
                        config_check,
                        config_check_error,
                        files_sandbox,
                    });
                }
                "job" => {
                    if m.jobs.len() >= MAX_JOBS {
                        return Err(err(section.line, "more than 32 jobs"));
                    }
                    let mut process = process(&section.name, &mut keys, section.line)?;
                    let before = keys.string("before")?;
                    process.budget.settle_heap(before.is_none(), false, false, 0);
                    let console = keys.flag("console")?;
                    let exclusive = match keys.choice("mode")? {
                        None => false,
                        Some((_, line)) if before.is_none() => {
                            return Err(err(line, "mode is for jobs with before = \"program\""));
                        }
                        Some((mode, _)) => mode == "exclusive",
                    };
                    let timeout_s = keys.number("timeout_s")?;
                    let schedule = match keys.string("schedule")? {
                        Some((_, line)) if before.is_some() => {
                            return Err(err(line, "schedule: not for jobs with before"));
                        }
                        Some((text, line)) => {
                            Some(schedule::Schedule::parse(&text).map_err(|msg| err(line, msg))?)
                        }
                        None => None,
                    };
                    if let (Some((_, line)), None) = (keys.int("retries")?, &schedule) {
                        return Err(err(line, "retries is for jobs with schedule"));
                    }
                    let retries = keys.number("retries")?;
                    let sql = match keys.choice("sql")? {
                        None => None,
                        // По расписанию и до программы запроса дать некому.
                        Some((_, line)) if !console || schedule.is_some() => {
                            return Err(err(line, "sql: needs console = true and no schedule"));
                        }
                        Some(("read", _)) => Some(Sql::Read),
                        Some(_) => Some(Sql::Write),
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
                        sql,
                    });
                }
                "signal" => {
                    let policy = m
                        .signals
                        .get_mut(&section.name)
                        .ok_or(err(section.line, "signals: bad-request, login-failed, breach"))?;
                    let mut last = section.line;
                    for (key, _, _) in signals::KEYS {
                        if let Some((v, line)) = keys.int(key)? {
                            policy.put(key, v);
                            if key == "soft_at" || key == "hard_at" {
                                last = line;
                            }
                        }
                    }
                    policy.ordered().map_err(|msg| err(last, msg))?;
                }
                "server" => {
                    if m.servers.len() >= server::MAX_SERVERS {
                        return Err(err(section.line, "more than 256 servers"));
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
                        return Err(err(section.line, "more than 512 locations"));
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

/// Общие ключи программы и задания.
fn process(name: &str, keys: &mut Keys, line: usize) -> Result<Process, Error> {
    let err = |line, msg| Error { line, msg };
    let (command, cline) = keys
        .list("command")?
        .ok_or(err(line, "command = [\"/path\", \"arg\", ...] is required"))?;
    if command.first().is_none_or(|p| !p.starts_with('/')) {
        return Err(keys.bad("command", cline));
    }
    let (pname, pline) = keys
        .string("profile")?
        .ok_or(err(line, "profile is required (see profile.rs)"))?;
    let file_locks = keys.flag("file_locks")?;
    let jit = keys.flag("jit")?;
    let mut profile = Some(&pname)
        .filter(|n| fields::PROFILES.contains(&n.as_str()))
        .and_then(|n| Profile::named(n, file_locks))
        .ok_or(err(pline, "unknown profile"))?;
    if jit {
        if profile.name != "python" {
            return Err(err(pline, "jit: only with profile = \"python\""));
        }
        profile.exec = true;
    }
    let mut outbound = Vec::new();
    if let Some((list, oline)) = keys.list("outbound")? {
        for r in list {
            outbound.push(Rule::parse(&r).ok_or(keys.bad("outbound", oline))?);
        }
    }
    let mut outbound_conns_to: Vec<(Rule, u32)> = Vec::new();
    if let Some((list, l)) = keys.list("outbound_conns_to")? {
        for s in list {
            let (rule, n) = s
                .rsplit_once('=')
                .and_then(|(r, n)| Some((Rule::parse(r)?, n.parse().ok().filter(|&n| n > 0)?)))
                .ok_or(keys.bad("outbound_conns_to", l))?;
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
                return Err(keys.bad("env", eline));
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
            return Err(keys.bad("timezone", tline));
        }
        if env.iter().any(|x: &String| x.starts_with("TZ=")) {
            return Err(err(tline, "timezone: TZ is also set in env"));
        }
        env.push(alloc::format!("TZ={tz}"));
    }
    // Куча ядра и дескрипторы без ключа — 0 до `settle_heap`: умолчание
    // зависит от портов.
    let mut budget = Budget {
        kernel_heap_kib: 0,
        fds: 0,
        ..Budget::DEFAULT
    };
    for (key, slot) in [
        ("memory_mib", &mut budget.memory_mib),
        ("kernel_heap_kib", &mut budget.kernel_heap_kib),
        ("threads", &mut budget.threads),
        ("fds", &mut budget.fds),
        ("cpu_percent", &mut budget.cpu_percent),
        ("outbound_kib_s", &mut budget.outbound_kib_s),
        ("response_kib_s", &mut budget.response_kib_s),
        ("outbound_conns", &mut budget.outbound_conns),
        ("outbound_conns_min", &mut budget.outbound_conns_min),
        ("tmp_mib", &mut budget.tmp_mib),
        ("data_mib", &mut budget.data_mib),
        ("data_files", &mut budget.data_files),
    ] {
        if let Some((v, _)) = keys.int(key)? {
            *slot = v;
        }
    }
    let files = keys.flag("files")?;
    let db = keys.flag("db")?;
    let no_files = "files_mib, files_count: only with files = true";
    for (key, slot, on, off) in [
        ("files_mib", &mut budget.files_mib, files, no_files),
        ("files_count", &mut budget.files_count, files, no_files),
        ("db_mib", &mut budget.db_mib, db, "db_mib: only with db = true"),
    ] {
        if let Some((v, l)) = keys.int(key)? {
            if !on {
                return Err(err(l, off));
            }
            *slot = v;
        }
    }
    let mut secrets = Vec::new();
    if let Some((list, sline)) = keys.list("secrets")? {
        for s in list {
            let ok = !s.is_empty()
                && s.len() <= 64
                && !s.starts_with('.')
                && s.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.')
                });
            if !ok || secrets.contains(&s) {
                return Err(keys.bad("secrets", sline));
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
                return Err(keys.bad("secret_env", sline));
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
        for a in list {
            if a == name || after.contains(&a) {
                return Err(err(aline, "after: other programs, each once"));
            }
            after.push(a);
        }
    }
    let data = match keys.string("data")? {
        Some((d, dline)) if !toml::is_name(&d) || d == name => {
            return Err(keys.bad("data", dline));
        }
        Some((d, _)) => Some(d),
        None => None,
    };
    let data_read_only = keys.flag("data_read_only")?;
    if data_read_only && data.is_none() {
        return Err(err(
            line,
            "data_read_only = true: needs data, the name of the program whose files it reads",
        ));
    }
    let code = match keys.list("code")? {
        Some((list, l)) => release_paths(list).ok_or(keys.bad("code", l))?,
        None => Vec::new(),
    };
    let workdir = match keys.string("workdir")? {
        Some((dir, _)) if dir == "/data" || dir == "/tmp" => Some(dir),
        Some((dir, l)) => {
            release_paths(alloc::vec![dir]).ok_or(keys.bad("workdir", l))?.pop()
        }
        None => None,
    };
    let writable = match keys.list("writable")? {
        Some((list, l)) => release_paths(list)
            .filter(|w| {
                // Вложенные: вторая копия закрывала бы часть первой.
                w.iter().all(|a| w.iter().all(|b| a == b || !under(a, b)))
            })
            .ok_or(keys.bad("writable", l))?,
        None => Vec::new(),
    };
    let log_files = match keys.list("log_files")? {
        Some((_, l)) if data_read_only => {
            return Err(err(l, "log_files: the program may only read /data (data_read_only)"));
        }
        Some((list, l)) => logfiles::list(list).ok_or(keys.bad("log_files", l))?,
        None => Vec::new(),
    };
    let log_files_mib = match keys.int("log_files_mib")? {
        Some((_, l)) if log_files.is_empty() => {
            return Err(err(l, "log_files_mib: only with log_files"));
        }
        Some((v, _)) => v,
        None => logfiles::DEFAULT_MIB,
    };
    let machine_stats = keys.flag("machine_stats")?;
    let noexec = keys.flag("noexec")?;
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
        workdir,
        log_files,
        log_files_mib,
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

/// Пути выпуска (`code`, `workdir`, `writable`): канонические, без повторов и не там,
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
    (unique && list.iter().all(ok)).then_some(list)
}

/// Ключи секции: каждый берётся по имени, неизвестный — ошибка. Тип, границы
/// и значение по умолчанию — из таблицы [`fields`].
pub(crate) struct Keys<'a> {
    kind: &'a str,
    entries: &'a [Entry],
    used: Vec<bool>,
}

/// Разбор читает ключ не так, как он описан в таблице: ошибка сборки, её
/// показывает любой тест такой секции.
const UNLISTED: &str = "internal error: the key is not in the table of fields (fields.rs)";

impl<'a> Keys<'a> {
    pub(crate) fn new(section: &'a toml::Section) -> Self {
        Self {
            kind: &section.kind,
            entries: &section.entries,
            used: alloc::vec![false; section.entries.len()],
        }
    }

    fn field(&self, key: &str) -> Result<&'static Field, Error> {
        fields::find(self.kind, key).ok_or(Error { line: 0, msg: UNLISTED })
    }

    /// Что ожидается в ключе: текст ошибки.
    pub(crate) fn expect(&self, key: &str) -> &'static str {
        fields::find(self.kind, key).map_or(UNLISTED, |f| f.expect)
    }

    /// Ошибка: значение ключа в строке `line` не то.
    pub(crate) fn bad(&self, key: &str, line: usize) -> Error {
        Error { line, msg: self.expect(key) }
    }

    fn take(&mut self, key: &str) -> Option<&'a Entry> {
        let i = self.entries.iter().position(|e| e.key == key)?;
        self.used[i] = true;
        Some(&self.entries[i])
    }

    /// Строка ключа; 0 — его нет.
    fn line(&self, key: &str) -> usize {
        self.entries.iter().find(|e| e.key == key).map_or(0, |e| e.line)
    }

    /// Целое в границах таблицы.
    pub(crate) fn int(&mut self, key: &str) -> Result<Option<(u32, usize)>, Error> {
        let field = self.field(key)?;
        let Kind::Int { min, max } = field.kind else {
            return Err(Error { line: 0, msg: UNLISTED });
        };
        let Some(e) = self.take(key) else { return Ok(None) };
        let Value::Int(v) = e.value else {
            return Err(Error { line: e.line, msg: "expected an integer" });
        };
        match u32::try_from(v) {
            Ok(v) if (min..=max).contains(&v) => Ok(Some((v, e.line))),
            _ => Err(Error { line: e.line, msg: field.expect }),
        }
    }

    /// Целое, а без ключа — значение таблицы.
    pub(crate) fn number(&mut self, key: &str) -> Result<u32, Error> {
        match (self.int(key)?, self.field(key)?.default) {
            (Some((v, _)), _) => Ok(v),
            (None, Without::Int(v)) => Ok(v),
            _ => Err(Error { line: 0, msg: UNLISTED }),
        }
    }

    pub(crate) fn bool(&mut self, key: &str) -> Result<Option<bool>, Error> {
        if self.field(key)?.kind != Kind::Bool {
            return Err(Error { line: 0, msg: UNLISTED });
        }
        match self.take(key) {
            None => Ok(None),
            Some(Entry { value: Value::Bool(v), .. }) => Ok(Some(*v)),
            Some(e) => Err(Error { line: e.line, msg: "expected true or false" }),
        }
    }

    /// Да или нет, а без ключа — значение таблицы.
    pub(crate) fn flag(&mut self, key: &str) -> Result<bool, Error> {
        match (self.bool(key)?, self.field(key)?.default) {
            (Some(v), _) => Ok(v),
            (None, Without::Bool(v)) => Ok(v),
            _ => Err(Error { line: 0, msg: UNLISTED }),
        }
    }

    fn text(&mut self, key: &str) -> Result<Option<(&'a str, usize)>, Error> {
        match self.take(key) {
            None => Ok(None),
            Some(Entry { value: Value::Str(v), line, .. }) => Ok(Some((v, *line))),
            Some(e) => Err(Error { line: e.line, msg: "expected a string" }),
        }
    }

    /// Одно из слов таблицы.
    pub(crate) fn choice(&mut self, key: &str) -> Result<Option<(&'static str, usize)>, Error> {
        let field = self.field(key)?;
        let Kind::Choice(words) = field.kind else {
            return Err(Error { line: 0, msg: UNLISTED });
        };
        let Some((v, line)) = self.text(key)? else { return Ok(None) };
        match words.iter().find(|w| **w == v) {
            Some(word) => Ok(Some((word, line))),
            None => Err(Error { line, msg: field.expect }),
        }
    }

    pub(crate) fn string(&mut self, key: &str) -> Result<Option<(String, usize)>, Error> {
        if !matches!(self.field(key)?.kind, Kind::Text(_)) {
            return Err(Error { line: 0, msg: UNLISTED });
        }
        Ok(self.text(key)?.map(|(v, line)| (v.into(), line)))
    }

    /// Список строк; сколько их, проверено.
    pub(crate) fn list(&mut self, key: &str) -> Result<Option<(Vec<String>, usize)>, Error> {
        let field = self.field(key)?;
        let Kind::List { min, max, .. } = field.kind else {
            return Err(Error { line: 0, msg: UNLISTED });
        };
        match self.take(key) {
            None => Ok(None),
            Some(Entry { value: Value::List(v), line, .. }) => {
                if !(min..=max).contains(&v.len()) {
                    return Err(Error { line: *line, msg: field.expect });
                }
                Ok(Some((v.clone(), *line)))
            }
            Some(e) => Err(Error { line: e.line, msg: "expected a list of strings" }),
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
