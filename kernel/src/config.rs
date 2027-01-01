//! Конфигурация 0.1: сеть и лимиты.

use core::net::IpAddr;

use smoltcp::wire::Ipv4Address;

/// Адрес получается по DHCP (NAT VirtualBox, user-сеть QEMU и Hetzner Cloud
/// его раздают). Если за `DHCP_TIMEOUT_MS` ответа нет, берётся статический
/// адрес ниже — тот же, что раздают NAT VirtualBox и QEMU.
pub const DHCP_TIMEOUT_MS: u64 = 5_000;
pub const STATIC_IPV4_ADDRESS: Ipv4Address = Ipv4Address::new(10, 0, 2, 15);
pub const STATIC_IPV4_PREFIX_LEN: u8 = 24;
pub const STATIC_IPV4_GATEWAY: Ipv4Address = Ipv4Address::new(10, 0, 2, 2);
/// DNS-сервер при статическом адресе: сервер NAT QEMU и VirtualBox.
pub const STATIC_DNS: Ipv4Address = Ipv4Address::new(10, 0, 2, 3);
pub const HTTP_PORT: u16 = 8080;

/// Обработчики HTTP: столько соединений обслуживается одновременно.
pub const MAX_CONNECTIONS: usize = 8;
/// Очередь принятых соединений, ждущих свободный обработчик. Каждому месту
/// очереди нужен свой сокет с буферами TCP. Сверх этого соединения сбрасываются.
pub const ACCEPT_BACKLOG: usize = 8;
pub const TCP_RX_BUFFER: usize = 4 * 1024;
/// Буфер отправки сокета: потолок данных в пути на соединение. 256 КиБ —
/// 0,84–1,1 ГБ/с одному клиенту внутри VPC (64 КиБ — 0,47–0,68). Несколько
/// клиентов разом на m7i-flex упираются в предел машины по пакетам; потери
/// чинят Reno, NewReno и проба хвоста (vendor/README.md) — без
/// таймаутов повтора. Берётся по требованию (`TX_LAZY`): 16
/// сокетов служебного порта — до 4 МиБ, их резервирует запас ядра
/// (`memory::service_tx_reserve`). `WSOS_TCP_TX_KIB=N` при сборке — N КиБ
/// (A/B на стенде).
pub const TCP_TX_BUFFER: usize = match option_env!("WSOS_TCP_TX_KIB") {
    Some(s) => crate::smp::parse_u64(s) as usize * 1024,
    None => 256 * 1024,
};
pub const HTTP_BUFFER: usize = 2 * 1024;
/// Буферы одного слота соединения, байт, — наибольший объём. Приёма и HTTP
/// выделяются при старте; отправки — по требованию (`TX_LAZY`): на время
/// ответа, пока клиент не подтвердил данные.
pub const BUFFERS_PER_CONNECTION: usize = TCP_RX_BUFFER + TCP_TX_BUFFER + HTTP_BUFFER;

pub const HEADER_TIMEOUT_MS: u64 = 5_000;
/// Входная точка: сколько ждать первого байта в новом соединении
/// (`wsos_gateway::Config::first_byte_ms`). Молчащие вытесняются, когда мест не
/// хватает (`EVICT_IDLE_MS`).
pub const FIRST_BYTE_MS: u64 = 15_000;
/// Простой keep-alive клиента между запросами до первого байта следующего
/// (RESILIENCE Т2): больше простоя балансировщиков и CDN (AWS ALB — 60 с,
/// nginx `keepalive_timeout` — 75 с), иначе запрос в соединение, которое
/// входная точка как раз закрыла, даёт 502 у балансировщика. Манифест —
/// `gateway_keepalive_s`. Под давлением (больше 3/4 обработчиков) —
/// [`HEADER_PRESSURE_MS`], молчащие вытесняются (`EVICT_IDLE_MS`).
pub const KEEPALIVE_IDLE_MS: u64 = 75_000;
/// Срок заголовка входной точки, когда занято больше 3/4 обработчиков (С6,
/// этап 18): slowloris с нескольких адресов шлёт по байту в секунду, и
/// вытеснение «после 1 с тишины» его не видит. Под давлением недочитанный
/// заголовок живёт 1 с, а не 5.
pub const HEADER_PRESSURE_MS: u64 = 1_000;
/// Сколько ждать хоть какого-то продвижения записи (клиент не читает совсем).
pub const WRITE_PROGRESS_TIMEOUT_MS: u64 = 10_000;
/// Срок одной записи сервера ядра: полный буфер на наименьшей допустимой
/// скорости, с запасом.
pub const WRITE_TIMEOUT_MS: u64 =
    SEND_STALL_MS * 2 + TCP_TX_BUFFER as u64 * 1000 / MIN_SEND_RATE;
/// Сколько ждать FIN клиента после того, как он подтвердил весь ответ.
pub const CLOSE_LINGER_MS: u64 = 2_000;

/// Период вывода счётчиков в COM1.
pub const METRICS_LOG_PERIOD_MS: u64 = 10_000;

/// Порт AHCI с диском контента (порт 0 — загрузочный диск).
pub const CONTENT_PORT: usize = 1;

/// Кэш блоков диска сайта в памяти (только для диска AHCI: ramdisk и так в памяти).
pub const CACHE_SIZE_MIB: usize = 32;
/// Сколько читать с диска при промахе кэша (упреждающее чтение), КиБ.
/// Не больше буфера команды AHCI (64 КиБ), чтобы окно читалось одной командой.
pub const CACHE_READ_AHEAD_KIB: usize = 64;

// Базовая защита от перегрузки немногими клиентами.

// Лимиты на IP не применяются к текущему шлюзу (`net::gateway`). За NAT
// (VirtualBox, user-сеть QEMU) все клиенты приходят с его адреса, и лимит на IP
// стал бы общим. В маршрутизируемой сети (Hetzner) шлюз сам соединений не
// открывает, клиенты приходят со своих адресов, и исключение ничего не меняет.
// Лимиты проверяются без NAT: `tools/test-guard.sh`.

/// Соединений с одного IP (включая полуоткрытые и ждущие в очереди).
pub const PER_IP_MAX_CONNECTIONS: usize = 4;
/// Мест в очереди терминатора TLS, если их хватает в четверти его
/// `kernel_heap_kib`; одному адресу — не больше трёх четвертей. Приходят и
/// посредники (CDN, общий NAT) с десятками соединений разом: при 16 местах из
/// 32 часть из 48 одновременных соединений одного адреса получала сброс, пока
/// терминатор занят рукопожатиями. Сколько держать дальше, решает он сам
/// (`MAX_CONNS_PER_IP`).
pub const TLS_BACKLOG: usize = 64;
/// Соединение, которое молчит столько, закрывается, если в очереди того же
/// пула ждут другие, а все обработчики заняты (вытеснение простаивающих
/// keep-alive и медленных клиентов, находка 10).
pub const EVICT_IDLE_MS: u64 = 1_000;
/// Лимиты на IP к текущему шлюзу не применяются, только если ядро собрано с
/// `WSOS_TRUST_GATEWAY=1` (NAT QEMU и VirtualBox: все клиенты с адреса шлюза).
/// На сервере без NAT шлюз сам соединений не открывает, а за прокси или NAT
/// исключение сделало бы «доверенными» всех (находка 11).
pub const TRUST_GATEWAY: bool = match option_env!("WSOS_TRUST_GATEWAY") {
    Some(v) => v.len() == 1 && v.as_bytes()[0] == b'1',
    None => false,
};
/// Тестовая сборка (`WSOS_TEST_ROUTES=1`, по умолчанию в `tools/build.sh`):
/// маршрут `/test/stream` (поток до 1 ГиБ) и `/metrics` с любого адреса. В
/// рабочей сборке (`tools/hetzner.sh deploy`) `/test/stream` нет, а счётчики —
/// только доверенным адресам (loopback) и в консоли SSH (находка 16).
pub const TEST_ROUTES: bool = match option_env!("WSOS_TEST_ROUTES") {
    Some(v) => v.len() == 1 && v.as_bytes()[0] == b'1',
    None => false,
};
/// Встроенный сервер HTTP на [`HTTP_PORT`] — только в тестовой сборке или по
/// `WSOS_BUILTIN_HTTP=1`: он разбирает запросы в ядре, и ошибка в разборе
/// была бы ошибкой ядра. На рабочей машине HTTP разбирает процесс кольца 3:
/// здоровье — `/.wsos/healthz`, счётчики — SSH.
pub const BUILTIN_HTTP: bool = TEST_ROUTES
    || match option_env!("WSOS_BUILTIN_HTTP") {
        Some(v) => v.len() == 1 && v.as_bytes()[0] == b'1',
        None => false,
    };
/// Доверенные сети для замеров (`WSOS_TRUST_NET=a.b.c.d/длина[,x:y::/длина]`
/// при сборке): лимиты на IP к их адресам не применяются, как к шлюзу при
/// `WSOS_TRUST_GATEWAY=1`. Действует только в тестовой сборке
/// ([`TEST_ROUTES`]): замер с одного клиента в той же подсети
/// (`tools/aws-bench.sh`) иначе меряет защиту, а не сервер. Неверная запись —
/// нет такой сети.
pub fn in_trusted_net(addr: IpAddr) -> bool {
    TEST_ROUTES
        && option_env!("WSOS_TRUST_NET")
            .is_some_and(|nets| nets.split(',').any(|net| in_net(addr, net) == Some(true)))
}

/// Подмена служб облака для проверки на стенде
/// (`WSOS_CLOUD_TEST=a.b.c.d:порт` при сборке): метаданные и сервер Azure
/// спрашиваются там. Только в тестовой сборке ([`TEST_ROUTES`]): у OpenVMM
/// гость до адресов 169.254.169.254 и 168.63.129.16 не дотянется.
pub fn cloud_test() -> Option<core::net::SocketAddr> {
    TEST_ROUTES
        .then(|| option_env!("WSOS_CLOUD_TEST")?.parse().ok())
        .flatten()
}

fn in_net(addr: IpAddr, net: &str) -> Option<bool> {
    let (base, len) = net.split_once('/')?;
    let (a, b, width) = match (addr, base.parse().ok()?) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (a.to_bits().into(), b.to_bits().into(), 32),
        (IpAddr::V6(a), IpAddr::V6(b)) => (a.to_bits(), b.to_bits(), 128),
        _ => return Some(false),
    };
    let host = len
        .parse()
        .ok()
        .and_then(|len| u32::checked_sub(width, len))?;
    let prefix = |v: u128| v.checked_shr(host).unwrap_or(0);
    Some(prefix(a) == prefix(b))
}

/// Сколько ждать завершения рукопожатия (ACK клиента на SYN-ACK), когда
/// полуоткрытых в пуле много (не меньше восьмой части).
pub const SYN_TIMEOUT_MS: u64 = 3_000;
/// То же, пока их мало: на пути с потерями клиент повторяет SYN через 1, 3 и
/// 7 с (Linux — через 1, 2, 3, 4, 5 и 7).
pub const SYN_TIMEOUT_CALM_MS: u64 = 20_000;

/// Запросов в секунду с одного IP и допустимый всплеск; сверх — `429`.
pub const REQUESTS_PER_SEC: u64 = 20;
pub const REQUEST_BURST: u64 = 40;
/// Адресов в таблице лимита запросов (на таблицу; около 24 байт на место).
/// Вытесняется только простаивающий адрес; при нехватке мест новые адреса
/// делят общее ведро (`wsos_web::admission::RateTable`).
pub const RATE_TABLE_SIZE: usize = 4096;

/// Мест в таблице частот на машине с этой кучей (С8, этап 18): ботнет из
/// десятков тысяч адресов не должен делить одно ведро с первыми посетителями.
/// Две таблицы занимают около 3% кучи (место ~32 байта); не меньше
/// `RATE_TABLE_SIZE`, не больше 262144.
pub fn rate_table_size() -> usize {
    ((crate::memory::heap_base() / 2048) as usize).clamp(RATE_TABLE_SIZE, 262_144)
}

/// Минимальная средняя скорость, с которой клиент забирает ответ, байт/с.
/// Проверяется по окнам: за каждые `SEND_RATE_WINDOW_MS` времени, проведённого
/// в ожидании места в буфере отправки, клиент должен забрать не меньше
/// `MIN_SEND_RATE * окно` байт, иначе соединение сбрасывается.
pub const MIN_SEND_RATE: u64 = 2 * 1024;
pub const SEND_RATE_WINDOW_MS: u64 = 10_000;
/// Клиент, не забравший ни байта ответа за это время (нулевое окно, пропал),
/// сбрасывается: иначе запись ждала бы вечно и держала место входной точки.
pub const SEND_STALL_MS: u64 = 10_000;
/// Сколько данные соединения ждут подтверждения без продвижения, потом оно
/// рвётся: примерно столько же у Linux (`tcp_retries2` = 15). Клиентов входной
/// точки раньше рвёт она сама, а собеседника, к которому подключилась
/// программа, — только этот срок: keep-alive видит, что он отвечает.
/// `WSOS_TCP_UNACKED_S=N` при сборке — `N` секунд (`tools/test-keepalive.sh`).
pub const TCP_UNACKED_S: u64 = match option_env!("WSOS_TCP_UNACKED_S") {
    Some(s) => crate::smp::parse_u64(s),
    None => 924,
};
/// То же, но от клиента нет ни одного пакета или окно у него открыто, а мест
/// хватает: связь оборвалась или теряет пакеты.
/// Повторы идут всё реже (после 6-й секунды — на 12-й и 25-й), и за 10 с обрыв
/// в 7 с соединения не пережило бы, хотя связь давно вернулась.
pub const SILENT_STALL_MS: u64 = 30_000;
/// Минимальная средняя скорость тела запроса, байт/с (после первых
/// `SEND_RATE_WINDOW_MS`): тело по байту раз в секунду иначе держало бы
/// место входной точки сколько угодно.
pub const MIN_BODY_RATE: u64 = 2 * 1024;
/// Запись ведущего промаха кэша своему клиенту дольше этого — заполнение
/// отпускается (см. `gateway::exchange`).
pub const CACHE_SLOW_LEADER_MS: u64 = 1_000;

/// Ответов на ping в секунду (на все адреса вместе) и всплеск: с запасом к
/// пределу одного адреса (`net/icmp.rs`), иначе пять чужих адресов отбирали
/// бы ответы у проверок доступности.
pub const ICMP_ECHO_PER_SEC: u64 = 100;
pub const ICMP_ECHO_BURST: u64 = 100;

// Входная точка (`gateway.rs`): внешние порты программ обслуживает ядро.
/// Предел одновременных запросов входной точки к программе (наибольший у
/// реактивного контура, `gw_limit_max`), на все экземпляры вместе, — столько
/// есть у каждой, у программы со многими экземплярами больше
/// ([`gateway_slots`]). Было 32: шести
/// экземплярам Bun доставалось по пять запросов, и каждый простаивал больше
/// половины времени, пока запросы ждали в очереди контура (shop.js на 8
/// ядрах: 4 879 запросов в секунду при 32, 6 817 при 64, этап 11а).
pub const GATEWAY_SLOTS: usize = 128;
/// Предел без ключа `gateway_limit_max`: по 32 на экземпляр самой широкой
/// программы, но не больше половины обработчиков — вторая остаётся очереди и
/// простаивающим соединениям.
pub fn gateway_slots() -> usize {
    let conns = gateway_conns();
    let wide = 32 * crate::apps::most_instances();
    wide.clamp(GATEWAY_SLOTS, GATEWAY_SLOTS.max(conns / 2)).min(conns)
}
/// Установленных соединений, ждущих обработчик.
pub const GATEWAY_BACKLOG: usize = 32;
/// Обработчики входной точки на порт — одновременно обслуживаемые
/// соединения клиентов (keep-alive держит обработчик всё соединение): на
/// пулы всех портов — четверть кучи ядра, по `GATEWAY_CONN_COST` на
/// соединение, от 64 до 4 096 на порт. На CCX23 (16 ГБ, куча 512 МиБ) с
/// одной программой — 4 096, с двумя — 2 730; на 4 ГБ (128 МиБ) — 1 365 и 682.
/// Порты входной точки — программы с портом, а с доменами — один порт HTTP
/// (`apps::gateway_ports`).
///
/// Сокет пула без соединения — ~9 КиБ (замер в QEMU: буфер приёма 8 КиБ и
/// сокет); принятое соединение — ещё задача обработчика, 12 КиБ (её
/// порождает задача приёма, `gateway::acceptor`), итого ~21 КиБ: расчёт —
/// на все соединения сразу. Буфер отправки 64 КиБ берётся только на время
/// ответа (`net/txbuf.rs`). Сокеты, таймеры, задачи и очередь
/// контура ищутся без обхода, поэтому тысячи соединений не замедляют
/// остальные (этап 11а: 4 096 против 1 024 — короткие запросы на равных).
///
/// `WSOS_GATEWAY_CONNS=N` при сборке — ровно `N` (тест вытеснения: с одного
/// адреса не больше 48 соединений, и занять 64 обработчика ему нечем).
pub fn gateway_conns() -> usize {
    if let Some(n) = option_env!("WSOS_GATEWAY_CONNS").and_then(|s| s.parse().ok()) {
        return n;
    }
    let ports = crate::apps::gateway_ports().max(1) as u64;
    ((crate::memory::heap_base() / 4 / (ports * GATEWAY_CONN_COST)) as usize).clamp(64, 4096)
}
/// Куча на принятое соединение входной точки при расчёте пула (замер — ~21 КиБ).
const GATEWAY_CONN_COST: u64 = 24 * 1024;
/// Буферы TCP соединения клиента (пул) и соединения с программой (на запрос).
pub const GATEWAY_RX_BUFFER: usize = 8 * 1024;
/// До скольких байт растёт буфер приёма соединения с клиентом, который шлёт
/// много подряд (`net/txbuf.rs`): за время пути клиент передаёт не больше окна,
/// и с 8 КиБ при 50 мс загрузка шла бы 160 КБ/с. `WSOS_RX_GROW_KIB=0` при
/// сборке — не растёт (A/B на стенде).
pub const RX_GROW: usize = match option_env!("WSOS_RX_GROW_KIB") {
    Some(s) => crate::smp::parse_u64(s) as usize * 1024,
    None => 256 * 1024,
};
/// До скольких байт он растёт у дальнего клиента, которого держит окно: с
/// 256 КиБ при 60 мс загрузка шла не быстрее 35 Мбит/с. Больше [`RX_SHARED`] —
/// пока таких мало (`net/txbuf.rs`). `WSOS_RX_WIDE_KIB=0` при сборке — не растёт
/// (A/B на стенде).
pub const RX_WIDE: usize = match option_env!("WSOS_RX_WIDE_KIB") {
    Some(s) => crate::smp::parse_u64(s) as usize * 1024,
    None => 8192 * 1024,
};
/// Широкий буфер приёма, когда далёких загрузок много: каждая присылает своё
/// окно одной пачкой, а буферов у карты на всех около 6 МиБ. На c3-standard-4
/// восемь загрузок с 8 МиБ при 20 мс шли 2,9 Гбит/с с потерями, с 2 МиБ —
/// 3,6 Гбит/с без них; одна — 0,87 и 0,51 Гбит/с.
pub const RX_SHARED: usize = 2048 * 1024;
/// Буфер шире [`RX_SHARED`] берётся, пока все вместе — не больше этого.
pub const RX_WIDE_TOTAL: usize = 16 << 20;
/// До скольких байт растёт буфер приёма соединения программы с другой машиной
/// (`user/socket.rs`): большая выборка из базы, поток сообщений очереди. С
/// постоянными 32 КиБ при 20 мс шло 1,6 МБ/с. `WSOS_OUT_RX_GROW_KIB=0` при
/// сборке — не растёт (A/B на стенде).
pub const OUT_RX_GROW: usize = match option_env!("WSOS_OUT_RX_GROW_KIB") {
    Some(s) => crate::smp::parse_u64(s) as usize * 1024,
    None => RX_GROW,
};
/// И до скольких — у дальней машины, которую держит окно. 100 МБ из PostgreSQL
/// при 20 мс (Hetzner Networks, декабрь 2026): с 2 МиБ — 1,25 с, с 4 МиБ — 0,89 с,
/// у Ubuntu — 0,98 с.
pub const OUT_RX_WIDE: usize = match option_env!("WSOS_OUT_RX_WIDE_KIB") {
    Some(s) => crate::smp::parse_u64(s) as usize * 1024,
    None => 4096 * 1024,
};
/// `WSOS_GATEWAY_TX_KIB=N` при сборке — `N` КиБ (A/B на стенде).
pub const GATEWAY_TX_BUFFER: usize = match option_env!("WSOS_GATEWAY_TX_KIB") {
    Some(s) => crate::smp::parse_u64(s) as usize * 1024,
    None => 64 * 1024,
};
/// До скольких байт растёт буфер отправки соединения с клиентом, когда ответ
/// в [`GATEWAY_TX_BUFFER`] не уместился (`net/txbuf.rs`). С 256 КиБ отдачу
/// файла в 1 МиБ по быстрой сети держал он сам: с 512 — на 15–18 % быстрее, а
/// с 1 МиБ — не быстрее. `WSOS_TX_GROW_KIB=0` при сборке — не растёт (A/B на стенде).
pub const TX_GROW: usize = match option_env!("WSOS_TX_GROW_KIB") {
    Some(s) => crate::smp::parse_u64(s) as usize * 1024,
    None => 512 * 1024,
};
/// До скольких байт он растёт у дальнего клиента, когда отправку держит сам:
/// за время пути уходит не больше буфера. 1 МиБ и место под заголовки: без него
/// хвост ответа в 1 МиБ ждал бы первого ACK — лишний круг. `WSOS_TX_WIDE_KIB=0` при сборке —
/// не растёт (A/B на стенде).
pub const TX_WIDE: usize = match option_env!("WSOS_TX_WIDE_KIB") {
    Some(s) => crate::smp::parse_u64(s) as usize * 1024,
    None => 1280 * 1024,
};
/// До скольких байт растёт буфер отправки соединения программы с другой машиной
/// (`user/socket.rs`): большой `INSERT`, поток сообщений в очередь. С постоянными
/// 64 КиБ при 20 мс уходило 3 МБ/с. `WSOS_OUT_TX_GROW_KIB=0` при сборке — не
/// растёт (A/B на стенде).
pub const OUT_TX_GROW: usize = match option_env!("WSOS_OUT_TX_GROW_KIB") {
    Some(s) => crate::smp::parse_u64(s) as usize * 1024,
    None => TX_GROW,
};
/// И до скольких — у дальней машины, когда отправку держит сам буфер; столько же,
/// сколько у приёма ([`OUT_RX_WIDE`]).
pub const OUT_TX_WIDE: usize = match option_env!("WSOS_OUT_TX_WIDE_KIB") {
    Some(s) => crate::smp::parse_u64(s) as usize * 1024,
    None => 4096 * 1024,
};
/// Такой буфер — и соседней машине, когда одна запись вдвое больше
/// [`OUT_TX_GROW`]: программа платит за каждую неполную (Bun сдвигает весь
/// остаток запроса). `WSOS_OUT_TX_BULK=0` при сборке — только дальней (A/B).
pub const OUT_TX_BULK: bool = match option_env!("WSOS_OUT_TX_BULK") {
    Some(s) => crate::smp::parse_u64(s) != 0,
    None => true,
};
/// Пишущего будит место не меньше этого (и не больше четверти буфера), а не
/// каждое подтверждение: иначе в сокет идут крохи, а хост обрабатывает каждый
/// кадр отдельно. `WSOS_TX_LOW_KIB=0` при сборке — каждое (A/B на стенде).
pub const TX_LOW: usize = match option_env!("WSOS_TX_LOW_KIB") {
    Some(s) => crate::smp::parse_u64(s) as usize * 1024,
    None => 48 * 1024,
};
/// Буфер отправки сокетов пулов — по требованию (`net/txbuf.rs`);
/// `WSOS_NET_TX_LAZY=0` при сборке — постоянный, как раньше (A/B).
pub const TX_LAZY: bool = match option_env!("WSOS_NET_TX_LAZY") {
    Some(s) => crate::smp::parse_u64(s) != 0,
    None => true,
};
/// Буферу отправки сокета программы можно вырасти из начального
/// (`net/txbuf.rs`); `WSOS_TX_FULL=0` при сборке — всегда отказ: проверка пути,
/// на котором общий предел исчерпан.
pub const TX_FULL: bool = match option_env!("WSOS_TX_FULL") {
    Some(s) => crate::smp::parse_u64(s) != 0,
    None => true,
};
/// Ответ программы, ещё не взятый входной точкой.
pub const GATEWAY_UP_RX_BUFFER: usize = 32 * 1024;
/// До скольких байт он растёт, когда программа пишет больше (`net/pipe.rs`).
/// `WSOS_UP_RX_KIB=N` при сборке — `N` КиБ (A/B на стенде).
pub const GATEWAY_UP_RX_GROW: usize = match option_env!("WSOS_UP_RX_KIB") {
    Some(s) => crate::smp::parse_u64(s) as usize * 1024,
    None => 128 * 1024,
};
/// Тело запроса к программе; место занимают только непрочитанные байты.
pub const GATEWAY_UP_TX_BUFFER: usize = 64 * 1024;
/// До скольких байт оно растёт, когда программа не успевает забирать: порция
/// (`UPLOAD_CHUNK`) ложится рядом с ещё не прочитанной.
pub const GATEWAY_UP_TX_GROW: usize = 128 * 1024;
/// Соединений входной точки с одного адреса, ждущих и обслуживаемых вместе:
/// восьмая часть пула, но не меньше 48 (восемь браузеров по HTTP/1.1) — за
/// общим NAT (CGNAT, офис) много клиентов с одного адреса. Делёж под нагрузкой
/// — справедливой долей (`net/tcp.rs`, `gateway.rs`, крейт `control`).
pub fn gateway_per_ip() -> usize {
    (gateway_conns() / 8).clamp(48, 512)
}
/// `WSOS_GATEWAY_PER_IP=N` при сборке — `N` соединений с адреса поверх
/// манифеста. Только для стенда: тысячи соединений с
/// пяти генераторов (`tools/hetzner-bench.sh`, сценарий `short-thousands`).
pub fn gateway_per_ip_override() -> Option<usize> {
    option_env!("WSOS_GATEWAY_PER_IP").map(|s| crate::smp::parse_u64(s) as usize)
}
/// Запросов в секунду с одного адреса к входной точке и всплеск: потолок
/// против явного злоупотребления (у сервера ядра — `REQUESTS_PER_SEC`).
pub const GATEWAY_REQUESTS_PER_SEC: u64 = 200;
pub const GATEWAY_REQUEST_BURST: u64 = 400;
/// Кэш ответов входной точки (этап 9, `respcache.rs`): бюджет по умолчанию
/// (манифест: `cache_mib`, 0 — выключен) — 1/64 памяти, от 16 МиБ до 1 ГиБ; наибольший ответ, предел
/// `stale-while-revalidate` и `stale-if-error`, сколько адрес с некэшируемым ответом идёт мимо
/// кэша, сколько прежний ответ отдаётся после мягкого сброса.
pub fn response_cache_mib() -> u32 {
    (crate::memory::usage().0 >> 26).clamp(16, 1024) as u32
}
pub const RESPONSE_CACHE_MAX_OBJECT_KIB: usize = 1024;
pub const RESPONSE_CACHE_MAX_STALE_S: u32 = 24 * 3600;
pub const RESPONSE_CACHE_PASS_MS: u64 = 10_000;
pub const RESPONSE_CACHE_SOFT_PURGE_S: u64 = 30;
/// WebSocket через входную точку: простой туннеля без единого байта — не
/// дольше 5 минут.
pub const GATEWAY_WEBSOCKET_IDLE_MS: u64 = 300_000;
/// Предел тела запроса через входную точку, если блок домена не задал свой
/// `client_max_body_size` (`0` там — без предела): `Content-Length` больше —
/// 413 до программы, chunked — 413 на первом байте сверх (с разметкой).
/// Тело идёт программе потоком, но Bun и большинство фреймворков копят его
/// в памяти: без предела один клиент забивал бы память программы.
pub const GATEWAY_MAX_BODY: u64 = 64 << 20;
/// Все места туннелей заняты — новый WebSocket вытесняет туннель, молчащий
/// дольше всех, но не меньше этого (честный туннель с пингом раз в 30 с
/// вытеснения не замечает).
pub const GATEWAY_WEBSOCKET_EVICT_IDLE_MS: u64 = 30_000;
/// Свободные соединения входной точки с программой (keep-alive): не больше 128
/// на экземпляр, как у nginx в сравнении: при 16 и 64 запросах в
/// работе лишние соединения закрывались и открывались заново, HTTPS терял
/// больше половины скорости. Не дольше 4 с — короче тайм-аута простоя Bun
/// (10 с), чтобы программа не закрыла соединение одновременно с новым запросом.
/// Каждое держит 96 КиБ бюджета программы (`kernel_heap_kib`, обычно 8 МиБ —
/// около 80 соединений), поэтому при нехватке закрываются раньше
/// (`gateway::idle_make_room`).
/// `WSOS_GATEWAY_UPSTREAM_IDLE` при сборке — другой предел (замеры).
pub const GATEWAY_UPSTREAM_IDLE: usize = match option_env!("WSOS_GATEWAY_UPSTREAM_IDLE") {
    Some(n) => crate::smp::parse_u64(n) as usize,
    None => 128,
};
pub const GATEWAY_UPSTREAM_IDLE_MS: u64 = 4_000;

/// Реактивный контур входной точки (крейт `control`, этап 4): предел
/// одновременных запросов к программе — адаптивный от 4 до числа
/// обработчиков; очередь сверх него — на 2 с (загрузкам, которым не хватило
/// половины предела или четверти с адреса, — на 30 с); доля адреса под нагрузкой —
/// не меньше 2; автомат отключения — после 5 ошибок подряд, пауза от 1 до
/// 30 с.
///
/// `WSOS_GATEWAY_STATIC=1` при сборке — статическая настройка для сравнения
/// (этап 4): постоянный предел, равный числу обработчиков, без доли и без
/// автомата отключения.
pub fn control() -> wsos_control::Config {
    if matches!(option_env!("WSOS_GATEWAY_STATIC"), Some("1")) {
        // Постоянный предел 32 — как в замерах сравнения.
        let n = 32;
        return wsos_control::Config {
            limit: wsos_control::LimitConfig {
                min: n,
                max: n,
                initial: n,
                ..wsos_control::LimitConfig::DEFAULT
            },
            queue_len: n as usize,
            queue_wait_us: GATEWAY_RESPONSE_TIMEOUT_MS * 1000,
            upload_wait_us: GATEWAY_RESPONSE_TIMEOUT_MS * 1000,
            min_share: u32::MAX,
            share_queue: false,
            breaker: wsos_control::BreakerConfig {
                failures: u32::MAX,
                ..wsos_control::BreakerConfig::DEFAULT
            },
        };
    }
    // Экземпляр (Bun и т. п.) обслуживает несколько запросов сразу: меньше
    // четырёх на экземпляр предел не опускается — иначе каждый получает по
    // одному запросу, между ними — круг исполнителя (этап 11а).
    let max = gateway_slots() as u32;
    let min = (4 * crate::apps::instance_count() as u32).clamp(4, max);
    wsos_control::Config {
        limit: wsos_control::LimitConfig {
            min,
            max,
            initial: (max / 2).max(min),
            ..wsos_control::LimitConfig::DEFAULT
        },
        queue_len: gateway_conns(),
        queue_wait_us: 2_000_000,
        upload_wait_us: 30_000_000,
        min_share: 2,
        share_queue: SHARE_QUEUE,
        breaker: wsos_control::BreakerConfig::DEFAULT,
    }
}
/// Доля адреса — от предела и очереди вместе (этап 11а);
/// `WSOS_GATEWAY_SHARE_QUEUE=0` при сборке — прежнее правило, от предела
/// (для сравнения на стенде).
const SHARE_QUEUE: bool = match option_env!("WSOS_GATEWAY_SHARE_QUEUE") {
    Some(s) => crate::smp::parse_u64(s) != 0,
    None => true,
};
/// Порция тела ответа и запись программе, мс; срок заголовка ответа —
/// [`GATEWAY_DEADLINE_MS`]. `WSOS_GATEWAY_RESPONSE_TIMEOUT_MS` при сборке —
/// для тестов с долгими ответами (`tools/test-db.sh` без KVM).
pub const GATEWAY_RESPONSE_TIMEOUT_MS: u64 = match option_env!("WSOS_GATEWAY_RESPONSE_TIMEOUT_MS") {
    Some(s) => crate::smp::parse_u64(s),
    None => 60_000,
};
/// Молчание, после которого запрос считается забытым процессом HTTP, мс;
/// обычно выводится из сроков манифеста. `WSOS_GATEWAY_LOST_MS` при сборке —
/// для `tools/test-lost-request.sh`.
pub const GATEWAY_LOST_MS: Option<u64> = match option_env!("WSOS_GATEWAY_LOST_MS") {
    Some(s) => Some(crate::smp::parse_u64(s)),
    None => None,
};
/// Срок ответа программы без `gateway_deadline_ms` в манифесте, мс
/// (`X-WSOS-Deadline`; 0 в манифесте — без срока).
pub const GATEWAY_DEADLINE_MS: u64 = 30_000;
/// Запас к сроку: программа не начала ответ к сроку с запасом — `504`,
/// соединение с ней обрывается, место контура освобождается (аудит F8).
pub const GATEWAY_DEADLINE_GRACE_MS: u64 = 1_000;
/// Цикл событий экземпляра не возвращался в `epoll_wait` дольше — экземпляр
/// выводится из выбора входной точки, пока не вернётся (аудит F8, `apps.rs`).
pub const LOOP_STALL_MS: u64 = 2_000;
/// Дольше этого — строка в логе: в каком вызове стоит каждый поток.
pub const LOOP_REPORT_MS: u64 = 10_000;
/// А дольше этого — перезапуск экземпляра: цикл событий, не обернувшийся
/// 5 минут, при сроке ответа 30 с уже никого не обслужит.
pub const LOOP_HUNG_MS: u64 = 300_000;

// SSH-консоль ядра.

static SSH_PORT: core::sync::atomic::AtomicU16 =
    core::sync::atomic::AtomicU16::new(wsos_manifest::SSH_PORT);

/// Порт консоли SSH (`ssh_port` манифеста).
pub fn ssh_port() -> u16 {
    SSH_PORT.load(core::sync::atomic::Ordering::Relaxed)
}

/// Манифест прочитан: один раз, при загрузке.
pub fn set_ssh_port(port: u16) {
    SSH_PORT.store(port, core::sync::atomic::Ordering::Relaxed);
}

/// Одновременных сеансов и мест в очереди к ним (FAILURES С1: два адреса
/// атакующего не занимают консоль; вошедшие сеансы не вытесняются, у
/// адреса — одно неавторизованное соединение, `ssh.rs`).
pub const SSH_MAX_SESSIONS: usize = 6;
pub const SSH_BACKLOG: usize = 2;
/// Соединений SSH с одного адреса: один адрес не занимает весь пул (находка
/// 9); из них неавторизованное — одно.
pub const SSH_PER_IP_MAX_CONNECTIONS: usize = 3;
/// Буферы TCP соединения SSH.
/// Приём — 64 КиБ: поток stdin (`release set`) идёт со скоростью окно/RTT
/// (4 КиБ при RTT 40 мс — 100 КБ/с). Сокетов SSH восемь (`SSH_MAX_SESSIONS`
/// и `SSH_BACKLOG`): 512 КиБ кучи. Отправка — 256 КиБ по той же причине: с
/// 16 КиБ `backup` и `volume get` при RTT 58 мс шли 280 КБ/с (измерено на
/// Hetzner). Буфер берётся, только пока есть что отправлять (`TX_LAZY`).
pub const SSH_TCP_RX_BUFFER: usize = 64 * 1024;
pub const SSH_TCP_TX_BUFFER: usize = 256 * 1024;
/// Сколько ждать входа после подключения и сколько неудачных попыток входа
/// допускать: sunset (процесс SSH) сам этого не ограничивает.
pub const SSH_AUTH_TIMEOUT_MS: u64 = 10_000;
pub const SSH_MAX_AUTH_FAILURES: u32 = 5;
/// Сеанс без ввода закрывается (кроме `log -f`).
pub const SSH_IDLE_TIMEOUT_MS: u64 = 600_000;
/// Дольше сеанс не живёт, и занятый: забытый `log -f` или туннель на чужой
/// машине иначе открыт до перезагрузки. Выгрузка тома успевает.
/// `WSOS_SSH_SESSION_MAX_S` при сборке — другой предел (тест).
pub const SSH_SESSION_MAX_MS: u64 = match option_env!("WSOS_SSH_SESSION_MAX_S") {
    Some(s) => crate::smp::parse_u64(s) * 1000,
    None => 24 * 3_600_000,
};
/// Сколько после подключения ждать запроса shell или exec: вошедший клиент
/// без консоли иначе держал бы место сеанса вечно (аудит 2026-12-14, п. 1.6).
pub const SSH_START_TIMEOUT_MS: u64 = 60_000;
