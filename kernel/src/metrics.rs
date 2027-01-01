//! Счётчики гостя: отдаются по `/metrics` и периодически выводятся в COM1.

use alloc::string::String;
use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};

pub struct Counter(AtomicU64);

impl Counter {
    const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    pub fn add(&self, value: u64) {
        self.0.fetch_add(value, Ordering::Relaxed);
    }

    pub fn inc(&self) {
        self.add(1);
    }

    pub fn sub(&self, value: u64) {
        self.0.fetch_sub(value, Ordering::Relaxed);
    }

    pub fn set(&self, value: u64) {
        self.0.store(value, Ordering::Relaxed);
    }

    /// Поднять до `value`. Сначала чтение: максимум растёт редко, и
    /// атомарная запись (`lock cmpxchg` в цикле) нужна только тогда —
    /// `HEAP_PEAK` поднимается на каждой аллокации ядра.
    pub fn max(&self, value: u64) {
        if value > self.0.load(Ordering::Relaxed) {
            self.0.fetch_max(value, Ordering::Relaxed);
        }
    }

    /// Прибавить и вернуть новое значение (одна атомарная операция вместо
    /// `add` и `get`).
    pub fn add_get(&self, value: u64) -> u64 {
        self.0
            .fetch_add(value, Ordering::Relaxed)
            .wrapping_add(value)
    }
}

pub static CONN_ACTIVE: Counter = Counter::new();
pub static CONN_PEAK: Counter = Counter::new();
pub static CONN_ACCEPTED: Counter = Counter::new();
pub static CONN_TIMEOUT: Counter = Counter::new();
pub static CONN_RESET: Counter = Counter::new();
/// Установленные соединения, ждущие свободный обработчик, сейчас и максимум.
/// Защита: соединения сверх лимита на IP, полуоткрытые соединения, закрытые
/// по тайм-ауту рукопожатия, медленные читатели, запросы сверх лимита (429),
/// отброшенные ping.
pub static CONN_REJECTED_IP: Counter = Counter::new();
/// Снимок адреса при каждом 16-м сбросе по лимиту на IP (`net/tcp.rs`,
/// `snapshot_addr`): сколько сокетов адреса было в каждом состоянии, сумма по
/// снимкам. `_unclaimed` — рукопожатие и очередь, `_h_*` — у обработчика;
/// `_lost` — счётчик `used` больше найденных сокетов (утечка учёта).
pub static REJ_IP_SAMPLES: Counter = Counter::new();
pub static REJ_IP_HELD: Counter = Counter::new();
pub static REJ_IP_SYN: Counter = Counter::new();
pub static REJ_IP_QUEUED: Counter = Counter::new();
pub static REJ_IP_UNCLAIMED_OTHER: Counter = Counter::new();
pub static REJ_IP_H_OPEN: Counter = Counter::new();
pub static REJ_IP_H_CLOSE_WAIT: Counter = Counter::new();
pub static REJ_IP_H_FIN_WAIT1: Counter = Counter::new();
pub static REJ_IP_H_FIN_WAIT2: Counter = Counter::new();
pub static REJ_IP_H_LAST_ACK: Counter = Counter::new();
pub static REJ_IP_H_CLOSED: Counter = Counter::new();
pub static REJ_IP_LOST: Counter = Counter::new();
pub static SYN_TIMEOUTS: Counter = Counter::new();
/// Полуоткрытые соединения, сброшенные сверх бюджета (половина пула).
pub static SYN_EVICTED: Counter = Counter::new();
/// SYN на порт с пулом, у которого нет свободного сокета: отброшен молча.
pub static SYN_DROPPED_FULL: Counter = Counter::new();
/// SYN cookies (FAILURES С5): порт переходил в режим cookie, отправлено
/// SYN-ACK с cookie, принято соединений по верному cookie, отвергнуто ACK с
/// неверным — миллионы за минуты значат, что cookie подбирают.
pub static SYN_COOKIE_MODE: Counter = Counter::new();
pub static SYN_COOKIES_SENT: Counter = Counter::new();
pub static SYN_COOKIES_OK: Counter = Counter::new();
pub static SYN_COOKIES_BAD: Counter = Counter::new();
pub static CONN_SLOW: Counter = Counter::new();
/// Буферы отправки по требованию (`net/txbuf.rs`): выдано сейчас и
/// максимум, в запасе, выделено заново (запас был пуст).
pub static TX_BUFFERS_OUT: Counter = Counter::new();
pub static TX_BUFFERS_OUT_PEAK: Counter = Counter::new();
pub static TX_BUFFERS_SPARE: Counter = Counter::new();
pub static TX_BUFFERS_ALLOCATED: Counter = Counter::new();
/// Соединения, получившие большой буфер приёма, и отказы в нём (`RX_GROW`).
pub static RX_GROWN: Counter = Counter::new();
pub static RX_GROW_DENIED: Counter = Counter::new();
/// Выдачи широкого буфера приёма дальним клиентам (`RX_WIDE`).
pub static RX_WIDENED: Counter = Counter::new();
/// Сверки таблиц страниц (`user/vm_audit.rs`).
#[cfg(feature = "vm-audit")]
pub static VM_AUDITS: Counter = Counter::new();
/// Выдачи большого буфера отправки и отказы в нём (`TX_GROW`).
pub static TX_GROWN: Counter = Counter::new();
/// Сокет программы остался с начальным буфером отправки.
pub static TX_FULL_DENIED: Counter = Counter::new();
/// Выдачи широкого буфера отправки дальним клиентам (`TX_WIDE`).
pub static TX_WIDENED: Counter = Counter::new();
/// Каналы «программа → входная точка», выросшие под большой ответ.
pub static PIPE_GROWN: Counter = Counter::new();
pub static TX_GROW_DENIED: Counter = Counter::new();
/// Соединения, закрытые вытеснением: молчали, пока другие ждали обработчик.
pub static CONN_EVICTED: Counter = Counter::new();
/// Соединения входной точки, сброшенные сверх доли адреса в почти полном пуле.
pub static CONN_REJECTED_SHARE: Counter = Counter::new();
/// Входная точка: запросы, переданные программе; отказы разбора (4xx/5xx
/// без апстрима); ошибки апстрима (502/504); открытые соединения клиентов.
pub static GW_REQUESTS: Counter = Counter::new();
/// Запуски процесса HTTP (`gateway::ring3`): больше одного — он падал.
pub static GW_HTTP_STARTS: Counter = Counter::new();
/// Процесс HTTP не брал ждущих событий и был убит.
pub static GW_HTTP_HUNG: Counter = Counter::new();
/// Запросы, которые процесс HTTP забыл: место у программы вернуло ядро.
pub static GW_HTTP_LOST: Counter = Counter::new();
/// Его страницы: в `user_pages` они тоже входят.
pub static GW_HTTP_PAGES: Counter = Counter::new();
pub static GW_TRACE_SUPPRESSED: Counter = Counter::new();
/// Соединения терминатора TLS без PROXY или с адресом клиента, которого нет
/// среди принятых на порту TLS: закрыты.
pub static GW_PROXY_REJECTED: Counter = Counter::new();
pub static GW_REJECTED: Counter = Counter::new();
/// Запросы входной точки, получившие 503 из-за нехватки кучи ядра (Я4).
pub static GW_REJECTED_HEAP: Counter = Counter::new();
pub static GW_UPSTREAM_ERRORS: Counter = Counter::new();
pub static GW_ACTIVE: Counter = Counter::new();
/// Экземпляры, выведенные из выбора после серии ошибок 502–504 (П5).
pub static GW_INSTANCE_QUARANTINED: Counter = Counter::new();
/// Ответы программ через входную точку: всего и с кодом 5xx (проба
/// подменённого выпуска — по их доле, `swap::errors_bad`).
pub static GW_RESPONSES: Counter = Counter::new();
pub static GW_RESPONSES_5XX: Counter = Counter::new();
/// Запросов в соединениях от терминатора с ALPN `h2` в PROXY v2: каждый —
/// поток HTTP/2 клиента (этап 13).
pub static GW_H2_STREAMS: Counter = Counter::new();
/// Таких соединений: терминатор отдаёт соединение следующему потоку того же
/// соединения HTTP/2 (keep-alive), поэтому их меньше, чем потоков.
pub static GW_H2_CONNS: Counter = Counter::new();
/// Контур входной точки: предел, запросы в работе и в очереди; отказы 503
/// по доле, по очереди (полна или ожидание вышло) и автомата отключения.
pub static GW_LIMIT: Counter = Counter::new();
pub static GW_INFLIGHT: Counter = Counter::new();
pub static GW_QUEUED: Counter = Counter::new();
pub static GW_REJECTED_SHARE: Counter = Counter::new();
pub static GW_REJECTED_QUEUE: Counter = Counter::new();
/// Программа заняла свои места на общем порту (`gateway::Seat`).
pub static GW_REJECTED_SEATS: Counter = Counter::new();
pub static GW_REJECTED_BREAKER: Counter = Counter::new();
/// Соединения, закрытые после ответа: адрес держал больше своей доли обработчиков.
pub static GW_YIELDED: Counter = Counter::new();
/// Домены (этап 14): запросы без подходящего сервера (421), к серверу не
/// из SNI соединения (421), отказы `allow`/`deny` (403) и
/// `limit_req`/`limit_conn` (503).
pub static GW_DOMAIN_UNKNOWN: Counter = Counter::new();
pub static GW_DOMAIN_MISDIRECTED: Counter = Counter::new();
pub static GW_DOMAIN_FORBIDDEN: Counter = Counter::new();
pub static GW_DOMAIN_LIMITED: Counter = Counter::new();
/// Ответы файлами выпуска (`root`, `alias`), включая 304 и 206.
pub static GW_FILES: Counter = Counter::new();
/// Брошенные запросы: клиент ушёл в очереди контура или в ожидании чужого
/// промаха кэша (до программы), пока
/// программа готовила ответ (соединение с ней сброшено), или ответ получен,
/// а отдать некому (работа программы выброшена).
pub static GW_ABANDONED_QUEUED: Counter = Counter::new();
pub static GW_ABANDONED_UPSTREAM: Counter = Counter::new();
/// Программа ответила своим исходником (`<?php`): клиент получил 500.
pub static GW_SOURCE_WITHHELD: Counter = Counter::new();
pub static GW_ABANDONED_RESPONSE: Counter = Counter::new();
/// Программа не начала ответ к жёсткому сроку (`gateway_deadline_ms` с
/// запасом): клиенту `504`, соединение с программой оборвано.
pub static GW_DEADLINE_EXCEEDED: Counter = Counter::new();
/// WebSocket: туннели сейчас, всего установлено, отказы сверх предела.
pub static GW_WEBSOCKETS: Counter = Counter::new();
pub static GW_WEBSOCKET_TOTAL: Counter = Counter::new();
/// Долгие ответы `text/event-stream` (SSE): заняли место туннеля.
pub static GW_STREAMS_TOTAL: Counter = Counter::new();
pub static GW_WEBSOCKET_REJECTED: Counter = Counter::new();
pub static GW_WEBSOCKET_EVICTED: Counter = Counter::new();
/// Из вытесненных — не молчащие: уступили по доле клиента с наибольшим
/// числом туннелей (`wsos_gateway::tunnels`).
pub static GW_WEBSOCKET_EVICTED_SHARE: Counter = Counter::new();
pub static GW_BODY_TOO_LARGE: Counter = Counter::new();
pub static BOOT_EARLY_FAILURES: Counter = Counter::new();
/// Соединения с программой: взято свободное (keep-alive), свободных сейчас,
/// повторов на новом соединении (свободное оказалось закрыто программой).
pub static GW_UPSTREAM_REUSED: Counter = Counter::new();
pub static GW_UPSTREAM_IDLE: Counter = Counter::new();
pub static GW_UPSTREAM_RETRIED: Counter = Counter::new();
pub static REQ_RATE_LIMITED: Counter = Counter::new();
/// Запросы новых адресов через общее ведро: в таблице лимитов нет места.
pub static RATE_TABLE_OVERFLOW: Counter = Counter::new();
pub static ICMP_ECHO_REPLIED: Counter = Counter::new();
pub static ICMP_ECHO_DROPPED: Counter = Counter::new();
/// ICMP «Fragmentation Needed» и «Packet Too Big» о своих соединениях TCP:
/// MSS уменьшен; отброшены (не своё, не то окно, MSS не меньше).
pub static ICMP_PMTU_APPLIED: Counter = Counter::new();
pub static ICMP_PMTU_IGNORED: Counter = Counter::new();
/// SSH: принятые соединения, успешные входы, отказы во входе, активные сеансы.
pub static SSH_CONNECTIONS: Counter = Counter::new();
pub static SSH_LOGINS: Counter = Counter::new();
pub static SSH_AUTH_FAILURES: Counter = Counter::new();
/// Соединения SSH, сброшенные: у адреса уже есть неавторизованное (С1).
pub static SSH_UNAUTH_REJECTED: Counter = Counter::new();
/// Входы ограниченными ключами сверх мест, отведённых им.
pub static SSH_LIMITED_REJECTED: Counter = Counter::new();
pub static SSH_ACTIVE: Counter = Counter::new();
/// Конец срока действующего сертификата TLS, секунды Unix (0 — нет).
pub static TLS_CERT_NOT_AFTER: Counter = Counter::new();
/// Неподтверждённых загрузок подряд и режим восстановления (`boot.rs`).
/// Прошлая загрузка кончилась сбоем ядра, отчёт на томе не погашен (`boot clear`).
pub static BOOT_KERNEL_FAILED: Counter = Counter::new();
pub static BOOT_ATTEMPTS: Counter = Counter::new();
pub static BOOT_RECOVERY: Counter = Counter::new();
/// Аварийных загрузок образа за последний час (`boot.rs`).
pub static BOOT_CRASHES_HOUR: Counter = Counter::new();
/// Загрузка нездорова и не подтверждена (`boot.rs`, `health`).
pub static BOOT_UNHEALTHY: Counter = Counter::new();
/// Проба выпуска ждёт решения владельца: были вызовы вне профиля или
/// исходящие вне `outbound` (`boot::confirm_later`).
pub static BOOT_TRIAL_HELD: Counter = Counter::new();
/// Сторож исполнителя сработал (`watchdog.rs`; виден только до сброса).
pub static WATCHDOG_FIRED: Counter = Counter::new();
/// Остановок всей машины, которые сторож не принял за зависание.
pub static WATCHDOG_RESUMED: Counter = Counter::new();
/// Сколько раз образ ядра сверен с эталоном целиком (`tripwire.rs`) и самая
/// долгая проверка одного куска, мкс.
pub static TRIPWIRE_ROUNDS: Counter = Counter::new();
pub static TRIPWIRE_US_MAX: Counter = Counter::new();
/// Что загружено (`release.rs`): 0 — контейнер образа, 1 — слот A, 2 — B.
pub static RELEASE_SLOT: Counter = Counter::new();
/// Блокировки (`sync.rs`): ожидания занятого лока (на одном ядре — ошибка)
/// и инверсии порядка захвата.
pub static LOCK_CONTENDED: Counter = Counter::new();
pub static LOCK_ORDER_INVERSIONS: Counter = Counter::new();
/// Программы пользователя: запущенные процессы, системные вызовы, вытеснения
/// по таймеру, завершения из-за исключения.
pub static USER_PROCESSES: Counter = Counter::new();
pub static USER_SYSCALLS: Counter = Counter::new();
/// Дополнительные потоки (кроме главных потоков процессов).
pub static USER_THREADS: Counter = Counter::new();
/// Перезапуски приложения после падения (`user::supervise`).
pub static USER_RESTARTS: Counter = Counter::new();
/// Экземпляров не готово сейчас (`health` 5xx, `ready` не 2xx).
pub static USER_NOT_READY: Counter = Counter::new();
/// Неудачные опросы `health` и `ready`; перезапуски зависших по `health`.
pub static USER_HEALTH_FAILURES: Counter = Counter::new();
pub static USER_HEALTH_RESTARTS: Counter = Counter::new();
/// Процессы, завершённые за вызов вне профиля манифеста.
pub static USER_SYSCALL_DENIED: Counter = Counter::new();
/// Вызовы вне профиля с тихим `ENOSYS` (`profile::PYTHON_QUIET`): попытки
/// запустить программу и `io_uring`, без которых программа обходится.
pub static USER_SYSCALL_QUIET: Counter = Counter::new();
/// Запечатанный процесс: вызов профиля, нужный только при старте, или
/// запись файла вне `/data` и `/tmp` (`seal` манифеста).
pub static USER_SEAL_DENIED: Counter = Counter::new();
/// Отказы в записи в файлы выпуска программам без печати.
pub static USER_CODE_DENIED: Counter = Counter::new();
pub static VAULT_AUDIT_SUPPRESSED: Counter = Counter::new();
pub static AUDIT_LOG_DROPPED: Counter = Counter::new();
/// Пачки лога, отправленные помощником оповещений, и байты, которые он не
/// успел забрать из кольца (`notify.rs`).
pub static NOTIFY_BATCHES: Counter = Counter::new();
pub static NOTIFY_LOST_BYTES: Counter = Counter::new();
/// Исходящие соединения и датаграммы вне правил манифеста (EACCES).
pub static USER_OUTBOUND_DENIED: Counter = Counter::new();
/// Запрещённых действий программ (`breach.rs`).
pub static BREACHES: Counter = Counter::new();
/// Отказы в вопросе к DNS: имени нет в `outbound`, сообщение не обычное или
/// вопросов больше `netbudget::DNS_PER_MIN`.
pub static USER_DNS_DENIED: Counter = Counter::new();
/// Программ и заданий в карантине (`quarantine.rs`).
pub static PROGRAMS_QUARANTINED: Counter = Counter::new();
/// Отказы `connect` по `outbound_conns` и `outbound_conns_min`.
pub static USER_OUTBOUND_CONNS_DENIED: Counter = Counter::new();
/// Периоды (100 мс), в которые программа исчерпала `outbound_kib_s` или
/// `response_kib_s`.
pub static USER_NET_THROTTLES: Counter = Counter::new();
/// Страницы сверх бюджета памяти процесса.
pub static USER_MEMORY_DENIED: Counter = Counter::new();
/// Отказы в странице сверх доли процесса, когда память машины кончается
/// (`apps::fair_pages`).
pub static USER_MEMORY_UNFAIR: Counter = Counter::new();
/// Задания `before`, завершившиеся неуспехом (программа не запущена).
pub static APP_JOB_FAILURES: Counter = Counter::new();
/// Задания по расписанию (`schedule.rs`): запуски с повторами, неуспешные из
/// них и пропущенные сроки (задание ещё шло).
pub static JOB_RUNS: Counter = Counter::new();
pub static JOB_FAILURES: Counter = Counter::new();
pub static JOB_SKIPPED: Counter = Counter::new();
/// Этап 8: окна входной точки (номер следующего), прогнозы, ошибки
/// прогноза и базового уровня «как в прошлом окне» (средние за 10 минут),
/// квалифицирован ли прогноз (1 — стабильно лучше базы).
pub static GW_WINDOW: Counter = Counter::new();
pub static FORECASTS: Counter = Counter::new();
pub static FORECAST_MAE_RPS_MILLI: Counter = Counter::new();
pub static BASELINE_MAE_RPS_MILLI: Counter = Counter::new();
pub static FORECAST_MAE_P95_US: Counter = Counter::new();
pub static BASELINE_MAE_P95_US: Counter = Counter::new();
pub static FORECAST_QUALIFIED: Counter = Counter::new();
// Кэш ответов входной точки (этап 9, respcache.rs).
/// свежий ответ из кэша.
pub static GW_CACHE_HITS: Counter = Counter::new();
/// устаревший ответ в окне stale-while-revalidate.
pub static GW_CACHE_STALE: Counter = Counter::new();
/// Устаревший ответ вместо ошибки программы (`stale-if-error`).
pub static GW_CACHE_STALE_IF_ERROR: Counter = Counter::new();
/// промах: ведущий запрос к программе.
pub static GW_CACHE_MISSES: Counter = Counter::new();
/// промах ждал ведущего вместо своего запроса.
pub static GW_CACHE_COALESCED: Counter = Counter::new();
/// адрес с некэшируемым ответом: мимо кэша.
pub static GW_CACHE_PASS: Counter = Counter::new();
/// запрос не для кэша (не GET, тело, Authorization).
pub static GW_CACHE_BYPASS: Counter = Counter::new();
/// ответ сохранён.
pub static GW_CACHE_STORED: Counter = Counter::new();
/// не допущен TinyLFU.
pub static GW_CACHE_REJECTED: Counter = Counter::new();
/// ответ хранить нельзя (Cache-Control, размер).
pub static GW_CACHE_UNCACHEABLE: Counter = Counter::new();
/// вытеснено записей.
pub static GW_CACHE_EVICTED: Counter = Counter::new();
/// инвалидировано записей.
pub static GW_CACHE_PURGED: Counter = Counter::new();
/// фоновые обновления устаревших ответов.
pub static GW_CACHE_REFRESHES: Counter = Counter::new();
/// неудачные фоновые обновления.
pub static GW_CACHE_REFRESH_FAILED: Counter = Counter::new();
/// записей в кэше.
pub static GW_CACHE_ENTRIES: Counter = Counter::new();
/// кадров у ответов в кэше (с вытесненными, которые ещё отдаются).
pub static GW_CACHE_FRAMES: Counter = Counter::new();
/// бюджет кэша, кадров.
pub static GW_CACHE_BUDGET: Counter = Counter::new();
/// запросов к программе (с фоновыми обновлениями).
pub static GW_UPSTREAM: Counter = Counter::new();
/// Запросы входной точки по окнам (как `REQUESTS` у сервера ядра).
pub static GW_STATS: wsos_web::latency::RequestStats = wsos_web::latency::RequestStats::new();
pub static USER_PREEMPTIONS: Counter = Counter::new();
/// Время сверх квоты по умолчанию, отданное программам, пока CPU 0
/// простаивал, мкс (`user/cpu.rs`).
pub static USER_CPU_LENT_US: Counter = Counter::new();
/// Процессор, который заняло чтение `/files` и `/db` с диска для программ, мкс;
/// входит в их счёт.
pub static USER_CPU_DISK_US: Counter = Counter::new();
/// Потоки ждали пополнения бюджета процессора программы (`user/cpu.rs`):
/// сколько раз и сколько всего, мкс.
pub static USER_CPU_THROTTLES: Counter = Counter::new();
pub static USER_CPU_THROTTLED_US: Counter = Counter::new();
/// Время, когда ядро процессора стояло во время захода в программу, мкс: по
/// счётчику KVM (`steal.rs`), без него — сверх `user::cpu::USER_SPAN_MAX_US`;
/// на счёт программы не идёт.
pub static USER_CPU_STOLEN_US: Counter = Counter::new();
pub static USER_FAULTS: Counter = Counter::new();
/// Процессы, завершённые из-за нехватки памяти при обращении к странице.
pub static USER_OOM_KILLS: Counter = Counter::new();
/// Страницы программ: отображённые сейчас, выделенные по обращению (page fault);
/// свободные кадры в списке освобождённых.
pub static USER_PAGES: Counter = Counter::new();
/// Отображённые страницы файлов выпуска — сумма по процессам; кадры общие.
pub static USER_IMAGE_PAGES: Counter = Counter::new();
/// Блоки по 2 МиБ в памяти программ (`user::huge`): собрано и разобрано
/// обратно (кроме выхода процесса).
pub static USER_HUGE_COLLAPSES: Counter = Counter::new();
pub static USER_HUGE_SPLITS: Counter = Counter::new();
pub static USER_PAGE_FAULTS: Counter = Counter::new();
pub static FRAMES_FREE: Counter = Counter::new();
/// Из них непрерывных кусков по 2 МиБ (`wsos_vmarea::buddy`).
pub static FRAMES_FREE_2M: Counter = Counter::new();
/// Расхождение часов с RTC при последней подстройке, мкс (В1).
pub static TIME_OFFSET_MS: Counter = Counter::new();
pub static TIME_SYNC_AGE_S: Counter = Counter::new();
pub static TIME_SYNCS: Counter = Counter::new();
pub static TIME_SYNC_FAILURES: Counter = Counter::new();
/// Записей времени в RTC после сверки (`clock::write_rtc`).
pub static TIME_RTC_WRITES: Counter = Counter::new();
/// NMI без известной причины (`interrupts::on_nmi`).
pub static NMI_UNKNOWN: Counter = Counter::new();
/// Отказы в памяти, выданные проверкой (`WSOS_ALLOC_FAULTS`).
pub static ALLOC_FAULTS: Counter = Counter::new();
/// Отказы программам и tmpfs в кадре: остался только резерв ядра (Я3).
pub static FRAMES_RESERVE_REFUSED: Counter = Counter::new();
/// Кэши ядра отдали память перед отказом программе (`reclaim`): раз и байт.
pub static CACHE_RECLAIMS: Counter = Counter::new();
pub static CACHE_RECLAIMED_BYTES: Counter = Counter::new();
/// Байт в файлах в памяти (tmpfs, `fs.rs`).
pub static TMPFS_BYTES: Counter = Counter::new();
pub static CONN_QUEUED: Counter = Counter::new();
pub static CONN_QUEUE_PEAK: Counter = Counter::new();
/// Открытые файлы сайта.
pub static RES_OPEN: Counter = Counter::new();
pub static TX_FULL_WAITS: Counter = Counter::new();
pub static TX_QUEUE_PEAK: Counter = Counter::new();
pub static BUF_BYTES: Counter = Counter::new();
pub static BUF_BYTES_PEAK: Counter = Counter::new();
/// Чтения порций файлов сайта и самое долгое из них.
pub static DISK_READS: Counter = Counter::new();
pub static DISK_READ_US_MAX: Counter = Counter::new();
/// Ошибки чтения: сбой устройства или повреждённая файловая система.
pub static DISK_ERRORS: Counter = Counter::new();
/// Кэш блоков сайта: обращения к страницам (попадания, промахи, ожидания чужого
/// чтения того же окна), чтения окон с диска, вытеснения, занято и всего страниц.
pub static CACHE_HITS: Counter = Counter::new();
pub static CACHE_MISSES: Counter = Counter::new();
pub static CACHE_COALESCED: Counter = Counter::new();
pub static CACHE_FETCHES: Counter = Counter::new();
pub static CACHE_EVICTIONS: Counter = Counter::new();
pub static CACHE_PAGES: Counter = Counter::new();
pub static CACHE_CAPACITY: Counter = Counter::new();
pub static LOOP_US_MAX: Counter = Counter::new();
/// Наибольшее удержание и ожидание лока, мкс (`sync::max_us`): запас до
/// детектора взаимной блокировки (2 с), как `loop_us_max` — до сторожа (45 с).
pub static LOCK_HOLD_US_MAX: Counter = Counter::new();
pub static LOCK_WAIT_US_MAX: Counter = Counter::new();
/// Доля времени в `hlt` за последнюю секунду, %.
pub static CPU_IDLE_PCT: Counter = Counter::new();
pub static BSP_BUSY_US: Counter = Counter::new();
pub static BSP_OBSERVED_US: Counter = Counter::new();
/// Сон CPU 0 в `hlt` и его активное ожидание, мкс: входят в суммы ниже.
pub static BSP_SLEEP_US: Counter = Counter::new();
pub static BSP_SPIN_US: Counter = Counter::new();
/// Время всех ядер с запуска, мкс: всего, сон в `hlt` (то же, что `idle` в
/// `/proc/stat` Linux) и активное ожидание работы. Остальное — работа.
pub static CPU_TOTAL_US: Counter = Counter::new();
pub static CPU_SLEEP_US: Counter = Counter::new();
pub static CPU_SPIN_US: Counter = Counter::new();
pub static TIMER_TICKS: Counter = Counter::new();
/// Ядер процессора, на которых идут программы (этап 11).
pub static CPUS: Counter = Counter::new();
/// Заходов потоков в программу на других ядрах (не CPU 0).
pub static AP_RUNS: Counter = Counter::new();
/// Время потоков в программе на других ядрах, мкс.
pub static AP_USER_US: Counter = Counter::new();
/// Системных вызовов, выполненных на других ядрах без CPU 0 (`user::fast`).
pub static AP_SYSCALLS: Counter = Counter::new();
/// Страниц по обращению, выделенных на других ядрах без CPU 0.
pub static AP_PAGE_FAULTS: Counter = Counter::new();
/// FUTEX_WAIT, после которых поток уснул (на CPU 0), и сумма их сна, мкс.
pub static FUTEX_SLEEPS: Counter = Counter::new();
pub static FUTEX_SLEEP_US: Counter = Counter::new();
/// Выводов потоков из программы перед сменой отображений (munmap, mprotect).
pub static AP_EVICTIONS: Counter = Counter::new();
/// Задание ждало простаивающее ядро дольше 1 мс, а KICK оно не получило:
/// пробуждение (IPI) пропало, разбудил таймер-страховка.
pub static AP_LOST_WAKEUPS: Counter = Counter::new();
/// Наибольшее ожидание задания до того, как другое ядро его взяло, мкс.
pub static AP_PICKUP_US_MAX: Counter = Counter::new();
/// Очереди потоков (`smp::queue`): сколько раз поток ушёл ждать, не занимая
/// ядра, сколько ожиданий там же и закончилось (без CPU 0) и сколько времени
/// потоки ждали, мкс.
pub static AP_PARKS: Counter = Counter::new();
pub static AP_PARK_DONE: Counter = Counter::new();
pub static AP_PARK_US: Counter = Counter::new();
/// Потоков из очередей, которые забрал простаивающий CPU 0, и время потоков
/// в очередях ядер, мкс.
pub static AP_RECLAIMS: Counter = Counter::new();
pub static AP_QUEUE_US: Counter = Counter::new();
/// Программы на самом CPU 0: время (мкс), самый долгий заход (мкс) и сколько
/// раз поток просился на другое ядро, а свободного не было.
pub static BSP_USER_US: Counter = Counter::new();
pub static BSP_USER_US_MAX: Counter = Counter::new();
pub static AP_FULL: Counter = Counter::new();
/// Опросы задач исполнителем (только разбуженных).
pub static TASK_POLLS: Counter = Counter::new();
/// Записи в очереди таймеров.
pub static TIMERS_PENDING: Counter = Counter::new();
pub static DISK_IRQS: Counter = Counter::new();
/// Занятый объём кучи (по запрошенным размерам), сейчас и максимум.
pub static HEAP_USED: Counter = Counter::new();
pub static HEAP_PEAK: Counter = Counter::new();
/// Размер кучи сейчас и сколько раз ей отказали в росте (`memory::heap_grow`).
pub static HEAP_SIZE: Counter = Counter::new();
pub static HEAP_GROW_REFUSED: Counter = Counter::new();
/// Свободные блоки в списках классов размера перед кучей, байт.
pub static HEAP_CACHED: Counter = Counter::new();
/// Куча отказала, и память нашлась в списках классов (`memory::reclaim`):
/// растёт — куча почти полна или раздроблена.
pub static HEAP_RECLAIMS: Counter = Counter::new();
/// Пиковый расход стека ядра, байт (обновляется вместе с логом счётчиков и по /metrics).
pub static STACK_PEAK: Counter = Counter::new();
pub static RX_FRAMES: Counter = Counter::new();
/// Кадры, склеенные устройством из нескольких сегментов (`net/device.rs`).
pub static RX_MERGED: Counter = Counter::new();
/// Опросов сети и пропущенных (нечего делать, `net::poll_if_needed`).
pub static NET_POLLS: Counter = Counter::new();
pub static NET_POLLS_SKIPPED: Counter = Counter::new();
/// smoltcp хотел отправить кадр, но все буферы отправки у устройства.
pub static TX_RING_FULL: Counter = Counter::new();
/// Кадры, отброшенные из-за нехватки буферов отправки (TCP их повторит).
pub static TX_DROPPED: Counter = Counter::new();
pub static TX_FRAMES: Counter = Counter::new();
/// Повторы TCP по таймеру RTO и быстрые (по тройному дублю ACK), все сокеты;
/// снимаются из smoltcp при выводе.
pub static TCP_RTO_RETRANSMITS: Counter = Counter::new();
pub static TCP_FAST_RETRANSMITS: Counter = Counter::new();
/// Повторы следующей дыры по частичному ACK (NewReno, RFC 6582).
pub static TCP_PARTIAL_ACK_RETRANSMITS: Counter = Counter::new();
pub static TCP_SACK_RETRANSMITS: Counter = Counter::new();
/// Таймауты повтора: в восстановлении (потерян и повтор) и без трёх
/// повторных ACK (потерян хвост окна).
pub static TCP_RTO_IN_RECOVERY: Counter = Counter::new();
pub static TCP_RTO_FEW_DUP_ACKS: Counter = Counter::new();
/// Пробы потери хвоста (RFC 8985): повтор после 2·SRTT без ACK.
pub static TCP_LOSS_PROBES: Counter = Counter::new();
/// MTU пути без ICMP (`Socket::lower_mss`): MSS уменьшен после таймаутов
/// подряд; проб полного размера; из них дошли — MSS возвращён.
pub static TCP_MTU_LOWERED: Counter = Counter::new();
pub static TCP_MTU_PROBES: Counter = Counter::new();
pub static TCP_MTU_RAISED: Counter = Counter::new();
/// Программ в цикле падений (5 падений за 10 минут, FAILURES П6).
pub static PROGRAMS_CRASH_LOOPING: Counter = Counter::new();
/// Строки вывода программ, не попавшие в лог сверх 50 в секунду (П11).
pub static USER_LOG_SUPPRESSED: Counter = Counter::new();
/// Смены программы на ядре процессора.
pub static CPU_PROGRAM_SWITCHES: Counter = Counter::new();
/// Из них со сбросом предсказателя переходов.
pub static CPU_IBPB: Counter = Counter::new();
/// Сбросы TLB при переходах с KPTI и PCID: сменилась программа или таблицы.
pub static CPU_KPTI_FLUSHES: Counter = Counter::new();
/// Начатые перезапуски зависших экземпляров (снова 502–504 после карантина,
/// П5). Каждый кончается одним из трёх: `_READY`, `_FAILED`, `_QUARANTINED`.
pub static GW_INSTANCE_RESTARTED: Counter = Counter::new();
/// Из них не стали готовы за срок (`apps::restart_hung`).
pub static GW_INSTANCE_RESTART_FAILED: Counter = Counter::new();
/// Из них замена стала готова.
pub static GW_INSTANCE_RESTART_READY: Counter = Counter::new();
/// Из них программа за это время попала в карантин.
pub static GW_INSTANCE_RESTART_QUARANTINED: Counter = Counter::new();
/// `restart` с консоли остановлен: новый экземпляр не стал готов (В8).
pub static RESTART_FAILED: Counter = Counter::new();
/// Экземпляры с занятым циклом событий (не в `epoll_wait` дольше
/// `LOOP_STALL_MS`, аудит F8): сейчас вне выбора и сколько раз выводились.
pub static GW_INSTANCE_STALLED: Counter = Counter::new();
pub static GW_INSTANCE_STALLS: Counter = Counter::new();
/// Запросы, отклонённые сразу: ни один экземпляр не готов.
pub static GW_REJECTED_NOT_READY: Counter = Counter::new();
/// Обслуживания сети посреди круга задач исполнителя: круг дольше 2 мс (П12).
pub static LOOP_MID_SERVICE: Counter = Counter::new();
/// Кадры петли (127.0.0.1 и свой адрес), не уходившие в устройство.
pub static LOOP_FRAMES: Counter = Counter::new();
/// Датаграммы петли сверх их четверти очереди.
pub static LOOP_UDP_DROPPED: Counter = Counter::new();
/// Отправка ждала места в очереди петли.
pub static LOOP_FULL: Counter = Counter::new();
/// Отброшенные кадры извне с адресами 127.0.0.0/8.
pub static RX_MARTIAN: Counter = Counter::new();
/// Кадры, чья длина со слов карты не помещается в буфер или короче заголовка
/// карты: отброшены.
pub static RX_BAD_LENGTH: Counter = Counter::new();
/// Сегменты TCP, контрольную сумму которых проверила карта, а не ядро.
pub static RX_CSUM_DEVICE: Counter = Counter::new();
/// Кадры с адресов под жёстким решением (этап 5, `net/filter.rs`).
pub static RX_BANNED: Counter = Counter::new();
/// Кадры на порт, белый список которого адрес не проходит.
pub static RX_FILTERED: Counter = Counter::new();
/// Замер сканеров (`scans.rs`).
pub static SCAN_PORT: Counter = Counter::new();
pub static SCAN_UDP: Counter = Counter::new();
pub static SCAN_PATH: Counter = Counter::new();
pub static SCAN_HOST: Counter = Counter::new();
/// Решения по адресам: действующие, вытесненные при переполнении, сигналы.
pub static BANS_ACTIVE: Counter = Counter::new();
pub static BANS_EVICTED: Counter = Counter::new();
pub static BAN_SIGNALS: Counter = Counter::new();
/// Сигналы программы, по которым решения не было: её предел решений за
/// окно исчерпан (`net/filter.rs`, `PROGRAM_BANS`).
pub static BAN_SIGNALS_LIMITED: Counter = Counter::new();
/// Том данных (этап 10, `volume.rs`): блоков прочитано и записано, сбросов
/// кэша диска, ошибок ввода-вывода, фиксаций и их наибольшая длительность.
pub static VOL_READS: Counter = Counter::new();
pub static VOL_WRITES: Counter = Counter::new();
pub static VOL_FLUSHES: Counter = Counter::new();
/// Сбросы очереди диска, не ответившей 30 с, и удачные повторные инициализации (Х2).
/// Запросов к диску, ждавших ответа дольше 30 с.
pub static BLK_SLOW: Counter = Counter::new();
pub static BLK_RESETS: Counter = Counter::new();
/// Сбросы virtio-net драйвером (`net/virtio_net.rs`): устройство нарушило
/// протокол очереди; удачные повторные инициализации.
pub static VIRTIO_NET_RESETS: Counter = Counter::new();
/// Адрес буфера, переписанный устройством в косвенной таблице (`virtio.rs`).
pub static VIRTIO_BAD_ADDRESS: Counter = Counter::new();
/// Чтения virtio-blk, о которых устройство сообщило «записано меньше, чем
/// просили» (`blk/virtio.rs`).
pub static VIRTIO_BLK_SHORT: Counter = Counter::new();
/// Выполненные команды дисков Hyper-V с ненулевым статусом пакета
/// (`blk/storvsc.rs`).
pub static STORVSC_ODD_STATUS: Counter = Counter::new();
/// Сколько секунд сетевая карта не поднимается после сброса; 0 — работает.
pub static NET_DEVICE_DOWN_S: Counter = Counter::new();
pub static VIRTIO_NET_RECOVERED: Counter = Counter::new();
/// Частные сети (`net/links.rs`): сколько сейчас без линка или адаптера и
/// сколько соединений программ из-за этого отклонено.
pub static NET_LINKS_DOWN: Counter = Counter::new();
pub static NET_LINK_REFUSED: Counter = Counter::new();
/// Сбросы ENA драйвером (`net/ena.rs`): всего и по причинам; восстановления.
pub static ENA_RESETS: Counter = Counter::new();
pub static ENA_KEEP_ALIVE_MISSED: Counter = Counter::new();
pub static ENA_TX_STUCK: Counter = Counter::new();
pub static ENA_FAULTS: Counter = Counter::new();
pub static ENA_RECOVERED: Counter = Counter::new();
/// Канал карты Hyper-V закрывали и поднимали заново.
pub static NETVSC_RESETS: Counter = Counter::new();
pub static NETVSC_RECOVERED: Counter = Counter::new();
/// Кадры идут через карту MANA, мимо хоста (1) или через хост (0).
pub static MANA_ACTIVE: Counter = Counter::new();
/// Карту MANA закрывали: сбой или её забрал хост.
pub static MANA_STOPS: Counter = Counter::new();
/// Кадры, принятые и отправленные через карту MANA.
pub static MANA_RX_FRAMES: Counter = Counter::new();
pub static MANA_TX_FRAMES: Counter = Counter::new();
/// Счётчики самой карты (`GET_STATS`, раз в 5 с): пакеты, отброшенные или
/// задержанные сетью EC2 сверх пределов машины (ENI), и отбросы устройства.
pub static ENA_BW_IN_EXCEEDED: Counter = Counter::new();
pub static ENA_BW_OUT_EXCEEDED: Counter = Counter::new();
pub static ENA_PPS_EXCEEDED: Counter = Counter::new();
pub static ENA_CONNTRACK_EXCEEDED: Counter = Counter::new();
pub static ENA_LINKLOCAL_EXCEEDED: Counter = Counter::new();
pub static ENA_RX_DROPS: Counter = Counter::new();
pub static ENA_TX_DROPS: Counter = Counter::new();
pub static ENA_RX_OVERRUNS: Counter = Counter::new();
/// Прерывания сетевой карты, разбудившие CPU 0 (`net::arm_wakeup`).
pub static NET_IRQS: Counter = Counter::new();
/// Новые задачи, которые ждали, пока CPU 0 был без дела: должно быть 0
/// (`executor::has_tasks`).
pub static TASKS_OVERSLEPT: Counter = Counter::new();
#[cfg(feature = "drv-gve")]
pub static GVE_IRQS: Counter = Counter::new();
/// The card had filled every receive buffer by the time it got new ones.
#[cfg(feature = "drv-gve")]
pub static GVE_RX_DRY: Counter = Counter::new();
#[cfg(feature = "gve-rss")]
pub static GVE_RX_QUEUE: [Counter; 2] = [const { Counter::new() }; 2];
#[cfg(feature = "gve-rss")]
pub static GVE_TX_QUEUE: [Counter; 2] = [const { Counter::new() }; 2];
#[cfg(feature = "gve-ap")]
pub static GVE_AP_RX_COMPLETIONS: Counter = Counter::new();
#[cfg(feature = "gve-ap")]
pub static GVE_AP_TX_COMPLETIONS: Counter = Counter::new();
pub static BLK_REVIVED: Counter = Counter::new();
/// Страницы DMA, отданные очередям virtio (`virtio.rs`): после загрузки не
/// растёт, сколько бы раз устройства ни сбрасывались.
pub static VIRTIO_DMA_PAGES: Counter = Counter::new();
pub static VOL_ERRORS: Counter = Counter::new();
pub static VOL_MIRROR_MEMBERS: Counter = Counter::new();
/// 1 — при загрузке новейшее состояние `/data` оказалось испорчено.
pub static VOL_ROLLED_BACK: Counter = Counter::new();
/// Файлов, чьё содержимое не прочлось при монтировании `/data`.
pub static VOL_DAMAGED_FILES: Counter = Counter::new();
/// Блоков без читаемой копии по последней проверке (`volume scrub`).
pub static VOL_SCRUB_LOST: Counter = Counter::new();
pub static NVME_BSP_USER_IRQS: Counter = Counter::new();
pub static VOL_COMMITS: Counter = Counter::new();
pub static VOL_COMMIT_US_MAX: Counter = Counter::new();
/// Занято и всего блоков по 4 КиБ.
/// Фиксации, не уместившиеся в том с запасом для служебных файлов (Х3).
pub static VOL_FULL: Counter = Counter::new();
/// Свободных блоков тома, о которых сообщено диску (`volume trim`).
pub static VOL_TRIMMED_BLOCKS: Counter = Counter::new();
pub static VOL_TRIM_ERRORS: Counter = Counter::new();
/// Первые после фиксации записи в страницы отображённых файлов (MAP_SHARED).
pub static USER_SHARED_WRITES: Counter = Counter::new();
/// Записи программ, ждавшие фиксации своей порции (`volume::admit`).
pub static VOL_WRITES_HELD: Counter = Counter::new();
/// Время Unix последней полной выгрузки с консоли; 0 — с загрузки не было.
pub static VOL_EXPORT_TIME: Counter = Counter::new();
pub static VOL_USED_BLOCKS: Counter = Counter::new();
/// Узлы деревьев тома в памяти ядра, на последнюю фиксацию.
pub static VOL_CACHE_BYTES: Counter = Counter::new();
pub static VOL_BLOCKS: Counter = Counter::new();
/// Ответы входной точки файлами из `/files` (`X-Accel-Redirect`).
pub static GW_STORED: Counter = Counter::new();
/// Хранилище `/files` (`filestore.rs`): имён, байт занято файлами и свободно.
pub static FILES_COUNT: Counter = Counter::new();
pub static FILES_BYTES: Counter = Counter::new();
pub static FILES_FREE_BYTES: Counter = Counter::new();
/// Порций по 64 КиБ, прочитанных с диска и найденных в кэше.
pub static FILES_READS: Counter = Counter::new();
pub static FILES_CACHE_HITS: Counter = Counter::new();
/// Ошибки диска и несовпавшие суммы.
pub static FILES_ERRORS: Counter = Counter::new();
/// 1 — при загрузке новейшее состояние `/files` оказалось испорчено.
pub static FILES_ROLLED_BACK: Counter = Counter::new();
/// Файлы, которые программа не закрыла: отброшены.
pub static FILES_UNFINISHED: Counter = Counter::new();
/// Хранилище `/db` (`dbstore.rs`): занято и свободно на диске, изменённые
/// страницы, которые ещё не на диске, и кэш страниц в памяти.
pub static DB_BYTES: Counter = Counter::new();
pub static DB_FREE_BYTES: Counter = Counter::new();
pub static DB_DIRTY_BYTES: Counter = Counter::new();
pub static DB_CACHE_BYTES: Counter = Counter::new();
/// Страниц по 4 КиБ: прочитано с диска, найдено в кэше, записано; узлов
/// деревьев прочитано.
pub static DB_READS: Counter = Counter::new();
pub static DB_CACHE_HITS: Counter = Counter::new();
pub static DB_WRITES: Counter = Counter::new();
pub static DB_NODE_READS: Counter = Counter::new();
/// Фиксаций, их общее время, контрольных точек и неудач.
pub static DB_COMMITS: Counter = Counter::new();
/// Записей в `/db`, которые ждали порции: рядом сосед.
pub static DB_WRITES_HELD: Counter = Counter::new();
pub static DB_COMMIT_US: Counter = Counter::new();
pub static DB_CHECKPOINTS: Counter = Counter::new();
pub static DB_COMMIT_ERRORS: Counter = Counter::new();
/// 1 — при загрузке новейшее состояние `/db` оказалось испорчено.
pub static DB_ROLLED_BACK: Counter = Counter::new();
/// Ошибки диска и несовпавшие суммы.
pub static DB_ERRORS: Counter = Counter::new();
/// Время последней полной выгрузки `/db` (Unix).
pub static DB_EXPORT_TIME: Counter = Counter::new();
pub static DB_EXPORTS_CUT: Counter = Counter::new();
/// Запросы с адресов под мягким решением (частота — десятая доля).
pub static REQ_RESTRICTED: Counter = Counter::new();
/// Запомненные адреса имён из ответов DNS (`net/names.rs`).
pub static DNS_NAMES: Counter = Counter::new();
/// Объявления маршрутизатора не от закреплённого маршрутизатора: не
/// приняты (`slaac_router`, разбор атак 2026-12-15, п. 3).
pub static NET_RA_IGNORED: Counter = Counter::new();
/// Адреса петли, link-local и групповые в ответах DNS на имена правил: не
/// запомнены (`net/names.rs`, разбор атак 2026-12-15).
pub static DNS_NAMES_SCOPED: Counter = Counter::new();
/// Подмесы свежего зерна в ГСЧ (`rng::spawn_reseed`, раз в минуту).
pub static RNG_RESEEDS: Counter = Counter::new();
/// Отладочная сборка: выделения и освобождения кучи ядра из обработчика
/// прерывания поверх кода ядра (`interrupts::heap_in_irq`); должно быть 0.
pub static HEAP_IN_IRQ: Counter = Counter::new();

const ALL: &[(&str, &Counter)] = &[
    ("conn_active", &CONN_ACTIVE),
    ("conn_peak", &CONN_PEAK),
    ("conn_accepted", &CONN_ACCEPTED),
    ("conn_timeout", &CONN_TIMEOUT),
    ("conn_reset", &CONN_RESET),
    ("conn_rejected_ip", &CONN_REJECTED_IP),
    ("rej_ip_samples", &REJ_IP_SAMPLES),
    ("rej_ip_held", &REJ_IP_HELD),
    ("rej_ip_syn", &REJ_IP_SYN),
    ("rej_ip_queued", &REJ_IP_QUEUED),
    ("rej_ip_unclaimed_other", &REJ_IP_UNCLAIMED_OTHER),
    ("rej_ip_h_open", &REJ_IP_H_OPEN),
    ("rej_ip_h_close_wait", &REJ_IP_H_CLOSE_WAIT),
    ("rej_ip_h_fin_wait1", &REJ_IP_H_FIN_WAIT1),
    ("rej_ip_h_fin_wait2", &REJ_IP_H_FIN_WAIT2),
    ("rej_ip_h_last_ack", &REJ_IP_H_LAST_ACK),
    ("rej_ip_h_closed", &REJ_IP_H_CLOSED),
    ("rej_ip_lost", &REJ_IP_LOST),
    ("syn_timeouts", &SYN_TIMEOUTS),
    ("syn_evicted", &SYN_EVICTED),
    ("syn_dropped_full", &SYN_DROPPED_FULL),
    ("syn_cookie_mode", &SYN_COOKIE_MODE),
    ("syn_cookies_sent", &SYN_COOKIES_SENT),
    ("syn_cookies_ok", &SYN_COOKIES_OK),
    ("syn_cookies_bad", &SYN_COOKIES_BAD),
    ("conn_slow", &CONN_SLOW),
    ("tx_buffers_out", &TX_BUFFERS_OUT),
    ("tx_buffers_out_peak", &TX_BUFFERS_OUT_PEAK),
    ("tx_buffers_spare", &TX_BUFFERS_SPARE),
    ("tx_buffers_allocated", &TX_BUFFERS_ALLOCATED),
    ("rx_grown", &RX_GROWN),
    ("rx_grow_denied", &RX_GROW_DENIED),
    ("rx_widened", &RX_WIDENED),
    ("tx_grown", &TX_GROWN),
    ("tx_full_denied", &TX_FULL_DENIED),
    ("tx_widened", &TX_WIDENED),
    ("pipe_grown", &PIPE_GROWN),
    #[cfg(feature = "vm-audit")]
    ("vm_audits", &VM_AUDITS),
    ("tx_grow_denied", &TX_GROW_DENIED),
    ("conn_evicted", &CONN_EVICTED),
    ("conn_rejected_share", &CONN_REJECTED_SHARE),
    ("gw_requests", &GW_REQUESTS),
    ("gw_http_starts", &GW_HTTP_STARTS),
    ("gw_http_hung", &GW_HTTP_HUNG),
    ("gw_http_lost", &GW_HTTP_LOST),
    ("gw_http_pages", &GW_HTTP_PAGES),
    ("gw_trace_suppressed", &GW_TRACE_SUPPRESSED),
    ("gw_rejected", &GW_REJECTED),
    ("gw_proxy_rejected", &GW_PROXY_REJECTED),
    ("gw_rejected_heap", &GW_REJECTED_HEAP),
    ("gw_upstream_errors", &GW_UPSTREAM_ERRORS),
    ("gw_active", &GW_ACTIVE),
    ("gw_instance_quarantined", &GW_INSTANCE_QUARANTINED),
    ("gw_responses", &GW_RESPONSES),
    ("gw_responses_5xx", &GW_RESPONSES_5XX),
    ("gw_h2_streams", &GW_H2_STREAMS),
    ("gw_h2_conns", &GW_H2_CONNS),
    ("gw_limit", &GW_LIMIT),
    ("gw_inflight", &GW_INFLIGHT),
    ("gw_queued", &GW_QUEUED),
    ("gw_rejected_share", &GW_REJECTED_SHARE),
    ("gw_rejected_queue", &GW_REJECTED_QUEUE),
    ("gw_rejected_seats", &GW_REJECTED_SEATS),
    ("gw_rejected_breaker", &GW_REJECTED_BREAKER),
    ("gw_yielded", &GW_YIELDED),
    ("gw_domain_unknown", &GW_DOMAIN_UNKNOWN),
    ("gw_domain_misdirected", &GW_DOMAIN_MISDIRECTED),
    ("gw_domain_forbidden", &GW_DOMAIN_FORBIDDEN),
    ("gw_domain_limited", &GW_DOMAIN_LIMITED),
    ("gw_files", &GW_FILES),
    ("gw_abandoned_queued", &GW_ABANDONED_QUEUED),
    ("gw_abandoned_upstream", &GW_ABANDONED_UPSTREAM),
    ("gw_source_withheld", &GW_SOURCE_WITHHELD),
    ("gw_abandoned_response", &GW_ABANDONED_RESPONSE),
    ("gw_deadline_exceeded", &GW_DEADLINE_EXCEEDED),
    ("gw_websockets", &GW_WEBSOCKETS),
    ("gw_websocket_total", &GW_WEBSOCKET_TOTAL),
    ("gw_streams_total", &GW_STREAMS_TOTAL),
    ("gw_websocket_rejected", &GW_WEBSOCKET_REJECTED),
    ("gw_websocket_evicted", &GW_WEBSOCKET_EVICTED),
    ("gw_websocket_evicted_share", &GW_WEBSOCKET_EVICTED_SHARE),
    ("gw_body_too_large", &GW_BODY_TOO_LARGE),
    ("gw_upstream_reused", &GW_UPSTREAM_REUSED),
    ("gw_upstream_idle", &GW_UPSTREAM_IDLE),
    ("gw_upstream_retried", &GW_UPSTREAM_RETRIED),
    ("req_rate_limited", &REQ_RATE_LIMITED),
    ("rate_table_overflow", &RATE_TABLE_OVERFLOW),
    ("icmp_echo_replied", &ICMP_ECHO_REPLIED),
    ("icmp_echo_dropped", &ICMP_ECHO_DROPPED),
    ("icmp_pmtu_applied", &ICMP_PMTU_APPLIED),
    ("icmp_pmtu_ignored", &ICMP_PMTU_IGNORED),
    ("ssh_connections", &SSH_CONNECTIONS),
    ("ssh_logins", &SSH_LOGINS),
    ("ssh_auth_failures", &SSH_AUTH_FAILURES),
    ("ssh_unauth_rejected", &SSH_UNAUTH_REJECTED),
    ("ssh_limited_rejected", &SSH_LIMITED_REJECTED),
    ("ssh_active", &SSH_ACTIVE),
    ("tls_cert_not_after", &TLS_CERT_NOT_AFTER),
    ("boot_kernel_failed", &BOOT_KERNEL_FAILED),
    ("boot_early_failures", &BOOT_EARLY_FAILURES),
    ("boot_attempts", &BOOT_ATTEMPTS),
    ("boot_recovery", &BOOT_RECOVERY),
    ("boot_crashes_hour", &BOOT_CRASHES_HOUR),
    ("boot_unhealthy", &BOOT_UNHEALTHY),
    ("boot_trial_held", &BOOT_TRIAL_HELD),
    ("watchdog_fired", &WATCHDOG_FIRED),
    ("watchdog_resumed", &WATCHDOG_RESUMED),
    ("tripwire_rounds", &TRIPWIRE_ROUNDS),
    ("tripwire_us_max", &TRIPWIRE_US_MAX),
    ("release_slot", &RELEASE_SLOT),
    ("lock_contended", &LOCK_CONTENDED),
    ("lock_order_inversions", &LOCK_ORDER_INVERSIONS),
    ("user_processes", &USER_PROCESSES),
    ("user_syscalls", &USER_SYSCALLS),
    ("user_threads", &USER_THREADS),
    ("user_restarts", &USER_RESTARTS),
    ("user_not_ready", &USER_NOT_READY),
    ("user_health_failures", &USER_HEALTH_FAILURES),
    ("user_health_restarts", &USER_HEALTH_RESTARTS),
    ("user_syscall_denied", &USER_SYSCALL_DENIED),
    ("user_syscall_quiet", &USER_SYSCALL_QUIET),
    ("user_seal_denied", &USER_SEAL_DENIED),
    ("user_code_denied", &USER_CODE_DENIED),
    ("vault_audit_suppressed", &VAULT_AUDIT_SUPPRESSED),
    ("audit_log_dropped", &AUDIT_LOG_DROPPED),
    ("notify_batches", &NOTIFY_BATCHES),
    ("notify_lost_bytes", &NOTIFY_LOST_BYTES),
    ("user_outbound_denied", &USER_OUTBOUND_DENIED),
    ("breaches", &BREACHES),
    ("user_dns_denied", &USER_DNS_DENIED),
    ("programs_quarantined", &PROGRAMS_QUARANTINED),
    ("user_outbound_conns_denied", &USER_OUTBOUND_CONNS_DENIED),
    ("user_net_throttles", &USER_NET_THROTTLES),
    ("user_memory_denied", &USER_MEMORY_DENIED),
    ("user_memory_unfair", &USER_MEMORY_UNFAIR),
    ("app_job_failures", &APP_JOB_FAILURES),
    ("job_runs", &JOB_RUNS),
    ("job_failures", &JOB_FAILURES),
    ("job_skipped", &JOB_SKIPPED),
    ("gw_window", &GW_WINDOW),
    ("forecasts", &FORECASTS),
    ("forecast_mae_rps_milli", &FORECAST_MAE_RPS_MILLI),
    ("baseline_mae_rps_milli", &BASELINE_MAE_RPS_MILLI),
    ("forecast_mae_p95_us", &FORECAST_MAE_P95_US),
    ("baseline_mae_p95_us", &BASELINE_MAE_P95_US),
    ("forecast_qualified", &FORECAST_QUALIFIED),
    ("gw_cache_hits", &GW_CACHE_HITS),
    ("gw_cache_stale", &GW_CACHE_STALE),
    ("gw_cache_stale_if_error", &GW_CACHE_STALE_IF_ERROR),
    ("gw_cache_misses", &GW_CACHE_MISSES),
    ("gw_cache_coalesced", &GW_CACHE_COALESCED),
    ("gw_cache_pass", &GW_CACHE_PASS),
    ("gw_cache_bypass", &GW_CACHE_BYPASS),
    ("gw_cache_stored", &GW_CACHE_STORED),
    ("gw_cache_rejected", &GW_CACHE_REJECTED),
    ("gw_cache_uncacheable", &GW_CACHE_UNCACHEABLE),
    ("gw_cache_evicted", &GW_CACHE_EVICTED),
    ("gw_cache_purged", &GW_CACHE_PURGED),
    ("gw_cache_refreshes", &GW_CACHE_REFRESHES),
    ("gw_cache_refresh_failed", &GW_CACHE_REFRESH_FAILED),
    ("gw_cache_entries", &GW_CACHE_ENTRIES),
    ("gw_cache_frames", &GW_CACHE_FRAMES),
    ("gw_cache_budget", &GW_CACHE_BUDGET),
    ("gw_upstream", &GW_UPSTREAM),
    ("user_preemptions", &USER_PREEMPTIONS),
    ("user_cpu_throttles", &USER_CPU_THROTTLES),
    ("user_cpu_lent_us", &USER_CPU_LENT_US),
    ("user_cpu_disk_us", &USER_CPU_DISK_US),
    ("user_cpu_throttled_us", &USER_CPU_THROTTLED_US),
    ("user_cpu_stolen_us", &USER_CPU_STOLEN_US),
    ("user_faults", &USER_FAULTS),
    ("user_oom_kills", &USER_OOM_KILLS),
    ("user_pages", &USER_PAGES),
    ("user_image_pages", &USER_IMAGE_PAGES),
    ("user_huge_collapses", &USER_HUGE_COLLAPSES),
    ("user_huge_splits", &USER_HUGE_SPLITS),
    ("user_page_faults", &USER_PAGE_FAULTS),
    ("frames_free", &FRAMES_FREE),
    ("frames_free_2m", &FRAMES_FREE_2M),
    ("time_offset_ms", &TIME_OFFSET_MS),
    ("time_sync_age_s", &TIME_SYNC_AGE_S),
    ("time_syncs", &TIME_SYNCS),
    ("time_sync_failures", &TIME_SYNC_FAILURES),
    ("time_rtc_writes", &TIME_RTC_WRITES),
    ("nmi_unknown", &NMI_UNKNOWN),
    ("alloc_faults", &ALLOC_FAULTS),
    ("frames_reserve_refused", &FRAMES_RESERVE_REFUSED),
    ("cache_reclaims", &CACHE_RECLAIMS),
    ("cache_reclaimed_bytes", &CACHE_RECLAIMED_BYTES),
    ("tmpfs_bytes", &TMPFS_BYTES),
    ("conn_queued", &CONN_QUEUED),
    ("conn_queue_peak", &CONN_QUEUE_PEAK),
    ("res_open", &RES_OPEN),
    ("tx_full_waits", &TX_FULL_WAITS),
    ("tx_queue_peak", &TX_QUEUE_PEAK),
    ("buf_bytes", &BUF_BYTES),
    ("buf_bytes_peak", &BUF_BYTES_PEAK),
    ("disk_reads", &DISK_READS),
    ("disk_read_us_max", &DISK_READ_US_MAX),
    ("disk_errors", &DISK_ERRORS),
    ("cache_hits", &CACHE_HITS),
    ("cache_misses", &CACHE_MISSES),
    ("cache_coalesced", &CACHE_COALESCED),
    ("cache_fetches", &CACHE_FETCHES),
    ("cache_evictions", &CACHE_EVICTIONS),
    ("cache_pages", &CACHE_PAGES),
    ("cache_capacity", &CACHE_CAPACITY),
    ("loop_us_max", &LOOP_US_MAX),
    ("lock_hold_us_max", &LOCK_HOLD_US_MAX),
    ("lock_wait_us_max", &LOCK_WAIT_US_MAX),
    ("cpu_idle_pct", &CPU_IDLE_PCT),
    ("bsp_busy_us", &BSP_BUSY_US),
    ("bsp_observed_us", &BSP_OBSERVED_US),
    ("cpu_total_us", &CPU_TOTAL_US),
    ("cpu_sleep_us", &CPU_SLEEP_US),
    ("cpu_spin_us", &CPU_SPIN_US),
    ("timer_ticks", &TIMER_TICKS),
    ("cpus", &CPUS),
    ("ap_runs", &AP_RUNS),
    ("ap_user_us", &AP_USER_US),
    ("ap_syscalls", &AP_SYSCALLS),
    ("ap_page_faults", &AP_PAGE_FAULTS),
    ("futex_sleeps", &FUTEX_SLEEPS),
    ("futex_sleep_us", &FUTEX_SLEEP_US),
    ("ap_evictions", &AP_EVICTIONS),
    ("ap_lost_wakeups", &AP_LOST_WAKEUPS),
    ("ap_pickup_us_max", &AP_PICKUP_US_MAX),
    ("ap_parks", &AP_PARKS),
    ("ap_park_done", &AP_PARK_DONE),
    ("ap_reclaims", &AP_RECLAIMS),
    ("ap_queue_us", &AP_QUEUE_US),
    ("ap_park_us", &AP_PARK_US),
    ("bsp_user_us", &BSP_USER_US),
    ("bsp_user_us_max", &BSP_USER_US_MAX),
    ("ap_full", &AP_FULL),
    ("task_polls", &TASK_POLLS),
    ("timers_pending", &TIMERS_PENDING),
    ("disk_irqs", &DISK_IRQS),
    ("heap_used", &HEAP_USED),
    ("heap_peak", &HEAP_PEAK),
    ("heap_size", &HEAP_SIZE),
    ("heap_grow_refused", &HEAP_GROW_REFUSED),
    ("heap_cached", &HEAP_CACHED),
    ("heap_reclaims", &HEAP_RECLAIMS),
    ("stack_peak", &STACK_PEAK),
    ("rx_frames", &RX_FRAMES),
    ("rx_merged", &RX_MERGED),
    ("net_polls", &NET_POLLS),
    ("net_polls_skipped", &NET_POLLS_SKIPPED),
    ("tx_frames", &TX_FRAMES),
    ("tx_ring_full", &TX_RING_FULL),
    ("tx_dropped", &TX_DROPPED),
    ("tcp_rto_retransmits", &TCP_RTO_RETRANSMITS),
    ("tcp_fast_retransmits", &TCP_FAST_RETRANSMITS),
    ("tcp_partial_ack_retransmits", &TCP_PARTIAL_ACK_RETRANSMITS),
    ("tcp_sack_retransmits", &TCP_SACK_RETRANSMITS),
    ("tcp_rto_in_recovery", &TCP_RTO_IN_RECOVERY),
    ("tcp_rto_few_dup_acks", &TCP_RTO_FEW_DUP_ACKS),
    ("tcp_loss_probes", &TCP_LOSS_PROBES),
    ("tcp_mtu_lowered", &TCP_MTU_LOWERED),
    ("tcp_mtu_probes", &TCP_MTU_PROBES),
    ("tcp_mtu_raised", &TCP_MTU_RAISED),
    ("programs_crash_looping", &PROGRAMS_CRASH_LOOPING),
    ("user_log_suppressed", &USER_LOG_SUPPRESSED),
    ("cpu_program_switches", &CPU_PROGRAM_SWITCHES),
    ("cpu_ibpb", &CPU_IBPB),
    ("cpu_kpti_flushes", &CPU_KPTI_FLUSHES),
    ("gw_instance_restarted", &GW_INSTANCE_RESTARTED),
    ("gw_instance_restart_failed", &GW_INSTANCE_RESTART_FAILED),
    ("gw_instance_restart_ready", &GW_INSTANCE_RESTART_READY),
    ("gw_instance_restart_quarantined", &GW_INSTANCE_RESTART_QUARANTINED),
    ("restart_failed", &RESTART_FAILED),
    ("gw_instance_stalled", &GW_INSTANCE_STALLED),
    ("gw_instance_stalls", &GW_INSTANCE_STALLS),
    ("gw_rejected_not_ready", &GW_REJECTED_NOT_READY),
    ("loop_mid_service", &LOOP_MID_SERVICE),
    ("loop_frames", &LOOP_FRAMES),
    ("loop_udp_dropped", &LOOP_UDP_DROPPED),
    ("loop_full", &LOOP_FULL),
    ("rx_martian", &RX_MARTIAN),
    ("rx_bad_length", &RX_BAD_LENGTH),
    ("rx_csum_device", &RX_CSUM_DEVICE),
    ("rx_banned", &RX_BANNED),
    ("rx_filtered", &RX_FILTERED),
    ("scan_port", &SCAN_PORT),
    ("scan_udp", &SCAN_UDP),
    ("scan_path", &SCAN_PATH),
    ("scan_host", &SCAN_HOST),
    ("bans_active", &BANS_ACTIVE),
    ("bans_evicted", &BANS_EVICTED),
    ("ban_signals", &BAN_SIGNALS),
    ("ban_signals_limited", &BAN_SIGNALS_LIMITED),
    ("req_restricted", &REQ_RESTRICTED),
    ("vol_reads", &VOL_READS),
    ("vol_writes", &VOL_WRITES),
    ("vol_flushes", &VOL_FLUSHES),
    ("blk_slow", &BLK_SLOW),
    ("blk_resets", &BLK_RESETS),
    ("virtio_net_resets", &VIRTIO_NET_RESETS),
    ("virtio_bad_address", &VIRTIO_BAD_ADDRESS),
    ("virtio_blk_short", &VIRTIO_BLK_SHORT),
    ("storvsc_odd_status", &STORVSC_ODD_STATUS),
    ("virtio_net_recovered", &VIRTIO_NET_RECOVERED),
    ("net_link_refused", &NET_LINK_REFUSED),
    ("ena_resets", &ENA_RESETS),
    ("ena_keep_alive_missed", &ENA_KEEP_ALIVE_MISSED),
    ("ena_tx_stuck", &ENA_TX_STUCK),
    ("ena_faults", &ENA_FAULTS),
    ("ena_recovered", &ENA_RECOVERED),
    ("netvsc_resets", &NETVSC_RESETS),
    ("netvsc_recovered", &NETVSC_RECOVERED),
    ("mana_active", &MANA_ACTIVE),
    ("mana_stops", &MANA_STOPS),
    ("mana_rx_frames", &MANA_RX_FRAMES),
    ("mana_tx_frames", &MANA_TX_FRAMES),
    ("ena_bw_in_allowance_exceeded", &ENA_BW_IN_EXCEEDED),
    ("ena_bw_out_allowance_exceeded", &ENA_BW_OUT_EXCEEDED),
    ("ena_pps_allowance_exceeded", &ENA_PPS_EXCEEDED),
    ("ena_conntrack_allowance_exceeded", &ENA_CONNTRACK_EXCEEDED),
    ("ena_linklocal_allowance_exceeded", &ENA_LINKLOCAL_EXCEEDED),
    ("ena_rx_drops", &ENA_RX_DROPS),
    ("ena_tx_drops", &ENA_TX_DROPS),
    ("ena_rx_overruns", &ENA_RX_OVERRUNS),
    ("net_irqs", &NET_IRQS),
    ("tasks_overslept", &TASKS_OVERSLEPT),
    #[cfg(feature = "drv-gve")]
    ("gve_irqs", &GVE_IRQS),
    #[cfg(feature = "drv-gve")]
    ("gve_rx_dry", &GVE_RX_DRY),
    #[cfg(feature = "gve-rss")]
    ("gve_rx_queue0_frames", &GVE_RX_QUEUE[0]),
    #[cfg(feature = "gve-rss")]
    ("gve_rx_queue1_frames", &GVE_RX_QUEUE[1]),
    #[cfg(feature = "gve-rss")]
    ("gve_tx_queue0_frames", &GVE_TX_QUEUE[0]),
    #[cfg(feature = "gve-rss")]
    ("gve_tx_queue1_frames", &GVE_TX_QUEUE[1]),
    #[cfg(feature = "gve-ap")]
    ("gve_ap_rx_completions", &GVE_AP_RX_COMPLETIONS),
    #[cfg(feature = "gve-ap")]
    ("gve_ap_tx_completions", &GVE_AP_TX_COMPLETIONS),
    ("blk_revived", &BLK_REVIVED),
    ("virtio_dma_pages", &VIRTIO_DMA_PAGES),
    ("vol_errors", &VOL_ERRORS),
    ("vol_mirror_members", &VOL_MIRROR_MEMBERS),
    ("vol_rolled_back", &VOL_ROLLED_BACK),
    ("vol_damaged_files", &VOL_DAMAGED_FILES),
    ("vol_scrub_lost_blocks", &VOL_SCRUB_LOST),
    ("nvme_bsp_user_irqs_total", &NVME_BSP_USER_IRQS),
    ("vol_commits", &VOL_COMMITS),
    ("vol_commit_us_max", &VOL_COMMIT_US_MAX),
    ("vol_full", &VOL_FULL),
    ("vol_trimmed_blocks", &VOL_TRIMMED_BLOCKS),
    ("vol_trim_errors", &VOL_TRIM_ERRORS),
    ("vol_writes_held", &VOL_WRITES_HELD),
    ("user_shared_writes", &USER_SHARED_WRITES),
    ("vol_export_time_seconds", &VOL_EXPORT_TIME),
    ("vol_used_blocks", &VOL_USED_BLOCKS),
    ("vol_cache_bytes", &VOL_CACHE_BYTES),
    ("vol_blocks", &VOL_BLOCKS),
    ("gw_stored", &GW_STORED),
    ("files_count", &FILES_COUNT),
    ("files_bytes", &FILES_BYTES),
    ("files_free_bytes", &FILES_FREE_BYTES),
    ("files_reads", &FILES_READS),
    ("files_cache_hits", &FILES_CACHE_HITS),
    ("files_errors", &FILES_ERRORS),
    ("files_unfinished", &FILES_UNFINISHED),
    ("files_rolled_back", &FILES_ROLLED_BACK),
    ("db_bytes", &DB_BYTES),
    ("db_free_bytes", &DB_FREE_BYTES),
    ("db_dirty_bytes", &DB_DIRTY_BYTES),
    ("db_cache_bytes", &DB_CACHE_BYTES),
    ("db_reads", &DB_READS),
    ("db_cache_hits", &DB_CACHE_HITS),
    ("db_writes", &DB_WRITES),
    ("db_node_reads", &DB_NODE_READS),
    ("db_commits", &DB_COMMITS),
    ("db_writes_held", &DB_WRITES_HELD),
    ("db_commit_us", &DB_COMMIT_US),
    ("db_checkpoints", &DB_CHECKPOINTS),
    ("db_commit_errors", &DB_COMMIT_ERRORS),
    ("db_errors", &DB_ERRORS),
    ("db_rolled_back", &DB_ROLLED_BACK),
    ("db_export_time_seconds", &DB_EXPORT_TIME),
    ("db_exports_cut", &DB_EXPORTS_CUT),
    ("dns_names", &DNS_NAMES),
    ("net_links_down", &NET_LINKS_DOWN),
    ("net_device_down_s", &NET_DEVICE_DOWN_S),
    ("net_ra_ignored", &NET_RA_IGNORED),
    ("dns_names_scoped", &DNS_NAMES_SCOPED),
    ("rng_reseeds", &RNG_RESEEDS),
    ("heap_in_irq", &HEAP_IN_IRQ),
];

/// Задержки и коды ответов HTTP-запросов (см. `wsos_web::latency`). Окно
/// закрывает задача лога счётчиков раз в `config::METRICS_LOG_PERIOD_MS`.
pub static REQUESTS: wsos_web::latency::RequestStats = wsos_web::latency::RequestStats::new();

/// Монотонные часы ядра для слоя замеров веб-сервиса.
pub struct KernelClock;

impl wsos_web::latency::Clock for KernelClock {
    fn now_us(&self) -> u64 {
        crate::time::uptime_us()
    }
}

/// Производные счётчики: повторы TCP (живут в smoltcp) и программы в цикле падений.
fn sync_derived() {
    use core::sync::atomic::Ordering::Relaxed;
    GW_HTTP_PAGES.set(crate::gateway::ring3::pages());
    PROGRAMS_CRASH_LOOPING.set(crate::user::crash_looping().len() as u64);
    let (hold, wait) = crate::sync::max_us();
    LOCK_HOLD_US_MAX.set(hold);
    LOCK_WAIT_US_MAX.set(wait);
    use smoltcp::socket::tcp::{
        WSOS_FAST_RETRANSMITS, WSOS_PARTIAL_ACK_RETRANSMITS, WSOS_RTO_RETRANSMITS,
        WSOS_SACK_RETRANSMITS,
    };
    TCP_RTO_RETRANSMITS.set(WSOS_RTO_RETRANSMITS.load(Relaxed));
    TCP_FAST_RETRANSMITS.set(WSOS_FAST_RETRANSMITS.load(Relaxed));
    TCP_PARTIAL_ACK_RETRANSMITS.set(WSOS_PARTIAL_ACK_RETRANSMITS.load(Relaxed));
    TCP_SACK_RETRANSMITS.set(WSOS_SACK_RETRANSMITS.load(Relaxed));
    TCP_RTO_IN_RECOVERY.set(smoltcp::socket::tcp::WSOS_RTO_IN_RECOVERY.load(Relaxed));
    TCP_RTO_FEW_DUP_ACKS.set(smoltcp::socket::tcp::WSOS_RTO_FEW_DUP_ACKS.load(Relaxed));
    TCP_LOSS_PROBES.set(smoltcp::socket::tcp::WSOS_LOSS_PROBES.load(Relaxed));
    TCP_MTU_LOWERED.set(smoltcp::socket::tcp::WSOS_MTU_LOWERED.load(Relaxed));
    TCP_MTU_PROBES.set(smoltcp::socket::tcp::WSOS_MTU_PROBES.load(Relaxed));
    TCP_MTU_RAISED.set(smoltcp::socket::tcp::WSOS_MTU_RAISED.load(Relaxed));
    let (sleep, spin) = crate::smp::idle_us();
    CPU_TOTAL_US.set(crate::time::uptime_us() * CPUS.get());
    CPU_SLEEP_US.set(BSP_SLEEP_US.get() + sleep);
    CPU_SPIN_US.set(BSP_SPIN_US.get() + spin);
}

pub struct KernelMetrics;

impl wsos_web::Metrics for KernelMetrics {
    fn render(&self, out: &mut String) {
        STACK_PEAK.set(crate::stack::peak());
        sync_derived();
        for (name, counter) in ALL {
            let _ = writeln!(out, "{name} {}", counter.get());
        }
        crate::memprof::render(out);
        #[cfg(feature = "mem-profile")]
        crate::user::census(out);
        crate::nvme::smart::render(out);
        crate::user::usage::render(out);
        crate::user::cpu::pressure_render(out);
        REQUESTS.render(out);
        let w = GW_STATS.last_window();
        let _ = writeln!(out, "gw_window_requests {}", w.requests);
        let _ = writeln!(out, "gw_window_rps_x10 {}", w.rps_x10);
        let _ = writeln!(out, "gw_window_p50_us {}", w.p50_us);
        let _ = writeln!(out, "gw_window_p95_us {}", w.p95_us);
        let _ = writeln!(out, "gw_window_p99_us {}", w.p99_us);
    }

    fn allowed(&self) -> bool {
        crate::config::TEST_ROUTES
            || crate::net::tcp::current_remote().is_some_and(crate::net::tcp::is_trusted)
    }
}

/// Все счётчики одной строкой для лога, плюс итоги закрытого окна запросов
/// (без корзин гистограммы: они есть в `/metrics`).
pub fn log_line(window: &wsos_web::latency::WindowSummary) -> String {
    let mut line = String::new();
    sync_derived();
    for (name, counter) in ALL {
        let _ = write!(line, "{name}={} ", counter.get());
    }
    let _ = write!(
        line,
        "req={} rps={}.{} p50_us={} p95_us={} p99_us={} max_us={}",
        window.requests,
        window.rps_x10 / 10,
        window.rps_x10 % 10,
        window.p50_us,
        window.p95_us,
        window.p99_us,
        window.max_us
    );
    line
}
