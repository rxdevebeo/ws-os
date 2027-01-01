//! Терминатор TLS WS-OS: статическая программа на rustls (без JIT и сборщика
//! мусора).
//!
//!   интернет :443 → этот процесс → входная точка ядра (свой адрес :3000,
//!   PROXY protocol v2 с адресом клиента и именем из SNI) → программа на 127.0.0.1
//!
//! HTTP терминатор не разбирает: лимиты, тайм-ауты и маршруты — у входной
//! точки. Сертификаты — набором по серверам (этап 14): файл TLS_SET
//! (`/run/wsos/tls`, читает только терминатор), сертификат выбирается по SNI
//! (`wsos_manifest::tls::set::pick`). По SIGHUP набор перечитывается: новые
//! соединения — с новым, начатые доживают со своим; запись с ключом не от
//! сертификата пропускается (ядро увидит прежний сертификат в рукопожатии и
//! откатит). Без TLS_SET — один сертификат из TLS_CERT и TLS_KEY (их
//! терминатор сразу убирает из окружения).
//!
//! Сессии TLS возобновляются по билетам ([`tickets`]) и после перезапуска:
//! ключи билетов — в файле TLS_TICKETS (`/run/wsos/tls-tickets`), у ядра.
//!
//! Бюджет рукопожатий: одновременно не больше
//! MAX_HANDSHAKES (с адреса — MAX_HANDSHAKES_PER_IP), каждое — не дольше
//! HANDSHAKE_S секунд; соединений с адреса — не больше MAX_CONNS_PER_IP;
//! лишние закрываются сразу, до разбора ClientHello. Простой — IDLE_S
//! (пока ждут входную точку, срок — её). Рукопожатия идут после открытых
//! соединений и не дольше 2 мс за круг: первыми — сети, занявшие меньше
//! процессора ([`toll`]).
//!
//! Один поток, цикл событий `mio`; на соединение — буферы не больше
//! MAX_QUEUED в каждую сторону (сверх — чтение источника приостанавливается),
//! у молчащего соединения буферов нет. Число мест и общий предел очередей —
//! по памяти процесса (`TLS_MEMORY_MIB` от ядра).
//!
//! HTTP/2 (этап 13): ALPN `h2` и `http/1.1` (`HTTP2=0` в окружении — только
//! `http/1.1`). HTTP/1.1 идёт во входную точку байтами, как раньше (строго
//! разбирает ядро). Соединение `h2` разбирает крейт `wsos-h2`: каждый
//! поток — запрос HTTP/1.1 к входной точке в своём соединении; строка
//! PROXY v2 (ALPN `h2`, номер соединения клиента) — первой в соединении.
//! Соединение, чей ответ кончился чисто, ждёт следующий поток того же
//! соединения HTTP/2 (keep-alive, до 16 свободных, 2 с; `H2_REUSE=0` —
//! соединение на поток). Поток, сброшенный клиентом, закрывается во
//! входную точку сбросом TCP — однозначная отмена брошенного запроса. Защита от злоупотреблений
//! протоколом (rapid reset, CONTINUATION, PING и SETTINGS, закрытое окно)
//! — в `wsos-h2`.

mod access;
mod shares;
mod tickets;
mod toll;

use mio::net::{TcpListener, TcpStream};
use mio::{Events, Interest, Poll, Token};
use rustls::ServerConnection;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{Acceptor, ClientHello, ResolvesServerCert, ServerSessionMemoryCache};
use rustls::sign::CertifiedKey;
use shares::{Heap, Owners, Seat, Sites, Sockets, Turn, client_net, wide_net};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use wsos_http1::ProxyTls;
use wsos_manifest::tls::set::{self as certset, Entry};

const LISTENER: Token = Token(0);
const MAX_QUEUED: usize = 1 << 20;
/// Расшифрованного запроса, ещё не взятого входной точкой, — не больше (плюс одно
/// чтение): после каждой записи остаток сдвигается, и с 1 МиБ загрузка файла
/// уходила в копирование. Дальше ждёт сокет: его окно притормозит клиента.
const MAX_REQUEST_QUEUED: usize = 64 * 1024;
/// Одна запись TLS. Столько же читается за раз у HTTP/2.
const CHUNK: usize = 16 * 1024;
/// Общий буфер чтения. Записи идут входной точке пачкой: каждая порция стоит
/// двух системных вызовов и переключения на её процесс.
const BATCH: usize = 64 * 1024;

/// Сколько читать, когда в очереди уже `queued` из `most`: вместе — не больше
/// предела и одной записи.
fn portion(queued: usize, most: usize) -> usize {
    most.saturating_sub(queued).clamp(CHUNK, BATCH)
}
/// Сессий TLS в памяти терминатора — у клиентов без билетов.
const SESSIONS: usize = 4096;
/// Токены соединений потоков HTTP/2 с входной точкой (их владелец — в
/// `owners`): старший бит отличает их от токенов `id * 2` и `id * 2 + 1`.
const H2_TOKEN: usize = 1 << 62;
/// Ответа, ещё не взятого rustls, — не больше (плюс одно чтение): после каждой
/// записи остаток сдвигается. Дальше ждёт соединение с входной точкой.
const MAX_REPLY_QUEUED: usize = 64 * 1024;
/// Опустевший буфер соединения больше этого отдаётся: молчащий клиент иначе
/// держал бы память своего самого большого ответа до закрытия.
const KEEP_BUFFER: usize = 16 * 1024;
/// Памяти на соединение, когда общий предел занят: своя у rustls и по одной
/// записи в каждой очереди. По ней считается, сколько соединений поместится.
const MEMORY_PER_CONN: u64 = 112 * 1024;

/// Предел очереди соединения: общая память занята — одна запись, и соединение
/// идёт медленнее, но не стоит.
fn queue_limit(most: usize, tight: bool) -> usize {
    if tight { CHUNK } else { most }
}

/// Мест столько, на сколько хватит сокетов (у клиента их два) и памяти
/// процесса; `memory_mib` 0 — предел памяти неизвестен.
fn conns_that_fit(sockets: u64, memory_mib: u64) -> u64 {
    let by_memory = match memory_mib {
        0 => u64::MAX,
        mib => mib * 1024 * 1024 / MEMORY_PER_CONN,
    };
    (sockets / 2).min(by_memory).max(160)
}

/// Память всех очередей без ключа `H2_QUEUED_KIB`, КиБ: четверть памяти процесса.
fn queued_that_fit(memory_mib: u64) -> u64 {
    match memory_mib {
        0 => 64 * 1024,
        mib => (mib * 1024 / 4).clamp(1024, 64 * 1024),
    }
}

fn num(name: &str, def: u64) -> u64 {
    pick_num(std::env::var(name).ok(), def)
}

fn pick_num(value: Option<String>, def: u64) -> u64 {
    value
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(def)
}

#[derive(Default)]
struct Stats {
    conns: u64,
    handshakes: u64,
    accepted: u64,
    rejected: u64,
    /// Вытеснены при полной таблице (`MAX_CONNS`).
    evicted: u64,
    failed: u64,
    timeouts: u64,
    upstream_errors: u64,
    h2_conns: u64,
    h2_streams: u64,
    h2_errors: u64,
    /// Потоки, взявшие свободное соединение с входной точкой.
    h2_reused: u64,
    /// Потоки, чьё свободное соединение оказалось закрыто: запрос отправлен снова.
    h2_retried: u64,
    /// Потоки, отклонённые пределом соединений с входной точкой.
    h2_refused: u64,
}

fn stats_line(stats: &Stats) -> String {
    format!(
        "tls stats: conns {}, handshaking {}, accepted {}, rejected {}, evicted {}, failed {}, handshake timeouts {}, upstream errors {}, h2 conns {}, h2 streams {}, h2 reused {}, h2 retried {}, h2 refused {}, h2 errors {}",
        stats.conns,
        stats.handshakes,
        stats.accepted,
        stats.rejected,
        stats.evicted,
        stats.failed,
        stats.timeouts,
        stats.upstream_errors,
        stats.h2_conns,
        stats.h2_streams,
        stats.h2_reused,
        stats.h2_retried,
        stats.h2_refused,
        stats.h2_errors
    )
}

/// Соединение потока HTTP/2 с входной точкой.
struct H2Up {
    sock: TcpStream,
    token: usize,
    connected: bool,
    eof: bool,
    /// Как [`Conn::up_broken`].
    broken: bool,
    /// Запрос, отданный в уже послужившее соединение: входная точка могла
    /// закрыть его в тот же миг, и тогда запрос уходит в новое.
    again: Option<Vec<u8>>,
    /// Готовность по последнему событию mio (события — по фронту): сокет
    /// читается и пишется, пока не вернёт `WouldBlock`, а без события и
    /// без флага не трогается — обход потоков не стоит системного вызова
    /// на каждый поток.
    readable: bool,
    writable: bool,
}

struct H2 {
    conn: wsos_h2::Conn,
    /// Память соединения, посчитанная в [`Owners::queued`].
    queued: usize,
    ups: HashMap<u32, H2Up>,
    /// Свободные соединения с входной точкой (keep-alive) и с какого
    /// времени свободны: следующий поток берёт соединение отсюда, без нового
    /// TCP и строки PROXY. Пул — у соединения HTTP/2, а не у адреса: строка
    /// PROXY несёт номер соединения (`PP2_TYPE_UNIQUE_ID`) и SNI.
    idle: Vec<(H2Up, Instant)>,
}

/// Своя память соединения HTTP/2 под ждущие байты в каждую сторону: до неё
/// общий предел (`H2_QUEUED_KIB`) соединение не останавливает. Иначе клиенты,
/// которые не забирают ответы, остановили бы всех.
const H2_QUEUED_MIN: usize = 64 * 1024;
/// Опустевший буфер кадров больше этого отдаётся.
const H2_OUT_KEEP: usize = 16 * 1024;
/// Свободных соединений с входной точкой на соединение HTTP/2. Меньше, чем
/// одновременных потоков, — и часть запросов каждой волны открывает
/// соединение заново: с 6 при 8 потоках это были 22% запросов и около
/// половины времени терминатора (создание сокета ядро делает только на CPU 0).
const H2_IDLE_MAX: usize = 16;
/// Свободное соединение нужно следующей волне запросов той же страницы. Дольше
/// его не держат: оно занимает место входной точки и кучу ядра, а под нагрузкой
/// она закрывает молчащие через 1 с.
const H2_IDLE: Duration = Duration::from_secs(2);

struct Conn {
    client: TcpStream,
    /// Программа, чьё имя назвал клиент ([`shares::Sites`]).
    site: Option<usize>,
    /// Место сайта уже спрошено.
    placed: bool,
    /// До первого сообщения клиента, когда есть закрытые сайты: настройки
    /// рукопожатия зависят от имени ([`access`]). `tls` до того не начат.
    hello: Option<Acceptor>,
    tls: ServerConnection,
    ip: IpAddr,
    port: u16,
    /// Номер соединения (TLV `PP2_TYPE_UNIQUE_ID`).
    number: u64,
    /// После рукопожатия с ALPN `h2`.
    h2: Option<Box<H2>>,
    up: Option<TcpStream>,
    up_connected: bool,
    handshaking: bool,
    deadline: Instant,
    /// Открытый текст к программе (первым — заголовок PROXY).
    to_up: Vec<u8>,
    /// Открытый текст от программы, ещё не принятый rustls.
    to_client: Vec<u8>,
    /// Байты, которые rustls держит для клиента (без обрамления записей).
    tls_out: usize,
    /// Память соединения HTTP/1.1, посчитанная в [`Owners::queued`].
    queued: usize,
    client_eof: bool,
    up_eof: bool,
    /// Клиент уже прислал запрос (или его начало).
    asked: bool,
    /// Место отдано новому клиенту: закрыть, чего бы соединение ни ждало.
    evicted: bool,
    /// Входная точка запрос больше не принимает: остаток выбрасывается, а её
    /// ответ (413 на большое тело) дочитывается.
    up_broken: bool,
    up_shut: bool,
    /// Когда по нему последний раз шли данные.
    active: Instant,
    /// С какого времени в соединении HTTP/2 есть потоки.
    streams_since: Instant,
    /// С какого времени в соединении HTTP/2 нет ни потоков, ни неотданных
    /// ответов.
    no_streams: Option<Instant>,
    /// Ждёт ли запроса соединение HTTP/1.1.
    turn: Turn,
    /// Готовность сокетов по событиям mio (по фронту), как у [`H2Up`]:
    /// сокет читается и пишется, пока не вернёт `WouldBlock`, а после — не
    /// трогается до нового события. Без флагов каждый обход делал по
    /// пустому `read` с обеих сторон (EAGAIN): шесть из тринадцати
    /// системных вызовов запроса keep-alive, а их все обслуживает CPU 0.
    ready: Ready,
}

impl Conn {
    /// rustls → клиент.
    fn write_client(&mut self) -> io::Result<usize> {
        let n = self.tls.write_tls(&mut self.client)?;
        self.tls_out = if self.tls.wants_write() { self.tls_out.saturating_sub(n) } else { 0 };
        Ok(n)
    }

    fn seat(&self, id: usize) -> Seat {
        Seat {
            id,
            ip: self.ip,
            site: self.site,
            handshaking: self.handshaking,
            idle: self.idle(),
            streams: self.h2.as_ref().map_or(0, |h| h.ups.len() + h.idle.len()),
            busy: self.busy(),
            active: self.active,
        }
    }

    /// С какого времени ждёт следующего запроса; `None` — запрос идёт или
    /// ответ ещё не отдан клиенту.
    fn idle(&self) -> Option<Instant> {
        if self.h2.is_some() {
            return self.no_streams;
        }
        self.turn
            .idle()
            .filter(|_| self.to_client.is_empty() && !self.tls.wants_write())
    }

    /// Когда начат запрос, который идёт.
    fn busy(&self) -> Instant {
        if self.h2.is_some() { self.streams_since } else { self.turn.begun() }
    }

    /// Запрос у входной точки, клиенту ничего не должны: сколько ждать
    /// ответа, порции потока и следующего запроса, решает она (сроки
    /// манифеста длиннее простоя терминатора). Закроет — закроется и клиент.
    fn waits_for_gateway(&self) -> bool {
        if self.handshaking || self.client_eof || self.tls.wants_write() {
            return false;
        }
        match &self.h2 {
            Some(h) => !h.ups.is_empty(),
            None => self.asked && self.up_connected && !self.up_eof && self.to_client.is_empty(),
        }
    }
}

/// Флаги готовности соединения HTTP/1.1 (клиент и входная точка).
#[derive(Clone, Copy)]
struct Ready {
    client_read: bool,
    client_write: bool,
    up_read: bool,
    up_write: bool,
}

impl Ready {
    const ALL: Ready = Ready {
        client_read: true,
        client_write: true,
        up_read: true,
        up_write: true,
    };
}

struct Config {
    start: Instant,
    port: u16,
    upstream: SocketAddr,
    trace_prefix: Option<u64>,
    max_handshakes: u64,
    max_handshakes_per_ip: u64,
    max_conns_per_ip: u64,
    /// Всего соединений (С4, этап 18): ~64 КиБ кучи ядра на соединение,
    /// сверх предела — вытеснение старого соединения самого занятого адреса.
    max_conns: u64,
    /// Сокетов на кучу ядра процесса (`TLS_SOCKETS` — от ядра; без неё
    /// предела нет).
    sockets: Sockets,
    /// Память всех соединений под байты, которых ждут клиенты и
    /// входная точка. Без предела на всех 48 потоков по 64 КиБ с закрытым
    /// окном в каждом из 160 соединений — 0,5 ГиБ при памяти терминатора
    /// 256 МиБ.
    max_queued: usize,
    handshake: Duration,
    idle: Duration,
    /// Соединения с входной точкой переиспользуются потоками HTTP/2
    /// (`H2_REUSE=0` — соединение на поток, как раньше).
    h2_reuse: bool,
}

/// Чтение, которое помнит, вернуло ли оно меньше, чем просили. Ядро WS-OS
/// отдаёт за вызов всё, что накопилось, а о данных и о конце потока после него
/// сообщает новым фронтом EPOLLET (`user/socket.rs`, `recv_from`): короткое
/// чтение значит «больше нет», и следующее чтение — только по новому событию,
/// без вызова с EAGAIN.
struct ShortRead<'a, R: Read> {
    inner: &'a mut R,
    short: bool,
}

impl<R: Read> Read for ShortRead<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.short = n > 0 && n < buf.len();
        Ok(n)
    }
}

fn would_block(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::WouldBlock
}

fn interrupted(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::Interrupted
}

fn trace_connection(c: &Conn, cfg: &Config, result: &str) {
    if cfg.trace_prefix.is_some() {
        let proto = match c.tls.alpn_protocol() {
            Some(b"h2") => "h2",
            _ if c.handshaking => "-",
            _ => "http1",
        };
        println!("tls connection {:016x} {result} {proto}", c.number);
    }
}

/// Читает порцию от клиента и расшифровывает её в `to_up`. `read_tls` прямо из
/// сокета читает по 4 КиБ — при загрузке файла это вчетверо больше системных
/// вызовов. `false` — закрыть.
fn read_client(c: &mut Conn, buf: &mut [u8]) -> bool {
    let n = match c.client.read(buf) {
        Ok(n) => n,
        Err(e) if would_block(&e) => {
            c.ready.client_read = false;
            return true;
        }
        Err(e) if interrupted(&e) => return true,
        Err(_) => return false,
    };
    if n == 0 {
        c.client_eof = true;
        return true;
    }
    // Короткое чтение — всё прочитано (см. `ShortRead`).
    if n < buf.len() {
        c.ready.client_read = false;
    }
    let mut input = &buf[..n];
    let before = c.to_up.len();
    while !input.is_empty() && !c.client_eof {
        // Место у rustls есть всегда: расшифрованное забирается тут же.
        if c.tls.read_tls(&mut input).is_err() || c.tls.process_new_packets().is_err() {
            return false;
        }
        match c.tls.reader().read_to_end(&mut c.to_up) {
            // `close_notify`: дальше данных нет.
            Ok(_) => c.client_eof = true,
            Err(e) if would_block(&e) => {}
            Err(_) => c.client_eof = true,
        }
    }
    if c.to_up.len() > before {
        c.asked = true;
        c.turn.asked(Instant::now());
    }
    true
}

/// Имя сайта прочитано — рукопожатие идёт с настройками этого сайта. `false` —
/// закрыть: сообщение клиента не разобралось или не подошло.
fn greet(c: &mut Conn, access: &access::Access) -> bool {
    let Some(hello) = c.hello.as_mut() else { return true };
    let result = match hello.accept() {
        Ok(None) => return true,
        Ok(Some(accepted)) => {
            let config = access.config(accepted.client_hello().server_name());
            accepted.into_connection(config)
        }
        Err(e) => Err(e),
    };
    match result {
        Ok(tls) => {
            c.tls = tls;
            c.hello = None;
            true
        }
        Err((_, mut alert)) => {
            let _ = alert.write(&mut c.client);
            false
        }
    }
}

/// Продвигает соединение, насколько можно без ожидания. `false` — закрыть.
#[allow(clippy::too_many_arguments)]
fn progress(
    c: &mut Conn,
    access: &access::Access,
    cfg: &Config,
    stats: &mut Stats,
    poll: &Poll,
    owners: &mut Owners,
    conn_id: usize,
    buf: &mut [u8],
) -> bool {
    if c.h2.is_some() {
        return progress_h2(c, cfg, stats, poll, owners, conn_id, buf);
    }
    let up_token = Token(conn_id * 2 + 1);
    loop {
        let mut moved = false;
        let own = c.to_up.capacity() + c.to_client.capacity() + c.tls_out;
        let tight = owners.recount(&mut c.queued, own) >= cfg.max_queued;
        let most_up = queue_limit(MAX_REQUEST_QUEUED, tight);
        let most_client = queue_limit(MAX_REPLY_QUEUED, tight);
        // Клиент → rustls → открытый текст.
        if c.up.is_some()
            && !c.client_eof
            && c.to_up.len() < most_up
            && c.ready.client_read
        {
            if !read_client(c, &mut buf[..portion(c.to_up.len(), most_up)]) {
                let _ = c.tls.write_tls(&mut c.client);
                return false;
            }
            moved = true;
        } else if c.up.is_none()
            && !c.client_eof
            && c.to_up.len() < MAX_QUEUED
            && c.ready.client_read
        {
            let mut r = ShortRead {
                inner: &mut c.client,
                short: false,
            };
            let read = match c.hello.as_mut() {
                Some(hello) => hello.read_tls(&mut r),
                None => c.tls.read_tls(&mut r),
            };
            match read {
                Ok(0) => c.client_eof = true,
                Ok(_) => {
                    moved = true;
                    if r.short {
                        c.ready.client_read = false;
                    }
                }
                Err(e) if would_block(&e) => c.ready.client_read = false,
                Err(e) if interrupted(&e) => {}
                Err(_) => return false,
            }
            if !greet(c, access) {
                stats.failed += 1;
                return false;
            }
            if c.hello.is_none() && c.tls.process_new_packets().is_err() {
                // Предупреждение клиенту (если успеет) — и закрыть.
                let _ = c.tls.write_tls(&mut c.client);
                if c.handshaking {
                    stats.failed += 1;
                }
                return false;
            }
        }
        if c.handshaking && !c.tls.is_handshaking() {
            c.handshaking = false;
            stats.handshakes -= 1;
            stats.accepted += 1;
            trace_connection(c, cfg, "accepted");
            c.deadline = Instant::now() + cfg.idle;
            c.turn = Turn::opened(Instant::now());
            if c.tls.alpn_protocol() == Some(b"h2") {
                stats.h2_conns += 1;
                c.h2 = Some(Box::new(H2 {
                    conn: wsos_h2::Conn::new(wsos_h2::Limits {
                        keep_alive: cfg.h2_reuse,
                        ..wsos_h2::Limits::default()
                    }),
                    queued: 0,
                    ups: HashMap::new(),
                    idle: Vec::new(),
                }));
                return progress_h2(c, cfg, stats, poll, owners, conn_id, buf);
            }
            match TcpStream::connect(cfg.upstream) {
                Ok(mut up) => {
                    // Без Нейгла и к входной точке ядра (её сокеты — тоже).
                    let _ = up.set_nodelay(true);
                    if poll
                        .registry()
                        .register(&mut up, up_token, Interest::READABLE | Interest::WRITABLE)
                        .is_err()
                    {
                        stats.upstream_errors += 1;
                        return false;
                    }
                    // PROXY v2 с именем из SNI (этап 14): входная точка
                    // сверяет его с `Host` запроса.
                    let header = proxy_header(c, cfg);
                    c.to_up.splice(0..0, header);
                    c.up = Some(up);
                    c.ready.up_read = true;
                    c.ready.up_write = true;
                }
                Err(_) => {
                    stats.upstream_errors += 1;
                    return false;
                }
            }
            moved = true;
        }
        if !c.handshaking {
            while c.to_up.len() < most_up {
                match c.tls.reader().read(buf) {
                    Ok(0) => {
                        c.client_eof = true;
                        break;
                    }
                    Ok(n) => {
                        c.asked = true;
                        c.to_up.extend_from_slice(&buf[..n]);
                        c.turn.asked(Instant::now());
                        moved = true;
                    }
                    Err(e) if would_block(&e) => break,
                    Err(_) => {
                        c.client_eof = true;
                        break;
                    }
                }
            }
        }
        // Открытый текст → программа.
        if let Some(up) = c.up.as_mut() {
            if !c.up_connected {
                match up.peer_addr() {
                    Ok(_) => c.up_connected = true,
                    Err(e) if e.kind() == io::ErrorKind::NotConnected || would_block(&e) => {}
                    Err(_) => {
                        stats.upstream_errors += 1;
                        return false;
                    }
                }
                if let Ok(Some(_)) | Err(_) = up.take_error() {
                    stats.upstream_errors += 1;
                    return false;
                }
            }
            if c.up_connected {
                if c.up_broken {
                    c.to_up.clear();
                }
                while !c.to_up.is_empty() && c.ready.up_write {
                    match up.write(&c.to_up) {
                        Ok(0) => return false,
                        Ok(n) => {
                            c.to_up.drain(..n);
                            moved = true;
                        }
                        Err(e) if would_block(&e) => c.ready.up_write = false,
                        Err(e) if interrupted(&e) => break,
                        Err(_) => {
                            c.up_broken = true;
                            c.to_up.clear();
                            c.ready.up_read = true;
                        }
                    }
                }
                if c.client_eof && c.to_up.is_empty() && !c.up_shut {
                    let _ = up.shutdown(std::net::Shutdown::Write);
                    c.up_shut = true;
                }
                // Программа → rustls (буфер rustls ограничен — остаток ждёт).
                while !c.up_eof && c.to_client.len() < most_client && c.ready.up_read {
                    let part = &mut buf[..portion(c.to_client.len(), most_client)];
                    match up.read(part) {
                        Ok(0) => c.up_eof = true,
                        Ok(n) => {
                            c.to_client.extend_from_slice(&part[..n]);
                            c.turn.answered(&part[..n], Instant::now());
                            moved = true;
                            // Короткое чтение — всё прочитано (см. `ShortRead`).
                            if n < part.len() && !c.up_broken {
                                c.ready.up_read = false;
                            }
                        }
                        Err(e) if would_block(&e) && !c.up_broken => c.ready.up_read = false,
                        Err(e) if interrupted(&e) => break,
                        Err(_) => c.up_eof = true,
                    }
                }
            }
        }
        // Памяти на всех нет — rustls копит не больше одной записи.
        if !c.to_client.is_empty() && !(tight && c.tls.wants_write()) {
            let part = c.to_client.len().min(most_client);
            match c.tls.writer().write(&c.to_client[..part]) {
                Ok(n) if n > 0 => {
                    c.tls_out += n;
                    c.to_client.drain(..n);
                    moved = true;
                }
                _ => {}
            }
        }
        if c.up_eof && c.to_client.is_empty() {
            c.tls.send_close_notify();
        }
        // rustls → клиент.
        while c.tls.wants_write() && c.ready.client_write {
            match c.write_client() {
                Ok(0) => return false,
                Ok(_) => moved = true,
                Err(e) if would_block(&e) => c.ready.client_write = false,
                Err(e) if interrupted(&e) => break,
                Err(_) => return false,
            }
        }
        if moved {
            c.active = Instant::now();
            c.deadline = c.deadline.max(
                Instant::now()
                    + if c.handshaking {
                        Duration::ZERO
                    } else {
                        cfg.idle
                    },
            );
        }
        // Конец: программа закончила и всё отдано клиенту, или клиент ушёл и
        // программа закончила.
        if c.up_eof && c.to_client.is_empty() && !c.tls.wants_write() {
            return false;
        }
        if c.client_eof && c.handshaking {
            return false;
        }
        if !moved {
            for queue in [&mut c.to_up, &mut c.to_client] {
                if queue.is_empty() && queue.capacity() > KEEP_BUFFER {
                    queue.shrink_to(0);
                }
            }
            let own = c.to_up.capacity() + c.to_client.capacity() + c.tls_out;
            owners.recount(&mut c.queued, own);
            return true;
        }
    }
}

/// Заголовок PROXY v2: адрес клиента, SNI, ALPN, версия TLS, номер
/// соединения.
fn proxy_header(c: &Conn, cfg: &Config) -> Vec<u8> {
    let version = c.tls.protocol_version().map(|v| match v {
        rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3",
        rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2",
        _ => "TLS",
    });
    let tls = ProxyTls {
        alpn: c.tls.alpn_protocol(),
        version,
        conn: c.number,
        client_key: access::client_key(&c.tls),
    };
    wsos_http1::proxy_v2_tls(
        (c.ip, c.port),
        (cfg.upstream.ip(), cfg.port),
        c.tls.server_name(),
        &tls,
    )
}

/// Закрыть соединение потока с входной точкой; `reset` — сбросом TCP
/// (клиент бросил поток: входная точка отменяет запрос без вопроса о FIN).
fn drop_up(mut up: H2Up, reset: bool, poll: &Poll, owners: &mut Owners) {
    let _ = poll.registry().deregister(&mut up.sock);
    owners.remove(up.token);
    if reset {
        // SO_LINGER 0: close() шлёт RST.
        let l = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        // SAFETY: дескриптор открыт, структура — на стеке нужного размера.
        unsafe {
            libc::setsockopt(
                std::os::fd::AsRawFd::as_raw_fd(&up.sock),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&l as *const libc::linger).cast(),
                std::mem::size_of::<libc::linger>() as libc::socklen_t,
            );
        }
    }
}

/// Свободное соединение с входной точкой для нового потока: свежее и
/// молчащее (данные или FIN в свободном соединении — входная точка его
/// закрывает или рассинхронизирована; такое закрывается).
fn take_idle(
    idle: &mut Vec<(H2Up, Instant)>,
    poll: &Poll,
    owners: &mut Owners,
) -> Option<H2Up> {
    while let Some((mut up, since)) = idle.pop() {
        let mut probe = [0u8; 1];
        let quiet = since.elapsed() < H2_IDLE
            && matches!(up.sock.read(&mut probe), Err(e) if would_block(&e));
        if quiet {
            return Some(up);
        }
        drop_up(up, false, poll, owners);
    }
    None
}

/// Новое соединение с входной точкой для потока.
fn open_up(poll: &Poll, cfg: &Config) -> Option<H2Up> {
    let mut sock = TcpStream::connect(cfg.upstream).ok()?;
    let _ = sock.set_nodelay(true);
    let token = H2_TOKEN | NEXT_H2_TOKEN.fetch_add(1, Ordering::Relaxed);
    poll.registry()
        .register(&mut sock, Token(token), Interest::READABLE | Interest::WRITABLE)
        .ok()?;
    Some(H2Up {
        sock,
        token,
        connected: false,
        eof: false,
        broken: false,
        again: None,
        readable: false,
        writable: true,
    })
}

/// Запрос потока, который можно отправить ещё раз (RFC 9110, 9.2.2): целиком
/// здесь, без тела и ничего не меняет.
fn repeatable(conn: &wsos_h2::Conn, id: u32) -> Option<Vec<u8>> {
    let request = conn.up_pending(id);
    let safe = request.starts_with(b"GET ") || request.starts_with(b"HEAD ");
    (safe && request.len() <= CHUNK && conn.request_body(id) == Some(wsos_h2::ReqBody::None))
        .then(|| request.to_vec())
}

static NEXT_H2_TOKEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Соединения законченных и сброшенных потоков: свободным или закрыть. `true` —
/// такие были.
fn drop_closed(h: &mut H2, poll: &Poll, owners: &mut Owners) -> bool {
    let mut any = false;
    for (id, reset) in h.conn.closed() {
        let reuse = h.conn.reusable(id);
        if let Some(up) = h.ups.remove(&id) {
            if reuse && !reset && up.connected && !up.eof && !up.broken && h.idle.len() < H2_IDLE_MAX {
                h.idle.push((up, Instant::now()));
            } else {
                drop_up(up, reset, poll, owners);
            }
            any = true;
        }
    }
    any
}

/// Соединение HTTP/2: клиент ↔ `wsos-h2` ↔ соединения потоков с входной
/// точкой. `false` — закрыть.
fn progress_h2(
    c: &mut Conn,
    cfg: &Config,
    stats: &mut Stats,
    poll: &Poll,
    owners: &mut Owners,
    conn_id: usize,
    buf: &mut [u8],
) -> bool {
    let header = proxy_header(c, cfg);
    let h = c.h2.as_mut().expect("h2");
    loop {
        let mut moved = false;
        h.conn.set_now(cfg.start.elapsed().as_millis() as u64);
        // Памяти на всех больше нет: соединение, у которого своей уже много,
        // ждёт, пока её заберут, и новых байт не читает. Разбудит то же
        // событие, что освободит память, или обход раз в 0,5 с.
        let own = h.conn.queued();
        let all = owners.recount(&mut h.queued, own.to_up + own.to_client + c.tls_out);
        let full = |own: usize, more: usize| {
            all + more >= cfg.max_queued && own + more >= H2_QUEUED_MIN
        };
        let reads_client = !full(own.to_up, 0);
        let mut answered = 0;
        // Клиент → rustls → wsos-h2 (пока ответы клиенту не копятся). Как
        // в HTTP/1.1, чтение — по готовности: без неё каждый проход цикла
        // (на каждое событие соединения с входной точкой) читал клиента
        // впустую — при скачивании это была половина вызовов терминатора.
        if !c.client_eof && reads_client && h.conn.wants_read() && c.ready.client_read {
            let mut r = ShortRead {
                inner: &mut c.client,
                short: false,
            };
            match c.tls.read_tls(&mut r) {
                Ok(0) => c.client_eof = true,
                Ok(_) => {
                    moved = true;
                    if r.short {
                        c.ready.client_read = false;
                    }
                }
                Err(e) if would_block(&e) => c.ready.client_read = false,
                Err(e) if interrupted(&e) => {}
                Err(_) => return false,
            }
            if c.tls.process_new_packets().is_err() {
                let _ = c.tls.write_tls(&mut c.client);
                return false;
            }
        }
        while reads_client && h.conn.wants_read() {
            match c.tls.reader().read(buf) {
                Ok(0) => {
                    c.client_eof = true;
                    break;
                }
                Ok(n) => {
                    moved = true;
                    if h.conn.recv(&buf[..n]).is_err() {
                        stats.h2_errors += 1;
                        break;
                    }
                }
                Err(e) if would_block(&e) => {
                    // Кадры, отложенные, пока клиент не забирал ответы.
                    let _ = h.conn.recv(&[]);
                    break;
                }
                Err(_) => {
                    c.client_eof = true;
                    break;
                }
            }
        }
        // Места отменённых потоков — раньше новых: клиент отменил и открыл в
        // одной пачке кадров, и на пределе новому достался бы отказ.
        moved |= drop_closed(h, poll, owners);
        // Новые потоки — соединения с входной точкой.
        for id in h.conn.opened() {
            stats.h2_streams += 1;
            // Поток сброшен в той же пачке кадров (rapid reset): соединение
            // с входной точкой ему не нужно.
            if h.conn.request_body(id).is_none() {
                continue;
            }
            if let Some(mut up) = take_idle(&mut h.idle, poll, owners) {
                // Пока соединение было свободным, события не учитывались.
                up.readable = true;
                up.writable = true;
                up.again = repeatable(&h.conn, id);
                stats.h2_reused += 1;
                h.ups.insert(id, up);
                moved = true;
                continue;
            }
            if owners.full(c.ip, c.site, stats.conns as usize, cfg.sockets) {
                stats.h2_refused += 1;
                h.conn.refuse(id);
                moved = true;
                continue;
            }
            match open_up(poll, cfg) {
                Some(up) => {
                    owners.insert(up.token, conn_id, c.ip, c.site);
                    h.ups.insert(id, up);
                    // Заголовок PROXY — первым, до байтов запроса.
                    h.conn.up_prepend(id, &header);
                }
                None => {
                    stats.upstream_errors += 1;
                    h.conn.upstream_failed(id);
                }
            }
            moved = true;
        }
        // Соединения потоков: запрос туда, ответ обратно.
        let ids: Vec<u32> = h.ups.keys().copied().collect();
        let mut again = Vec::new();
        for id in ids {
            let up = h.ups.get_mut(&id).expect("up");
            if !up.connected {
                // Неблокирующий connect: исход — событием записи.
                if !up.writable {
                    continue;
                }
                match up.sock.peer_addr() {
                    Ok(_) => up.connected = true,
                    Err(e) if e.kind() == io::ErrorKind::NotConnected || would_block(&e) => {}
                    Err(_) => {
                        stats.upstream_errors += 1;
                        h.conn.upstream_failed(id);
                        continue;
                    }
                }
                if let Ok(Some(_)) | Err(_) = up.sock.take_error() {
                    stats.upstream_errors += 1;
                    h.conn.upstream_failed(id);
                    continue;
                }
                if !up.connected {
                    up.writable = false;
                    continue;
                }
            }
            while up.writable {
                let pending = h.conn.up_pending(id);
                if pending.is_empty() {
                    break;
                }
                if up.broken {
                    let n = pending.len();
                    h.conn.up_written(id, n);
                    moved = true;
                    continue;
                }
                match up.sock.write(pending) {
                    Ok(0) => break,
                    Ok(n) => {
                        h.conn.up_written(id, n);
                        moved = true;
                    }
                    Err(e) if would_block(&e) => up.writable = false,
                    Err(e) if interrupted(&e) => break,
                    Err(_) => {
                        up.broken = true;
                        up.readable = true;
                    }
                }
            }
            let mut lost = None;
            while !up.eof && up.readable {
                // Ответ — пачкой: каждая порция стоит вызова и обхода потоков.
                // Общая память кончается — по одной записи.
                let most = if all + answered + BATCH > cfg.max_queued { CHUNK } else { BATCH };
                let room = h.conn.response_room(id).min(most);
                if room == 0 || full(own.to_client, answered) {
                    break;
                }
                match up.sock.read(&mut buf[..room]) {
                    // Входная точка закрыла свободное соединение раньше, чем до
                    // неё дошёл запрос: ответа не было ни байта.
                    Ok(0) if up.again.is_some() => {
                        lost = up.again.take();
                        break;
                    }
                    Err(e) if up.again.is_some() && !would_block(&e) && !interrupted(&e) => {
                        lost = up.again.take();
                        break;
                    }
                    Ok(0) => {
                        up.eof = true;
                        h.conn.response_eof(id);
                        moved = true;
                    }
                    Ok(n) => {
                        up.again = None;
                        h.conn.response(id, &buf[..n]);
                        answered += n;
                        moved = true;
                        // Короткое чтение — всё прочитано (см. `ShortRead`).
                        if n < room && !up.broken {
                            up.readable = false;
                        }
                    }
                    Err(e) if would_block(&e) && !up.broken => up.readable = false,
                    Err(e) if interrupted(&e) => break,
                    Err(_) => {
                        up.eof = true;
                        h.conn.upstream_failed(id);
                    }
                }
            }
            if let Some(request) = lost {
                again.push((id, request));
            }
        }
        // Запросы, потерянные вместе с закрытым соединением, уходят в новое.
        for (id, request) in again {
            moved = true;
            let Some(fresh) = open_up(poll, cfg) else {
                stats.upstream_errors += 1;
                h.conn.upstream_failed(id);
                continue;
            };
            let left = h.conn.up_pending(id).len();
            h.conn.up_written(id, left);
            h.conn.up_prepend(id, &[header.as_slice(), &request].concat());
            stats.h2_retried += 1;
            if let Some(old) = h.ups.insert(id, fresh) {
                drop_up(old, false, poll, owners);
            }
            owners.insert(h.ups[&id].token, conn_id, c.ip, c.site);
        }
        // Ответ дочитан, запрос отдан: соединение с входной точкой свободно,
        // хотя клиент ответ ещё не забрал. Иначе медленный клиент держал бы
        // его до конца потока.
        let ready: Vec<(u32, bool)> = h
            .ups
            .keys()
            .filter_map(|&id| h.conn.upstream_done(id).map(|reuse| (id, reuse)))
            .collect();
        for (id, reuse) in ready {
            if let Some(up) = h.ups.remove(&id) {
                if reuse && up.connected && !up.eof && !up.broken && h.idle.len() < H2_IDLE_MAX {
                    h.idle.push((up, Instant::now()));
                } else {
                    drop_up(up, false, poll, owners);
                }
                moved = true;
            }
        }
        moved |= drop_closed(h, poll, owners);
        // Просроченные свободные соединения — закрыть (FIN: запроса в них нет).
        while h.idle.first().is_some_and(|(_, t)| t.elapsed() >= H2_IDLE) {
            let (up, _) = h.idle.remove(0);
            drop_up(up, false, poll, owners);
        }
        h.conn.flush();
        h.conn.tick(cfg.start.elapsed().as_millis() as u64);
        // wsos-h2 → rustls (буфер rustls ограничен — остаток ждёт).
        let out = h.conn.out();
        if !out.is_empty() && !(all >= cfg.max_queued && c.tls.wants_write()) {
            match c.tls.writer().write(out) {
                Ok(n) if n > 0 => {
                    c.tls_out += n;
                    out.drain(..n);
                    moved = true;
                }
                _ => {}
            }
        }
        // rustls → клиент.
        while c.tls.wants_write() && c.ready.client_write {
            match c.tls.write_tls(&mut c.client) {
                Ok(0) => return false,
                Ok(n) => {
                    c.tls_out = if c.tls.wants_write() { c.tls_out.saturating_sub(n) } else { 0 };
                    moved = true;
                }
                Err(e) if would_block(&e) => c.ready.client_write = false,
                Err(e) if interrupted(&e) => break,
                Err(_) => return false,
            }
        }
        if moved {
            c.active = Instant::now();
            c.deadline = c.deadline.max(c.active + cfg.idle);
        }
        // Служебные кадры (PING) соединение без потоков не продлевают.
        if c.no_streams.is_some() && h.conn.active() != 0 {
            c.streams_since = Instant::now();
        }
        // Поток закрыт с последним кадром ответа, а сам кадр клиент мог ещё не
        // забрать: такое соединение места не уступает.
        let flushed = h.conn.out().is_empty() && !c.tls.wants_write();
        let free = h.conn.active() == 0 && flushed;
        c.no_streams = free.then(|| c.no_streams.unwrap_or_else(Instant::now));
        if c.no_streams.is_some_and(|t| t.elapsed() >= cfg.idle) {
            h.conn.goaway();
        }
        if h.conn.finished() && h.conn.out().is_empty() && !c.tls.wants_write() {
            c.tls.send_close_notify();
            let _ = c.tls.write_tls(&mut c.client);
            return false;
        }
        if c.client_eof {
            return false;
        }
        if !moved {
            // Не раньше: следующая порция того же ответа брала бы память снова.
            let out = h.conn.out();
            if out.is_empty() && out.capacity() > H2_OUT_KEEP {
                out.shrink_to_fit();
            }
            return true;
        }
    }
}

/// Сертификаты по SNI: имена записей набора и ключи к ним.
#[derive(Debug)]
struct Resolver {
    names: wsos_manifest::server::Names,
    keys: Vec<Arc<CertifiedKey>>,
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        certset::pick(&self.names, hello.server_name()).map(|i| self.keys[i].clone())
    }
}

/// Набор из файла TLS_SET (или пара TLS_CERT/TLS_KEY) — в настройки rustls.
/// Запись, которая не разобралась (битый PEM, ключ не от сертификата), пропускается.
fn load(
    provider: &Arc<CryptoProvider>,
    legacy: &Option<(String, String)>,
    tickets: &Arc<tickets::Tickets>,
) -> Result<Arc<rustls::ServerConfig>, String> {
    let set = std::env::var("TLS_SET").ok();
    let mut server = load_with(
        provider,
        set.as_deref(),
        legacy,
        !std::env::var("HTTP2").is_ok_and(|v| v == "0"),
    )?;
    // Других владельцев у новых настроек ещё нет.
    if let Some(config) = Arc::get_mut(&mut server) {
        config.ticketer = tickets.clone();
    }
    Ok(server)
}

/// Имена сайтов с номерами их программ и сколько программ: из файла TLS_SET.
/// Ядро прежней версии их не пишет — тогда места не делятся. И настройки
/// закрытых сайтов поверх общих `server`.
fn site_names(server: &Arc<rustls::ServerConfig>) -> ((wsos_manifest::server::Names, usize), access::Access) {
    let text = std::env::var("TLS_SET").ok().and_then(|path| std::fs::read_to_string(path).ok());
    let text = text.map(zeroize::Zeroizing::new);
    let text = text.as_ref().map_or("", |t| t.as_str());
    (certset::parse_sites(text), access::Access::new(text, server))
}

fn load_with(
    provider: &Arc<CryptoProvider>,
    tls_set: Option<&str>,
    legacy: &Option<(String, String)>,
    http2: bool,
) -> Result<Arc<rustls::ServerConfig>, String> {
    let entries = match (tls_set, legacy) {
        (Some(path), _) => {
            // В файле — все закрытые ключи машины.
            let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
            let text = zeroize::Zeroizing::new(text);
            certset::parse(&text).map_err(|e| format!("{path}: {e}"))?
        }
        (None, Some((cert, key))) => {
            vec![Entry {
                server: String::new(),
                default: true,
                names: Vec::new(),
                cert_pem: cert.clone(),
                key_pem: key.clone(),
            }]
        }
        (None, None) => return Err(String::from("no TLS_SET or TLS_CERT/TLS_KEY")),
    };
    build_server(provider, entries, http2)
}

fn build_server(
    provider: &Arc<CryptoProvider>,
    entries: Vec<Entry>,
    http2: bool,
) -> Result<Arc<rustls::ServerConfig>, String> {
    let mut kept = Vec::new();
    let mut keys = Vec::new();
    for mut e in entries {
        // Ключ держит только rustls: вторая копия в PEM терминатору не нужна.
        let key_pem = zeroize::Zeroizing::new(std::mem::take(&mut e.key_pem));
        let label = if e.server.is_empty() {
            "common"
        } else {
            e.server.as_str()
        };
        // Битый блок PEM в цепочке — вся запись мимо: обрезанная молча
        // цепочка отдавалась бы клиентам без промежуточных сертификатов.
        let certs: Vec<CertificateDer<'static>> =
            match CertificateDer::pem_slice_iter(e.cert_pem.as_bytes()).collect() {
                Ok(c) => c,
                Err(err) => {
                    println!("tls: {label}: bad certificate PEM: {err:?}: skipped");
                    continue;
                }
            };
        let key = match PrivateKeyDer::from_pem_slice(key_pem.as_bytes()) {
            Ok(k) => k,
            Err(err) => {
                println!("tls: {label}: bad key: {err}: skipped");
                continue;
            }
        };
        match CertifiedKey::from_der(certs, key, provider) {
            Ok(k) => {
                keys.push(Arc::new(k));
                kept.push(e);
            }
            Err(err) => println!("tls: {label}: certificate: {err}: skipped"),
        }
    }
    if kept.is_empty() {
        return Err(String::from("no usable certificate"));
    }
    let names: Vec<String> = kept
        .iter()
        .map(|e| {
            if e.server.is_empty() {
                String::from("common")
            } else {
                e.server.clone()
            }
        })
        .collect();
    let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Resolver {
            names: certset::names(&kept),
            keys,
        }));
    // `h2` — первым: клиент, который умеет оба, выберет его.
    server.alpn_protocols = if http2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    // Для клиентов без билетов (и когда ключей билетов нет): по умолчанию —
    // 256 сессий на всех.
    server.session_storage = ServerSessionMemoryCache::new(SESSIONS);
    println!("tls: certificates: {}", names.join(", "));
    Ok(Arc::new(server))
}

static RELOAD: AtomicBool = AtomicBool::new(false);

extern "C" fn on_hup(_: libc::c_int) {
    RELOAD.store(true, Ordering::Relaxed);
}

fn main() {
    let cert = std::env::var("TLS_CERT").unwrap_or_default();
    let key = std::env::var("TLS_KEY").unwrap_or_default();
    // SAFETY: поток один, до любых других потоков.
    unsafe {
        std::env::remove_var("TLS_CERT");
        std::env::remove_var("TLS_KEY");
    }
    let legacy = (!cert.is_empty() && !key.is_empty()).then_some((cert, key));
    // SAFETY: обработчик только ставит флаг (async-signal-safe); цикл
    // событий просыпается не реже чем раз в 500 мс и перечитывает набор.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_hup as *const () as usize;
        sa.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGHUP, &sa, std::ptr::null_mut());
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tickets = tickets::Tickets::new(std::env::var_os("TLS_TICKETS").map(Into::into));
    let mut tickets_timer = tickets::Timer::new();
    let mut server = match load(&provider, &legacy, &tickets) {
        Ok(c) => c,
        Err(e) => {
            println!("tls: {e}");
            std::process::exit(2);
        }
    };

    let upstream_host: IpAddr = std::env::var("UPSTREAM_HOST")
        .ok()
        .and_then(|h| h.parse().ok())
        .unwrap_or([127, 0, 0, 1].into());
    let trace_prefix = if std::env::var("TLS_TRACE_CONNECTIONS").is_ok_and(|v| v == "1") {
        let mut bytes = [0u8; 8];
        if provider.secure_random.fill(&mut bytes).is_ok() {
            Some(u64::from_be_bytes(bytes) | (1 << 63))
        } else {
            println!("tls: connection tracing unavailable without RNG");
            None
        }
    } else {
        None
    };
    let port = std::env::var("TLS_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(443);
    // epoll — до `listen`: открытый порт ядро считает готовностью и
    // запечатывает процесс, а `epoll_create1` после этого запрещён
    // (TLS_STARTUP_ONLY; раньше быстрый путь пропускал его, аудит
    // 2026-12-16, M11).
    let mut poll = Poll::new().expect("epoll");
    // `::` принимает и IPv4; без IPv6 остаётся IPv4. При порте 0 выбор
    // остаётся за ОС, фактический порт идёт в журнал и в заголовок PROXY.
    let mut listener = TcpListener::bind(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port))
        .or_else(|_| TcpListener::bind(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port)))
        .unwrap_or_else(|e| {
            println!("tls: listen on {port}: {e}");
            std::process::exit(1);
        });
    let bound_port = if port == 0 {
        listener.local_addr().expect("listener address").port()
    } else {
        port
    };
    let memory = num("TLS_MEMORY_MIB", 0);
    let max_conns = num("MAX_CONNS", conns_that_fit(num("TLS_SOCKETS", 0), memory));
    let cfg = Config {
        start: Instant::now(),
        port: bound_port,
        upstream: SocketAddr::new(upstream_host, num("UPSTREAM_PORT", 3000) as u16),
        trace_prefix,
        max_handshakes: num("MAX_HANDSHAKES", 64),
        max_handshakes_per_ip: num("MAX_HANDSHAKES_PER_IP", 4),
        max_conns,
        // За одним адресом бывает офис: восьмая часть мест, как у входной точки.
        max_conns_per_ip: num("MAX_CONNS_PER_IP", (max_conns / 8).clamp(32, 512)),
        sockets: Sockets(num("TLS_SOCKETS", 1 << 20) as usize),
        max_queued: num("H2_QUEUED_KIB", queued_that_fit(memory)) as usize * 1024,
        // 10 с (RESILIENCE Т5): на плохих сетях рукопожатие с повторами
        // пакетов дольше 5 с; от медленных атак — бюджет рукопожатий и
        // предел на адрес.
        handshake: Duration::from_secs(num("HANDSHAKE_S", 10)),
        idle: Duration::from_secs(num("IDLE_S", 75)),
        h2_reuse: !std::env::var("H2_REUSE").is_ok_and(|v| v == "0"),
    };
    poll.registry()
        .register(&mut listener, LISTENER, Interest::READABLE)
        .expect("register");
    println!(
        "tls listening on {}, upstream {}, handshakes <= {} ({} per address), {} s (rustls)",
        cfg.port,
        cfg.upstream,
        cfg.max_handshakes,
        cfg.max_handshakes_per_ip,
        cfg.handshake.as_secs()
    );

    let (mut names, mut access) = site_names(&server);
    let mut sites = Sites {
        conns: cfg.max_conns as usize,
        sockets: cfg.sockets.shared(),
        count: names.1,
    };
    let mut conns: HashMap<usize, Conn> = HashMap::new();
    // Токен соединения потока HTTP/2 → соединение клиента.
    let mut owners = Owners::default();
    owners.resite(sites, &HashMap::new());
    // Приём прервался ошибкой (например, нет дескрипторов): событие epoll уже
    // истрачено, и без новой подписки очередь ждала бы следующего клиента.
    let mut accept_failed = false;
    let mut next_id: usize = 1;
    let mut stats = Stats::default();
    let mut events = Events::with_capacity(256);
    let mut last_line = String::new();
    let mut last_report = Instant::now();
    let mut buf = vec![0u8; BATCH];
    let mut last_sweep = Instant::now();
    let mut toll = toll::Toll::new(Instant::now());
    // Рукопожатия, до которых очередь в прошлом круге не дошла.
    let mut later: Vec<usize> = Vec::new();
    loop {
        if RELOAD.swap(false, Ordering::Relaxed) {
            tickets.refresh();
            match load(&provider, &legacy, &tickets) {
                Ok(c) => {
                    server = c;
                    (names, access) = site_names(&server);
                    sites.count = names.1;
                    // Убранный ключ теряет и открытые соединения.
                    let mut shut = Vec::new();
                    for (&id, c) in conns.iter_mut().filter(|(_, c)| c.placed) {
                        if !c.handshaking && !access.permits(&c.tls) {
                            c.evicted = true;
                            shut.push(id);
                        }
                    }
                    later.extend(shut);
                    for c in conns.values_mut().filter(|c| c.placed) {
                        c.site = certset::pick(&names.0, c.tls.server_name());
                    }
                    let now = conns.iter().filter_map(|(&id, c)| Some((id, c.site?)));
                    owners.resite(sites, &now.collect());
                }
                Err(e) => println!("tls: reload: {e}: the previous certificates stay"),
            }
        }
        if tickets_timer.due() {
            tickets.refresh();
        }
        let wait = Duration::from_millis(if later.is_empty() { 500 } else { 0 });
        if let Err(e) = poll.poll(&mut events, Some(wait)) {
            if interrupted(&e) {
                continue;
            }
            println!("tls: poll: {e}");
            std::process::exit(1);
        }
        let mut touched = std::mem::take(&mut later);
        for ev in events.iter() {
            if ev.token() == LISTENER {
                // Уже вытесненные в этой пачке: они ещё в `conns` до обхода
                // ниже, и без списка жертвой снова стал бы тот же, а мест —
                // больше `max_conns` (аудит 2026-12-16, L5).
                let mut doomed: Vec<usize> = Vec::new();
                loop {
                    let (mut sock, addr) = match listener.accept() {
                        Ok(x) => x,
                        Err(e) if would_block(&e) => break,
                        Err(_) => {
                            accept_failed = true;
                            break;
                        }
                    };
                    // Без Нейгла: последняя запись ответа и close_notify не
                    // ждут отложенного ACK клиента (EC2: 45 соединений в
                    // секунду вместо сотен у nginx с `tcp_nodelay on`).
                    let _ = sock.set_nodelay(true);
                    let ip = addr.ip().to_canonical();
                    let net = client_net(ip);
                    // Сети /64 одного клиента вместе: четверть рукопожатий и
                    // половина соединений.
                    let wide = wide_net(ip);
                    // Один проход, и без копии мест: при потоке соединений его
                    // цена ложится на каждое.
                    let (mut per_ip_hs, mut per_ip, mut wide_hs, mut wide_all) = (0u64, 0u64, 0u64, 0u64);
                    for c in conns.values().filter(|c| wide_net(c.ip) == wide) {
                        let hs = u64::from(c.handshaking);
                        (wide_hs, wide_all) = (wide_hs + hs, wide_all + 1);
                        if client_net(c.ip) == net {
                            (per_ip_hs, per_ip) = (per_ip_hs + hs, per_ip + 1);
                        }
                    }
                    if per_ip_hs >= cfg.max_handshakes_per_ip
                        || per_ip >= cfg.max_conns_per_ip
                        || wide_hs >= (cfg.max_handshakes / 4).max(cfg.max_handshakes_per_ip)
                        || wide_all >= (cfg.max_conns / 2).max(cfg.max_conns_per_ip)
                    {
                        stats.rejected += 1;
                        drop(sock);
                        continue;
                    }
                    let seats: Vec<Seat> = conns
                        .iter()
                        .filter(|(id, _)| !doomed.contains(id))
                        .map(|(&id, c)| c.seat(id))
                        .collect();
                    // Все места заняты или кончается куча ядра — одно уступает
                    // новому клиенту, а если уступить некому, он получает
                    // отказ. Кучу занимают больше потоки, чем соединения, —
                    // уступает соединение с потоками.
                    let heap = if !cfg.sockets.tight(seats.len(), owners.len()) {
                        Heap::Enough
                    } else if owners.len() > 2 * seats.len() {
                        Heap::Short(owners.heaviest(&doomed))
                    } else {
                        Heap::Short(None)
                    };
                    let place = shares::place(
                        &seats,
                        ip,
                        Instant::now(),
                        cfg.max_conns,
                        cfg.max_handshakes,
                        heap,
                        sites,
                    );
                    match place {
                        None => {}
                        Some(Some(v)) => {
                            if let Some(c) = conns.get_mut(&v) {
                                c.evicted = true;
                                touched.push(v);
                                doomed.push(v);
                                stats.evicted += 1;
                            }
                        }
                        Some(None) => {
                            stats.rejected += 1;
                            drop(sock);
                            continue;
                        }
                    }
                    let id = next_id;
                    next_id += 1;
                    if poll
                        .registry()
                        .register(
                            &mut sock,
                            Token(id * 2),
                            Interest::READABLE | Interest::WRITABLE,
                        )
                        .is_err()
                    {
                        continue;
                    }
                    let tls = match ServerConnection::new(server.clone()) {
                        Ok(t) => t,
                        Err(_) => continue,
                    };
                    stats.conns += 1;
                    stats.handshakes += 1;
                    conns.insert(
                        id,
                        Conn {
                            client: sock,
                            site: None,
                            placed: false,
                            hello: access.any().then(Acceptor::default),
                            tls,
                            ip,
                            port: addr.port(),
                            number: id as u64 ^ cfg.trace_prefix.unwrap_or(0),
                            h2: None,
                            up: None,
                            up_connected: false,
                            handshaking: true,
                            deadline: Instant::now() + cfg.handshake,
                            to_up: Vec::new(),
                            to_client: Vec::new(),
                            tls_out: 0,
                            queued: 0,
                            client_eof: false,
                            up_eof: false,
                            asked: false,
                            evicted: false,
                            up_broken: false,
                            up_shut: false,
                            active: Instant::now(),
                            no_streams: None,
                            streams_since: Instant::now(),
                            turn: Turn::opened(Instant::now()),
                            ready: Ready::ALL,
                        },
                    );
                    touched.push(id);
                }
            } else if ev.token().0 & H2_TOKEN != 0 {
                if let Some(id) = owners.get(ev.token().0) {
                    // Готовность — соединению своего потока: обход в
                    // `progress_h2` трогает только готовые.
                    if let Some(up) = conns
                        .get_mut(&id)
                        .and_then(|c| c.h2.as_mut())
                        .and_then(|h| h.ups.values_mut().find(|u| u.token == ev.token().0))
                    {
                        up.readable |= ev.is_readable() || ev.is_read_closed() || ev.is_error();
                        up.writable |= ev.is_writable() || ev.is_write_closed() || ev.is_error();
                    }
                    touched.push(id);
                }
            } else {
                let id = ev.token().0 / 2;
                if let Some(c) = conns.get_mut(&id) {
                    let read = ev.is_readable() || ev.is_read_closed() || ev.is_error();
                    let write = ev.is_writable() || ev.is_write_closed() || ev.is_error();
                    if ev.token().0 % 2 == 0 {
                        c.ready.client_read |= read;
                        c.ready.client_write |= write;
                    } else {
                        c.ready.up_read |= read;
                        c.ready.up_write |= write;
                    }
                }
                touched.push(id);
            }
        }
        touched.sort_unstable();
        touched.dedup();
        let now = Instant::now();
        let sweep = now.duration_since(last_sweep) >= Duration::from_millis(500);
        if sweep {
            last_sweep = now;
            if std::mem::take(&mut accept_failed) {
                accept_failed = poll
                    .registry()
                    .reregister(&mut listener, LISTENER, Interest::READABLE)
                    .is_err();
            }
            for (id, c) in &conns {
                // Соединения HTTP/2 — при каждом обходе: сроки закрытых
                // окон (30 с) у `wsos-h2` короче простоя соединения, а без
                // событий сети их никто бы не проверил.
                if c.deadline <= now || c.h2.is_some() {
                    touched.push(*id);
                }
            }
        }
        toll.pass(now);
        touched.sort_by_key(|id| {
            let shaking = conns.get(id).filter(|c| c.handshaking);
            shaking.map(|c| (1, toll.spent(c.ip))).unwrap_or_default()
        });
        let mut shaken = Duration::ZERO;
        // Обход дополняется: место сайта отдаёт другое его соединение.
        let mut at = 0;
        while let Some(&id) = touched.get(at) {
            at += 1;
            let Some(c) = conns.get_mut(&id) else {
                continue;
            };
            let shaking = (c.handshaking && !c.evicted).then(|| (c.ip, Instant::now()));
            if shaking.is_some() && shaken >= toll::SLICE && c.deadline > now {
                later.push(id);
                continue;
            }
            let expired = c.evicted || c.deadline <= Instant::now() && !c.waits_for_gateway();
            let mut alive = if expired {
                if c.handshaking && !c.evicted {
                    stats.timeouts += 1;
                }
                false
            } else {
                progress(c, &access, &cfg, &mut stats, &poll, &mut owners, id, &mut buf)
            };
            if let Some((ip, began)) = shaking {
                let took = began.elapsed();
                shaken += took;
                toll.charge(ip, took);
            }
            // Имя известно с первого сообщения клиента, до ответа на него.
            if alive && !c.placed && (!c.handshaking || c.tls.server_name().is_some()) {
                c.placed = true;
                c.site = certset::pick(&names.0, c.tls.server_name());
                let (ip, site) = (c.ip, c.site);
                if let Some(site) = site {
                    owners.named(site, true);
                }
                if let Some(site) = site.filter(|_| sites.count > 1) {
                    let others = conns.iter().filter(|(other, c)| **other != id && !c.evicted);
                    let seats: Vec<Seat> = others.map(|(&id, c)| c.seat(id)).collect();
                    match sites.place(&seats, ip, site, Instant::now()) {
                        None => {}
                        Some(Some(v)) => {
                            if let Some(c) = conns.get_mut(&v) {
                                c.evicted = true;
                                touched.push(v);
                                stats.evicted += 1;
                            }
                        }
                        Some(None) => {
                            stats.rejected += 1;
                            alive = false;
                        }
                    }
                }
            }
            if !alive {
                let mut c = conns.remove(&id).expect("connection");
                if let Some(site) = c.site {
                    owners.named(site, false);
                }
                let _ = poll.registry().deregister(&mut c.client);
                if let Some(up) = c.up.as_mut() {
                    let _ = poll.registry().deregister(up);
                }
                owners.recount(&mut c.queued, 0);
                if let Some(mut h) = c.h2.take() {
                    owners.recount(&mut h.queued, 0);
                    // Клиент ушёл: брошенные потоки — сбросом.
                    for (_, up) in h.ups {
                        drop_up(up, true, &poll, &mut owners);
                    }
                    for (up, _) in h.idle {
                        drop_up(up, false, &poll, &mut owners);
                    }
                }
                if c.handshaking {
                    let how = match (c.evicted, expired) {
                        (true, _) => "evicted",
                        (_, true) => "timeout",
                        _ => "failed",
                    };
                    trace_connection(&c, &cfg, how);
                    stats.handshakes -= 1;
                }
                stats.conns -= 1;
            }
        }
        if now.duration_since(last_report) >= Duration::from_secs(5) {
            last_report = now;
            let line = stats_line(&stats);
            if line != last_line {
                println!("{line}");
                last_line = line;
            }
        }
    }
}

#[cfg(test)]
mod config_tests {
    use super::*;
    use rustls::pki_types::ServerName;
    use std::path::PathBuf;
    use wsos_http1::{
        PP2_SUBTYPE_SSL_VERSION, PP2_TYPE_ALPN, PP2_TYPE_UNIQUE_ID, ProxyHeader, parse_proxy_v2,
        proxy_v2_tlv,
    };
    use wsos_manifest::tls::probe::{Answer, probe_client_hello, probe_response};
    use wsos_manifest::tls::set::render;

    const DEFAULT_CERT: &str = include_str!("../../../manifest/tests/fixtures/tls-cert.pem");
    const DEFAULT_KEY: &str = include_str!("../../../manifest/tests/fixtures/tls-key.pem");
    const NAMED_CERT: &str = include_str!("../../../manifest/tests/fixtures/cn-cert.pem");
    const NAMED_KEY: &str = include_str!("../../../manifest/tests/fixtures/cn-key.pem");

    fn entry(name: &str, default: bool, cert: &str, key: &str) -> Entry {
        Entry {
            server: name.into(),
            default,
            names: vec![name.into()],
            cert_pem: cert.into(),
            key_pem: key.into(),
        }
    }

    fn certificate(config: &Arc<rustls::ServerConfig>, name: Option<&str>) -> Answer {
        let mut connection = rustls::ServerConnection::new(config.clone()).unwrap();
        let hello = probe_client_hello(&[7; 32], name);
        connection.read_tls(&mut hello.as_slice()).unwrap();
        connection.process_new_packets().unwrap();
        let mut wire = Vec::new();
        while connection.wants_write() {
            connection.write_tls(&mut wire).unwrap();
        }
        probe_response(&wire).unwrap().unwrap()
    }

    fn temp_dir(label: &str) -> PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("wsos-tls-{label}-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    /// Полное рукопожатие в памяти: сервер после него годен для `proxy_header`.
    fn handshake_server(
        config: &Arc<rustls::ServerConfig>,
        versions: &[&'static rustls::SupportedProtocolVersion],
        alpn: &[&[u8]],
        name: &str,
        root_pem: &str,
    ) -> rustls::ServerConnection {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(root_pem.as_bytes()).unwrap())
            .unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut client_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        let mut client = rustls::ClientConnection::new(
            Arc::new(client_config),
            ServerName::try_from(name.to_string()).unwrap(),
        )
        .unwrap();
        let mut server = rustls::ServerConnection::new(config.clone()).unwrap();
        for _ in 0..16 {
            let mut buf = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                let mut input = buf.as_slice();
                while !input.is_empty() {
                    server.read_tls(&mut input).unwrap();
                }
                server.process_new_packets().unwrap();
            }
            let mut buf = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                let mut input = buf.as_slice();
                while !input.is_empty() {
                    client.read_tls(&mut input).unwrap();
                }
                client.process_new_packets().unwrap();
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                return server;
            }
        }
        panic!("handshake did not complete");
    }

    fn dummy_client_socket() -> mio::net::TcpStream {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let _peer = listener.accept().unwrap();
        mio::net::TcpStream::from_std(stream)
    }

    fn test_config() -> Config {
        Config {
            start: Instant::now(),
            port: 443,
            upstream: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3000),
            trace_prefix: None,
            max_handshakes: 64,
            max_handshakes_per_ip: 4,
            max_conns_per_ip: 32,
            max_conns: 160,
            sockets: Sockets(1 << 20),
            max_queued: 1 << 20,
            handshake: Duration::from_secs(10),
            idle: Duration::from_secs(75),
            h2_reuse: true,
        }
    }

    fn self_signed_entry(name: &str) -> Entry {
        let dir = temp_dir("leaf");
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");
        let status = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-days",
                "1",
                "-subj",
                &format!("/CN={name}"),
                "-addext",
                &format!("subjectAltName=DNS:{name}"),
                "-addext",
                "basicConstraints=critical,CA:FALSE",
            ])
            .arg("-out")
            .arg(&cert)
            .arg("-keyout")
            .arg(&key)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "openssl failed");
        let cert_pem = std::fs::read_to_string(&cert).unwrap();
        let key_pem = std::fs::read_to_string(&key).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        Entry {
            server: "leaf.test".into(),
            default: true,
            names: vec![name.into()],
            cert_pem,
            key_pem,
        }
    }

    fn test_conn(tls: ServerConnection, number: u64) -> Conn {
        Conn {
            site: None,
            placed: false,
            client: dummy_client_socket(),
            hello: None,
            tls,
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            port: 50000,
            number,
            h2: None,
            up: None,
            up_connected: false,
            handshaking: false,
            deadline: Instant::now() + Duration::from_secs(5),
            to_up: Vec::new(),
            to_client: Vec::new(),
            tls_out: 0,
            queued: 0,
            client_eof: false,
            up_eof: false,
            asked: false,
            evicted: false,
            up_broken: false,
            up_shut: false,
            active: Instant::now(),
            no_streams: None,
            streams_since: Instant::now(),
            turn: Turn::opened(Instant::now()),
            ready: Ready::ALL,
        }
    }

    fn proxy_tlvs(header: &[u8]) -> HashMap<u8, Vec<u8>> {
        let total = 16 + usize::from(u16::from_be_bytes([header[14], header[15]]));
        let address_len = match header[13] {
            0x11 => 12,
            0x21 => 36,
            family => panic!("unexpected address family {family:#x}"),
        };
        let mut tlvs = HashMap::new();
        let mut i = 16 + address_len;
        while i < total {
            let kind = header[i];
            let len = usize::from(u16::from_be_bytes([header[i + 1], header[i + 2]]));
            let start = i + 3;
            tlvs.insert(kind, header[start..start + len].to_vec());
            i = start + len;
        }
        tlvs
    }

    #[test]
    fn places_and_queues_follow_the_memory() {
        // Память неизвестна — только сокеты; мало памяти — не меньше 160 мест.
        assert_eq!(conns_that_fit(4000, 0), 2000);
        assert_eq!(conns_that_fit(4000, 4096), 2000);
        assert_eq!(conns_that_fit(4000, 64), 64 * 1024 / 112);
        assert_eq!(conns_that_fit(4000, 1), 160);
        assert_eq!(queued_that_fit(0), 64 * 1024);
        assert_eq!(queued_that_fit(64), 16 * 1024);
        assert_eq!(queued_that_fit(1), 1024);
        assert_eq!(queued_that_fit(4096), 64 * 1024);
    }

    #[test]
    fn serves_named_and_default_certificates() {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server = build_server(
            &provider,
            vec![
                entry("default.test", true, DEFAULT_CERT, DEFAULT_KEY),
                entry("bad.test", false, "bad PEM", NAMED_KEY),
                entry("named.test", false, NAMED_CERT, NAMED_KEY),
            ],
            true,
        )
        .unwrap();
        let der = |pem: &str| {
            CertificateDer::pem_slice_iter(pem.as_bytes())
                .next()
                .unwrap()
                .unwrap()
                .to_vec()
        };
        assert_eq!(
            certificate(&server, Some("named.test")),
            Answer::Certificate(der(NAMED_CERT))
        );
        for name in [None, Some("unknown.test"), Some("bad.test")] {
            assert_eq!(
                certificate(&server, name),
                Answer::Certificate(der(DEFAULT_CERT))
            );
        }
        assert_eq!(
            server.alpn_protocols,
            [b"h2".as_slice(), b"http/1.1".as_slice()]
        );
    }

    #[test]
    fn http1_only_and_unusable_certificate_configurations() {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server = build_server(
            &provider,
            vec![entry("default.test", true, DEFAULT_CERT, DEFAULT_KEY)],
            false,
        )
        .unwrap();
        assert_eq!(server.alpn_protocols, [b"http/1.1".as_slice()]);
        let error = build_server(
            &provider,
            vec![entry("bad.test", true, DEFAULT_CERT, "bad key")],
            false,
        )
        .unwrap_err();
        assert_eq!(error, "no usable certificate");

        let bad_cert = "-----BEGIN CERTIFICATE-----\n@@@\n-----END CERTIFICATE-----\n";
        let server = build_server(
            &provider,
            vec![
                entry("broken.test", true, bad_cert, DEFAULT_KEY),
                entry("default.test", true, DEFAULT_CERT, DEFAULT_KEY),
            ],
            true,
        )
        .unwrap();
        assert_eq!(
            certificate(&server, Some("broken.test")),
            Answer::Certificate(
                CertificateDer::pem_slice_iter(DEFAULT_CERT.as_bytes())
                    .next()
                    .unwrap()
                    .unwrap()
                    .to_vec()
            )
        );
        let error = build_server(
            &provider,
            vec![entry("broken.test", true, bad_cert, DEFAULT_KEY)],
            false,
        )
        .unwrap_err();
        assert_eq!(error, "no usable certificate");

        let stats = Stats {
            conns: 3,
            handshakes: 1,
            accepted: 7,
            rejected: 2,
            evicted: 1,
            failed: 4,
            timeouts: 5,
            upstream_errors: 6,
            h2_conns: 2,
            h2_streams: 9,
            h2_reused: 3,
            h2_retried: 0,
            h2_refused: 8,
            h2_errors: 1,
        };
        assert_eq!(
            stats_line(&stats),
            "tls stats: conns 3, handshaking 1, accepted 7, rejected 2, evicted 1, failed 4, handshake timeouts 5, upstream errors 6, h2 conns 2, h2 streams 9, h2 reused 3, h2 retried 0, h2 refused 8, h2 errors 1"
        );
    }

    #[test]
    fn loads_set_file_or_legacy_pair_and_reports_bad_input() {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let legacy = Some((DEFAULT_CERT.to_string(), DEFAULT_KEY.to_string()));
        assert_eq!(
            load_with(&provider, None, &None, true).err().unwrap(),
            "no TLS_SET or TLS_CERT/TLS_KEY"
        );
        let server = load_with(&provider, None, &legacy, false).unwrap();
        assert_eq!(server.alpn_protocols, [b"http/1.1".as_slice()]);
        let server = load_with(&provider, None, &legacy, true).unwrap();
        assert_eq!(
            server.alpn_protocols,
            [b"h2".as_slice(), b"http/1.1".as_slice()]
        );

        let dir = temp_dir("set");
        let path = dir.join("tls-set");
        let entries = [
            entry("default.test", true, DEFAULT_CERT, DEFAULT_KEY),
            entry("named.test", false, NAMED_CERT, NAMED_KEY),
        ];
        std::fs::write(&path, render(&entries)).unwrap();
        let server = load_with(&provider, path.to_str(), &None, true).unwrap();
        let named = CertificateDer::pem_slice_iter(NAMED_CERT.as_bytes())
            .next()
            .unwrap()
            .unwrap()
            .to_vec();
        assert_eq!(
            certificate(&server, Some("named.test")),
            Answer::Certificate(named)
        );
        // TLS_SET имеет приоритет над парой TLS_CERT/TLS_KEY.
        let _ = load_with(&provider, path.to_str(), &legacy, false).unwrap();

        let missing = dir.join("missing");
        let err = load_with(&provider, missing.to_str(), &legacy, true)
            .err()
            .unwrap();
        assert!(err.starts_with(missing.to_str().unwrap()), "{err}");
        std::fs::write(&path, "broken set\n").unwrap();
        let err = load_with(&provider, path.to_str(), &legacy, true)
            .err()
            .unwrap();
        assert!(err.starts_with(path.to_str().unwrap()), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proxy_header_carries_client_sni_alpn_version_and_number() {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let leaf = self_signed_entry("wsos.test");
        let config = build_server(&provider, vec![leaf.clone()], true).unwrap();
        let cfg = test_config();

        let server = handshake_server(
            &config,
            rustls::ALL_VERSIONS,
            &[b"h2".as_slice(), b"http/1.1".as_slice()],
            "wsos.test",
            &leaf.cert_pem,
        );
        assert_eq!(server.alpn_protocol(), Some(b"h2".as_slice()));
        let c = test_conn(server, 0x0123_4567_89ab_cdef);
        let header = proxy_header(&c, &cfg);
        let (len, peer, sni) = parse_proxy_v2(&header).unwrap().unwrap();
        assert_eq!(len, header.len());
        assert_eq!(
            peer,
            ProxyHeader::Tcp {
                addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                port: 50000,
            }
        );
        assert_eq!(&header[sni.unwrap()], b"wsos.test");
        let tlvs = proxy_tlvs(&header);
        assert_eq!(
            tlvs.get(&PP2_TYPE_ALPN).map(|v| v.as_slice()),
            Some(b"h2".as_slice())
        );
        let version = proxy_v2_tlv(&header, len, PP2_SUBTYPE_SSL_VERSION).unwrap();
        assert_eq!(&header[version], b"TLSv1.3");
        assert!(proxy_v2_tlv(&header, len, 0xff).is_none());
        assert_eq!(
            tlvs.get(&PP2_TYPE_UNIQUE_ID).map(|v| v.as_slice()),
            Some(0x0123_4567_89ab_cdefu64.to_be_bytes().as_slice())
        );
        trace_connection(&c, &cfg, "noop");
        let mut trace_cfg = test_config();
        trace_cfg.trace_prefix = Some(1);
        trace_connection(&c, &trace_cfg, "accepted");

        let server = handshake_server(
            &config,
            &[&rustls::version::TLS12],
            &[b"http/1.1".as_slice()],
            "wsos.test",
            &leaf.cert_pem,
        );
        assert_eq!(server.alpn_protocol(), Some(b"http/1.1".as_slice()));
        let mut c = test_conn(server, 0);
        let header = proxy_header(&c, &cfg);
        let (len, _, _) = parse_proxy_v2(&header).unwrap().unwrap();
        let tlvs = proxy_tlvs(&header);
        assert_eq!(
            tlvs.get(&PP2_TYPE_ALPN).map(|v| v.as_slice()),
            Some(b"http/1.1".as_slice())
        );
        let version = proxy_v2_tlv(&header, len, PP2_SUBTYPE_SSL_VERSION).unwrap();
        assert_eq!(&header[version], b"TLSv1.2");
        assert!(!tlvs.contains_key(&PP2_TYPE_UNIQUE_ID));
        c.handshaking = true;
        trace_connection(&c, &trace_cfg, "failed");
    }

    #[test]
    fn limits_ipv6_clients_to_their_64_prefix() {
        let v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        assert_eq!(client_net(v4), v4);
        let a: Ipv6Addr = "2001:db8:1:2:aaaa:bbbb:cccc:dddd".parse().unwrap();
        let b: Ipv6Addr = "2001:db8:1:2:1111:2222:3333:4444".parse().unwrap();
        let prefix: Ipv6Addr = "2001:db8:1:2::".parse().unwrap();
        assert_eq!(client_net(IpAddr::V6(a)), IpAddr::V6(prefix));
        assert_eq!(client_net(IpAddr::V6(a)), client_net(IpAddr::V6(b)));
        let other: Ipv6Addr = "2001:db8:1:3::1".parse().unwrap();
        assert_ne!(client_net(IpAddr::V6(a)), client_net(IpAddr::V6(other)));
        let mapped = IpAddr::V6("::ffff:203.0.113.9".parse().unwrap()).to_canonical();
        assert_eq!(mapped, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)));
        assert_eq!(client_net(mapped), mapped);
    }

    #[test]
    fn parses_positive_limits_with_defaults() {
        assert_eq!(pick_num(None, 64), 64);
        assert_eq!(pick_num(Some("1".into()), 64), 1);
        assert_eq!(pick_num(Some("9000".into()), 64), 9000);
        for bad in ["", "0", "-1", "abc", "18446744073709551616"] {
            assert_eq!(pick_num(Some(bad.into()), 64), 64, "{bad}");
        }
        assert_eq!(num("WSOS_TLS_TEST_VAR_NOT_SET_7f3a9c", 42), 42);
    }

    #[test]
    fn short_read_flags_only_partial_reads() {
        struct Fake {
            data: Vec<u8>,
            fail: bool,
        }
        impl Read for Fake {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.fail {
                    return Err(io::Error::other("boom"));
                }
                let n = self.data.len().min(buf.len());
                buf[..n].copy_from_slice(&self.data[..n]);
                self.data.drain(..n);
                Ok(n)
            }
        }
        let mut buf = [0u8; 8];
        let mut fake = Fake {
            data: vec![1, 2, 3],
            fail: false,
        };
        let mut short = ShortRead {
            inner: &mut fake,
            short: false,
        };
        assert_eq!(short.read(&mut buf).unwrap(), 3);
        assert!(short.short);

        let mut fake = Fake {
            data: vec![1; 8],
            fail: false,
        };
        let mut short = ShortRead {
            inner: &mut fake,
            short: true,
        };
        assert_eq!(short.read(&mut buf).unwrap(), 8);
        assert!(!short.short);

        let mut fake = Fake {
            data: Vec::new(),
            fail: false,
        };
        let mut short = ShortRead {
            inner: &mut fake,
            short: true,
        };
        assert_eq!(short.read(&mut buf).unwrap(), 0);
        assert!(!short.short);

        let mut fake = Fake {
            data: Vec::new(),
            fail: true,
        };
        let mut short = ShortRead {
            inner: &mut fake,
            short: true,
        };
        assert_eq!(
            short.read(&mut buf).unwrap_err().kind(),
            io::ErrorKind::Other
        );
    }
}
