//! Автомат соединения входной точки WS-OS (`kernel/src/gateway.rs`): запрос
//! за запросом от клиента, PROXY от терминатора TLS, здоровье машины,
//! домены, кэш ответов, допуск контура, обмен с программой (тело запроса,
//! `100 Continue`, 1xx, `101` и туннель, тело ответа), повтор на новом
//! соединении, keep-alive с обеих сторон.
//!
//! Ввода-вывода здесь нет: сокет клиента — [`Read`] и [`Write`], соединение
//! с программой — [`Upstream`], а время, таймеры, пределы, кэш, контур,
//! экземпляры и метрики даёт [`Env`]. Ядро подставляет свои сокеты и
//! таблицы, модельный фаззер (`fuzz/`) — сценарий клиента и программы и
//! проверяет, что клиент и программа увидели (`check`).

#![no_std]

extern crate alloc;

pub mod accel;
pub mod breach;
#[cfg(feature = "check")]
pub mod check;
pub mod conditional;
pub mod digest;
pub mod files;
pub mod neighbours;
pub mod origin;
pub mod auth;
pub mod sessions;
pub mod ring3;
pub mod scan;
pub use wsos_control::seats;
pub mod source;
pub mod tunnels;

use alloc::string::{String, ToString as _};
use alloc::vec::Vec;
use core::future::Future;
use core::net::IpAddr;
use core::ops::Range;
use embassy_futures::select::{Either, select};
pub use wsos_control::Outcome;
use wsos_http1::{Body, Chunked, Method, ProxyHeader, Reject, Request, Response, TraceContext};

/// Сокет клиента: чтение. `Ok(0)` — клиент закрыл.
pub trait Read {
    fn read(&mut self, buf: &mut [u8]) -> impl Future<Output = Result<usize, ()>>;
}

/// Сокет клиента: запись.
pub trait Write {
    fn write(&mut self, data: &[u8]) -> impl Future<Output = Result<usize, ()>>;
    /// Как [`Self::write`], но следующая запись будет сейчас же, без ожидания:
    /// короткое начало можно придержать до неё.
    fn write_more(&mut self, data: &[u8]) -> impl Future<Output = Result<usize, ()>> {
        self.write(data)
    }
    fn flush(&mut self) -> impl Future<Output = Result<(), ()>>;
}

/// Соединение с программой (127.0.0.1).
pub trait Upstream {
    /// `Ok(0)` — программа закрыла.
    fn read(&self, buf: &mut [u8]) -> impl Future<Output = Result<usize, ()>>;
    fn write(&self, data: &[u8]) -> impl Future<Output = Result<usize, ()>>;
    /// Сколько байт программа уже забрала из соединения (за всё время).
    fn untouched(&self) -> bool;
    /// Выпуск программы, к которому ведёт соединение.
    fn generation(&self) -> u32;
    /// Сбросить (RST): программа узнаёт сразу.
    fn reset(&self);
}

/// Трассировка запроса (`request_trace.rs`).
pub trait Trace {
    /// Идентификаторы для программы и клиента; `None` — заголовки запроса и
    /// ответа не трогать.
    fn context(&self) -> Option<&TraceContext>;
    /// Чей запрос и куда.
    fn request(&mut self, _client: IpAddr, _target: &[u8]) {}
    /// Запрос прошёл фазу (у повтора на новом соединении — последний раз).
    fn mark(&self, _phase: Phase) {}
    /// Запрос отдан экземпляру программы на порту `port` (повтор — снова).
    fn instance(&self, _port: u16) {}
    /// Идентификатор из PROXY v2 доверенного терминатора.
    fn tls_connection(&mut self, _number: u64) {}
    /// Конец запроса: код ответа клиенту и дошёл ли он.
    fn finish(self, status: Option<u16>, completed: bool);
}

/// Фазы запроса по порядку.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase {
    /// Решено, какой программе запрос (домены, доступ, пределы).
    Routed,
    /// Поиск в кэше закончен промахом (с ожиданием чужого промаха).
    Missed,
    /// Ответ взят из кэша.
    Hit,
    /// Контур допустил запрос (очередь).
    Admitted,
    /// Есть соединение с программой.
    Connected,
    /// Программе передан весь запрос.
    Sent,
    /// Программа прислала заголовок ответа.
    Answered,
}

/// Запрос, допущенный контуром: итог уходит контуру при сбросе.
pub trait Flight {
    fn set_outcome(&mut self, outcome: Outcome);
    /// Тело запроса пришло целиком: дальше он ждёт только программу.
    fn received(&mut self);
}

/// Экземпляр программы, выбранный для запроса (держит счёт нагрузки).
pub trait Instance {
    fn port(&self) -> u16;
}

/// Ведущий промах кэша: ответ сохраняется по мере пересылки клиенту.
pub trait Fill {
    type Capture: Capture;
    /// Ответ годится для кэша — начать запись.
    /// `generation` — чей это ответ ([`Upstream::generation`]): с поиска в кэше
    /// выпуск мог смениться.
    fn capture(
        &mut self,
        response: &Response,
        head: &[u8],
        traced: bool,
        generation: u32,
    ) -> Option<Self::Capture>;
    fn store(self, capture: Self::Capture);
}

pub trait Capture {
    fn push(&mut self, data: &[u8]);
}

/// Итог поиска в кэше.
pub enum Found<H, F> {
    /// Ответ из кэша.
    Hit(H),
    /// Промах.
    Fetch {
        /// Этот запрос ведущий, ответ сохранить.
        fill: Option<F>,
        /// Прежний ответ: отдать вместо ошибки программы (`stale-if-error`).
        fallback: Option<H>,
    },
}

/// Решение доменов (этап 14) для запроса.
pub enum Decision<H, F> {
    Proxy(Proxy<H>),
    /// Файл выпуска.
    File(FileReply<H, F>),
    /// Готовый ответ и можно ли ждать следующий запрос.
    Respond(Vec<u8>, bool),
    /// Закрыть без ответа.
    Close,
}

/// Ответ файлом выпуска ([`files::reply`]).
pub struct FileReply<H, F> {
    /// Заголовок с пустой строкой в конце, без `Connection`.
    pub head: Vec<u8>,
    /// Файл и какие его байты слать; `None` — ответ без тела.
    pub body: Option<(F, Range<u64>)>,
    /// Можно ли ждать следующий запрос (тело запроса не читалось).
    pub keep: bool,
    /// Место `limit_conn`.
    pub hold: Option<H>,
}

/// Срок ответа программы из манифеста (`gateway_deadline_ms`), мс.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Deadline {
    /// Ключа нет: общий срок. Блок с `proxy_read_timeout` может ждать дольше.
    Default(u64),
    /// Задан: блок может его только сократить.
    Set(u64),
    /// `0` — без срока, кроме [`WAIT_MOST_MS`].
    Off,
}

/// Дольше ответа не ждёт никто: клиент, пропавший без FIN и RST, держал бы
/// место у программы вечно.
pub const WAIT_MOST_MS: u64 = 3_600_000;

/// Сколько ждать заголовка ответа.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Wait {
    /// Мс с момента, когда программа получила запрос целиком.
    pub header_ms: u64,
    /// Жёсткий срок: `504` по нему — не сбой экземпляра.
    pub hard: bool,
    /// Срок для программы (`X-WSOS-Deadline`), мс от разбора запроса.
    pub announced_ms: Option<u64>,
}

impl Deadline {
    /// Срок запроса; `route_ms` — `proxy_read_timeout` блока, `grace_ms` —
    /// запас к жёсткому сроку.
    pub fn wait(self, route_ms: Option<u64>, grace_ms: u64) -> Wait {
        let hard = |ms: u64| Wait {
            header_ms: ms + grace_ms,
            hard: true,
            announced_ms: Some(ms),
        };
        let route = |ms, announced_ms| Wait {
            header_ms: ms,
            hard: false,
            announced_ms,
        };
        match (self, route_ms) {
            (Self::Off, None) => Wait {
                header_ms: WAIT_MOST_MS,
                hard: true,
                announced_ms: None,
            },
            (Self::Off, Some(ms)) => route(ms, None),
            (Self::Default(all), Some(ms)) if ms > all => hard(ms),
            (Self::Default(all) | Self::Set(all), Some(ms)) if ms < all + grace_ms => {
                route(ms, Some(ms.min(all)))
            }
            (Self::Default(all) | Self::Set(all), _) => hard(all),
        }
    }
}

/// Блок домена: куда и с какими настройками.
pub struct Proxy<H> {
    pub port: u16,
    pub cache: bool,
    pub timeout_ms: Option<u32>,
    pub max_body: Option<u64>,
    pub headers: Vec<u8>,
    /// Строки, которые ставятся, только если такого заголовка у ответа нет
    /// (`security_headers`).
    pub defaults: Vec<u8>,
    /// Серверы других программ на том же домене.
    pub neighbours: neighbours::Neighbours,
    /// Cookie сеанса, которые браузер хранит под именем `__Host-`.
    pub sessions: sessions::Sessions,
    /// Кто вошёл (`auth_request`).
    pub identity: auth::Identity,
    /// `stale_on_error`, секунды; 0 — не задан.
    pub stale_on_error: u32,
    /// `request_buffer`, байт; 0 — не задан.
    pub request_buffer: usize,
    /// Место `limit_conn`: держится до конца ответа.
    pub hold: Option<H>,
}

/// Счётчики, которые автомат увеличивает (`metrics.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Metric {
    Requests,
    H2Conns,
    /// Соединение терминатора без PROXY, с адресом, которого нет среди
    /// принятых соединений, или с запросом после ухода клиента: закрыто.
    ProxyRejected,
    H2Streams,
    RejectedHeap,
    BodyTooLarge,
    WebsocketRejected,
    WebsocketTotal,
    AbandonedQueued,
    AbandonedUpstream,
    /// Ответ программы — её исходник ([`source`]): клиент получил 500.
    SourceWithheld,
    AbandonedResponse,
    Yielded,
    Upstream,
    UpstreamReused,
    UpstreamRetried,
    StaleIfError,
    CacheHits,
    CacheStale,
    CacheMisses,
    CacheCoalesced,
    CachePass,
    CacheBypass,
    CacheStored,
    CacheRejected,
    CacheUncacheable,
    CacheRefreshes,
    CacheRefreshFailed,
    DomainUnknown,
    DomainMisdirected,
    DomainForbidden,
    DomainLimited,
    /// `limit_req`: адресу не хватило места в таблице, жетон — из общего ведра.
    LimitOverflow,
    /// Ответ файлом выпуска.
    Files,
    Responses,
    Responses5xx,
    ConnSlow,
    /// Программа не начала ответ к жёсткому сроку: `504`, место освобождено.
    DeadlineExceeded,
    UpstreamErrors,
    Rejected,
}

/// Сроки и пределы (`config.rs`).
#[derive(Debug, Clone, Copy)]
pub struct Config {
    /// До первого байта первого запроса соединения, мс. Больше срока заголовка:
    /// на пути с потерями клиент повторяет первый запрос через 3 и ещё через
    /// 6 с, если рукопожатие удалось не сразу (RFC 6298, 5.7).
    pub first_byte_ms: u64,
    /// Заголовок запроса целиком (от первого его байта), мс.
    pub header_timeout_ms: u64,
    /// Простой keep-alive между запросами до первого байта следующего, мс
    /// (RESILIENCE Т2: больше простоя балансировщиков, 60–75 с; ядро может
    /// заменить значением манифеста — [`Env::keepalive_ms`]).
    pub keepalive_idle_ms: u64,
    /// То же, когда обработчики почти все заняты.
    pub header_pressure_ms: u64,
    /// Ожидание каждой порции тела ответа и записи программе, мс (заголовок
    /// ответа — [`Env::deadline`]).
    pub response_timeout_ms: u64,
    /// Простой долгого ответа (`text/event-stream`) между
    /// порциями, мс — как у туннеля WebSocket.
    pub stream_idle_ms: u64,
    /// Ожидание каждой порции тела запроса, мс.
    pub write_progress_timeout_ms: u64,
    /// Предел тела без доменов (`None` — без предела).
    pub max_body: Option<u64>,
    /// Наименьшая средняя скорость тела запроса, байт/с.
    pub min_body_rate: u64,
    /// После какого времени тела проверяется скорость, мс.
    pub send_rate_window_ms: u64,
    /// Ведущий промах кэша, чей клиент читает дольше, отпускает заполнение, мс.
    pub cache_slow_leader_ms: u64,
    /// Запас к сроку ответа программы до жёсткого `504`, мс.
    pub deadline_grace_ms: u64,
}

pub struct Opened<U> {
    pub channel: U,
    pub reused: bool,
    /// Prefix already accepted by the application pipe during open.
    pub sent: usize,
}

/// Окружение соединения: всё, что не байты клиента. Один на соединение.
pub trait Env {
    type Up: Upstream;
    type Trace: Trace;
    /// Соединение клиента, принятое терминатором TLS.
    type Client: Copy;
    type Flight: Flight;
    type Instance: Instance;
    type Fill: Fill;
    type Hit;
    type Slot;
    type Hold;
    /// Файл выпуска или хранилища `/files` ([`accel`]): держит его, пока идёт
    /// ответ.
    type File;

    fn config(&self) -> &Config;
    fn now_us(&self) -> u64;
    fn sleep_until(&self, deadline_us: u64) -> impl Future<Output = ()>;
    fn count(&self, metric: Metric);

    // Соединение клиента.
    /// Клиент закрыл или сбросил соединение (будит).
    fn peer_gone(&self) -> impl Future<Output = ()>;
    fn peer_gone_now(&self) -> bool;
    /// Адрес держит больше своей доли обработчиков, а другие ждут.
    fn should_yield(&self) -> bool;
    /// Обработчики почти все заняты: срок заголовка короче.
    fn under_pressure(&self) -> bool;
    /// Есть ли сейчас принятое терминатором TLS соединение с `addr:port` на той
    /// стороне. Адрес из PROXY — слова терминатора: захваченный назвал бы
    /// любой и обошёл бы лимиты и списки.
    fn client_connected(&self, addr: IpAddr, port: u16) -> Option<Self::Client>;
    /// Подключён ли ещё клиент: спрашивается перед каждым запросом, иначе
    /// терминатор слал бы запросы от имени ушедшего.
    fn client_alive(&self, client: Self::Client) -> bool;
    /// Адрес клиента из PROXY.
    fn set_client(&self, addr: IpAddr);
    /// Простой keep-alive между запросами, мс.
    fn keepalive_ms(&self) -> u64 {
        self.config().keepalive_idle_ms
    }
    /// Адрес из `trusted_proxies`: его слово об адресе клиента принимается.
    fn trusted_proxy(&self, _addr: IpAddr) -> bool {
        false
    }
    /// Жёсткое решение на адрес клиента за балансировщиком (кадры идут с
    /// адреса балансировщика, фильтр кадров клиента не видит): 403.
    fn client_banned(&self, _addr: IpAddr) -> bool {
        false
    }

    // Пределы и сигналы.
    fn signal_bad_request(&self, client: IpAddr);
    /// Лимит запросов на адрес: `Err(секунд до повтора)`.
    fn admit_addr(&self, client: IpAddr) -> Result<(), u32>;
    fn heap_low(&self) -> bool;
    /// Здорова ли машина (`/.wsos/healthz`).
    fn healthy(&self) -> bool;
    /// Срок ответа программы. Программа видит его в `X-WSOS-Deadline`; не
    /// начала ответ к сроку с запасом (`deadline_grace_ms`) — `504`,
    /// соединение с ней обрывается.
    fn deadline(&self) -> Deadline;
    /// Время Unix, мс (для `X-WSOS-Deadline`).
    fn unix_ms(&self) -> u64;
    fn trace(&self, method: Method, h2: bool) -> Option<Self::Trace>;
    /// Запрос в окне метрик: длительность и успех.
    fn record(&self, duration_us: u64, ok: bool);

    // Домены и кэш.
    fn domains(&self) -> bool;
    fn decide(
        &self,
        request: &Request,
        head: &[u8],
        scheme: Scheme<'_>,
        client: IpAddr,
    ) -> impl Future<Output = Decision<Self::Hold, Self::File>>;
    /// Готовый ответ вместо программы `target` (карантин) и можно ли ждать
    /// следующий запрос; `None` — к программе.
    fn notice(&self, _target: u16, _request: &Request) -> Option<(Vec<u8>, bool)> {
        None
    }
    /// Страница владельца вместо короткого ответа `code` на запрос, для
    /// которого уже звали [`Self::decide`]; [`QUARANTINE`] — вместо
    /// [`Self::notice`].
    fn error_page(&self, _code: u16) -> impl Future<Output = Option<Vec<u8>>> {
        core::future::ready(None)
    }
    /// Итог запроса к программе `target`: код её ответа, если он был, и
    /// ошибка ли это — её 5xx, 502 или 504.
    fn answered(&self, _target: u16, _status: Option<u16>, _error: bool) {}
    /// Поиск в кэше; `None` — запрос мимо кэша. Попадание — только у `GET`
    /// и `HEAD` без тела запроса. Ядро само запускает
    /// фоновое обновление устаревшего ответа.
    #[allow(clippy::too_many_arguments)]
    fn cache_lookup(
        &self,
        request: &Request,
        head: &[u8],
        up: &wsos_http1::Upstream<'_>,
        target: u16,
        h2: bool,
        wait: Wait,
        stale_on_error: u32,
    ) -> impl Future<Output = Option<Found<Self::Hit, Self::Fill>>>;
    fn hit_head(&self, hit: &Self::Hit, keep: bool) -> Vec<u8>;
    fn hit_body<'a>(&self, hit: &'a Self::Hit) -> impl Iterator<Item = &'a [u8]>;
    /// Программа ответила ошибкой: годится ли копия из [`Found::Fetch`] и
    /// сейчас. Её возраст с поиска пересчитан.
    fn hit_renew(&self, hit: &mut Self::Hit) -> bool;

    // Программа.
    /// Место туннеля WebSocket: `Err(код)` — 429 или 503.
    fn websocket(&self, client: IpAddr) -> Result<Self::Slot, u16>;
    /// Место долгого ответа (SSE) по каналу `up`: общее с туннелями WebSocket.
    /// Канал при этом сужается, и для следующих запросов он не годится.
    fn stream(&self, _up: &Self::Up, client: IpAddr) -> Result<Self::Slot, u16> {
        self.websocket(client)
    }
    /// Через долгий ответ прошли байты; `false` — место вытеснено (ответ
    /// закрывается).
    fn stream_alive(&self, _slot: &Self::Slot) -> bool {
        true
    }
    /// Готово, когда место долгого ответа вытеснено. Поток событий молчит
    /// минутами: без этого вытесненный ответ висел до срока простоя, держа
    /// обработчик и канал к программе вне счёта мест (аудит 2026-12-16, H3).
    fn stream_evicted(&self, _slot: &Self::Slot) -> impl Future<Output = ()> {
        core::future::pending()
    }
    /// Допуск контура: сразу, после очереди или отказ. `upload` — тело
    /// запроса ещё идёт от клиента.
    fn acquire(
        &self,
        target: u16,
        client: IpAddr,
        upload: bool,
    ) -> impl Future<Output = Result<Self::Flight, Stop>>;
    /// Проверка ухода клиента должна выполняться там, где находится очередь.
    #[allow(async_fn_in_trait)]
    async fn acquire_connected(
        &self,
        target: u16,
        client: IpAddr,
        upload: bool,
    ) -> Result<Self::Flight, Stop> {
        match select(self.acquire(target, client, upload), self.peer_gone()).await {
            // Билет и уход клиента могли прийти вместе.
            Either::First(Ok(flight)) if self.peer_gone_now() => drop(flight),
            Either::First(result) => return result,
            Either::Second(()) => {}
        }
        self.count(Metric::AbandonedQueued);
        Err(Stop::Close)
    }
    fn instance(&self, target: u16) -> impl Future<Output = Self::Instance>;
    fn idle_take(&self, port: u16) -> Option<Self::Up>;
    /// Канал — в свободные. `had_body` — у запроса было тело: прочла ли его
    /// программа целиком, проверяет среда.
    fn idle_put(&self, port: u16, up: Self::Up, had_body: bool);
    fn connect(&self, port: u16) -> impl Future<Output = Result<Self::Up, Stop>>;
    /// Only complete requests may use an idle channel. An IPC broker can
    /// submit the first bytes in the same round trip as opening the channel.
    #[allow(async_fn_in_trait)]
    async fn open_upstream(
        &self,
        port: u16,
        try_idle: bool,
        _initial: &[u8],
    ) -> Result<Opened<Self::Up>, Stop> {
        if try_idle && let Some(channel) = self.idle_take(port) {
            return Ok(Opened {
                channel,
                reused: true,
                sent: 0,
            });
        }
        Ok(Opened {
            channel: self.connect(port).await?,
            reused: false,
            sent: 0,
        })
    }
    /// Берёт (`take`) или возвращает `bytes` общей памяти под тела запросов;
    /// `false` — столько нет.
    fn body_memory(&self, _bytes: usize, _take: bool) -> bool {
        true
    }
    /// Итог экземпляра: ответ получен (`true`) или ошибка 502–504.
    fn suspect(&self, port: u16, ok: bool);
    /// Сервер программы `target` сам отбрасывает тело, которого она не прочла.
    fn drains(&self, target: u16) -> bool;
    /// Есть ли у программы `target` хранилище файлов: тогда её ответ с
    /// `X-Accel-Redirect` заменяется файлом.
    fn stores(&self, _target: u16) -> bool {
        false
    }
    /// Браузер не должен исполнять файлы `/files` программы `target`
    /// (`files_sandbox`).
    fn sandboxes(&self, _target: u16) -> bool {
        true
    }
    /// Файл хранилища программы по пути из её последнего ответа в канале `up`;
    /// `None` — нет такого, ошибка — сейчас не узнать.
    fn stored(
        &self,
        _up: &Self::Up,
        _path: &str,
    ) -> Result<Option<accel::Found<Self::File>>, Stop> {
        Ok(None)
    }
    /// Умеет ли окружение [`Self::relay`].
    fn relays(&self) -> bool {
        false
    }
    /// В канале есть байты или он кончился.
    fn arrived(&self, _up: &Self::Up) -> impl Future<Output = ()> {
        core::future::ready(())
    }
    /// Байты тела из канала — сразу клиенту, не больше `max`: `Some(0)` —
    /// программа закрыла, `None` — в канале пока пусто. Записанное клиенту
    /// раньше уходит раньше.
    fn relay(&self, _up: &Self::Up, _max: u64) -> impl Future<Output = Result<Option<usize>, ()>> {
        core::future::ready(Err(()))
    }
    /// Шлёт заголовок и за ним байты файла. После заголовка ошибка диска —
    /// только обрыв соединения.
    fn send_file<W: Write>(
        &self,
        wr: &mut W,
        head: &[u8],
        file: &Self::File,
        range: Range<u64>,
    ) -> impl Future<Output = Result<(), Stop>>;
    /// Туннель WebSocket до конца (вытеснение — по `slot`).
    fn tunnel(&self, up: &Self::Up, slot: Option<&Self::Slot>) -> impl Future<Output = ()>;
}

/// Почему обмен прерван.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// Ответить клиенту ошибкой и закрыть (ответ ещё не начат).
    Error(u16, &'static str, Option<u32>),
    /// Закрыть молча: клиент ушёл, тайм-аут простоя, ответ уже начат.
    Close,
}

/// Почему запрос не ушёл программе целиком.
enum Unsent {
    /// Программа больше не берёт его: закрыла соединение или не читает. Она
    /// могла уже ответить, например отказать в большом теле.
    Refused(Stop),
    /// То же, но закрыла его, пока тело ещё шло от клиента.
    Cut(Stop),
    Stop(Stop),
}

impl Unsent {
    /// Отказ на середине тела: `more` — от клиента пришло ещё не всё. Не
    /// читает (504) — дело программы, чьё бы тело ни шло.
    fn midway(self, more: bool) -> Self {
        match self {
            Unsent::Refused(stop) if more && !matches!(stop, Stop::Error(504, ..)) => {
                Unsent::Cut(stop)
            }
            other => other,
        }
    }
}

impl From<Stop> for Unsent {
    fn from(stop: Stop) -> Self {
        Unsent::Stop(stop)
    }
}

impl From<Unsent> for Stop {
    fn from(unsent: Unsent) -> Self {
        let (Unsent::Refused(stop) | Unsent::Cut(stop) | Unsent::Stop(stop)) = unsent;
        stop
    }
}

impl From<Reject> for Stop {
    fn from(r: Reject) -> Self {
        Stop::Error(r.status(), r.reason(), None)
    }
}

/// Соединение клиента.
#[derive(Debug, Clone, Copy)]
pub struct Conn {
    /// Адрес на той стороне сокета.
    pub peer: IpAddr,
    /// Порт входной точки (программы).
    pub port: u16,
    /// Соединение терминатора TLS: первым идёт PROXY, и адрес клиента в нём
    /// сверяется с [`Env::client_connected`]. Без верного PROXY соединение
    /// закрывается: адрес терминатора — свой, и лимиты на него не действуют.
    pub from_terminator: bool,
    /// Соединение доверенного балансировщика (`trusted_proxies`, RESILIENCE
    /// Т3): первым может идти PROXY v1/v2, а адрес клиента запроса — в
    /// `X-Forwarded-For` (правый, не принадлежащий доверенным, как
    /// `real_ip_recursive` у nginx), схема — в `X-Forwarded-Proto`.
    pub from_proxy: bool,
}

/// Начинается ли соединение строкой PROXY: v1 — `PROXY `, v2 — подпись
/// из 12 байт. `More` — данных пока меньше, чем нужно, чтобы решить.
enum ProxyStart {
    Yes,
    No,
    More,
}

fn proxy_start(buf: &[u8]) -> ProxyStart {
    const V1: &[u8] = b"PROXY ";
    const V2: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";
    let matches = |sig: &[u8]| {
        let n = buf.len().min(sig.len());
        buf[..n] == sig[..n]
    };
    if buf.is_empty() {
        return ProxyStart::More;
    }
    for sig in [V1, V2] {
        if matches(sig) {
            return if buf.len() >= sig.len() {
                ProxyStart::Yes
            } else {
                ProxyStart::More
            };
        }
    }
    ProxyStart::No
}

/// Значения поля `name` в сыром заголовке запроса, по строкам (входная
/// точка вырезает `X-Forwarded-*` из полей для программы, поэтому
/// [`Request::header`] их не видит).
fn raw_field<'a>(head: &'a [u8], name: &'a [u8]) -> impl Iterator<Item = &'a [u8]> + 'a {
    head.split(|&b| b == b'\n').skip(1).filter_map(move |line| {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let colon = line.iter().position(|&b| b == b':')?;
        line[..colon]
            .trim_ascii()
            .eq_ignore_ascii_case(name)
            .then(|| &line[colon + 1..])
    })
}

/// Адрес клиента по `X-Forwarded-For` от доверенного балансировщика: справа
/// налево первый, не принадлежащий доверенным (`real_ip_recursive`). Все
/// доверенные — самый левый. Поля нет — `Ok(None)`: адрес соединения.
/// Записи левее клиента пишет сам клиент, их не разбираем; неразборчивая
/// запись до клиента (среди адресов балансировщиков) — `Err`.
fn forwarded_client(head: &[u8], trusted: impl Fn(IpAddr) -> bool) -> Result<Option<IpAddr>, ()> {
    let parse = |item: &[u8]| -> Option<IpAddr> {
        let text = core::str::from_utf8(item.trim_ascii()).ok()?;
        // `[2001:db8::1]:443` и `203.0.113.5:443` — с портом.
        let text = text
            .strip_prefix('[')
            .and_then(|t| t.split_once(']'))
            .map(|(a, _)| a)
            .or_else(|| {
                text.split_once(':')
                    .filter(|(_, rest)| !rest.contains(':'))
                    .map(|(a, _)| a)
            })
            .unwrap_or(text);
        text.parse().ok()
    };
    // Поля по строкам: последняя строка — ближайший балансировщик.
    let lines: Vec<&[u8]> = raw_field(head, b"x-forwarded-for").collect();
    let mut leftmost = None;
    for item in lines.iter().rev().flat_map(|v| v.rsplit(|&b| b == b',')) {
        let addr = parse(item).ok_or(())?;
        if !trusted(addr) {
            return Ok(Some(addr));
        }
        leftmost = Some(addr);
    }
    Ok(leftmost)
}

/// Чей заголовок, который не разобран (`Reject`), на соединении доверенного
/// балансировщика: клиент из `X-Forwarded-For`, если это поле в нём
/// однозначно. Иначе `None`: в испорченном заголовке поле, похожее на
/// `X-Forwarded-For`, мог написать сам клиент, и отвечал бы чужой адрес.
fn sender(head: &[u8], trusted: impl Fn(IpAddr) -> bool) -> Option<IpAddr> {
    const NAME: &[u8] = b"x-forwarded-for";
    let clear = head.ends_with(b"\r\n\r\n")
        && head.split(|&b| b == b'\n').all(|line| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let name = line.split(|&b| b == b':').next().unwrap_or(line);
            // Перенос строки продолжил бы поле, голый CR — разделил.
            !line.starts_with(b" ")
                && !line.starts_with(b"\t")
                && !line.contains(&b'\r')
                && (name.eq_ignore_ascii_case(NAME)
                    || !name
                        .to_ascii_lowercase()
                        .windows(NAME.len())
                        .any(|w| w == NAME))
        });
    clear
        .then(|| forwarded_client(head, trusted).ok().flatten())
        .flatten()
}

/// Порция тела ответа от программы к сроку `deadline_us`. У долгого ответа
/// (`long`) — и уход клиента, и вытеснение места: поток событий молчит
/// минутами, и без этого ушедший клиент или вытесненный ответ держали бы
/// обработчик до следующей порции.
async fn read_body<E: Env>(
    env: &E,
    up: &E::Up,
    buf: &mut [u8],
    deadline_us: u64,
    long: Option<&E::Slot>,
) -> Result<usize, Stop> {
    let read = until(env, deadline_us, up.read(buf));
    let got = if let Some(slot) = long {
        match select(read, select(env.peer_gone(), env.stream_evicted(slot))).await {
            Either::First(r) => r,
            Either::Second(_) => return Err(Stop::Close),
        }
    } else {
        read.await
    };
    got.ok_or(Stop::Close)?.map_err(|_| Stop::Close)
}

/// Ответ — поток событий (`Content-Type: text/event-stream`).
fn is_event_stream(response: &wsos_http1::Response, head: &[u8]) -> bool {
    response.fields(head).any(|(name, value)| {
        name.eq_ignore_ascii_case(b"content-type")
            && value
                .split(|&b| b == b';')
                .next()
                .is_some_and(|t| t.trim_ascii().eq_ignore_ascii_case(b"text/event-stream"))
    })
}

/// Как пришёл запрос: по схеме выбираются заголовки и редирект, а имя из
/// рукопожатия TLS этой машины должно подходить к `Host`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme<'a> {
    Http,
    /// HTTPS до доверенного балансировщика.
    Https,
    /// От терминатора этой машины: имя SNI и ключ клиента, который
    /// терминатор проверил (`ssl_client_keys`).
    Tls(Option<&'a str>, Option<[u8; 32]>),
}

/// Путь здоровья машины во входной точке (FAILURES С13).
pub const HEALTH_PATH: &[u8] = b"/.wsos/healthz";
/// Путь «машина жива»: ядро и входная точка отвечают. Программы, сертификаты и
/// том ответа не меняют: по нему облако решает, заменять ли машину, а замена
/// ни сайта, ни сертификата не чинит.
pub const ALIVE_PATH: &[u8] = b"/.wsos/alive";

/// Код карантина для [`Env::error_page`].
pub const QUARANTINE: u16 = 1;

/// Ответ с ошибкой и страницей владельца; у `HEAD` — без тела.
pub fn write_page(status: u16, reason: &str, retry: Option<u32>, keep: bool, head: bool, page: &[u8]) -> Vec<u8> {
    let mut out = alloc::format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/html; charset=utf-8\r\n\
Content-Length: {}\r\nCache-Control: no-store\r\n",
        page.len(),
    );
    if let Some(secs) = retry {
        out.push_str(&alloc::format!("Retry-After: {secs}\r\n"));
    }
    out.push_str(if keep { "Connection: keep-alive\r\n\r\n" } else { "Connection: close\r\n\r\n" });
    let mut out = out.into_bytes();
    if !head {
        out.extend_from_slice(page);
    }
    out
}

/// Соединение целиком: обмены, затем ответ-ошибка, если он положен.
/// Возвращает код ответа-ошибки (`None` — без него).
pub async fn run<E: Env, R: Read, W: Write>(
    env: &E,
    rd: &mut R,
    wr: &mut W,
    conn: Conn,
) -> Option<u16> {
    let mut active = Active {
        trace: None,
        head: false,
        routed: false,
    };
    let result = serve(env, rd, wr, conn, &mut active).await;
    let Active { trace, head, routed } = active;
    let mut status_sent = None;
    if let Err(Stop::Error(status, reason, retry)) = result {
        status_sent = Some(status);
        // 503 — отказ контура (свои счётчики у `acquire`), 502/504 —
        // ошибка программы, остальное — отказ разбора.
        match status {
            502 | 504 => env.count(Metric::UpstreamErrors),
            503 => {}
            _ => env.count(Metric::Rejected),
        }
        let page = if routed { env.error_page(status).await } else { None };
        let mut out = Vec::new();
        match &page {
            Some(page) => out = write_page(status, reason, retry, false, head, page),
            None => wsos_http1::write_error(status, reason, retry, &mut out),
        }
        // Ответ на HEAD — без тела (RFC 9110, 9.3.2): иначе его байты
        // клиент принял бы за начало следующего ответа.
        if head && page.is_none() && let Some(end) = out.windows(4).position(|w| w == b"\r\n\r\n") {
            out.truncate(end + 4);
        }
        tag_response(trace.as_ref().and_then(|t: &E::Trace| t.context()), &mut out);
        let _ = write_all(wr, &out).await;
    }
    if let Some(trace) = trace {
        trace.finish(status_sent, false);
    }
    status_sent
}

pub fn tag_response(trace: Option<&TraceContext>, response: &mut Vec<u8>) {
    if let Some(trace) = trace {
        trace.tag_response(response);
    }
}

/// Код ответа из строки статуса.
pub fn response_status(head: &[u8]) -> Option<u16> {
    let digits = head.get(9..12)?;
    if digits.iter().all(u8::is_ascii_digit) {
        Some(
            digits
                .iter()
                .fold(0, |code, digit| code * 10 + u16::from(digit - b'0')),
        )
    } else {
        None
    }
}

/// Вставляет строки `extra` в конец заголовка ответа (перед пустой строкой).
pub fn inject(out: &mut Vec<u8>, head_start: usize, extra: &[u8]) {
    if extra.is_empty() {
        return;
    }
    if let Some(i) = out[head_start..].windows(4).position(|w| w == b"\r\n\r\n") {
        let at = head_start + i + 2;
        out.splice(at..at, extra.iter().copied());
    }
}

/// Вставляет строки `lines`, кроме тех, чей заголовок у ответа уже есть.
pub fn inject_missing(out: &mut Vec<u8>, lines: &[u8]) {
    for line in lines.split_inclusive(|&b| b == b'\n') {
        let name = line.split(|&b| b == b':').next().unwrap_or(line);
        if !conditional::has_field(out, name) {
            inject(out, 0, line);
        }
    }
}

impl Site {
    /// Заголовки блока домена — в заголовок ответа.
    fn tag(&self, out: &mut Vec<u8>) {
        self.neighbours.strip(out);
        neighbours::yield_to(out, &self.headers);
        self.sessions.seal(out);
        inject(out, 0, &self.headers);
        inject_missing(out, &self.defaults);
    }
}

/// Место под длину порции chunked перед ней: восемь цифр и конец строки.
const CHUNK_HEAD: usize = 10;

/// Размечает порцию из `n` байт, лежащую в `buf` после [`CHUNK_HEAD`].
fn frame_chunk(buf: &mut [u8], n: usize) -> &[u8] {
    let end = CHUNK_HEAD + n;
    buf[end..end + 2].copy_from_slice(b"\r\n");
    buf[CHUNK_HEAD - 2..CHUNK_HEAD].copy_from_slice(b"\r\n");
    let (mut at, mut left) = (CHUNK_HEAD - 2, n);
    while left > 0 && at > 0 {
        at -= 1;
        buf[at] = b"0123456789abcdef"[left % 16];
        left /= 16;
    }
    &buf[at..end + 2]
}

async fn write_all<W: Write>(w: &mut W, mut data: &[u8]) -> Result<(), Stop> {
    while !data.is_empty() {
        let n = w.write(data).await.map_err(|_| Stop::Close)?;
        if n == 0 {
            return Err(Stop::Close);
        }
        data = &data[n..];
    }
    Ok(())
}

/// Отправляет `data` программе. Каждая порция — не дольше `timeout_ms` и
/// только пока клиент на связи: программа, которая не читает запрос, иначе
/// держала бы обработчик и место в контуре без срока. `failed` — ответ,
/// если программа закрыла соединение.
async fn write_up<E: Env>(
    env: &E,
    up: &E::Up,
    mut data: &[u8],
    timeout_ms: u64,
    failed: impl Fn() -> Stop,
) -> Result<(), Unsent> {
    while !data.is_empty() {
        let write = until(env, deadline(env, timeout_ms), up.write(data));
        let n = match select(write, env.peer_gone()).await {
            Either::First(Some(Ok(n))) if n > 0 => n,
            Either::First(Some(_)) => return Err(Unsent::Refused(failed())),
            Either::First(None) => return Err(Unsent::Refused(Stop::Error(504, "Gateway Timeout", None))),
            Either::Second(()) => {
                env.count(Metric::AbandonedUpstream);
                return Err(Stop::Close.into());
            }
        };
        data = &data[n..];
    }
    Ok(())
}

/// `future` не дольше чем до `deadline_us`.
async fn until<E: Env, F: Future>(env: &E, deadline_us: u64, future: F) -> Option<F::Output> {
    match select(future, env.sleep_until(deadline_us)).await {
        Either::First(r) => Some(r),
        Either::Second(()) => None,
    }
}

fn deadline<E: Env>(env: &E, ms: u64) -> u64 {
    env.now_us() + ms * 1000
}

/// Порция тела за одно чтение.
pub const BODY_CHUNK: usize = 16 * 1024;
/// До неё растёт порция тела запроса, пока чтения заполняют её целиком: каждая
/// порция будит программу и стоит двух смен программы на ядре. Тело не длиннее
/// уходит программе целиком, и ему подходит свободное соединение.
pub const UPLOAD_CHUNK: usize = 64 * 1024;
/// Порция ответа без известной длины, пока не заполнилась целиком: поток
/// событий держит её весь свой срок.
const STREAM_CHUNK: usize = 4096;

/// Буфер ответа после чтения `got` байт: заполнен целиком — дальше вдвое
/// больше.
fn grow_chunk(chunk: &mut Vec<u8>, got: usize) {
    if got == chunk.len() && got < BODY_CHUNK {
        let want = (got * 2).clamp(STREAM_CHUNK, BODY_CHUNK);
        if chunk.try_reserve_exact(want - got).is_ok() {
            chunk.resize(want, 0);
        }
    }
}

/// Дочитывает в `buf` не больше `max` байт от клиента. `Ok(0)` — клиент закрыл.
async fn fill_up_to<E: Env, R: Read>(
    env: &E,
    rd: &mut R,
    buf: &mut Vec<u8>,
    deadline_us: u64,
    max: usize,
) -> Result<usize, Stop> {
    let len = buf.len();
    buf.resize(len + max, 0);
    let read = until(env, deadline_us, rd.read(&mut buf[len..])).await;
    let n = match &read {
        Some(Ok(n)) => *n,
        _ => 0,
    };
    buf.truncate(len + n);
    match read {
        Some(Ok(n)) => Ok(n),
        _ => Err(Stop::Close),
    }
}

/// Дочитывает в `buf` ещё порцию от клиента. `Ok(0)` — клиент закрыл.
async fn fill<E: Env, R: Read>(
    env: &E,
    rd: &mut R,
    buf: &mut Vec<u8>,
    deadline_us: u64,
) -> Result<usize, Stop> {
    fill_up_to(env, rd, buf, deadline_us, 2048).await
}

/// Отказ разбора: 400 (неоднозначный или испорченный запрос) — сигнал по
/// адресу клиента; 431 и 501 — нет: это бывает и у честных клиентов.
fn bad_request<E: Env>(env: &E, client: IpAddr, r: Reject) -> Reject {
    if r.status() == 400 {
        env.signal_bad_request(client);
    }
    r
}

/// Запрос в окне метрик: от разобранного заголовка до конца ответа.
struct Timed<'a, E: Env> {
    env: &'a E,
    start: u64,
    ok: bool,
}

impl<E: Env> Drop for Timed<'_, E> {
    fn drop(&mut self) {
        self.env
            .record(self.env.now_us().saturating_sub(self.start), self.ok);
    }
}

/// Настройки блока домена для обмена с программой (без доменов — общие).
struct Site {
    headers: Vec<u8>,
    defaults: Vec<u8>,
    neighbours: neighbours::Neighbours,
    sessions: sessions::Sessions,
    identity: auth::Identity,
    /// Сколько секунд прежний ответ годится вместо ошибки; 0 — как разрешила
    /// программа.
    stale_on_error: u32,
    /// Сколько байт тела запроса принять до программы.
    request_buffer: usize,
    /// Каждая порция тела ответа и запись программе, мс.
    timeout_ms: u64,
    max_body: Option<u64>,
    /// Срок заголовка ответа (очередь и тело запроса не в счёт).
    wait: Wait,
}

/// Текущий запрос соединения: для ответа-ошибки, если обмен прерван.
pub struct Active<T> {
    /// Трассировка (её заканчивает [`run`], если запрос оборван).
    pub trace: Option<T>,
    /// Запрос — `HEAD`: ответ без тела.
    pub head: bool,
    /// Домен запроса уже выбран: у ошибки может быть его страница.
    pub routed: bool,
}

/// Обслуживает соединение клиента: запрос за запросом, пока обе стороны
/// держат keep-alive.
pub async fn serve<E: Env, R: Read, W: Write>(
    env: &E,
    rd: &mut R,
    wr: &mut W,
    conn: Conn,
    current: &mut Active<E::Trace>,
) -> Result<(), Stop> {
    let cfg = *env.config();
    // Адрес соединения: из PROXY или сокета; запрос от балансировщика может
    // назвать своего клиента (`X-Forwarded-For`).
    let mut base_client = conn.peer;
    let mut lb_proxy = conn.from_proxy;
    // Адрес и схему клиента назвал PROXY балансировщика: поля запроса их
    // уже не меняют, их пишет сам клиент (аудит 2026-12-14, п. 1.3).
    let mut proxy_named: Option<bool> = None;
    // Схема для программы: строку PROXY шлёт только терминатор TLS.
    let mut proto: &'static [u8] = b"http";
    // Имя из SNI (PROXY v2 от терминатора): сервер по нему и по `Host` — один.
    let mut sni: Option<String> = None;
    let mut client_key: Option<[u8; 32]> = None;
    // TLS закончился на терминаторе этой машины.
    let mut terminated = false;
    let mut buf: Vec<u8> = Vec::new();
    let mut from_terminator = conn.from_terminator;
    // Соединение несёт потоки HTTP/2 клиента (ALPN `h2` в PROXY v2).
    let mut h2 = false;
    let mut tls_connection = None;
    let mut tls_client = None;
    let mut first = true;
    loop {
        // Клиент прошлого запроса за следующий не отвечает: пока заголовок не
        // разобран, известен только адрес соединения.
        let mut client = base_client;
        // Между запросами — простой keep-alive до первого байта следующего
        // (RESILIENCE Т2); при давлении — короткий срок заголовка, как раньше:
        // молчащие соединения освобождают обработчики.
        let pressure = env.under_pressure();
        if buf.is_empty() && !pressure {
            let idle = deadline(env, if first { cfg.first_byte_ms } else { env.keepalive_ms() });
            if fill(env, rd, &mut buf, idle).await? == 0 {
                return Err(Stop::Close);
            }
        }
        first = false;
        // Заголовок запроса целиком за срок.
        let head_deadline = deadline(
            env,
            if pressure {
                cfg.header_pressure_ms
            } else {
                cfg.header_timeout_ms
            },
        );
        let mut scan = wsos_http1::HeadScan::default();
        let head_end = loop {
            // PROXY от балансировщика — только в начале соединения и только
            // если оно им начинается: иначе это обычный HTTP.
            if lb_proxy {
                match proxy_start(&buf) {
                    ProxyStart::More => {
                        if fill(env, rd, &mut buf, head_deadline).await? == 0 {
                            return Err(Stop::Close);
                        }
                        continue;
                    }
                    ProxyStart::No => lb_proxy = false,
                    ProxyStart::Yes => {
                        let v2 = buf[0] != b'P';
                        let parsed = if !v2 {
                            wsos_http1::parse_proxy_v1(&buf)
                        } else {
                            wsos_http1::parse_proxy_v2(&buf).map(|r| r.map(|(n, h, _)| (n, h)))
                        };
                        match parsed {
                            Ok(Some((n, header))) => {
                                // Балансировщик, который шлёт PROXY, полей
                                // запроса не пишет: их пишет сам клиент, и
                                // тогда, когда адрес не назван (UNKNOWN).
                                proxy_named = Some(false);
                                if let ProxyHeader::Tcp { addr, .. } = header {
                                    base_client = addr;
                                    client = addr;
                                    env.set_client(addr);
                                    // TLS у клиента — TLV `PP2_TYPE_SSL` с
                                    // флагом `PP2_CLIENT_SSL`.
                                    let tls = v2
                                        && wsos_http1::proxy_v2_tlv(
                                            &buf,
                                            n,
                                            wsos_http1::PP2_TYPE_SSL,
                                        )
                                        .is_some_and(|r| {
                                            buf[r].first().is_some_and(|f| f & 1 != 0)
                                        });
                                    proxy_named = Some(tls);
                                }
                                buf.drain(..n);
                                lb_proxy = false;
                                continue;
                            }
                            Ok(None) => {
                                if fill(env, rd, &mut buf, head_deadline).await? == 0 {
                                    return Err(Stop::Close);
                                }
                                continue;
                            }
                            Err(()) => {
                                env.count(Metric::ProxyRejected);
                                return Err(Stop::Close);
                            }
                        }
                    }
                }
            }
            if from_terminator {
                // v1 — строкой, v2 — двоично, с именем из SNI.
                let parsed = match buf.first() {
                    None => Ok(None),
                    Some(b'P') => {
                        wsos_http1::parse_proxy_v1(&buf).map(|r| r.map(|(n, h)| (n, h, None)))
                    }
                    Some(_) => wsos_http1::parse_proxy_v2(&buf),
                };
                match parsed {
                    Ok(Some((n, header, name))) => {
                        proto = b"https";
                        terminated = true;
                        if let ProxyHeader::Tcp { addr, port } = header {
                            tls_client = env.client_connected(addr, port);
                            client = addr;
                            base_client = addr;
                        }
                        if tls_client.is_none() {
                            env.count(Metric::ProxyRejected);
                            return Err(Stop::Close);
                        }
                        env.set_client(client);
                        sni = name
                            .and_then(|r| core::str::from_utf8(&buf[r]).ok())
                            .map(String::from);
                        if buf[0] == b'\r' {
                            if wsos_http1::proxy_v2_tlv(&buf, n, wsos_http1::PP2_TYPE_ALPN)
                                .is_some_and(|r| &buf[r] == b"h2")
                            {
                                h2 = true;
                                env.count(Metric::H2Conns);
                            }
                            client_key =
                                wsos_http1::proxy_v2_tlv(&buf, n, wsos_http1::PP2_TYPE_CLIENT_KEY)
                                    .and_then(|r| <[u8; 32]>::try_from(&buf[r]).ok());
                            tls_connection =
                                wsos_http1::proxy_v2_tlv(&buf, n, wsos_http1::PP2_TYPE_UNIQUE_ID)
                                    .and_then(|r| <[u8; 8]>::try_from(&buf[r]).ok())
                                    .map(u64::from_be_bytes)
                                    .filter(|&number| number != 0);
                        }
                        buf.drain(..n);
                        from_terminator = false;
                        continue;
                    }
                    // Начало PROXY без конца: дочитать, а не отдавать HTTP —
                    // подпись v2 начинается с `\r\n\r\n` (находка 6).
                    Ok(None) => {
                        if fill(env, rd, &mut buf, head_deadline).await? == 0 {
                            return Err(Stop::Close);
                        }
                        continue;
                    }
                    Err(()) => {
                        env.count(Metric::ProxyRejected);
                        return Err(Stop::Close);
                    }
                }
            }
            match scan.scan(&buf).map_err(|r| bad_request(env, client, r))? {
                Some(n) => break n,
                None => {
                    if fill(env, rd, &mut buf, head_deadline).await? == 0 {
                        return Err(Stop::Close);
                    }
                }
            }
        };
        if tls_client.is_some_and(|c| !env.client_alive(c)) {
            env.count(Metric::ProxyRejected);
            return Err(Stop::Close);
        }
        from_terminator = false;
        current.head = false;
        current.routed = false;
        let request =
            wsos_http1::parse_request(&buf[..head_end]).map_err(|r| {
                let named = (conn.from_proxy && proxy_named.is_none())
                    .then(|| sender(&buf[..head_end], |a| env.trusted_proxy(a)))
                    .flatten();
                bad_request(env, named.unwrap_or(client), r)
            })?;
        // Балансировщик называет клиента в каждом запросе: соединение у него
        // общее для многих.
        let mut lb_https = false;
        if let Some(tls) = proxy_named {
            lb_https = tls;
        } else if conn.from_proxy {
            // Неразборчивая запись правее клиента — 400, а не адрес самого
            // балансировщика: тот не подлежит ни решениям, ни сигналам
            // (аудит 2026-12-14, п. 1.2).
            client = forwarded_client(&buf[..head_end], |a| env.trusted_proxy(a))
                .map_err(|()| Stop::Error(400, "Bad Request", None))?
                .unwrap_or(base_client);
            env.set_client(client);
            lb_https = raw_field(&buf[..head_end], b"x-forwarded-proto")
                .last()
                .is_some_and(|v| v.trim_ascii().eq_ignore_ascii_case(b"https"));
        }
        let proto: &'static [u8] = if lb_https { b"https" } else { proto };
        if conn.from_proxy && env.client_banned(client) {
            return Err(Stop::Error(403, "Forbidden", None));
        }
        current.head = request.method == Method::Head;
        let routed = &mut current.routed;
        let active = &mut current.trace;
        *active = env.trace(request.method, h2);
        if let (Some(trace), Some(number)) = (active.as_mut(), tls_connection) {
            trace.tls_connection(number);
        }
        if let Some(trace) = active.as_mut() {
            trace.request(client, request.target(&buf[..head_end]));
        }
        let trace = active.as_ref();
        let context = trace.and_then(|t| t.context());
        let mark = |phase| {
            if let Some(trace) = trace {
                trace.mark(phase);
            }
        };
        let mut timed = Timed {
            env,
            start: env.now_us(),
            ok: false,
        };
        if let Err(secs) = env.admit_addr(client) {
            return Err(Stop::Error(429, "Too Many Requests", Some(secs)));
        }
        let bare = matches!(request.method, Method::Get | Method::Head)
            && request.body == Body::None;
        let alive = bare && request.target(&buf[..head_end]) == ALIVE_PATH;
        // Куча на исходе (FAILURES Я4): новый запрос — 503. Но не «машина
        // жива»: под наплывом запросов её заменили бы.
        if !alive && env.heap_low() {
            env.count(Metric::RejectedHeap);
            return Err(Stop::Error(503, "Service Unavailable", Some(1)));
        }
        env.count(Metric::Requests);
        if h2 {
            env.count(Metric::H2Streams);
        }
        // Здоровье машины для мониторинга (FAILURES С13).
        if alive || bare && request.target(&buf[..head_end]) == HEALTH_PATH {
            let ok = alive || env.healthy();
            let (status, text): (&[u8], &[u8]) = if ok {
                (b"200 OK", b"ok\n")
            } else {
                (b"503 Service Unavailable", b"unhealthy\n")
            };
            let mut out = Vec::with_capacity(160);
            out.extend_from_slice(b"HTTP/1.1 ");
            out.extend_from_slice(status);
            out.extend_from_slice(
                b"\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nContent-Length: ",
            );
            out.extend_from_slice(if ok { b"3" } else { b"10" });
            out.extend_from_slice(if request.keep_alive {
                b"\r\n\r\n"
            } else {
                b"\r\nConnection: close\r\n\r\n"
            });
            if request.method == Method::Get {
                out.extend_from_slice(text);
            }
            tag_response(context, &mut out);
            buf.drain(..head_end);
            let result = match write_all(wr, &out).await {
                Ok(()) => wr.flush().await.map_err(|_| Stop::Close),
                Err(e) => Err(e),
            };
            timed.ok = result.is_ok();
            drop(timed);
            result?;
            if let Some(trace) = active.take() {
                trace.finish(Some(if ok { 200 } else { 503 }), true);
            }
            if !request.keep_alive {
                return Ok(());
            }
            continue;
        }
        let parsed_unix_ms = env.unix_ms();
        let wait = |route_ms| env.deadline().wait(route_ms, cfg.deadline_grace_ms);
        // Домены (этап 14): сервер по `Host`, `location` по пути, доступ,
        // лимиты блока; ответ `return` и редирект — без программы.
        let mut site = Site {
            headers: Vec::new(),
            defaults: Vec::new(),
            neighbours: Default::default(),
            sessions: Default::default(),
            identity: Default::default(),
            stale_on_error: 0,
            request_buffer: 0,
            timeout_ms: cfg.response_timeout_ms,
            max_body: cfg.max_body,
            wait: wait(None),
        };
        let mut use_cache = true;
        let mut _hold = None;
        let target = if env.domains() {
            let decision = env
                .decide(
                    &request,
                    &buf[..head_end],
                    match (terminated, proto == b"https") {
                        (true, _) => Scheme::Tls(sni.as_deref(), client_key),
                        (_, true) => Scheme::Https,
                        _ => Scheme::Http,
                    },
                    client,
                )
                .await;
            *routed = true;
            match decision {
                Decision::Close => return Err(Stop::Close),
                Decision::Respond(mut out, keep) => {
                    // Тело не читалось: `keep` — только у запроса без тела.
                    buf.drain(..head_end);
                    if response_status(&out) == Some(429)
                        && let Some(page) = env.error_page(429).await
                    {
                        let head = request.method == Method::Head;
                        out = write_page(429, "Too Many Requests", Some(1), keep, head, &page);
                    }
                    tag_response(context, &mut out);
                    let result = match write_all(wr, &out).await {
                        Ok(()) => wr.flush().await.map_err(|_| Stop::Close),
                        Err(e) => Err(e),
                    };
                    timed.ok = result.is_ok();
                    drop(timed);
                    result?;
                    if let Some(trace) = active.take() {
                        trace.finish(response_status(&out), true);
                    }
                    if !keep {
                        return Ok(());
                    }
                    continue;
                }
                Decision::File(FileReply {
                    head: mut out,
                    body,
                    keep,
                    hold: _hold,
                }) => {
                    let yielding = env.should_yield();
                    if yielding {
                        env.count(Metric::Yielded);
                    }
                    let keep = keep && !yielding;
                    inject(
                        &mut out,
                        0,
                        if keep {
                            b"Connection: keep-alive\r\n"
                        } else {
                            b"Connection: close\r\n"
                        },
                    );
                    buf.drain(..head_end);
                    tag_response(context, &mut out);
                    let sent = async {
                        match &body {
                            Some((file, range)) => {
                                env.send_file(wr, &out, file, range.clone()).await?
                            }
                            None => write_all(wr, &out).await?,
                        }
                        wr.flush().await.map_err(|_| Stop::Close)
                    };
                    let result = sent.await;
                    timed.ok = result.is_ok();
                    drop(timed);
                    result?;
                    if let Some(trace) = active.take() {
                        trace.finish(response_status(&out), true);
                    }
                    if !keep {
                        return Ok(());
                    }
                    continue;
                }
                Decision::Proxy(p) => {
                    p.sessions.restore(&mut buf[..head_end]);
                    site = Site {
                        headers: p.headers,
                        defaults: p.defaults,
                        neighbours: p.neighbours,
                        sessions: p.sessions,
                        identity: p.identity,
                        stale_on_error: p.stale_on_error,
                        request_buffer: p.request_buffer,
                        timeout_ms: p.timeout_ms.map_or(cfg.response_timeout_ms, u64::from),
                        max_body: p.max_body,
                        wait: wait(p.timeout_ms.map(u64::from)),
                    };
                    use_cache = p.cache;
                    _hold = p.hold;
                    p.port
                }
            }
        } else {
            conn.port
        };
        if let Some((mut out, keep)) = env.notice(target, &request) {
            buf.drain(..head_end);
            if let Some(page) = env.error_page(QUARANTINE).await {
                let head = request.method == Method::Head;
                out = write_page(503, "Service Unavailable", Some(600), keep, head, &page);
            }
            tag_response(context, &mut out);
            let sent = match write_all(wr, &out).await {
                Ok(()) => wr.flush().await.map_err(|_| Stop::Close),
                Err(e) => Err(e),
            };
            timed.ok = false;
            drop(timed);
            sent?;
            if let Some(trace) = active.take() {
                trace.finish(response_status(&out), true);
            }
            if !keep {
                return Ok(());
            }
            continue;
        }
        mark(Phase::Routed);
        // Предел тела: `Content-Length` сверх — 413 сразу, chunked — по
        // прочитанному (`exchange`).
        if let (Some(max), Body::Length(n)) = (site.max_body, request.body)
            && n > max
        {
            env.count(Metric::BodyTooLarge);
            return Err(Stop::Error(413, "Content Too Large", None));
        }
        let ip = client.to_string();
        // Соединение с программой остаётся для следующего запроса у любого
        // запроса HTTP/1.1, кроме WebSocket и `Expect: 100-continue`, и у
        // HTTP/1.0: он уходит программе как 1.1 (`upstream_11`;
        // раньше каждый запрос 1.0 — так ходит `ab` — открывал новое
        // соединение с программой).
        let up = wsos_http1::Upstream {
            client: ip.as_bytes(),
            proto,
            deadline_unix_ms: site.wait.announced_ms.map(|ms| parsed_unix_ms + ms),
            keep_alive: false,
            http11: true,
            cut: &site.identity.names,
            extra: &site.identity.lines,
        };
        let reusable = (request.minor == 1 || request.upstream_11(&up))
            && !request.websocket
            && !request.expect_continue;
        let up = wsos_http1::Upstream {
            // Программа, которая не дочитала тело, приняла бы его остаток за
            // новый запрос — мимо правил входной точки и с ответом чужому
            // клиенту. После `close` она из соединения больше не читает.
            keep_alive: reusable
                && (matches!(request.body, Body::None | Body::Length(0)) || env.drains(target)),
            http11: reusable,
            ..up
        };

        // Кэш ответов (этап 9): попадание — без программы и без контура.
        let mut cache = None;
        let mut fallback = None;
        if !request.websocket && use_cache {
            // Чужой промах ждут не дольше срока ответа: ведущий за него тоже
            // не выйдет.
            let lookup = env.cache_lookup(
                &request,
                &buf[..head_end],
                &up,
                target,
                h2,
                site.wait,
                site.stale_on_error,
            );
            // Ждущий чужой промах по тому же адресу клиент тоже может уйти.
            let found = match select(lookup, env.peer_gone()).await {
                Either::First(found) => found,
                Either::Second(()) => {
                    env.count(Metric::AbandonedQueued);
                    return Err(Stop::Close);
                }
            };
            match found {
                None => {}
                Some(Found::Hit(hit)) => {
                    mark(Phase::Hit);
                    let yielding = env.should_yield();
                    if yielding {
                        env.count(Metric::Yielded);
                    }
                    let keep = request.keep_alive && !yielding;
                    let asked = &buf[..head_end];
                    let result = write_hit(env, wr, &request, asked, &hit, keep, &site, context);
                    let result = result.await;
                    buf.drain(..head_end);
                    timed.ok = result.is_ok();
                    drop(timed);
                    let status = result?;
                    if let Some(trace) = active.take() {
                        trace.finish(status, true);
                    }
                    if !keep {
                        return Ok(());
                    }
                    continue;
                }
                Some(Found::Fetch {
                    fill,
                    fallback: old,
                }) => {
                    mark(Phase::Missed);
                    cache = fill;
                    // Заголовок запроса уходит из `buf` до ответа.
                    fallback = old.map(|hit| (hit, buf[..head_end].to_vec()));
                }
            }
        }

        // Клиент, ушедший в очереди, до программы не доходит.
        // `stale-if-error`: программа не ответила или ответила ошибкой, а
        // прежний ответ ещё годится — клиент получает его. Соединение потом
        // закрывается, как после ответа об ошибке.
        macro_rules! rescue {
            ($result:expr) => {
                if let (Err(Stop::Error(500..=599, ..)), Some((hit, asked))) =
                    ($result, &mut fallback)
                    && env.hit_renew(hit)
                {
                    let answer = write_hit(env, wr, &request, asked, hit, false, &site, context);
                    let status = answer.await?;
                    env.count(Metric::StaleIfError);
                    timed.ok = true;
                    drop(timed);
                    if let Some(trace) = active.take() {
                        trace.finish(status, true);
                    }
                    return Ok(());
                }
            };
        }
        // Место у программы занимают, когда ей есть что делать: короткое тело
        // сначала приходит целиком, а длинное ждёт клиента в счёт своей доли
        // (`control`), иначе несколько медленных загрузок закрыли бы программу.
        let mut room = Room { env, held: 0 };
        let limit = site.request_buffer;
        let upload = !receive_start(env, rd, &mut buf, head_end, &request, limit, &mut room).await?;
        let admitted = env.acquire_connected(target, client, upload).await;
        rescue!(&admitted);
        let mut flight = Some(admitted?);
        mark(Phase::Admitted);
        // Место долгого ответа (SSE): занимается, когда программа ответила
        // `text/event-stream`, вместе с отпуском билета контура.
        let mut long = None;
        let instance = env.instance(target).await;
        if let Some(trace) = active.as_ref() {
            trace.instance(instance.port());
        }
        // WebSocket: место занимается до соединения с программой и держится до
        // конца туннеля. Раньше экземпляра его не взять: мест столько, сколько
        // позволяет его куча.
        let ws = if request.websocket {
            match env.websocket(client) {
                Ok(slot) => Some(slot),
                Err(code) => {
                    env.count(Metric::WebsocketRejected);
                    return Err(if code == 429 {
                        Stop::Error(429, "Too Many Requests", Some(5))
                    } else {
                        Stop::Error(503, "Service Unavailable", Some(5))
                    });
                }
            }
        } else {
            None
        };
        let mut rtt = None;
        let mut tunnel = false;
        let mut keep_upstream = false;
        let mut deadline_hit = false;
        let mut cut = false;
        // Заголовок запроса для ответа файлом хранилища (`Range`,
        // `If-None-Match`): сам он уходит из `buf` вместе с телом.
        let asked = env.stores(target).then(|| buf[..head_end].to_vec());
        let mut send = None;
        // Свободное соединение могла закрыть программа: запрос, на который
        // ничего не пришло, повторяется один раз на новом соединении —
        // безопасный метод всегда, остальные — если программа не прочла из
        // запроса ни байта. До решения о повторе весь запрос остаётся в buf.
        let mut attempt = 0;
        let safe = request.method.is_safe();
        let replay = match request.body {
            Body::None => Some(head_end),
            Body::Length(n) => usize::try_from(n)
                .ok()
                .and_then(|n| head_end.checked_add(n))
                // Длинное тело лежало бы здесь дважды: оно уходит из `buf`.
                .filter(|&end| end <= buf.len() && end - head_end <= UPLOAD_CHUNK),
            Body::Chunked | Body::UntilClose => None,
        };
        let buffered = replay.filter(|_| reusable);
        let (upstream, result) = loop {
            attempt += 1;
            let mut out = Vec::new();
            request.write_upstream_traced(&buf[..head_end], &up, context, &mut out);
            let initial = if let Some(end) = buffered {
                // Keep pipelined bytes out and leave the original intact for retry.
                out.reserve_exact(end - head_end);
                out.extend_from_slice(&buf[head_end..end]);
                out.as_slice()
            } else {
                &[]
            };
            let opened = env
                .open_upstream(instance.port(), buffered.is_some() && attempt == 1, initial)
                .await;
            let Opened {
                channel: upstream,
                reused,
                sent,
            } = match opened {
                Ok(opened) if opened.sent <= initial.len() => opened,
                Ok(_) => return Err(Stop::Close),
                Err(e) => {
                    if let Some(f) = flight.as_mut() {
                        // 503 — места не нашлось у самой входной точки или в
                        // очереди программы: запрос до неё не дошёл.
                        f.set_outcome(match e {
                            Stop::Error(503, ..) => Outcome::Ignore,
                            _ => Outcome::Failed,
                        });
                    }
                    if matches!(e, Stop::Error(502 | 504, ..)) {
                        env.answered(target, None, true);
                    }
                    let failed: Result<(), Stop> = Err(e);
                    rescue!(&failed);
                    return failed;
                }
            };
            mark(Phase::Connected);
            if reused {
                env.count(Metric::UpstreamReused);
            }
            env.count(Metric::Upstream);
            let result = exchange(
                env,
                rd,
                wr,
                &mut buf,
                head_end,
                buffered.map(|_| sent),
                out,
                &request,
                &up,
                &upstream,
                &mut Flow {
                    rtt: &mut rtt,
                    tunnel: &mut tunnel,
                    keep_upstream: &mut keep_upstream,
                    deadline_hit: &mut deadline_hit,
                    cut: &mut cut,
                    client,
                    flight: &mut flight,
                    long: &mut long,
                    asked: asked.as_deref(),
                    sandbox: env.sandboxes(target),
                    send: &mut send,
                    spare: fallback.as_mut().map(|(hit, _)| hit),
                    reused,
                    upload,
                    room: &mut room,
                },
                &mut cache,
                &site,
                trace,
            )
            .await;
            if reused
                && matches!(result, Err(Stop::Error(502, ..)))
                && rtt.is_none()
                && (safe || (sent == 0 && upstream.untouched()))
            {
                env.count(Metric::UpstreamRetried);
                upstream.reset();
                continue;
            }
            break (upstream, result);
        };
        // Повтора не будет: ждущие этот ответ идут сами.
        drop(cache.take());
        if let Some(end) = buffered {
            buf.drain(..end);
        }
        room.free(&mut buf);
        if tunnel && result.is_ok() {
            // WebSocket принят (`101`): предел к программе туннель не держит.
            if let Some(mut f) = flight.take() {
                f.set_outcome(rtt.map_or(Outcome::Ignore, |rtt_us| Outcome::Ok { rtt_us }));
            }
            timed.ok = true;
            drop(timed);
            if let Some(trace) = active.take() {
                trace.finish(Some(101), true);
            }
            env.count(Metric::WebsocketTotal);
            env.answered(target, Some(101), false);
            env.tunnel(&upstream, ws.as_ref()).await;
            drop(upstream);
            return Ok(());
        }
        if result.is_ok() {
            if reusable && keep_upstream && long.is_none() {
                let had_body = !matches!(request.body, Body::None | Body::Length(0));
                env.idle_put(instance.port(), upstream, had_body);
            } else {
                drop(upstream);
            }
        } else {
            // Клиент ушёл или обмен прерван: программа узнаёт сразу (RST).
            if rtt.is_some() && env.peer_gone_now() {
                env.count(Metric::AbandonedResponse);
            }
            upstream.reset();
        }
        // `504` по жёсткому сроку — тяжёлый запрос, а не сбой экземпляра:
        // иначе таким запросом можно выводить экземпляр в карантин и
        // перезапускать.
        let outcome = match (&result, rtt) {
            (_, Some(rtt_us)) => Outcome::Ok { rtt_us },
            _ if deadline_hit => Outcome::Ignore,
            // Программы сами рвут слишком медленные загрузки (Bun — через 10 с):
            // чужое тело по капле не должно выводить экземпляр из выбора,
            // перезапускать его и отменять пробу выпуска. Упавшую программу
            // видит надзор.
            _ if cut => Outcome::Ignore,
            (Err(Stop::Error(502..=504, ..)), None) => Outcome::Failed,
            _ => Outcome::Ignore,
        };
        match outcome {
            Outcome::Ok { .. } => env.suspect(instance.port(), true),
            Outcome::Failed => env.suspect(instance.port(), false),
            Outcome::Ignore => {}
        }
        if let Some(mut f) = flight.take() {
            f.set_outcome(outcome);
        }
        match &result {
            Ok((_, status)) => env.answered(target, Some(*status), *status >= 500),
            Err(Stop::Error(502 | 504, ..)) if !cut => env.answered(target, None, true),
            Err(_) => {}
        }
        drop(long);
        drop(instance);
        rescue!(&result);
        // Программа свободна: файл клиенту шлёт входная точка.
        let result = match (result, send) {
            (Ok(done), Some(file)) => accel::send(env, wr, file).await.map(|()| done),
            (result, _) => result,
        };
        timed.ok = result.is_ok();
        drop(timed);
        let (keep, status) = result?;
        if let Some(trace) = active.take() {
            trace.finish(Some(status), true);
        }
        if !keep {
            return Ok(());
        }
    }
}

/// Что обмен сообщает вызывающему кроме итога.
struct Flow<'a, 'e, E: Env> {
    /// Задержка до заголовка ответа (ответ получен).
    rtt: &'a mut Option<u64>,
    /// Принят WebSocket (`101`): дальше туннель.
    tunnel: &'a mut bool,
    /// Соединение с программой годится для следующего запроса.
    keep_upstream: &'a mut bool,
    /// Заголовок ответа не пришёл к жёсткому сроку.
    deadline_hit: &'a mut bool,
    /// Программа закрыла соединение, пока тело шло от клиента.
    cut: &'a mut bool,
    /// Адрес клиента (место долгого ответа — по нему).
    client: IpAddr,
    /// Билет контура: отпускается, когда ответ оказался долгим (SSE).
    flight: &'a mut Option<E::Flight>,
    /// Место долгого ответа.
    long: &'a mut Option<E::Slot>,
    /// Заголовок запроса, если у программы есть хранилище файлов.
    asked: Option<&'a [u8]>,
    /// Файл из `/files` браузер не исполняет ([`accel::answer`]).
    sandbox: bool,
    /// Ответ файлом хранилища вместо ответа программы.
    send: &'a mut Option<accel::Send<E::File>>,
    /// Есть прежний ответ из кэша: ошибку программы клиент не увидит.
    spare: Option<&'a mut E::Hit>,
    /// Соединение с программой уже служило другим запросам.
    reused: bool,
    /// Запрос допущен, пока его тело ещё шло от клиента.
    upload: bool,
    /// Память под тело запроса.
    room: &'a mut Room<'e, E>,
}

/// Память под тело запроса, которое ждёт своей программы (`request_buffer`),
/// сверх обычных [`BODY_CHUNK`]. Возвращается вместе с местом.
struct Room<'a, E: Env> {
    env: &'a E,
    held: usize,
}

impl<E: Env> Room<'_, E> {
    /// Хватает ли места на `size` байт тела.
    fn grow(&mut self, size: usize) -> bool {
        let more = size.saturating_sub(BODY_CHUNK).saturating_sub(self.held);
        if more > 0 && !self.env.body_memory(more, true) {
            return false;
        }
        self.held += more;
        true
    }

    /// Порция после чтения `got` байт: заполнилась целиком — вдвое больше, если
    /// на неё есть место.
    fn next_chunk(&mut self, chunk: usize, got: usize) -> usize {
        if got == chunk && chunk < UPLOAD_CHUNK && self.grow(chunk * 2) {
            chunk * 2
        } else {
            chunk
        }
    }

    /// Тело ушло программе: место буфера и счёт — обратно.
    fn free(&mut self, buf: &mut Vec<u8>) {
        if self.held > 0 {
            buf.shrink_to(BODY_CHUNK);
            self.env.body_memory(core::mem::take(&mut self.held), false);
        }
    }
}

impl<E: Env> Drop for Room<'_, E> {
    fn drop(&mut self) {
        self.free(&mut Vec::new());
    }
}

/// Дочитывает начало тела с известной длиной, пока его ждёт только клиент: до
/// конца тела, до `limit` или до конца памяти `room`. `true` — тело здесь
/// целиком. Клиент с `Expect` ждёт ответа, а в `chunked` тело может быть
/// беседой с программой: их начало не ждут.
async fn receive_start<E: Env, R: Read>(
    env: &E,
    rd: &mut R,
    buf: &mut Vec<u8>,
    head_end: usize,
    request: &Request,
    limit: usize,
    room: &mut Room<'_, E>,
) -> Result<bool, Stop> {
    let len = match request.body {
        Body::None => return Ok(true),
        Body::UntilClose => return Ok(false),
        Body::Chunked => {
            let end = Chunked::request().feed(&buf[head_end..]);
            // Испорченное тело клиента уже не ждёт: отказ — при пересылке.
            return Ok(!matches!(end, Ok(None)));
        }
        Body::Length(n) => usize::try_from(n).unwrap_or(usize::MAX),
    };
    let cfg = *env.config();
    let start = env.now_us();
    // Короткое — целиком, у длинного — начало.
    let want = if len <= UPLOAD_CHUNK { len } else { len.min(limit.max(BODY_CHUNK)) };
    loop {
        let got = buf.len() - head_end;
        if got >= want || request.expect_continue {
            return Ok(got >= len);
        }
        // Память — по принятому: обещанная длина ничего не стоит клиенту.
        let more = (want - got).min((got * 3).clamp(2048, UPLOAD_CHUNK));
        if !room.grow(got + more) {
            return Ok(false);
        }
        let until = deadline(env, cfg.write_progress_timeout_ms);
        let n = fill_up_to(env, rd, buf, until, more).await?;
        if n == 0 {
            return Err(Stop::Close);
        }
        let elapsed = env.now_us() - start;
        if elapsed > cfg.send_rate_window_ms * 1000
            && ((got + n) as u64) < cfg.min_body_rate * elapsed / 1_000_000
        {
            env.count(Metric::ConnSlow);
            return Err(Stop::Error(408, "Request Timeout", None));
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn stream_request<E: Env, R: Read, W: Write>(
    env: &E,
    rd: &mut R,
    wr: &mut W,
    buf: &mut Vec<u8>,
    head_end: usize,
    request: &Request,
    up: &E::Up,
    site: &Site,
    trace: Option<&TraceContext>,
    out: &mut Vec<u8>,
    room: &mut Room<'_, E>,
) -> Result<(), Unsent> {
    let cfg = *env.config();
    let bad = || Stop::Error(502, "Bad Gateway", None);
    buf.drain(..head_end);
    // Начало тела — вместе с заголовком: он один разбудил бы программу зря.
    let mut passed = 0;
    if let Body::Length(n) = request.body {
        let take = buf.len().min(BODY_CHUNK).min(usize::try_from(n).unwrap_or(usize::MAX));
        out.extend(buf.drain(..take));
        passed = take as u64;
    }
    let sent = write_up(env, up, out, site.timeout_ms, bad).await;
    let more = matches!(request.body, Body::Length(n) if passed > 0 && n > passed);
    sent.map_err(|e| e.midway(more))?;
    if passed > 0 {
        // Запрос ещё долго в работе, а начало тела уже ушло.
        drop(core::mem::take(out));
    }
    if request.expect_continue {
        out.clear();
        out.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
        tag_response(trace, out);
        write_all(wr, out).await?;
    }

    // Тело запроса: байты как есть, до конца сообщения; после него в `buf`
    // остаётся начало следующего запроса. Срок — не только на каждое
    // чтение, но и средняя скорость.
    let body_start = env.now_us();
    let body_bytes = core::cell::Cell::new(passed + buf.len() as u64);
    let slow = || {
        let elapsed = env.now_us() - body_start;
        elapsed > 1_000_000 && body_bytes.get() < cfg.min_body_rate * elapsed / 1_000_000
    };
    let body_rate = |n: usize| -> Result<(), Stop> {
        body_bytes.set(body_bytes.get() + n as u64);
        let elapsed = env.now_us() - body_start;
        if elapsed > cfg.send_rate_window_ms * 1000 && slow() {
            env.count(Metric::ConnSlow);
            return Err(Stop::Error(408, "Request Timeout", None));
        }
        Ok(())
    };
    // Программа закрыла соединение, пока тело шло медленнее допустимого:
    // виноват клиент — 408, а не 502.
    let body_failed = || {
        if slow() {
            env.count(Metric::ConnSlow);
            Stop::Error(408, "Request Timeout", None)
        } else {
            bad()
        }
    };
    let mut chunk = BODY_CHUNK;
    match request.body {
        Body::None | Body::UntilClose => {}
        Body::Length(len) => loop {
            let left = len - passed;
            let take = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
            let sent = write_up(env, up, &buf[..take], site.timeout_ms, body_failed).await;
            sent.map_err(|e| e.midway(take as u64 != left))?;
            buf.drain(..take);
            passed += take as u64;
            if passed == len {
                break;
            }
            let n = fill_up_to(
                env,
                rd,
                buf,
                deadline(env, cfg.write_progress_timeout_ms),
                chunk,
            )
            .await?;
            if n == 0 {
                return Err(Stop::Close.into());
            }
            body_rate(n)?;
            chunk = room.next_chunk(chunk, n);
        },
        Body::Chunked => {
            let mut chunked = Chunked::request().bare(!site.identity.names.is_empty());
            // Предел тела — по байтам вместе с разметкой chunked.
            let mut sent: u64 = 0;
            loop {
                let end = chunked
                    .feed(buf)
                    .map_err(|_| Stop::Error(400, "Bad Request", None))?;
                let take = end.unwrap_or(buf.len());
                sent += take as u64;
                if site.max_body.is_some_and(|max| sent > max) {
                    env.count(Metric::BodyTooLarge);
                    return Err(Stop::Error(413, "Content Too Large", None).into());
                }
                let sent = write_up(env, up, &buf[..take], site.timeout_ms, body_failed).await;
                sent.map_err(|e| e.midway(end.is_none()))?;
                buf.drain(..take);
                if end.is_some() {
                    break;
                }
                let n = fill_up_to(
                    env,
                    rd,
                    buf,
                    deadline(env, cfg.write_progress_timeout_ms),
                    chunk,
                )
                .await?;
                if n == 0 {
                    return Err(Stop::Close.into());
                }
                body_rate(n)?;
                chunk = room.next_chunk(chunk, n);
            }
        }
    }
    Ok(())
}

/// Один запрос и ответ. `Ok((keep, status))` — можно ли ждать следующий
/// запрос и код ответа.
#[allow(clippy::too_many_arguments)]
async fn exchange<E: Env, R: Read, W: Write>(
    env: &E,
    rd: &mut R,
    wr: &mut W,
    buf: &mut Vec<u8>,
    head_end: usize,
    buffered_sent: Option<usize>,
    mut out: Vec<u8>,
    request: &Request,
    added: &wsos_http1::Upstream<'_>,
    up: &E::Up,
    flow: &mut Flow<'_, '_, E>,
    fill: &mut Option<E::Fill>,
    site: &Site,
    active: Option<&E::Trace>,
) -> Result<(bool, u16), Stop> {
    let trace = active.and_then(|t| t.context());
    let mark = |phase| {
        if let Some(active) = active {
            active.mark(phase);
        }
    };
    let cfg = *env.config();
    let bad = || Stop::Error(502, "Bad Gateway", None);

    let sent = if let Some(sent) = buffered_sent {
        let sent = write_up(env, up, &out[sent..], site.timeout_ms, bad).await;
        // Тело для повтора — в `buf`, в счёт `room`.
        drop(core::mem::take(&mut out));
        sent
    } else {
        stream_request(
            env, rd, wr, buf, head_end, request, up, site, trace, &mut out, flow.room,
        )
        .await
    };
    if buffered_sent.is_none() {
        flow.room.free(buf);
    }
    if let Some(flight) = flow.flight.as_mut().filter(|_| flow.upload) {
        flight.received();
    }
    // Программа не взяла запрос целиком. Ответ, который она уже прислала,
    // получает клиент; нет его — прежняя ошибка. На соединении из свободных,
    // откуда она не взяла ни байта, ответ — не на этот запрос (например,
    // `408` по простою): запрос повторяется.
    *flow.cut = matches!(sent, Err(Unsent::Cut(_)));
    let refused = match sent {
        Ok(()) => None,
        Err(Unsent::Refused(stop) | Unsent::Cut(stop)) if !(flow.reused && up.untouched()) => Some(stop),
        Err(unsent) => return Err(unsent.into()),
    };
    let bad = || refused.unwrap_or_else(bad);
    // Остаток тела от клиента не прочитан: следующего запроса на этом
    // соединении не разобрать.
    let whole_request = refused.is_none() || buffered_sent.is_some();

    // Заголовок ответа (информационные 1xx пересылаются и ждётся следующий).
    // Пока программа готовит ответ, уход клиента прерывает обмен.
    let mut ubuf: Vec<u8> = Vec::new();
    let sent_at = env.now_us();
    mark(Phase::Sent);
    // Программа, которая не читает, свой срок уже выбрала: ответ берётся,
    // только если он пришёл.
    let stalled = matches!(refused, Some(Stop::Error(504, ..)));
    let response_deadline = deadline(env, if stalled { 0 } else { site.wait.header_ms });
    let (response, end) = loop {
        let mut scan = wsos_http1::HeadScan::default();
        let end = loop {
            match scan.scan(&ubuf).map_err(|_| bad())? {
                Some(n) => break n,
                None => {
                    let len = ubuf.len();
                    ubuf.resize(len + 2048, 0);
                    let read = until(env, response_deadline, up.read(&mut ubuf[len..]));
                    let got = match select(read, env.peer_gone()).await {
                        Either::First(r) => r,
                        Either::Second(()) => {
                            env.count(Metric::AbandonedUpstream);
                            return Err(Stop::Close);
                        }
                    };
                    let Some(got) = got else {
                        if let Some(stop) = refused {
                            return Err(stop);
                        }
                        if site.wait.hard {
                            *flow.deadline_hit = true;
                            env.count(Metric::DeadlineExceeded);
                        }
                        return Err(Stop::Error(504, "Gateway Timeout", None));
                    };
                    let n = got.map_err(|_| bad())?;
                    if n == 0 {
                        return Err(bad());
                    }
                    ubuf.truncate(len + n);
                }
            }
        };
        let response = if request.websocket {
            wsos_http1::parse_response_websocket(&ubuf[..end])
        } else {
            wsos_http1::parse_response(&ubuf[..end], request.method)
        }
        .map_err(|_| bad())?;
        if response.switching {
            if refused.is_some() {
                return Err(bad());
            }
            // `101` на WebSocket: заголовок и всё, что программа прислала
            // следом, — клиенту; что клиент прислал после запроса — программе.
            *flow.rtt = Some(env.now_us() - sent_at);
            mark(Phase::Answered);
            out.clear();
            response.write_client(&ubuf[..end], true, &mut out);
            site.neighbours.strip(&mut out);
            tag_response(trace, &mut out);
            out.extend_from_slice(&ubuf[end..]);
            write_all(wr, &out).await?;
            wr.flush().await.map_err(|_| Stop::Close)?;
            if !buf.is_empty() {
                // Ответ клиенту уже ушёл: при любой ошибке — только закрыть.
                write_up(env, up, buf, site.timeout_ms, || Stop::Close)
                    .await
                    .map_err(|_| Stop::Close)?;
                buf.clear();
            }
            *flow.tunnel = true;
            return Ok((false, response.status));
        }
        if response.informational() {
            out.clear();
            response.write_client(&ubuf[..end], false, &mut out);
            site.neighbours.strip(&mut out);
            tag_response(trace, &mut out);
            write_all(wr, &out).await?;
            ubuf.drain(..end);
            continue;
        }
        *flow.rtt = Some(env.now_us() - sent_at);
        mark(Phase::Answered);
        break (response, end);
    };
    // До ответа право заполнить кэш остаётся у запроса: он ещё может
    // повториться на другом соединении.
    let mut cache = fill.take();
    env.count(Metric::Responses);
    if response.status >= 500 {
        env.count(Metric::Responses5xx);
        // Те ошибки, ради которых и есть `stale-if-error` (RFC 5861, 4).
        // Копия, срок которой за время ответа вышел, его не заменяет.
        if matches!(response.status, 500 | 502..=504)
            && flow.spare.as_mut().is_some_and(|hit| env.hit_renew(hit))
        {
            return Err(bad());
        }
    }
    if let Some(asked) = flow.asked
        && (200..300).contains(&response.status)
        && let Some(path) = accel::path(&response, &ubuf[..end])
    {
        let keep = request.keep_alive && whole_request && !env.should_yield();
        let found = match path {
            Some(path) => env.stored(up, &path)?,
            None => None,
        };
        let mut send = accel::answer(request, asked, &response, &ubuf[..end], found, flow.sandbox);
        site.tag(&mut send.head);
        inject(
            &mut send.head,
            0,
            if keep {
                b"Connection: keep-alive\r\n"
            } else {
                b"Connection: close\r\n"
            },
        );
        tag_response(trace, &mut send.head);
        // Тело самой программы не нужно: соединение с ней остаётся, если
        // оно уже пришло целиком.
        let body = (ubuf.len() - end) as u64;
        let whole = matches!(response.body, Body::None if body == 0)
            || matches!(response.body, Body::Length(n) if n == body);
        *flow.keep_upstream =
            added.keep_alive && !response.upstream_close && whole && refused.is_none();
        let status = response_status(&send.head).unwrap_or(response.status);
        *flow.send = Some(send);
        return Ok((keep, status));
    }
    // Долгий ответ (SSE): место из общих с туннелями WebSocket,
    // билет контура отпускается (предел к программе и доля адреса его не
    // считают), кэш обходится, простой между порциями — как у туннеля.
    if response.status == 200 && is_event_stream(&response, &ubuf[..end]) {
        let slot = env.stream(up, flow.client).map_err(|code| {
            env.count(Metric::WebsocketRejected);
            if code == 429 {
                Stop::Error(429, "Too Many Requests", Some(5))
            } else {
                Stop::Error(503, "Service Unavailable", Some(5))
            }
        })?;
        *flow.long = Some(slot);
        if let Some(mut f) = flow.flight.take() {
            f.set_outcome(Outcome::Ok {
                rtt_us: env.now_us() - sent_at,
            });
        }
        cache = None;
    }
    // Начало страницы ждём до заголовка клиенту: исходник вместо неё — 500.
    if flow.long.is_none() && source::named(&response, &ubuf[..end]) {
        env.count(Metric::SourceWithheld);
        return Err(Stop::Error(500, "Internal Server Error", None));
    }
    if flow.long.is_none() && source::suspect(&response, &ubuf[..end]) {
        let limit = deadline(env, site.timeout_ms);
        let shown = loop {
            if let Some(shown) = source::shown(&response, &ubuf[end..]) {
                break shown;
            }
            let len = ubuf.len();
            ubuf.resize(len + 2048, 0);
            let read = until(env, limit, up.read(&mut ubuf[len..]));
            let got = match select(read, env.peer_gone()).await {
                Either::First(r) => r,
                Either::Second(()) => {
                    env.count(Metric::AbandonedUpstream);
                    return Err(Stop::Close);
                }
            };
            let n = got.and_then(Result::ok).unwrap_or(0);
            ubuf.truncate(len + n);
            // Больше не будет: что пришло, перешлёт или оборвёт код ниже.
            if n == 0 {
                break false;
            }
        };
        if shown {
            env.count(Metric::SourceWithheld);
            return Err(Stop::Error(500, "Internal Server Error", None));
        }
    }
    let long = flow.long.as_ref();
    // Адрес держит больше своей доли обработчиков, а другие ждут: после
    // этого ответа соединение закрывается.
    let yielding = env.should_yield();
    if yielding {
        env.count(Metric::Yielded);
    }
    // Клиент HTTP/1.0 не понимает chunked: тело — без разметки, до
    // закрытия соединения.
    let unchunk = request.minor == 0 && response.body == Body::Chunked;
    // Программа закончит тело закрытием (`php -S`). Клиенту HTTP/1.1 — с
    // разметкой: его соединение остаётся, а обрыв виден.
    let rechunk = request.minor != 0 && response.body == Body::UntilClose;
    let keep = request.keep_alive
        && whole_request
        && (response.body != Body::UntilClose || rechunk)
        && !unchunk
        && !yielding;
    *flow.keep_upstream = added.keep_alive
        && !response.upstream_close
        && response.body != Body::UntilClose
        && refused.is_none();
    // Ведущий промах кэша: ответ сохраняется по мере пересылки клиенту.
    let mut capture = cache
        .as_mut()
        .and_then(|f| f.capture(&response, &ubuf[..end], trace.is_some(), up.generation()));
    // Сохранять нечего: ждущие этот ответ идут сами, не дожидаясь конца тела.
    if capture.is_none() {
        cache = None;
    }
    out.clear();
    if unchunk {
        response.write_client_unchunked(&ubuf[..end], &mut out);
    } else {
        response.write_client(&ubuf[..end], keep, &mut out);
    }
    if rechunk {
        inject(&mut out, 0, b"Transfer-Encoding: chunked\r\n");
    }
    site.tag(&mut out);
    tag_response(trace, &mut out);
    // A small complete response fits in one client write. Never include bytes
    // beyond Content-Length, and leave streaming and cache handling unchanged.
    let tail = &ubuf[end..];
    if matches!(response.body, Body::Length(n) if n == tail.len() as u64)
        && tail.len() <= 2048
        && cache.is_none()
    {
        out.extend_from_slice(tail);
        write_all(wr, &out).await?;
        wr.flush().await.map_err(|_| Stop::Close)?;
        return Ok((keep, response.status));
    }
    ubuf.drain(..end);
    // Ведущий промах, чей клиент читает медленно, отпускает заполнение: ждущие
    // того же адреса идут к программе сами. Тело пришло целиком — оно сейчас и
    // сохранится.
    let slow = |started: u64| env.now_us() - started > cfg.cache_slow_leader_ms * 1000;
    // Дальше ответ начат: при ошибке соединение только закрывается.
    let mut started = env.now_us();
    write_all(wr, &out).await?;

    let progress = || {
        deadline(
            env,
            if long.is_some() {
                cfg.stream_idle_ms
            } else {
                site.timeout_ms
            },
        )
    };
    // Долгий ответ, место которого вытеснено, закрывается.
    let alive = || long.is_none_or(|s| env.stream_alive(s));
    // Байты программы после конца ответа: счёт ответов на этом соединении
    // сбит, и следующий запрос мог бы получить чужой ответ.
    let mut excess = false;
    match response.body {
        Body::None => excess = !ubuf.is_empty(),
        Body::Length(mut left) => {
            let take = ubuf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
            excess = take < ubuf.len();
            if let Some(c) = &mut capture {
                c.push(&ubuf[..take]);
            }
            write_all(wr, &ubuf[..take]).await?;
            left -= take as u64;
            if left > 0 && slow(started) {
                cache = None;
                capture = None;
            }
            // Куском кадра протокола: в процессе HTTP каждый кусок — круг
            // к посреднику, 4 КиБ давали 256 кругов на мегабайт.
            let mut chunk = ubuf;
            // Тело, которое не нужно самой входной точке, переносит ядро.
            if env.relays() && long.is_none() && cache.is_none() && capture.is_none() {
                while left > 0 {
                    until(env, progress(), env.arrived(up)).await.ok_or(Stop::Close)?;
                    match env.relay(up, left).await.map_err(|()| Stop::Close)? {
                        Some(0) => return Err(Stop::Close),
                        Some(n) => left -= n as u64,
                        None => {}
                    }
                }
            }
            if left > 0 {
                chunk.resize(BODY_CHUNK, 0);
            }
            while left > 0 {
                let want = chunk.len().min(usize::try_from(left).unwrap_or(usize::MAX));
                let n = read_body(env, up, &mut chunk[..want], progress(), long).await?;
                if n == 0 || !alive() {
                    return Err(Stop::Close);
                }
                if let Some(c) = &mut capture {
                    c.push(&chunk[..n]);
                }
                started = env.now_us();
                write_all(wr, &chunk[..n]).await?;
                left -= n as u64;
                if left > 0 && slow(started) {
                    cache = None;
                    capture = None;
                }
            }
        }
        Body::Chunked => {
            let mut chunked = Chunked::new();
            let mut pending = core::mem::take(&mut ubuf);
            let mut got = pending.len();
            let mut data = Vec::new();
            loop {
                let part = &pending[..got];
                let end = if unchunk {
                    data.clear();
                    let end = chunked
                        .feed_with(part, |d| data.extend_from_slice(d))
                        .map_err(|_| Stop::Close)?;
                    if let Some(c) = &mut capture {
                        c.push(&data);
                    }
                    write_all(wr, &data).await?;
                    end
                } else {
                    let end = match &mut capture {
                        Some(c) => chunked.feed_with(part, |d| c.push(d)),
                        None => chunked.feed(part),
                    };
                    let end = end.map_err(|_| Stop::Close)?;
                    write_all(wr, &part[..end.unwrap_or(got)]).await?;
                    end
                };
                if long.is_some() {
                    wr.flush().await.map_err(|_| Stop::Close)?;
                }
                if let Some(end) = end {
                    excess = end < got;
                    break;
                }
                if slow(started) {
                    cache = None;
                    capture = None;
                }
                if pending.len() < STREAM_CHUNK {
                    pending.resize(STREAM_CHUNK, 0);
                } else if long.is_some() && got < STREAM_CHUNK && pending.len() > STREAM_CHUNK {
                    // Всплеск прошёл: место ждущему потоку не нужно.
                    pending = alloc::vec![0; STREAM_CHUNK];
                } else {
                    grow_chunk(&mut pending, got);
                }
                got = read_body(env, up, &mut pending, progress(), long).await?;
                started = env.now_us();
                if got == 0 || !alive() {
                    return Err(Stop::Close);
                }
            }
        }
        Body::UntilClose => {
            // Порция лежит между местом под её длину и под конец строки:
            // уходит одной записью.
            let mut n = ubuf.len();
            let mut chunk = alloc::vec![0; CHUNK_HEAD + n.max(BODY_CHUNK) + 2];
            chunk[CHUNK_HEAD..CHUNK_HEAD + n].copy_from_slice(&ubuf);
            drop(ubuf);
            loop {
                if n > 0 {
                    let part = if rechunk {
                        frame_chunk(&mut chunk, n)
                    } else {
                        &chunk[CHUNK_HEAD..CHUNK_HEAD + n]
                    };
                    write_all(wr, part).await?;
                    if long.is_some() {
                        wr.flush().await.map_err(|_| Stop::Close)?;
                    }
                }
                let room = &mut chunk[CHUNK_HEAD..CHUNK_HEAD + BODY_CHUNK];
                n = read_body(env, up, room, progress(), long).await?;
                if n == 0 {
                    break;
                }
                if !alive() {
                    return Err(Stop::Close);
                }
            }
            if rechunk {
                write_all(wr, b"0\r\n\r\n").await?;
            }
        }
    }
    if excess {
        *flow.keep_upstream = false;
    }
    wr.flush().await.map_err(|_| Stop::Close)?;
    if let (Some(f), Some(c)) = (cache, capture) {
        f.store(c);
    }
    Ok((keep, response.status))
}

/// Ответ из кэша на `request` с заголовком `asked`; у `304` и `HEAD` — только
/// заголовок.
#[allow(clippy::too_many_arguments)]
async fn write_hit<E: Env, W: Write>(
    env: &E,
    wr: &mut W,
    request: &Request,
    asked: &[u8],
    hit: &E::Hit,
    keep: bool,
    site: &Site,
    trace: Option<&TraceContext>,
) -> Result<Option<u16>, Stop> {
    let mut head = env.hit_head(hit, keep);
    let fresh = conditional::not_modified(request, asked, &head);
    if fresh {
        head = conditional::not_modified_head(&head);
    }
    site.tag(&mut head);
    let hit = (!fresh && request.method != Method::Head).then_some(hit);
    let status = response_status(&head);
    tag_response(trace, &mut head);
    let mut parts = hit.into_iter().flat_map(|h| env.hit_body(h)).peekable();
    // Короткое начало тела — одной записью с заголовком.
    if let Some(first) = parts.next_if(|p| p.len() <= BODY_CHUNK) {
        head.extend_from_slice(first);
    }
    let mut head = head.as_slice();
    if parts.peek().is_some() {
        let n = wr.write_more(head).await.map_err(|()| Stop::Close)?;
        head = &head[n..];
    }
    write_all(wr, head).await?;
    for part in parts {
        write_all(wr, part).await?;
    }
    wr.flush().await.map_err(|_| Stop::Close)?;
    Ok(status)
}

#[cfg(test)]
mod forwarded_tests {
    use super::*;
    use alloc::vec;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};

    fn lb(a: IpAddr) -> bool {
        matches!(a, IpAddr::V4(v) if v.octets()[0] == 10)
    }

    fn client(head: &str) -> Option<IpAddr> {
        forwarded_client(head.as_bytes(), lb).unwrap()
    }

    #[test]
    fn rightmost_untrusted() {
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        assert_eq!(client("GET / HTTP/1.1\r\nHost: a\r\n\r\n"), None);
        // Клиент вписал свой адрес — берётся тот, что добавил балансировщик.
        assert_eq!(
            client("GET / HTTP/1.1\r\nX-Forwarded-For: 6.6.6.6, 203.0.113.5\r\n\r\n"),
            ip("203.0.113.5")
        );
        // Цепочка своих балансировщиков пропускается.
        assert_eq!(
            client(
                "GET / HTTP/1.1\r\nx-forwarded-for: 203.0.113.5\r\nX-Forwarded-For: 10.0.0.2 , 10.0.0.3\r\n\r\n"
            ),
            ip("203.0.113.5")
        );
        assert_eq!(
            client("GET / HTTP/1.1\r\nX-Forwarded-For: 10.0.0.2\r\n\r\n"),
            ip("10.0.0.2")
        );
        assert_eq!(
            client(
                "GET / HTTP/1.1\r\nX-Forwarded-For: [2001:db8::1]:443, 203.0.113.5:8080\r\n\r\n"
            ),
            ip("203.0.113.5")
        );
        assert_eq!(
            client("GET / HTTP/1.1\r\nX-Forwarded-For: 2001:db8::1\r\n\r\n"),
            ip("2001:db8::1")
        );
        // Мусор левее клиента пишет сам клиент: не мешает (аудит
        // 2026-12-14, п. 1.2).
        assert_eq!(
            client("GET / HTTP/1.1\r\nX-Forwarded-For: unknown, 1.2.3.4\r\n\r\n"),
            ip("1.2.3.4")
        );
        assert_eq!(
            client("GET / HTTP/1.1\r\nX-Forwarded-For: caf\u{e9}, , 1.2.3.4\r\n\r\n"),
            ip("1.2.3.4")
        );
        // Мусор среди балансировщиков (правее клиента) — отказ, а не адрес
        // балансировщика.
        assert!(
            forwarded_client(
                b"GET / HTTP/1.1\r\nX-Forwarded-For: 1.2.3.4, junk, 10.0.0.1\r\n\r\n",
                lb
            )
            .is_err()
        );
        assert!(forwarded_client(b"GET / HTTP/1.1\r\nX-Forwarded-For: \r\n\r\n", lb).is_err());
        assert!(
            forwarded_client(
                b"GET / HTTP/1.1\r\nX-Forwarded-For: [2001:db8::1\r\n\r\n",
                lb
            )
            .is_err()
        );
    }

    #[test]
    fn proxy_signatures() {
        assert!(matches!(proxy_start(b""), ProxyStart::More));
        assert!(matches!(proxy_start(b"PRO"), ProxyStart::More));
        assert!(matches!(proxy_start(b"PROXY TCP4 "), ProxyStart::Yes));
        assert!(matches!(proxy_start(b"POST / HTTP/1.1"), ProxyStart::No));
        assert!(matches!(proxy_start(b"GET /"), ProxyStart::No));
        assert!(matches!(
            proxy_start(b"\r\n\r\n\0\r\nQUIT\n!"),
            ProxyStart::Yes
        ));
        assert!(matches!(proxy_start(b"\r\n\r\n"), ProxyStart::More));
    }

    #[test]
    fn response_helpers() {
        assert_eq!(response_status(b"HTTP/1.1 200 OK\r\n"), Some(200));
        assert_eq!(response_status(b"HTTP/1.1 204 No Content\r\n"), Some(204));
        assert_eq!(response_status(b"HTTP/1.1 2x0 Nope\r\n"), None);
        assert_eq!(response_status(b"HTTP/1.1 20"), None);
        assert_eq!(response_status(b""), None);

        let mut head = b"HTTP/1.1 200 OK\r\nX: 1\r\n\r\nbody".to_vec();
        inject(&mut head, 0, b"Y: 2\r\n");
        assert_eq!(head, b"HTTP/1.1 200 OK\r\nX: 1\r\nY: 2\r\n\r\nbody");
        let unchanged = head.clone();
        inject(&mut head, 0, b"");
        assert_eq!(head, unchanged);
        inject_missing(&mut head, b"X: other\r\nZ: 3\r\n");
        assert_eq!(head, b"HTTP/1.1 200 OK\r\nX: 1\r\nY: 2\r\nZ: 3\r\n\r\nbody");
        let mut no_end = b"no end".to_vec();
        inject(&mut no_end, 0, b"Y: 1\r\n");
        assert_eq!(no_end, b"no end");

        let raw = b"GET / HTTP/1.1\r\nX-A: 1\r\nNoColon\r\n\r\n";
        assert_eq!(
            raw_field(raw, b"x-a").collect::<Vec<_>>(),
            vec![b" 1".as_slice()]
        );
        assert_eq!(raw_field(raw, b"missing").collect::<Vec<_>>().len(), 0);

        let stream = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\n\r\n";
        let response = wsos_http1::parse_response(stream, wsos_http1::Method::Get).unwrap();
        assert!(is_event_stream(&response, stream));
        let plain = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n";
        let response = wsos_http1::parse_response(plain, wsos_http1::Method::Get).unwrap();
        assert!(!is_event_stream(&response, plain));
        let almost = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-streamx\r\n\r\n";
        let response = wsos_http1::parse_response(almost, wsos_http1::Method::Get).unwrap();
        assert!(!is_event_stream(&response, almost));
        let missing = b"HTTP/1.1 200 OK\r\nX: 1\r\n\r\n";
        let response = wsos_http1::parse_response(missing, wsos_http1::Method::Get).unwrap();
        assert!(!is_event_stream(&response, missing));
    }

    struct TestWrite {
        out: Vec<u8>,
        fail: bool,
        zero: bool,
        max: usize,
    }

    impl Write for TestWrite {
        fn write(&mut self, data: &[u8]) -> impl Future<Output = Result<usize, ()>> {
            let result = if self.fail {
                Err(())
            } else if self.zero {
                Ok(0)
            } else {
                let n = data.len().min(self.max.max(1));
                self.out.extend_from_slice(&data[..n]);
                Ok(n)
            };
            core::future::ready(result)
        }

        fn flush(&mut self) -> impl Future<Output = Result<(), ()>> {
            core::future::ready(Ok(()))
        }
    }

    fn poll_once<F: Future>(future: F) -> F::Output {
        let mut future = pin!(future);
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("immediate future is pending"),
        }
    }

    #[test]
    fn write_all_progress_zero_and_errors() {
        let mut w = TestWrite {
            out: Vec::new(),
            fail: false,
            zero: false,
            max: 2,
        };
        assert_eq!(poll_once(write_all(&mut w, b"")), Ok(()));
        assert!(w.out.is_empty());
        assert_eq!(poll_once(write_all(&mut w, b"abcdef")), Ok(()));
        assert_eq!(w.out, b"abcdef");

        let mut w = TestWrite {
            out: Vec::new(),
            fail: false,
            zero: true,
            max: 2,
        };
        assert_eq!(poll_once(write_all(&mut w, b"x")), Err(Stop::Close));
        assert!(w.out.is_empty());

        let mut w = TestWrite {
            out: Vec::new(),
            fail: true,
            zero: false,
            max: 2,
        };
        assert_eq!(poll_once(write_all(&mut w, b"x")), Err(Stop::Close));
        assert!(w.out.is_empty());
    }
}

#[cfg(test)]
mod chunk_tests {
    use super::*;

    #[test]
    fn chunk_grows_only_when_filled() {
        let mut chunk = alloc::vec![0; STREAM_CHUNK];
        grow_chunk(&mut chunk, STREAM_CHUNK - 1);
        assert_eq!(chunk.len(), STREAM_CHUNK);
        for _ in 0..10 {
            let got = chunk.len();
            grow_chunk(&mut chunk, got);
        }
        assert_eq!(chunk.len(), BODY_CHUNK);
        // Остаток ответа в буфере заголовка бывает любой длины.
        let mut chunk = alloc::vec![0; 3];
        grow_chunk(&mut chunk, 3);
        assert_eq!(chunk.len(), STREAM_CHUNK);
        let mut chunk = Vec::new();
        grow_chunk(&mut chunk, 0);
        assert_eq!(chunk.len(), STREAM_CHUNK);
    }
}
