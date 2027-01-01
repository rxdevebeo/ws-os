//! Соединение HTTP/2 со стороны сервера, без ввода-вывода.
//!
//! Терминатор отдаёт сюда расшифрованные байты клиента ([`Conn::recv`]) и
//! забирает байты для клиента ([`Conn::out`]). Каждый поток запроса —
//! отдельное соединение терминатора с входной точкой: новые потоки — в
//! [`Conn::opened`], байты запроса HTTP/1.1 для него — [`Conn::up_pending`]
//! и [`Conn::up_written`], ответ входной точки — [`Conn::response`] и
//! [`Conn::response_eof`], законченные и сброшенные потоки — в
//! [`Conn::closed`] (сброшенный клиентом — закрыть соединение с входной
//! точкой сбросом TCP: однозначный уход клиента).
//!
//! Защита от злоупотреблений протоколом:
//!   - потоков одновременно — не больше [`Limits::max_streams`] (лишние —
//!     `REFUSED_STREAM`);
//!   - сбросы потоков (rapid reset, CVE-2023-44487) и служебные кадры
//!     (SETTINGS, PING, PRIORITY, пустые DATA, неизвестные — CVE-2019-9512,
//!     9515, 9518) расходуют бюджеты с пополнением во времени; кончился —
//!     `GOAWAY(ENHANCE_YOUR_CALM)`;
//!   - блок заголовков (HEADERS и CONTINUATION) — не больше
//!     [`Limits::max_block`] байт и [`MAX_CONTINUATIONS`] кадров
//!     (CVE-2024-27316), список полей — не больше [`Limits::max_list`];
//!   - таблица HPACK — не больше 4 КиБ (`hpack::TABLE_SIZE`);
//!   - поток, которому клиент держит окно закрытым дольше
//!     [`Limits::stall_ms`], сбрасывается; закрытое окно соединения —
//!     `GOAWAY`;
//!   - кадры в поток, который закончил сам клиент (`END_STREAM` или
//!     `RST_STREAM`), — ошибка `STREAM_CLOSED`: DATA — потока, HEADERS —
//!     соединения. Кадры в поток, который закрыли мы, пропускаются: клиент
//!     мог отправить их раньше, чем узнал ([`Conn::forgive`]);
//!   - ответы на PING и SETTINGS не копятся: пока клиент не забрал
//!     [`MAX_OUT`] байт, терминатор не читает от него новых
//!     ([`Conn::wants_read`]).

use crate::hpack::{Decoder, Field};
use crate::request::{self, ReqBody, ReqInfo};
use crate::response::{Parsed, Response};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

pub const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const PRIORITY: u8 = 2;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const PUSH_PROMISE: u8 = 5;
const PING: u8 = 6;
const GOAWAY: u8 = 7;
const WINDOW_UPDATE: u8 = 8;
const CONTINUATION: u8 = 9;

const END_STREAM: u8 = 0x1;
const ACK: u8 = 0x1;
const END_HEADERS: u8 = 0x4;
const PADDED: u8 = 0x8;
const PRIORITY_FLAG: u8 = 0x20;
/// Свой флаг блока (у HEADERS бит 0x80 не определён): приоритет потока —
/// он сам; поток сбрасывается после разбора блока.
const SELF_DEPENDENT: u8 = 0x80;

/// Коды ошибок (RFC 9113, 7).
pub mod code {
    pub const NO_ERROR: u32 = 0x0;
    pub const PROTOCOL_ERROR: u32 = 0x1;
    pub const INTERNAL_ERROR: u32 = 0x2;
    pub const FLOW_CONTROL_ERROR: u32 = 0x3;
    pub const STREAM_CLOSED: u32 = 0x5;
    pub const FRAME_SIZE_ERROR: u32 = 0x6;
    pub const REFUSED_STREAM: u32 = 0x7;
    pub const CANCEL: u32 = 0x8;
    pub const COMPRESSION_ERROR: u32 = 0x9;
    pub const ENHANCE_YOUR_CALM: u32 = 0xb;
}

/// Наш `SETTINGS_MAX_FRAME_SIZE` (по умолчанию протокола) и размер кадров,
/// которые пишем мы.
const FRAME: usize = 16384;
/// Окна потока и соединения до `SETTINGS` и `WINDOW_UPDATE` (RFC 9113, 6.9.2).
const DEFAULT_WINDOW: i64 = 65535;
/// Окно потока, которое мы объявляем: загрузка идёт не быстрее окна за время
/// пути туда и обратно, с окном протокола при 50 мс — 1,3 МБ/с. Памяти больше
/// не нужно: непринятое программой ограничивает [`CONN_WINDOW`].
const STREAM_WINDOW: i64 = 512 * 1024;
/// Окно соединения после первого `WINDOW_UPDATE`.
const CONN_WINDOW: i64 = 1 << 20;
const MAX_WINDOW: i64 = (1 << 31) - 1;
/// Меньшая прибавка окна расходует бюджет служебных кадров.
const MIN_CREDIT: i64 = 1024;
/// Сколько закрытых нами потоков помнит соединение ([`Conn::forgive`]).
const FORGIVEN: usize = 128;
/// Кадров CONTINUATION на блок.
pub const MAX_CONTINUATIONS: usize = 32;
/// Байт для клиента, после которых новые кадры клиента не читаются.
pub const MAX_OUT: usize = 256 * 1024;
/// Тело ответа потока, ещё не отданное клиенту (сверх — апстрим ждёт).
const RESP_BUF: usize = 64 * 1024;
/// Запрос потока для входной точки, после которого окно клиенту не
/// открывается.
const UP_BUF: usize = 16 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// `SETTINGS_MAX_CONCURRENT_STREAMS`.
    pub max_streams: u32,
    /// Сжатый блок заголовков, байт.
    pub max_block: usize,
    /// `SETTINGS_MAX_HEADER_LIST_SIZE`.
    pub max_list: usize,
    /// Сбросов потоков: запас и пополнение в секунду.
    pub resets: (u32, u32),
    /// Служебных кадров: запас и пополнение в секунду.
    pub control: (u32, u32),
    /// Окно закрыто дольше — сброс потока (или `GOAWAY`), мс.
    pub stall_ms: u64,
    /// Запросы к входной точке — keep-alive: соединение потока, чей ответ
    /// кончился чисто, терминатор отдаёт следующему ([`Conn::reusable`]).
    pub keep_alive: bool,
}

impl Default for Limits {
    fn default() -> Self {
        // Страницы с сотней ресурсов идут в несколько волн; каждый поток —
        // соединение с входной точкой, и мест у терминатора не бесконечно.
        Self {
            max_streams: 48,
            max_block: 32 * 1024,
            max_list: 16 * 1024,
            resets: (200, 20),
            control: (500, 50),
            stall_ms: 30_000,
            keep_alive: false,
        }
    }
}

/// Бюджет с пополнением во времени.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    left: u32,
    cap: u32,
    rate: u32,
    at: u64,
}

impl Bucket {
    fn new((cap, rate): (u32, u32)) -> Self {
        Self {
            left: cap,
            cap,
            rate,
            at: 0,
        }
    }

    /// `false` — бюджет кончился.
    fn take(&mut self, now: u64) -> bool {
        let gain = now.saturating_sub(self.at) * u64::from(self.rate) / 1000;
        if gain > 0 {
            self.left = (u64::from(self.left) + gain).min(u64::from(self.cap)) as u32;
            self.at = now;
        }
        if self.left == 0 {
            return false;
        }
        self.left -= 1;
        true
    }
}

/// Тело ответа, ещё не отданное клиенту: берётся с начала по кадру, и остаток
/// при этом не сдвигается.
#[derive(Debug, Default)]
struct Body {
    bytes: Vec<u8>,
    /// Столько первых байт уже отдано.
    given: usize,
}

impl Body {
    fn len(&self) -> usize {
        self.bytes.len() - self.given
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn capacity(&self) -> usize {
        self.bytes.capacity()
    }

    /// Дописывает `more`; в пустую очередь — без копии.
    fn push(&mut self, more: Vec<u8>) {
        if self.is_empty() {
            *self = Self { bytes: more, given: 0 };
            return;
        }
        // Отданное — не больше половины памяти.
        if self.given > self.len() {
            self.bytes.drain(..self.given);
            self.given = 0;
        }
        self.bytes.extend_from_slice(&more);
    }

    /// Первые `n` байт; отдав всё, освобождает память ([`Self::settle`]).
    fn take(&mut self, n: usize) -> &[u8] {
        let from = self.given;
        self.given += n;
        &self.bytes[from..self.given]
    }

    fn settle(&mut self) {
        if self.is_empty() {
            *self = Self::default();
        }
    }
}

#[derive(Debug)]
struct Stream {
    // Запрос.
    body: ReqBody,
    /// Клиент закончил (`END_STREAM`).
    req_done: bool,
    /// Принято байт тела (для `content-length`).
    req_seen: u64,
    /// Байты HTTP/1.1 для входной точки.
    to_up: Vec<u8>,
    /// Сколько ещё клиент может прислать по окну потока.
    recv_window: i64,
    /// Принято, но окно ещё не открыто снова.
    unacked: u32,
    // Ответ.
    resp: Response,
    send_window: i64,
    to_client: Body,
    /// Ответ кончился: после `to_client` — `END_STREAM`.
    resp_end: bool,
    /// `END_STREAM` отправлен.
    sent_end: bool,
    /// С какого времени данные ждут открытия окна.
    stalled_since: Option<u64>,
    /// После конца ответа пришли ещё байты: соединение не переиспользовать.
    extra: bool,
}

/// Ошибка соединения: `GOAWAY` записан, терминатор отдаёт [`Conn::out`] и
/// закрывает соединение.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnError(pub u32, pub &'static str);

/// Память соединения под ждущие байты ([`Conn::queued`]).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Queued {
    /// Запросы: заберёт входная точка.
    pub to_up: usize,
    /// Ответы и кадры: заберёт клиент.
    pub to_client: usize,
}

/// Счётчики соединения.
#[derive(Debug, Default, Clone, Copy)]
pub struct Counters {
    pub streams: u64,
    pub refused: u64,
    pub malformed: u64,
    pub client_resets: u64,
}

pub struct Conn {
    limits: Limits,
    now: u64,
    inbuf: Vec<u8>,
    preface: bool,
    got_settings: bool,
    hpack: Decoder,
    /// Блок заголовков, который ещё собирается из CONTINUATION: поток,
    /// флаги HEADERS, байты, число кадров.
    pending: Option<(u32, u8, Vec<u8>, usize)>,
    /// Последний поток, которому отданы данные (очерёдность в `flush`).
    rr: u32,
    streams: BTreeMap<u32, Stream>,
    last_id: u32,
    /// Потоки, которые закрыли мы, пока клиент мог ещё слать.
    forgiven: VecDeque<u32>,
    /// Наибольший номер, вытесненный из `forgiven`: о потоках до него
    /// неизвестно, кто их закрыл, и клиент не виноват.
    forgiven_to: u32,
    peer_window: i64,
    send_window: i64,
    recv_window: i64,
    conn_unacked: u32,
    peer_frame: usize,
    resets: Bucket,
    control: Bucket,
    out: Vec<u8>,
    opened: Vec<u32>,
    closed: Vec<(u32, bool)>,
    /// Закрытые потоки, чьё соединение с входной точкой свободно для
    /// следующего запроса.
    reuse: Vec<u32>,
    /// Клиент прислал GOAWAY: новых потоков не будет.
    peer_goaway: bool,
    /// Мы отправили GOAWAY с ошибкой.
    failed: Option<ConnError>,
    /// С какого времени клиент не забирает ничего при полном `out`: окна он
    /// открыл, а TCP не читает.
    full_since: Option<u64>,
    /// Длина `out` после прошлого [`Conn::flush`]: стала меньше — забирает.
    out_left: usize,
    stalled_since: Option<u64>,
    pub counters: Counters,
}

fn frame_header(out: &mut Vec<u8>, len: usize, kind: u8, flags: u8, id: u32) {
    out.extend_from_slice(&(len as u32).to_be_bytes()[1..]);
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&id.to_be_bytes());
}

impl Conn {
    /// Новое соединение: наши SETTINGS и окно соединения — сразу в `out`.
    pub fn new(limits: Limits) -> Self {
        let mut c = Self {
            limits,
            now: 0,
            inbuf: Vec::new(),
            preface: false,
            got_settings: false,
            hpack: Decoder::new(),
            pending: None,
            rr: 0,
            streams: BTreeMap::new(),
            last_id: 0,
            forgiven: VecDeque::new(),
            forgiven_to: 0,
            peer_window: DEFAULT_WINDOW,
            send_window: DEFAULT_WINDOW,
            recv_window: CONN_WINDOW,
            conn_unacked: 0,
            peer_frame: FRAME,
            resets: Bucket::new(limits.resets),
            control: Bucket::new(limits.control),
            out: Vec::new(),
            opened: Vec::new(),
            closed: Vec::new(),
            reuse: Vec::new(),
            peer_goaway: false,
            failed: None,
            stalled_since: None,
            full_since: None,
            out_left: 0,
            counters: Counters::default(),
        };
        // SETTINGS: ENABLE_PUSH = 0, MAX_CONCURRENT_STREAMS,
        // INITIAL_WINDOW_SIZE, MAX_HEADER_LIST_SIZE. ENABLE_CONNECT_PROTOCOL (RFC 8441) не
        // объявляется: WebSocket — по HTTP/1.1.
        let settings: [(u16, u32); 4] = [
            (0x2, 0),
            (0x3, limits.max_streams),
            (0x4, STREAM_WINDOW as u32),
            (0x6, limits.max_list as u32),
        ];
        frame_header(&mut c.out, settings.len() * 6, SETTINGS, 0, 0);
        for (k, v) in settings {
            c.out.extend_from_slice(&k.to_be_bytes());
            c.out.extend_from_slice(&v.to_be_bytes());
        }
        frame_header(&mut c.out, 4, WINDOW_UPDATE, 0, 0);
        c.out
            .extend_from_slice(&((CONN_WINDOW - DEFAULT_WINDOW) as u32).to_be_bytes());
        c
    }

    /// Время в мс (монотонное) для бюджетов и тайм-аутов.
    pub fn set_now(&mut self, ms: u64) {
        self.now = ms;
    }

    /// Байты для клиента: терминатор забирает их отсюда (`drain`).
    pub fn out(&mut self) -> &mut Vec<u8> {
        &mut self.out
    }

    /// Можно читать от клиента: ответы ему не копятся.
    pub fn wants_read(&self) -> bool {
        self.failed.is_none() && self.out.len() < MAX_OUT
    }

    /// Соединение кончено: ошибка или клиент ушёл (GOAWAY) и потоков нет.
    pub fn finished(&self) -> bool {
        self.failed.is_some() || (self.peer_goaway && self.streams.is_empty())
    }

    pub fn error(&self) -> Option<ConnError> {
        self.failed
    }

    /// Потоков сейчас.
    pub fn active(&self) -> usize {
        self.streams.len()
    }

    /// Новые потоки запросов (для каждого — соединение с входной точкой).
    pub fn opened(&mut self) -> Vec<u32> {
        core::mem::take(&mut self.opened)
    }

    /// Закончившиеся потоки: (поток, сброшен).
    pub fn closed(&mut self) -> Vec<(u32, bool)> {
        let closed = core::mem::take(&mut self.closed);
        // Не спрошенные с прошлого раза — не копятся.
        self.reuse.retain(|id| closed.iter().any(|c| c.0 == *id));
        closed
    }

    /// Длина тела запроса потока (для проверок).
    pub fn request_body(&self, id: u32) -> Option<ReqBody> {
        self.streams.get(&id).map(|s| s.body)
    }

    /// Клиент закончил запрос, и всё отдано входной точке.
    pub fn request_complete(&self, id: u32) -> bool {
        self.streams
            .get(&id)
            .is_some_and(|s| s.req_done && s.to_up.is_empty())
    }

    /// Байты запроса для входной точки.
    pub fn up_pending(&self, id: u32) -> &[u8] {
        self.streams.get(&id).map_or(&[], |s| &s.to_up)
    }

    /// Байты перед запросом потока (заголовок PROXY): окна клиенту не
    /// касаются.
    pub fn up_prepend(&mut self, id: u32, bytes: &[u8]) {
        if let Some(s) = self.streams.get_mut(&id) {
            s.to_up.splice(0..0, bytes.iter().copied());
        }
    }

    /// Входная точка приняла `n` байт запроса: окно клиенту открывается.
    pub fn up_written(&mut self, id: u32, n: usize) {
        let Some(s) = self.streams.get_mut(&id) else {
            return;
        };
        s.to_up.drain(..n.min(s.to_up.len()));
        if s.to_up.is_empty() {
            s.to_up = Vec::new();
        }
        self.credit(id);
    }

    /// Соединение закрытого потока `id` свободно для следующего запроса
    /// (с [`Limits::keep_alive`]): запрос ушёл, ответ кончился чисто.
    /// Спрашивать после [`Conn::closed`]; ответ — один раз.
    pub fn reusable(&mut self, id: u32) -> bool {
        let Some(i) = self.reuse.iter().position(|&r| r == id) else {
            return false;
        };
        self.reuse.swap_remove(i);
        true
    }

    /// Соединению потока с входной точкой больше нечего передавать: запрос
    /// ушёл, ответ дочитан, хотя клиент мог его ещё не забрать. `Some(true)`
    /// — оно в том же состоянии, что новое после строки PROXY, и годится
    /// следующему потоку.
    pub fn upstream_done(&self, id: u32) -> Option<bool> {
        let s = self.streams.get(&id)?;
        (s.resp.done() && s.req_done && s.to_up.is_empty())
            .then(|| self.limits.keep_alive && s.resp.keep_alive() && !s.extra)
    }

    /// Закончить соединение без ошибки: `GOAWAY(NO_ERROR)`.
    pub fn goaway(&mut self) {
        self.fail(ConnError(code::NO_ERROR, "idle"));
    }

    /// Память под байты, которых ждут входная точка и клиент. Пустые буферы
    /// отдаются сразу, поэтому непустая память значит, что есть чего ждать.
    pub fn queued(&self) -> Queued {
        let sum = |f: fn(&Stream) -> usize| self.streams.values().map(f).sum();
        Queued {
            to_up: sum(|s| s.to_up.capacity()),
            to_client: sum(|s| s.to_client.capacity()) + self.out.capacity(),
        }
    }

    /// Сколько байт ответа поток примет сейчас.
    pub fn response_room(&self, id: u32) -> usize {
        self.streams
            .get(&id)
            .filter(|s| !s.resp.done())
            .map_or(0, |s| RESP_BUF.saturating_sub(s.to_client.len()))
    }

    /// Байты ответа входной точки; возвращает, сколько принято.
    pub fn response(&mut self, id: u32, buf: &[u8]) -> usize {
        let room = self.response_room(id);
        let Some(s) = self.streams.get_mut(&id) else {
            return buf.len();
        };
        let mut p = Parsed::default();
        let take = buf.len().min(room);
        match s.resp.feed(&buf[..take], &mut p) {
            Ok(n) => {
                // Байты после конца ответа не нужны (считаются принятыми),
                // но соединение с ними не переиспользуется. До `emit`: тот
                // может закрыть поток.
                let done = s.resp.done();
                s.extra |= done && n < buf.len();
                self.emit(id, p);
                if done || !self.streams.contains_key(&id) {
                    buf.len()
                } else {
                    n
                }
            }
            Err(_) => {
                // Разобранное до ошибки (1xx, заголовки, часть тела) —
                // клиенту, затем 502 или сброс.
                self.emit(id, p);
                self.bad_gateway(id);
                buf.len()
            }
        }
    }

    /// Входная точка закрыла соединение потока.
    pub fn response_eof(&mut self, id: u32) {
        let Some(s) = self.streams.get_mut(&id) else {
            return;
        };
        let mut p = Parsed::default();
        match s.resp.eof(&mut p) {
            Ok(()) => self.emit(id, p),
            Err(_) => self.bad_gateway(id),
        }
    }

    /// Соединение с входной точкой не удалось или оборвалось.
    pub fn upstream_failed(&mut self, id: u32) {
        self.bad_gateway(id);
    }

    /// Для потока нет места: клиент повторит запрос (RFC 9113, 8.7).
    pub fn refuse(&mut self, id: u32) {
        self.reset(id, code::REFUSED_STREAM);
    }

    /// 502, если заголовков ещё не было; иначе — сброс потока.
    fn bad_gateway(&mut self, id: u32) {
        let Some(s) = self.streams.get_mut(&id) else {
            return;
        };
        if s.resp.head_done() {
            self.reset(id, code::INTERNAL_ERROR);
            return;
        }
        s.resp = Response::new(s.resp.head_request());
        let mut h1 = Vec::new();
        wsos_http1::write_error(502, "Bad Gateway", None, &mut h1);
        let mut p = Parsed::default();
        let _ = s.resp.feed(&h1, &mut p);
        self.emit(id, p);
    }

    /// Заголовки и тело ответа — в очередь потока.
    fn emit(&mut self, id: u32, p: Parsed) {
        if !self.streams.contains_key(&id) {
            return;
        }
        for block in &p.informational {
            self.headers_frames(id, block, false);
        }
        let Some(s) = self.streams.get_mut(&id) else {
            return;
        };
        if let Some(block) = p.headers {
            let end = p.end && p.data.is_empty();
            if end {
                s.resp_end = true;
                s.sent_end = true;
            }
            self.headers_frames(id, &block, end);
        }
        let Some(s) = self.streams.get_mut(&id) else {
            return;
        };
        s.to_client.push(p.data);
        if p.end {
            s.resp_end = true;
        }
        self.flush();
    }

    fn headers_frames(&mut self, id: u32, block: &[u8], end: bool) {
        let mut chunks = block.chunks(self.peer_frame.min(FRAME)).peekable();
        let mut first = true;
        if block.is_empty() {
            frame_header(
                &mut self.out,
                0,
                HEADERS,
                END_HEADERS | if end { END_STREAM } else { 0 },
                id,
            );
            return;
        }
        while let Some(c) = chunks.next() {
            let last = chunks.peek().is_none();
            let (kind, mut flags) = if first {
                (HEADERS, if end { END_STREAM } else { 0 })
            } else {
                (CONTINUATION, 0)
            };
            if last {
                flags |= END_HEADERS;
            }
            frame_header(&mut self.out, c.len(), kind, flags, id);
            self.out.extend_from_slice(c);
            first = false;
        }
        self.maybe_close(id);
    }

    /// Ответ отдан целиком — поток кончен. Если клиент ещё шлёт тело,
    /// оно не нужно: `RST_STREAM(NO_ERROR)` (RFC 9113, 8.1).
    fn maybe_close(&mut self, id: u32) {
        let Some(s) = self.streams.get(&id) else {
            return;
        };
        if !s.sent_end {
            return;
        }
        if !s.req_done {
            frame_header(&mut self.out, 4, RST_STREAM, 0, id);
            self.out.extend_from_slice(&code::NO_ERROR.to_be_bytes());
            self.forgive(id);
        }
        let s = self.streams.remove(&id).expect("stream");
        self.give_back(s.unacked);
        // Запрос ушёл целиком, ответ дочитан до конца и без лишних байт:
        // соединение в том же состоянии, что новое после строки PROXY.
        if self.limits.keep_alive
            && s.req_done
            && s.to_up.is_empty()
            && s.resp.keep_alive()
            && !s.extra
        {
            self.reuse.push(id);
        }
        self.closed.push((id, false));
    }

    /// Сбросить поток (мы): `RST_STREAM` клиенту, соединение с входной
    /// точкой — сбросом.
    fn reset(&mut self, id: u32, err: u32) {
        frame_header(&mut self.out, 4, RST_STREAM, 0, id);
        self.out.extend_from_slice(&err.to_be_bytes());
        self.forgive(id);
        if let Some(s) = self.streams.remove(&id) {
            // Непринятые байты тела — в окно соединения.
            self.give_back(s.unacked);
            self.closed.push((id, true));
        }
    }

    /// Поток закрыли мы: кадры клиента для него могли быть уже в пути, и это
    /// не ошибка.
    fn forgive(&mut self, id: u32) {
        if self.forgiven.contains(&id) {
            return;
        }
        if self.forgiven.len() == FORGIVEN
            && let Some(old) = self.forgiven.pop_front()
        {
            self.forgiven_to = self.forgiven_to.max(old);
        }
        self.forgiven.push_back(id);
    }

    /// Закрытый поток закончил клиент (или пропустил его номер): новых кадров
    /// в нём быть не может.
    fn client_closed(&self, id: u32) -> bool {
        id > self.forgiven_to && !self.forgiven.contains(&id)
    }

    /// Ошибка соединения: GOAWAY, все потоки — сбросом.
    fn fail(&mut self, e: ConnError) -> ConnError {
        if self.failed.is_none() {
            frame_header(&mut self.out, 8, GOAWAY, 0, 0);
            self.out.extend_from_slice(&self.last_id.to_be_bytes());
            self.out.extend_from_slice(&e.0.to_be_bytes());
            self.failed = Some(e);
            for (id, _) in core::mem::take(&mut self.streams) {
                self.closed.push((id, true));
            }
        }
        e
    }

    /// Отдаёт клиенту ждущие данные потоков, насколько позволяют окна.
    pub fn flush(&mut self) {
        if self.failed.is_some() {
            return;
        }
        if self.out.len() < self.out_left {
            self.full_since = None;
        }
        // По кадру каждому потоку за круг, начиная после последнего
        // обслуженного: поток с большим телом не забирает окно соединения
        // у остальных.
        let ids: Vec<u32> = self.streams.keys().copied().collect();
        let start = ids.iter().position(|&i| i > self.rr).unwrap_or(0);
        let order: Vec<u32> = ids[start..].iter().chain(&ids[..start]).copied().collect();
        loop {
            let mut sent = false;
            for &id in &order {
                if self.out.len() >= MAX_OUT {
                    break;
                }
                let s = self.streams.get_mut(&id).expect("stream");
                if !s.resp.head_done() || s.sent_end || s.to_client.is_empty() {
                    continue;
                }
                let n = (s.to_client.len() as i64)
                    .min(s.send_window)
                    .min(self.send_window)
                    .min(FRAME as i64)
                    .min(self.peer_frame as i64);
                if n <= 0 {
                    continue;
                }
                let n = n as usize;
                let end = s.resp_end && n == s.to_client.len();
                frame_header(&mut self.out, n, DATA, if end { END_STREAM } else { 0 }, id);
                self.out.extend_from_slice(s.to_client.take(n));
                s.to_client.settle();
                s.send_window -= n as i64;
                self.send_window -= n as i64;
                if end {
                    s.sent_end = true;
                }
                self.rr = id;
                sent = true;
            }
            if !sent || self.out.len() >= MAX_OUT {
                break;
            }
        }
        let mut done = Vec::new();
        for (&id, s) in self.streams.iter_mut() {
            if s.sent_end {
                done.push(id);
                continue;
            }
            if !s.resp.head_done() {
                continue;
            }
            if s.to_client.is_empty() && s.resp_end && self.out.len() < MAX_OUT {
                frame_header(&mut self.out, 0, DATA, END_STREAM, id);
                s.sent_end = true;
            }
            s.stalled_since = if s.to_client.is_empty() || s.send_window > 0 {
                None
            } else {
                s.stalled_since.or(Some(self.now))
            };
            if s.sent_end {
                done.push(id);
            }
        }
        let waiting = self
            .streams
            .values()
            .any(|s| !s.to_client.is_empty() && s.resp.head_done());
        self.stalled_since = if waiting && self.send_window <= 0 {
            self.stalled_since.or(Some(self.now))
        } else {
            None
        };
        for id in done {
            self.maybe_close(id);
        }
        self.full_since = (self.out.len() >= MAX_OUT).then(|| self.full_since.unwrap_or(self.now));
        self.out_left = self.out.len();
    }

    /// Тайм-ауты закрытых окон и клиента, который не читает.
    pub fn tick(&mut self, now: u64) {
        self.now = now;
        if self.failed.is_some() {
            return;
        }
        if [self.stalled_since, self.full_since]
            .into_iter()
            .flatten()
            .any(|t| now.saturating_sub(t) > self.limits.stall_ms)
        {
            self.fail(ConnError(
                code::ENHANCE_YOUR_CALM,
                "connection window closed too long",
            ));
            return;
        }
        let stalled: Vec<u32> = self
            .streams
            .iter()
            .filter(|(_, s)| {
                s.stalled_since
                    .is_some_and(|t| now.saturating_sub(t) > self.limits.stall_ms)
            })
            .map(|(&id, _)| id)
            .collect();
        for id in stalled {
            self.reset(id, code::CANCEL);
        }
    }

    /// Байты закрытого потока до входной точки уже не дойдут: их место — в
    /// окно соединения, и сразу. Других байт, с которыми его открыть, может не
    /// быть: окно, целиком занятое закрытыми потоками, не открылось бы никогда.
    fn give_back(&mut self, n: u32) {
        self.conn_unacked += n;
        self.credit(0);
    }

    /// Открыть окно клиенту за байты, которые ушли во входную точку.
    fn credit(&mut self, id: u32) {
        if let Some(s) = self.streams.get_mut(&id)
            && s.to_up.len() < UP_BUF
            && s.unacked > 0
        {
            let n = s.unacked;
            s.unacked = 0;
            self.conn_unacked += n;
            if !s.req_done {
                s.recv_window += i64::from(n);
                frame_header(&mut self.out, 4, WINDOW_UPDATE, 0, id);
                self.out.extend_from_slice(&n.to_be_bytes());
            }
        }
        if self.conn_unacked >= 16 * 1024
            || (self.conn_unacked > 0 && self.recv_window < CONN_WINDOW / 2)
        {
            let n = self.conn_unacked;
            self.conn_unacked = 0;
            self.recv_window += i64::from(n);
            frame_header(&mut self.out, 4, WINDOW_UPDATE, 0, 0);
            self.out.extend_from_slice(&n.to_be_bytes());
        }
        self.maybe_close(id);
    }

    /// Байты от клиента (после TLS). `Err` — соединение кончено, `GOAWAY`
    /// уже в [`Conn::out`].
    pub fn recv(&mut self, data: &[u8]) -> Result<(), ConnError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        self.inbuf.extend_from_slice(data);
        let mut pos = 0;
        let r = self.frames(&mut pos);
        self.inbuf.drain(..pos);
        let r = r.map_err(|e| self.fail(e));
        self.flush();
        r
    }

    fn frames(&mut self, pos: &mut usize) -> Result<(), ConnError> {
        if !self.preface {
            let n = self.inbuf.len().min(PREFACE.len());
            if self.inbuf[..n] != PREFACE[..n] {
                return Err(ConnError(code::PROTOCOL_ERROR, "no client preface"));
            }
            if n < PREFACE.len() {
                return Ok(());
            }
            self.preface = true;
            *pos = PREFACE.len();
        }
        loop {
            if self.out.len() >= MAX_OUT {
                return Ok(());
            }
            let buf = &self.inbuf[*pos..];
            if buf.len() < 9 {
                return Ok(());
            }
            let len =
                (usize::from(buf[0]) << 16) | (usize::from(buf[1]) << 8) | usize::from(buf[2]);
            if len > FRAME {
                return Err(ConnError(
                    code::FRAME_SIZE_ERROR,
                    "frame larger than SETTINGS_MAX_FRAME_SIZE",
                ));
            }
            if buf.len() < 9 + len {
                return Ok(());
            }
            let (kind, flags) = (buf[3], buf[4]);
            let id = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & 0x7fff_ffff;
            let payload = buf[9..9 + len].to_vec();
            *pos += 9 + len;
            if !self.got_settings && kind != SETTINGS {
                return Err(ConnError(
                    code::PROTOCOL_ERROR,
                    "first frame is not SETTINGS",
                ));
            }
            self.frame(kind, flags, id, &payload)?;
        }
    }

    fn spend_control(&mut self) -> Result<(), ConnError> {
        if self.control.take(self.now) {
            Ok(())
        } else {
            Err(ConnError(
                code::ENHANCE_YOUR_CALM,
                "too many control frames",
            ))
        }
    }

    fn spend_reset(&mut self) -> Result<(), ConnError> {
        if self.resets.take(self.now) {
            Ok(())
        } else {
            Err(ConnError(code::ENHANCE_YOUR_CALM, "too many stream resets"))
        }
    }

    /// Убрать дополнение (PADDED): данные без длины и хвоста.
    fn unpad(flags: u8, p: &[u8]) -> Result<(&[u8], usize), ConnError> {
        if flags & PADDED == 0 {
            return Ok((p, 0));
        }
        let pad = usize::from(*p.first().ok_or(ConnError(
            code::FRAME_SIZE_ERROR,
            "padded frame without length",
        ))?);
        if pad + 1 > p.len() {
            return Err(ConnError(
                code::PROTOCOL_ERROR,
                "padding longer than the frame",
            ));
        }
        Ok((&p[1..p.len() - pad], pad + 1))
    }

    fn frame(&mut self, kind: u8, flags: u8, id: u32, p: &[u8]) -> Result<(), ConnError> {
        if let Some((pid, ..)) = self.pending
            && (kind != CONTINUATION || id != pid)
        {
            return Err(ConnError(code::PROTOCOL_ERROR, "expected CONTINUATION"));
        }
        match kind {
            DATA => self.data(flags, id, p),
            HEADERS => {
                let mut flags = flags & !SELF_DEPENDENT;
                if id == 0 || id % 2 == 0 {
                    return Err(ConnError(
                        code::PROTOCOL_ERROR,
                        "HEADERS on a bad stream id",
                    ));
                }
                let (mut b, _) = Self::unpad(flags, p)?;
                if flags & PRIORITY_FLAG != 0 {
                    if b.len() < 5 {
                        return Err(ConnError(code::FRAME_SIZE_ERROR, "HEADERS priority"));
                    }
                    // Поток зависит сам от себя — ошибка потока (5.3.1), но
                    // блок всё равно разбирается: иначе таблица HPACK
                    // клиента и наша разойдутся (4.3).
                    if u32::from_be_bytes([b[0], b[1], b[2], b[3]]) & 0x7fff_ffff == id {
                        flags |= SELF_DEPENDENT;
                    }
                    b = &b[5..];
                }
                if b.len() > self.limits.max_block {
                    return Err(ConnError(code::ENHANCE_YOUR_CALM, "header block too large"));
                }
                if flags & END_HEADERS != 0 {
                    self.header_block(id, flags, b)
                } else {
                    self.pending = Some((id, flags, b.to_vec(), 0));
                    Ok(())
                }
            }
            CONTINUATION => {
                let Some((pid, hflags, mut block, n)) = self.pending.take() else {
                    return Err(ConnError(
                        code::PROTOCOL_ERROR,
                        "CONTINUATION without HEADERS",
                    ));
                };
                if block.len() + p.len() > self.limits.max_block || n + 1 > MAX_CONTINUATIONS {
                    return Err(ConnError(code::ENHANCE_YOUR_CALM, "header block too large"));
                }
                block.extend_from_slice(p);
                if flags & END_HEADERS != 0 {
                    self.header_block(pid, hflags, &block)
                } else {
                    self.pending = Some((pid, hflags, block, n + 1));
                    Ok(())
                }
            }
            PRIORITY => {
                if id == 0 {
                    return Err(ConnError(code::PROTOCOL_ERROR, "PRIORITY on stream 0"));
                }
                self.spend_control()?;
                if p.len() != 5 {
                    return self.stream_error(id, code::FRAME_SIZE_ERROR);
                }
                Ok(())
            }
            RST_STREAM => {
                if id == 0 {
                    return Err(ConnError(code::PROTOCOL_ERROR, "RST_STREAM on stream 0"));
                }
                if p.len() != 4 {
                    return Err(ConnError(code::FRAME_SIZE_ERROR, "RST_STREAM length"));
                }
                if id > self.last_id {
                    return Err(ConnError(
                        code::PROTOCOL_ERROR,
                        "RST_STREAM on an idle stream",
                    ));
                }
                self.spend_reset()?;
                if let Some(s) = self.streams.remove(&id) {
                    self.counters.client_resets += 1;
                    self.give_back(s.unacked);
                    self.closed.push((id, true));
                }
                Ok(())
            }
            SETTINGS => self.settings(flags, id, p),
            PUSH_PROMISE => Err(ConnError(
                code::PROTOCOL_ERROR,
                "PUSH_PROMISE from the client",
            )),
            PING => {
                if id != 0 {
                    return Err(ConnError(code::PROTOCOL_ERROR, "PING on a stream"));
                }
                if p.len() != 8 {
                    return Err(ConnError(code::FRAME_SIZE_ERROR, "PING length"));
                }
                self.spend_control()?;
                if flags & ACK == 0 {
                    frame_header(&mut self.out, 8, PING, ACK, 0);
                    self.out.extend_from_slice(p);
                }
                Ok(())
            }
            GOAWAY => {
                if id != 0 {
                    return Err(ConnError(code::PROTOCOL_ERROR, "GOAWAY on a stream"));
                }
                if p.len() < 8 {
                    return Err(ConnError(code::FRAME_SIZE_ERROR, "GOAWAY length"));
                }
                self.peer_goaway = true;
                self.spend_control()
            }
            WINDOW_UPDATE => {
                if p.len() != 4 {
                    return Err(ConnError(code::FRAME_SIZE_ERROR, "WINDOW_UPDATE length"));
                }
                let inc = i64::from(u32::from_be_bytes([p[0], p[1], p[2], p[3]]) & 0x7fff_ffff);
                // Крупные прибавки открытому потоку и соединению — плата за
                // переданные данные, сверх них переполнится окно. Мелкие и
                // адресованные закрытому потоку не ограничены ничем, кроме
                // бюджета.
                if inc < MIN_CREDIT || (id != 0 && !self.streams.contains_key(&id)) {
                    self.spend_control()?;
                }
                if id == 0 {
                    if inc == 0 {
                        return Err(ConnError(code::PROTOCOL_ERROR, "WINDOW_UPDATE of 0"));
                    }
                    self.send_window += inc;
                    if self.send_window > MAX_WINDOW {
                        return Err(ConnError(
                            code::FLOW_CONTROL_ERROR,
                            "connection window overflow",
                        ));
                    }
                    return Ok(());
                }
                if id > self.last_id {
                    return Err(ConnError(
                        code::PROTOCOL_ERROR,
                        "WINDOW_UPDATE on an idle stream",
                    ));
                }
                let Some(s) = self.streams.get_mut(&id) else {
                    return Ok(());
                };
                if inc == 0 {
                    return self.stream_error(id, code::PROTOCOL_ERROR);
                }
                s.send_window += inc;
                if s.send_window > MAX_WINDOW {
                    return self.stream_error(id, code::FLOW_CONTROL_ERROR);
                }
                Ok(())
            }
            // Неизвестные кадры пропускаются (5.5), но расходуют бюджет.
            _ => self.spend_control(),
        }
    }

    /// Ошибка потока: сброс и расход бюджета сбросов.
    fn stream_error(&mut self, id: u32, err: u32) -> Result<(), ConnError> {
        self.reset(id, err);
        self.spend_reset()
    }

    fn settings(&mut self, flags: u8, id: u32, p: &[u8]) -> Result<(), ConnError> {
        if id != 0 {
            return Err(ConnError(code::PROTOCOL_ERROR, "SETTINGS on a stream"));
        }
        if flags & ACK != 0 {
            if !p.is_empty() {
                return Err(ConnError(
                    code::FRAME_SIZE_ERROR,
                    "SETTINGS ACK with payload",
                ));
            }
            return self.spend_control();
        }
        if p.len() % 6 != 0 {
            return Err(ConnError(code::FRAME_SIZE_ERROR, "SETTINGS length"));
        }
        if self.got_settings {
            self.spend_control()?;
        }
        self.got_settings = true;
        for s in p.chunks(6) {
            let k = u16::from_be_bytes([s[0], s[1]]);
            let v = u32::from_be_bytes([s[2], s[3], s[4], s[5]]);
            match k {
                // ENABLE_PUSH: только 0 или 1 (сервер push не шлёт).
                0x2 if v > 1 => {
                    return Err(ConnError(code::PROTOCOL_ERROR, "SETTINGS_ENABLE_PUSH"));
                }
                0x4 => {
                    if i64::from(v) > MAX_WINDOW {
                        return Err(ConnError(
                            code::FLOW_CONTROL_ERROR,
                            "SETTINGS_INITIAL_WINDOW_SIZE",
                        ));
                    }
                    let delta = i64::from(v) - self.peer_window;
                    self.peer_window = i64::from(v);
                    for s in self.streams.values_mut() {
                        s.send_window += delta;
                        if s.send_window > MAX_WINDOW {
                            return Err(ConnError(
                                code::FLOW_CONTROL_ERROR,
                                "stream window overflow",
                            ));
                        }
                    }
                }
                0x5 => {
                    if !(16384..=16_777_215).contains(&v) {
                        return Err(ConnError(code::PROTOCOL_ERROR, "SETTINGS_MAX_FRAME_SIZE"));
                    }
                    self.peer_frame = v as usize;
                }
                // ENABLE_CONNECT_PROTOCOL от клиента — только 0 или 1.
                0x8 if v > 1 => {
                    return Err(ConnError(
                        code::PROTOCOL_ERROR,
                        "SETTINGS_ENABLE_CONNECT_PROTOCOL",
                    ));
                }
                // HEADER_TABLE_SIZE: наша запись таблицу не использует;
                // остальные и неизвестные — пропустить.
                _ => {}
            }
        }
        frame_header(&mut self.out, 0, SETTINGS, ACK, 0);
        Ok(())
    }

    fn data(&mut self, flags: u8, id: u32, p: &[u8]) -> Result<(), ConnError> {
        if id == 0 {
            return Err(ConnError(code::PROTOCOL_ERROR, "DATA on stream 0"));
        }
        if id > self.last_id {
            return Err(ConnError(code::PROTOCOL_ERROR, "DATA on an idle stream"));
        }
        // Окно соединения расходуется и на дополнение, и на закрытые потоки.
        let len = p.len() as i64;
        if len > self.recv_window {
            return Err(ConnError(
                code::FLOW_CONTROL_ERROR,
                "connection window exceeded",
            ));
        }
        self.recv_window -= len;
        let (body, pad) = Self::unpad(flags, p)?;
        let end = flags & END_STREAM != 0;
        if body.is_empty() && !end {
            self.spend_control()?;
        }
        let Some(s) = self.streams.get_mut(&id) else {
            // Поток уже закрыт: окно вернуть. После сброса поток прощён, и
            // остальные кадры, которые клиент успел послать, ответа не ждут.
            self.give_back(p.len() as u32);
            if self.client_closed(id) {
                return self.stream_error(id, code::STREAM_CLOSED);
            }
            return Ok(());
        };
        if s.req_done || len > s.recv_window {
            let err = if s.req_done {
                code::STREAM_CLOSED
            } else {
                code::FLOW_CONTROL_ERROR
            };
            self.give_back(p.len() as u32);
            return self.stream_error(id, err);
        }
        s.recv_window -= len;
        s.req_seen += body.len() as u64;
        match s.body {
            ReqBody::Length(n) if s.req_seen > n || (end && s.req_seen != n) => {
                self.counters.malformed += 1;
                self.give_back(p.len() as u32);
                return self.stream_error(id, code::PROTOCOL_ERROR);
            }
            ReqBody::Length(_) => s.to_up.extend_from_slice(body),
            ReqBody::Chunked => {
                if !body.is_empty() {
                    use core::fmt::Write as _;
                    let mut size = alloc::string::String::new();
                    let _ = write!(size, "{:x}\r\n", body.len());
                    s.to_up.extend_from_slice(size.as_bytes());
                    s.to_up.extend_from_slice(body);
                    s.to_up.extend_from_slice(b"\r\n");
                }
                if end {
                    s.to_up.extend_from_slice(b"0\r\n\r\n");
                }
            }
            ReqBody::None => {
                self.give_back(p.len() as u32);
                return self.stream_error(id, code::STREAM_CLOSED);
            }
        }
        // Дополнение не идёт во входную точку: окно за него — сразу.
        s.unacked += (body.len() + pad) as u32;
        if end {
            s.req_done = true;
        }
        self.credit(id);
        Ok(())
    }

    fn header_block(&mut self, id: u32, flags: u8, block: &[u8]) -> Result<(), ConnError> {
        let end = flags & END_STREAM != 0;
        let mut fields: Vec<Field> = Vec::new();
        let fits = self
            .hpack
            .decode(block, self.limits.max_list, &mut fields)
            .map_err(|_| ConnError(code::COMPRESSION_ERROR, "HPACK"))?;
        if flags & SELF_DEPENDENT != 0 {
            self.last_id = self.last_id.max(id);
            self.counters.malformed += 1;
            return self.stream_error(id, code::PROTOCOL_ERROR);
        }
        if id <= self.last_id {
            // Трейлеры открытого потока. Блок закрытого потока (мы его
            // сбросили, клиент ещё не знал) разобран ради таблицы HPACK, но
            // разбор стоит работы: расходует бюджет служебных кадров, и
            // поток таких блоков кончается GOAWAY.
            // Поток, который закончил сам клиент, и номер меньше прежнего —
            // ошибка соединения (RFC 9113, 5.1 и 5.1.1): молча пропавшего
            // запроса клиент ждал бы до своего тайм-аута.
            let Some(s) = self.streams.get_mut(&id) else {
                if self.client_closed(id) {
                    return Err(ConnError(code::STREAM_CLOSED, "HEADERS on a closed stream"));
                }
                return self.spend_control();
            };
            if s.req_done {
                return self.stream_error(id, code::STREAM_CLOSED);
            }
            // Трейлеры — с теми же проверками полей, что и заголовки, без
            // псевдозаголовков и без полей длины, маршрута и соединения.
            if !end || !fits || request::check_trailers(&fields).is_err() {
                self.counters.malformed += 1;
                return self.stream_error(id, code::PROTOCOL_ERROR);
            }
            // Трейлеры запроса входной точке не передаются.
            match s.body {
                ReqBody::Length(n) if s.req_seen != n => {
                    self.counters.malformed += 1;
                    return self.stream_error(id, code::PROTOCOL_ERROR);
                }
                ReqBody::Chunked => s.to_up.extend_from_slice(b"0\r\n\r\n"),
                _ => {}
            }
            s.req_done = true;
            self.maybe_close(id);
            return Ok(());
        }
        self.last_id = id;
        if self.peer_goaway {
            // Новые потоки после GOAWAY не открываются, но блок разобран
            // ради таблицы HPACK: расходует бюджет служебных кадров, иначе
            // клиент жёг бы разбор бесплатно (аудит 2026-12-14, п. 1.7).
            self.forgive(id);
            return self.spend_control();
        }
        self.counters.streams += 1;
        if self.streams.len() >= self.limits.max_streams as usize {
            self.counters.refused += 1;
            self.reset(id, code::REFUSED_STREAM);
            return self.spend_reset();
        }
        let mut head = Vec::new();
        let info = if fits {
            request::to_http1(&fields, end, self.limits.keep_alive, &mut head)
        } else {
            Err(request::Malformed("header list too large"))
        };
        let ReqInfo {
            body,
            head: is_head,
        } = match info {
            Ok(i) => i,
            Err(_) if !fits => {
                // Слишком большой список — 431 на этом потоке. Ответ без
                // апстрима: расходует бюджет сбросов, иначе поток таких
                // блоков занимал бы разбор бесплатно (аудит 16.12, H2).
                self.spend_reset()?;
                // `:method` — среди первых полей, до предела списка.
                let is_head = fields.iter().any(|(n, v)| n == b":method" && v == b"HEAD");
                // Тело, если оно есть, не нужно, но клиент его ещё шлёт.
                if !end {
                    self.forgive(id);
                }
                self.open(id, ReqBody::None, true, is_head, Vec::new());
                let s = self.streams.get_mut(&id).expect("stream");
                let mut h1 = Vec::new();
                wsos_http1::write_error(431, "Request Header Fields Too Large", None, &mut h1);
                let mut p = Parsed::default();
                let _ = s.resp.feed(&h1, &mut p);
                self.emit(id, p);
                return Ok(());
            }
            Err(_) => {
                self.counters.malformed += 1;
                // Поток известен, но не открыт: только RST_STREAM.
                return self.stream_error(id, code::PROTOCOL_ERROR);
            }
        };
        self.open(id, body, end, is_head, head);
        self.opened.push(id);
        Ok(())
    }

    fn open(&mut self, id: u32, body: ReqBody, end: bool, head: bool, to_up: Vec<u8>) {
        self.streams.insert(
            id,
            Stream {
                body,
                req_done: end,
                req_seen: 0,
                to_up,
                recv_window: STREAM_WINDOW,
                unacked: 0,
                resp: Response::new(head),
                send_window: self.peer_window,
                to_client: Body::default(),
                resp_end: false,
                sent_end: false,
                stalled_since: None,
                extra: false,
            },
        );
    }
}
