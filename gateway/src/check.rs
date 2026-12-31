//! Модельная проверка автомата входной точки для фаззера и тестов
//! (`fuzz/`, `tests/model.rs`).
//!
//! Байты входа задают сценарий: поток клиента (запросы по грамматике —
//! методы, версии, `Content-Length`, chunked, CL+TE, `Expect`, WebSocket,
//! лишние и испорченные поля, порча байтов, строка PROXY), нарезку и
//! задержки, конец потока (FIN, молчание, сброс), поведение программы на
//! каждый запрос (ответ с длиной, chunked, до закрытия, `Connection: close`,
//! 103, 204, мусор, молчание, обрыв, задержка), свободные соединения,
//! которые программа уже закрыла, а также решения окружения: кэш, домены,
//! контур, лимиты, место WebSocket. Время — модельное: исполнитель
//! переводит часы к ближайшему сроку, когда автомату нечего делать.
//!
//! Что проверяется (нарушение — паника с описанием):
//! - автомат не паникует и не зависает (ждёт без срока и без события);
//! - программа получает только то, что разбирается строго (`parse_request`,
//!   конец chunked), и только запросы, которые клиент действительно
//!   прислал: метод и тело — как у эталона (тот же поток, разобранный
//!   последовательно), запрос с небезопасным методом — не дважды;
//! - клиент получает последовательность корректных ответов по порядку
//!   запросов: ответ программы на запрос k — тот, что программа отдала на
//!   него, байт в байт; `100 Continue` — только на `Expect`; после
//!   `Connection: close` и ответа-ошибки — ничего;
//! - в свободные соединения попадает только соединение, где ответ дочитан,
//!   программа его не закрывает и не ждёт тела (иначе следующий запрос
//!   получил бы чужой ответ);
//! - в кэш попадает только полностью полученное тело того же ответа;
//! - билеты контура, экземпляры, заполнения кэша, места WebSocket и места
//!   `limit_conn` возвращены к концу соединения;
//! - жёсткий срок (`gateway_deadline_ms` с запасом): программа, получившая
//!   запрос целиком, не держит обмен дольше срока — к сроку заголовок
//!   ответа дочитан или соединение с ней оборвано; `504` по сроку не
//!   отмечает экземпляр сбойным;
//! - живость: в сценарии без сбоев (быстрый клиент и программа, без кэша и
//!   доменов) каждый запрос клиента получает ответ программы, а соединение
//!   закрывается только по причине (запрос без keep-alive, ответ до
//!   закрытия, отказ разбора).

#[cfg(test)]
use crate::WAIT_MOST_MS;
use crate::{Deadline, Wait, write_all};
use crate::{
    Capture, Config, Conn, Decision, Env, Fill, Flight, Found, Instance, Metric, Outcome, Phase,
    Proxy, Read, Stop, Trace, Upstream, Write,
};
use alloc::collections::VecDeque;
use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use core::future::{Future, poll_fn};
use core::net::{IpAddr, Ipv6Addr};
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use wsos_http1::{Body, Chunked, Method, Request, Response, TraceContext};

const NEVER: u64 = u64::MAX;
const PORT: u16 = 3000;
const MAX_BODY: u64 = 4096;

/// Байты сценария; кончились — нули (обычный ход без сбоев).
struct Input {
    data: Vec<u8>,
    pos: usize,
}

impl Input {
    fn byte(&mut self) -> u8 {
        let b = self.data.get(self.pos).copied().unwrap_or(0);
        self.pos += 1;
        b
    }
    fn below(&mut self, n: u32) -> u32 {
        u32::from(self.byte()) % n
    }
}

/// Что открыто у окружения (должно быть возвращено к концу).
#[derive(Default, Debug)]
struct Open {
    flights: i32,
    instances: i32,
    fills: i32,
    slots: i32,
    holds: i32,
}

/// Как кончается поток клиента после последнего байта.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ClientEnd {
    Eof,
    Hang,
}

/// Соединение с программой: что она получила и что отдаёт.
struct UpState {
    id: usize,
    input: Vec<u8>,
    parsed: usize,
    out: VecDeque<(u64, Vec<u8>)>,
    /// Программа закроет соединение, когда отдаст `out`.
    close_after: bool,
    /// Об этом сказано в ответе (`Connection: close` или тело до закрытия):
    /// такое соединение в свободные класть нельзя.
    announced_close: bool,
    /// Программа замолчала навсегда.
    hang: bool,
    /// Свободное соединение, которое программа закрыла: запись не проходит
    /// (`write_fails`) или чтение сразу кончается.
    write_fails: bool,
    reads_zero: bool,
    reset: bool,
    taken: u64,
    /// Сколько из этого — до нынешнего запроса.
    before: u64,
    /// После `101`: дальше туннель, не HTTP.
    tunnel: bool,
    /// Программа прислала байты сверх ответа (сбой программы).
    extra: bool,
    /// Программа больше не читает соединение: запись в него ждёт вечно.
    stuck: bool,
    /// Программа получила запрос целиком в `.0` и должна заголовок ответа:
    /// осталось `.1` байт до его конца (`usize::MAX` — не пришлёт).
    awaiting: Option<(u64, usize)>,
}

/// Запрос, полностью полученный программой.
struct AppReq {
    conn: usize,
    method: Method,
    target: Vec<u8>,
    body: Vec<u8>,
}

/// Эталонный запрос из потока клиента.
struct RefReq {
    method: Method,
    target: Vec<u8>,
    body: Vec<u8>,
    keep_alive: bool,
    expect: bool,
    websocket: bool,
    /// HTTP/1.0: ответ chunked приходит без разметки, до закрытия.
    http10: bool,
    /// Тело пришло целиком (иначе это последний, недосланный запрос).
    complete: bool,
}

/// Ответ программы на запрос (по пути): тело как отдано и шло ли до закрытия.
struct AppResp {
    target: Vec<u8>,
    body: Vec<u8>,
    until_close: bool,
    chunked: bool,
}

struct World {
    input: RefCell<Input>,
    now: Cell<u64>,
    timers: RefCell<Vec<u64>>,
    /// Сценарий со сбоями или окружением, где живость не обязательна.
    faults: Cell<bool>,
    cfg: Config,
    // Клиент.
    stream: Vec<u8>,
    chunks: RefCell<VecDeque<(u64, Vec<u8>)>>,
    end: ClientEnd,
    reset_at: u64,
    /// Клиент терминатора отключился, а соединение терминатора живо.
    /// после стольких принятых запросов.
    leaves_after: u32,
    accepted: Cell<u32>,
    client_out: RefCell<Vec<u8>>,
    from_terminator: bool,
    #[cfg(test)]
    routed_client: Cell<Option<(IpAddr, bool)>>,
    #[cfg(test)]
    trusted_proxy: fn(IpAddr) -> bool,
    #[cfg(test)]
    client_banned: fn(IpAddr) -> bool,
    #[cfg(test)]
    blamed: RefCell<Vec<IpAddr>>,
    #[cfg(test)]
    healthy_override: Option<bool>,
    #[cfg(test)]
    admit_override: Option<u32>,
    #[cfg(test)]
    heap_low_override: Option<bool>,
    #[cfg(test)]
    test_response: RefCell<Option<Vec<u8>>>,
    #[cfg(test)]
    test_response_close: bool,
    /// Продолжение `test_response`: через сколько мкс после запроса и что.
    #[cfg(test)]
    test_rest: Vec<(u64, &'static [u8])>,
    /// Запись клиенту с этими байтами идёт столько мкс.
    #[cfg(test)]
    slow_write: Option<(&'static [u8], u64)>,
    /// Годится ли ответ для кэша, какой бы он ни был.
    #[cfg(test)]
    capture_override: Option<bool>,
    /// Когда отпущено право заполнить кэш.
    #[cfg(test)]
    released: RefCell<Vec<u64>>,
    /// Программа отвечает, получив столько байт, и больше не читает: закрыла
    /// соединение (`true`) или молчит.
    #[cfg(test)]
    early_answer: RefCell<Option<(usize, Vec<u8>, bool)>>,
    /// Что программа прислала в свободное соединение, прежде чем закрыть его.
    #[cfg(test)]
    idle_answer: Option<Vec<u8>>,
    /// Программа может не дочитать тело.
    skips_body: bool,
    /// Файл хранилища программы `/files/a.txt`.
    #[cfg(test)]
    stored_file: Option<Vec<u8>>,
    #[cfg(test)]
    websocket_fail_override: Option<u16>,
    #[cfg(test)]
    stream_fail_override: Option<u16>,
    #[cfg(test)]
    stream_alive_override: Option<bool>,
    #[cfg(test)]
    cache_mode_override: Option<u8>,
    /// Срок копии на случай ошибки вышел, пока программа отвечала.
    #[cfg(test)]
    spare_over: bool,
    #[cfg(test)]
    idle_fail_override: Option<u8>,
    #[cfg(test)]
    connect_stuck_override: bool,
    #[cfg(test)]
    yield_override: Option<bool>,
    #[cfg(test)]
    domain_mode: Option<u8>,
    #[cfg(test)]
    error_page: Option<&'static [u8]>,
    #[cfg(test)]
    connect_fail_override: Option<u8>,
    #[cfg(test)]
    acquire_fail_override: Option<u32>,
    #[cfg(test)]
    acquire_wait_us_override: Option<u64>,
    #[cfg(test)]
    cache_wait_us_override: Option<u64>,
    /// Записи в соединение с программой, байт.
    #[cfg(test)]
    up_writes: RefCell<Vec<usize>>,
    /// Память под тела запросов: занято и предел.
    #[cfg(test)]
    body_memory: Cell<(usize, usize)>,
    #[cfg(test)]
    metrics: RefCell<Vec<Metric>>,
    /// Что контур узнал о программе от каждого допуска.
    #[cfg(test)]
    outcomes: RefCell<Vec<Outcome>>,
    /// Допуски (`true` — тело ещё шло) и сколько тел пришло после них.
    uploads: RefCell<(Vec<bool>, u32)>,
    /// Что входная точка сказала об экземпляре: ответил ли он.
    suspects: RefCell<Vec<bool>>,
    // Окружение.
    domains: bool,
    cache: bool,
    pressure: bool,
    yields: bool,
    traced: bool,
    phases: RefCell<Vec<Phase>>,
    open: RefCell<Open>,
    // Программа.
    conns: RefCell<Vec<Rc<RefCell<UpState>>>>,
    idle: RefCell<Vec<(u16, SimUp)>>,
    app_reqs: RefCell<Vec<AppReq>>,
    app_resps: RefCell<Vec<AppResp>>,
    stored: RefCell<Vec<(Vec<u8>, Vec<u8>)>>,
    violation: RefCell<Option<String>>,
    /// Срок ответа программы, мс (`None` — без срока).
    deadline: Option<u64>,
    /// Срок общий, а не из манифеста: блок домена (5 с) его удлиняет.
    deadline_default: bool,
}

/// `proxy_read_timeout` блоков модели, мс.
const ROUTE_MS: u32 = 5_000;

impl World {
    /// Жёсткий срок заголовка, мкс от получения запроса программой.
    fn hard_us(&self) -> Option<u64> {
        let route = if self.domains && self.deadline_default { ROUTE_MS } else { 0 };
        self.deadline
            .map(|ms| (ms.max(route.into()) + self.cfg.deadline_grace_ms) * 1000)
    }
    /// Ожидание заголовка дольше жёсткого срока к моменту `at`.
    fn overdue(&self, at: u64) -> Option<usize> {
        let hard = self.hard_us()?;
        self.conns.borrow().iter().find_map(|c| {
            let c = c.borrow();
            match c.awaiting {
                Some((since, _)) if !c.reset && at > since + hard => Some(c.id),
                _ => None,
            }
        })
    }
    fn byte(&self) -> u8 {
        self.input.borrow_mut().byte()
    }
    fn below(&self, n: u32) -> u32 {
        self.input.borrow_mut().below(n)
    }
    fn fault(&self) {
        self.faults.set(true);
    }
    /// Нарушение посреди прогона: паника — в `verify`, чтобы `explain`
    /// успел показать сценарий.
    fn violate(&self, bad: bool, what: impl FnOnce() -> String) {
        if bad && self.violation.borrow().is_none() {
            *self.violation.borrow_mut() = Some(what());
        }
    }
    fn wait(&self, at: u64) {
        if at != NEVER {
            self.timers.borrow_mut().push(at);
        }
    }
}

// ---- Клиент ----------------------------------------------------------------

/// Запрос по грамматике в `out`.
fn gen_request(inp: &mut Input, i: usize, out: &mut Vec<u8>) {
    let start = out.len();
    let methods: [&[u8]; 9] = [
        b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"PATCH", b"OPTIONS", b"BREW", b"get",
    ];
    let m = match inp.below(16) {
        0..=6 => 0,
        7..=9 => 1,
        n => (n - 8) as usize,
    };
    let method = methods[m.min(methods.len() - 1)];
    out.extend_from_slice(method);
    out.extend_from_slice(format!(" /r{i}").as_bytes());
    if inp.below(4) == 1 {
        out.extend_from_slice(b"?q=1&x=%20");
    }
    out.extend_from_slice(if inp.below(10) == 1 {
        b" HTTP/1.0\r\n"
    } else {
        b" HTTP/1.1\r\n"
    });
    if inp.below(16) != 1 {
        out.extend_from_slice(b"Host: example.test\r\n");
    }
    let body_len = match inp.below(4) {
        0 => 0,
        1 => inp.below(64) as usize,
        2 => inp.below(256) as usize * 8,
        _ => inp.below(8) as usize * 1024,
    };
    let body: Vec<u8> = (0..body_len).map(|k| b'a' + ((k + i) % 26) as u8).collect();
    let framing = if method == b"POST" || method == b"PUT" || method == b"PATCH" {
        inp.below(12)
    } else {
        inp.below(40)
    };
    let mut tail = Vec::new();
    match framing {
        // Без тела.
        0..=2 => {}
        3..=6 => {
            out.extend_from_slice(format!("Content-Length: {body_len}\r\n").as_bytes());
            tail.extend_from_slice(&body);
        }
        7..=8 => {
            out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
            let mut rest = &body[..];
            while !rest.is_empty() {
                let n = (inp.below(40) as usize + 1).min(rest.len());
                if inp.below(8) == 1 {
                    tail.extend_from_slice(format!("{n:X};ext=1\r\n").as_bytes());
                } else {
                    tail.extend_from_slice(format!("{n:x}\r\n").as_bytes());
                }
                tail.extend_from_slice(&rest[..n]);
                tail.extend_from_slice(b"\r\n");
                rest = &rest[n..];
            }
            tail.extend_from_slice(if inp.below(6) == 1 {
                b"0\r\nX-Trailer: 1\r\n\r\n"
            } else {
                b"0\r\n\r\n"
            });
        }
        9 => {
            // Контрабанда: CL и TE вместе.
            out.extend_from_slice(
                format!("Content-Length: {body_len}\r\nTransfer-Encoding: chunked\r\n").as_bytes(),
            );
            tail.extend_from_slice(b"0\r\n\r\n");
        }
        10 => out.extend_from_slice(b"Content-Length: 3\r\nContent-Length: 4\r\n"),
        _ => match inp.below(4) {
            0 => out.extend_from_slice(b"Transfer-Encoding: gzip, chunked\r\n"),
            1 => out.extend_from_slice(b"Content-Length: -1\r\n"),
            2 => {
                out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
                tail.extend_from_slice(b"zz\r\nbad\r\n0\r\n\r\n");
            }
            _ => out.extend_from_slice(b"Content-Length: 99999999\r\n"),
        },
    }
    match inp.below(8) {
        1 => out.extend_from_slice(b"Connection: close\r\n"),
        2 => out.extend_from_slice(b"Connection: keep-alive\r\n"),
        _ => {}
    }
    if inp.below(10) == 1 {
        out.extend_from_slice(b"Expect: 100-continue\r\n");
    }
    if inp.below(10) == 1 {
        out.extend_from_slice(b"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n");
    }
    match inp.below(24) {
        1 => out.extend_from_slice(b"X-Test: v\r\n"),
        2 => out.extend_from_slice(b"X-Fold: a\r\n b\r\n"),
        3 => out.extend_from_slice(b"X-Bare: a\nX-Next: b\r\n"),
        4 => out.extend_from_slice(b"Bad Name: x\r\n"),
        5 => {
            out.extend_from_slice(b"X-Long: ");
            out.extend(core::iter::repeat_n(b'l', 9000));
            out.extend_from_slice(b"\r\n");
        }
        6 => out.extend_from_slice(b"X-Request-ID: client\r\nX-Forwarded-For: 6.6.6.6\r\n"),
        7 => out.extend_from_slice(b"Proxy-Connection: keep-alive\r\nTE: trailers\r\n"),
        _ => {}
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&tail);
    // Порча байта.
    if inp.below(16) == 1 {
        let len = out.len() - start;
        let at = start + inp.below(256) as usize * len / 256;
        let junk = [b'\r', b'\n', b' ', 0, b':', b'0', 0xff][inp.below(7) as usize];
        match inp.below(3) {
            0 => out[at] = junk,
            1 => {
                out.remove(at);
            }
            _ => out.insert(at, junk),
        }
    }
}

/// Соединения, принятые терминатором модели.
fn connected(addr: IpAddr, port: u16) -> bool {
    let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7);
    port == 4711 && (addr == IpAddr::from([203, 0, 113, 7]) || addr == IpAddr::from(v6))
}

/// Эталон: поток клиента, разобранный последовательно тем же строгим
/// разбором. Возвращает запросы и код отказа, если поток на нём кончился.
fn reference(stream: &[u8], from_terminator: bool, max_body: u64) -> (Vec<RefReq>, Option<u16>) {
    let mut pos = 0;
    if from_terminator {
        let parsed = if stream.starts_with(b"P") {
            wsos_http1::parse_proxy_v1(stream)
        } else {
            wsos_http1::parse_proxy_v2(stream).map(|r| r.map(|(n, h, _)| (n, h)))
        };
        // Без PROXY или с адресом, которого терминатор не принимал, до
        // программы не доходит ничего.
        match parsed {
            Ok(Some((n, wsos_http1::ProxyHeader::Tcp { addr, port }))) if connected(addr, port) => {
                pos = n
            }
            _ => return (Vec::new(), None),
        }
    }
    let mut reqs = Vec::new();
    loop {
        let rest = &stream[pos..];
        // Автомат видит поток порциями: заголовок без конца в первых
        // `MAX_HEAD` байтах — отказ ещё до того, как придёт остальное.
        let probe = &rest[..rest.len().min(wsos_http1::MAX_HEAD)];
        let n = match wsos_http1::head_len(probe).and_then(|_| wsos_http1::head_len(rest)) {
            Err(r) => return (reqs, Some(r.status())),
            Ok(None) => return (reqs, None),
            Ok(Some(n)) => n,
        };
        let req = match wsos_http1::parse_request(&rest[..n]) {
            Err(r) => return (reqs, Some(r.status())),
            Ok(r) => r,
        };
        let mut r = RefReq {
            method: req.method,
            target: req.target(&rest[..n]).to_vec(),
            body: Vec::new(),
            keep_alive: req.keep_alive,
            expect: req.expect_continue,
            websocket: req.websocket,
            http10: req.minor == 0,
            complete: false,
        };
        // Тело: длина, конец chunked; `None` — тело ещё не всё (запрос
        // последний); отказ — код.
        let body_len: Result<Option<usize>, u16> = match req.body {
            Body::None | Body::UntilClose => Ok(Some(0)),
            Body::Length(l) if l > max_body => Err(413),
            Body::Length(l) => Ok(usize::try_from(l).ok().filter(|&l| rest.len() - n >= l)),
            Body::Chunked => match Chunked::new().feed(&rest[n..]) {
                Err(_) => Err(400),
                Ok(None) if (rest.len() - n) as u64 > max_body => Err(413),
                Ok(None) => Ok(None),
                Ok(Some(e)) if e as u64 > max_body => Err(413),
                Ok(Some(e)) => Ok(Some(e)),
            },
        };
        match body_len {
            Err(code) => {
                reqs.push(r);
                return (reqs, Some(code));
            }
            Ok(None) => {
                reqs.push(r);
                return (reqs, None);
            }
            Ok(Some(l)) => {
                r.body = rest[n..n + l].to_vec();
                r.complete = true;
                reqs.push(r);
                pos += n + l;
            }
        }
    }
}

struct ClientRd<'w>(&'w World);
struct ClientWr<'w>(&'w World);

impl Read for ClientRd<'_> {
    fn read(&mut self, buf: &mut [u8]) -> impl Future<Output = Result<usize, ()>> {
        let w = self.0;
        poll_fn(move |_| {
            let now = w.now.get();
            if now >= w.reset_at {
                return Poll::Ready(Err(()));
            }
            let mut chunks = w.chunks.borrow_mut();
            match chunks.front_mut() {
                Some((at, data)) if *at <= now => {
                    let n = data.len().min(buf.len());
                    buf[..n].copy_from_slice(&data[..n]);
                    data.drain(..n);
                    if data.is_empty() {
                        chunks.pop_front();
                    }
                    Poll::Ready(Ok(n))
                }
                Some((at, _)) => {
                    w.wait(*at);
                    w.wait(w.reset_at);
                    Poll::Pending
                }
                None if w.end == ClientEnd::Eof => Poll::Ready(Ok(0)),
                None => {
                    w.wait(w.reset_at);
                    Poll::Pending
                }
            }
        })
    }
}

impl Write for ClientWr<'_> {
    async fn write(&mut self, data: &[u8]) -> Result<usize, ()> {
        let w = self.0;
        if w.now.get() >= w.reset_at {
            return Err(());
        }
        // Запись по частям — порой.
        let n = match w.below(8) {
            1 => (usize::from(w.byte()) + 1).min(data.len()),
            _ => data.len(),
        };
        #[cfg(test)]
        if let Some((bytes, takes)) = w.slow_write
            && data.windows(bytes.len()).any(|d| d == bytes)
        {
            let until = w.now.get() + takes;
            poll_fn(|_| {
                if w.now.get() >= until {
                    Poll::Ready(())
                } else {
                    w.wait(until);
                    Poll::Pending
                }
            })
            .await;
        }
        w.client_out.borrow_mut().extend_from_slice(&data[..n]);
        Ok(n)
    }
    async fn flush(&mut self) -> Result<(), ()> {
        if self.0.now.get() >= self.0.reset_at {
            Err(())
        } else {
            Ok(())
        }
    }
}

// ---- Программа --------------------------------------------------------------

struct SimUp {
    w: *const World,
    st: Rc<RefCell<UpState>>,
}

impl SimUp {
    fn world(&self) -> &World {
        // SAFETY: соединения живут только внутри `run`, пока жив `World`.
        unsafe { &*self.w }
    }
}

impl UpState {
    /// Программа разбирает полученное и отвечает на каждый целый запрос.
    fn receive(&mut self, w: &World) {
        while !self.tunnel {
            let rest = &self.input[self.parsed..];
            let n = match wsos_http1::head_len(rest) {
                Err(r) => panic!(
                    "program got a malformed request head ({r:?}): {:?}",
                    String::from_utf8_lossy(rest)
                ),
                Ok(None) => return,
                Ok(Some(n)) => n,
            };
            let req = wsos_http1::parse_request(&rest[..n]).unwrap_or_else(|r| {
                panic!(
                    "program got an unparsable request ({r:?}): {:?}",
                    String::from_utf8_lossy(&rest[..n])
                )
            });
            let body_len = match req.body {
                Body::None | Body::UntilClose => 0,
                Body::Length(l) => {
                    let l = usize::try_from(l).unwrap_or(usize::MAX);
                    if rest.len() - n < l {
                        return;
                    }
                    l
                }
                Body::Chunked => match Chunked::new().feed(&rest[n..]) {
                    Err(_) => panic!(
                        "program got a broken chunked body: {:?}",
                        String::from_utf8_lossy(&rest[n..])
                    ),
                    Ok(None) => return,
                    Ok(Some(e)) => e,
                },
            };
            let target = req.target(&rest[..n]).to_vec();
            let body = rest[n..n + body_len].to_vec();
            self.parsed += n + body_len;
            w.app_reqs.borrow_mut().push(AppReq {
                conn: self.id,
                method: req.method,
                target: target.clone(),
                body,
            });
            self.respond(w, &req, target);
        }
    }

    fn respond(&mut self, w: &World, req: &Request, target: Vec<u8>) {
        #[cfg(test)]
        if let Some(raw) = w.test_response.borrow().clone() {
            if !raw.is_empty() {
                self.out.push_back((w.now.get(), raw));
            }
            for (after, part) in &w.test_rest {
                self.out.push_back((w.now.get() + after, part.to_vec()));
            }
            self.close_after = w.test_response_close;
            self.awaiting = None;
            w.app_resps.borrow_mut().push(AppResp {
                target,
                body: Vec::new(),
                until_close: false,
                chunked: false,
            });
            return;
        }
        let x_app = {
            let mut h = b"X-App: ".to_vec();
            h.extend_from_slice(&target);
            h.extend_from_slice(b"\r\n");
            h
        };
        let len = match w.below(4) {
            0 => w.below(40) as usize,
            1 => w.below(256) as usize * 32,
            2 => 0,
            _ => w.below(4096) as usize,
        };
        let content: Vec<u8> = (0..len).map(|k| b'A' + (k % 26) as u8).collect();
        let head_req = req.method == Method::Head;
        let mut resp = Vec::new();
        let mut body = Vec::new();
        let mut until_close = false;
        let kind = w.below(24);
        if req.websocket && kind < 16 {
            resp.extend_from_slice(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n");
            resp.extend_from_slice(&x_app);
            resp.extend_from_slice(b"\r\nhello from program");
            self.tunnel = true;
        } else {
            match kind {
                // Ответ с длиной (обычно), с `Connection: close`, после 103.
                0..=9 | 12 | 13 => {
                    if kind == 13 {
                        resp.extend_from_slice(
                            b"HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n",
                        );
                        resp.extend_from_slice(&x_app);
                        resp.extend_from_slice(b"\r\n");
                    }
                    resp.extend_from_slice(format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nCache-Control: max-age=60\r\n").as_bytes());
                    if kind == 12 {
                        resp.extend_from_slice(b"Connection: close\r\n");
                        self.close_after = true;
                        self.announced_close = true;
                    }
                    resp.extend_from_slice(&x_app);
                    resp.extend_from_slice(b"\r\n");
                    if !head_req {
                        body.extend_from_slice(&content);
                    }
                }
                10 => {
                    resp.extend_from_slice(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n");
                    // Иногда — поток событий: место долгих ответов, его
                    // вытеснение (аудит 2026-12-16, H3).
                    if w.below(2) == 0 {
                        resp.extend_from_slice(b"Content-Type: text/event-stream\r\n");
                    }
                    resp.extend_from_slice(&x_app);
                    resp.extend_from_slice(b"\r\n");
                    if !head_req {
                        for part in content.chunks(100) {
                            body.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
                            body.extend_from_slice(part);
                            body.extend_from_slice(b"\r\n");
                        }
                        body.extend_from_slice(b"0\r\n\r\n");
                    }
                }
                11 => {
                    resp.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
                    resp.extend_from_slice(&x_app);
                    resp.extend_from_slice(b"\r\n");
                    if head_req {
                        // На HEAD ответ без длины закончен: программа закрывает
                        // соединение молча, как свободное по тайм-ауту.
                        w.fault();
                    } else {
                        body.extend_from_slice(&content);
                        until_close = true;
                        self.announced_close = true;
                    }
                    self.close_after = true;
                }
                14 | 15 => {
                    resp.extend_from_slice(if kind == 14 {
                        b"HTTP/1.1 204 No Content\r\n"
                    } else {
                        b"HTTP/1.1 304 Not Modified\r\n"
                    });
                    resp.extend_from_slice(&x_app);
                    resp.extend_from_slice(b"\r\n");
                }
                // Сбои программы.
                16 => {
                    w.fault();
                    resp.extend_from_slice(b"HTTP/1.1 2x0 Nope\r\nContent-Length: 1\r\n\r\nx");
                }
                17 => {
                    w.fault();
                    self.hang = true;
                }
                18 => {
                    w.fault();
                    self.close_after = true;
                }
                19 => {
                    w.fault();
                    resp.extend_from_slice(
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n", len + 10).as_bytes(),
                    );
                    resp.extend_from_slice(&x_app);
                    resp.extend_from_slice(b"\r\n");
                    body.extend_from_slice(&content);
                    self.close_after = true;
                }
                22 => {
                    // Байты сверх объявленной длины.
                    w.fault();
                    resp.extend_from_slice(
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n").as_bytes(),
                    );
                    resp.extend_from_slice(&x_app);
                    resp.extend_from_slice(b"\r\n");
                    body.extend_from_slice(&content);
                    if !head_req {
                        self.extra = true;
                    }
                }
                20 => {
                    w.fault();
                    resp.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n");
                    body.extend_from_slice(b"0\r\n\r\n");
                }
                _ => {
                    // Медленный ответ: может не успеть к сроку.
                    w.fault();
                    resp.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n");
                    resp.extend_from_slice(&x_app);
                    resp.extend_from_slice(b"\r\n");
                    body.extend_from_slice(b"ok");
                }
            }
        }
        // Программа честная: на HEAD тела нет (иначе его байты прочёл бы
        // следующий запрос на том же соединении — у любого прокси).
        if head_req && !self.tunnel {
            body.clear();
        }
        let slow = kind == 21 || kind == 23;
        w.app_resps.borrow_mut().push(AppResp {
            target,
            body: body.clone(),
            until_close,
            chunked: kind == 10 && !self.tunnel && !head_req,
        });
        resp.extend_from_slice(&body);
        if kind == 22 && !head_req {
            resp.extend_from_slice(b"EXTRA");
        }
        // Нарезка и задержки ответа.
        let mut at = w.now.get();
        let mut rest = &resp[..];
        while !rest.is_empty() {
            let n = match w.below(4) {
                0 => rest.len(),
                1 => (w.below(16) as usize + 1).min(rest.len()),
                _ => (w.below(512) as usize + 1).min(rest.len()),
            };
            at += if slow {
                u64::from(w.below(80)) * 1_000_000
            } else {
                u64::from(w.below(4)) * 1000
            };
            self.out.push_back((at, rest[..n].to_vec()));
            rest = &rest[n..];
        }
        // Конец заголовка окончательного ответа (после 1xx, кроме 101).
        let mut pos = 0;
        let head_end = loop {
            match wsos_http1::head_len(&resp[pos..]) {
                Ok(Some(n)) => {
                    let code = resp.get(pos + 9..pos + 12).unwrap_or(b"000");
                    if code[0] == b'1' && code != b"101" {
                        pos += n;
                        continue;
                    }
                    break pos + n;
                }
                _ => {
                    break if self.hang || resp.is_empty() {
                        usize::MAX
                    } else {
                        resp.len()
                    };
                }
            }
        };
        let queued: usize = self.out.iter().map(|(_, d)| d.len()).sum::<usize>() - resp.len();
        self.awaiting = Some((w.now.get(), head_end.saturating_add(queued)));
    }
}

impl Upstream for SimUp {
    fn read(&self, buf: &mut [u8]) -> impl Future<Output = Result<usize, ()>> {
        let w = self.world();
        let st = self.st.clone();
        poll_fn(move |_| {
            let mut s = st.borrow_mut();
            if s.reset {
                return Poll::Ready(Err(()));
            }
            if s.reads_zero {
                return Poll::Ready(Ok(0));
            }
            let now = w.now.get();
            let closing = s.close_after && !s.hang;
            match s.out.front_mut() {
                Some((at, data)) if *at <= now => {
                    let n = data.len().min(buf.len());
                    buf[..n].copy_from_slice(&data[..n]);
                    data.drain(..n);
                    if data.is_empty() {
                        s.out.pop_front();
                    }
                    if let Some((since, left)) = s.awaiting {
                        s.awaiting = (left > n).then(|| (since, left - n));
                    }
                    Poll::Ready(Ok(n))
                }
                Some((at, _)) => {
                    w.wait(*at);
                    Poll::Pending
                }
                None if closing => Poll::Ready(Ok(0)),
                None => Poll::Pending,
            }
        })
    }

    async fn write(&self, data: &[u8]) -> Result<usize, ()> {
        let w = self.world();
        if self.st.borrow().stuck {
            // Канал полон: место не появится.
            core::future::pending::<()>().await;
        }
        let mut s = self.st.borrow_mut();
        if s.reset || s.write_fails || (s.close_after && s.out.is_empty() && !s.hang) {
            return Err(());
        }
        let n = match w.below(8) {
            1 => (usize::from(w.byte()) + 1).min(data.len()),
            _ => data.len(),
        };
        s.input.extend_from_slice(&data[..n]);
        s.taken += n as u64;
        #[cfg(test)]
        w.up_writes.borrow_mut().push(n);
        #[cfg(test)]
        if w.early_answer.borrow().as_ref().is_some_and(|e| s.input.len() >= e.0) {
            let (_, answer, closes) = w.early_answer.take().unwrap();
            if !answer.is_empty() {
                s.out.push_back((w.now.get(), answer));
            }
            s.close_after = closes;
            s.write_fails = closes;
            s.stuck = !closes;
            return Ok(n);
        }
        if !s.reads_zero {
            s.receive(w);
        }
        Ok(n)
    }

    fn untouched(&self) -> bool {
        let s = self.st.borrow();
        s.taken == s.before
    }

    fn generation(&self) -> u32 {
        0
    }

    fn reset(&self) {
        self.st.borrow_mut().reset = true;
    }
}

// ---- Окружение --------------------------------------------------------------

struct Sim<'w>(&'w World);

struct SimTrace<'w>(&'w World, TraceContext);

impl Trace for SimTrace<'_> {
    fn context(&self) -> Option<&TraceContext> {
        self.0.traced.then_some(&self.1)
    }
    fn mark(&self, phase: Phase) {
        self.0.phases.borrow_mut().push(phase);
    }
    fn finish(self, _status: Option<u16>, _completed: bool) {}
}

struct SimFlight<'w>(&'w World, Outcome);

impl Flight for SimFlight<'_> {
    fn set_outcome(&mut self, outcome: Outcome) {
        self.1 = outcome;
    }

    fn received(&mut self) {
        self.0.uploads.borrow_mut().1 += 1;
    }
}

impl Drop for SimFlight<'_> {
    fn drop(&mut self) {
        #[cfg(test)]
        self.0.outcomes.borrow_mut().push(self.1);
        self.0.open.borrow_mut().flights -= 1;
    }
}

struct SimInstance<'w>(&'w World, u16);

impl Instance for SimInstance<'_> {
    fn port(&self) -> u16 {
        self.1
    }
}

impl Drop for SimInstance<'_> {
    fn drop(&mut self) {
        self.0.open.borrow_mut().instances -= 1;
    }
}

struct SimFill<'w> {
    w: &'w World,
    target: Vec<u8>,
}

struct SimCapture {
    target: Vec<u8>,
    data: Vec<u8>,
    want: u64,
}

impl Capture for SimCapture {
    fn push(&mut self, data: &[u8]) {
        self.data.extend_from_slice(data);
    }
}

impl Fill for SimFill<'_> {
    type Capture = SimCapture;
    fn capture(
        &mut self,
        response: &Response,
        _head: &[u8],
        _traced: bool,
        _generation: u32,
    ) -> Option<SimCapture> {
        #[cfg(test)]
        if let Some(taken) = self.w.capture_override {
            return taken.then(|| SimCapture {
                target: self.target.clone(),
                data: Vec::new(),
                want: match response.body {
                    Body::Length(n) => n,
                    _ => 8,
                },
            });
        }
        match response.body {
            Body::Length(n) if self.w.below(4) != 1 => Some(SimCapture {
                target: self.target.clone(),
                data: Vec::new(),
                want: n,
            }),
            _ => None,
        }
    }
    fn store(self, capture: SimCapture) {
        assert_eq!(
            capture.target, self.target,
            "cache: capture of another request stored"
        );
        if capture.data.len() as u64 == capture.want {
            self.w
                .stored
                .borrow_mut()
                .push((capture.target, capture.data));
        }
    }
}

impl Drop for SimFill<'_> {
    fn drop(&mut self) {
        #[cfg(test)]
        self.w.released.borrow_mut().push(self.w.now.get());
        self.w.open.borrow_mut().fills -= 1;
    }
}

struct SimSlot<'w>(&'w World);

impl Drop for SimSlot<'_> {
    fn drop(&mut self) {
        self.0.open.borrow_mut().slots -= 1;
    }
}

struct SimHold<'w>(&'w World);

impl Drop for SimHold<'_> {
    fn drop(&mut self) {
        self.0.open.borrow_mut().holds -= 1;
    }
}

impl<'w> Env for Sim<'w> {
    type Up = SimUp;
    type Trace = SimTrace<'w>;
    type Client = ();
    type Flight = SimFlight<'w>;
    type Instance = SimInstance<'w>;
    type Fill = SimFill<'w>;
    type Hit = Vec<Vec<u8>>;
    type Slot = SimSlot<'w>;
    type Hold = SimHold<'w>;
    type File = Vec<u8>;

    fn drains(&self, _target: u16) -> bool {
        !self.0.skips_body
    }

    #[cfg(test)]
    fn body_memory(&self, bytes: usize, take: bool) -> bool {
        let (held, most) = self.0.body_memory.get();
        let now = if take { held + bytes } else { held - bytes };
        if now <= most || !take {
            self.0.body_memory.set((now, most));
        }
        now <= most || !take
    }

    // Порой: и без переноса ответ должен выйти тем же.
    fn relays(&self) -> bool {
        !self.0.now.get().is_multiple_of(3)
    }

    fn arrived(&self, up: &SimUp) -> impl Future<Output = ()> {
        let (w, st) = (up.world(), up.st.clone());
        poll_fn(move |_| {
            let s = st.borrow();
            let closing = s.close_after && !s.hang;
            match s.out.front() {
                _ if s.reset || s.reads_zero => Poll::Ready(()),
                Some((at, _)) if *at > w.now.get() => {
                    w.wait(*at);
                    Poll::Pending
                }
                None if !closing => Poll::Pending,
                _ => Poll::Ready(()),
            }
        })
    }

    async fn relay(&self, up: &SimUp, max: u64) -> Result<Option<usize>, ()> {
        let mut buf = [0; 100];
        let max = buf.len().min(max as usize);
        let n = up.read(&mut buf[..max]).await?;
        write_all(&mut ClientWr(self.0), &buf[..n]).await.map_err(|_| ())?;
        Ok(Some(n))
    }

    #[cfg(test)]
    fn stores(&self, _target: u16) -> bool {
        self.0.stored_file.is_some()
    }

    #[cfg(test)]
    fn stored(
        &self,
        _up: &SimUp,
        path: &str,
    ) -> Result<Option<crate::accel::Found<Vec<u8>>>, Stop> {
        let file = self.0.stored_file.clone().filter(|_| path == "/files/a.txt");
        Ok(file.map(|file| crate::accel::Found {
            len: file.len() as u64,
            etag: "\"s\"".into(),
            file,
        }))
    }

    async fn send_file<W: Write>(
        &self,
        wr: &mut W,
        head: &[u8],
        file: &Vec<u8>,
        range: core::ops::Range<u64>,
    ) -> Result<(), Stop> {
        #[cfg(test)]
        if self.0.stored_file.is_some() {
            // Файл держит ответ, а не программа: её соединение уже свободно.
            assert!(!self.0.idle.borrow().is_empty() || self.0.open.borrow().flights == 0);
        }
        write_all(wr, head).await?;
        write_all(wr, &file[range.start as usize..range.end as usize]).await
    }

    fn config(&self) -> &Config {
        &self.0.cfg
    }

    fn now_us(&self) -> u64 {
        self.0.now.get()
    }

    fn sleep_until(&self, deadline_us: u64) -> impl Future<Output = ()> {
        let w = self.0;
        poll_fn(move |_| {
            if w.now.get() >= deadline_us {
                Poll::Ready(())
            } else {
                w.wait(deadline_us);
                Poll::Pending
            }
        })
    }

    fn count(&self, metric: Metric) {
        let w = self.0;
        #[cfg(test)]
        w.metrics.borrow_mut().push(metric);
        if metric == Metric::Requests {
            w.violate(!self.client_alive(()), || {
                String::from("request accepted after its TLS client has left")
            });
            w.accepted.set(w.accepted.get() + 1);
        }
    }

    fn peer_gone(&self) -> impl Future<Output = ()> {
        let w = self.0;
        poll_fn(move |_| {
            if w.now.get() >= w.reset_at {
                Poll::Ready(())
            } else {
                w.wait(w.reset_at);
                Poll::Pending
            }
        })
    }

    fn peer_gone_now(&self) -> bool {
        self.0.now.get() >= self.0.reset_at
    }

    /// Место долгого ответа иногда вытесняется посреди ответа (аудит
    /// 2026-12-16, H3): ответ должен закрыться, не дожидаясь программы.
    fn stream_evicted(&self, _slot: &SimSlot<'w>) -> impl Future<Output = ()> {
        let w = self.0;
        let at = if w.below(4) == 0 {
            w.fault();
            w.now.get() + u64::from(w.below(1_000))
        } else {
            u64::MAX
        };
        poll_fn(move |_| {
            if w.now.get() >= at {
                Poll::Ready(())
            } else {
                if at != u64::MAX {
                    w.wait(at);
                }
                Poll::Pending
            }
        })
    }

    fn should_yield(&self) -> bool {
        #[cfg(test)]
        if let Some(yielded) = self.0.yield_override {
            return yielded;
        }
        self.0.yields && self.0.below(4) == 1
    }

    fn under_pressure(&self) -> bool {
        self.0.pressure
    }

    fn client_connected(&self, addr: IpAddr, port: u16) -> Option<()> {
        (connected(addr, port) && self.client_alive(())).then_some(())
    }

    fn client_alive(&self, (): ()) -> bool {
        self.0.accepted.get() < self.0.leaves_after
    }

    fn set_client(&self, _addr: IpAddr) {}

    fn signal_bad_request(&self, _client: IpAddr) {
        #[cfg(test)]
        self.0.blamed.borrow_mut().push(_client);
    }

    #[cfg(test)]
    fn trusted_proxy(&self, addr: IpAddr) -> bool {
        (self.0.trusted_proxy)(addr)
    }

    #[cfg(test)]
    fn client_banned(&self, addr: IpAddr) -> bool {
        (self.0.client_banned)(addr)
    }

    fn admit_addr(&self, _client: IpAddr) -> Result<(), u32> {
        #[cfg(test)]
        if let Some(secs) = self.0.admit_override {
            self.0.fault();
            return Err(secs);
        }
        if self.0.below(64) == 1 {
            self.0.fault();
            return Err(3);
        }
        Ok(())
    }

    fn heap_low(&self) -> bool {
        #[cfg(test)]
        if let Some(low) = self.0.heap_low_override {
            if low {
                self.0.fault();
            }
            return low;
        }
        let low = self.0.below(64) == 1;
        if low {
            self.0.fault();
        }
        low
    }

    fn healthy(&self) -> bool {
        #[cfg(test)]
        if let Some(ok) = self.0.healthy_override {
            return ok;
        }
        self.0.below(4) != 1
    }

    fn deadline(&self) -> Deadline {
        match self.0.deadline {
            None => Deadline::Off,
            Some(ms) if self.0.deadline_default => Deadline::Default(ms),
            Some(ms) => Deadline::Set(ms),
        }
    }

    fn unix_ms(&self) -> u64 {
        1_800_000_000_000 + self.0.now.get() / 1000
    }

    fn trace(&self, _method: Method, _h2: bool) -> Option<SimTrace<'w>> {
        Some(SimTrace(
            self.0,
            TraceContext::new([7; 16], [9; 8], true),
        ))
    }

    fn record(&self, _duration_us: u64, _ok: bool) {}

    fn domains(&self) -> bool {
        self.0.domains
    }

    #[cfg(test)]
    async fn error_page(&self, _code: u16) -> Option<Vec<u8>> {
        self.0.error_page.map(<[u8]>::to_vec)
    }

    async fn decide(
        &self,
        request: &Request,
        _head: &[u8],
        scheme: crate::Scheme<'_>,
        client: IpAddr,
    ) -> Decision<SimHold<'w>, Vec<u8>> {
        let https = scheme != crate::Scheme::Http;
        let w = self.0;
        #[cfg(test)]
        w.routed_client.set(Some((client, https)));
        #[cfg(not(test))]
        let _ = (client, https);
        #[cfg(test)]
        if let Some(mode) = w.domain_mode {
            return match mode {
                0 => Decision::Close,
                1 | 2 => Decision::Respond(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
                    mode == 2,
                ),
                3 | 4 => {
                    w.open.borrow_mut().holds += 1;
                    Decision::File(crate::FileReply {
                        head: b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n".to_vec(),
                        body: (mode != 4).then(|| (b"file\n".to_vec(), 0..5)),
                        keep: true,
                        hold: Some(SimHold(w)),
                    })
                }
                5 => Decision::Proxy(Proxy {
                    port: PORT,
                    cache: false,
                    timeout_ms: Some(ROUTE_MS),
                    max_body: Some(2),
                    headers: b"X-Domain: d\r\n".to_vec(),
                    defaults: b"X-Default: 1\r\n".to_vec(),
                    neighbours: Default::default(),
                    sessions: Default::default(),
                    identity: Default::default(),
                    stale_on_error: 0,
                    request_buffer: w.below(3) as usize * 40_000,
                    hold: None,
                }),
                7 => Decision::Respond(
                    b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n".to_vec(),
                    false,
                ),
                6 => Decision::Proxy(Proxy {
                    port: PORT,
                    cache: false,
                    timeout_ms: None,
                    max_body: None,
                    headers: b"X-Domain: d\r\n".to_vec(),
                    defaults: b"X-Default: 1\r\n".to_vec(),
                    neighbours: Default::default(),
                    sessions: Default::default(),
                    identity: Default::default(),
                    stale_on_error: 0,
                    request_buffer: w.below(3) as usize * 40_000,
                    hold: None,
                }),
                _ => Decision::Close,
            };
        }
        match w.below(9) {
            0..=4 => {
                let hold = (w.below(2) == 1).then(|| {
                    w.open.borrow_mut().holds += 1;
                    SimHold(w)
                });
                Decision::Proxy(Proxy {
                    port: PORT + w.below(2) as u16 * 100,
                    cache: w.below(2) == 1,
                    timeout_ms: (w.below(2) == 1).then_some(ROUTE_MS),
                    max_body: [None, Some(MAX_BODY), Some(100)][w.below(3) as usize],
                    headers: if w.below(2) == 1 {
                        b"X-Domain: d\r\n".to_vec()
                    } else {
                        Vec::new()
                    },
                    defaults: b"X-Default: 1\r\nX-Domain: other\r\n".to_vec(),
                    neighbours: Default::default(),
                    sessions: Default::default(),
                    identity: Default::default(),
                    stale_on_error: 0,
                    request_buffer: w.below(3) as usize * 40_000,
                    hold,
                })
            }
            5 | 6 => {
                // Ответ без программы; keep — только у запроса без тела.
                let keep = request.body == Body::None && request.keep_alive && w.below(2) == 1;
                let mut out =
                    b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n"
                        .to_vec();
                out.extend_from_slice(if keep {
                    b"Connection: keep-alive\r\n\r\n"
                } else {
                    b"Connection: close\r\n\r\n"
                });
                if request.method != Method::Head {
                    out.extend_from_slice(b"nope\n");
                }
                Decision::Respond(out, keep)
            }
            7 => {
                // Файл выпуска: место `limit_conn` держится до конца ответа.
                w.open.borrow_mut().holds += 1;
                let body = request.method != Method::Head;
                Decision::File(crate::FileReply {
                    head: b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nETag: \"f\"\r\n\r\n".to_vec(),
                    body: body.then(|| (b"file\n".to_vec(), 0..5)),
                    keep: request.body == Body::None && request.keep_alive,
                    hold: Some(SimHold(w)),
                })
            }
            _ => Decision::Close,
        }
    }

    async fn cache_lookup(
        &self,
        request: &Request,
        head: &[u8],
        _up: &wsos_http1::Upstream<'_>,
        _target: u16,
        _h2: bool,
        wait: Wait,
        _stale_on_error: u32,
    ) -> Option<Found<Vec<Vec<u8>>, SimFill<'w>>> {
        let w = self.0;
        let deadline_us = w.now.get() + wait.header_ms * 1000;
        // Как у ядра (`respcache::key`): только GET и HEAD без тела.
        if !w.cache
            || !matches!(request.method, Method::Get | Method::Head)
            || request.body != Body::None
        {
            return None;
        }
        let hit = || vec![b"hi".to_vec(), b"t\n".to_vec()];
        if request.method == Method::Head {
            return (w.below(2) == 0).then(|| Found::Hit(hit()));
        }
        #[cfg(test)]
        if let Some(wait) = w.cache_wait_us_override {
            let until = w.now.get() + wait;
            poll_fn(|_| {
                if w.now.get() >= until {
                    Poll::Ready(())
                } else {
                    w.wait(until);
                    Poll::Pending
                }
            })
            .await;
        }
        #[cfg(test)]
        if let Some(mode) = w.cache_mode_override {
            return match mode {
                0 => Some(Found::Hit(hit())),
                1 => Some(Found::Fetch {
                    fill: None,
                    fallback: None,
                }),
                3 => Some(Found::Fetch {
                    fill: None,
                    fallback: Some(hit()),
                }),
                _ => {
                    w.open.borrow_mut().fills += 1;
                    Some(Found::Fetch {
                        fill: Some(SimFill {
                            w,
                            target: request.target(head).to_vec(),
                        }),
                        fallback: None,
                    })
                }
            };
        }
        // Ждёт чужой промах по тому же адресу.
        if w.below(4) == 1 {
            let until = (w.now.get() + u64::from(w.below(100)) * 1_000_000).min(deadline_us);
            poll_fn(|_| {
                if w.now.get() >= until {
                    Poll::Ready(())
                } else {
                    w.wait(until);
                    Poll::Pending
                }
            })
            .await;
        }
        Some(match w.below(4) {
            0 => Found::Hit(hit()),
            1 => Found::Fetch {
                fill: None,
                fallback: (w.below(2) == 0).then(hit),
            },
            _ => {
                w.open.borrow_mut().fills += 1;
                Found::Fetch {
                    fill: Some(SimFill {
                        w,
                        target: request.target(head).to_vec(),
                    }),
                    fallback: (w.below(4) == 0).then(hit),
                }
            }
        })
    }

    fn hit_head(&self, _hit: &Vec<Vec<u8>>, keep: bool) -> Vec<u8> {
        let mut h = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nAge: 1\r\nX-Cache: hit\r\n".to_vec();
        h.extend_from_slice(if keep {
            b"Connection: keep-alive\r\n\r\n"
        } else {
            b"Connection: close\r\n\r\n"
        });
        h
    }

    fn hit_body<'a>(&self, hit: &'a Vec<Vec<u8>>) -> impl Iterator<Item = &'a [u8]> {
        hit.iter().map(|v| &v[..])
    }

    fn hit_renew(&self, _hit: &mut Vec<Vec<u8>>) -> bool {
        #[cfg(test)]
        let over = self.0.spare_over;
        #[cfg(not(test))]
        let over = false;
        !over
    }

    fn websocket(&self, _client: IpAddr) -> Result<SimSlot<'w>, u16> {
        #[cfg(test)]
        if let Some(code) = self.0.websocket_fail_override {
            self.0.fault();
            return Err(code);
        }
        match self.0.below(16) {
            1 => {
                self.0.fault();
                Err(429)
            }
            2 => {
                self.0.fault();
                Err(503)
            }
            _ => {
                self.0.open.borrow_mut().slots += 1;
                Ok(SimSlot(self.0))
            }
        }
    }

    fn stream(&self, _up: &SimUp, client: IpAddr) -> Result<SimSlot<'w>, u16> {
        #[cfg(test)]
        if let Some(code) = self.0.stream_fail_override {
            self.0.fault();
            return Err(code);
        }
        self.websocket(client)
    }

    fn stream_alive(&self, _slot: &SimSlot<'w>) -> bool {
        #[cfg(test)]
        if let Some(alive) = self.0.stream_alive_override {
            return alive;
        }
        true
    }

    async fn acquire(
        &self,
        _target: u16,
        _client: IpAddr,
        upload: bool,
    ) -> Result<SimFlight<'w>, Stop> {
        let w = self.0;
        w.uploads.borrow_mut().0.push(upload);
        #[cfg(test)]
        if let Some(secs) = w.acquire_fail_override {
            w.fault();
            return Err(Stop::Error(503, "Service Unavailable", Some(secs)));
        }
        #[cfg(test)]
        if let Some(wait) = w.acquire_wait_us_override {
            let until = w.now.get() + wait;
            poll_fn(|_| {
                if w.now.get() >= until {
                    Poll::Ready(())
                } else {
                    w.wait(until);
                    Poll::Pending
                }
            })
            .await;
        }
        match w.below(16) {
            1 => {
                w.fault();
                return Err(Stop::Error(503, "Service Unavailable", Some(1)));
            }
            2 | 3 => {
                // Очередь контура.
                let until = w.now.get() + u64::from(w.below(30)) * 100_000;
                poll_fn(|_| {
                    if w.now.get() >= until {
                        Poll::Ready(())
                    } else {
                        w.wait(until);
                        Poll::Pending
                    }
                })
                .await;
            }
            _ => {}
        }
        w.open.borrow_mut().flights += 1;
        Ok(SimFlight(w, Outcome::Ignore))
    }

    async fn instance(&self, target: u16) -> SimInstance<'w> {
        self.0.open.borrow_mut().instances += 1;
        SimInstance(self.0, target + self.0.below(2) as u16)
    }

    fn idle_take(&self, port: u16) -> Option<SimUp> {
        let w = self.0;
        // Как `idle_alive` у ядра: соединение, где программа прислала
        // что-то сверх ответа, закрывается, а не отдаётся.
        let up = loop {
            let mut idle = w.idle.borrow_mut();
            let i = idle.iter().rposition(|e| e.0 == port)?;
            let (_, up) = idle.remove(i);
            let now = w.now.get();
            let quiet = {
                let mut s = up.st.borrow_mut();
                s.before = s.taken;
                !s.out.front().is_some_and(|(at, _)| *at <= now)
            };
            if quiet {
                break up;
            }
        };
        // Программа могла закрыть свободное соединение по своему тайм-ауту.
        let fail = {
            #[cfg(test)]
            {
                self.0
                    .idle_fail_override
                    .unwrap_or_else(|| w.below(8) as u8)
            }
            #[cfg(not(test))]
            {
                w.below(8) as u8
            }
        };
        match fail {
            1 => {
                w.fault();
                up.st.borrow_mut().write_fails = true;
                #[cfg(test)]
                if let Some(answer) = &w.idle_answer {
                    let mut st = up.st.borrow_mut();
                    st.out.push_back((w.now.get(), answer.clone()));
                    st.close_after = true;
                }
            }
            2 => {
                w.fault();
                up.st.borrow_mut().reads_zero = true;
            }
            _ => {}
        }
        Some(up)
    }

    fn idle_put(&self, port: u16, up: SimUp, _: bool) {
        {
            let s = up.st.borrow();
            // Лишние байты, которые автомат уже прочёл, — сбитый счёт ответов;
            // ещё не прочитанные он видеть не мог.
            let ok = s.out.is_empty() != s.extra
                && !s.announced_close
                && !s.hang
                && !s.tunnel
                && !s.reset
                && s.parsed == s.input.len();
            self.0.violate(!ok, || format!(
                "connection {} put to idle while the program is not idle: unread {} chunks, announced close {}, hang {}, tunnel {}, reset {}, unparsed {} bytes",
                s.id,
                s.out.len(),
                s.announced_close,
                s.hang,
                s.tunnel,
                s.reset,
                s.input.len() - s.parsed
            ));
        }
        self.0.idle.borrow_mut().push((port, up));
    }

    async fn connect(&self, _port: u16) -> Result<SimUp, Stop> {
        let w = self.0;
        #[cfg(test)]
        if let Some(kind) = w.connect_fail_override {
            w.fault();
            return Err(match kind {
                1 => Stop::Error(502, "Bad Gateway", None),
                _ => Stop::Error(503, "Service Unavailable", Some(1)),
            });
        }
        #[cfg(test)]
        let forced_stuck = self.0.connect_stuck_override;
        #[cfg(not(test))]
        let forced_stuck = false;
        let kind = if forced_stuck { 0 } else { w.below(32) };
        match kind {
            1 => {
                w.fault();
                Err(Stop::Error(502, "Bad Gateway", None))
            }
            2 => {
                w.fault();
                Err(Stop::Error(503, "Service Unavailable", Some(1)))
            }
            n => {
                let stuck = forced_stuck || n == 3;
                if stuck {
                    w.fault();
                }
                let mut conns = w.conns.borrow_mut();
                let st = Rc::new(RefCell::new(UpState {
                    id: conns.len(),
                    input: Vec::new(),
                    parsed: 0,
                    out: VecDeque::new(),
                    close_after: false,
                    announced_close: false,
                    hang: false,
                    write_fails: false,
                    reads_zero: false,
                    reset: false,
                    taken: 0,
                    before: 0,
                    tunnel: false,
                    extra: false,
                    stuck,
                    awaiting: None,
                }));
                conns.push(st.clone());
                Ok(SimUp { w, st })
            }
        }
    }

    fn suspect(&self, _port: u16, ok: bool) {
        let w = self.0;
        w.suspects.borrow_mut().push(ok);
        // Экземпляр отмечен сбойным, а соединение ждало заголовок до
        // жёсткого срока: это `504` по сроку, а не сбой.
        let now = w.now.get();
        let hit = w.hard_us().and_then(|hard| {
            w.conns.borrow().last().and_then(|c| {
                let c = c.borrow();
                c.awaiting
                    .filter(|&(since, _)| now >= since + hard)
                    .map(|_| c.id)
            })
        });
        w.violate(!ok && hit.is_some(), || {
            format!("instance marked failed after a deadline 504 (program connection {hit:?})")
        });
    }

    async fn tunnel(&self, _up: &SimUp, _slot: Option<&SimSlot<'w>>) {}
}

// ---- Прогон и сверка ---------------------------------------------------------

/// Сценарий из байтов входа.
fn world(data: &[u8]) -> World {
    let mut inp = Input {
        data: data.to_vec(),
        pos: 0,
    };
    // Окружение.
    let mode = inp.byte();
    let from_terminator = mode & 1 != 0;
    let domains = mode & 2 != 0;
    let cache = mode & 4 != 0;
    let pressure = mode & 8 != 0;
    let yields = mode & 16 != 0;
    let traced = mode & 32 != 0;
    let mut faults = domains || cache || pressure || yields;
    // Поток клиента.
    let mut stream = Vec::new();
    let mut leaves_after = u32::MAX;
    if from_terminator {
        // Выбор — до запросов: на них байты входа обычно кончаются.
        if inp.below(4) == 1 {
            faults = true;
            leaves_after = inp.below(4);
        }
        match inp.below(9) {
            0 | 1 => stream.extend_from_slice(b"PROXY TCP4 203.0.113.7 198.51.100.1 4711 443\r\n"),
            2 => stream.extend_from_slice(&wsos_http1::proxy_v2_tls(
                ([203, 0, 113, 7].into(), 4711),
                ([198, 51, 100, 1].into(), 443),
                Some("example.test"),
                &wsos_http1::ProxyTls {
                    alpn: (inp.below(2) == 1).then_some(&b"h2"[..]),
                    ..Default::default()
                },
            )),
            3 => stream.extend_from_slice(b"PROXY UNKNOWN\r\n"),
            4 => {
                let v2 =
                    wsos_http1::proxy_v2(([1, 2, 3, 4].into(), 1), ([5, 6, 7, 8].into(), 2), None);
                let cut = inp.below(v2.len() as u32) as usize;
                stream.extend_from_slice(&v2[..cut]);
            }
            5 => {
                let (client, own) = (
                    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7),
                    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
                );
                stream.extend_from_slice(&wsos_http1::proxy_v2(
                    (client.into(), 4711),
                    (own.into(), 443),
                    Some("example.test"),
                ));
            }
            // Подделка: чужой адрес и чужой порт.
            6 => stream.extend_from_slice(b"PROXY TCP4 203.0.113.8 198.51.100.1 4711 443\r\n"),
            7 => stream.extend_from_slice(b"PROXY TCP4 203.0.113.7 198.51.100.1 4712 443\r\n"),
            _ => {}
        }
    }
    let requests = inp.below(6) as usize + 1;
    for i in 0..requests {
        gen_request(&mut inp, i, &mut stream);
    }
    // Нарезка и задержки.
    let mut chunks = VecDeque::new();
    let mut at = 0u64;
    let mut rest = &stream[..];
    while !rest.is_empty() {
        let n = match inp.below(4) {
            0 => rest.len(),
            1 => (inp.below(8) as usize + 1).min(rest.len()),
            _ => (inp.below(256) as usize * 4 + 1).min(rest.len()),
        };
        at += match inp.below(16) {
            0..=12 => 0,
            13 | 14 => u64::from(inp.below(10)) * 10_000,
            _ => u64::from(inp.below(20)) * 1_000_000,
        };
        chunks.push_back((at, rest[..n].to_vec()));
        rest = &rest[n..];
    }
    if at > 1_000_000 {
        faults = true;
    }
    let end = if inp.below(4) == 1 {
        ClientEnd::Hang
    } else {
        ClientEnd::Eof
    };
    let reset_at = if inp.below(16) == 1 {
        faults = true;
        u64::from(inp.below(200)) * 100_000
    } else {
        NEVER
    };
    let deadline = [None, None, Some(1_000), Some(10_000), Some(30_000)][inp.below(5) as usize];
    let deadline_default = inp.below(2) == 1;
    let cfg = Config {
        deadline_grace_ms: 500,
        first_byte_ms: 15_000,
        header_timeout_ms: 5_000,
        header_pressure_ms: 1_000,
        keepalive_idle_ms: 20_000,
        response_timeout_ms: 60_000,
        stream_idle_ms: 300_000,
        write_progress_timeout_ms: 10_000,
        max_body: Some(MAX_BODY),
        min_body_rate: 2048,
        send_rate_window_ms: 10_000,
        cache_slow_leader_ms: 1_000,
    };
    World {
        input: RefCell::new(inp),
        now: Cell::new(0),
        timers: RefCell::new(Vec::new()),
        faults: Cell::new(faults),
        cfg,
        stream,
        chunks: RefCell::new(chunks),
        end,
        reset_at,
        leaves_after,
        accepted: Cell::new(0),
        client_out: RefCell::new(Vec::new()),
        from_terminator,
        #[cfg(test)]
        routed_client: Cell::new(None),
        #[cfg(test)]
        trusted_proxy: |_| false,
        #[cfg(test)]
        client_banned: |_| false,
        #[cfg(test)]
        blamed: RefCell::new(Vec::new()),
        #[cfg(test)]
        healthy_override: None,
        #[cfg(test)]
        admit_override: None,
        #[cfg(test)]
        heap_low_override: None,
        #[cfg(test)]
        test_response: RefCell::new(None),
        #[cfg(test)]
        test_response_close: false,
        #[cfg(test)]
        test_rest: Vec::new(),
        #[cfg(test)]
        slow_write: None,
        #[cfg(test)]
        capture_override: None,
        #[cfg(test)]
        released: RefCell::new(Vec::new()),
        #[cfg(test)]
        early_answer: RefCell::new(None),
        #[cfg(test)]
        idle_answer: None,
        skips_body: false,
        #[cfg(test)]
        stored_file: None,
        #[cfg(test)]
        websocket_fail_override: None,
        #[cfg(test)]
        stream_fail_override: None,
        #[cfg(test)]
        stream_alive_override: None,
        #[cfg(test)]
        cache_mode_override: None,
        #[cfg(test)]
        spare_over: false,
        #[cfg(test)]
        idle_fail_override: None,
        #[cfg(test)]
        connect_stuck_override: false,
        #[cfg(test)]
        yield_override: None,
        #[cfg(test)]
        domain_mode: None,
        #[cfg(test)]
        error_page: None,
        #[cfg(test)]
        connect_fail_override: None,
        #[cfg(test)]
        acquire_fail_override: None,
        #[cfg(test)]
        acquire_wait_us_override: None,
        #[cfg(test)]
        cache_wait_us_override: None,
        #[cfg(test)]
        up_writes: RefCell::default(),
        #[cfg(test)]
        body_memory: Cell::new((0, usize::MAX)),
        #[cfg(test)]
        metrics: RefCell::new(Vec::new()),
        #[cfg(test)]
        outcomes: RefCell::default(),
        uploads: RefCell::default(),
        suspects: RefCell::default(),
        domains,
        cache,
        pressure,
        yields,
        traced,
        phases: RefCell::default(),
        open: RefCell::new(Open::default()),
        conns: RefCell::new(Vec::new()),
        idle: RefCell::new(Vec::new()),
        app_reqs: RefCell::new(Vec::new()),
        app_resps: RefCell::new(Vec::new()),
        stored: RefCell::new(Vec::new()),
        violation: RefCell::new(None),
        deadline,
        deadline_default,
    }
}

/// Прогон сценария с проверками. `true` — проверена и живость (сценарий
/// без сбоев).
pub fn run(data: &[u8]) -> bool {
    let world = world(data);
    let status = drive(&world);
    world.idle.borrow_mut().clear();
    verify(&world, status);
    !world.faults.get()
}

/// Что было в сценарии (для разбора падения): поток клиента, что получила
/// программа по соединениям, что получил клиент.
pub fn explain(data: &[u8]) -> String {
    let world = world(data);
    let status = panic_free(|| drive(&world));
    world.idle.borrow_mut().clear();
    let mut t = String::new();
    let mode = data.first().copied().unwrap_or(0);
    t += &format!(
        "mode {mode:#04x}: proxy {} domains {} cache {} pressure {} yields {} traced {}; faults {}; end at {} us, reset at {}, error status {status:?}\n",
        world.from_terminator,
        world.domains,
        world.cache,
        world.pressure,
        world.yields,
        world.traced,
        world.faults.get(),
        world.now.get(),
        world.reset_at
    );
    t += &format!(
        "--- client sent ({} bytes):\n{}\n",
        world.stream.len(),
        String::from_utf8_lossy(&world.stream)
    );
    for c in world.conns.borrow().iter() {
        let c = c.borrow();
        t += &format!(
            "--- program connection {} got ({} bytes, reset {}):\n{}\n",
            c.id,
            c.input.len(),
            c.reset,
            String::from_utf8_lossy(&c.input)
        );
    }
    t += &format!(
        "--- client got:\n{}\n",
        String::from_utf8_lossy(&world.client_out.borrow())
    );
    if let Some(v) = world.violation.borrow().as_ref() {
        t += &format!("--- violation: {v}\n");
    }
    t
}

/// Прогон без проверок: падение автомата — `None` вместо паники нельзя
/// без std, поэтому просто прогон.
fn panic_free<T>(f: impl FnOnce() -> T) -> Option<T> {
    Some(f())
}

/// Исполнитель с модельным временем: когда автомату нечего делать, часы
/// идут к ближайшему сроку или событию.
fn drive(world: &World) -> Option<u16> {
    let conn = Conn {
        peer: IpAddr::from([192, 0, 2, 10]),
        port: PORT,
        from_terminator: world.from_terminator,
        from_proxy: false,
    };
    drive_connection(world, conn)
}

fn drive_connection(world: &World, conn: Conn) -> Option<u16> {
    let sim = Sim(world);
    let mut rd = ClientRd(world);
    let mut wr = ClientWr(world);
    let mut fut = pin!(crate::run(&sim, &mut rd, &mut wr, conn));
    let mut cx = Context::from_waker(Waker::noop());
    let mut steps = 0u32;
    loop {
        world.timers.borrow_mut().clear();
        if let Poll::Ready(status) = fut.as_mut().poll(&mut cx) {
            return status;
        }
        steps += 1;
        assert!(steps < 200_000, "no termination after {steps} steps");
        let now = world.now.get();
        let next = world
            .timers
            .borrow()
            .iter()
            .copied()
            .filter(|&t| t > now)
            .min();
        if let Some(t) = next
            && let Some(c) = world.overdue(t)
        {
            world.violate(true, || {
                format!("program connection {c} still awaited past the hard deadline at {t} us")
            });
        }
        match next {
            Some(t) => world.now.set(t),
            None => panic!("stuck at {now} us: waiting with no deadline and no event"),
        }
    }
}

#[cfg(test)]
#[test]
fn trusted_load_balancer_supplies_client_and_scheme() {
    let addr = IpAddr::from([203, 0, 113, 7]);
    let peer = IpAddr::from([192, 0, 2, 10]);
    let request = b"GET / HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n";
    let v1 = b"PROXY TCP4 203.0.113.7 198.51.100.1 4711 80\r\n";
    let v2 = wsos_http1::proxy_v2_tls(
        (addr, 4711),
        ([198, 51, 100, 1].into(), 443),
        None,
        &wsos_http1::ProxyTls {
            version: Some("TLSv1.3"),
            ..Default::default()
        },
    );
    let forwarded = b"GET / HTTP/1.1\r\nHost: example.test\r\nX-Forwarded-For: 203.0.113.7\r\nX-Forwarded-Proto: HTTPS\r\nConnection: close\r\n\r\n";
    for (input, https) in [
        ([v1.as_slice(), request].concat(), false),
        ([v2.as_slice(), request].concat(), true),
        (forwarded.to_vec(), true),
    ] {
        let mut model = world(&[]);
        model.domains = true;
        model.stream = input.clone();
        model.chunks = RefCell::new(VecDeque::from([(0, input)]));
        let conn = Conn {
            peer,
            port: PORT,
            from_terminator: false,
            from_proxy: true,
        };
        assert_eq!(drive_connection(&model, conn), None);
        assert_eq!(model.routed_client.get(), Some((addr, https)));
    }
}

#[cfg(test)]
fn driven(stream: &[u8], conn: Conn, setup: impl FnOnce(&mut World)) -> (World, Option<u16>) {
    let mut model = world(&[]);
    model.stream = stream.to_vec();
    model.chunks = RefCell::new(VecDeque::from([(0, stream.to_vec())]));
    setup(&mut model);
    let status = drive_connection(&model, conn);
    (model, status)
}

#[cfg(test)]
fn peer_conn(from_proxy: bool) -> Conn {
    Conn {
        peer: IpAddr::from([192, 0, 2, 10]),
        port: PORT,
        from_terminator: false,
        from_proxy,
    }
}

#[cfg(test)]
fn client_bytes(w: &World) -> Vec<u8> {
    w.client_out.borrow().clone()
}

#[cfg(test)]
fn error_response(status: u16, reason: &str, retry: Option<u32>) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n",
        reason.len() + 1
    );
    if let Some(secs) = retry {
        out.push_str(&format!("Retry-After: {secs}\r\n"));
    }
    out.push_str(&format!("Connection: close\r\n\r\n{reason}\n"));
    out.into_bytes()
}

#[cfg(test)]
fn trust_10(addr: IpAddr) -> bool {
    matches!(addr, IpAddr::V4(v) if v.octets()[0] == 10)
}

#[test]
fn healthz_answers_get_head_keepalive_and_unhealthy() {
    let requests = b"GET /.wsos/healthz HTTP/1.1\r\nHost: x\r\n\r\n\
HEAD /.wsos/healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let (model, status) = driven(requests, peer_conn(false), |m| {
        m.domains = true;
        m.healthy_override = Some(true);
    });
    assert_eq!(status, None);
    // Быстрый путь не доходит ни до доменов, ни до программы.
    assert_eq!(model.routed_client.get(), None);
    assert!(model.conns.borrow().is_empty());
    assert_eq!(
        client_bytes(&model),
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nContent-Length: 3\r\n\r\nok\n\
HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nContent-Length: 3\r\nConnection: close\r\n\r\n"
    );

    let requests = b"HEAD /.wsos/healthz HTTP/1.1\r\nHost: x\r\n\r\n\
GET /.wsos/healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let (model, status) = driven(requests, peer_conn(false), |m| {
        m.domains = true;
        m.healthy_override = Some(false);
    });
    assert_eq!(status, None);
    assert_eq!(model.routed_client.get(), None);
    assert_eq!(
        client_bytes(&model),
        b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nContent-Length: 10\r\n\r\n\
HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nContent-Length: 10\r\nConnection: close\r\n\r\nunhealthy\n"
    );

    // Трассировка отмечает и быстрый ответ /healthz.
    let request = b"GET /.wsos/healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let (model, status) = driven(request, peer_conn(false), |m| {
        m.healthy_override = Some(false);
        m.traced = true;
    });
    assert_eq!(status, None);
    let out = client_bytes(&model);
    assert!(out.starts_with(b"HTTP/1.1 503 Service Unavailable\r\n"));
    let trace = b"X-Request-ID: 07070707070707070707070707070707";
    assert!(out.windows(trace.len()).any(|w| w == trace));
}

/// Фазы запроса (`trace` в консоли) — по порядку и без заголовков, когда
/// идентификаторы выключены.
#[test]
fn stored_file_replaces_the_answer_of_the_program() {
    let file: Vec<u8> = (0..700_000u32).map(|i| (i / 7) as u8).collect();
    let answer = |path: &str| {
        format!("HTTP/1.1 200 OK\r\nX-Accel-Redirect: {path}\r\nX-App: 1\r\nContent-Length: 2\r\n\r\nno")
            .into_bytes()
    };
    let run = |fields: &str, path: &str, stored: bool| {
        let request = format!("GET / HTTP/1.1\r\nHost: x\r\n{fields}Connection: close\r\n\r\n");
        let (model, status) = driven(request.as_bytes(), peer_conn(false), |m| {
            m.stored_file = stored.then(|| file.clone());
            *m.test_response.borrow_mut() = Some(answer(path));
        });
        assert_eq!(status, None);
        let out = client_bytes(&model);
        let end = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let (head, body) = out.split_at(end);
        (String::from_utf8(head.to_vec()).unwrap(), body.to_vec())
    };
    let (head, body) = run("", "/files/a.txt", true);
    assert!(head.starts_with("HTTP/1.1 200 OK\r\nContent-Length: 700000\r\n"), "{head}");
    assert!(head.contains("X-App: 1\r\n") && !head.contains("X-Accel"), "{head}");
    assert!(head.contains("Connection: close\r\n"), "{head}");
    assert!(body == file);
    // Через границу порции чтения.
    let (head, body) = run("Range: bytes=262000-600000\r\n", "/files/a.txt", true);
    assert!(head.starts_with("HTTP/1.1 206"), "{head}");
    assert!(body == file[262_000..=600_000]);
    let (head, body) = run("If-None-Match: \"s\"\r\n", "/files/a.txt", true);
    assert!(head.starts_with("HTTP/1.1 304") && body.is_empty(), "{head}");
    for path in ["/files/b.txt", "files/a.txt", "/data/a.txt"] {
        let (head, body) = run("", path, true);
        assert!(head.starts_with("HTTP/1.1 404") && body == b"Not Found\n", "{head}");
    }
    // Без хранилища заголовок ничего не значит.
    let (head, body) = run("", "/files/a.txt", false);
    assert!(head.contains("X-Accel-Redirect") && body == b"no", "{head}");
}

#[test]
fn phases_are_marked_in_order() {
    let request = b"GET /a HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let (model, status) = driven(request, peer_conn(false), |_| {});
    assert_eq!(status, None);
    assert_eq!(
        *model.phases.borrow(),
        [
            Phase::Routed,
            Phase::Admitted,
            Phase::Connected,
            Phase::Sent,
            Phase::Answered
        ]
    );
    let name = b"X-Request-ID";
    assert!(!client_bytes(&model).windows(name.len()).any(|w| w == name));
}

#[test]
fn forwarded_client_uses_trusted_chain_only_from_proxy() {
    let peer = IpAddr::from([192, 0, 2, 10]);
    let request = b"GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 6.6.6.6, 203.0.113.5, 10.0.0.2\r\nX-Forwarded-Proto: HTTPS\r\nConnection: close\r\n\r\n";
    let (model, status) = driven(request, peer_conn(true), |m| {
        m.domains = true;
        m.trusted_proxy = trust_10;
    });
    assert_eq!(status, None);
    assert_eq!(
        model.routed_client.get(),
        Some((IpAddr::from([203, 0, 113, 5]), true))
    );
    assert!(client_bytes(&model).starts_with(b"HTTP/1.1 200 OK\r\n"));

    // Все адреса доверенные — берётся самый левый.
    let request = b"GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 10.0.0.1, 10.0.0.2\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n";
    let (model, status) = driven(request, peer_conn(true), |m| {
        m.domains = true;
        m.trusted_proxy = trust_10;
    });
    assert_eq!(status, None);
    assert_eq!(
        model.routed_client.get(),
        Some((IpAddr::from([10, 0, 0, 1]), true))
    );

    // Без доверенного LB поля клиента не действуют и запрет не применяется.
    let request = b"GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 203.0.113.5\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n";
    let (model, status) = driven(request, peer_conn(false), |m| {
        m.domains = true;
        m.trusted_proxy = trust_10;
        m.client_banned = |_: IpAddr| true;
    });
    assert_eq!(status, None);
    assert_eq!(model.routed_client.get(), Some((peer, false)));
}

#[test]
fn forwarded_client_errors_and_bans_are_http_errors() {
    let base = |xff: &[u8]| {
        let mut req = b"GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: ".to_vec();
        req.extend_from_slice(xff);
        req.extend_from_slice(b"\r\nConnection: close\r\n\r\n");
        req
    };
    type Trust = fn(IpAddr) -> bool;
    let cases: [(&[u8], Option<Trust>); 4] = [
        (b"", None),
        (b"junk", None),
        (b"\xff", None),
        (b"203.0.113.7, junk, 10.0.0.1", Some(trust_10)),
    ];
    for (xff, trust) in cases {
        let req = base(xff);
        let (model, status) = driven(&req, peer_conn(true), |m| {
            if let Some(trust) = trust {
                m.trusted_proxy = trust;
            }
        });
        assert_eq!(status, Some(400), "{xff:?}");
        assert_eq!(
            client_bytes(&model),
            error_response(400, "Bad Request", None),
            "{xff:?}"
        );
        assert_eq!(model.routed_client.get(), None);
    }

    let banned =
        b"GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 203.0.113.7\r\nConnection: close\r\n\r\n";
    let (model, status) = driven(banned, peer_conn(true), |m| {
        m.client_banned = |a| a == IpAddr::from([203, 0, 113, 7]);
    });
    assert_eq!(status, Some(403));
    assert_eq!(client_bytes(&model), error_response(403, "Forbidden", None));
    assert_eq!(model.routed_client.get(), None);

    let malformed = b"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\n";
    let (model, status) = driven(malformed, peer_conn(false), |_| {});
    assert_eq!(status, Some(400));
    assert_eq!(
        client_bytes(&model),
        error_response(400, "Bad Request", None)
    );
}

/// Неисправный запрос за балансировщиком: отвечает тот, кого балансировщик
/// назвал в этом же запросе, а не клиент прошлого и не тот, кого вписал клиент.
#[test]
fn malformed_request_blames_its_own_sender() {
    let lb = IpAddr::from([192, 0, 2, 10]);
    let bad = IpAddr::from([203, 0, 113, 66]);
    let good = "GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 203.0.113.5\r\n\r\n";
    let twice = "Content-Length: 3\r\nContent-Length: 4\r\n";
    let own = "X-Forwarded-For: 6.6.6.6, 203.0.113.66, 10.0.0.2\r\n";
    let cases = [
        (format!("GET / HTTP/1.1\r\nHost: x\r\n{twice}{own}\r\n"), bad),
        // Поля нет, адрес неразборчив, заголовок оборван на голом LF.
        (format!("GET / HTTP/1.1\r\nHost: x\r\n{twice}\r\n"), lb),
        (format!("GET / HTTP/1.1\r\n{twice}X-Forwarded-For: junk\r\n\r\n"), lb),
        (format!("GET / HTTP/1.1\r\n{own}Host: x\n\r\n\r\n"), lb),
        // Клиент вписал похожее поле, перенос или голый CR.
        (format!("GET / HTTP/1.1\r\nHost: x\r\n{own}X-Forwarded-For : 6.6.6.6\r\n\r\n"), lb),
        (format!("GET / HTTP/1.1\r\nHost: x\r\n{own} , 6.6.6.6\r\n\r\n"), lb),
        (format!("GET / HTTP/1.1\r\nHost: x\r\n{own}A: b\rX-Forwarded-For: 6.6.6.6\r\n\r\n"), lb),
    ];
    for (request, blamed) in cases {
        for before in ["", good] {
            let wire = format!("{before}{request}");
            let (model, status) = driven(wire.as_bytes(), peer_conn(true), |m| {
                m.domains = true;
                m.trusted_proxy = trust_10;
            });
            assert_eq!(status, Some(400), "{wire:?}");
            assert_eq!(*model.blamed.borrow(), [blamed], "{wire:?}");
        }
        // Без доверия к соединению поле ничего не значит.
        let (model, _) = driven(request.as_bytes(), peer_conn(false), |_| {});
        assert_eq!(*model.blamed.borrow(), [lb], "{request:?}");
    }

    // Клиента назвал PROXY: он один на всё соединение, поля не в счёт.
    let wire = format!(
        "PROXY TCP4 203.0.113.7 198.51.100.1 4711 80\r\nGET / HTTP/1.1\r\nHost: x\r\n{twice}{own}\r\n"
    );
    let (model, _) = driven(wire.as_bytes(), peer_conn(true), |_| {});
    assert_eq!(*model.blamed.borrow(), [IpAddr::from([203, 0, 113, 7])]);
}

/// Канал, по которому ушло тело, следующему запросу не достаётся, если
/// программа могла его не дочитать.
#[test]
fn a_channel_that_carried_a_body_is_not_kept() {
    let ask = |skips_body, rest: &str| {
        let wire = format!("{rest}\r\n\r\n");
        let (model, status) =
            driven(wire.as_bytes(), peer_conn(false), |m| m.skips_body = skips_body);
        assert_eq!(status, None, "{wire:?}");
        model.idle.borrow().len()
    };
    let post = "POST / HTTP/1.1\r\nHost: x\r\n";
    for (skips_body, with_body) in [(false, 1), (true, 0)] {
        assert_eq!(ask(skips_body, "GET / HTTP/1.1\r\nHost: x"), 1);
        assert_eq!(ask(skips_body, &format!("{post}Content-Length: 0")), 1);
        for body in ["Content-Length: 4\r\n\r\n", "Transfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n0"] {
            assert_eq!(ask(skips_body, &format!("{post}{body}")), with_body, "{body:?}");
        }
    }
}

#[test]
fn load_balancer_proxy_header_sets_client_and_scheme() {
    let spoof = b"GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 6.6.6.6\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n";

    // v1: подпись уже пришла, строки ещё нет — дочитывается.
    let mut wire = b"PROXY TCP4 203.0.113.7 198.51.100.1 4711 80\r\n".to_vec();
    wire.extend_from_slice(spoof);
    let chunks = VecDeque::from([(0, wire[..10].to_vec()), (0, wire[10..].to_vec())]);
    let (model, status) = driven(&wire, peer_conn(true), |m| {
        m.domains = true;
        m.chunks = RefCell::new(chunks);
    });
    assert_eq!(status, None);
    assert_eq!(
        model.routed_client.get(),
        Some((IpAddr::from([203, 0, 113, 7]), false))
    );

    // v2: подпись разрезана — ждёт продолжения, TLV SSL даёт https.
    let addr = IpAddr::from([203, 0, 113, 8]);
    let v2 = wsos_http1::proxy_v2_tls(
        (addr, 4712),
        ([198, 51, 100, 1].into(), 443),
        None,
        &wsos_http1::ProxyTls {
            version: Some("TLSv1.3"),
            ..Default::default()
        },
    );
    let mut wire = v2;
    wire.extend_from_slice(spoof);
    let chunks = VecDeque::from([(0, wire[..8].to_vec()), (0, wire[8..].to_vec())]);
    let (model, status) = driven(&wire, peer_conn(true), |m| {
        m.domains = true;
        m.chunks = RefCell::new(chunks);
    });
    assert_eq!(status, None);
    assert_eq!(model.routed_client.get(), Some((addr, true)));

    // v2 без TLV SSL — схема http.
    let addr = IpAddr::from([203, 0, 113, 9]);
    let mut wire = wsos_http1::proxy_v2((addr, 4713), ([198, 51, 100, 1].into(), 443), None);
    wire.extend_from_slice(spoof);
    let (model, status) = driven(&wire, peer_conn(true), |m| m.domains = true);
    assert_eq!(status, None);
    assert_eq!(model.routed_client.get(), Some((addr, false)));

    // PROXY UNKNOWN адреса не называет, но и полям запроса верить нельзя: их
    // написал клиент, а не балансировщик (аудит 2026-12-20).
    let mut wire = b"PROXY UNKNOWN\r\n".to_vec();
    wire.extend_from_slice(
        b"GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 203.0.113.5\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n",
    );
    let (model, status) = driven(&wire, peer_conn(true), |m| m.domains = true);
    assert_eq!(status, None);
    assert_eq!(
        model.routed_client.get(),
        Some((IpAddr::from([192, 0, 2, 10]), false))
    );

    // Испорченный PROXY от LB — соединение закрывается молча.
    let wire = b"PROXY BAD\r\nGET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let (model, status) = driven(wire, peer_conn(true), |m| m.domains = true);
    assert_eq!(status, None);
    assert!(client_bytes(&model).is_empty());
    assert_eq!(model.routed_client.get(), None);
}

#[test]
fn admission_heap_and_slow_body_errors() {
    let request = b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let (model, status) = driven(request, peer_conn(false), |m| m.admit_override = Some(42));
    assert_eq!(status, Some(429));
    assert_eq!(
        client_bytes(&model),
        error_response(429, "Too Many Requests", Some(42))
    );

    let (model, status) = driven(request, peer_conn(false), |m| {
        m.heap_low_override = Some(true);
    });
    assert_eq!(status, Some(503));
    assert_eq!(
        client_bytes(&model),
        error_response(503, "Service Unavailable", Some(1))
    );

    // Тело идёт кусками по байту: к 12-й секунде средняя скорость ниже порога.
    let head = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\n";
    let mut first = head.to_vec();
    first.push(b'a');
    let chunks = VecDeque::from([
        (0, first),
        (6_000_000, b"b".to_vec()),
        (12_000_000, b"c".to_vec()),
    ]);
    let (model, status) = driven(head, peer_conn(false), |m| {
        m.chunks = RefCell::new(chunks);
    });
    assert_eq!(status, Some(408));
    assert_eq!(
        client_bytes(&model),
        error_response(408, "Request Timeout", None)
    );
}

/// Место у программы запрос с коротким телом занимает, когда тело уже здесь, а
/// длинное — как загрузка, пока не придёт целиком.
#[test]
fn place_is_taken_when_there_is_work() {
    let served = |head: String, chunks: Vec<(u64, Vec<u8>)>| {
        let mut chunks = VecDeque::from(chunks);
        chunks.push_front((0, head.clone().into_bytes()));
        let (model, _) = driven(head.as_bytes(), peer_conn(false), |m| {
            m.chunks = RefCell::new(chunks);
            m.cfg.max_body = None;
            m.test_response =
                RefCell::new(Some(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()));
        });
        let seen = model.uploads.borrow().clone();
        (seen, model.phases.borrow().clone())
    };
    let post = |extra: &str| format!("POST /up HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{extra}\r\n");
    let length = |n: usize| post(&format!("Content-Length: {n}\r\n"));
    let part = |at: u64, n: usize| (at, vec![b'a'; n]);

    let ((asked, received), _) = served(post("Content-Length: 0\r\n"), vec![]);
    assert_eq!((asked, received), (vec![false], 0));
    let ((asked, _), _) = served(length(4), vec![part(1_000_000, 2), part(2_000_000, 2)]);
    assert_eq!(asked, [false], "a short body is awaited before the place");
    let n = crate::UPLOAD_CHUNK;
    let ((asked, _), _) = served(length(n), vec![part(1_000_000, n / 2), part(2_000_000, n / 2)]);
    assert_eq!(asked, [false]);
    let ((asked, received), phases) =
        served(length(n + 1), vec![part(1_000_000, n), part(2_000_000, 1)]);
    assert_eq!((asked, received), (vec![true], 1), "{phases:?}");
    let chunked = post("Transfer-Encoding: chunked\r\n");
    let whole = vec![(0, b"2\r\nab\r\n0\r\n\r\n".to_vec())];
    let ((asked, _), _) = served(chunked.clone(), whole);
    assert!(asked.len() == 1);
    let halves = vec![(1_000_000, b"2\r\nab\r\n".to_vec()), (2_000_000, b"0\r\n\r\n".to_vec())];
    let ((asked, received), _) = served(chunked, halves);
    assert_eq!((asked, received), (vec![true], 1));
    let ((asked, received), _) =
        served(post("Expect: 100-continue\r\nContent-Length: 3\r\n"), vec![part(1_000_000, 3)]);
    assert_eq!((asked, received), (vec![true], 1));
}

/// Длинное тело идёт программе растущими порциями, пока на них есть память, а
/// его начало — вместе с заголовком; память возвращается вся.
#[test]
fn a_long_body_goes_in_large_portions() {
    let (chunk, most) = (crate::BODY_CHUNK, crate::UPLOAD_CHUNK);
    let len = 16 * most;
    let body: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
    let served = |head: &str, body: &[u8], memory: usize| {
        let wire = [head.as_bytes(), body].concat();
        let (model, _) = driven(&wire, peer_conn(false), |m| {
            m.cfg.max_body = None;
            m.body_memory = Cell::new((0, memory));
            m.test_response =
                RefCell::new(Some(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()));
        });
        assert_eq!(model.body_memory.get().0, 0);
        assert!(client_bytes(&model).ends_with(b"ok"));
        model.up_writes.take()
    };
    let post = |extra: &str| format!("POST /up HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{extra}\r\n");
    let head = post(&format!("Content-Length: {len}\r\n"));

    let sizes = served(&head, &body, usize::MAX);
    assert!(sizes[0] >= chunk, "the start goes with the head: {sizes:?}");
    assert_eq!(sizes.iter().max(), Some(&most), "{sizes:?}");
    assert!(sizes.len() <= len / most + 4, "{sizes:?}");

    let sizes = served(&head, &body, 0);
    assert!(sizes[1..].iter().all(|&n| n <= chunk), "no memory for more: {sizes:?}");

    // Помещается в порцию — одной записью, а памяти нет — как длинное.
    let head = post(&format!("Content-Length: {most}\r\n"));
    let sizes = served(&head, &body[..most], usize::MAX);
    assert!(sizes.len() == 1 && sizes[0] > most, "{sizes:?}");
    let sizes = served(&head, &body[..most], 0);
    assert!(sizes[1..].iter().all(|&n| n <= chunk), "{sizes:?}");

    let chunked = [format!("{len:x}\r\n").as_bytes(), &body, b"\r\n0\r\n\r\n"].concat();
    let sizes = served(&post("Transfer-Encoding: chunked\r\n"), &chunked, usize::MAX);
    assert_eq!(sizes.iter().max(), Some(&most), "{sizes:?}");
}

#[test]
fn terminating_proxy_metadata_rejections_and_client_alive() {
    let addr = IpAddr::from([203, 0, 113, 7]);
    let peer = IpAddr::from([192, 0, 2, 10]);
    let request = b"GET / HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n";
    let conn = Conn {
        peer,
        port: PORT,
        from_terminator: true,
        from_proxy: false,
    };

    let mut wire = b"PROXY TCP4 203.0.113.7 198.51.100.1 4711 443\r\n".to_vec();
    wire.extend_from_slice(request);
    let (model, status) = driven(&wire, conn, |m| {
        m.domains = true;
        m.traced = true;
    });
    assert_eq!(status, None);
    assert_eq!(model.routed_client.get(), Some((addr, true)));

    let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7);
    let own6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let v2 = wsos_http1::proxy_v2_tls(
        (IpAddr::from(v6), 4711),
        (IpAddr::from(own6), 443),
        Some("example.test"),
        &wsos_http1::ProxyTls {
            alpn: Some(b"h2"),
            version: Some("TLSv1.3"),
            conn: 42,
            client_key: None,
        },
    );
    let mut wire = v2;
    wire.extend_from_slice(request);
    let (model, status) = driven(&wire, conn, |m| {
        m.domains = true;
        m.traced = true;
    });
    assert_eq!(status, None);
    assert_eq!(model.routed_client.get(), Some((IpAddr::from(v6), true)));

    for wire in [
        b"PROXY BAD\r\nGET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".as_slice(),
        b"PROXY TCP4 203.0.113.8 198.51.100.1 4711 443\r\nGET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".as_slice(),
        b"PROXY UNKNOWN\r\nGET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".as_slice(),
    ] {
        let (model, status) = driven(wire, conn, |m| m.domains = true);
        assert_eq!(status, None);
        assert!(client_bytes(&model).is_empty());
        assert_eq!(model.routed_client.get(), None);
    }

    // Клиент терминатора ушёл после первого запроса: второй не доходит до программы.
    let two = b"GET /1 HTTP/1.1\r\nHost: x\r\n\r\nGET /2 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let mut wire = b"PROXY TCP4 203.0.113.7 198.51.100.1 4711 443\r\n".to_vec();
    wire.extend_from_slice(two);
    let (model, status) = driven(&wire, conn, |m| m.leaves_after = 1);
    assert_eq!(status, None);
    let out = client_bytes(&model);
    assert_eq!(
        out.windows(15).filter(|w| *w == b"HTTP/1.1 200 OK").count(),
        1
    );
    assert!(model.app_reqs.borrow().iter().all(|r| r.target == b"/1"));
}

#[test]
fn websocket_paths_and_rejections() {
    let request = b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    let mut wire = request.to_vec();
    wire.extend_from_slice(b"RAW");
    let (model, status) = driven(&wire, peer_conn(false), |_| {});
    assert_eq!(status, None);
    let out = client_bytes(&model);
    assert!(out.starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));
    assert!(out.windows(18).any(|w| w == b"hello from program"));
    assert!(
        model
            .conns
            .borrow()
            .iter()
            .any(|c| { String::from_utf8_lossy(&c.borrow().input).ends_with("RAW") })
    );
    assert_eq!(model.open.borrow().slots, 0);

    for (code, reason) in [(429, "Too Many Requests"), (503, "Service Unavailable")] {
        let (model, status) = driven(request, peer_conn(false), |m| {
            m.websocket_fail_override = Some(code);
        });
        assert_eq!(status, Some(code));
        assert_eq!(client_bytes(&model), error_response(code, reason, Some(5)));
    }
}

#[test]
fn sse_stream_paths_and_broken_bodies() {
    let request = b"GET /events HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let event = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\n5\r\ndata\n\r\n0\r\n\r\n";
    let (model, status) = driven(request, peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(event.to_vec()));
        m.test_response_close = true;
    });
    assert_eq!(status, None);
    let out = client_bytes(&model);
    assert!(out.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(out.windows(5).any(|w| w == b"data\n"));
    assert_eq!(model.open.borrow().slots, 0);

    for (code, reason) in [(429, "Too Many Requests"), (503, "Service Unavailable")] {
        let (model, status) = driven(request, peer_conn(false), |m| {
            m.test_response = RefCell::new(Some(event.to_vec()));
            m.test_response_close = true;
            m.stream_fail_override = Some(code);
        });
        assert_eq!(status, Some(code));
        assert_eq!(client_bytes(&model), error_response(code, reason, Some(5)));
    }

    // Оборванная порция chunked: клиент получает начало, соединение закрывается молча.
    let broken = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nda";
    let (model, status) = driven(request, peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(broken.to_vec()));
        m.test_response_close = true;
    });
    assert_eq!(status, None);
    assert!(client_bytes(&model).starts_with(b"HTTP/1.1 200 OK\r\n"));

    // Вытесненное место долгого ответа закрывает поток на следующей порции.
    let mut large =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 5000\r\n\r\n"
            .to_vec();
    large.extend(core::iter::repeat_n(b'a', 5000));
    let (model, status) = driven(request, peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(large.clone()));
        m.test_response_close = true;
        m.stream_alive_override = Some(false);
    });
    assert_eq!(status, None);
    let out = client_bytes(&model);
    assert!(out.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(out.iter().filter(|&&b| b == b'a').count() < 5000);

    // Уход клиента, пока поток ждёт следующую порцию.
    let open_broken = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nda";
    let (model, status) = driven(request, peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(open_broken.to_vec()));
        m.test_response_close = false;
        m.reset_at = 1_000_000;
    });
    assert_eq!(status, None);
    assert!(client_bytes(&model).starts_with(b"HTTP/1.1 200 OK\r\n"));

    // Поток до закрытия: каждая порция выталкивается клиенту, а вытесненное
    // место закрывает соединение на следующей порции.
    let mut until_close = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n".to_vec();
    until_close.extend(core::iter::repeat_n(b'z', 5000));
    let (model, status) = driven(request, peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(until_close.clone()));
        m.test_response_close = true;
    });
    assert_eq!(status, None);
    let out = client_bytes(&model);
    assert!(out.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert_eq!(out.iter().filter(|&&b| b == b'z').count(), 5000);

    let (model, status) = driven(request, peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(until_close));
        m.test_response_close = true;
        m.stream_alive_override = Some(false);
    });
    assert_eq!(status, None);
    let out = client_bytes(&model);
    assert!(out.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(out.iter().filter(|&&b| b == b'z').count() < 5000);
}

/// Исходник вместо страницы: 500 без единого его байта, программа здорова.
#[test]
fn source_code_is_not_a_page() {
    let request = b"GET /x HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let answer = |fields: &str, body: &str| {
        let wire = alloc::format!("HTTP/1.1 200 OK\r\n{fields}\r\n{body}");
        driven(request, peer_conn(false), |m| {
            m.test_response = RefCell::new(Some(wire.into_bytes()));
            m.test_response_close = true;
        })
    };
    let code = "<?php $password = 1;";
    for (fields, body) in [
        ("Content-Type: text/html\r\nContent-Length: 20\r\n", code),
        ("Content-Type: text/html\r\n", code),
        (
            "Transfer-Encoding: chunked\r\n",
            "3\r\n<?p\r\n5\r\nhp $a\r\n0\r\n\r\n",
        ),
    ] {
        let (model, status) = answer(fields, body);
        assert_eq!(status, Some(500), "{fields}");
        let out = client_bytes(&model);
        assert_eq!(out, error_response(500, "Internal Server Error", None));
        assert_eq!(metric_count(&model, Metric::SourceWithheld), 1);
        assert_eq!(model.conns.borrow().len(), 1);
    }
    for (fields, body) in [
        ("Content-Type: text/plain\r\nContent-Length: 20\r\n", code),
        ("Content-Type: text/html\r\nContent-Length: 2\r\n", "<?"),
        ("Content-Type: text/html\r\n", "<"),
        ("Content-Type: text/html\r\n", ""),
    ] {
        let (model, status) = answer(fields, body);
        // Без длины — с разметкой входной точки.
        let body = match body {
            "" => "0\r\n\r\n",
            "<" => "1\r\n<\r\n0\r\n\r\n",
            body => body,
        };
        assert_eq!(status, None, "{fields}");
        let out = client_bytes(&model);
        assert!(out.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert!(out.ends_with(alloc::format!("\r\n\r\n{body}").as_bytes()));
        assert_eq!(metric_count(&model, Metric::SourceWithheld), 0);
    }
}

#[test]
fn cache_hit_conditional_fill_and_retry() {
    let get = b"GET /x HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let (model, status) = driven(get, peer_conn(false), |m| {
        m.cache = true;
        m.cache_mode_override = Some(0);
    });
    assert_eq!(status, None);
    let out = client_bytes(&model);
    assert!(out.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(out.ends_with(b"hit\n"));
    assert!(model.conns.borrow().is_empty());

    let conditional =
        b"GET /x HTTP/1.1\r\nHost: x\r\nIf-None-Match: *\r\nConnection: close\r\n\r\n";
    let (model, status) = driven(conditional, peer_conn(false), |m| {
        m.cache = true;
        m.cache_mode_override = Some(0);
    });
    assert_eq!(status, None);
    let out = client_bytes(&model);
    assert!(out.starts_with(b"HTTP/1.1 304 Not Modified\r\n"));
    assert!(!out.ends_with(b"\r\n\r\nhit\n"));

    let (model, status) = driven(
        b"GET /x HTTP/1.1\r\nHost: x\r\n\r\n",
        peer_conn(false),
        |m| {
            m.cache = true;
            m.cache_mode_override = Some(0);
            m.yield_override = Some(true);
        },
    );
    assert_eq!(status, None);
    let out = client_bytes(&model);
    assert!(out.windows(17).any(|w| w == b"Connection: close"));
    assert!(out.ends_with(b"hit\n"));

    let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody";
    let (model, status) = driven(get, peer_conn(false), |m| {
        m.cache = true;
        m.cache_mode_override = Some(2);
        m.test_response = RefCell::new(Some(raw.to_vec()));
        m.test_response_close = true;
    });
    assert_eq!(status, None);
    assert_eq!(model.open.borrow().fills, 0);
    let stored = model.stored.borrow();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].0, b"/x");
    assert_eq!(stored[0].1, b"body");

    let (model, status) = driven(get, peer_conn(false), |m| {
        m.cache = true;
        m.cache_mode_override = Some(1);
    });
    assert_eq!(status, None);
    assert!(model.stored.borrow().is_empty());

    // `stale-if-error`: прежний ответ вместо 5xx, но не вместо удачного и 501.
    for (raw, starts, old) in [
        (&b"HTTP/1.1 500 Oops\r\nContent-Length: 4\r\n\r\noops"[..], "HTTP/1.1 200", true),
        (b"HTTP/1.1 503 Busy\r\nContent-Length: 0\r\n\r\n", "HTTP/1.1 200", true),
        (b"garbage\r\n\r\n", "HTTP/1.1 200", true),
        (b"", "HTTP/1.1 200", true),
        (b"HTTP/1.1 501 No\r\nContent-Length: 0\r\n\r\n", "HTTP/1.1 501", false),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nnew\n", "HTTP/1.1 200", false),
    ] {
        let (model, status) = driven(get, peer_conn(false), |m| {
            m.cache = true;
            m.cache_mode_override = Some(3);
            m.test_response = RefCell::new(Some(raw.to_vec()));
            m.test_response_close = true;
        });
        assert_eq!(status, None, "{}", raw.escape_ascii());
        let out = client_bytes(&model);
        assert!(out.starts_with(starts.as_bytes()), "{}", out.escape_ascii());
        assert_eq!(out.ends_with(b"\r\n\r\nhit\n"), old, "{}", out.escape_ascii());
    }

    // Срок прежнего ответа вышел, пока программа отвечала: её ошибка доходит.
    for (raw, starts) in [
        (&b"HTTP/1.1 503 Busy\r\nContent-Length: 4\r\n\r\nbusy"[..], "HTTP/1.1 503 Busy"),
        (b"", "HTTP/1.1 502"),
    ] {
        let (model, _) = driven(get, peer_conn(false), |m| {
            m.cache = true;
            m.cache_mode_override = Some(3);
            m.spare_over = true;
            m.test_response = RefCell::new(Some(raw.to_vec()));
            m.test_response_close = true;
        });
        let out = client_bytes(&model);
        assert!(out.starts_with(starts.as_bytes()), "{}", out.escape_ascii());
        assert!(!out.ends_with(b"hit\n"), "{}", out.escape_ascii());
    }

    // Повтор на новом соединении после закрытия свободного (запись или чтение).
    let two = b"GET /1 HTTP/1.1\r\nHost: x\r\n\r\nGET /2 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    for fail in [1u8, 2] {
        let (model, status) = driven(two, peer_conn(false), |m| {
            m.idle_fail_override = Some(fail);
        });
        assert_eq!(status, None, "fail {fail}");
        let out = client_bytes(&model);
        assert_eq!(
            out.windows(15).filter(|w| *w == b"HTTP/1.1 200 OK").count(),
            2,
            "fail {fail}"
        );
        assert_eq!(model.conns.borrow().len(), 2, "fail {fail}");
    }

    // Ответ повтора заполняет кэш, как и ответ первой попытки.
    for fail in [1u8, 2] {
        let (model, status) = driven(two, peer_conn(false), |m| {
            m.idle_fail_override = Some(fail);
            m.cache = true;
            m.cache_mode_override = Some(2);
        });
        assert_eq!(status, None, "fail {fail}");
        assert_eq!(model.conns.borrow().len(), 2, "fail {fail}");
        let stored: Vec<_> = model.stored.borrow().iter().map(|s| s.0.clone()).collect();
        assert_eq!(stored, [b"/1".to_vec(), b"/2".to_vec()], "fail {fail}");
        assert_eq!(model.open.borrow().fills, 0, "fail {fail}");
    }
}

/// Ведущий промах, ответ которого не сохранится, никого не держит до конца
/// тела: отказ в сохранении и медленный клиент отпускают право сразу, где бы ни
/// кончалось первое чтение ответа.
#[test]
fn a_leader_that_stores_nothing_frees_the_waiters() {
    const S: u64 = 1_000_000;
    let get = b"GET /x HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let sized = "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 8\r\n\r\n";
    let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let run = |raw: String, rest: Vec<(u64, &'static [u8])>, setup: fn(&mut World)| {
        let (model, status) = driven(get, peer_conn(false), |m| {
            m.cache = true;
            m.cache_mode_override = Some(2);
            m.capture_override = Some(true);
            m.test_response = RefCell::new(Some(raw.into_bytes()));
            m.test_rest = rest;
            m.test_response_close = true;
            setup(m);
        });
        assert_eq!(status, None);
        let out = client_bytes(&model);
        assert!(out.ends_with(b"BBBB") || out.ends_with(b"0\r\n\r\n"), "{}", out.escape_ascii());
        assert_eq!(model.open.borrow().fills, 0);
        let (released, stored) = (model.released.borrow()[0], model.stored.borrow().len());
        (released, stored)
    };
    let slow: fn(&mut World) = |m| m.slow_write = Some((b"AAAA", 1_200_000));
    let refused: fn(&mut World) = |m| m.capture_override = Some(false);
    let end = || vec![(5 * S, &b"BBBB"[..])];

    assert_eq!(run(format!("{sized}AAAA"), end(), |_| {}), (5 * S, 1));
    assert_eq!(run(format!("{sized}AAAA"), end(), refused), (0, 0));

    let apart = vec![(1, &b"AAAA"[..]), (5 * S, b"BBBB")];
    assert_eq!(run(sized.into(), apart, slow), (1_200_001, 0));
    assert_eq!(run(format!("{sized}AAAA"), end(), slow), (1_200_000, 0));
    let header: fn(&mut World) = |m| m.slow_write = Some((b"200 OK", 1_200_000));
    assert_eq!(run(format!("{sized}AAAA"), end(), header), (1_200_000, 0));
    let end = vec![(5 * S, &b"4\r\nBBBB\r\n0\r\n\r\n"[..])];
    let half = || format!("{chunked}4\r\nAAAA\r\n");
    assert_eq!(run(half(), end.clone(), |_| {}), (5 * S, 1));
    assert_eq!(run(half(), end, slow), (1_200_000, 0));

    // Тело уже пришло целиком: ждущим его и отдать.
    assert_eq!(run(format!("{sized}AAAABBBB"), Vec::new(), slow), (1_200_000, 1));
    let apart = vec![(1, &b"AAAABBBB"[..])];
    assert_eq!(run(sized.into(), apart, slow), (1_200_001, 1));
}

#[test]
fn program_bodies_progress_until_close_and_timeouts() {
    let request = b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";

    let mut big = b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n".to_vec();
    big.extend(core::iter::repeat_n(b'z', 5000));
    let (model, status) = driven(request, peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(big.clone()));
        m.test_response_close = true;
    });
    assert_eq!(status, None);
    let out = client_bytes(&model);
    assert!(out.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert_eq!(out.iter().filter(|&&b| b == b'z').count(), 5000);

    let until_close = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello";
    let (model, status) = driven(request, peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(until_close.to_vec()));
        m.test_response_close = true;
    });
    assert_eq!(status, None);
    assert!(client_bytes(&model).ends_with(b"\r\n\r\n5\r\nhello\r\n0\r\n\r\n"));

    // Соединение клиента остаётся открытым: длину ответа он знает.
    let (model, _) = driven(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(until_close.to_vec()));
        m.test_response_close = true;
    });
    let out = client_bytes(&model);
    assert!(out.windows(28).any(|w| w == b"\r\nTransfer-Encoding: chunked"));
    assert!(out.windows(22).any(|w| w == b"Connection: keep-alive"));

    // Клиент HTTP/1.0 разметки не понимает: тело до закрытия.
    let (model, _) = driven(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n", peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(until_close.to_vec()));
        m.test_response_close = true;
    });
    assert!(client_bytes(&model).ends_with(b"\r\n\r\nhello"));

    let http10 = b"GET / HTTP/1.0\r\nHost: x\r\n\r\n";
    let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    let (model, status) = driven(http10, peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(chunked.to_vec()));
        m.test_response_close = true;
    });
    assert_eq!(status, None);
    let out = client_bytes(&model);
    assert!(out.windows(17).any(|w| w == b"Connection: close"));
    assert!(out.ends_with(b"\r\n\r\nhello"));
    assert!(!out.windows(17).any(|w| w == b"Transfer-Encoding"));

    // Испорченный chunked у HTTP/1.0 (тело без разметки): соединение закрывается.
    let bad_chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nbad\r\n";
    let (model, status) = driven(http10, peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(bad_chunked.to_vec()));
        m.test_response_close = true;
    });
    assert_eq!(status, None);
    assert!(client_bytes(&model).starts_with(b"HTTP/1.1 200 OK\r\n"));

    let no_body = b"HTTP/1.1 204 No Content\r\n\r\nEXTRA";
    let (model, status) = driven(request, peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(no_body.to_vec()));
        m.test_response_close = true;
    });
    assert_eq!(status, None);
    let out = client_bytes(&model);
    assert!(out.starts_with(b"HTTP/1.1 204 No Content\r\n"));
    assert!(!out.windows(5).any(|w| w == b"EXTRA"));

    let excess = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokEXTRA";
    let (model, status) = driven(request, peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(excess.to_vec()));
        m.test_response_close = true;
    });
    assert_eq!(status, None);
    let out = client_bytes(&model);
    assert!(out.ends_with(b"ok"));
    assert!(!out.windows(5).any(|w| w == b"EXTRA"));

    let bad = b"HTTP/1.1 2x0 Nope\r\nContent-Length: 1\r\n\r\nx";
    let (model, status) = driven(request, peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(bad.to_vec()));
        m.test_response_close = true;
    });
    assert_eq!(status, Some(502));
    assert_eq!(
        client_bytes(&model),
        error_response(502, "Bad Gateway", None)
    );

    let server_error = b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n";
    let (model, status) = driven(request, peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(server_error.to_vec()));
        m.test_response_close = true;
    });
    assert_eq!(status, None);
    assert!(client_bytes(&model).starts_with(b"HTTP/1.1 500 Internal Server Error\r\n"));

    // Программа закрыла соединение, не прислав ответ: 502.
    let (model, status) = driven(request, peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(Vec::new()));
        m.test_response_close = true;
    });
    assert_eq!(status, Some(502));
    assert_eq!(
        client_bytes(&model),
        error_response(502, "Bad Gateway", None)
    );

    // Тайм-аут заголовка ответа и жёсткий срок программы: 504.
    let (model, status) = driven(request, peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(Vec::new()));
        m.test_response_close = false;
    });
    assert_eq!(status, Some(504));
    assert_eq!(
        client_bytes(&model),
        error_response(504, "Gateway Timeout", None)
    );

    let (model, status) = driven(request, peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(Vec::new()));
        m.test_response_close = false;
        m.deadline = Some(1_000);
    });
    assert_eq!(status, Some(504));
    assert_eq!(
        client_bytes(&model),
        error_response(504, "Gateway Timeout", None)
    );

    // Уход клиента, пока программа готовит заголовок ответа.
    let (model, status) = driven(request, peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(Vec::new()));
        m.test_response_close = false;
        m.reset_at = 1_000_000;
    });
    assert_eq!(status, None);
    assert!(client_bytes(&model).is_empty());

    // Клиент ушёл, пока программа не досилала тело: ответ считается брошенным.
    let partial = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc";
    let (model, status) = driven(request, peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(partial.to_vec()));
        m.test_response_close = false;
        m.reset_at = 1_000_000;
    });
    assert_eq!(status, None);
    let out = client_bytes(&model);
    assert!(out.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(out.ends_with(b"abc"));
    assert_eq!(metric_count(&model, Metric::AbandonedResponse), 1);

    // Программа не читает запрос: срок записи (504) и уход клиента.
    let post = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nConnection: close\r\n\r\na";
    let (model, status) = driven(post, peer_conn(false), |m| {
        m.connect_stuck_override = true;
    });
    assert_eq!(status, Some(504));
    assert_eq!(
        client_bytes(&model),
        error_response(504, "Gateway Timeout", None)
    );

    let (model, status) = driven(post, peer_conn(false), |m| {
        m.connect_stuck_override = true;
        m.reset_at = 1_000_000;
    });
    assert_eq!(status, None);
    assert!(client_bytes(&model).is_empty());
}

#[test]
fn deadline_of_the_manifest_is_the_one_in_force() {
    use Deadline::{Default, Off, Set};
    let wait = |d: Deadline, route| {
        let w = d.wait(route, 1_000);
        (w.header_ms, w.hard, w.announced_ms)
    };
    assert_eq!(wait(Default(30_000), None), (31_000, true, Some(30_000)));
    assert_eq!(wait(Default(30_000), Some(300_000)), (301_000, true, Some(300_000)));
    assert_eq!(wait(Default(30_000), Some(5_000)), (5_000, false, Some(5_000)));
    assert_eq!(wait(Set(600_000), None), (601_000, true, Some(600_000)));
    assert_eq!(wait(Set(3_000), Some(300_000)), (4_000, true, Some(3_000)));
    assert_eq!(wait(Set(600_000), Some(300_000)), (300_000, false, Some(300_000)));
    assert_eq!(wait(Off, None), (WAIT_MOST_MS, true, None));
    assert_eq!(wait(Off, Some(300_000)), (300_000, false, None));

    // Программа молчит: когда клиент получает 504.
    let get = b"GET /d HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let silent = |deadline, default, mode| {
        let (model, status) = driven(get, peer_conn(false), |m| {
            m.test_response = RefCell::new(Some(Vec::new()));
            m.test_response_close = false;
            m.deadline = deadline;
            m.deadline_default = default;
            m.domains = mode != 0;
            m.domain_mode = Some(mode);
            m.cfg.max_body = None;
        });
        assert_eq!(status, Some(504));
        model.now.get() / 1_000
    };
    let near = |ms: u64, want: u64| assert!((want..want + 1_000).contains(&ms), "{ms} ms, not {want}");
    near(silent(Some(300_000), false, 0), 300_500);
    near(silent(None, false, 0), WAIT_MOST_MS);
    near(silent(Some(1_000), true, 5), u64::from(ROUTE_MS) + 500);
    near(silent(Some(1_000), false, 5), 1_500);
}

#[test]
fn domain_decisions_headers_and_file_yield() {
    let get = b"GET /d HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";

    let (model, status) = driven(get, peer_conn(false), |m| {
        m.domains = true;
        m.domain_mode = Some(0);
    });
    assert_eq!(status, None);
    assert!(client_bytes(&model).is_empty());
    assert_eq!(
        model.routed_client.get(),
        Some((peer_conn(false).peer, false))
    );

    let (model, status) = driven(get, peer_conn(false), |m| {
        m.domains = true;
        m.domain_mode = Some(1);
    });
    assert_eq!(status, None);
    assert_eq!(
        client_bytes(&model),
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    );
    assert!(model.conns.borrow().is_empty());

    let two = b"GET /1 HTTP/1.1\r\nHost: x\r\n\r\nGET /2 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let (model, status) = driven(two, peer_conn(false), |m| {
        m.domains = true;
        m.domain_mode = Some(2);
    });
    assert_eq!(status, None);
    let out = client_bytes(&model);
    assert_eq!(
        out.windows(15).filter(|w| *w == b"HTTP/1.1 200 OK").count(),
        2
    );

    let (model, status) = driven(get, peer_conn(false), |m| {
        m.domains = true;
        m.domain_mode = Some(3);
        m.yield_override = Some(true);
    });
    assert_eq!(status, None);
    let out = client_bytes(&model);
    assert!(out.windows(17).any(|w| w == b"Connection: close"));
    assert!(out.ends_with(b"file\n"));
    assert_eq!(model.open.borrow().holds, 0);

    let (model, status) = driven(get, peer_conn(false), |m| {
        m.domains = true;
        m.domain_mode = Some(4);
    });
    assert_eq!(status, None);
    let out = client_bytes(&model);
    assert!(out.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(!out.ends_with(b"file\n"));

    let post = b"POST /d HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc";
    let (model, status) = driven(post, peer_conn(false), |m| {
        m.domains = true;
        m.domain_mode = Some(5);
    });
    assert_eq!(status, Some(413));
    assert_eq!(
        client_bytes(&model),
        error_response(413, "Content Too Large", None)
    );
    assert!(model.conns.borrow().is_empty());

    let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Default: from-up\r\n\r\n";
    let (model, status) = driven(get, peer_conn(false), |m| {
        m.domains = true;
        m.domain_mode = Some(6);
        m.test_response = RefCell::new(Some(raw.to_vec()));
        m.test_response_close = true;
    });
    assert_eq!(status, None);
    let out = client_bytes(&model);
    assert!(out.windows(13).any(|w| w == b"X-Domain: d\r\n"));
    assert!(out.windows(18).any(|w| w == b"X-Default: from-up"));
    assert!(!out.windows(13).any(|w| w == b"X-Default: 1"));
}

/// Страница владельца заменяет только короткий ответ входной точки и только у
/// запроса, чей домен уже выбран.
#[test]
fn error_pages_replace_short_answers() {
    let get = b"GET /d HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let head = b"HEAD /d HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let answer = |request: &'static [u8], mode, up: &'static [u8]| {
        let (model, _) = driven(request, peer_conn(false), |m| {
            m.domains = true;
            m.domain_mode = Some(mode);
            m.error_page = Some(b"<h1>later</h1>");
            m.test_response = RefCell::new(Some(up.to_vec()));
            m.test_response_close = true;
        });
        String::from_utf8(client_bytes(&model)).unwrap()
    };
    let bad = answer(get, 6, b"nonsense\r\n\r\n");
    assert!(bad.starts_with("HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/html"), "{bad}");
    assert!(bad.contains("Cache-Control: no-store\r\n") && bad.ends_with("\r\n\r\n<h1>later</h1>"), "{bad}");
    let bad = answer(head, 6, b"nonsense\r\n\r\n");
    assert!(bad.contains("Content-Length: 14\r\n") && bad.ends_with("\r\n\r\n"), "{bad}");
    let busy = answer(get, 7, b"");
    assert!(busy.starts_with("HTTP/1.1 429 ") && busy.contains("Retry-After: 1\r\n"), "{busy}");
    assert!(busy.ends_with("<h1>later</h1>"), "{busy}");
    // Ошибка самой программы — её ответ.
    let own = answer(get, 6, b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 3\r\n\r\nown");
    assert!(own.starts_with("HTTP/1.1 503") && own.ends_with("own"), "{own}");
    // Второй запрос соединения не разобран: чужая страница ему не достаётся.
    let two = answer(b"GET /d HTTP/1.1\r\nHost: x\r\n\r\nGET /d HTTP/9\r\n\r\n", 2, b"");
    assert!(two.contains("HTTP/1.1 505 ") && !two.contains("later"), "{two}");
}

/// «Машина жива» не зависит от программ, сертификатов, тома и кучи: по этому
/// адресу облако решает, заменять ли машину.
#[test]
fn alive_answers_when_the_machine_is_unhealthy() {
    let requests = b"GET /.wsos/alive HTTP/1.1\r\nHost: x\r\n\r\n\
HEAD /.wsos/alive HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let ok: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nContent-Length: 3\r\n\r\nok\n\
HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nContent-Length: 3\r\nConnection: close\r\n\r\n";
    let (model, status) = driven(requests, peer_conn(false), |m| {
        m.domains = true;
        m.healthy_override = Some(false);
        m.heap_low_override = Some(true);
    });
    assert_eq!(status, None);
    assert_eq!(model.routed_client.get(), None);
    assert!(model.conns.borrow().is_empty());
    assert_eq!(client_bytes(&model), ok);

    // Здоровье при той же куче — по-прежнему 503.
    let health = b"GET /.wsos/healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let (_, status) = driven(health, peer_conn(false), |m| m.heap_low_override = Some(true));
    assert_eq!(status, Some(503));
}

#[cfg(test)]
fn metric_count(w: &World, metric: Metric) -> usize {
    w.metrics.borrow().iter().filter(|&&m| m == metric).count()
}

#[test]
fn healthz_fallback_head_and_trace() {
    let post = b"POST /.wsos/healthz HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nConnection: close\r\n\r\nz";
    let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let (model, status) = driven(post, peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(raw.to_vec()));
        m.test_response_close = true;
        m.traced = true;
    });
    assert_eq!(status, None);
    let out = client_bytes(&model);
    assert!(out.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(out.ends_with(b"\r\n\r\nok"));
    let trace = b"X-Request-ID: 07070707070707070707070707070707";
    assert!(out.windows(trace.len()).any(|w| w == trace));
    assert_eq!(model.app_reqs.borrow().len(), 1);
    assert_eq!(model.app_reqs.borrow()[0].body, b"z");

    // HEAD с ошибкой до ответа: тело ошибки не отправляется.
    let head = b"HEAD /x HTTP/1.1\r\nHost: x\r\nContent-Length: 5000\r\nConnection: close\r\n\r\n";
    let (model, status) = driven(head, peer_conn(false), |_| {});
    assert_eq!(status, Some(413));
    let mut expected = error_response(413, "Content Too Large", None);
    let end = expected.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    expected.truncate(end);
    assert_eq!(client_bytes(&model), expected);
    assert_eq!(metric_count(&model, Metric::Rejected), 1);
    assert_eq!(metric_count(&model, Metric::BodyTooLarge), 1);
}

#[test]
fn fragmented_proxy_headers_and_terminator_guards() {
    let addr = IpAddr::from([203, 0, 113, 7]);
    let peer = IpAddr::from([192, 0, 2, 10]);
    let request = b"GET / HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n";
    let terminator = Conn {
        peer,
        port: PORT,
        from_terminator: true,
        from_proxy: false,
    };

    // Терминатор: PROXY v1 приходит по частям.
    let mut wire = b"PROXY TCP4 203.0.113.7 198.51.100.1 4711 443\r\n".to_vec();
    wire.extend_from_slice(request);
    let chunks = VecDeque::from([
        (0, wire[..10].to_vec()),
        (0, wire[10..25].to_vec()),
        (0, wire[25..].to_vec()),
    ]);
    let (model, status) = driven(&wire, terminator, |m| {
        m.domains = true;
        m.chunks = RefCell::new(chunks);
    });
    assert_eq!(status, None);
    assert!(client_bytes(&model).starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert_eq!(model.routed_client.get(), Some((addr, true)));

    // Терминатор: PROXY v2 с ALPN h2 по частям.
    let v2 = wsos_http1::proxy_v2_tls(
        (addr, 4711),
        ([198, 51, 100, 1].into(), 443),
        Some("example.test"),
        &wsos_http1::ProxyTls {
            alpn: Some(b"h2"),
            version: Some("TLSv1.3"),
            conn: 42,
            client_key: None,
        },
    );
    let mut wire = v2;
    wire.extend_from_slice(request);
    let chunks = VecDeque::from([(0, wire[..20].to_vec()), (0, wire[20..].to_vec())]);
    let (model, status) = driven(&wire, terminator, |m| {
        m.domains = true;
        m.chunks = RefCell::new(chunks);
    });
    assert_eq!(status, None);
    assert!(client_bytes(&model).starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert_eq!(model.routed_client.get(), Some((addr, true)));
    assert_eq!(metric_count(&model, Metric::H2Conns), 1);
    assert_eq!(metric_count(&model, Metric::H2Streams), 1);

    // Терминатор без PROXY: соединение закрывается молча и учитывается.
    let (model, status) = driven(request, terminator, |m| m.domains = true);
    assert_eq!(status, None);
    assert!(client_bytes(&model).is_empty());
    assert_eq!(model.routed_client.get(), None);
    assert_eq!(metric_count(&model, Metric::ProxyRejected), 1);

    // Балансировщик: PROXY v2 приходит частями после подписи.
    let lb_conn = peer_conn(true);
    let spoof = b"GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 6.6.6.6\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n";
    let addr = IpAddr::from([203, 0, 113, 8]);
    let v2 = wsos_http1::proxy_v2_tls(
        (addr, 4712),
        ([198, 51, 100, 1].into(), 443),
        None,
        &wsos_http1::ProxyTls {
            version: Some("TLSv1.3"),
            ..Default::default()
        },
    );
    let mut wire = v2;
    wire.extend_from_slice(spoof);
    let chunks = VecDeque::from([
        (0, wire[..12].to_vec()),
        (0, wire[12..30].to_vec()),
        (0, wire[30..].to_vec()),
    ]);
    let (model, status) = driven(&wire, lb_conn, |m| {
        m.domains = true;
        m.chunks = RefCell::new(chunks);
    });
    assert_eq!(status, None);
    assert_eq!(model.routed_client.get(), Some((addr, true)));
}

/// Программа ответила до конца тела и больше его не берёт: клиент получает её
/// ответ, а остаток тела за следующий запрос не принимается.
#[test]
fn an_early_answer_reaches_the_client() {
    const REFUSAL: &[u8] = b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 3\r\n\r\nbig";
    let rest = b"GET /inside HTTP/1.1\r\nHost: x\r\n\r\n";
    // Начало тела ждут до программы: ответ посреди тела бывает у длинного.
    let start = "a".repeat(crate::UPLOAD_CHUNK);
    let length = format!(
        "POST /up HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{start}",
        start.len() + 2 * rest.len()
    );
    let chunked = "POST /up HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n";
    let sent = |head: &str, answer: &[u8], closes: bool| {
        let part = if head.contains("chunked") {
            [format!("{:x}\r\n", rest.len()).as_bytes(), rest, b"\r\n"].concat()
        } else {
            rest.to_vec()
        };
        let chunks = VecDeque::from([
            (0, head.as_bytes().to_vec()),
            (1_000, part.clone()),
            (2_000, part),
        ]);
        driven(b"", peer_conn(false), |m| {
            m.chunks = RefCell::new(chunks);
            m.early_answer = RefCell::new(Some((head.len(), answer.to_vec(), closes)));
            m.cfg.max_body = None;
        })
    };
    for head in [length.as_str(), chunked] {
        for closes in [true, false] {
            let (model, status) = sent(head, REFUSAL, closes);
            let out = client_bytes(&model);
            let text = String::from_utf8_lossy(&out);
            assert_eq!(status, None, "{text}");
            assert!(out.starts_with(b"HTTP/1.1 413 "), "{text}");
            assert!(text.contains("\r\nConnection: close\r\n"), "{text}");
            assert!(out.ends_with(b"\r\n\r\nbig"), "{text}");
            assert_eq!(text.matches("HTTP/1.1 ").count(), 1, "{text}");
            assert!(model.app_reqs.borrow().is_empty());
            assert!(model.idle.borrow().is_empty());
            assert_eq!(metric_count(&model, Metric::UpstreamErrors), 0);

            // Ответа нет или он неполон: ошибка прежняя.
            for answer in [&b""[..], b"HTTP/1.1 413 Con"] {
                let (model, status) = sent(head, answer, closes);
                assert_eq!(status, Some(if closes { 502 } else { 504 }));
                // Закрыла посреди чужого тела — не сбой экземпляра, не читает — сбой.
                let blamed = if closes { vec![] } else { vec![false] };
                assert_eq!(*model.suspects.borrow(), blamed, "{head:.60}");
                assert_eq!(metric_count(&model, Metric::UpstreamErrors), 1);
            }
        }
    }
}

/// Прощальный ответ в свободном соединении — не на новый запрос: тот
/// повторяется на новом соединении.
#[test]
fn a_farewell_in_an_idle_connection_is_not_the_answer() {
    let two = b"POST /1 HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n\r\naPOST /2 HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nConnection: close\r\n\r\nb";
    let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let (model, status) = driven(two, peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(raw.to_vec()));
        m.idle_fail_override = Some(1);
        m.idle_answer = Some(b"HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\n\r\n".to_vec());
    });
    assert_eq!(status, None);
    let out = client_bytes(&model);
    let text = String::from_utf8_lossy(&out);
    assert_eq!(text.matches("HTTP/1.1 200 OK").count(), 2, "{text}");
    assert_eq!(metric_count(&model, Metric::UpstreamRetried), 1);
    assert_eq!(model.app_reqs.borrow().len(), 2);
}

#[test]
fn request_body_framing_expect_and_limits() {
    let expect = b"POST /up HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc";
    let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let (model, status) = driven(expect, peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(raw.to_vec()));
        m.test_response_close = true;
    });
    assert_eq!(status, None);
    let out = client_bytes(&model);
    assert!(out.starts_with(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n"));
    assert!(out.ends_with(b"\r\n\r\nok"));
    assert_eq!(model.app_reqs.borrow().len(), 1);
    assert_eq!(model.app_reqs.borrow()[0].body, b"abc");

    // Испорченное тело chunked: 400, до программы текст не доходит.
    let bad = b"POST /bad HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nzz\r\nbad\r\n0\r\n\r\n";
    let (model, status) = driven(bad, peer_conn(false), |_| {});
    assert_eq!(status, Some(400));
    assert_eq!(
        client_bytes(&model),
        error_response(400, "Bad Request", None)
    );
    assert!(model.app_reqs.borrow().is_empty());

    // Тело chunked сверх предела блока домена: 413 и счётчик.
    let big = format!(
        "POST /big HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        3000,
        "a".repeat(3000),
        3000,
        "b".repeat(3000)
    );
    let (model, status) = driven(big.as_bytes(), peer_conn(false), |_| {});
    assert_eq!(status, Some(413));
    assert_eq!(
        client_bytes(&model),
        error_response(413, "Content Too Large", None)
    );
    assert_eq!(metric_count(&model, Metric::BodyTooLarge), 1);

    // Оборванное тело chunked до конца сообщения: соединение закрывается молча.
    let truncated = b"POST /trunc HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nab";
    let (model, status) = driven(truncated, peer_conn(false), |_| {});
    assert_eq!(status, None);
    assert!(client_bytes(&model).is_empty());
    assert!(model.app_reqs.borrow().is_empty());
}

#[test]
fn upstream_connection_errors_and_queue_cancellation() {
    let request = b"GET /x HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";

    let (model, status) = driven(request, peer_conn(false), |m| {
        m.connect_fail_override = Some(1);
    });
    assert_eq!(status, Some(502));
    assert_eq!(
        client_bytes(&model),
        error_response(502, "Bad Gateway", None)
    );
    assert_eq!(metric_count(&model, Metric::UpstreamErrors), 1);
    assert_eq!(model.outcomes.take(), [Outcome::Failed]);

    let (model, status) = driven(request, peer_conn(false), |m| {
        m.connect_fail_override = Some(2);
    });
    assert_eq!(status, Some(503));
    // Места не нашлось до программы: автомат её за это не закрывает.
    assert_eq!(model.outcomes.take(), [Outcome::Ignore]);
    assert_eq!(
        client_bytes(&model),
        error_response(503, "Service Unavailable", Some(1))
    );

    let (model, status) = driven(request, peer_conn(false), |m| {
        m.acquire_fail_override = Some(7);
    });
    assert_eq!(status, Some(503));
    assert_eq!(
        client_bytes(&model),
        error_response(503, "Service Unavailable", Some(7))
    );

    // Клиент ушёл, пока ждал очереди контура.
    let (model, status) = driven(request, peer_conn(false), |m| {
        m.acquire_wait_us_override = Some(1_000_000);
        m.reset_at = 500_000;
    });
    assert_eq!(status, None);
    assert!(client_bytes(&model).is_empty());
    assert_eq!(model.routed_client.get(), None);
    assert!(model.conns.borrow().is_empty());
    assert_eq!(metric_count(&model, Metric::AbandonedQueued), 1);

    // Клиент ушёл, пока ждал чужой промах кэша.
    let (model, status) = driven(request, peer_conn(false), |m| {
        m.cache = true;
        m.cache_wait_us_override = Some(1_000_000);
        m.reset_at = 500_000;
    });
    assert_eq!(status, None);
    assert!(client_bytes(&model).is_empty());
    assert!(model.conns.borrow().is_empty());
    assert_eq!(metric_count(&model, Metric::AbandonedQueued), 1);
}

#[test]
fn informational_chunked_and_truncated_bodies() {
    let request = b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";

    let both = b"HTTP/1.1 103 Early Hints\r\nLink: </a>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let (model, status) = driven(request, peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(both.to_vec()));
        m.test_response_close = true;
    });
    assert_eq!(status, None);
    let out = client_bytes(&model);
    assert!(out.starts_with(b"HTTP/1.1 103 Early Hints\r\n"));
    assert!(out.windows(15).any(|w| w == b"HTTP/1.1 200 OK"));
    assert!(out.ends_with(b"\r\n\r\nok"));
    assert_eq!(metric_count(&model, Metric::Responses), 1);
    assert_eq!(metric_count(&model, Metric::Responses5xx), 0);

    let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    let (model, status) = driven(request, peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(chunked.to_vec()));
        m.test_response_close = true;
    });
    assert_eq!(status, None);
    let out = client_bytes(&model);
    assert!(out.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(out.windows(5).any(|w| w == b"hello"));

    // Программа объявила 10 байт, отдала 3 и закрыла соединение: клиент
    // получает начало тела, без ответа-ошибки (ответ уже начат).
    let short = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc";
    let (model, status) = driven(request, peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(short.to_vec()));
        m.test_response_close = true;
    });
    assert_eq!(status, None);
    let out = client_bytes(&model);
    assert!(out.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(out.ends_with(b"abc"));

    // Лишние байты к ответу на HEAD: тело не уходит клиенту, соединение с
    // программой не переиспользуется.
    let head = b"HEAD / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let head_raw = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
    let (model, status) = driven(head, peer_conn(false), |m| {
        m.test_response = RefCell::new(Some(head_raw.to_vec()));
        m.test_response_close = true;
    });
    assert_eq!(status, None);
    let out = client_bytes(&model);
    assert!(out.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(!out.windows(3).any(|w| w == b"abc"));
}

#[test]
fn header_timeouts_pressure_and_keepalive_idle() {
    // Заголовок запроса не дошёл за общий срок.
    let (model, status) = driven(b"GET / HT", peer_conn(false), |m| {
        m.end = ClientEnd::Hang;
    });
    assert_eq!(status, None);
    assert!(client_bytes(&model).is_empty());
    assert_eq!(model.now.get(), 5_000_000);

    // Не пришло ни байта: запрос мог потеряться в сети. Под давлением — нет.
    for (pressure, waited) in [(false, 15_000_000), (true, 1_000_000)] {
        let (model, status) = driven(b"", peer_conn(false), |m| {
            m.chunks.borrow_mut().clear();
            m.end = ClientEnd::Hang;
            m.pressure = pressure;
        });
        assert_eq!(status, None);
        assert!(client_bytes(&model).is_empty());
        assert_eq!(model.now.get(), waited);
    }

    // Под давлением срок заголовка короче.
    let (model, status) = driven(b"GET / HT", peer_conn(false), |m| {
        m.end = ClientEnd::Hang;
        m.pressure = true;
    });
    assert_eq!(status, None);
    assert!(client_bytes(&model).is_empty());
    assert_eq!(model.now.get(), 1_000_000);

    // Keep-alive: второй запрос не пришёл — простой до срока.
    let first = b"GET /1 HTTP/1.1\r\nHost: x\r\n\r\n";
    let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let (model, status) = driven(first, peer_conn(false), |m| {
        m.end = ClientEnd::Hang;
        m.test_response = RefCell::new(Some(raw.to_vec()));
        m.test_response_close = false;
    });
    assert_eq!(status, None);
    let out = client_bytes(&model);
    assert!(out.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(out.ends_with(b"ok"));
    assert!(model.now.get() >= 20_000_000);

    // При давлении простой не ждётся: сразу короткий срок заголовка.
    let (model, status) = driven(first, peer_conn(false), |m| {
        m.end = ClientEnd::Hang;
        m.pressure = true;
        m.test_response = RefCell::new(Some(raw.to_vec()));
        m.test_response_close = false;
    });
    assert_eq!(status, None);
    assert!(client_bytes(&model).starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert_eq!(model.now.get(), 1_000_000);
}

#[test]
fn explain_prints_scenario_and_client_output() {
    let text = explain(&[]);
    assert!(text.starts_with("mode 0x00:"));
    assert!(text.contains("--- client sent"));
    assert!(text.contains("--- client got:"));
    assert!(text.contains("HTTP/1.1 200 OK"));
}

/// Ответ, который увидел клиент.
struct Seen {
    status: u16,
    app: Option<Vec<u8>>,
    close: bool,
    complete: bool,
}

/// Значение поля ответа.
fn field<'a>(resp: &'a Response, head: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    resp.fields(head)
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
}

fn verify(w: &World, status: Option<u16>) {
    if let Some(v) = w.violation.borrow().as_ref() {
        panic!("{v}");
    }
    let open = w.open.borrow();
    assert!(
        open.flights == 0
            && open.instances == 0
            && open.fills == 0
            && open.slots == 0
            && open.holds == 0,
        "resources not returned at the end of the connection: {open:?}"
    );
    drop(open);
    // С доменами предел тела у блока свой (или нет): эталон — без предела,
    // живость там не проверяется.
    let (refs, rejected) = reference(
        &w.stream,
        w.from_terminator,
        if w.domains { u64::MAX } else { MAX_BODY },
    );
    let unique = refs
        .iter()
        .enumerate()
        .all(|(i, r)| refs[..i].iter().all(|o| o.target != r.target));
    let app_reqs = w.app_reqs.borrow();
    let app_resps = w.app_resps.borrow();

    // Программа получила только запросы клиента, с тем же методом и телом.
    if unique {
        for a in app_reqs.iter() {
            let r = refs
                .iter()
                .find(|r| r.target == a.target)
                .unwrap_or_else(|| {
                    panic!(
                        "program got a request the client did not send: {:?} on connection {}",
                        String::from_utf8_lossy(&a.target),
                        a.conn
                    )
                });
            assert_eq!(
                a.method,
                r.method,
                "method of {:?} changed",
                String::from_utf8_lossy(&a.target)
            );
            assert!(
                r.complete && a.body == r.body,
                "body of {:?} changed: {} bytes forwarded, {} sent",
                String::from_utf8_lossy(&a.target),
                a.body.len(),
                r.body.len()
            );
            let times = app_reqs.iter().filter(|o| o.target == a.target).count();
            let safe = matches!(a.method, Method::Get | Method::Head | Method::Options);
            assert!(
                times <= if safe { 2 } else { 1 },
                "{:?} {:?} reached the program {times} times",
                a.method,
                String::from_utf8_lossy(&a.target)
            );
        }
    }

    // Клиент получил корректные ответы по порядку запросов.
    let out = w.client_out.borrow();
    let mut pos = 0;
    let mut seen: Vec<Seen> = Vec::new();
    let mut tunnel = false;
    while pos < out.len() {
        let k = seen.len();
        let rest = &out[pos..];
        let n = match wsos_http1::head_len(rest) {
            Ok(Some(n)) => n,
            Ok(None) => {
                seen.push(Seen {
                    status: 0,
                    app: None,
                    close: true,
                    complete: false,
                });
                break;
            }
            Err(e) => panic!(
                "client got a malformed response head ({e:?}): {:?}",
                String::from_utf8_lossy(rest)
            ),
        };
        let method = refs.get(k).map_or(Method::Get, |r| r.method);
        let websocket = refs.get(k).is_some_and(|r| r.websocket);
        let head = &rest[..n];
        let resp = if websocket {
            wsos_http1::parse_response_websocket(head)
        } else {
            wsos_http1::parse_response(head, method)
        }
        .unwrap_or_else(|_| {
            panic!(
                "client got an unparsable response to request {k}: {:?}",
                String::from_utf8_lossy(head)
            )
        });
        let app = field(&resp, head, b"x-app").map(<[u8]>::to_vec);
        pos += n;
        if resp.switching {
            assert!(websocket, "101 on a request that is not a WebSocket");
            tunnel = true;
            seen.push(Seen {
                status: 101,
                app,
                close: true,
                complete: true,
            });
            break;
        }
        if resp.informational() {
            if resp.status == 100 {
                assert!(
                    refs.get(k).is_some_and(|r| r.expect),
                    "100 Continue on request {k} without Expect"
                );
            } else {
                assert!(app.is_some(), "1xx not from the program on request {k}");
            }
            continue;
        }
        let http10 = refs.get(k).is_some_and(|r| r.http10);
        assert!(
            !(http10 && resp.body == Body::Chunked),
            "chunked response to the HTTP/1.0 request {k}"
        );
        assert!(
            http10 || app.is_none() || resp.body != Body::UntilClose,
            "response to the HTTP/1.1 request {k} has no end marker"
        );
        let rest = &out[pos..];
        let (body, complete) = match resp.body {
            Body::None => (&rest[..0], true),
            Body::Length(l) => {
                let l = usize::try_from(l).unwrap_or(usize::MAX);
                if rest.len() < l {
                    (rest, false)
                } else {
                    (&rest[..l], true)
                }
            }
            Body::Chunked => match Chunked::new().feed(rest) {
                Ok(Some(e)) => (&rest[..e], true),
                Ok(None) => (rest, false),
                Err(_) => panic!("client got a broken chunked body on request {k}"),
            },
            // Обрыв программы посреди тела клиент HTTP/1.0 от конца не отличит:
            // разметки у него нет.
            Body::UntilClose => (rest, !(http10 && w.faults.get())),
        };
        pos += body.len();
        if let Some(target) = &app {
            let r = refs.get(k).unwrap_or_else(|| {
                panic!(
                    "program response at position {k}, but the client sent {} requests",
                    refs.len()
                )
            });
            assert!(
                *target == r.target,
                "response to {:?} delivered as the answer to request {k} ({:?})",
                String::from_utf8_lossy(target),
                String::from_utf8_lossy(&r.target)
            );
            // Сверка тела — по пути: только если пути запросов не повторяются.
            if complete && unique {
                let sent = app_resps
                    .iter()
                    .rev()
                    .find(|a| a.target == *target)
                    .expect("program response recorded");
                // Клиенту HTTP/1.0 тело chunked — без разметки.
                let unchunked = || {
                    let mut data = Vec::new();
                    Chunked::new()
                        .feed_with(&sent.body, |d| data.extend_from_slice(d))
                        .ok()
                        .flatten()
                        .map(|_| data)
                };
                // Тело до закрытия клиенту HTTP/1.1 размечает входная точка.
                let rechunked = || {
                    let mut data = Vec::new();
                    Chunked::new()
                        .feed_with(body, |d| data.extend_from_slice(d))
                        .is_ok_and(|end| end == Some(body.len()))
                        && data == sent.body
                };
                let same = if sent.until_close && resp.body == Body::Chunked {
                    rechunked()
                } else {
                    sent.body == body || (http10 && unchunked().is_some_and(|d| d == body))
                };
                assert!(
                    same,
                    "body of the response to {:?} changed: {} bytes, the program sent {}",
                    String::from_utf8_lossy(target),
                    body.len(),
                    sent.body.len()
                );
            }
        } else if field(&resp, head, b"x-cache").is_some() {
            // `HEAD` (и `304`) — без тела.
            let want: &[u8] = match resp.body {
                Body::None => b"",
                _ => b"hit\n",
            };
            assert!(!complete || body == want, "cache hit body changed");
        }
        seen.push(Seen {
            status: resp.status,
            app,
            close: resp.upstream_close,
            complete,
        });
        if resp.upstream_close || !complete {
            break;
        }
    }
    assert!(
        tunnel || pos == out.len(),
        "client got {} bytes after the connection was to close: {:?}",
        out.len() - pos,
        String::from_utf8_lossy(&out[pos..])
    );
    if let (Some(status), Some(last)) = (status, seen.last())
        && w.now.get() < w.reset_at
    {
        assert_eq!(last.status, status, "error response is not the last one");
    }

    // Кэш: только полностью полученное тело того же ответа.
    for (target, data) in w.stored.borrow().iter().filter(|_| unique) {
        assert!(
            app_resps
                .iter()
                .any(|a| a.target == *target && a.body == *data),
            "cache stored a body the program did not send for {:?} ({} bytes)",
            String::from_utf8_lossy(target),
            data.len()
        );
    }

    // Живость в сценарии без сбоев (пути запросов не повторяются).
    if w.faults.get() || !unique {
        return;
    }
    let done = refs.iter().take_while(|r| r.complete).count();
    for (k, r) in refs[..done].iter().enumerate() {
        let s = seen.get(k).unwrap_or_else(|| {
            panic!(
                "no response to request {k} {:?} {:?} (got {} responses)",
                r.method,
                String::from_utf8_lossy(&r.target),
                seen.len()
            )
        });
        assert!(s.complete, "response to request {k} is cut short");
        assert!(
            s.app.as_ref() == Some(&r.target),
            "request {k} answered with status {} not by the program",
            s.status
        );
        if s.close {
            let until_close = app_resps
                .iter()
                .rev()
                .find(|a| a.target == r.target)
                .is_some_and(|a| r.http10 && (a.until_close || a.chunked));
            assert!(
                !r.keep_alive || r.websocket || until_close,
                "connection closed after request {k} without a reason"
            );
            return;
        }
    }
    if let Some(code) = rejected {
        let s = seen
            .get(done)
            .unwrap_or_else(|| panic!("no {code} response to the rejected request {done}"));
        assert_eq!(
            s.status, code,
            "rejected request {done} answered with {} instead of {code}",
            s.status
        );
        assert_eq!(seen.len(), done + 1, "responses after a rejected request");
    } else {
        assert_eq!(seen.len(), done, "more responses than complete requests");
    }
}
