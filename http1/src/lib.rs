//! HTTP/1.1 на входной точке WS-OS: строгий разбор заголовков запроса и
//! ответа, перезапись их для апстрима и клиента, поиск конца тела.
//!
//! Входная точка ядра (`kernel/src/gateway.rs`) стоит между клиентом и
//! приложением (Bun на 127.0.0.1). Опасная ошибка прокси — разное понимание
//! границ сообщения у него и у апстрима (контрабанда запросов). Поэтому
//! разбор отвергает всё неоднозначное (голый LF, перенос строки заголовка,
//! `Content-Length` вместе с `Transfer-Encoding`, повторный или нечисловой
//! `Content-Length`, кодирование, отличное от одного `chunked`), а
//! перезаписанный заголовок разбирается так же, как исходный: это
//! проверяет [`check`] на случайных входах.
//!
//! Тело не перекодируется: байты тела идут как есть, а [`Chunked`] только
//! находит, где кончается тело в формате chunked.

#![no_std]

extern crate alloc;

mod chunked;
mod exchange;
mod proxy;

#[cfg(feature = "check")]
pub mod check;

pub use chunked::{Chunked, ChunkedError};
pub use exchange::{Exchanges, redirect_path};
pub use proxy::{
    MAX_PROXY_V2, PP2_SUBTYPE_SSL_VERSION, PP2_TYPE_ALPN, PP2_TYPE_AUTHORITY, PP2_TYPE_CLIENT_KEY, PP2_TYPE_SSL,
    PP2_TYPE_UNIQUE_ID, PROXY_V2_SIGNATURE, ProxyHeader, ProxyTls, parse_proxy_v1, parse_proxy_v2,
    proxy_v2, proxy_v2_tls, proxy_v2_tlv,
};

use alloc::string::String;
use alloc::vec::Vec;

/// Предел заголовка запроса или ответа вместе с пустой строкой, байт. Столько
/// же берёт Node и объявляет клиенту HTTP/2 (`h2`, `max_list`): браузер с
/// двумя токенами в cookie и аналитикой в 8 КиБ не укладывался.
pub const MAX_HEAD: usize = 16 * 1024;
/// Запас на строки, которые добавляет перезапись (`X-Forwarded-For`,
/// `X-Forwarded-Proto`, `X-WSOS-Deadline`, `Upgrade`, `Connection`, `Host` у
/// HTTP/1.0, трассировку): перезаписанный заголовок разбирается тем же кодом.
pub const REWRITE_SLACK: usize = 320;
/// Предел числа полей заголовка (без строки запроса): проверяет
/// [`head_len`], разбор допускает ещё [`REWRITE_LINES`].
pub const MAX_HEADERS: usize = 100;
/// Сколько строк добавляет перезапись.
pub const REWRITE_LINES: usize = 8;
/// Запас ответа, прошедшего входную точку: она добавляет к заголовку
/// программы защитные заголовки, до 16 `add_header` по 1 КиБ значения и
/// трассировку. Кто разбирает такой ответ (HTTP/2 в терминаторе TLS), —
/// с этим запасом: иначе ответ у предела давал бы 502 (аудит 2026-12-16,
/// L6).
pub const GATEWAY_SLACK: usize = 20 * 1024;
/// Сколько строк добавляет входная точка к ответу.
pub const GATEWAY_LINES: usize = 32;
/// Предел `Content-Length` (2^53: дальше теряется точность у клиентов на JS).
pub const MAX_CONTENT_LENGTH: u64 = 1 << 53;

/// Как определяется конец тела.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body {
    /// Тела нет.
    None,
    /// Ровно столько байт.
    Length(u64),
    /// `Transfer-Encoding: chunked`: конец находит [`Chunked`].
    Chunked,
    /// До закрытия соединения (только ответ).
    UntilClose,
}

/// Почему запрос отвергнут: код ответа клиенту.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    /// 400: синтаксис или неоднозначная длина тела.
    BadRequest,
    /// 431: заголовок длиннее [`MAX_HEAD`] или строк больше [`MAX_HEADERS`].
    TooLarge,
    /// 501: `Transfer-Encoding` не `chunked`, `Upgrade` не на WebSocket,
    /// неизвестный метод.
    NotImplemented,
    /// 505: версия не 1.0 и не 1.1.
    Version,
    /// 417: `Expect` не `100-continue`.
    Expectation,
}

impl Reject {
    pub fn status(self) -> u16 {
        match self {
            Reject::BadRequest => 400,
            Reject::TooLarge => 431,
            Reject::NotImplemented => 501,
            Reject::Version => 505,
            Reject::Expectation => 417,
        }
    }

    pub fn reason(self) -> &'static str {
        match self {
            Reject::BadRequest => "Bad Request",
            Reject::TooLarge => "Request Header Fields Too Large",
            Reject::NotImplemented => "Not Implemented",
            Reject::Version => "HTTP Version Not Supported",
            Reject::Expectation => "Expectation Failed",
        }
    }
}

/// Длина заголовка вместе с пустой строкой (`\r\n\r\n`), если он уже весь в
/// `buf`. `Err` — заголовок не уместится в [`MAX_HEAD`] или в
/// [`MAX_HEADERS`] полей, или в нём голый LF.
pub fn head_len(buf: &[u8]) -> Result<Option<usize>, Reject> {
    HeadScan::default().scan(buf)
}

/// [`head_len`] для заголовка, который дочитывают: помнит, что уже проверено,
/// и каждый байт смотрит один раз, как бы мелко клиент его ни дробил.
#[derive(Debug, Clone, Default)]
pub struct HeadScan {
    /// Байты `..pos` проверены: голых LF и конца заголовка в них нет.
    pos: usize,
    /// Строк в них.
    lines: usize,
    /// Ответ, прошедший входную точку: пределы с [`GATEWAY_SLACK`] и
    /// [`GATEWAY_LINES`].
    gateway: bool,
}

impl HeadScan {
    /// Для ответа, прошедшего входную точку.
    pub fn after_gateway() -> Self {
        Self {
            gateway: true,
            ..Self::default()
        }
    }

    /// Наибольший заголовок и наибольшее число полей.
    fn limits(&self) -> (usize, usize) {
        if self.gateway {
            (MAX_HEAD + GATEWAY_SLACK, MAX_HEADERS + GATEWAY_LINES)
        } else {
            (MAX_HEAD, MAX_HEADERS)
        }
    }

    /// То же, что `head_len(buf)`. В `buf` — те же байты, что при прошлом
    /// вызове, и, возможно, новые за ними; после `Ok(Some(_))` и `Err` для
    /// следующего заголовка нужен новый `HeadScan`.
    pub fn scan(&mut self, buf: &[u8]) -> Result<Option<usize>, Reject> {
        let mut end = None;
        while let Some(i) = find_lf(buf, self.pos) {
            // Голый LF — сразу отказ: заголовок с ним не кончится на CRLF
            // CRLF, и клиент ждал бы тайм-аута.
            if i == 0 || buf[i - 1] != b'\r' {
                return Err(Reject::BadRequest);
            }
            self.pos = i + 1;
            if i >= 3 && buf[i - 2] == b'\n' && buf[i - 3] == b'\r' {
                end = Some(i + 1);
                break;
            }
            self.lines += 1;
        }
        if end.is_none() {
            self.pos = buf.len();
        }
        // Строк до пустой: строка запроса или статуса и поля.
        let (max_head, max_headers) = self.limits();
        if self.lines > max_headers + 1 {
            return Err(Reject::TooLarge);
        }
        match end {
            Some(n) if n <= max_head => Ok(Some(n)),
            Some(_) => Err(Reject::TooLarge),
            None if buf.len() >= max_head => Err(Reject::TooLarge),
            None => Ok(None),
        }
    }
}

/// Первый LF в `buf[from..]` — по восемь байт за раз.
fn find_lf(buf: &[u8], from: usize) -> Option<usize> {
    const ONES: u64 = u64::from_le_bytes([1; 8]);
    let rest = buf.get(from..)?;
    let (words, tail) = rest.as_chunks::<8>();
    for (k, word) in words.iter().enumerate() {
        // Младший нулевой байт `x` (там, где был LF) даёт младший поднятый
        // старший бит; ложные срабатывания бывают только выше него.
        let x = u64::from_le_bytes(*word) ^ (ONES * b'\n' as u64);
        let zero = x.wrapping_sub(ONES) & !x & (ONES << 7);
        if zero != 0 {
            return Some(from + k * 8 + zero.trailing_zeros() as usize / 8);
        }
    }
    let at = tail.iter().position(|&b| b == b'\n')?;
    Some(from + words.len() * 8 + at)
}

/// Разобранный заголовок запроса (смещения — в исходных байтах).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: Method,
    /// Версия 1.0 или 1.1 (младшая цифра).
    pub minor: u8,
    pub body: Body,
    /// Клиент готов к следующему запросу на этом соединении.
    pub keep_alive: bool,
    /// `Expect: 100-continue`: входная точка сама отвечает `100 Continue`.
    pub expect_continue: bool,
    /// Запрос на WebSocket: апстриму идут `Upgrade: websocket` и
    /// `Connection: Upgrade`, ответ `101` — туннель.
    pub websocket: bool,
    /// Есть `Host` (у HTTP/1.1 — всегда; у 1.0 — не обязательно).
    pub host: bool,
    /// Строка запроса без CRLF.
    line: (usize, usize),
    /// Строки заголовка без CRLF, которые пройдут к апстриму.
    forward: Vec<(usize, usize)>,
}

/// Методы, которые входная точка пропускает к программе. Кроме обычных —
/// WebDAV, CalDAV и CardDAV (RFC 4918, 3253, 5323, 4791): файлы, календари и
/// книги адресов. Остальные, с `CONNECT` и `TRACE`, — 501.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Head,
    Post,
    Put,
    Delete,
    Patch,
    Options,
    Propfind,
    Proppatch,
    Mkcol,
    Copy,
    Move,
    Lock,
    Unlock,
    Report,
    Search,
    Mkcalendar,
}

impl Method {
    pub const ALL: [Method; 17] = [
        Method::Get,
        Method::Head,
        Method::Post,
        Method::Put,
        Method::Delete,
        Method::Patch,
        Method::Options,
        Method::Propfind,
        Method::Proppatch,
        Method::Mkcol,
        Method::Copy,
        Method::Move,
        Method::Lock,
        Method::Unlock,
        Method::Report,
        Method::Search,
        Method::Mkcalendar,
    ];

    fn parse(s: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.name().as_bytes() == s)
    }

    pub fn name(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Head => "HEAD",
            Method::Post => "POST",
            Method::Put => "PUT",
            Method::Delete => "DELETE",
            Method::Patch => "PATCH",
            Method::Options => "OPTIONS",
            Method::Propfind => "PROPFIND",
            Method::Proppatch => "PROPPATCH",
            Method::Mkcol => "MKCOL",
            Method::Copy => "COPY",
            Method::Move => "MOVE",
            Method::Lock => "LOCK",
            Method::Unlock => "UNLOCK",
            Method::Report => "REPORT",
            Method::Search => "SEARCH",
            Method::Mkcalendar => "MKCALENDAR",
        }
    }

    /// Запрос ничего не меняет (RFC 9110, 9.2.1): его можно повторить.
    pub fn is_safe(self) -> bool {
        matches!(
            self,
            Method::Get
                | Method::Head
                | Method::Options
                | Method::Propfind
                | Method::Report
                | Method::Search
        )
    }
}

/// tchar из RFC 9110.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn is_token(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(|&b| is_tchar(b))
}

/// Значение поля: видимые символы, пробел, табуляция и байты ≥ 0x80.
fn is_field_value(s: &[u8]) -> bool {
    s.iter()
        .all(|&b| b == b' ' || b == b'\t' || (0x21..=0x7E).contains(&b) || b >= 0x80)
}

fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = s {
        s = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = s {
        s = rest;
    }
    s
}

/// Строки заголовка: (начало, конец) без CRLF, последняя пустая строка не
/// входит. Голый LF или CR не перед LF — ошибка.
fn lines(head: &[u8]) -> Result<Vec<(usize, usize)>, Reject> {
    lines_up_to(head, 1 + MAX_HEADERS + REWRITE_LINES)
}

/// Строки заголовка, не больше `max` (со строкой запроса или статуса).
fn lines_up_to(head: &[u8], max: usize) -> Result<Vec<(usize, usize)>, Reject> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < head.len() {
        match head[i] {
            b'\r' => {
                if head.get(i + 1) != Some(&b'\n') {
                    return Err(Reject::BadRequest);
                }
                if i == start {
                    // Пустая строка: конец заголовка, дальше ничего быть не должно.
                    return if i + 2 == head.len() {
                        Ok(out)
                    } else {
                        Err(Reject::BadRequest)
                    };
                }
                // Строка запроса, поля и строки перезаписи (см. REWRITE_LINES).
                if out.len() >= max {
                    return Err(Reject::TooLarge);
                }
                out.push((start, i));
                i += 2;
                start = i;
            }
            b'\n' => return Err(Reject::BadRequest),
            _ => i += 1,
        }
    }
    Err(Reject::BadRequest)
}

/// Поле заголовка: имя без пробелов перед двоеточием, значение без OWS.
fn field(line: &[u8]) -> Result<(&[u8], &[u8]), Reject> {
    // Перенос строки (obs-fold) — строка с пробела или табуляции.
    if matches!(line.first(), Some(b' ' | b'\t')) {
        return Err(Reject::BadRequest);
    }
    let colon = line
        .iter()
        .position(|&b| b == b':')
        .ok_or(Reject::BadRequest)?;
    let (name, value) = (&line[..colon], trim_ows(&line[colon + 1..]));
    if !is_token(name) || !is_field_value(value) {
        return Err(Reject::BadRequest);
    }
    Ok((name, value))
}

/// Элементы списка через запятую (пустые пропускаются).
fn list_items(value: &[u8]) -> impl Iterator<Item = &[u8]> {
    value
        .split(|&b| b == b',')
        .map(trim_ows)
        .filter(|s| !s.is_empty())
}

fn parse_length(value: &[u8]) -> Result<u64, Reject> {
    if value.is_empty() || value.len() > 16 || !value.iter().all(u8::is_ascii_digit) {
        return Err(Reject::BadRequest);
    }
    let n = value
        .iter()
        .fold(0u64, |n, &d| n * 10 + u64::from(d - b'0'));
    if n > MAX_CONTENT_LENGTH {
        return Err(Reject::BadRequest);
    }
    Ok(n)
}

/// Заголовки, которые не идут дальше прокси (RFC 9110, 7.6.1), и те, что
/// входная точка ставит сама: адрес клиента клиент подделать не может.
fn is_hop_by_hop(name: &[u8]) -> bool {
    const NAMES: &[&[u8]] = &[
        b"connection",
        b"keep-alive",
        b"te",
        b"trailer",
        b"upgrade",
        b"x-real-ip",
        b"forwarded",
        b"expect",
    ];
    // Целыми семействами: `Proxy-*` (hop-by-hop по смыслу), `X-Forwarded-*`
    // (происхождение запроса — его ставит только входная точка) и `X-WSOS-*`
    // (служебные поля входной точки). Программа не должна получать от клиента
    // ни одного из них, в том числе неизвестных здесь по имени.
    const PREFIXES: &[&[u8]] = &[b"proxy-", b"x-forwarded-", b"x-wsos-"];
    NAMES.iter().any(|n| same_name(name, n)) || has_prefix(name, PREFIXES)
}

/// То же ли это имя для программы: `X_Forwarded_For` и `X.Forwarded.For` —
/// тоже `x-forwarded-for`. CGI, FastCGI и WSGI отдают поля переменными
/// (`HTTP_X_FORWARDED_FOR`), и остальные знаки имени в них — `_`: поле с другим
/// знаком заменило бы то, что поставила входная точка.
pub fn same_name(name: &[u8], known: &[u8]) -> bool {
    let fold = |b: u8| match b.is_ascii_alphanumeric() {
        true => b.to_ascii_lowercase(),
        false => b'-',
    };
    name.len() == known.len() && name.iter().zip(known).all(|(&a, &b)| fold(a) == fold(b))
}

fn has_prefix(name: &[u8], prefixes: &[&[u8]]) -> bool {
    prefixes
        .iter()
        .any(|p| name.get(..p.len()).is_some_and(|n| same_name(n, p)))
}

/// Поля, которыми прокси говорят с программой за ними (исходный путь и
/// адрес, внутренняя переадресация, отдача файла): программы и их
/// промежуточный код считают их признаком внутреннего запроса. Входная точка
/// их не ставит, поэтому в запросе они только от клиента. В ответе остаются:
/// `X-Accel-*` программа может слать прокси перед этой машиной. `Proxy` в CGI
/// становится `HTTP_PROXY`, и клиент HTTP программы ходил бы через чужой
/// прокси (httpoxy).
fn is_client_claim(name: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[
        b"x-original-",
        b"x-rewrite-",
        b"x-accel-",
        b"x-sendfile-",
        b"x-reproxy-",
        b"x-real-",
    ];
    // Адрес клиента и имя узла под именами чужих прокси и CDN. Входная точка их
    // не ставит, а балансировщик перед машиной обычно пропускает от клиента как
    // есть: верить им нельзя и за ним. Настоящий адрес — в `X-Forwarded-For`.
    const NAMES: &[&[u8]] = &[
        b"x-sendfile",
        b"proxy",
        b"client-ip",
        b"true-client-ip",
        b"cf-connecting-ip",
        b"cf-connecting-ipv6",
        b"fastly-client-ip",
        b"x-client-ip",
        b"x-cluster-client-ip",
        b"x-remote-ip",
        b"x-remote-addr",
        b"x-host",
    ];
    NAMES.iter().any(|n| same_name(name, n)) || has_prefix(name, PREFIXES)
}

/// Общее для запроса и ответа: длина тела и токены `Connection`.
#[derive(Default)]
struct Framing {
    length: Option<u64>,
    chunked: bool,
    close: bool,
    keep_alive: bool,
    /// `Connection: upgrade`.
    upgrade: bool,
    /// Имена из `Connection` (кроме close/keep-alive): эти поля не пересылаются.
    connection_names: Vec<(usize, usize)>,
}

/// Разбирает строку поля, общую для запроса и ответа. `base` — смещение
/// `line` в заголовке (для `connection_names`).
fn framing_field(
    f: &mut Framing,
    name: &[u8],
    value: &[u8],
    base: usize,
    line: &[u8],
) -> Result<(), Reject> {
    if name.eq_ignore_ascii_case(b"content-length") {
        if f.length.is_some() {
            return Err(Reject::BadRequest);
        }
        f.length = Some(parse_length(value)?);
    } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
        if f.chunked {
            return Err(Reject::BadRequest);
        }
        // Ровно `chunked`. Пустой элемент списка (`chunked,`) не пропускается:
        // строка идёт программе как есть, а та может прочесть её иначе и найти
        // конец тела в другом месте.
        if value.eq_ignore_ascii_case(b"chunked") {
            f.chunked = true;
        } else if value.split(|&b| b == b',').any(|c| trim_ows(c).is_empty()) {
            return Err(Reject::BadRequest);
        } else {
            return Err(Reject::NotImplemented);
        }
    } else if name.eq_ignore_ascii_case(b"connection") {
        for item in list_items(value) {
            if item.eq_ignore_ascii_case(b"close") {
                f.close = true;
            } else if item.eq_ignore_ascii_case(b"keep-alive") {
                f.keep_alive = true;
            } else if is_token(item) {
                // Длину тела и адресата шлюз уже определил: убери их
                // пересылка — приложение прочло бы тело иначе (контрабанда
                // запроса) или без Host.
                if [&b"content-length"[..], b"transfer-encoding", b"host"]
                    .iter()
                    .any(|n| item.eq_ignore_ascii_case(n))
                {
                    return Err(Reject::BadRequest);
                }
                if item.eq_ignore_ascii_case(b"upgrade") {
                    f.upgrade = true;
                }
                let off = base + (item.as_ptr() as usize - line.as_ptr() as usize);
                f.connection_names.push((off, off + item.len()));
            } else {
                return Err(Reject::BadRequest);
            }
        }
    }
    Ok(())
}

/// Значение `Host` (и `:authority` HTTP/2): имя, IPv4 или `[IPv6]` и, если
/// есть, порт до 65535. Иное программа не разберёт: `new URL(req.url)` в Bun и
/// Node бросает исключение, и посторонний получает 500 вместо 400.
pub fn valid_host(value: &[u8]) -> bool {
    let (name, port) = match value.iter().rposition(|&b| b == b':') {
        Some(i) if !value.ends_with(b"]") => (&value[..i], Some(&value[i + 1..])),
        _ => (value, None),
    };
    let port_ok = port.is_none_or(|p| {
        (1..=5).contains(&p.len())
            && p.iter().all(u8::is_ascii_digit)
            && p.iter().fold(0, |n, &d| n * 10 + u32::from(d - b'0')) <= 65535
    });
    port_ok && valid_host_name(name)
}

fn valid_host_name(name: &[u8]) -> bool {
    let text = |b| core::str::from_utf8(b).unwrap_or("");
    if let Some(v6) = name.strip_prefix(b"[") {
        return v6
            .strip_suffix(b"]")
            .is_some_and(|v6| text(v6).parse::<core::net::Ipv6Addr>().is_ok());
    }
    // Точка в конце — полное имя DNS.
    let name = name.strip_suffix(b".").unwrap_or(name);
    if name.len() > 253 {
        return false;
    }
    let mut last = &b""[..];
    for label in name.split(|&b| b == b'.') {
        let known = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
        if !(1..=63).contains(&label.len()) || !label.iter().all(known) {
            return false;
        }
        last = label;
    }
    // Имя, которое кончается числом, браузер и `new URL` читают как IPv4 в
    // любой записи (`0x7f.1`): годится только обычная.
    let hex = last.strip_prefix(b"0x").or(last.strip_prefix(b"0X"));
    let number = last.iter().all(u8::is_ascii_digit)
        || hex.is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit));
    !number || text(name).parse::<core::net::Ipv4Addr>().is_ok()
}

/// Разбирает заголовок запроса `head` (вместе с пустой строкой, см. [`head_len`]).
pub fn parse_request(head: &[u8]) -> Result<Request, Reject> {
    if head.len() > MAX_HEAD + REWRITE_SLACK {
        return Err(Reject::TooLarge);
    }
    let lines = lines(head)?;
    let (&line, fields) = lines.split_first().ok_or(Reject::BadRequest)?;
    let request_line = &head[line.0..line.1];
    let mut parts = request_line.split(|&b| b == b' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Reject::BadRequest);
    };
    // `#` в запросе не бывает (RFC 9112 §3.2): фрагмент делил бы путь
    // `location` и путь программы (аудит 2026-12-16, H4).
    if !is_token(method)
        || target.is_empty()
        || !target
            .iter()
            .all(|b| (0x21..=0x7E).contains(b) && *b != b'#')
    {
        return Err(Reject::BadRequest);
    }
    // Только origin-form (`/путь`) и `*` для OPTIONS: абсолютная форма —
    // это запрос к прокси, а входная точка — не прокси для чужих адресов.
    let method = Method::parse(method).ok_or(Reject::NotImplemented)?;
    if !(target[0] == b'/' || (target == b"*" && method == Method::Options)) {
        return Err(Reject::BadRequest);
    }
    let minor = match version {
        b"HTTP/1.1" => 1,
        b"HTTP/1.0" => 0,
        v if v.starts_with(b"HTTP/") => return Err(Reject::Version),
        _ => return Err(Reject::BadRequest),
    };

    let mut f = Framing::default();
    let mut hosts = 0;
    let mut expect_continue = false;
    let mut upgrades = 0;
    let mut websocket = false;
    for &(s, e) in fields {
        let line = &head[s..e];
        let (name, value) = field(line)?;
        framing_field(&mut f, name, value, s, line)?;
        if name.eq_ignore_ascii_case(b"host") {
            if !valid_host(value) {
                return Err(Reject::BadRequest);
            }
            hosts += 1;
        } else if name.eq_ignore_ascii_case(b"upgrade") {
            upgrades += 1;
            websocket = value.eq_ignore_ascii_case(b"websocket");
        } else if name.eq_ignore_ascii_case(b"expect") {
            if !value.eq_ignore_ascii_case(b"100-continue") || expect_continue {
                return Err(Reject::Expectation);
            }
            expect_continue = true;
        }
    }
    // HTTP/1.1 требует ровно один Host; повторный неоднозначен и в 1.0.
    if hosts > 1 || (minor == 1 && hosts == 0) {
        return Err(Reject::BadRequest);
    }
    let body = match (f.length, f.chunked) {
        (Some(_), true) => return Err(Reject::BadRequest),
        (_, true) if minor == 0 => return Err(Reject::BadRequest),
        (_, true) => Body::Chunked,
        (Some(0) | None, false) => Body::None,
        (Some(n), false) => Body::Length(n),
    };
    // WebSocket (RFC 6455): GET 1.1 без тела, один `Upgrade: websocket` и
    // `upgrade` в `Connection`. Другие `Upgrade` (h2c и пр.) — 501.
    if upgrades > 0
        && !(upgrades == 1
            && websocket
            && f.upgrade
            && !f.close
            && method == Method::Get
            && minor == 1
            && body == Body::None
            && !expect_continue)
    {
        return Err(Reject::NotImplemented);
    }
    let websocket = upgrades == 1;
    let keep_alive = if minor == 1 {
        !f.close
    } else {
        f.keep_alive && !f.close
    };
    let forward = fields
        .iter()
        .copied()
        .filter(|&(s, e)| {
            let name = &head[s..s + head[s..e].iter().position(|&b| b == b':').unwrap_or(0)];
            !is_hop_by_hop(name)
                && !is_client_claim(name)
                && !f
                    .connection_names
                    .iter()
                    .any(|&(a, b)| head[a..b].eq_ignore_ascii_case(name))
        })
        .collect();
    Ok(Request {
        method,
        minor,
        body,
        keep_alive,
        expect_continue: expect_continue && body != Body::None,
        websocket,
        host: hosts == 1,
        line,
        forward,
    })
}

/// Поля `lines` заголовка `head`: (имя, значение без OWS).
fn fields_of<'a>(
    head: &'a [u8],
    lines: &'a [(usize, usize)],
) -> impl Iterator<Item = (&'a [u8], &'a [u8])> + 'a {
    lines
        .iter()
        .filter_map(move |&(s, e)| field(&head[s..e]).ok())
}

impl Request {
    /// Цель запроса (путь с запросом) из заголовка `head`.
    pub fn target<'a>(&self, head: &'a [u8]) -> &'a [u8] {
        head[self.line.0..self.line.1]
            .split(|&b| b == b' ')
            .nth(1)
            .unwrap_or(b"")
    }

    /// Поля, которые пройдут к апстриму: (имя, значение).
    pub fn fields<'a>(&'a self, head: &'a [u8]) -> impl Iterator<Item = (&'a [u8], &'a [u8])> + 'a {
        fields_of(head, &self.forward)
    }

    /// Значение поля `name` (первое).
    pub fn header<'a>(&'a self, head: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
        self.fields(head)
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }

    /// Заголовок для апстрима: строка запроса как есть (версия та же:
    /// запросу 1.0 апстрим не ответит в формате chunked), поля без
    /// hop-by-hop, затем `X-Forwarded-For` с адресом клиента,
    /// `X-Forwarded-Proto` со схемой (`http` или `https` — решает входная
    /// точка), `X-WSOS-Deadline` (время Unix в мс, после которого ответ не
    /// нужен; если задан) и `Connection: close` (апстрим закрывает соединение
    /// после ответа; `keep-alive`, если входная точка оставит его для
    /// следующего запроса). Тело в формате chunked остаётся chunked,
    /// `Content-Length` — как был.
    pub fn write_upstream(&self, head: &[u8], up: &Upstream, out: &mut Vec<u8>) {
        self.write_upstream_traced(head, up, None, out);
    }

    /// Уйдёт ли запрос программе как HTTP/1.1 при `up.http11`: у HTTP/1.0.
    /// Программы держат соединение после ответа на 1.0 только с
    /// `keep-alive`, а Bun закрывает его и с ним; без переиспользования
    /// каждый запрос 1.0 (так ходит `ab`) открывал новое соединение с
    /// программой. Ответ chunked такому клиенту входная точка отдаёт без
    /// разметки и закрывает соединение ([`Response::write_client_unchunked`]).
    pub fn upstream_11(&self, up: &Upstream) -> bool {
        up.http11 && self.minor == 0
    }

    pub fn write_upstream_traced(
        &self,
        head: &[u8],
        up: &Upstream,
        trace: Option<&TraceContext>,
        out: &mut Vec<u8>,
    ) {
        let line = &head[self.line.0..self.line.1];
        if self.upstream_11(up) {
            // Строка кончается версией `HTTP/1.0` (разбор это проверил).
            out.extend_from_slice(&line[..line.len() - 8]);
            out.extend_from_slice(b"HTTP/1.1");
        } else {
            out.extend_from_slice(line);
        }
        out.extend_from_slice(b"\r\n");
        // HTTP/1.0 имени не требует, а программа без него не соберёт адрес
        // запроса (`new URL` в Bun бросает исключение).
        if !self.host {
            out.extend_from_slice(b"Host: localhost\r\n");
        }
        for &(s, e) in &self.forward {
            // Поля трассировки ставит только входная точка: от клиента они
            // подделка журнала и трассы (аудит 2026-12-14, п. 1.7).
            if trace_header(&head[s..e]) || cut(&head[s..e], up.cut) {
                continue;
            }
            out.extend_from_slice(&head[s..e]);
            out.extend_from_slice(b"\r\n");
        }
        if let Some(trace) = trace {
            out.extend_from_slice(b"X-Request-ID: ");
            out.extend_from_slice(trace.id().as_bytes());
            out.extend_from_slice(b"\r\ntraceparent: ");
            out.extend_from_slice(&trace.parent);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(up.extra);
        out.extend_from_slice(b"X-Forwarded-For: ");
        out.extend_from_slice(up.client);
        out.extend_from_slice(b"\r\nX-Forwarded-Proto: ");
        out.extend_from_slice(up.proto);
        if let Some(ms) = up.deadline_unix_ms {
            out.extend_from_slice(b"\r\nX-WSOS-Deadline: ");
            let mut digits = [0u8; 20];
            let mut i = digits.len();
            let mut n = ms;
            loop {
                i -= 1;
                digits[i] = b'0' + (n % 10) as u8;
                n /= 10;
                if n == 0 {
                    break;
                }
            }
            out.extend_from_slice(&digits[i..]);
        }
        out.extend_from_slice(if self.websocket {
            &b"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"[..]
        } else if up.keep_alive {
            b"\r\nConnection: keep-alive\r\n\r\n"
        } else {
            b"\r\nConnection: close\r\n\r\n"
        });
    }
}

fn named(line: &[u8], field: &[u8]) -> bool {
    line.get(..field.len())
        .is_some_and(|name| name.eq_ignore_ascii_case(field))
}

/// Имя поля (`whole` — целиком, иначе только его начало), которое входная
/// точка от клиента не пропускает: трейлеры запроса (`Chunked::request`).
fn not_from_client(name: &[u8], whole: bool) -> bool {
    const PREFIXES: &[&[u8]] = &[
        b"proxy-",
        b"x-forwarded-",
        b"x-wsos-",
        b"x-original-",
        b"x-rewrite-",
        b"x-accel-",
        b"x-sendfile-",
        b"x-reproxy-",
        b"x-real-",
    ];
    has_prefix(name, PREFIXES)
        || whole
            && (is_hop_by_hop(name)
                || is_client_claim(name)
                || is_trace(name))
}

/// Поля трассировки.
fn is_trace(name: &[u8]) -> bool {
    [&b"x-request-id"[..], b"traceparent", b"tracestate"]
        .iter()
        .any(|n| same_name(name, n))
}

/// Названо ли поле строки в `names`.
fn cut(line: &[u8], names: &[String]) -> bool {
    !names.is_empty()
        && line
            .split(|&b| b == b':')
            .next()
            .is_some_and(|field| names.iter().any(|n| same_name(field, n.as_bytes())))
}

fn trace_header(line: &[u8]) -> bool {
    line.split(|&b| b == b':').next().is_some_and(is_trace)
}

/// Контекст, созданный доверенной входной точкой. Формат Trace Context v00.
pub struct TraceContext {
    parent: [u8; 55],
}

impl TraceContext {
    pub fn new(id: [u8; 16], span: [u8; 8], sampled: bool) -> Self {
        fn encode(bytes: &[u8], out: &mut [u8]) {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            for (&byte, pair) in bytes.iter().zip(out.as_chunks_mut::<2>().0) {
                *pair = [HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 15)]];
            }
        }
        let mut parent = *b"00-00000000000000000000000000000000-0000000000000000-00";
        encode(&id, &mut parent[3..35]);
        encode(&span, &mut parent[36..52]);
        parent[54] = if sampled { b'1' } else { b'0' };
        Self { parent }
    }

    pub fn id(&self) -> &str {
        core::str::from_utf8(&self.parent[3..35]).expect("hex trace id")
    }

    /// В уже сформированном ответе заменить все одноимённые поля. Тело
    /// остаётся непрозрачным, включая строки с похожим началом.
    pub fn tag_response(&self, out: &mut Vec<u8>) {
        let Some(head_end) = out.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 2) else {
            return;
        };
        let Some(mut read) = out[..head_end]
            .windows(2)
            .position(|w| w == b"\r\n")
            .map(|i| i + 2)
        else {
            return;
        };
        let mut write = read;
        while read < head_end {
            let end = read
                + out[read..head_end]
                    .windows(2)
                    .position(|w| w == b"\r\n")
                    .unwrap()
                + 2;
            if !named(&out[read..end], b"x-request-id:") {
                if write != read {
                    out.copy_within(read..end, write);
                }
                write += end - read;
            }
            read = end;
        }
        let mut field = *b"X-Request-ID: 00000000000000000000000000000000\r\n";
        field[14..46].copy_from_slice(&self.parent[3..35]);
        out.splice(write..head_end, field);
    }
}

/// Что входная точка добавляет к запросу для программы.
#[derive(Debug, Clone, Copy)]
pub struct Upstream<'a> {
    /// Адрес клиента (`X-Forwarded-For`).
    pub client: &'a [u8],
    /// `http` или `https` (`X-Forwarded-Proto`).
    pub proto: &'a [u8],
    /// Срок ответа (`X-WSOS-Deadline`), время Unix в мс.
    pub deadline_unix_ms: Option<u64>,
    /// Соединение с программой останется открытым для следующего запроса
    /// (`Connection: keep-alive` вместо `close`).
    pub keep_alive: bool,
    /// Запрос HTTP/1.0 — программе как HTTP/1.1 ([`Request::upstream_11`]).
    pub http11: bool,
    /// Поля о вошедшем, которых от клиента программа не получает.
    pub cut: &'a [String],
    /// Строки вместо них, каждая с CRLF.
    pub extra: &'a [u8],
}

/// Разобранный заголовок ответа.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub body: Body,
    /// `101 Switching Protocols` на WebSocket: дальше — туннель байтов.
    pub switching: bool,
    /// Апстрим закроет соединение после ответа (`Connection: close` или
    /// HTTP/1.0 без `keep-alive`): второй запрос по нему не послать.
    pub upstream_close: bool,
    /// Апстрим сам просит закрыть (для ответа клиенту не важно: решает
    /// входная точка, см. [`Response::write_client`]).
    line: (usize, usize),
    forward: Vec<(usize, usize)>,
}

/// Почему ответ апстрима не принят (клиенту — 502).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadResponse;

/// Разбирает заголовок ответа на запрос с методом `method`.
pub fn parse_response(head: &[u8], method: Method) -> Result<Response, BadResponse> {
    response(head, method, false, false)
}

/// [`parse_response`] для ответа, прошедшего входную точку: с её запасом
/// ([`GATEWAY_SLACK`], [`GATEWAY_LINES`]).
pub fn parse_response_after_gateway(head: &[u8], method: Method) -> Result<Response, BadResponse> {
    response(head, method, false, true)
}

/// Ответ на запрос WebSocket: как [`parse_response`], но `101` принимается
/// — с `Upgrade: websocket` и `upgrade` в `Connection` (тогда
/// [`Response::switching`]).
pub fn parse_response_websocket(head: &[u8]) -> Result<Response, BadResponse> {
    response(head, Method::Get, true, false)
}

fn response(
    head: &[u8],
    method: Method,
    websocket: bool,
    gateway: bool,
) -> Result<Response, BadResponse> {
    let (slack, extra) = if gateway {
        (GATEWAY_SLACK, GATEWAY_LINES)
    } else {
        (REWRITE_SLACK, REWRITE_LINES)
    };
    if head.len() > MAX_HEAD + slack {
        return Err(BadResponse);
    }
    let lines = lines_up_to(head, 1 + MAX_HEADERS + extra).map_err(|_| BadResponse)?;
    let (&line, fields) = lines.split_first().ok_or(BadResponse)?;
    let status_line = &head[line.0..line.1];
    // «HTTP/1.x NNN причина»: причина может быть пустой и содержать пробелы.
    if status_line.len() < 12
        || !(status_line.starts_with(b"HTTP/1.1 ") || status_line.starts_with(b"HTTP/1.0 "))
        || !status_line[9..12].iter().all(u8::is_ascii_digit)
        || status_line.get(12).is_some_and(|&b| b != b' ')
        || !is_field_value(&status_line[12..])
    {
        return Err(BadResponse);
    }
    let status = status_line[9..12]
        .iter()
        .fold(0u16, |n, &d| n * 10 + u16::from(d - b'0'));
    if !(100..=599).contains(&status) || (status == 101 && !websocket) {
        return Err(BadResponse);
    }
    let mut f = Framing::default();
    let mut upgrade_ws = 0;
    for &(s, e) in fields {
        let line = &head[s..e];
        let (name, value) = field(line).map_err(|_| BadResponse)?;
        framing_field(&mut f, name, value, s, line).map_err(|_| BadResponse)?;
        if name.eq_ignore_ascii_case(b"upgrade") {
            upgrade_ws += if value.eq_ignore_ascii_case(b"websocket") {
                1
            } else {
                2
            };
        }
    }
    if status == 101 && (upgrade_ws != 1 || !f.upgrade) {
        return Err(BadResponse);
    }
    // Две длины сразу — граница ответа неизвестна и без тела: посредник за нами
    // понял бы её по-своему (RFC 9112, 6.3). У 1xx и 204 длины нет вовсе
    // (RFC 9110, 8.6): поле клиенту не уходит.
    if f.length.is_some() && f.chunked {
        return Err(BadResponse);
    }
    let no_length = status < 200 || status == 204;
    let body = if method == Method::Head || status < 200 || status == 204 || status == 304 {
        Body::None
    } else {
        match (f.length, f.chunked) {
            (_, true) => Body::Chunked,
            (Some(n), false) => Body::Length(n),
            (None, false) => Body::UntilClose,
        }
    };
    let forward = fields
        .iter()
        .copied()
        .filter(|&(s, e)| {
            let name = &head[s..s + head[s..e].iter().position(|&b| b == b':').unwrap_or(0)];
            !is_hop_by_hop(name)
                && !(no_length
                    && (name.eq_ignore_ascii_case(b"content-length")
                        || name.eq_ignore_ascii_case(b"transfer-encoding")))
                && !f
                    .connection_names
                    .iter()
                    .any(|&(a, b)| head[a..b].eq_ignore_ascii_case(name))
        })
        .collect();
    // У 204 тела нет, а `chunked` обещает его: кто-то пришлёт «0», и он стал бы
    // началом следующего ответа в этом соединении.
    let upstream_close = f.close
        || (status_line.starts_with(b"HTTP/1.0 ") && !f.keep_alive)
        || (status == 204 && f.chunked);
    Ok(Response {
        status,
        body,
        switching: status == 101,
        upstream_close,
        line,
        forward,
    })
}

impl Response {
    /// Ответ информационный (1xx): за ним придёт ещё заголовок.
    pub fn informational(&self) -> bool {
        self.status < 200
    }

    /// Поля, которые пройдут к клиенту: (имя, значение).
    pub fn fields<'a>(&'a self, head: &'a [u8]) -> impl Iterator<Item = (&'a [u8], &'a [u8])> + 'a {
        fields_of(head, &self.forward)
    }

    /// Заголовок для кэша входной точки: строка статуса (версия 1.1) и поля
    /// без hop-by-hop и без `Age`, каждое с CRLF; без `Connection` и без
    /// пустой строки — их, вместе с `Age`, добавляет ответ из кэша.
    pub fn write_stored(&self, head: &[u8], out: &mut Vec<u8>) {
        self.write_stored_traced(head, false, out);
    }

    /// `_traced` — прежний признак трассировки: `X-Request-ID` теперь
    /// вырезается всегда.
    pub fn write_stored_traced(&self, head: &[u8], _traced: bool, out: &mut Vec<u8>) {
        let line = &head[self.line.0..self.line.1];
        out.extend_from_slice(b"HTTP/1.1");
        out.extend_from_slice(&line[8..]);
        out.extend_from_slice(b"\r\n");
        for &(s, e) in &self.forward {
            // `X-Request-ID` — номер одного запроса: в кэше он чужой.
            // Тело хранится без разметки, длину называет кэш.
            if named(&head[s..e], b"age:")
                || named(&head[s..e], b"x-request-id:")
                || named(&head[s..e], b"transfer-encoding:")
            {
                continue;
            }
            out.extend_from_slice(&head[s..e]);
            out.extend_from_slice(b"\r\n");
        }
    }

    /// Заголовок для клиента: строка статуса (версия 1.1), поля без
    /// hop-by-hop и `Connection: keep-alive` или `close`. Для 1xx — без
    /// `Connection`.
    /// Заголовок для клиента HTTP/1.0 при ответе chunked: без
    /// `Transfer-Encoding` (тело пойдёт без разметки, до закрытия) и с
    /// `Connection: close`.
    pub fn write_client_unchunked(&self, head: &[u8], out: &mut Vec<u8>) {
        let line = &head[self.line.0..self.line.1];
        out.extend_from_slice(b"HTTP/1.1");
        out.extend_from_slice(&line[8..]);
        out.extend_from_slice(b"\r\n");
        for &(s, e) in &self.forward {
            if named(&head[s..e], b"transfer-encoding:") {
                continue;
            }
            out.extend_from_slice(&head[s..e]);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"Connection: close\r\n\r\n");
    }

    pub fn write_client(&self, head: &[u8], keep_alive: bool, out: &mut Vec<u8>) {
        let line = &head[self.line.0..self.line.1];
        out.extend_from_slice(b"HTTP/1.1");
        out.extend_from_slice(&line[8..]);
        out.extend_from_slice(b"\r\n");
        for &(s, e) in &self.forward {
            out.extend_from_slice(&head[s..e]);
            out.extend_from_slice(b"\r\n");
        }
        if self.switching {
            out.extend_from_slice(b"Upgrade: websocket\r\nConnection: Upgrade\r\n");
        } else if !self.informational() {
            out.extend_from_slice(if keep_alive {
                b"Connection: keep-alive\r\n"
            } else {
                b"Connection: close\r\n"
            });
        }
        out.extend_from_slice(b"\r\n");
    }
}

/// Ответ входной точки без апстрима (ошибка, отказ): короткое тело и
/// `Connection: close`.
pub fn write_error(status: u16, reason: &str, retry_after: Option<u32>, out: &mut Vec<u8>) {
    use core::fmt::Write as _;
    let mut s = alloc::string::String::new();
    let body_len = reason.len() + 1;
    let _ = write!(
        s,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {body_len}\r\n"
    );
    if let Some(secs) = retry_after {
        let _ = write!(s, "Retry-After: {secs}\r\n");
    }
    let _ = write!(s, "Connection: close\r\n\r\n{reason}\n");
    out.extend_from_slice(s.as_bytes());
}
