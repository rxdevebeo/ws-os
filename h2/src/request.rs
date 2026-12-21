//! Поток HTTP/2 → заголовок запроса HTTP/1.1 для входной точки.
//!
//! Понижение версии — место контрабанды запросов: в HTTP/2 длина тела —
//! из кадров, а в HTTP/1.1 — из заголовков, и поле со своим CRLF или
//! `Transfer-Encoding` в HTTP/2 стало бы вторым запросом в HTTP/1.1.
//! Поэтому всё, чего RFC 9113 (8.2, 8.3) не допускает, — отказ потока
//! (`PROTOCOL_ERROR`), а не исправление: CR, LF, NUL и другие управляющие
//! байты в именах и значениях, пробел в начале или конце значения,
//! заглавные буквы и не-tchar в именах, заголовки соединения
//! (`Connection`, `Proxy-Connection`, `Keep-Alive`, `Transfer-Encoding`,
//! `Upgrade`, `TE` кроме `trailers`), повтор или неизвестный
//! псевдозаголовок, псевдозаголовок после обычного, схема не `https`,
//! пустой или не начинающийся с `/` путь, userinfo в `:authority`,
//! `:authority` и `Host`, которые не совпадают, повтор или не число в
//! `content-length`. Длину тела задаёт только `content-length`, иначе —
//! `Transfer-Encoding: chunked`, который пишет этот крейт; расхождение
//! `content-length` с суммой DATA ловит соединение ([`crate::Conn`]).
//!
//! Вторая линия — строгий разбор `wsos_http1` во входной точке: заголовок,
//! который пишется здесь, он принимает с той же длиной тела или
//! отвергает (`check::run`, фаззер).

use crate::hpack::Field;
use alloc::vec::Vec;

/// Запрос отвергнут: поток — `RST_STREAM(PROTOCOL_ERROR)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed(pub &'static str);

/// Длина тела запроса для входной точки.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReqBody {
    /// Тела нет (`END_STREAM` на заголовках).
    None,
    /// `content-length`.
    Length(u64),
    /// Длины нет: тело кадрами DATA пишется в формате chunked.
    Chunked,
}

/// Что нужно соединению о запросе.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReqInfo {
    pub body: ReqBody,
    /// `HEAD`: у ответа нет тела, что бы ни говорил `content-length`.
    pub head: bool,
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Имя поля в HTTP/2: tchar без заглавных.
fn valid_name(n: &[u8]) -> bool {
    !n.is_empty() && n.iter().all(|&b| is_tchar(b) && !b.is_ascii_uppercase())
}

/// Значение: без управляющих байт (кроме табуляции) и без пробела по краям.
fn valid_value(v: &[u8]) -> bool {
    v.iter().all(|&b| b == b'\t' || (b >= 0x20 && b != 0x7f))
        && !v.first().is_some_and(|&b| b == b' ' || b == b'\t')
        && !v.last().is_some_and(|&b| b == b' ' || b == b'\t')
}

/// `:path`: видимые ASCII без пробела и без `#` (фрагмент в запросе не
/// бывает: аудит 2026-12-16, H4).
fn valid_path(p: &[u8]) -> bool {
    p.iter().all(|&b| (0x21..0x7f).contains(&b) && b != b'#')
}

fn digits(v: &[u8]) -> Option<u64> {
    if v.is_empty() || v.len() > 16 || !v.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let n = v.iter().fold(0u64, |n, &d| n * 10 + u64::from(d - b'0'));
    (n <= wsos_http1::MAX_CONTENT_LENGTH).then_some(n)
}

/// Пишет заголовок HTTP/1.1 в `out`. `end_stream` — тела нет. Без
/// `keep_alive` — `Connection: close` (соединение с входной точкой на один
/// поток); с ним соединение после ответа берёт следующий поток.
pub fn to_http1(
    fields: &[Field],
    end_stream: bool,
    keep_alive: bool,
    out: &mut Vec<u8>,
) -> Result<ReqInfo, Malformed> {
    let (mut method, mut scheme, mut path, mut authority) = (None, None, None, None);
    let mut regular = false;
    let mut host: Option<&[u8]> = None;
    let mut length: Option<u64> = None;
    let mut cookies: Vec<&[u8]> = Vec::new();
    let mut rest: Vec<(&[u8], &[u8])> = Vec::new();
    for (n, v) in fields {
        let (n, v) = (n.as_slice(), v.as_slice());
        if let Some(p) = n.strip_prefix(b":") {
            if regular {
                return Err(Malformed("pseudo-header after a regular field"));
            }
            let slot = match p {
                b"method" => &mut method,
                b"scheme" => &mut scheme,
                b"path" => &mut path,
                b"authority" => &mut authority,
                _ => return Err(Malformed("unknown pseudo-header")),
            };
            if slot.replace(v).is_some() {
                return Err(Malformed("repeated pseudo-header"));
            }
            continue;
        }
        regular = true;
        if !valid_name(n) {
            return Err(Malformed("field name"));
        }
        if !valid_value(v) {
            return Err(Malformed("field value"));
        }
        match n {
            b"connection" | b"proxy-connection" | b"keep-alive" | b"transfer-encoding"
            | b"upgrade" => {
                return Err(Malformed("connection-specific field"));
            }
            b"te" if v == b"trailers" => {}
            b"te" => return Err(Malformed("te other than trailers")),
            b"host" => {
                if host.replace(v).is_some() {
                    return Err(Malformed("repeated host"));
                }
            }
            b"content-length" => {
                let l = digits(v).ok_or(Malformed("content-length"))?;
                if length.replace(l).is_some() {
                    return Err(Malformed("repeated content-length"));
                }
            }
            b"cookie" => cookies.push(v),
            _ => rest.push((n, v)),
        }
    }
    let method = method.ok_or(Malformed("no :method"))?;
    if !method.iter().all(|&b| is_tchar(b)) || method.is_empty() {
        return Err(Malformed(":method"));
    }
    if method == b"CONNECT" {
        return Err(Malformed("CONNECT"));
    }
    if scheme != Some(b"https") {
        return Err(Malformed(":scheme"));
    }
    let path = path.ok_or(Malformed("no :path"))?;
    if !valid_path(path) || !(path.starts_with(b"/") || (path == b"*" && method == b"OPTIONS")) {
        return Err(Malformed(":path"));
    }
    let authority = match (authority, host) {
        (Some(a), Some(h)) if !a.eq_ignore_ascii_case(h) => {
            return Err(Malformed(":authority and host differ"));
        }
        (Some(a), _) => a,
        (None, Some(h)) => h,
        (None, None) => return Err(Malformed("no :authority")),
    };
    if !wsos_http1::valid_host(authority) {
        return Err(Malformed(":authority"));
    }
    let body = match (end_stream, length) {
        (true, Some(n)) if n > 0 => return Err(Malformed("content-length without DATA")),
        (true, _) => ReqBody::None,
        (false, Some(n)) => ReqBody::Length(n),
        (false, None) => ReqBody::Chunked,
    };
    out.extend_from_slice(method);
    out.push(b' ');
    out.extend_from_slice(path);
    out.extend_from_slice(b" HTTP/1.1\r\nhost: ");
    out.extend_from_slice(authority);
    out.extend_from_slice(b"\r\n");
    for (n, v) in rest {
        out.extend_from_slice(n);
        out.extend_from_slice(b": ");
        out.extend_from_slice(v);
        out.extend_from_slice(b"\r\n");
    }
    // Несколько полей cookie HTTP/2 — одно поле HTTP/1.1 (RFC 9113, 8.2.3).
    if !cookies.is_empty() {
        out.extend_from_slice(b"cookie: ");
        for (i, c) in cookies.iter().enumerate() {
            if i > 0 {
                out.extend_from_slice(b"; ");
            }
            out.extend_from_slice(c);
        }
        out.extend_from_slice(b"\r\n");
    }
    match (body, length) {
        (ReqBody::Length(n), _) | (ReqBody::None, Some(n)) => {
            use core::fmt::Write as _;
            let mut s = alloc::string::String::new();
            let _ = write!(s, "content-length: {n}\r\n");
            out.extend_from_slice(s.as_bytes());
        }
        (ReqBody::Chunked, _) => out.extend_from_slice(b"transfer-encoding: chunked\r\n"),
        (ReqBody::None, None) => {}
    }
    out.extend_from_slice(if keep_alive {
        b"\r\n"
    } else {
        b"connection: close\r\n\r\n"
    });
    Ok(ReqInfo {
        body,
        head: method == b"HEAD",
    })
}

/// Трейлеры запроса (RFC 9113, 8.1; RFC 9110, 6.5.1): имена и значения —
/// как у заголовков; ни псевдозаголовков, ни полей соединения, длины тела
/// и маршрута (`content-length`, `host`, `te` и др.). Входной точке они не
/// передаются, но запрещённое — отказ потока.
pub fn check_trailers(fields: &[Field]) -> Result<(), Malformed> {
    for (n, v) in fields {
        if n.starts_with(b":") {
            return Err(Malformed("pseudo-header in trailers"));
        }
        if !valid_name(n) {
            return Err(Malformed("trailer name"));
        }
        if !valid_value(v) {
            return Err(Malformed("trailer value"));
        }
        if matches!(
            &n[..],
            b"connection"
                | b"proxy-connection"
                | b"keep-alive"
                | b"transfer-encoding"
                | b"upgrade"
                | b"te"
                | b"host"
                | b"content-length"
                | b"trailer"
        ) {
            return Err(Malformed("field not allowed in trailers"));
        }
    }
    Ok(())
}
