//! Ответ входной точки (HTTP/1.1) → заголовки и тело потока HTTP/2.
//!
//! Заголовок разбирает `wsos_http1::parse_response` (тот же строгий разбор,
//! что у входной точки к программе), поля соединения отброшены, имена — в
//! нижнем регистре. Тело — по длине, chunked (раскодируется: в HTTP/2 его
//! нет) или до закрытия. Информационные ответы (`100 Continue` входной
//! точки на `Expect`, `103 Early Hints` программы) идут клиенту отдельными
//! HEADERS без `END_STREAM` (RFC 9113, 8.1): клиент, который ждёт `100`
//! перед телом, иначе ждал бы до своего тайм-аута.

use crate::hpack;
use alloc::vec::Vec;
use wsos_http1::{Body, Method};

/// Ответ не разобрать: клиенту — 502 (если заголовков ещё не было) или
/// сброс потока.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadGateway;

const MAX_LINE: usize = 4096;
const MAX_TRAILERS: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Chunk {
    Size { digits: u8 },
    Ext,
    SizeLf,
    Data,
    DataCr,
    DataLf,
    TrailerStart,
    Trailer,
    TrailerLf,
    EndLf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Head,
    Length(u64),
    Chunked(Chunk),
    UntilClose,
    Done,
}

/// Разбор ответа одного потока.
#[derive(Debug)]
pub struct Response {
    phase: Phase,
    head: Vec<u8>,
    /// Поиск конца заголовка в `head`.
    scan: wsos_http1::HeadScan,
    method: Method,
    size: u64,
    line: usize,
    trailers: usize,
    /// Статус отданного заголовка (для журнала и проверок).
    pub status: Option<u16>,
    /// Входная точка оставит соединение открытым (нет `Connection: close`,
    /// тело — не до закрытия).
    keep: bool,
}

/// Что получилось из очередных байт.
#[derive(Debug, Default)]
pub struct Parsed {
    /// Блоки HPACK информационных ответов (1xx), по порядку.
    pub informational: Vec<Vec<u8>>,
    /// Блок HPACK заголовков ответа (готов целиком).
    pub headers: Option<Vec<u8>>,
    /// Байты тела.
    pub data: Vec<u8>,
    /// Ответ кончился (после `headers` и `data`).
    pub end: bool,
}

impl Response {
    pub fn new(head_request: bool) -> Self {
        Self {
            phase: Phase::Head,
            head: Vec::new(),
            // Ответ уже прошёл входную точку: с её заголовками (L6).
            scan: wsos_http1::HeadScan::after_gateway(),
            method: if head_request {
                Method::Head
            } else {
                Method::Get
            },
            size: 0,
            line: 0,
            trailers: 0,
            status: None,
            keep: false,
        }
    }

    /// Ответ на `HEAD`: тела нет.
    pub fn head_request(&self) -> bool {
        self.method == Method::Head
    }

    pub fn head_done(&self) -> bool {
        self.phase != Phase::Head
    }

    pub fn done(&self) -> bool {
        self.phase == Phase::Done
    }

    /// Ответ кончился, и входная точка держит соединение: по нему можно
    /// послать следующий запрос.
    pub fn keep_alive(&self) -> bool {
        self.done() && self.keep
    }

    /// Разбирает байты апстрима; возвращает, сколько принято (остаток после
    /// конца ответа не нужен).
    pub fn feed(&mut self, buf: &[u8], out: &mut Parsed) -> Result<usize, BadGateway> {
        let mut i = 0;
        while i < buf.len() {
            match self.phase {
                Phase::Done => return Ok(i),
                Phase::Head => {
                    let take = (wsos_http1::MAX_HEAD + wsos_http1::GATEWAY_SLACK + 4)
                        .saturating_sub(self.head.len())
                        .min(buf.len() - i);
                    let before = self.head.len();
                    self.head.extend_from_slice(&buf[i..i + take]);
                    let n = match self.scan.scan(&self.head) {
                        Ok(Some(n)) => {
                            self.scan = wsos_http1::HeadScan::after_gateway();
                            n
                        }
                        Ok(None) if take > 0 => {
                            i += take;
                            continue;
                        }
                        _ => return Err(BadGateway),
                    };
                    i += n - before;
                    self.head.truncate(n);
                    self.headers(out)?;
                }
                Phase::Length(left) => {
                    let take = (buf.len() - i).min(usize::try_from(left).unwrap_or(usize::MAX));
                    out.data.extend_from_slice(&buf[i..i + take]);
                    i += take;
                    let left = left - take as u64;
                    self.phase = if left == 0 {
                        Phase::Done
                    } else {
                        Phase::Length(left)
                    };
                }
                Phase::UntilClose => {
                    out.data.extend_from_slice(&buf[i..]);
                    i = buf.len();
                }
                Phase::Chunked(c) => i += self.chunk(c, &buf[i..], out)?,
            }
            if self.phase == Phase::Done {
                out.end = true;
                return Ok(i);
            }
        }
        Ok(i)
    }

    /// Апстрим закрыл соединение: `Ok` — ответ кончился как надо.
    pub fn eof(&mut self, out: &mut Parsed) -> Result<(), BadGateway> {
        match self.phase {
            Phase::UntilClose => {
                self.phase = Phase::Done;
                out.end = true;
                Ok(())
            }
            Phase::Done => Ok(()),
            _ => Err(BadGateway),
        }
    }

    fn headers(&mut self, out: &mut Parsed) -> Result<(), BadGateway> {
        let r = wsos_http1::parse_response_after_gateway(&self.head, self.method)
            .map_err(|_| BadGateway)?;
        let mut block = Vec::new();
        hpack::encode_status(r.status, &mut block);
        let mut name = Vec::new();
        for (n, v) in r.fields(&self.head) {
            name.clear();
            name.extend(n.iter().map(u8::to_ascii_lowercase));
            if matches!(
                &name[..],
                b"connection"
                    | b"keep-alive"
                    | b"proxy-connection"
                    | b"transfer-encoding"
                    | b"upgrade"
                    | b"te"
            ) {
                continue;
            }
            hpack::encode_field(&name, v, &mut block);
        }
        if r.informational() {
            // Длины у 1xx нет: дальше — следующий заголовок.
            self.head.clear();
            out.informational.push(block);
            return Ok(());
        }
        self.status = Some(r.status);
        self.keep = !r.upstream_close && r.body != Body::UntilClose;
        self.phase = match r.body {
            Body::None | Body::Length(0) => Phase::Done,
            Body::Length(n) => Phase::Length(n),
            Body::Chunked => Phase::Chunked(Chunk::Size { digits: 0 }),
            Body::UntilClose => Phase::UntilClose,
        };
        self.head = Vec::new();
        out.headers = Some(block);
        Ok(())
    }

    /// Тело chunked: данные блоков — в `out.data`, остальное отбрасывается.
    fn chunk(&mut self, mut st: Chunk, buf: &[u8], out: &mut Parsed) -> Result<usize, BadGateway> {
        let mut i = 0;
        while i < buf.len() {
            let b = buf[i];
            st = match st {
                Chunk::Size { digits } => match (b as char).to_digit(16) {
                    Some(d) if digits < 15 => {
                        self.size = self.size * 16 + u64::from(d);
                        Chunk::Size { digits: digits + 1 }
                    }
                    None if digits > 0 && b == b';' => {
                        self.line = 0;
                        Chunk::Ext
                    }
                    None if digits > 0 && b == b'\r' => Chunk::SizeLf,
                    _ => return Err(BadGateway),
                },
                Chunk::Ext => match b {
                    b'\r' => Chunk::SizeLf,
                    b if (b < 0x20 && b != b'\t') || b == 0x7f => return Err(BadGateway),
                    _ => {
                        self.line += 1;
                        if self.line > MAX_LINE {
                            return Err(BadGateway);
                        }
                        Chunk::Ext
                    }
                },
                Chunk::SizeLf if b == b'\n' => {
                    if self.size == 0 {
                        self.line = 0;
                        Chunk::TrailerStart
                    } else {
                        Chunk::Data
                    }
                }
                Chunk::Data => {
                    let take =
                        (buf.len() - i).min(usize::try_from(self.size).unwrap_or(usize::MAX));
                    out.data.extend_from_slice(&buf[i..i + take]);
                    self.size -= take as u64;
                    i += take;
                    st = if self.size == 0 {
                        Chunk::DataCr
                    } else {
                        Chunk::Data
                    };
                    continue;
                }
                Chunk::DataCr if b == b'\r' => Chunk::DataLf,
                Chunk::DataLf if b == b'\n' => Chunk::Size { digits: 0 },
                Chunk::TrailerStart => match b {
                    b'\r' => Chunk::EndLf,
                    b'\n' | b' ' | b'\t' => return Err(BadGateway),
                    _ => {
                        self.trailers += 1;
                        Chunk::Trailer
                    }
                },
                Chunk::Trailer => match b {
                    b'\r' => Chunk::TrailerLf,
                    b'\n' => return Err(BadGateway),
                    _ => {
                        self.trailers += 1;
                        if self.trailers > MAX_TRAILERS {
                            return Err(BadGateway);
                        }
                        Chunk::Trailer
                    }
                },
                Chunk::TrailerLf if b == b'\n' => Chunk::TrailerStart,
                Chunk::EndLf if b == b'\n' => {
                    self.phase = Phase::Done;
                    return Ok(i + 1);
                }
                _ => return Err(BadGateway),
            };
            i += 1;
        }
        self.phase = Phase::Chunked(st);
        Ok(i)
    }
}
