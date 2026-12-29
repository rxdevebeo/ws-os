//! HTTP/2 к серверу, который HTTP/1.1 не понимает (например, пуши Apple).
//!
//! Обёртка соединения: клиент [`super::Http`] пишет в неё запрос HTTP/1.1 и
//! читает ответ HTTP/1.1, а серверу уходят кадры. Запросы — по одному: второй
//! начинается, когда ответ на первый кончился. Трейлеры отбрасываются.

use super::{Limits, Stream};
use std::io::{Error, ErrorKind, Read, Result, Write};
use std::net::TcpStream;
use wsos_h2::hpack::{self, Decoder, Field};
use wsos_h2::{PREFACE, check_trailers};

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const PUSH_PROMISE: u8 = 5;
const PING: u8 = 6;
const GOAWAY: u8 = 7;
const WINDOW_UPDATE: u8 = 8;
const CONTINUATION: u8 = 9;

const END_STREAM: u8 = 1;
const ACK: u8 = 1;
const END_HEADERS: u8 = 4;
const PADDED: u8 = 8;
const WITH_PRIORITY: u8 = 0x20;

/// Кадр больше сервер не пришлёт и не получит.
const MAX_FRAME: usize = 16 << 10;
/// Столько ответа сервер шлёт, не дожидаясь, пока его прочтут; пока столько не
/// прочитано, нового окна он не получает.
const WINDOW: u32 = 1 << 20;
const MAX_WINDOW: i64 = (1 << 31) - 1;
/// Заголовков ответа.
const MAX_BLOCK: usize = 64 << 10;
/// Служебных кадров на запрос: тело в 64 МиБ сервер вправе принимать
/// мелкими окнами, но не бесконечно мелкими.
const MAX_SERVICE: u32 = 50_000;

fn bad(why: &'static str) -> Error {
    Error::new(ErrorKind::InvalidData, format!("HTTP/2: {why}"))
}

fn frame(kind: u8, flags: u8, id: u32, payload: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
    out.extend_from_slice(&[kind, flags]);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(payload);
}

fn number(bytes: &[u8]) -> Result<u32> {
    let four = bytes.try_into().map_err(|_| bad("frame size"))?;
    Ok(u32::from_be_bytes(four))
}

pub struct Http2 {
    stream: Box<dyn Stream>,
    decoder: Decoder,
    /// Байты сервера, ещё не целый кадр.
    input: Vec<u8>,
    /// Поток запроса; до первого — 0.
    id: u32,
    /// Заголовки запроса, пока не кончились.
    asked: Vec<u8>,
    is_head: bool,
    /// Осталось отправить тела.
    to_send: u64,
    /// Окна: соединения, потока и с чего поток начинает.
    window: i64,
    stream_window: i64,
    first_window: i64,
    /// Прочитано и серверу не сказано.
    taken: u32,
    /// Заголовки ответа из нескольких кадров; `true` — с ними поток кончился.
    block: Option<(Vec<u8>, bool)>,
    /// Ответ для клиента: байты HTTP/1.1 и сколько из них отдано.
    ready: Vec<u8>,
    given: usize,
    /// Заголовки ответа (не 1xx) пришли.
    answered: bool,
    /// Байтов в промежуточных ответах (1xx) на этот запрос.
    interim: usize,
    /// Осталось тела по `content-length`; `None` — длины нет, ответ блоками.
    to_come: Option<u64>,
    ended: bool,
    /// Сервер новых запросов не примет.
    closing: bool,
    service: u32,
}

impl Http2 {
    pub fn new(mut stream: Box<dyn Stream>) -> Result<Http2> {
        let mut out = PREFACE.to_vec();
        let settings = [
            (2u16, 0u32), // ENABLE_PUSH
            (4, WINDOW),  // INITIAL_WINDOW_SIZE
            (6, MAX_BLOCK as u32),
        ];
        let settings: Vec<u8> = settings
            .iter()
            .flat_map(|(n, v)| [&n.to_be_bytes()[..], &v.to_be_bytes()].concat())
            .collect();
        frame(SETTINGS, 0, 0, &settings, &mut out);
        frame(WINDOW_UPDATE, 0, 0, &(WINDOW - 65_535).to_be_bytes(), &mut out);
        stream.write_all(&out)?;
        Ok(Http2 {
            stream,
            decoder: Decoder::new(),
            input: Vec::new(),
            id: 0,
            asked: Vec::new(),
            is_head: false,
            to_send: 0,
            window: 65_535,
            stream_window: 0,
            first_window: 65_535,
            taken: 0,
            block: None,
            ready: Vec::new(),
            given: 0,
            answered: false,
            interim: 0,
            to_come: None,
            ended: true,
            closing: false,
            service: 0,
        })
    }

    /// Заголовки запроса HTTP/1.1 — в кадры.
    fn ask(&mut self, head: &[u8]) -> Result<()> {
        let wrong = || Error::new(ErrorKind::InvalidInput, "HTTP/2: bad request");
        let head = std::str::from_utf8(head).map_err(|_| wrong())?;
        let mut lines = head.split("\r\n");
        let mut first = lines.next().unwrap_or("").split(' ');
        let (Some(method), Some(path)) = (first.next(), first.next()) else {
            return Err(wrong());
        };
        let mut fields: Vec<(String, &str)> = Vec::new();
        let mut host = "";
        self.to_send = 0;
        for line in lines.filter(|l| !l.is_empty()) {
            let (name, value) = line.split_once(':').ok_or_else(wrong)?;
            let (name, value) = (name.to_ascii_lowercase(), value.trim());
            match name.as_str() {
                "host" => host = value,
                // Соединением здесь управляют кадры (RFC 9113, 8.2.2).
                "connection" | "keep-alive" | "proxy-connection" | "te" => {}
                "transfer-encoding" | "upgrade" => return Err(wrong()),
                "content-length" => {
                    self.to_send = value.parse().map_err(|_| wrong())?;
                    fields.push((name, value));
                }
                _ => fields.push((name, value)),
            }
        }
        let mut block = Vec::new();
        for (name, value) in [
            (":method", method),
            (":scheme", "https"),
            (":authority", host),
            (":path", path),
        ] {
            hpack::encode_field(name.as_bytes(), value.as_bytes(), &mut block);
        }
        for (name, value) in &fields {
            hpack::encode_field(name.as_bytes(), value.as_bytes(), &mut block);
        }
        self.id = if self.id == 0 { 1 } else { self.id + 2 };
        self.is_head = method == "HEAD";
        self.stream_window = self.first_window;
        self.ready.clear();
        self.given = 0;
        self.service = 0;
        self.answered = false;
        self.interim = 0;
        self.to_come = None;
        self.ended = false;
        let mut out = Vec::new();
        let last = block.len().div_ceil(MAX_FRAME) - 1;
        for (i, part) in block.chunks(MAX_FRAME).enumerate() {
            let kind = if i == 0 { HEADERS } else { CONTINUATION };
            let end = if i == 0 && self.to_send == 0 { END_STREAM } else { 0 };
            let whole = if i == last { END_HEADERS } else { 0 };
            frame(kind, end | whole, self.id, part, &mut out);
        }
        self.stream.write_all(&out)
    }

    /// Говорит серверу, сколько прочитано, — если прочёл и клиент: сервер,
    /// который отвечает, не принимая запроса, иначе занял бы всю память.
    fn credit(&mut self) -> Result<()> {
        if self.taken < WINDOW / 4 || self.ready.len() - self.given >= WINDOW as usize {
            return Ok(());
        }
        let more = std::mem::take(&mut self.taken).to_be_bytes();
        let mut out = Vec::new();
        frame(WINDOW_UPDATE, 0, 0, &more, &mut out);
        if !self.ended {
            frame(WINDOW_UPDATE, 0, self.id, &more, &mut out);
        }
        self.stream.write_all(&out)?;
        self.stream.flush()
    }

    /// Читает и разбирает один кадр. `quiet` — серверу уже ничего не писать.
    fn turn(&mut self, quiet: bool) -> Result<()> {
        if !quiet {
            self.credit()?;
        }
        loop {
            if let Some(head) = self.input.first_chunk::<9>() {
                let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
                if len > MAX_FRAME {
                    return Err(bad("frame size"));
                }
                if self.input.len() >= 9 + len {
                    let (kind, flags) = (head[3], head[4]);
                    let id = u32::from_be_bytes([head[5] & 0x7f, head[6], head[7], head[8]]);
                    let payload = self.input[9..9 + len].to_vec();
                    self.input.drain(..9 + len);
                    return self.handle(kind, flags, id, payload, quiet);
                }
            }
            let mut chunk = [0; MAX_FRAME];
            let n = if quiet {
                self.stream.read_only(&mut chunk)?
            } else {
                self.stream.read(&mut chunk)?
            };
            if n == 0 {
                return Err(Error::new(
                    ErrorKind::ConnectionReset,
                    "HTTP/2: the server closed the connection",
                ));
            }
            self.input.extend_from_slice(&chunk[..n]);
        }
    }

    fn handle(
        &mut self,
        kind: u8,
        flags: u8,
        id: u32,
        mut payload: Vec<u8>,
        quiet: bool,
    ) -> Result<()> {
        if self.block.is_some() && (kind != CONTINUATION || id != self.id) {
            return Err(bad("a frame inside of headers"));
        }
        // Пустой DATA тоже служебный: данных в нём нет, а окно его не считает.
        if !matches!(kind, DATA | HEADERS) || kind == DATA && payload.is_empty() {
            self.service += 1;
            if self.service > MAX_SERVICE {
                return Err(bad("too many service frames"));
            }
        }
        let is_ours = id == self.id && id != 0 && !self.ended;
        let mut reply = Vec::new();
        match kind {
            DATA | HEADERS if !is_ours => return Err(bad("a frame of no request")),
            DATA => {
                if !self.answered {
                    return Err(bad("data before headers"));
                }
                let size = payload.len() as u32;
                self.taken += size;
                // Сервер обещал не больше окна.
                if self.taken > WINDOW {
                    return Err(bad("flow control"));
                }
                unpad(flags, &mut payload)?;
                self.data(&payload)?;
                if flags & END_STREAM != 0 {
                    self.end()?;
                }
                if !quiet {
                    self.credit()?;
                }
            }
            HEADERS => {
                unpad(flags, &mut payload)?;
                if flags & WITH_PRIORITY != 0 {
                    if payload.len() < 5 {
                        return Err(bad("frame size"));
                    }
                    payload.drain(..5);
                }
                self.block = Some((payload, flags & END_STREAM != 0));
                if flags & END_HEADERS != 0 {
                    self.headers()?;
                }
            }
            CONTINUATION => {
                let (block, _) = self.block.as_mut().ok_or(bad("continuation of nothing"))?;
                block.extend_from_slice(&payload);
                if block.len() > MAX_BLOCK {
                    return Err(bad("headers too large"));
                }
                if flags & END_HEADERS != 0 {
                    self.headers()?;
                }
            }
            SETTINGS if id != 0 => return Err(bad("settings of a stream")),
            SETTINGS if flags & ACK != 0 => {}
            SETTINGS => {
                self.settings(&payload)?;
                frame(SETTINGS, ACK, 0, &[], &mut reply);
            }
            PING if id != 0 || payload.len() != 8 => return Err(bad("ping")),
            PING if flags & ACK == 0 => frame(PING, ACK, 0, &payload, &mut reply),
            WINDOW_UPDATE => {
                let more = i64::from(number(&payload)? & 0x7fff_ffff);
                let window = match id {
                    0 => &mut self.window,
                    _ if is_ours => &mut self.stream_window,
                    _ => return Ok(()),
                };
                *window += more;
                if more == 0 || *window > MAX_WINDOW {
                    return Err(bad("flow control"));
                }
            }
            RST_STREAM => {
                let code = number(&payload)?;
                if is_ours {
                    return Err(Error::new(
                        ErrorKind::ConnectionReset,
                        format!("HTTP/2: the server dropped the request, code {code}"),
                    ));
                }
            }
            GOAWAY => {
                self.closing = true;
                let last = number(payload.get(..4).unwrap_or(&[]))? & 0x7fff_ffff;
                let code = number(payload.get(4..8).unwrap_or(&[]))?;
                if !self.ended && self.id > last {
                    return Err(Error::new(
                        ErrorKind::ConnectionReset,
                        format!("HTTP/2: the server closes the connection, code {code}"),
                    ));
                }
            }
            PUSH_PROMISE => return Err(bad("push was not allowed")),
            // Незнакомые кадры пропускаются (RFC 9113, 5.5).
            _ => {}
        }
        if !reply.is_empty() && !quiet {
            self.stream.write_all(&reply)?;
            self.stream.flush()?;
        }
        Ok(())
    }

    fn settings(&mut self, payload: &[u8]) -> Result<()> {
        let (all, []) = payload.as_chunks::<6>() else {
            return Err(bad("settings"));
        };
        for [a, b, value @ ..] in all {
            let value = i64::from(u32::from_be_bytes(*value));
            // Остальное не касается: таблицы сжатия у запросов нет, кадр
            // не больше наименьшего предела, запрос всегда один.
            if u16::from_be_bytes([*a, *b]) == 4 {
                if value > MAX_WINDOW {
                    return Err(bad("flow control"));
                }
                self.stream_window += value - self.first_window;
                self.first_window = value;
                if self.stream_window > MAX_WINDOW {
                    return Err(bad("flow control"));
                }
            }
        }
        Ok(())
    }

    /// Заголовки пришли целиком: ответ, промежуточный ответ или трейлеры.
    fn headers(&mut self) -> Result<()> {
        let (block, is_last) = self.block.take().ok_or(bad("no headers"))?;
        let mut fields: Vec<Field> = Vec::new();
        match self.decoder.decode(&block, MAX_BLOCK, &mut fields) {
            Ok(true) => {}
            Ok(false) => return Err(bad("headers too large")),
            Err(_) => return Err(bad("compression of headers")),
        }
        if self.answered {
            if !is_last {
                return Err(bad("headers in the middle of an answer"));
            }
            return self.end();
        }
        let status = match fields.first() {
            Some((name, value)) if name == b":status" => std::str::from_utf8(value)
                .ok()
                .filter(|v| v.len() == 3)
                .and_then(|v| v.parse::<u16>().ok())
                .filter(|v| (100..=599).contains(v) && *v != 101),
            _ => None,
        };
        let status = status.ok_or(bad("no status"))?;
        fields.remove(0);
        // Длина — отдельно, остальное — по тем же правилам, что трейлеры.
        let mut length = None;
        for (_, value) in fields.iter().filter(|(n, _)| n == b"content-length") {
            let text = std::str::from_utf8(value).ok();
            let n = text.filter(|v| v.bytes().all(|b| b.is_ascii_digit()));
            let n: u64 = n.and_then(|v| v.parse().ok()).ok_or(bad("content-length"))?;
            if length.replace(n).is_some_and(|old| old != n) {
                return Err(bad("content-length"));
            }
        }
        fields.retain(|(n, _)| n != b"content-length" && n != b"trailer");
        check_trailers(&fields).map_err(|e| bad(e.0))?;
        if status < 200 && is_last {
            return Err(bad("no answer"));
        }
        let mut head = format!("HTTP/1.1 {status} \r\n").into_bytes();
        for (name, value) in &fields {
            head.extend_from_slice(&[name, &b": "[..], value, b"\r\n"].concat());
        }
        if status < 200 {
            // Ответам 1xx нет числа: сервер слал бы их без конца.
            self.interim += head.len();
            if self.interim > crate::https::MAX_HEAD {
                return Err(bad("too many interim answers"));
            }
        }
        let has_body = !self.is_head && status != 204 && status != 304;
        if status >= 200 {
            self.answered = true;
            match length {
                Some(n) => head.extend_from_slice(format!("content-length: {n}\r\n").as_bytes()),
                None if !has_body => {}
                None if is_last => head.extend_from_slice(b"content-length: 0\r\n"),
                None => head.extend_from_slice(b"transfer-encoding: chunked\r\n"),
            }
            self.to_come = match length {
                _ if !has_body => Some(0),
                None if is_last => Some(0),
                length => length,
            };
        }
        head.extend_from_slice(b"\r\n");
        self.give(&head);
        if is_last { self.end() } else { Ok(()) }
    }

    fn data(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        match &mut self.to_come {
            Some(left) => {
                *left = left
                    .checked_sub(data.len() as u64)
                    .ok_or(bad("more data than content-length"))?;
                self.give(data);
            }
            None => {
                self.give(format!("{:x}\r\n", data.len()).as_bytes());
                self.give(data);
                self.give(b"\r\n");
            }
        }
        Ok(())
    }

    fn end(&mut self) -> Result<()> {
        match self.to_come {
            None => self.give(b"0\r\n\r\n"),
            Some(0) => {}
            Some(_) => return Err(bad("less data than content-length")),
        }
        self.ended = true;
        Ok(())
    }

    fn give(&mut self, data: &[u8]) {
        if self.given == self.ready.len() {
            self.ready.clear();
            self.given = 0;
        }
        self.ready.extend_from_slice(data);
    }

    fn get(&mut self, buf: &mut [u8], quiet: bool) -> Result<usize> {
        // Последние байты тела — только с концом потока: соединение после них
        // уходит следующему запросу.
        while !self.ended && (self.given == self.ready.len() || self.to_come == Some(0)) {
            self.turn(quiet)?;
        }
        // Между запросами: служебные кадры — не лишний ответ.
        if self.given == self.ready.len() && self.to_send == 0 {
            while !self.closing && self.asked.is_empty() && self.id != 0 {
                self.turn(quiet)?;
            }
            return Ok(0);
        }
        let n = buf.len().min(self.ready.len() - self.given);
        buf[..n].copy_from_slice(&self.ready[self.given..self.given + n]);
        self.given += n;
        Ok(n)
    }
}

/// Убирает дополнение кадра.
fn unpad(flags: u8, payload: &mut Vec<u8>) -> Result<()> {
    if flags & PADDED != 0 {
        let pad = usize::from(*payload.first().ok_or(bad("padding"))?);
        if pad >= payload.len() {
            return Err(bad("padding"));
        }
        payload.truncate(payload.len() - pad);
        payload.remove(0);
    }
    Ok(())
}

impl Read for Http2 {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        self.get(buf, false)
    }
}

impl Write for Http2 {
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        if self.to_send == 0 {
            // Заголовки: до пустой строки включительно.
            let had = self.asked.len();
            self.asked.extend_from_slice(buf);
            let Some(end) = super::find(&self.asked, b"\r\n\r\n").map(|at| at + 4) else {
                return Ok(buf.len());
            };
            let mut head = std::mem::take(&mut self.asked);
            head.truncate(end);
            self.ask(&head)?;
            return Ok(end - had);
        }
        while self.window.min(self.stream_window) <= 0 && !self.ended {
            self.turn(false)?;
        }
        if self.ended {
            // Сервер ответил, не дождавшись тела.
            return Err(ErrorKind::BrokenPipe.into());
        }
        let room = self.window.min(self.stream_window) as u64;
        let n = (buf.len().min(MAX_FRAME) as u64).min(room).min(self.to_send);
        self.to_send -= n;
        self.window -= n as i64;
        self.stream_window -= n as i64;
        let end = if self.to_send == 0 { END_STREAM } else { 0 };
        let mut out = Vec::with_capacity(9 + n as usize);
        frame(DATA, end, self.id, &buf[..n as usize], &mut out);
        self.stream.write_all(&out)?;
        Ok(n as usize)
    }

    fn flush(&mut self) -> Result<()> {
        self.stream.flush()
    }
}

impl Stream for Http2 {
    fn tcp(&self) -> &TcpStream {
        self.stream.tcp()
    }

    fn renew(&mut self, limits: Limits) -> bool {
        self.ended
            && !self.closing
            && self.to_send == 0
            && self.id < (1 << 31) - 3
            && self.stream.renew(limits)
    }

    fn read_only(&mut self, buf: &mut [u8]) -> Result<usize> {
        self.get(buf, true)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Failed, Http, Limits, Resp};
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};
    use std::thread::JoinHandle;
    use wsos_h2::Conn;

    fn http() -> Http {
        Http::new("fixture", rustls::RootCertStore::empty())
            .unwrap()
            .reusing()
            .over_http2()
    }

    fn listen() -> (TcpListener, String) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let url = format!("http://{}/x", listener.local_addr().unwrap());
        (listener, url)
    }

    /// Сервер — HTTP/2 входа WS-OS: строгий к клиенту. Отвечает по очереди на
    /// одном соединении и возвращает запросы, какими их видит программа.
    fn serving(answers: Vec<Vec<u8>>) -> (String, JoinHandle<Vec<Vec<u8>>>) {
        let (listener, url) = listen();
        let thread = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            let mut conn = Conn::new(wsos_h2::Limits::default());
            let mut requests = Vec::new();
            let mut open: Option<(u32, Vec<u8>, usize)> = None;
            let mut chunk = [0; 16 << 10];
            while let Ok(n @ 1..) = tcp.read(&mut chunk) {
                conn.recv(&chunk[..n]).unwrap();
                for id in conn.opened() {
                    assert!(open.replace((id, Vec::new(), 0)).is_none(), "one at a time");
                }
                loop {
                    if let Some((id, request, sent)) = &mut open {
                        let id = *id;
                        request.extend_from_slice(conn.up_pending(id));
                        conn.up_written(id, conn.up_pending(id).len());
                        if conn.request_complete(id) {
                            let answer = &answers[requests.len()];
                            *sent += conn.response(id, &answer[*sent..]);
                            if *sent == answer.len() {
                                conn.response_eof(id);
                                requests.push(std::mem::take(request));
                                open = None;
                            }
                        }
                    }
                    conn.flush();
                    if conn.out().is_empty() {
                        break;
                    }
                    tcp.write_all(&std::mem::take(conn.out())).unwrap();
                }
                conn.closed();
            }
            requests
        });
        (url, thread)
    }

    #[test]
    fn requests_go_one_after_another_over_one_connection() {
        let big: Vec<u8> = (0..3 << 20).map(|i: usize| i as u8).collect();
        let long = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", big.len());
        let (url, server) = serving(vec![
            b"HTTP/1.1 400 Bad\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}".to_vec(),
            [long.as_bytes(), &big].concat(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n".to_vec(),
            b"HTTP/1.1 204 No\r\n\r\n".to_vec(),
        ]);
        let http = http();
        let ask = |method: &str, body: Option<&[u8]>| -> Resp {
            let headers = [("X-Topic", "a b"), ("Connection-Id", "7")];
            http.request(method, &url, &headers, body.map(|b| ("text/plain", b)))
                .unwrap()
        };
        let r = ask("POST", Some(b"hello"));
        assert_eq!((r.status, &r.body[..]), (400, &b"{}"[..]));
        assert_eq!(r.header("content-type"), Some("application/json"));
        // Тела больше окон — в обе стороны.
        assert!(ask("POST", Some(&big)).body == big);
        assert_eq!(ask("GET", None).body, b"abcde");
        assert_eq!(ask("HEAD", None).header("content-length"), Some("5"));
        assert_eq!(ask("GET", None).status, 204);
        drop(http);
        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 5);
        let first = String::from_utf8_lossy(&seen[0]).to_lowercase();
        assert!(first.starts_with("post /x http/1.1\r\n"), "{first}");
        for part in ["host: 127.0.0.1:", "x-topic: a b\r\n", "connection-id: 7\r\n", "content-length: 5\r\n"] {
            assert!(first.contains(part), "{part}: {first}");
        }
        assert!(first.ends_with("\r\n\r\nhello"));
        assert!(seen[1].ends_with(&big));
    }

    type Sent<'a> = (u8, u8, u32, &'a [u8]);

    /// Отвечает заготовленными кадрами после первых байт запроса.
    fn scripted(frames: &[Sent<'_>]) -> (String, JoinHandle<()>) {
        let mut out = Vec::new();
        for (kind, flags, id, payload) in frames {
            frame(*kind, *flags, *id, payload, &mut out);
        }
        let (listener, url) = listen();
        let thread = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            let mut chunk = [0; 16 << 10];
            assert!(tcp.read(&mut chunk).unwrap() > 0);
            tcp.write_all(&out).unwrap();
            while tcp.read(&mut chunk).is_ok_and(|n| n > 0) {}
        });
        (url, thread)
    }

    fn fields(all: &[(&str, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, value) in all {
            hpack::encode_field(name.as_bytes(), value.as_bytes(), &mut out);
        }
        out
    }

    fn ask(frames: &[Sent<'_>], body: usize) -> std::result::Result<Resp, String> {
        let (url, server) = scripted(frames);
        let http = http();
        let limits = Limits {
            deadline: std::time::Duration::from_secs(5),
            ..Limits::default()
        };
        let body = vec![b'x'; body];
        let r = http.request_within("POST", &url, &[], Some(("a/b", &body)), limits);
        drop(http);
        server.join().unwrap();
        r.map_err(|e| match e {
            Failed::Sent(e) => e,
            e => panic!("unsent: {e:?}"),
        })
    }

    #[test]
    fn frames_a_server_may_send_are_understood() {
        let ok = fields(&[(":status", "200"), ("x", "1")]);
        let (one, two) = ok.split_at(3);
        let settings = [0, 4, 0, 0, 0, 0];
        let r = ask(
            &[
                (SETTINGS, 0, 0, &settings),
                (PING, 0, 0, &[1; 8]),
                (99, 7, 1, b"unknown"),
                (HEADERS, END_HEADERS, 1, &fields(&[(":status", "103"), ("link", "</a>")])),
                (HEADERS, PADDED | WITH_PRIORITY, 1, &[&[2, 0, 0, 0, 0, 9][..], one, &[0; 2]].concat()),
                (CONTINUATION, END_HEADERS, 1, two),
                (DATA, PADDED, 1, &[&[3][..], b"hel", &[0; 3]].concat()),
                (DATA, 0, 1, b""),
                (DATA, 0, 1, b"lo"),
                (HEADERS, END_HEADERS | END_STREAM, 1, &fields(&[("grpc-status", "0")])),
            ],
            10,
        );
        // Окно закрыто, тело не ушло, но ответ виден.
        let r = r.unwrap();
        assert_eq!((r.status, &r.body[..], r.header("x")), (200, &b"hello"[..], Some("1")));

        // Отказ до конца тела — это ответ.
        let r = ask(
            &[
                (HEADERS, END_HEADERS, 1, &fields(&[(":status", "413"), ("content-length", "3")])),
                (DATA, END_STREAM, 1, b"big"),
                (RST_STREAM, 0, 1, &[0; 4]),
            ],
            1 << 20,
        );
        let r = r.unwrap();
        assert_eq!((r.status, &r.body[..]), (413, &b"big"[..]));
    }

    /// Сервер отвечает, а окна запросу не даёт: копится не больше двух окон.
    #[test]
    fn an_answer_nobody_reads_is_bounded() {
        let ok = fields(&[(":status", "200")]);
        let part = vec![b'x'; MAX_FRAME];
        let mut frames: Vec<Sent<'_>> =
            vec![(SETTINGS, 0, 0, &[0, 4, 0, 0, 0, 0]), (HEADERS, END_HEADERS, 1, &ok)];
        frames.resize(2 + 2 * WINDOW as usize / MAX_FRAME + 1, (DATA, 0, 1, &part));
        let e = ask(&frames, 1 << 20).unwrap_err();
        assert!(e.contains("flow control"), "{e}");
    }

    #[test]
    fn a_bad_server_is_an_error() {
        let ok = fields(&[(":status", "200")]);
        let five = fields(&[(":status", "200"), ("content-length", "5")]);
        let (both, open) = (END_HEADERS | END_STREAM, END_HEADERS);
        let cases: &[(&str, &[Sent<'_>])] = &[
            ("code 7", &[(RST_STREAM, 0, 1, &[0, 0, 0, 7])]),
            ("closes the connection, code 11", &[(GOAWAY, 0, 0, &[0, 0, 0, 0, 0, 0, 0, 11])]),
            ("push", &[(PUSH_PROMISE, open, 1, &[0; 8])]),
            ("data before headers", &[(DATA, 0, 1, b"x")]),
            ("no request", &[(HEADERS, both, 3, &ok)]),
            ("less data", &[(HEADERS, open, 1, &five), (DATA, END_STREAM, 1, b"1234")]),
            ("more data", &[(HEADERS, open, 1, &five), (DATA, END_STREAM, 1, b"123456")]),
            ("no status", &[(HEADERS, both, 1, &fields(&[("x", "1")]))]),
            ("no status", &[(HEADERS, both, 1, &fields(&[(":status", "101")]))]),
            ("no answer", &[(HEADERS, both, 1, &fields(&[(":status", "100")]))]),
            ("trailer value", &[(HEADERS, both, 1, &fields(&[(":status", "200"), ("x", "a\r\nb: c")]))]),
            ("not allowed", &[(HEADERS, both, 1, &fields(&[(":status", "200"), ("transfer-encoding", "chunked")]))]),
            ("compression", &[(HEADERS, both, 1, &[0xff, 0xff])]),
            ("inside of headers", &[(HEADERS, 0, 1, &ok), (PING, 0, 0, &[0; 8])]),
            ("flow control", &[(WINDOW_UPDATE, 0, 0, &[0; 4])]),
            ("flow control", &[(WINDOW_UPDATE, 0, 0, &[0x7f, 0xff, 0xff, 0xff])]),
            ("padding", &[(HEADERS, open, 1, &ok), (DATA, PADDED, 1, &[9, 1])]),
            ("settings", &[(SETTINGS, 0, 0, &[1])]),
        ];
        for (want, frames) in cases {
            let e = ask(frames, 1).unwrap_err();
            assert!(e.contains(want), "{want}: {e}");
        }
        // Поток мелких кадров без ответа не держит программу до срока.
        let pings: Vec<_> = (0..=MAX_SERVICE).map(|_| (99, 0, 0, &[][..])).collect();
        assert!(ask(&pings, 1).unwrap_err().contains("too many"));
        let nothing: Vec<_> = std::iter::once((HEADERS, END_HEADERS, 1, &ok[..]))
            .chain((0..=MAX_SERVICE).map(|_| (DATA, 0, 1, &[][..])))
            .collect();
        assert!(ask(&nothing, 1).unwrap_err().contains("too many"));
        // И ответы 1xx без конца.
        let hint = fields(&[(":status", "103"), ("link", &"x".repeat(1000))]);
        let hints: Vec<_> = (0..70).map(|_| (HEADERS, END_HEADERS, 1, &hint[..])).collect();
        // Тело ждёт окна: ответы копятся, пока их никто не читает.
        let hints = [&[(SETTINGS, 0, 0, &[0, 4, 0, 0, 0, 0][..])][..], &hints].concat();
        let e = ask(&hints, 1 << 20).unwrap_err();
        assert!(e.contains("interim"), "{e}");
        // Кадр больше допустимого — отказ до чтения.
        let (listener, url) = listen();
        let server = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            let _ = tcp.write_all(&[1, 0, 0, 0, 0, 0, 0, 0, 1]);
            while tcp.read(&mut [0; 4096]).is_ok_and(|n| n > 0) {}
        });
        let e = http().request("GET", &url, &[], None).unwrap_err();
        assert!(e.contains("frame size"), "{e}");
        server.join().unwrap();
    }
}
