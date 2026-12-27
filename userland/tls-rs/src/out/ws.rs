//! Исходящий WebSocket (RFC 6455, правила с `body = "websocket"`). Кадры
//! программы шлюз собирает в сообщения, проверяет каждое по правилам `SEND` и
//! отправляет заново; кадры поставщика — на ключ внутри. Ping, сжатие и
//! причина закрытия мимо правил не проходят.

use super::json;
use super::quota::Denied;
use crate::https::{Duplex, Res};
use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::fd::{AsRawFd, RawFd};
use std::time::{Duration, Instant};
use wsos_manifest::keys::{base64_decode, base64_encode};

/// Сообщение программы и поставщика — не больше.
const MAX_SENT: usize = 256 << 10;
const MAX_RECEIVED: usize = 4 << 20;
/// Дольше соединение не живёт: программа открывает новое.
pub const LIFE: Duration = Duration::from_secs(24 * 3600);
/// Поставщик молчит столько — шлюз шлёт ping, вдвое дольше — связи нет.
const QUIET: Duration = Duration::from_secs(60);

const TEXT: u8 = 1;
const BINARY: u8 = 2;
const CLOSE: u8 = 8;
const PING: u8 = 9;
const PONG: u8 = 10;

/// Коды закрытия.
const GOING_AWAY: u16 = 1001;
const BAD_FRAME: u16 = 1002;
const REFUSED: u16 = 1008;
const TOO_LARGE: u16 = 1009;
const TRY_LATER: u16 = 1013;

// ------------------------------------------------------------- рукопожатие

/// Ключ рукопожатия из запроса программы. `Upgrade` и `Connection` проверил
/// разбор запроса.
pub fn asked(headers: &[(String, String)]) -> Result<String, Denied> {
    let one = |name: &str| {
        let mut all = headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case(name));
        all.next()
            .filter(|_| all.next().is_none())
            .map(|(_, v)| v.trim())
    };
    let key = one("sec-websocket-key").filter(|k| base64_decode(k).is_some_and(|k| k.len() == 16));
    key.filter(|_| one("sec-websocket-version") == Some("13"))
        .map(str::to_string)
        .ok_or_else(|| Denied::new(400, "a WebSocket handshake is expected here"))
}

/// Ключ рукопожатия шлюза с поставщиком.
pub fn new_key() -> Res<String> {
    Ok(base64_encode(&random::<16>()?, true))
}

/// Ответ на ключ рукопожатия.
pub fn accept(key: &str) -> String {
    let text = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let hash = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, text.as_bytes());
    base64_encode(hash.as_ref(), true)
}

fn random<const N: usize>() -> Res<[u8; N]> {
    let mut out = [0; N];
    SystemRandom::new()
        .fill(&mut out)
        .map_err(|_| "no random numbers")?;
    Ok(out)
}

// ------------------------------------------------------------------- кадры

#[derive(Debug, PartialEq, Eq)]
enum Event {
    /// Сообщение целиком; `true` — текст.
    Message(bool, Vec<u8>),
    Ping(Vec<u8>),
    Pong,
    Close(u16, Vec<u8>),
}

/// Собирает сообщения из байтов соединения.
struct Reader {
    buf: Vec<u8>,
    /// Начатое сообщение: текст ли оно и что уже пришло.
    open: Option<(bool, Vec<u8>)>,
    /// Кадры программы — с маской, поставщика — без.
    masked: bool,
    max: usize,
}

impl Reader {
    fn new(masked: bool, max: usize) -> Reader {
        Reader {
            buf: Vec::new(),
            open: None,
            masked,
            max,
        }
    }

    /// Сколько байт держит недособранное сообщение.
    fn held(&self) -> usize {
        self.buf.len() + self.open.as_ref().map_or(0, |(_, data)| data.len())
    }

    /// Следующее событие; ошибка — код закрытия.
    fn next(&mut self) -> Result<Option<Event>, u16> {
        loop {
            let [first, second, rest @ ..] = &self.buf[..] else {
                return Ok(None);
            };
            // Биты сжатия без договорённости о нём — ошибка.
            if first & 0x70 != 0 || (second & 0x80 != 0) != self.masked {
                return Err(BAD_FRAME);
            }
            let (last, op) = (first & 0x80 != 0, first & 0x0f);
            let (wide, len) = match second & 0x7f {
                126 => (
                    2,
                    rest.first_chunk()
                        .map(|n| u64::from(u16::from_be_bytes(*n))),
                ),
                127 => (8, rest.first_chunk().map(|n| u64::from_be_bytes(*n))),
                n => (0, Some(u64::from(n))),
            };
            let Some(len) = len else {
                return Ok(None);
            };
            if op >= CLOSE && (!last || len > 125) {
                return Err(BAD_FRAME);
            }
            let had = self.open.as_ref().map_or(0, |(_, data)| data.len());
            let len = usize::try_from(len)
                .ok()
                .filter(|len| *len <= self.max - had)
                .ok_or(TOO_LARGE)?;
            let head = 2 + wide + if self.masked { 4 } else { 0 };
            if self.buf.len() < head + len {
                return Ok(None);
            }
            let mut data = self.buf[head..head + len].to_vec();
            if self.masked {
                let mask = &self.buf[head - 4..head];
                for (b, m) in data.iter_mut().zip(mask.iter().cycle()) {
                    *b ^= m;
                }
            }
            self.buf.drain(..head + len);
            match (op, &mut self.open) {
                (TEXT | BINARY, None) => self.open = Some((op == TEXT, data)),
                (0, Some((_, all))) => all.append(&mut data),
                (PING, _) => return Ok(Some(Event::Ping(data))),
                (PONG, _) => return Ok(Some(Event::Pong)),
                (CLOSE, _) => {
                    let code = match data.first_chunk() {
                        Some(n) => u16::from_be_bytes(*n),
                        None if data.is_empty() => 1000,
                        None => return Err(BAD_FRAME),
                    };
                    return Ok(Some(Event::Close(code, data.split_off(data.len().min(2)))));
                }
                _ => return Err(BAD_FRAME),
            }
            if last && let Some((text, data)) = self.open.take() {
                return Ok(Some(Event::Message(text, data)));
            }
        }
    }
}

fn frame(op: u8, data: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let bit = if mask.is_some() { 0x80 } else { 0 };
    let mut out = Vec::with_capacity(data.len() + 14);
    out.push(0x80 | op);
    match data.len() {
        n @ 0..=125 => out.push(bit | n as u8),
        n @ 126..=0xffff => {
            out.push(bit | 126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(bit | 127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    match mask {
        None => out.extend_from_slice(data),
        Some(mask) => {
            out.extend_from_slice(&mask);
            out.extend(data.iter().zip(mask.iter().cycle()).map(|(b, m)| b ^ m));
        }
    }
    out
}

/// Тело кадра закрытия: код, который можно передать, и короткая причина.
fn closing(code: u16, why: &str) -> Vec<u8> {
    let code = match code {
        1000..=1003 | 1007..=1014 | 3000..=4999 => code,
        _ => 1000,
    };
    let mut end = why.len().min(120);
    while !why.is_char_boundary(end) {
        end -= 1;
    }
    [&code.to_be_bytes()[..], &why.as_bytes()[..end]].concat()
}

// ------------------------------------------------------------------- сессия

/// Что решает о сообщениях тот, кто открыл соединение.
pub trait Judge {
    /// Сообщение программы, каким оно уйдёт поставщику.
    fn send(&mut self, text: bool, data: Vec<u8>) -> Result<Vec<u8>, Denied>;
    /// Есть ли в сообщении поставщика ключ.
    fn leaks(&mut self, data: &[u8]) -> bool;
    /// Можно ли держать в памяти `size` байт сообщения поставщика.
    fn room(&mut self, size: usize) -> bool;
}

struct Session<'a> {
    app: &'a mut TcpStream,
    far: Duplex,
    judge: &'a mut dyn Judge,
}

/// Чем кончилось: код и причина для программы, код для поставщика.
struct End {
    code: u16,
    why: String,
}

fn end(code: u16, why: impl Into<String>) -> End {
    End {
        code,
        why: why.into(),
    }
}

/// Передаёт сообщения, пока одна из сторон не закроет соединение; возвращает
/// строку для лога.
pub fn run(app: &mut TcpStream, far: Duplex, judge: &mut dyn Judge) -> String {
    let mut s = Session { app, far, judge };
    let End { code, why } = s.relay();
    let body = closing(code, &why);
    let _ = s.app.write_all(&frame(CLOSE, &body, None));
    // Поставщику — только код: причину могла написать программа.
    if let Ok(mask) = random() {
        let _ = s.far.write(&frame(CLOSE, &body[..2], Some(mask)));
    }
    // Непрочитанное при закрытии сбросило бы соединение вместе с причиной.
    let _ = s.app.shutdown(Shutdown::Write);
    let _ = s.app.set_read_timeout(Some(Duration::from_millis(200)));
    let until = Instant::now() + Duration::from_secs(1);
    let mut rest = [0; 4096];
    while Instant::now() < until && s.app.read(&mut rest).is_ok_and(|n| n > 0) {}
    format!("closed: {code} {}", json(&why))
}

impl Session<'_> {
    fn relay(&mut self) -> End {
        let started = Instant::now();
        let mut from_app = Reader::new(true, MAX_SENT);
        let mut from_far = Reader::new(false, MAX_RECEIVED);
        from_far.buf = std::mem::take(&mut self.far.early);
        let mut heard = Instant::now();
        let mut pinged = false;
        // Первый проход — без ожидания: байты могли прийти с рукопожатием.
        let mut more = true;
        loop {
            let ready = match wait(self.app.as_raw_fd(), self.far.fd(), more) {
                Ok(ready) => ready,
                Err(e) => return end(1011, e),
            };
            if ready.1 || more {
                let had = from_far.buf.len();
                let state = self.far.read_now(&mut from_far.buf);
                if from_far.buf.len() > had {
                    (heard, pinged) = (Instant::now(), false);
                }
                if !self.judge.room(from_far.held()) {
                    return end(TRY_LATER, "too many large messages at once");
                }
                if let Err(e) = self.received(&mut from_far) {
                    return e;
                }
                // Память большого сообщения не остаётся за соединением.
                from_far.buf.shrink_to(64 << 10);
                self.judge.room(from_far.held());
                more = match state {
                    Ok(more) => more,
                    Err(e) => {
                        say!("WebSocket: {e}");
                        return end(1014, "the provider closed the connection");
                    }
                };
            }
            if ready.0 {
                let mut chunk = [0; 16 << 10];
                match self.app.read(&mut chunk) {
                    Ok(n) if n > 0 => from_app.buf.extend_from_slice(&chunk[..n]),
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    _ => return end(GOING_AWAY, "the application is gone"),
                }
                if let Err(e) = self.sent(&mut from_app) {
                    return e;
                }
            }
            let quiet = heard.elapsed();
            if quiet >= 2 * QUIET {
                return end(1014, "the provider is silent");
            }
            if quiet >= QUIET && !pinged {
                pinged = true;
                if let Err(e) = self.tell_far(PING, &[]) {
                    return e;
                }
            }
            if started.elapsed() >= LIFE {
                return end(GOING_AWAY, "a connection lives 24 hours: open a new one");
            }
        }
    }

    fn tell_far(&mut self, op: u8, data: &[u8]) -> Result<(), End> {
        random()
            .and_then(|mask| self.far.write(&frame(op, data, Some(mask))))
            .map_err(|e| {
                say!("WebSocket: {e}");
                end(1014, "the provider closed the connection")
            })
    }

    fn tell_app(&mut self, op: u8, data: &[u8]) -> Result<(), End> {
        self.app
            .write_all(&frame(op, data, None))
            .map_err(|_| end(GOING_AWAY, "the application is gone"))
    }

    /// Сообщения поставщика — программе.
    fn received(&mut self, from: &mut Reader) -> Result<(), End> {
        loop {
            match from.next() {
                Ok(None) => return Ok(()),
                Ok(Some(Event::Message(text, data))) => {
                    if self.judge.leaks(&data) {
                        return Err(end(REFUSED, "the message contains the key"));
                    }
                    self.tell_app(if text { TEXT } else { BINARY }, &data)?;
                }
                Ok(Some(Event::Ping(data))) => self.tell_far(PONG, &data)?,
                Ok(Some(Event::Pong)) => {}
                Ok(Some(Event::Close(code, why))) => {
                    let why = if self.judge.leaks(&why) {
                        Vec::new()
                    } else {
                        why
                    };
                    return Err(end(code, String::from_utf8_lossy(&why)));
                }
                Err(code) => return Err(end(code, "a bad frame from the provider")),
            }
        }
    }

    /// Сообщения программы — поставщику, если их пропускают правила.
    fn sent(&mut self, from: &mut Reader) -> Result<(), End> {
        loop {
            match from.next() {
                Ok(None) => return Ok(()),
                Ok(Some(Event::Message(text, data))) => {
                    let data = self
                        .judge
                        .send(text, data)
                        .map_err(|d| end(REFUSED, d.why))?;
                    self.tell_far(if text { TEXT } else { BINARY }, &data)?;
                }
                // Содержимое ping правила не видят: дальше он не идёт.
                Ok(Some(Event::Ping(data))) => self.tell_app(PONG, &data)?,
                Ok(Some(Event::Pong)) => {}
                Ok(Some(Event::Close(code, _))) => return Err(end(code, "")),
                Err(code) => return Err(end(code, "a bad frame from the application")),
            }
        }
    }
}

/// Ждёт данных: от программы, от поставщика.
fn wait(app: RawFd, far: RawFd, now: bool) -> Res<(bool, bool)> {
    let one = |fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let mut fds = [one(app), one(far)];
    let time = if now { 0 } else { 5000 };
    // SAFETY: указатель и длина — от живого массива.
    let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, time) };
    if n < 0 {
        let e = std::io::Error::last_os_error();
        if e.kind() != ErrorKind::Interrupted {
            return Err(format!("poll: {e}"));
        }
        return Ok((false, false));
    }
    Ok((fds[0].revents != 0, fds[1].revents != 0))
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Кадр программы.
    pub fn masked(op: u8, data: &[u8]) -> Vec<u8> {
        frame(op, data, Some([1, 2, 3, 4]))
    }

    pub fn plain(op: u8, data: &[u8]) -> Vec<u8> {
        frame(op, data, None)
    }

    #[test]
    fn the_handshake_is_checked() {
        // Пример из RFC 6455.
        assert_eq!(
            accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        let good = [
            ("Sec-WebSocket-Version", "13"),
            ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ]
        .map(|(n, v)| (n.to_string(), v.to_string()));
        assert_eq!(asked(&good).unwrap(), "dGhlIHNhbXBsZSBub25jZQ==");
        for i in 0..good.len() {
            let mut bad = good.to_vec();
            bad.push(bad[i].clone());
            assert!(asked(&bad).is_err(), "{i} twice");
            bad.truncate(good.len());
            bad[i].1 = "x".into();
            assert!(asked(&bad).is_err(), "{i} bad");
            bad.remove(i);
            assert!(asked(&bad).is_err(), "{i} missing");
        }
    }

    #[test]
    fn frames_become_messages() {
        for size in [0, 1, 125, 126, 65535, 65536] {
            let data: Vec<u8> = (0..size).map(|i| i as u8).collect();
            for (is_masked, wire) in [(true, masked(BINARY, &data)), (false, plain(BINARY, &data))]
            {
                let mut r = Reader::new(is_masked, 1 << 20);
                // По частям: до последнего байта события нет.
                let (last, begin) = wire.split_last().unwrap();
                r.buf.extend_from_slice(begin);
                assert_eq!(r.next(), Ok(None));
                r.buf.push(*last);
                assert_eq!(r.next(), Ok(Some(Event::Message(false, data.clone()))));
                assert_eq!(r.next(), Ok(None));
            }
        }
        // Части сообщения, между ними — ping.
        let mut r = Reader::new(false, 10);
        r.buf = [
            &[0x01, 2][..],
            b"ab",
            &plain(PING, b"p"),
            &[0x80, 1],
            b"c",
            &plain(CLOSE, b"\x0f\xa0no"),
        ]
        .concat();
        assert_eq!(r.next(), Ok(Some(Event::Ping(b"p".to_vec()))));
        assert_eq!(r.next(), Ok(Some(Event::Message(true, b"abc".to_vec()))));
        assert_eq!(r.next(), Ok(Some(Event::Close(4000, b"no".to_vec()))));
    }

    #[test]
    fn bad_frames_are_refused() {
        for (wire, code) in [
            // Сжатие, чужая маска, продолжение без начала, неизвестный кадр.
            (vec![0xc1, 0], BAD_FRAME),
            (vec![0x81, 0x80, 0, 0, 0, 0], BAD_FRAME),
            (vec![0x80, 0], BAD_FRAME),
            (vec![0x83, 0], BAD_FRAME),
            // Новое сообщение внутри начатого, ping частями, код из байта.
            (vec![0x01, 0, 0x81, 0], BAD_FRAME),
            (vec![0x09, 0], BAD_FRAME),
            (vec![0x88, 1, 3], BAD_FRAME),
            // Больше предела — целиком и по частям.
            (vec![0x81, 11], TOO_LARGE),
            (
                vec![0x81, 127, 255, 255, 255, 255, 255, 255, 255, 255],
                TOO_LARGE,
            ),
            ([&[0x01, 6][..], b"abcdef", &[0x80, 5]].concat(), TOO_LARGE),
        ] {
            let mut r = Reader::new(false, 10);
            r.buf = wire.clone();
            assert_eq!(r.next(), Err(code), "{wire:x?}");
        }
        assert_eq!(closing(1006, "x"), b"\x03\xe8x");
        assert_eq!(closing(4004, &"я".repeat(100)).len(), 122);
    }
}
