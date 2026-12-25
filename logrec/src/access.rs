//! Запись журнала запросов: по одной на каждый законченный запрос. Своя, а не
//! [`Record`](crate::Record): её пишут на каждом запросе, поэтому в ней числа
//! и путь как есть, а строка собирается только при чтении.
//!
//! Путь пишет клиент: в тексте всё, кроме видимых символов ASCII, экранировано.
//! Параметров (`?...`) в нём нет, в них бывают секреты.

use crate::{Utc, json_string};
use core::fmt::{self, Write};
use core::net::{IpAddr, Ipv6Addr};

/// Байт пути, которые хранятся.
pub const MAX_PATH: usize = 512;
const MAX_METHOD: usize = 16;
/// Длина, время, длительность, метка сервера, порты, код, флаги, длина метода.
const HEAD: usize = 2 + 8 + 4 + 4 + 2 + 2 + 2 + 1 + 1 + 16;
pub const MAX: usize = HEAD + MAX_METHOD + MAX_PATH;

const H2: u8 = 1;
const HIT: u8 = 2;
const REFRESH: u8 = 4;
const COMPLETED: u8 = 8;
const CUT: u8 = 16;
const CLIENT: u8 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry<'a> {
    /// Когда запрос кончился, мкс Unix.
    pub unix_us: u64,
    pub total_us: u32,
    /// Метка сервера манифеста и порт программы, 0 — нет.
    pub server: u32,
    pub target: u16,
    pub port: u16,
    /// 0 — ответа не было.
    pub status: u16,
    pub client: Option<IpAddr>,
    pub method: &'a str,
    pub path: &'a [u8],
    /// Путь длиннее, чем хранится.
    pub cut: bool,
    pub h2: bool,
    /// Ответ из кэша шлюза; обновление кэша самим шлюзом.
    pub hit: bool,
    pub refresh: bool,
    pub completed: bool,
}

impl<'a> Entry<'a> {
    /// Пишет запись в `out`; её длина.
    pub fn encode(&self, out: &mut [u8; MAX]) -> usize {
        let method = &self.method.as_bytes()[..self.method.len().min(MAX_METHOD)];
        let path = &self.path[..self.path.len().min(MAX_PATH)];
        let mut flags = 0;
        for (on, bit) in [
            (self.h2, H2),
            (self.hit, HIT),
            (self.refresh, REFRESH),
            (self.completed, COMPLETED),
            (self.cut || path.len() < self.path.len(), CUT),
            (self.client.is_some(), CLIENT),
        ] {
            flags |= if on { bit } else { 0 };
        }
        let client = match self.client {
            Some(IpAddr::V4(a)) => a.to_ipv6_mapped(),
            Some(IpAddr::V6(a)) => a,
            None => Ipv6Addr::UNSPECIFIED,
        };
        let len = HEAD + method.len() + path.len();
        let mut at = 0;
        let mut put = |bytes: &[u8]| {
            out[at..at + bytes.len()].copy_from_slice(bytes);
            at += bytes.len();
        };
        put(&(len as u16).to_le_bytes());
        put(&self.unix_us.to_le_bytes());
        put(&self.total_us.to_le_bytes());
        put(&self.server.to_le_bytes());
        put(&self.target.to_le_bytes());
        put(&self.port.to_le_bytes());
        put(&self.status.to_le_bytes());
        put(&[flags, method.len() as u8]);
        put(&client.octets());
        put(method);
        put(path);
        len
    }

    /// Запись в начале `data` и её длина. Данные с тома могут быть любыми.
    pub fn parse(data: &'a [u8]) -> Option<(Self, usize)> {
        let len = record_len(data)?;
        let data = data.get(..len)?;
        fn take<const N: usize>(rest: &mut &[u8]) -> Option<[u8; N]> {
            let (head, tail) = rest.split_first_chunk::<N>()?;
            *rest = tail;
            Some(*head)
        }
        let mut rest = &data[2..];
        let unix_us = u64::from_le_bytes(take(&mut rest)?);
        let total_us = u32::from_le_bytes(take(&mut rest)?);
        let server = u32::from_le_bytes(take(&mut rest)?);
        let target = u16::from_le_bytes(take(&mut rest)?);
        let port = u16::from_le_bytes(take(&mut rest)?);
        let status = u16::from_le_bytes(take(&mut rest)?);
        let [flags, method] = take(&mut rest)?;
        let client = Ipv6Addr::from(take::<16>(&mut rest)?).to_canonical();
        let method = usize::from(method);
        if method > MAX_METHOD {
            return None;
        }
        let (method, path) = rest.split_at_checked(method)?;
        let method = core::str::from_utf8(method).ok()?;
        if path.len() > MAX_PATH || !method.bytes().all(|b| b.is_ascii_uppercase()) {
            return None;
        }
        let on = |bit| flags & bit != 0;
        Some((
            Self {
                unix_us,
                total_us,
                server,
                target,
                port,
                status,
                client: on(CLIENT).then_some(client),
                method,
                path,
                cut: on(CUT),
                h2: on(H2),
                hit: on(HIT),
                refresh: on(REFRESH),
                completed: on(COMPLETED),
            },
            len,
        ))
    }

    /// Строка с `\n`: время, код, длительность, клиент, запрос, программа.
    /// `domain` и `program` — из манифеста, пусто — неизвестны.
    pub fn text(&self, domain: &str, program: &str, out: &mut impl Write) -> fmt::Result {
        write!(out, "{} ", Utc(self.unix_us, 3, ' '))?;
        match self.status {
            0 => out.write_str("---")?,
            code => write!(out, "{code}")?,
        }
        write!(out, " {:>6}.{} ms  ", self.total_us / 1000, self.total_us % 1000 / 100)?;
        match self.client {
            Some(client) => write!(out, "{client}")?,
            None => out.write_char('-')?,
        }
        write!(out, "  {} ", self.method)?;
        match domain {
            "" => write!(out, ":{}", self.port)?,
            name => out.write_str(name)?,
        }
        for &b in self.path {
            write!(out, "{}", core::ascii::escape_default(b))?;
        }
        if self.cut {
            out.write_str("...")?;
        }
        if !program.is_empty() {
            write!(out, "  {program}")?;
        }
        for (on, name) in [
            (self.h2, "h2"),
            (self.hit, "hit"),
            (self.refresh, "refresh"),
            (!self.completed, "cut off"),
        ] {
            if on {
                write!(out, "  {name}")?;
            }
        }
        out.write_char('\n')
    }

    /// Объект JSON в одну строку.
    pub fn json(&self, domain: &str, program: &str, out: &mut impl Write) -> fmt::Result {
        write!(out, "{{\"time\":\"{}Z\",\"client\":", Utc(self.unix_us, 6, 'T'))?;
        match self.client {
            Some(client) => write!(out, "\"{client}\"")?,
            None => out.write_str("null")?,
        }
        write!(out, ",\"method\":\"{}\",\"domain\":", self.method)?;
        json_string(domain, out)?;
        write!(out, ",\"port\":{},\"path\":\"", self.port)?;
        for part in self.path.utf8_chunks() {
            let mut inner = Inner(out);
            json_string(part.valid(), &mut inner)?;
            if !part.invalid().is_empty() {
                out.write_char('\u{fffd}')?;
            }
        }
        write!(
            out,
            "\",\"path_cut\":{},\"status\":{},\"duration_us\":{},\"program\":",
            self.cut, self.status, self.total_us
        )?;
        json_string(program, out)?;
        writeln!(
            out,
            ",\"h2\":{},\"cache_hit\":{},\"refresh\":{},\"completed\":{}}}",
            self.h2, self.hit, self.refresh, self.completed
        )
    }
}

/// Строка JSON без кавычек по краям: `"` внутри уже экранированы.
struct Inner<'a, W>(&'a mut W);

impl<W: Write> Write for Inner<'_, W> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0.write_str(s)
    }

    fn write_char(&mut self, c: char) -> fmt::Result {
        if c == '"' { Ok(()) } else { self.0.write_char(c) }
    }
}

/// Длина записи по её началу; `None` — не запись.
pub fn record_len(data: &[u8]) -> Option<usize> {
    let len = usize::from(u16::from_le_bytes(*data.first_chunk::<2>()?));
    (HEAD..=MAX).contains(&len).then_some(len)
}

/// Байт целых записей в начале `data`, которые поместятся в `room`.
pub fn whole(data: &[u8], room: usize) -> usize {
    let mut at = 0;
    while let Some(len) = record_len(&data[at..]) {
        if at + len > room.min(data.len()) {
            break;
        }
        at += len;
    }
    at
}
