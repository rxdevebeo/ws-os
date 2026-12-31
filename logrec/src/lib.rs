//! Запись лога: время, уровень, подсистема, сообщение и поля.
//!
//! В памяти и на томе запись двоичная ([`encode`], [`Record::parse`]), формат
//! выбирается при выводе ([`Format`]): текст — человеку, NDJSON и logfmt —
//! сборщику логов. Сообщение и строковые поля приходят и от клиентов (пути,
//! имена), и от программ, поэтому экранирование — только здесь: управляющие
//! символы и кавычки не могут ни закончить строку, ни добавить поле.
//!
//! [`access`] — запись журнала запросов, [`block`] — сообщения из нескольких строк, [`ring`] — кольцо записей в памяти, [`segment`] — куски кольцевого файла.

#![no_std]

pub mod access;
pub mod block;
pub mod follow;
mod notice;
pub mod ring;
pub mod uart;
pub mod segment;

pub use notice::Notice;

/// Время записей одного лога: у каждой своё, и по нему узнают, какие записи
/// из памяти уже вытеснены, а какие ещё там.
pub struct Stamps(u64);

impl Stamps {
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self(0)
    }

    /// Время очередной записи: `now_us` или, если оно не больше прежнего, —
    /// следующая микросекунда.
    pub fn next(&mut self, now_us: u64) -> u64 {
        self.0 = now_us.max(self.0 + 1);
        self.0
    }
}

use core::fmt::{self, Write};

/// Наибольшая запись в двоичном виде, байт: сообщение длиннее обрезается.
pub const MAX_RECORD: usize = 8 * 1024;
/// Длина, уровень, число полей, время от загрузки и Unix.
const HEAD: usize = 2 + 1 + 1 + 8 + 8;
/// Место под поля: сообщение занимает остальное.
const FIELDS_ROOM: usize = 1024;
/// Значение поля длиннее обрезается.
const MAX_VALUE: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Info = 0,
    Warning = 1,
    Error = 2,
}

impl Level {
    pub fn name(self) -> &'static str {
        match self {
            Level::Info => "info",
            Level::Warning => "warning",
            Level::Error => "error",
        }
    }

    /// Начало сообщения, по которому уровень виден в тексте.
    fn prefix(self) -> &'static str {
        match self {
            Level::Info => "",
            Level::Warning => "WARNING: ",
            Level::Error => "ERROR: ",
        }
    }

    /// Уровень по сообщению ядра.
    fn of(message: &str) -> Self {
        if message.starts_with("WARNING") {
            Level::Warning
        } else if message.starts_with("ERROR") || message.starts_with("EXCEPTION") {
            Level::Error
        } else {
            Level::Info
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Value<'a> {
    Str(&'a str),
    U64(u64),
    I64(i64),
    Bool(bool),
}

impl<'a> From<&'a str> for Value<'a> {
    fn from(v: &'a str) -> Self {
        Value::Str(v)
    }
}
impl From<u64> for Value<'_> {
    fn from(v: u64) -> Self {
        Value::U64(v)
    }
}
impl From<u32> for Value<'_> {
    fn from(v: u32) -> Self {
        Value::U64(v.into())
    }
}
impl From<i32> for Value<'_> {
    fn from(v: i32) -> Self {
        Value::I64(v.into())
    }
}
impl From<bool> for Value<'_> {
    fn from(v: bool) -> Self {
        Value::Bool(v)
    }
}

/// Поля записи; ключи — строчные буквы, цифры и `_`.
pub type Fields<'a> = &'a [(&'a str, Value<'a>)];

/// Поля вывода программы: в тексте — `имя[pid]: ` перед сообщением.
pub const PROGRAM: &str = "program";
pub const PID: &str = "pid";
pub const STREAM: &str = "stream";
/// Поле сообщения ядра, внутри которого есть слова посетителя или программы:
/// путь запроса, имя файла. Выводится словом `source`, а не само.
pub const QUOTES: &str = "quotes";

/// Что известно о записи, кроме сообщения и полей.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Meta<'a> {
    /// `None` — по началу сообщения.
    pub level: Option<Level>,
    pub uptime_us: u64,
    /// 0 — часов ещё нет.
    pub unix_us: u64,
    pub subsystem: &'a str,
}

/// Байты в буфер до его предела.
struct Writer<'a> {
    out: &'a mut [u8],
    len: usize,
    limit: usize,
}

impl Writer<'_> {
    fn put(&mut self, bytes: &[u8]) -> bool {
        let Some(end) = self.len.checked_add(bytes.len()) else {
            return false;
        };
        if end > self.limit {
            return false;
        }
        self.out[self.len..end].copy_from_slice(bytes);
        self.len = end;
        true
    }
}

/// Байт сообщения, которые запись сохранит при любом имени подсистемы.
pub const MAX_MESSAGE: usize = MAX_RECORD - FIELDS_ROOM - HEAD - 1 - 32 - 2;

/// Начало `s` не длиннее `max` байт, по границе символа.
pub fn cut(s: &str, max: usize) -> &str {
    let mut n = s.len().min(max);
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    &s[..n]
}

impl Write for Writer<'_> {
    /// Что не поместилось, отбрасывается: обрезанное сообщение лучше потерянного.
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let part = cut(s, self.limit - self.len);
        self.put(part.as_bytes());
        if part.len() == s.len() {
            Ok(())
        } else {
            Err(fmt::Error)
        }
    }
}

/// Пишет запись в `out` (не короче [`MAX_RECORD`]); её длина.
pub fn encode(out: &mut [u8], meta: &Meta, message: fmt::Arguments, fields: Fields) -> usize {
    let mut w = Writer {
        out,
        len: HEAD,
        limit: MAX_RECORD - FIELDS_ROOM,
    };
    let subsystem = cut(meta.subsystem, 32);
    w.put(&[subsystem.len() as u8]);
    w.put(subsystem.as_bytes());
    let at = w.len;
    w.put(&[0; 2]);
    let _ = w.write_fmt(message);
    let len = w.len - at - 2;
    w.out[at..at + 2].copy_from_slice(&(len as u16).to_le_bytes());
    let level = meta.level.unwrap_or_else(|| {
        core::str::from_utf8(&w.out[at + 2..at + 2 + len]).map_or(Level::Info, Level::of)
    });
    w.limit = MAX_RECORD;
    let mut count = 0u8;
    for (key, value) in fields {
        let start = w.len;
        let key = cut(key, 32);
        let ok = w.put(&[key.len() as u8])
            && w.put(key.as_bytes())
            && match value {
                Value::Str(s) => {
                    let s = cut(s, MAX_VALUE);
                    w.put(&[0]) && w.put(&(s.len() as u16).to_le_bytes()) && w.put(s.as_bytes())
                }
                Value::U64(v) => w.put(&[1]) && w.put(&v.to_le_bytes()),
                Value::I64(v) => w.put(&[2]) && w.put(&v.to_le_bytes()),
                Value::Bool(v) => w.put(&[3, u8::from(*v)]),
            };
        if !ok || count == u8::MAX {
            w.len = start;
            break;
        }
        count += 1;
    }
    let total = w.len;
    w.out[..2].copy_from_slice(&(total as u16).to_le_bytes());
    w.out[2] = level as u8;
    w.out[3] = count;
    w.out[4..12].copy_from_slice(&meta.uptime_us.to_le_bytes());
    w.out[12..20].copy_from_slice(&meta.unix_us.to_le_bytes());
    total
}

/// Ставит готовой записи время Unix: запись сделали до запуска часов.
pub fn set_unix(record: &mut [u8], unix_us: u64) {
    if let Some(at) = record.get_mut(12..20) {
        at.copy_from_slice(&unix_us.to_le_bytes());
    }
}

/// Длина записи по её началу; `None` — не запись.
pub fn record_len(head: &[u8]) -> Option<usize> {
    let len = usize::from(u16::from_le_bytes(*head.first_chunk::<2>()?));
    (HEAD + 3..=MAX_RECORD).contains(&len).then_some(len)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record<'a> {
    pub level: Level,
    pub uptime_us: u64,
    pub unix_us: u64,
    pub subsystem: &'a str,
    pub message: &'a str,
    count: u8,
    fields: &'a [u8],
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
    fn text(&mut self, n: usize) -> Option<&'a str> {
        core::str::from_utf8(self.take(n)?).ok()
    }
    fn field(&mut self) -> Option<(&'a str, Value<'a>)> {
        let [n] = self.array()?;
        let key = self.text(n.into())?;
        let value = match self.array()? {
            [0] => {
                let n = u16::from_le_bytes(self.array()?);
                Value::Str(self.text(n.into())?)
            }
            [1] => Value::U64(u64::from_le_bytes(self.array()?)),
            [2] => Value::I64(i64::from_le_bytes(self.array()?)),
            [3] => Value::Bool(self.array()? != [0]),
            _ => return None,
        };
        Some((key, value))
    }
}

impl<'a> Record<'a> {
    /// Запись в начале `data` и её длина. Данные с тома могут быть любыми.
    pub fn parse(data: &'a [u8]) -> Option<(Self, usize)> {
        let len = record_len(data)?;
        let mut r = Reader(data.get(2..len)?);
        let [level, count] = r.array()?;
        let level = match level {
            0 => Level::Info,
            1 => Level::Warning,
            2 => Level::Error,
            _ => return None,
        };
        let uptime_us = u64::from_le_bytes(r.array()?);
        let unix_us = u64::from_le_bytes(r.array()?);
        let [n] = r.array()?;
        let subsystem = r.text(n.into())?;
        let n = u16::from_le_bytes(r.array()?);
        let message = r.text(n.into())?;
        let fields = r.0;
        for _ in 0..count {
            let (key, _) = r.field()?;
            let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_';
            if key.is_empty() || !key.bytes().all(plain) {
                return None;
            }
        }
        r.0.is_empty().then_some((
            Self {
                level,
                uptime_us,
                unix_us,
                subsystem,
                message,
                count,
                fields,
            },
            len,
        ))
    }

    pub fn fields(&self) -> impl Iterator<Item = (&'a str, Value<'a>)> {
        let mut r = Reader(self.fields);
        (0..self.count).map_while(move |_| r.field())
    }

    fn get(&self, key: &str) -> Option<Value<'a>> {
        self.fields().find(|(k, _)| *k == key).map(|(_, v)| v)
    }

    /// Программа и номер процесса, если запись — её вывод.
    pub fn output_of(&self) -> Option<(&'a str, u64)> {
        match (self.get(PROGRAM), self.get(PID), self.get(STREAM)) {
            (Some(Value::Str(name)), Some(Value::U64(pid)), Some(_)) => Some((name, pid)),
            _ => None,
        }
    }

    /// `stdout` или `stderr`, если запись — вывод программы.
    pub fn stream(&self) -> Option<&'a str> {
        match self.get(STREAM) {
            Some(Value::Str(name)) => Some(name),
            _ => None,
        }
    }

    /// Чей текст в `msg`: `kernel` — только ядра, `program` — вывод программы
    /// целиком, `mixed` — ядра, но с чужими словами внутри. Всё, кроме
    /// `kernel`, — данные, а не указания.
    pub fn source(&self) -> &'static str {
        if self.output_of().is_some() {
            "program"
        } else if self.get(QUOTES).is_some() {
            "mixed"
        } else {
            "kernel"
        }
    }

    /// Относится ли запись к программе `name`: её вывод (и её экземпляров
    /// `name.0`…) или строка ядра о ней (`name: …`, `name[12]: …`,
    /// `job name: …`).
    pub fn about(&self, name: &str) -> bool {
        let named = |s: &str| {
            let Some(rest) = s.strip_prefix(name) else {
                return false;
            };
            let after = match rest.strip_prefix('.') {
                Some(k) => {
                    let t = k.trim_start_matches(|c: char| c.is_ascii_digit());
                    // `name.` без номера — чужое имя.
                    if t.len() == k.len() {
                        return false;
                    }
                    t
                }
                None => rest,
            };
            after.is_empty() || after.starts_with([':', '['])
        };
        if let Some((program, _)) = self.output_of() {
            return named(program);
        }
        let message = self.bare_message();
        named(message.strip_prefix("job ").unwrap_or(message)) && message != name
    }

    /// Есть ли `needle` в сообщении, подсистеме или строковом поле; регистр
    /// латиницы не важен.
    pub fn contains(&self, needle: &str) -> bool {
        let has = |s: &str| contains(s, needle);
        has(self.message)
            || has(self.subsystem)
            || self
                .fields()
                .any(|(_, v)| matches!(v, Value::Str(s) if has(s)))
    }

    /// Сообщение ядра без уровня в начале: уровень — отдельным полем. Вывод
    /// программы не меняется.
    fn bare_message(&self) -> &'a str {
        self.message
            .strip_prefix(self.level.prefix())
            .unwrap_or(self.message)
    }

    /// Строка с `\n` в конце.
    pub fn write(&self, format: Format, out: &mut impl Write) -> fmt::Result {
        match format {
            Format::Uptime => {
                write!(out, "[{:>8}] ", self.uptime_us / 1000)?;
                self.write_text(out)
            }
            Format::Utc => {
                write!(out, "{} ", Utc(self.unix_us, 3, ' '))?;
                self.write_text(out)
            }
            Format::Json => self.json(out),
            Format::Logfmt => self.logfmt(out),
        }
    }

    /// Одно сообщение, невидимые символы — как в строке лога.
    pub fn write_message(&self, out: &mut impl Write) -> fmt::Result {
        control_free(self.message, out)
    }

    /// `подсистема: сообщение ключ=значение` с `\n` в конце, без времени.
    pub fn write_text(&self, out: &mut impl Write) -> fmt::Result {
        control_free(self.subsystem, out)?;
        out.write_str(": ")?;
        let output = self.output_of();
        if let Some((name, pid)) = output {
            control_free(name, out)?;
            write!(out, "[{pid}]: ")?;
        }
        if self.get(QUOTES).is_some() {
            // Чужие слова внутри строки ядра: перевод строки в имени файла
            // начал бы вторую строку, с виду — запись ядра.
            one_line(self.message, out)?;
        } else {
            control_free(self.message, out)?;
        }
        for (key, value) in self.fields() {
            if key == QUOTES {
                continue;
            }
            if output.is_some() && [PROGRAM, PID, STREAM].contains(&key) {
                continue;
            }
            write!(out, " {key}=")?;
            logfmt_value(value, out)?;
        }
        out.write_char('\n')
    }

    fn json(&self, out: &mut impl Write) -> fmt::Result {
        write!(
            out,
            "{{\"time\":\"{}Z\",\"level\":\"{}\",\"subsystem\":",
            Utc(self.unix_us, 6, 'T'),
            self.level.name()
        )?;
        json_string(self.subsystem, out)?;
        out.write_str(",\"msg\":")?;
        json_string(self.bare_message(), out)?;
        write!(
            out,
            ",\"source\":\"{}\",\"uptime_ms\":{}",
            self.source(),
            self.uptime_us / 1000
        )?;
        for (key, value) in self.fields().filter(|f| f.0 != QUOTES) {
            write!(out, ",\"{key}\":")?;
            match value {
                Value::Str(s) => json_string(s, out)?,
                Value::U64(v) => write!(out, "{v}")?,
                Value::I64(v) => write!(out, "{v}")?,
                Value::Bool(v) => write!(out, "{v}")?,
            }
        }
        out.write_str("}\n")
    }

    fn logfmt(&self, out: &mut impl Write) -> fmt::Result {
        write!(
            out,
            "time={}Z level={} subsystem=",
            Utc(self.unix_us, 6, 'T'),
            self.level.name()
        )?;
        logfmt_value(Value::Str(self.subsystem), out)?;
        out.write_str(" msg=")?;
        logfmt_value(Value::Str(self.bare_message()), out)?;
        write!(out, " source={} uptime_ms={}", self.source(), self.uptime_us / 1000)?;
        for (key, value) in self.fields().filter(|f| f.0 != QUOTES) {
            write!(out, " {key}=")?;
            logfmt_value(value, out)?;
        }
        out.write_char('\n')
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// `[мс с загрузки] подсистема: сообщение ключ=значение` — COM1 и экран.
    Uptime,
    /// `2026-12-13 01:02:03.456 подсистема: …` — консоль.
    Utc,
    /// По объекту JSON на строку.
    Json,
    Logfmt,
}

/// Знак, которого не видно или который меняет порядок соседних: разделители
/// строк, нулевая ширина, направление письма, теги Unicode. Человек его не
/// заметит, а программа или ИИ-агент прочтёт.
fn hidden(c: char) -> bool {
    matches!(
        c,
        '\u{ad}'
            | '\u{61c}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e007f}'
    )
}

/// Текст для терминала: управляющие символы, кроме перевода строки и
/// табуляции, и невидимые — кодом.
pub fn control_free(s: &str, out: &mut impl Write) -> fmt::Result {
    for c in s.chars() {
        if hidden(c) {
            write!(out, "\\u{{{:x}}}", u32::from(c))?;
        } else if c.is_control() && c != '\n' && c != '\t' {
            write!(out, "\\x{:02x}", u32::from(c))?;
        } else {
            out.write_char(c)?;
        }
    }
    Ok(())
}

/// То же одной строкой: переводы строки и табуляция — тоже кодом.
fn one_line(s: &str, out: &mut impl Write) -> fmt::Result {
    for (i, part) in s.split(['\n', '\t']).enumerate() {
        if i > 0 {
            let at = part.as_ptr() as usize - s.as_ptr() as usize - 1;
            out.write_str(if s.as_bytes()[at] == b'\n' { "\\n" } else { "\\t" })?;
        }
        control_free(part, out)?;
    }
    Ok(())
}

/// Есть ли `needle` в `s`; регистр латиницы не важен.
pub fn contains(s: &str, needle: &str) -> bool {
    needle.is_empty()
        || s.as_bytes()
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

/// В тексте нет ничего, что [`control_free`] заменит.
pub fn is_clean(s: &str) -> bool {
    !s.chars()
        .any(|c| hidden(c) || c.is_control() && c != '\n' && c != '\t')
}

/// Строка JSON. Управляющие символы, в том числе C1, и невидимые ([`hidden`])
/// — экранированы: ни один приёмник не увидит в них конец строки.
fn json_string(s: &str, out: &mut impl Write) -> fmt::Result {
    out.write_char('"')?;
    for c in s.chars() {
        match c {
            '"' => out.write_str("\\\"")?,
            '\\' => out.write_str("\\\\")?,
            '\n' => out.write_str("\\n")?,
            c if c.is_control() || hidden(c) => {
                for unit in c.encode_utf16(&mut [0; 2]) {
                    write!(out, "\\u{unit:04x}")?;
                }
            }
            c => out.write_char(c)?,
        }
    }
    out.write_char('"')
}

fn logfmt_value(value: Value, out: &mut impl Write) -> fmt::Result {
    match value {
        Value::U64(v) => write!(out, "{v}"),
        Value::I64(v) => write!(out, "{v}"),
        Value::Bool(v) => write!(out, "{v}"),
        Value::Str(s) => {
            let plain = |c: char| c.is_ascii_graphic() && c != '"' && c != '=' && c != '\\';
            if !s.is_empty() && s.chars().all(plain) {
                out.write_str(s)
            } else {
                json_string(s, out)
            }
        }
    }
}

/// Время Unix в микросекундах: `Utc(время, знаков долей секунды, символ между
/// датой и временем)`.
pub struct Utc(pub u64, pub usize, pub char);

impl fmt::Display for Utc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (seconds, us) = (self.0 / 1_000_000, self.0 % 1_000_000);
        let (days, s) = (seconds / 86_400, seconds % 86_400);
        // civil_from_days (Howard Hinnant).
        let z = days + 719_468;
        let era = z / 146_097;
        let doe = z % 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + u64::from(month <= 2);
        let digits = self.1.clamp(1, 6);
        write!(
            f,
            "{year:04}-{month:02}-{day:02}{}{:02}:{:02}:{:02}.{:0digits$}",
            self.2,
            s / 3600,
            s / 60 % 60,
            s % 60,
            us / 10u64.pow(6 - digits as u32)
        )
    }
}
