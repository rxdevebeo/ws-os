//! Ключи входа SSH при первой загрузке (`ssh_keys` манифеста): из службы
//! метаданных облака или с диска. Образ без ключей общий для любых машин.
//!
//! Здесь — разбор чужих ответов (тесты на хосте); запросы, диск и хранение
//! на томе — `kernel/src/firstboot.rs`.
//!
//! - Источники называет манифест: в сети без облака на `169.254.169.254`
//!   может ответить кто угодно, поэтому сами они не включаются.
//! - Берутся только ключи `ssh-ed25519` и `sk-ssh-ed25519@openssh.com` без ограничений в начале строки
//!   (`from=…`, `command=…`): ограничений ядро не исполняет, и такой ключ
//!   получил бы больше, чем ему дали.
//! - Временные ключи Google (`google-ssh {…expireOn…}`) не берутся: ядро
//!   запомнило бы их навсегда.

use crate::keys::{Key, MAX_COMMENT, MAX_KEYS};
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Откуда взять ключи.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Служба метаданных облака ([`ADDRESS`]).
    Metadata,
    /// Диск с первой строкой [`DISK_MAGIC`].
    Disk,
}

/// Список `ssh_keys`: один или два разных источника.
pub fn sources(list: &[String]) -> Option<Vec<Source>> {
    let mut out = Vec::new();
    for s in list {
        let s = match s.as_str() {
            "metadata" => Source::Metadata,
            "disk" => Source::Disk,
            _ => return None,
        };
        if out.contains(&s) {
            return None;
        }
        out.push(s);
    }
    (!out.is_empty()).then_some(out)
}

/// Адрес службы метаданных: один у всех облаков из [`PROVIDERS`].
pub const ADDRESS: [u8; 4] = [169, 254, 169, 254];
/// Наибольший ответ службы.
pub const MAX_ANSWER: usize = 64 * 1024;

/// Облако, у которого ключи — одним или несколькими запросами GET.
#[derive(Debug)]
pub struct Provider {
    pub name: &'static str,
    pub paths: &'static [&'static str],
    /// Дополнительный заголовок запроса (со `\r\n`).
    pub header: &'static str,
    /// Строки `ПОЛЬЗОВАТЕЛЬ:КЛЮЧ`.
    pub users: bool,
}

/// Кого спрашивать, по порядку. После них — EC2 ([`EC2_TOKEN`]).
pub const PROVIDERS: &[Provider] = &[
    Provider {
        name: "hetzner",
        paths: &["/hetzner/v1/metadata/public-keys"],
        header: "",
        users: false,
    },
    Provider {
        name: "google",
        paths: &[
            "/computeMetadata/v1/instance/attributes/ssh-keys",
            "/computeMetadata/v1/project/attributes/ssh-keys",
        ],
        header: "Metadata-Flavor: Google\r\n",
        users: true,
    },
    Provider {
        name: "digitalocean",
        paths: &["/metadata/v1/public-keys"],
        header: "",
        users: false,
    },
    Provider {
        name: "azure",
        paths: &["/metadata/instance/compute/publicKeys?api-version=2021-02-01"],
        header: "Metadata: true\r\n",
        users: false,
    },
    Provider {
        name: "openstack",
        paths: &["/openstack/latest/meta_data.json"],
        header: "",
        users: false,
    },
];

/// Жетон EC2 (IMDSv2, запрос PUT).
pub const EC2_TOKEN: &str = "/latest/api/token";
pub const EC2_TOKEN_HEADER: &str = "X-aws-ec2-metadata-token-ttl-seconds: 60\r\n";
/// Список ключей EC2: строки `НОМЕР=ИМЯ`.
pub const EC2_KEYS: &str = "/latest/meta-data/public-keys/";

/// Заголовок с жетоном; `None` — это не жетон (чужой ответ не попадает в
/// заголовки запроса как есть).
pub fn ec2_header(token: &[u8]) -> Option<String> {
    let token = core::str::from_utf8(token).ok()?.trim();
    let ok = (1..=512).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_graphic());
    ok.then(|| alloc::format!("X-aws-ec2-metadata-token: {token}\r\n"))
}

/// Пути ключей по списку [`EC2_KEYS`].
pub fn ec2_paths(list: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(list)
        .lines()
        .filter_map(|l| l.split_once('=')?.0.trim().parse::<u16>().ok())
        .take(MAX_KEYS)
        .map(|n| alloc::format!("{EC2_KEYS}{n}/openssh-key"))
        .collect()
}

/// Ответ HTTP: код и тело.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answer<'a> {
    pub status: u16,
    pub body: &'a [u8],
}

struct Head {
    status: u16,
    length: Option<usize>,
    /// Начало тела.
    body: usize,
}

/// Заголовки до пустой строки; `None` — её ещё нет.
fn head(raw: &[u8]) -> Result<Option<Head>, &'static str> {
    let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(None);
    };
    let text = core::str::from_utf8(&raw[..end]).map_err(|_| "not an HTTP answer")?;
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .filter(|l| l.starts_with("HTTP/1."))
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or("not an HTTP answer")?;
    let mut length = None;
    for l in lines {
        let Some((name, value)) = l.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("transfer-encoding") {
            // Запрос — HTTP/1.0: кусками на него не отвечают.
            return Err("chunked answer to HTTP/1.0");
        }
        if name.eq_ignore_ascii_case("content-length") {
            length = Some(value.trim().parse().map_err(|_| "bad Content-Length")?);
        }
    }
    Ok(Some(Head {
        status,
        length,
        body: end + 4,
    }))
}

/// Ответ получен целиком (или испорчен) — ждать закрытия соединения не нужно.
pub fn complete(raw: &[u8]) -> bool {
    match head(raw) {
        Ok(Some(h)) => h.length.is_some_and(|n| raw.len() - h.body >= n),
        Ok(None) => false,
        Err(_) => true,
    }
}

/// Разбирает ответ после закрытия соединения или [`complete`]. Оборванный —
/// ошибка: половина списка ключей — не список.
pub fn answer(raw: &[u8]) -> Result<Answer<'_>, &'static str> {
    if raw.len() >= MAX_ANSWER {
        return Err("the answer is too big");
    }
    let h = head(raw)?.ok_or("the answer is cut short")?;
    let body = &raw[h.body..];
    let body = match h.length {
        Some(n) => body.get(..n).ok_or("the answer is cut short")?,
        None => body,
    };
    Ok(Answer {
        status: h.status,
        body,
    })
}

/// Что нашлось в источнике.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Found {
    /// Ключи администратора, без повторов.
    pub keys: Vec<Key>,
    /// Строки, которые не взяты: не ed25519, с ограничениями, временные.
    pub skipped: usize,
}

impl Found {
    /// Одна строка `authorized_keys`.
    fn line(&mut self, line: &str, users: bool) {
        // Список YAML: `- КЛЮЧ`, в кавычках или без.
        let line = line.trim();
        let line = line.strip_prefix("- ").unwrap_or(line).trim();
        let line = line.trim_matches(['"', '\'']).trim();
        if line.is_empty() || line.starts_with('#') || line == "---" {
            return;
        }
        let line = match line.split_once(':') {
            Some((user, rest)) if users && !user.contains(char::is_whitespace) => rest.trim(),
            _ => line,
        };
        match parse(line) {
            Some(k) if self.keys.len() < MAX_KEYS => {
                if !self.keys.iter().any(|x| x.key == k.key) {
                    self.keys.push(k);
                }
            }
            _ => self.skipped += 1,
        }
    }

    /// Добавляет ключи из ответа: строки, список YAML, массив строк JSON,
    /// массив объектов Azure или `public_keys` документа OpenStack.
    pub fn add(&mut self, body: &[u8], users: bool) {
        let text = String::from_utf8_lossy(body);
        let text = text.trim();
        let json = if text.starts_with('[') {
            Some(text)
        } else if text.starts_with('{') {
            // Только этот объект: в прочих полях — чужой текст.
            Some(member(text, "public_keys").unwrap_or(""))
        } else {
            None
        };
        match json {
            Some(text) => {
                // Путь файла ключей рядом с ключом (Azure: `path`) — не ключ
                // другого вида.
                let path = |s: &str| s.starts_with('/') && !s.contains(char::is_whitespace);
                for s in strings(text).into_iter().filter(|s| !path(s)) {
                    s.lines().for_each(|l| self.line(l, users));
                }
            }
            None => text.lines().for_each(|l| self.line(l, users)),
        }
    }

    /// Помечает ключи источником: его видно в списке `keys`.
    pub fn named(mut self, source: &str) -> Vec<Key> {
        for k in &mut self.keys {
            let tag = alloc::format!("({source})");
            k.comment
                .truncate(MAX_COMMENT.saturating_sub(tag.len() + 1));
            let comment = k.comment.trim_end();
            k.comment = if comment.is_empty() {
                tag
            } else {
                alloc::format!("{comment} {tag}")
            };
        }
        self.keys
    }
}

/// Ключ без роли и ограничений; комментарий — что из него печатается.
fn parse(line: &str) -> Option<Key> {
    let mut w = line.splitn(3, |c: char| c.is_ascii_whitespace());
    let (kind, blob) = (w.next()?, w.next()?);
    let comment = w.next().unwrap_or("").trim();
    if !["ssh-ed25519", crate::hardware::NAME].contains(&kind) || comment.starts_with("google-ssh") {
        return None;
    }
    let mut key = Key::parse(&alloc::format!("{kind} {blob}")).ok()?;
    key.comment = comment
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(MAX_COMMENT)
        .collect::<String>()
        .trim()
        .to_string();
    Some(key)
}

/// Конец строки JSON, начатой в `b[at]` (кавычка): номер закрывающей.
fn string_end(b: &[u8], at: usize) -> Option<usize> {
    let mut i = at + 1;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'"' => return Some(i),
            _ => i += 1,
        }
    }
    None
}

/// Значение члена `name` верхнего уровня объекта (от его первого знака и до
/// конца текста).
fn member<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let b = text.as_bytes();
    let (mut i, mut depth) = (0, 0usize);
    while i < b.len() {
        match b[i] {
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth = depth.checked_sub(1)?,
            b'"' => {
                let end = string_end(b, i)?;
                let rest = text.get(end + 1..)?.trim_start();
                if depth == 1
                    && text.get(i + 1..end) == Some(name)
                    && let Some(value) = rest.strip_prefix(':')
                {
                    return Some(value.trim_start());
                }
                i = end;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Строки первого массива или объекта текста (без имён членов объекта).
fn strings(text: &str) -> Vec<String> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let (mut i, mut depth) = (0, 0usize);
    while i < b.len() {
        match b[i] {
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    break;
                }
            }
            b'"' => {
                let Some(end) = string_end(b, i) else { break };
                let name = text
                    .get(end + 1..)
                    .is_some_and(|r| r.trim_start().starts_with(':'));
                if depth > 0
                    && !name
                    && let Some(s) = text.get(i + 1..end)
                {
                    out.push(unescape(s));
                }
                i = end;
            }
            // Не массив и не объект (`null`).
            _ if depth == 0 && !b[i].is_ascii_whitespace() => break,
            _ => {}
        }
        i += 1;
    }
    out
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('u') => {
                let hex: String = it.by_ref().take(4).collect();
                let c = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32);
                out.push(c.unwrap_or('?'));
            }
            Some(c) => out.push(c),
            None => {}
        }
    }
    out
}

/// Первая строка диска с ключами; дальше — строки `authorized_keys`.
pub const DISK_MAGIC: &str = "# wsos ssh keys";

/// Ключи из начала диска (`block` — первые 4 КиБ); `None` — диск не с ключами.
/// Текст кончается нулевым байтом; строка, не влезшая целиком, не берётся.
pub fn disk(block: &[u8]) -> Option<Found> {
    let rest = block.strip_prefix(DISK_MAGIC.as_bytes())?;
    if !matches!(rest.first(), Some(b'\n' | b'\r')) {
        return None;
    }
    let text = match rest.iter().position(|&b| b == 0) {
        Some(end) => &rest[..end],
        None => &rest[..rest.iter().rposition(|&b| b == b'\n')?],
    };
    let mut found = Found::default();
    for l in String::from_utf8_lossy(text).lines() {
        found.line(l, false);
    }
    Some(found)
}

/// Файл тома с ключами первой загрузки.
pub fn render(reset: Option<&str>, keys: &[Key]) -> String {
    let mut s = String::from("# WS-OS: SSH login keys taken at the first boot (ssh_keys)\n");
    if let Some(r) = reset {
        s.push_str("# reset ");
        s.push_str(r);
        s.push('\n');
    }
    for k in keys {
        s.push_str(&k.to_string());
        s.push('\n');
    }
    s
}

/// Метка сброса в файле тома — та же, что в манифесте (без метки в манифесте
/// файл действует всегда).
pub fn current(text: &str, reset: Option<&str>) -> bool {
    let saved = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("# reset "))
        .map(str::trim);
    reset.is_none() || saved == reset
}

/// Ключи из файла тома; `None` — новая метка сброса: спросить заново.
pub fn saved(text: &str, reset: Option<&str>) -> Option<Vec<Key>> {
    current(text, reset).then(|| {
        text.lines()
            .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
            .filter_map(|l| Key::parse(l).ok())
            .take(MAX_KEYS)
            .collect()
    })
}
