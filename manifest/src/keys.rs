//! Ключи входа SSH во время работы — поверх ключей образа.
//!
//! Ключи образа (открытые ed25519 из `authorized_keys` при сборке) — база.
//! Владелец добавляет и отзывает ключи с консоли SSH; ядро хранит изменения
//! в служебном файле тома `.wsos/keys` и применяет их до того, как SSH
//! начнёт принимать соединения. Отзыв ключа образа переживает и
//! перезагрузку, и новое развёртывание с тем же ключом в образе — иначе
//! украденный ключ возвращался бы с каждым образом. Все изменения
//! сбрасывает новая метка `rules_reset` манифеста: так возвращают доступ,
//! если злоумышленник с украденным ключом добавил свой и отозвал ключи
//! владельца (новый образ — без украденного ключа).
//!
//! ```text
//! add ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI… admin@laptop
//! del ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI…
//! ```
//!
//! Последний бессрочный ключ администратора не удалить и не ограничить: без
//! него вход закрыт всем, кто может менять доступ, вернуть его можно только
//! новым образом.
//!
//! Права ([`Rights`]). Ключ администратора (по умолчанию; все ключи образа) —
//! вся консоль. Остальным — готовый набор `role=` и группы команд `can=`
//! ([`crate::commands::Group`]):
//!
//! - `role=deploy` — выпуски и чтение состояния: для CI. Утечка такого ключа
//!   не даёт ни поменять доступ, ключи, секреты и сертификаты, ни поставить
//!   код без ключа подписи выпусков — только перезагрузить машину в другой
//!   выпуск и прочитать лог;
//! - `role=backup` — забрать выгрузку тома: он лежит на приёмнике копий и на
//!   машине ничего не меняет;
//! - `role=agent` — состояние, отмена пробы и откат без данных: для ИИ-агента.
//!
//! `expires=` — до какого момента ключ принимается, `from=` — с каких
//! адресов (только сужает `ssh_allow`). Решение — [`Keys::decide`]: чистая
//! функция от ключа, адреса, времени и строки консоли.
//!
//! ```text
//! add pin=required sk-ssh-ed25519@openssh.com AAAA… owner@yubikey
//! add can=release,status expires=2027-01-18T12:00:00Z from=203.0.113.7/32 ssh-ed25519 AAAA… ci
//! ```

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::net::IpAddr;

use crate::Cidr;
use crate::commands::{Code, Group, Groups};
use crate::hardware::{self, Kind};
use crate::tls::days_from_civil;

/// Наибольшее число ключей.
pub const MAX_KEYS: usize = 32;
/// Наибольшее число строк изменений.
pub const MAX_CHANGES: usize = 256;
/// Наибольшая длина комментария ключа.
pub const MAX_COMMENT: usize = 64;
/// Наибольшее число сетей в `from=`.
pub const MAX_FROM: usize = 8;
/// Срок ключа агента, если не назван, с.
pub const AGENT_TTL_S: u64 = 86_400;
/// Наибольший срок `expires=30d`, с: дальше — явный `never`.
const MAX_TTL_S: u64 = 3650 * 86_400;
/// За сколько до конца срока предупреждать, с.
pub const EXPIRES_SOON_S: u64 = 7 * 86_400;

/// Готовый набор прав.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Role {
    /// Вся консоль.
    #[default]
    Admin,
    /// Выпуски и чтение состояния.
    Deploy,
    /// Выгрузка тома без служебных файлов.
    Backup,
    /// Состояние, отмена пробы и откат без данных.
    Agent,
    /// Только группы `can=`.
    Custom,
}

impl Role {
    /// Имя набора; в строке ключа — `role=ИМЯ`, кроме `admin` (префикса нет)
    /// и `custom` (видно по `can=`).
    pub fn name(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Deploy => "deploy",
            Role::Backup => "backup",
            Role::Agent => "agent",
            Role::Custom => "custom",
        }
    }
}

/// Права ключа: готовый набор и группы сверх него.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rights {
    pub role: Role,
    pub can: Groups,
}

impl From<Role> for Rights {
    fn from(role: Role) -> Rights {
        Rights {
            role,
            can: Groups::NONE,
        }
    }
}

impl Rights {
    /// Можно ли выполнить строку консоли.
    pub fn allows(self, line: &str) -> bool {
        crate::commands::allows(self, line)
    }
}

/// Права словами: `admin`, `role=agent can=log`, `can=release,status`.
impl fmt::Display for Rights {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.role {
            Role::Admin => return f.write_str("admin"),
            Role::Custom => {}
            role => write!(f, "role={}", role.name())?,
        }
        if self.can != Groups::NONE {
            let gap = if self.role == Role::Custom { "" } else { " " };
            write!(f, "{gap}can={}", self.can)?;
        }
        Ok(())
    }
}

/// Почему ключ не годится.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deny {
    /// Ключа нет (или он отозван).
    Unknown,
    /// Срок вышел.
    Expired,
    /// У ключа есть срок, а верного времени нет.
    Clock,
    /// Адрес не из `from`.
    Address,
    /// Команда не из его прав.
    Rights(Rights),
}

impl Deny {
    pub fn code(self) -> Code {
        match self {
            Deny::Rights(_) => Code::Denied,
            _ => Code::KeyRevoked,
        }
    }
}

impl fmt::Display for Deny {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Deny::Unknown => f.write_str("this key is no longer authorized"),
            Deny::Expired => f.write_str("this key has expired"),
            Deny::Clock => {
                f.write_str("this key has a term, and the clock of the machine is not set")
            }
            Deny::Address => f.write_str("this key is not accepted from this address"),
            Deny::Rights(r) => write!(
                f,
                "this key has no right to this command ({r}); commands lists the ones it has"
            ),
        }
    }
}

/// Открытый ключ ed25519, комментарий (кто это), права и пределы.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    pub key: [u8; 32],
    /// Файл или устройство FIDO2 ([`crate::hardware`]).
    pub kind: Kind,
    pub comment: String,
    pub rights: Rights,
    /// Не принимается с этого момента, с от 1970-01-01.
    pub expires: Option<u64>,
    /// Откуда принимается; пусто — откуда угодно (в пределах `ssh_allow`).
    pub from: Vec<Cidr>,
}

const FORM: &str = "key: [role=deploy|backup|agent] [can=GROUP,...] [expires=30d|DATE|never] [from=NET,...] [pin=required] ssh-ed25519|sk-ssh-ed25519@openssh.com AAAA... [comment]";

impl Key {
    /// Ключ администратора без срока и пределов.
    pub fn admin(key: [u8; 32], comment: impl Into<String>) -> Key {
        Key {
            key,
            kind: Kind::File,
            comment: comment.into(),
            rights: Rights::default(),
            expires: None,
            from: Vec::new(),
        }
    }

    /// Ключ администратора без срока и адресов: такой один остаётся всегда.
    pub fn permanent(&self) -> bool {
        self.rights.role == Role::Admin && self.expires.is_none() && self.from.is_empty()
    }

    /// Не шире ли этот ключ, чем `old`: ни прав, ни срока, ни адресов не
    /// прибавилось, а подпись требует не меньшего. Роли, кроме `admin`, между
    /// собой не сравниваются.
    pub fn within(&self, old: &Key) -> bool {
        (self.kind == old.kind || (old.kind, self.kind) == (Kind::Touch, Kind::Pin))
            && (self.rights == old.rights || old.rights.role == Role::Admin)
            && old.expires.is_none_or(|was| self.expires.is_some_and(|at| at <= was))
            && (old.from.is_empty() || self.from == old.from)
    }

    /// Вышел ли срок к моменту `now`.
    pub fn expired(&self, now: u64) -> bool {
        self.expires.is_some_and(|at| at <= now)
    }

    /// Разбирает строку ключа: `[role=…] [can=…] [expires=ДАТА] [from=…]
    /// [pin=required] ssh-ed25519|sk-ssh-ed25519@openssh.com BASE64
    /// [комментарий]` (без префиксов — строка
    /// `authorized_keys`, ключ администратора).
    pub fn parse(text: &str) -> Result<Key, &'static str> {
        Ok(Key::read(text, None)?.0)
    }

    /// Ключ команды `key add`: срок — и от текущего времени (`30d`), у
    /// ограниченного ключа он обязателен. `now` — `None`, если времени
    /// верить нельзя.
    pub fn parse_new(text: &str, now: Option<u64>) -> Result<Key, &'static str> {
        let (mut key, term) = Key::read(text, Some(now))?;
        if term || key.rights.role == Role::Admin {
            return Ok(key);
        }
        if key.rights.role != Role::Agent {
            return Err(
                "key: a restricted key needs a term: expires=30d, expires=2027-01-31 or expires=never",
            );
        }
        key.expires = Some(now.ok_or(NO_CLOCK)? + AGENT_TTL_S);
        Ok(key)
    }

    /// Ключ и назван ли срок. `fresh` — строка с консоли: время сейчас.
    fn read(text: &str, fresh: Option<Option<u64>>) -> Result<(Key, bool), &'static str> {
        let mut text = text.trim();
        let mut role = None;
        let mut can = None;
        let mut expires = None;
        let mut from = None;
        let mut pin = None;
        while let Some((name, rest)) = text
            .split_once('=')
            .filter(|(name, _)| name.bytes().all(|b| b.is_ascii_lowercase()))
        {
            let (value, rest) = rest
                .split_once(|c: char| c.is_ascii_whitespace())
                .ok_or(FORM)?;
            let again = match name {
                "role" => role.replace(parse_role(value)?).is_some(),
                "can" => can.replace(parse_can(value)?).is_some(),
                "expires" => expires.replace(parse_expires(value, fresh)?).is_some(),
                "from" => from.replace(parse_from(value)?).is_some(),
                "pin" if value == "required" => pin.replace(Kind::Pin).is_some(),
                _ => return Err(FORM),
            };
            if again {
                return Err("key: role=, can=, expires=, from= and pin= are given once each");
            }
            text = rest.trim_start();
        }
        let rights = Rights {
            role: role.unwrap_or(if can.is_some() {
                Role::Custom
            } else {
                Role::Admin
            }),
            can: can.unwrap_or(Groups::NONE),
        };
        let mut w = text.splitn(3, |c: char| c.is_ascii_whitespace());
        let (Some(name), Some(b64)) = (w.next(), w.next()) else {
            return Err(FORM);
        };
        let kind = match name {
            "ssh-ed25519" if pin.is_some() => {
                return Err("key: pin=required is for sk-ssh-ed25519@openssh.com keys");
            }
            "ssh-ed25519" => Kind::File,
            hardware::NAME => pin.unwrap_or(Kind::Touch),
            _ => return Err(FORM),
        };
        let blob = base64_decode(b64).ok_or("key: bad base64")?;
        let key = key_from_blob(&blob, kind)?;
        let comment = w.next().unwrap_or("").trim();
        if comment.len() > MAX_COMMENT || !comment.chars().all(|c| c.is_ascii_graphic() || c == ' ')
        {
            return Err("key comment: up to 64 printable ASCII characters");
        }
        let key = Key {
            key,
            kind,
            comment: comment.to_string(),
            rights,
            expires: expires.flatten(),
            from: from.unwrap_or_default(),
        };
        Ok((key, expires.is_some()))
    }

    /// Двоичная форма ключа SSH: имя, 32 байта и у аппаратного — приложение.
    pub fn blob(&self) -> Vec<u8> {
        let application = match self.kind {
            Kind::File => None,
            Kind::Touch | Kind::Pin => Some(hardware::APPLICATION.as_bytes()),
        };
        let mut b = Vec::with_capacity(74);
        for part in [self.kind.algorithm().as_bytes(), &self.key]
            .into_iter()
            .chain(application)
        {
            b.extend_from_slice(&(part.len() as u32).to_be_bytes());
            b.extend_from_slice(part);
        }
        b
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.rights.role != Role::Admin {
            write!(f, "{} ", self.rights)?;
        }
        if let Some(at) = self.expires {
            write!(f, "expires={} ", moment(at))?;
        }
        for (i, net) in self.from.iter().enumerate() {
            write!(f, "{}{net}", if i == 0 { "from=" } else { "," })?;
        }
        if !self.from.is_empty() {
            f.write_str(" ")?;
        }
        if self.kind == Kind::Pin {
            f.write_str("pin=required ")?;
        }
        write!(
            f,
            "{} {}",
            self.kind.algorithm(),
            base64_encode(&self.blob(), true)
        )?;
        if !self.comment.is_empty() {
            write!(f, " {}", self.comment)?;
        }
        Ok(())
    }
}

const NO_CLOCK: &str =
    "key: the clock of the machine is not set (see time): only expires=never or a date now";

fn parse_role(name: &str) -> Result<Role, &'static str> {
    match name {
        "deploy" => Ok(Role::Deploy),
        "backup" => Ok(Role::Backup),
        "agent" => Ok(Role::Agent),
        _ => Err(
            "key: the roles are role=deploy, role=backup and role=agent (without one — admin)",
        ),
    }
}

fn parse_can(list: &str) -> Result<Groups, &'static str> {
    let mut can = Groups::NONE;
    for name in list.split(',') {
        can = can.with(Group::grantable(name).ok_or(
            "key: can=GROUP,... — status, log, release, reboot, restart, diag, rules, secrets, env, capture, backup, data, propose, config, app-config, sql (keys are for an admin key only)",
        )?);
    }
    Ok(can)
}

fn parse_from(list: &str) -> Result<Vec<Cidr>, &'static str> {
    let nets: Option<Vec<Cidr>> = list.split(',').map(Cidr::parse).collect();
    match nets {
        Some(nets) if nets.len() <= MAX_FROM => Ok(nets),
        Some(_) => Err("key: from= takes up to 8 networks"),
        None => Err("key: from=203.0.113.7 or from=203.0.113.0/24,2001:db8::/32"),
    }
}

/// `never`, дата (полночь UTC), момент `2027-01-18T12:00:00Z` или, с консоли,
/// срок от текущего времени.
fn parse_expires(text: &str, fresh: Option<Option<u64>>) -> Result<Option<u64>, &'static str> {
    if text == "never" {
        return Ok(None);
    }
    if let Some(at) = parse_moment(text) {
        if fresh.flatten().is_some_and(|now| at <= now) {
            return Err("key: expires= is in the past");
        }
        return Ok(Some(at));
    }
    match (fresh, duration_s(text)) {
        (Some(now), Some(s)) if (1..=MAX_TTL_S).contains(&s) => {
            Ok(Some(now.ok_or(NO_CLOCK)? + s))
        }
        _ => Err("key: expires=30d (up to 3650d), 12h, 2027-01-31, 2027-01-31T12:00:00Z or never"),
    }
}

fn parse_moment(text: &str) -> Option<u64> {
    let (date, time) = match text.split_once('T') {
        Some((date, time)) => (date, time.strip_suffix('Z')?),
        None => (text, "00:00:00"),
    };
    let number = |s: &str, len: usize| {
        (s.len() == len && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<i64>().ok())
            .flatten()
    };
    let mut d = date.split('-');
    let (y, m, day) = (
        number(d.next()?, 4)?,
        number(d.next()?, 2)?,
        number(d.next()?, 2)?,
    );
    let mut t = time.split(':');
    let (h, min, s) = (
        number(t.next()?, 2)?,
        number(t.next()?, 2)?,
        number(t.next()?, 2)?,
    );
    if d.next().is_some() || t.next().is_some() || h > 23 || min > 59 || s > 59 {
        return None;
    }
    let days = days_from_civil(y, m, day);
    // Несуществующее число (31 февраля) обратно не сойдётся.
    let exists = (1..=12).contains(&m) && crate::tls::civil_from_days(days) == (y, m, day);
    u64::try_from(days * 86_400 + h * 3600 + min * 60 + s)
        .ok()
        .filter(|_| exists)
}

/// Момент `2027-01-18T12:00:00Z`.
pub fn moment(unix: u64) -> String {
    let s = unix % 86_400;
    alloc::format!(
        "{}T{:02}:{:02}:{:02}Z",
        crate::tls::date(unix as i64),
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

/// Сколько осталось, крупной единицей: `29d`, `5h`, `10m`.
pub fn remains(at: u64, now: u64) -> String {
    match at.saturating_sub(now) {
        0 => String::from("expired"),
        s if s >= 2 * 86_400 => alloc::format!("{}d left", s / 86_400),
        s if s >= 2 * 3600 => alloc::format!("{}h left", s / 3600),
        s => alloc::format!("{}m left", s.div_ceil(60)),
    }
}

fn key_from_blob(b: &[u8], kind: Kind) -> Result<[u8; 32], &'static str> {
    fn string(b: &[u8]) -> Option<(&[u8], &[u8])> {
        let (len, rest) = b.split_first_chunk::<4>()?;
        rest.split_at_checked(u32::from_be_bytes(*len) as usize)
    }
    const BAD: &str = "key: not an ed25519 public key";
    let (name, rest) = string(b).ok_or(BAD)?;
    let (key, rest) = string(rest).ok_or(BAD)?;
    let key = key.try_into().map_err(|_| BAD)?;
    if name != kind.algorithm().as_bytes() {
        return Err(BAD);
    }
    let application = match kind {
        Kind::File => return if rest.is_empty() { Ok(key) } else { Err(BAD) },
        Kind::Touch | Kind::Pin => string(rest).filter(|(_, rest)| rest.is_empty()),
    };
    if application.ok_or(BAD)?.0 != hardware::APPLICATION.as_bytes() {
        return Err("key: the application of a hardware key must be ssh: (the default of ssh-keygen)");
    }
    Ok(key)
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// base64 (RFC 4648); `pad` — с `=` в конце (ключи) или без (отпечатки).
pub fn base64_encode(data: &[u8], pad: bool) -> String {
    let mut s = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | (u32::from(b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            s.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
        if pad {
            for _ in chunk.len()..3 {
                s.push('=');
            }
        }
    }
    s
}

/// base64 с `=` в конце или без.
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=').as_bytes();
    if s.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0);
    for &c in s {
        let v = B64.iter().position(|&x| x == c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // Лишние младшие биты должны быть нулевыми (каноническая запись).
    (acc == 0).then_some(out)
}

/// Одно изменение.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub add: bool,
    pub key: Key,
}

impl Change {
    /// Разбирает строку файла `add|del КЛЮЧ`.
    pub fn parse(line: &str) -> Result<Change, &'static str> {
        let line = line.trim();
        let (op, key) = line.split_once(' ').ok_or("add|del KEY")?;
        let add = match op {
            "add" => true,
            "del" => false,
            _ => return Err("add|del KEY"),
        };
        Ok(Change {
            add,
            key: Key::parse(key)?,
        })
    }
}

impl fmt::Display for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", if self.add { "add" } else { "del" }, self.key)
    }
}

const LAST: &str = "the last admin key without a term: without it nobody can change access until a new image; add another one first";

/// Действующие ключи: образ и изменения.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Keys {
    pub keys: Vec<Key>,
}

impl Keys {
    /// Ключи образа (без комментариев: при сборке встраиваются только ключи).
    pub fn from_image(keys: &[[u8; 32]]) -> Keys {
        let mut out = Keys::default();
        for k in keys {
            if !out.contains(k) {
                out.keys.push(Key::admin(*k, "(image)"));
            }
        }
        out
    }

    /// Ещё один ключ образа.
    pub fn add_image(&mut self, key: &Key) {
        if !self.contains(&key.key) {
            let mut new = Key::admin(key.key, "(image)");
            new.kind = key.kind;
            self.keys.push(new);
        }
    }

    pub fn contains(&self, key: &[u8; 32]) -> bool {
        self.keys.iter().any(|k| k.key == *key)
    }

    pub fn get(&self, key: &[u8; 32]) -> Option<&Key> {
        self.keys.iter().find(|k| k.key == *key)
    }

    /// Принимается ли ключ с адреса `peer` в момент `now` (`None` — времени
    /// верить нельзя: ключи со сроком не принимаются).
    pub fn admit(
        &self,
        key: &[u8; 32],
        peer: Option<IpAddr>,
        now: Option<u64>,
    ) -> Result<&Key, Deny> {
        let k = self.get(key).ok_or(Deny::Unknown)?;
        if k.expires.is_some() {
            let now = now.ok_or(Deny::Clock)?;
            if k.expired(now) {
                return Err(Deny::Expired);
            }
        }
        let near = |ip: IpAddr| k.from.iter().any(|net| net.contains(ip));
        if !k.from.is_empty() && !peer.is_some_and(near) {
            return Err(Deny::Address);
        }
        Ok(k)
    }

    /// Всё решение о строке консоли `line`: ключ, адрес, срок, права.
    pub fn decide(
        &self,
        key: &[u8; 32],
        peer: Option<IpAddr>,
        now: Option<u64>,
        line: &str,
    ) -> Result<Rights, Deny> {
        let rights = self.admit(key, peer, now)?.rights;
        if rights.allows(line) {
            Ok(rights)
        } else {
            Err(Deny::Rights(rights))
        }
    }

    /// Применяет изменение; при ошибке ключи не меняются. Добавление ключа,
    /// который уже есть, заменяет его права и пределы.
    pub fn apply(&mut self, c: &Change) -> Result<(), &'static str> {
        let at = self.keys.iter().position(|k| k.key == c.key.key);
        let last = |i: usize| {
            self.keys[i].permanent() && self.keys.iter().filter(|k| k.permanent()).count() == 1
        };
        match (c.add, at) {
            (true, Some(i)) => {
                let new = &c.key;
                let old = &self.keys[i];
                if (old.kind, old.rights, old.expires, &old.from)
                    == (new.kind, new.rights, new.expires, &new.from)
                {
                    return Err("the key is already there");
                }
                if last(i) && !new.permanent() {
                    return Err(LAST);
                }
                self.keys[i] = new.clone();
                Ok(())
            }
            (true, None) if self.keys.len() >= MAX_KEYS => Err("too many keys (32)"),
            (true, None) => {
                self.keys.push(c.key.clone());
                Ok(())
            }
            (false, None) => Err("no such key"),
            (false, Some(i)) if last(i) => Err(LAST),
            (false, Some(i)) => {
                self.keys.remove(i);
                Ok(())
            }
        }
    }

    /// Как записать изменение в файл. Ограничение ключа, который уже есть, —
    /// удаление и добавление: прежнее ядро замены не знает и оставило бы
    /// ключу полные права, а так оно его не пустит.
    pub fn steps(&self, c: Change) -> Vec<Change> {
        let old = self.get(&c.key.key).filter(|_| c.add && !c.key.permanent());
        let del = old.map(|k| Change {
            add: false,
            key: k.clone(),
        });
        del.into_iter().chain([c]).collect()
    }

    /// Применяет текст файла изменений ([`render`]) по порядку. Новая метка
    /// `reset` (не та, что в файле) отбрасывает все изменения. Возвращает
    /// применённые изменения и пропущенные строки с причиной.
    pub fn replay(
        &mut self,
        text: &str,
        reset: Option<&str>,
    ) -> (Vec<Change>, Vec<(String, &'static str)>) {
        let lines = || {
            text.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
        };
        let saved_reset = text
            .lines()
            .find_map(|l| l.trim().strip_prefix("# reset "))
            .map(str::trim);
        if reset.is_some() && saved_reset != reset {
            return (
                Vec::new(),
                lines()
                    .map(|l| {
                        (
                            l.to_string(),
                            "rules_reset of the manifest is new: changes dropped",
                        )
                    })
                    .collect(),
            );
        }
        let mut applied = Vec::new();
        let mut skipped = Vec::new();
        for line in lines() {
            if applied.len() >= MAX_CHANGES {
                skipped.push((line.to_string(), "too many changes"));
                continue;
            }
            match Change::parse(line).and_then(|c| self.apply(&c).map(|()| c)) {
                Ok(c) => applied.push(c),
                Err(e) => skipped.push((line.to_string(), e)),
            }
        }
        (applied, skipped)
    }
}

/// Уплотнение файла изменений (FAILURES В7): кратчайший список от ключей
/// образа `base` до действующих `current`, в порядке, который [`Keys::apply`]
/// примет (сначала добавления, потом удаления, остальное — когда станет
/// можно). История остаётся в защищённом журнале. `None` — порядка нет.
pub fn compact(base: &Keys, current: &Keys) -> Option<Vec<Change>> {
    let mut ops = Vec::new();
    for k in &base.keys {
        // Другие права у ключа образа — добавлением ([`Keys::steps`]).
        if !current.contains(&k.key) {
            ops.push(Change {
                add: false,
                key: k.clone(),
            });
        }
    }
    for k in &current.keys {
        if !base.keys.contains(k) {
            ops.push(Change {
                add: true,
                key: k.clone(),
            });
        }
    }
    let ops = crate::overlay::order(base.clone(), ops, |c| c.add, Keys::apply)?;
    Some(ops.into_iter().flat_map(|c| base.steps(c)).collect())
}

/// Изменения из текста файла по порядку, без проверки, к чему они относятся.
/// Файл с другой меткой `rules_reset` — пусто: его изменения уже отброшены.
pub fn changes(text: &str, reset: Option<&str>) -> Vec<Change> {
    if !crate::firstboot::current(text, reset) {
        return Vec::new();
    }
    let lines = text.lines().map(str::trim);
    lines
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| Change::parse(l).ok())
        .take(MAX_CHANGES)
        .collect()
}

/// Усиления до PIN из файла изменений, подпись которого не проверить: ключи
/// `keys`, которым хватало касания, а последнее изменение требует PIN. Прав
/// такая строка не даёт никому, поэтому поддельная может только запретить.
/// `keys` — после отзывов из того же файла: удалённый ключ не вернётся.
pub fn pinned(keys: &Keys, text: &str, reset: Option<&str>) -> Vec<Change> {
    let changes = changes(text, reset);
    let touch = keys.keys.iter().filter(|k| k.kind == Kind::Touch);
    touch
        .filter(|k| last_of(&changes, &k.key).is_some_and(|c| c.add && c.key.kind == Kind::Pin))
        .map(|k| Change { add: true, key: Key { kind: Kind::Pin, ..k.clone() } })
        .collect()
}

/// Последнее изменение ключа `key`.
fn last_of<'a>(changes: &'a [Change], key: &[u8; 32]) -> Option<&'a Change> {
    changes.iter().rev().find(|c| c.key.key == *key)
}

/// Изменения ключей входа после загрузки архива с изменениями `archive`;
/// `now` — нынешние, `base` — ключи образа.
///
/// Без `take` архив только запрещает: отзывы и урезанные права ключей образа,
/// о которых эта машина сама ничего не решила. Добавленных ключей он не
/// приносит. С `take` список — из архива, но отозванный здесь ключ не оживает.
/// Ошибка — без отозванных ключей не осталось бы ни одного администратора.
pub fn imported(
    base: &Keys,
    now: &[Change],
    archive: &[Change],
    take: bool,
) -> Result<(Keys, Vec<Change>), &'static str> {
    let mut keys = base.clone();
    let mut out: Vec<Change> = Vec::new();
    let mut apply = |keys: &mut Keys, c: &Change| {
        let steps = keys.steps(c.clone());
        keys.apply(c).map(|()| out.extend(steps))
    };
    for c in if take { archive } else { now } {
        // Чего к этим ключам не применить, пропускает и загрузка (`replay`).
        let _ = apply(&mut keys, c);
    }
    if take {
        for c in now {
            let revoked = last_of(now, &c.key.key).is_some_and(|l| !l.add);
            if revoked && keys.contains(&c.key.key) {
                let del = Change { add: false, key: c.key.clone() };
                apply(&mut keys, &del)?;
            }
        }
    } else {
        for k in &base.keys {
            let Some(c) = last_of(archive, &k.key).filter(|c| !c.add || c.key.within(k)) else {
                continue;
            };
            if last_of(now, &k.key).is_none() {
                // Последнего администратора чужой отзыв не убирает.
                let _ = apply(&mut keys, c);
            }
        }
    }
    if out.len() > MAX_CHANGES {
        out = compact(base, &keys).ok_or("too many changes of login keys")?;
    }
    Ok((keys, out))
}

/// Текст файла изменений: метка `rules_reset` манифеста и строка на изменение.
///
/// `at` — когда записан: раньше этого момента время машины неверно
/// ([`written_at`]), и ключи со сроком не принимаются.
pub fn render(reset: Option<&str>, at: u64, changes: &[Change]) -> String {
    let mut s =
        String::from("# WS-OS: changes of SSH login keys over the image (console: keys, key)\n");
    if let Some(r) = reset {
        s.push_str("# reset ");
        s.push_str(r);
        s.push('\n');
    }
    s.push_str(&alloc::format!("# at {at}\n"));
    for c in changes {
        s.push_str(&c.to_string());
        s.push('\n');
    }
    s
}

/// Когда записан файл изменений; 0 — в прежнем формате.
pub fn written_at(text: &str) -> u64 {
    text.lines()
        .find_map(|l| l.trim().strip_prefix("# at "))
        .and_then(|at| at.trim().parse().ok())
        .unwrap_or(0)
}

/// Срок `30s`, `10m`, `2h`, `7d` в секундах (`log --since`).
pub fn duration_s(text: &str) -> Option<u64> {
    let unit = match text.as_bytes().last()? {
        b's' => 1,
        b'm' => 60,
        b'h' => 3600,
        b'd' => 86_400,
        _ => return None,
    };
    let n = &text[..text.len() - 1];
    if n.is_empty() || n.len() > 6 || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(n.parse::<u64>().ok()? * unit)
}
