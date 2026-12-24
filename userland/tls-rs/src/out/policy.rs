//! Файл правил `/app/out.toml` (docs/technical/EGRESS.md): кто в какие каналы пишет,
//! куда они ведут и каковы пределы. Он подписан вместе с выпуском.
//! Неизвестный ключ — ошибка запуска: опечатка в пределе его не снимает.

use super::aws;
use super::customers;
use super::hmac::{self, Clock, Form, Part};
use super::rules::{self, BodyKind, Rule};
use super::signer::Algorithm;
use super::verify::{Scheme, Verify};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;
use wsos_manifest::toml::{self, Entry, Section, Value};

#[derive(Debug)]
pub struct Policy {
    pub tokens: Vec<Token>,
    /// Имена `[aws.*]` с ролью машины: их ключи лежат рядом с токенами.
    pub roles: Vec<String>,
    pub apps: Vec<App>,
    pub channels: Vec<Channel>,
    pub verify: Vec<Verify>,
}

/// Программа и её порт. Кто пришёл, решает ядро: соединиться с портом может
/// только программа, в `outbound` которой он назван.
#[derive(Debug)]
pub struct App {
    pub name: String,
    pub listen: u16,
    /// Номера каналов.
    pub channels: Vec<usize>,
    /// Номера `[verify.*]`, которые ей даны.
    pub verify: Vec<usize>,
    /// Сколько больших тел программы сейчас в памяти.
    pub large: Arc<AtomicUsize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum To {
    /// После хоста бывают `{ИМЯ}` — места для секретов.
    Url(String),
    /// Адрес — секрет: читается при каждой отправке.
    Secret(String),
    /// `https://*.ДОМЕН`: хост называет программа, первой частью пути.
    Any(String),
}

/// Как шлюз получает токен OAuth 2.0.
#[derive(Debug)]
pub struct Token {
    pub name: String,
    pub url: String,
    pub secret: String,
    pub scope: Option<String>,
    /// Поля сверх стандартных, например `audience`.
    pub params: Vec<(String, String)>,
    pub grant: Grant,
}

#[derive(Debug)]
pub enum Grant {
    /// `client_credentials`; `basic` — имя и ключ в заголовке, а не в теле.
    Client { id: String, basic: bool },
    /// Сервисный аккаунт: запрос подписан ключом RSA (RFC 7523).
    Account { subject: Option<String> },
    /// `authorization_code`: у каждого клиента канала свой токен.
    Code { id: String, basic: bool },
    /// Шлюз подписывает токен сам (JWT), сервера токенов нет.
    Jwt {
        algorithm: Algorithm,
        key_id: Option<String>,
        issuer: Option<String>,
        subject: Option<String>,
        audience: Option<String>,
        life_s: u64,
    },
    /// Доступ от имени пользователя: `secret` — refresh token, `client` —
    /// секрет приложения, если он есть.
    Refresh {
        id: String,
        basic: bool,
        client: Option<String>,
    },
}

/// Чем подписывать запросы к AWS (SigV4).
#[derive(Debug, Clone)]
pub struct Aws {
    pub name: String,
    pub key: AwsKey,
    pub region: String,
    pub service: String,
}

#[derive(Debug, Clone)]
pub enum AwsKey {
    Fixed {
        id: String,
        secret: String,
    },
    /// Временный ключ роли EC2; номер — общий с токенами.
    Role(usize),
}

/// Подпись HMAC: что подписать, чем и где она стоит в запросе.
#[derive(Debug, Clone)]
pub struct Hmac {
    pub name: String,
    pub secret: String,
    pub how: How,
    pub text: Vec<Part>,
    /// Запись подписи.
    pub output: Form,
    pub time: Clock,
    /// Поле строки запроса, в которое шлюз пишет время.
    pub time_field: Option<String>,
    pub headers: Vec<(String, Vec<Part>)>,
    pub place: Place,
}

#[derive(Debug, Clone, Copy)]
pub enum How {
    /// Запись ключа в секрете и хеш.
    Hmac(Form, Hash),
    /// Закрытый ключ: PEM в секрете.
    Key(Algorithm),
}

#[derive(Debug, Clone, Copy)]
pub enum Hash {
    Sha256,
    Sha512,
}

#[derive(Debug, Clone)]
pub enum Place {
    /// Имя и значение с `{}` на месте подписи.
    Header(String, String),
    /// Последнее поле строки запроса.
    Query(String),
}

#[derive(Debug)]
pub enum Key {
    Secret(String),
    /// Номер токена.
    Token(usize),
}

/// Заголовок с ключом: имя и значение с `{}` на месте ключа.
#[derive(Debug)]
pub struct Auth {
    pub key: Key,
    pub header: String,
    pub value: String,
}

#[derive(Debug)]
pub struct Channel {
    pub name: String,
    pub auth: Option<Auth>,
    /// Секрет с сертификатом клиента и его ключом.
    pub cert: Option<String>,
    /// Получатель понимает только HTTP/2.
    pub http2: bool,
    pub aws: Option<Aws>,
    pub hmac: Option<Hmac>,
    /// Заголовки, которые пишет подпись.
    pub signature: Vec<String>,
    /// Постоянные заголовки; в значении бывают `{ИМЯ}` — места для секретов.
    pub headers: Vec<(String, String)>,
    /// Все секреты адреса и заголовков.
    pub keys: Vec<String>,
    /// Какие заголовки программы идут получателю.
    pub forward: Vec<String>,
    pub kind: Kind,
}

impl Channel {
    /// Уходит ли с запросом ключ: открытым текстом его не шлют.
    pub fn has_key(&self) -> bool {
        self.auth.is_some()
            || self.aws.is_some()
            || self.hmac.is_some()
            || !self.keys.is_empty()
    }
}

#[derive(Debug)]
pub enum Kind {
    /// Алерты: одинаковое — одним сообщением с числом.
    Merge {
        to: To,
        /// Сюда же — предупреждения и ошибки ядра.
        kernel: bool,
        per_hour: u64,
        repeat_s: u64,
    },
    /// Строки лога пачками.
    Lines {
        to: To,
        /// Только вывод программ, без записей ядра.
        output_only: bool,
        /// Чей вывод; пусто — всех.
        programs: Vec<String>,
        logfmt: bool,
        bytes_per_day: Option<u64>,
    },
    Queue(Queue),
    Refuse {
        to: To,
        /// Пусто — `POST` на `to`, без проверки полей.
        rules: Vec<Rule>,
        per_minute: Option<u64>,
        per_day: u64,
        /// Столько поставщик может молчать.
        wait_s: u64,
        /// Ответ отдаётся по мере прихода, а не целиком.
        stream: bool,
        /// Предел тела запроса, байт; `None` — обычный.
        max_body: Option<usize>,
        /// Сколько клиентов дают свои ключи и секрет, которым они зашифрованы.
        customers: Option<(usize, String)>,
        /// Куда шлюз сам идёт за перенаправлением: хосты и `*.ДОМЕН`.
        follow: Vec<String>,
        /// Сколько программ пишет в канал: пределы у них поровну.
        writers: usize,
    },
}

#[derive(Debug)]
pub struct Queue {
    /// `None` — адреса добавляет приложение.
    pub to: Option<To>,
    pub dynamic: Option<Dynamic>,
    /// Секрет, которым подписывается тело.
    pub sign: Option<String>,
    pub per_minute: Option<u64>,
    pub per_day: Option<u64>,
    pub max: usize,
    pub max_bytes: u64,
    pub keep_s: u64,
    /// Коды, после которых повтор бесполезен, сверх обычных.
    pub finals: Vec<u16>,
    /// Сколько программ пишет в канал: место и пределы у них поровну.
    pub writers: usize,
}

/// Доля одной программы в очереди — не меньше: в неё помещается сообщение
/// наибольшего размера с заголовками.
const MIN_SHARE: u64 = 320 * 1024;

impl Queue {
    /// В канал пишет не одна программа, и друг другу они не верят.
    pub fn is_shared(&self) -> bool {
        self.writers > 1
    }

    /// Доля одной программы в пределе канала.
    pub fn share(&self, limit: u64) -> u64 {
        limit / self.writers.max(1) as u64
    }

    /// Каждой программе общего канала хватает её доли.
    fn check_shares(&self) -> Result<(), String> {
        let short = |limit: Option<u64>| limit.is_some_and(|n| self.share(n) == 0);
        let few = short(self.per_minute) || short(self.per_day) || short(Some(self.max as u64));
        if self.is_shared() && (few || self.share(self.max_bytes) < MIN_SHARE) {
            return Err(format!(
                "{} apps share per_minute, per_day, queue_max and queue_mib equally: raise them or give each app its own channel",
                self.writers
            ));
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct Dynamic {
    pub new_per_day: u64,
    pub total: usize,
    pub hold_s: u64,
    pub approve: bool,
    pub per_target_day: u64,
}

impl Policy {
    pub fn parse(text: &str) -> Result<Policy, String> {
        let sections = toml::parse(text).map_err(|e| format!("line {}: {}", e.line, e.msg))?;
        let tokens = sections
            .iter()
            .filter(|s| s.kind == "token")
            .map(parse_token)
            .collect::<Result<Vec<_>, _>>()?;
        let signers = sections
            .iter()
            .filter(|s| s.kind == "aws")
            .map(parse_aws)
            .collect::<Result<Vec<_>, _>>()?;
        let mut signers = signers;
        let mut roles = Vec::new();
        for a in &mut signers {
            if let AwsKey::Role(i) = &mut a.key {
                *i = tokens.len() + roles.len();
                roles.push(a.name.clone());
            }
        }
        let hmacs = sections
            .iter()
            .filter(|s| s.kind == "hmac")
            .map(parse_hmac)
            .collect::<Result<Vec<_>, _>>()?;
        let signers = Signers {
            aws: signers,
            hmac: hmacs,
        };
        let mut channels: Vec<Channel> = Vec::new();
        for s in &sections {
            match s.kind.as_str() {
                "" if s.entries.is_empty() => {}
                "app" | "allow" | "token" | "aws" | "hmac" | "verify" => {}
                "channel" => channels.push(parse_channel(s, &tokens, &signers)?),
                _ => {
                    return Err(format!(
                        "line {}: sections are [app.NAME], [channel.NAME], [allow.NAME], [token.NAME], [aws.NAME], [hmac.NAME] and [verify.NAME]",
                        s.line
                    ));
                }
            }
        }
        for s in sections.iter().filter(|s| s.kind == "allow") {
            let (channel, rule) = rules::parse_rule(s)?;
            let found = channels.iter_mut().find(|c| c.name == channel);
            match found.map(|c| (&mut c.kind, &mut c.keys)) {
                Some((Kind::Refuse { rules, .. }, keys)) => {
                    // Ключ из тела тоже ищут в ответе.
                    keys.extend(rule.keys().map(str::to_string));
                    rules.push(rule);
                }
                _ => {
                    return Err(format!(
                        "line {}: no [channel.{channel}] with overflow = \"refuse\"",
                        s.line
                    ));
                }
            }
        }
        for (c, s) in channels
            .iter()
            .zip(sections.iter().filter(|s| s.kind == "channel"))
        {
            check_refuse(c, s)?;
        }
        let verify = sections
            .iter()
            .filter(|s| s.kind == "verify")
            .map(parse_verify)
            .collect::<Result<Vec<_>, _>>()?;
        // `POST /verify/ИМЯ` и канал с таким именем — один адрес.
        if !verify.is_empty() && channels.iter().any(|c| c.name == "verify") {
            return Err("channel verify: the name is taken by [verify.*]".into());
        }
        let mut apps: Vec<App> = Vec::new();
        for s in sections.iter().filter(|s| s.kind == "app") {
            let app = parse_app(s, &channels, &verify)?;
            if apps.iter().any(|a| a.listen == app.listen) {
                return Err(format!(
                    "line {}: port {} is taken by another app",
                    s.line, app.listen
                ));
            }
            apps.push(app);
        }
        for (i, c) in channels.iter_mut().enumerate() {
            let fed = matches!(
                c.kind,
                Kind::Merge { kernel: true, .. } | Kind::Lines { .. }
            );
            if !fed && !apps.iter().any(|a| a.channels.contains(&i)) {
                return Err(format!("channel {}: nobody writes to it", c.name));
            }
            // Адреса и ключи одной программы другой не видны.
            let writers = apps.iter().filter(|a| a.channels.contains(&i)).count();
            if writers > 1 && matches!(&c.kind, Kind::Refuse { customers: Some(_), .. }) {
                return Err(format!("channel {}: with customers it belongs to one app", c.name));
            }
            if writers > 1 && matches!(&c.kind, Kind::Queue(q) if q.dynamic.is_some()) {
                return Err(format!(
                    "channel {}: with to = \"dynamic\" it belongs to one app",
                    c.name
                ));
            }
            match &mut c.kind {
                Kind::Queue(q) => {
                    q.writers = writers;
                    q.check_shares()
                        .map_err(|e| format!("channel {}: {e}", c.name))?;
                }
                Kind::Refuse {
                    writers: w,
                    rules,
                    per_minute,
                    per_day,
                    ..
                } => {
                    *w = writers;
                    let own = per_minute.iter().copied().chain((*per_day > 0).then_some(*per_day));
                    let mut all = own.chain(rules.iter().flat_map(Rule::limits));
                    if all.any(|limit| limit < writers as u64) {
                        return Err(format!(
                            "channel {}: {writers} apps share per_minute, per_day and day_total equally: raise them or give each app its own channel",
                            c.name
                        ));
                    }
                }
                Kind::Merge { .. } | Kind::Lines { .. } => {}
            }
        }
        for (i, v) in verify.iter().enumerate() {
            if !apps.iter().any(|a| a.verify.contains(&i)) {
                return Err(format!("verify {}: no app names it", v.name));
            }
        }
        if channels.is_empty() && verify.is_empty() {
            return Err("no [channel.NAME]".into());
        }
        for (i, t) in tokens.iter().enumerate() {
            let uses =
                |c: &Channel| matches!(&c.auth, Some(Auth { key: Key::Token(n), .. }) if *n == i);
            if !channels.iter().any(uses) {
                return Err(format!("token {}: no channel uses it", t.name));
            }
        }
        for h in &signers.hmac {
            let uses = |c: &Channel| c.hmac.as_ref().is_some_and(|own| own.name == h.name);
            if !channels.iter().any(uses) {
                return Err(format!("hmac {}: no channel uses it", h.name));
            }
        }
        for a in &signers.aws {
            let uses = |c: &Channel| c.aws.as_ref().is_some_and(|own| own.name == a.name);
            if !channels.iter().any(uses) {
                return Err(format!("aws {}: no channel uses it", a.name));
            }
        }
        Ok(Policy {
            roles,
            tokens,
            apps,
            channels,
            verify,
        })
    }

    /// Нужен ли лог ядра: программе — `notify = true` в манифесте.
    pub fn reads_log(&self) -> bool {
        self.channels.iter().any(|c| {
            matches!(
                c.kind,
                Kind::Merge { kernel: true, .. } | Kind::Lines { .. }
            )
        })
    }

    pub fn has_dynamic(&self) -> bool {
        self.channels
            .iter()
            .any(|c| matches!(&c.kind, Kind::Queue(q) if q.dynamic.is_some()))
    }

    /// Нужен ли том: суточные квоты и очередь.
    pub fn needs_volume(&self) -> bool {
        self.channels.iter().any(|c| match &c.kind {
            Kind::Queue(_) | Kind::Refuse { .. } => true,
            Kind::Merge { .. } | Kind::Lines { .. } => false,
        })
    }
}

/// Ключи секции; чужой ключ — ошибка.
pub struct Keys<'a> {
    section: &'a Section,
}

impl<'a> Keys<'a> {
    pub fn new(section: &'a Section, known: &[&str]) -> Result<Keys<'a>, String> {
        match section
            .entries
            .iter()
            .find(|e| !known.contains(&e.key.as_str()))
        {
            Some(e) => Err(format!("line {}: unknown key {} here", e.line, e.key)),
            None => Ok(Keys { section }),
        }
    }

    fn entry(&self, key: &str) -> Option<&'a Entry> {
        self.section.entries.iter().find(|e| e.key == key)
    }

    pub fn str(&self, key: &str) -> Result<Option<&'a str>, String> {
        match self.entry(key).map(|e| (&e.value, e.line)) {
            None => Ok(None),
            Some((Value::Str(v), _)) => Ok(Some(v)),
            Some((_, line)) => Err(format!("line {line}: {key} is a string")),
        }
    }

    pub fn need(&self, key: &str) -> Result<&'a str, String> {
        self.str(key)?.filter(|v| !v.is_empty()).ok_or_else(|| {
            format!(
                "line {}: {} needs {key}",
                self.section.line, self.section.name
            )
        })
    }

    pub fn int(&self, key: &str) -> Result<Option<u64>, String> {
        match self.entry(key).map(|e| (&e.value, e.line)) {
            None => Ok(None),
            Some((Value::Int(v), _)) => Ok(Some(*v)),
            Some((_, line)) => Err(format!("line {line}: {key} is a number")),
        }
    }

    fn bool(&self, key: &str) -> Result<bool, String> {
        match self.entry(key).map(|e| (&e.value, e.line)) {
            None => Ok(false),
            Some((Value::Bool(v), _)) => Ok(*v),
            Some((_, line)) => Err(format!("line {line}: {key} is true or false")),
        }
    }

    pub fn list(&self, key: &str) -> Result<&'a [String], String> {
        match self.entry(key).map(|e| (&e.value, e.line)) {
            None => Ok(&[]),
            Some((Value::List(v), _)) => Ok(v),
            Some((_, line)) => Err(format!("line {line}: {key} is a list of strings")),
        }
    }

    /// Список `поле=значение`.
    pub fn pairs(&self, key: &str) -> Result<Vec<(&'a str, &'a str)>, String> {
        self.list(key)?
            .iter()
            .map(|p| {
                p.split_once('=')
                    .filter(|(f, v)| !f.is_empty() && !v.is_empty())
                    .ok_or_else(|| {
                        format!("{}: {key}: {p:?} is not FIELD=VALUE", self.section.name)
                    })
            })
            .collect()
    }

    /// Число не меньше 1; без ключа — `default`.
    fn count(&self, key: &str, default: Option<u64>) -> Result<Option<u64>, String> {
        match self.int(key)? {
            Some(0) => Err(format!(
                "line {}: {}: {key} is at least 1",
                self.section.line, self.section.name
            )),
            Some(n) => Ok(Some(n)),
            None => Ok(default),
        }
    }

    fn need_count(&self, key: &str) -> Result<u64, String> {
        self.count(key, None)?.ok_or_else(|| {
            format!(
                "line {}: {} needs {key}",
                self.section.line, self.section.name
            )
        })
    }

    /// `30s`, `10m`, `12h`, `3d`.
    fn duration(&self, key: &str, default: u64) -> Result<u64, String> {
        let Some(text) = self.str(key)? else {
            return Ok(default);
        };
        let unit = |u: char| match u {
            's' => Some(1),
            'm' => Some(60),
            'h' => Some(3600),
            'd' => Some(86400),
            _ => None,
        };
        text.chars()
            .last()
            .and_then(unit)
            .and_then(|u| {
                text[..text.len() - 1]
                    .parse::<u32>()
                    .ok()
                    .map(|n| u64::from(n) * u)
            })
            .ok_or_else(|| {
                format!(
                    "line {}: {}: {key} is a time like \"30s\", \"10m\", \"12h\" or \"3d\"",
                    self.section.line, self.section.name
                )
            })
    }
}

/// Эти заголовки шлюз пишет сам; `accept` и `user-agent` меняет `headers`.
/// В сжатом ответе ключа не найти, поэтому `accept-encoding` не просят.
const OWN_HEADERS: [&str; 17] = [
    "upgrade",
    "sec-websocket-key",
    "sec-websocket-version",
    "sec-websocket-extensions",
    "sec-websocket-accept",
    "accept-encoding",
    "host",
    "connection",
    "content-length",
    "content-type",
    "transfer-encoding",
    "accept",
    "user-agent",
    "expect",
    "webhook-id",
    "webhook-timestamp",
    "webhook-signature",
];

const COMMON: [&str; 11] = [
    "http2", "cert", "aws", "hmac", "to", "overflow", "secret", "token", "header", "headers", "forward",
];

fn parse_channel(s: &Section, tokens: &[Token], signers: &Signers) -> Result<Channel, String> {
    let any = Keys { section: s };
    let at = |why: &str| format!("line {}: channel {}: {why}", s.line, s.name);
    let keys = |own: &[&str]| Keys::new(s, &[&COMMON[..], own].concat());
    let to = any.need("to")?;
    let from = any.str("from")?;
    let kind = match (any.need("overflow")?, from) {
        ("merge", None | Some("kernel")) => {
            let k = keys(&["from", "per_hour", "repeat"])?;
            Kind::Merge {
                to: address(to, &["https://", "http://"]).ok_or_else(|| at(TO_ALERTS))?,
                kernel: from.is_some(),
                per_hour: k
                    .count("per_hour", Some(20))?
                    .filter(|n| *n <= 1000)
                    .ok_or_else(|| at("per_hour is 1..1000"))?,
                repeat_s: k.duration("repeat", 3600)?.max(1),
            }
        }
        ("merge", Some(source @ ("log" | "output"))) => {
            let k = keys(&["from", "programs", "format", "mib_per_day"])?;
            let programs = k.list("programs")?.to_vec();
            if source == "log" && !programs.is_empty() {
                return Err(at("programs is for from = \"output\""));
            }
            Kind::Lines {
                to: address(to, &["https://", "http://", "tcp://"]).ok_or_else(|| at(TO_LOGS))?,
                output_only: source == "output",
                programs,
                logfmt: match k.str("format")? {
                    None | Some("json") => false,
                    Some("logfmt") => true,
                    Some(_) => return Err(at("format is json or logfmt")),
                },
                bytes_per_day: k
                    .count("mib_per_day", None)?
                    .map(|n| n.saturating_mul(1 << 20)),
            }
        }
        ("merge", Some(_)) => return Err(at("from is kernel, output or log")),
        ("queue", None) => Kind::Queue(parse_queue(s, to)?),
        ("refuse", None) => {
            let k = keys(&[
                "per_minute",
                "per_day",
                "wait",
                "stream",
                "body_mib",
                "follow",
                "customers",
                "seal",
            ])?;
            let follow = k.list("follow")?;
            if let Some(f) = follow.iter().find(|f| !is_host_pattern(f)) {
                return Err(at(&format!("follow: {f} is not a host name or *.DOMAIN")));
            }
            let any = to
                .strip_prefix("https://")
                .filter(|t| t.starts_with("*.") && is_host_pattern(t));
            let customers = match (k.count("customers", None)?, k.str("seal")?) {
                (None, None) => None,
                (Some(n @ 1..=10_000), Some(seal)) if is_secret(seal) && seal != customers::NAME => {
                    Some((n as usize, seal.to_string()))
                }
                _ => {
                    return Err(at(
                        "customers is 1..10000 and needs seal, a name from secrets of the manifest",
                    ));
                }
            };
            Kind::Refuse {
                customers,
                follow: follow.to_vec(),
                to: match any {
                    Some(domain) => To::Any(domain.into()),
                    None => address(to, &["https://", LOCAL]).ok_or_else(|| at(TO_KEYS))?,
                },
                rules: Vec::new(),
                per_minute: k.count("per_minute", None)?,
                // Нет предела — проверит `check_refuse`.
                per_day: k.count("per_day", None)?.unwrap_or(0),
                wait_s: Some(k.duration("wait", 30)?)
                    .filter(|s| (1..=170).contains(s))
                    .ok_or_else(|| at("wait is 1s..170s"))?,
                stream: k.bool("stream")?,
                max_body: match k.count("body_mib", None)? {
                    None => None,
                    Some(n @ 1..=64) => Some((n as usize) << 20),
                    Some(_) => return Err(at("body_mib is 1..64")),
                },
                writers: 1,
            }
        }
        ("queue" | "refuse", Some(_)) => return Err(at("from is for overflow = \"merge\"")),
        _ => return Err(at("overflow is merge, queue or refuse")),
    };
    let auth = parse_auth(&any, tokens, &at)?;
    let headers = parse_headers(any.list("headers")?, auth.as_ref()).map_err(|e| at(&e))?;
    if let Some((name, _)) = headers.iter().find(|(_, v)| secrets_in(v).is_none()) {
        return Err(at(&format!("headers: {name}: only {{SECRET}} in braces")));
    }
    let cert = match any.str("cert")? {
        None => None,
        Some(_) if matches!(kind, Kind::Merge { .. } | Kind::Lines { .. }) => {
            return Err(at("cert is for overflow = \"queue\" or \"refuse\""));
        }
        Some(name) if !is_secret(name) => {
            return Err(at("cert is a name from secrets of the manifest"));
        }
        Some(name) => Some(name.to_string()),
    };
    let http2 = any.bool("http2")?;
    if http2 && matches!(kind, Kind::Merge { .. } | Kind::Lines { .. }) {
        return Err(at("http2 is for overflow = \"queue\" or \"refuse\""));
    }
    let hmac = match any.str("hmac")? {
        None => None,
        Some(_) if matches!(kind, Kind::Merge { .. } | Kind::Lines { .. }) => {
            return Err(at("hmac is for overflow = \"queue\" or \"refuse\""));
        }
        Some(name) => Some(
            signers
                .hmac
                .iter()
                .find(|h| h.name == name)
                .ok_or_else(|| at(&format!("no [hmac.{name}]")))?
                .clone(),
        ),
    };
    let aws = match any.str("aws")? {
        None => None,
        Some(_) if hmac.is_some() => return Err(at("either aws or hmac")),
        Some(_) if auth.is_some() => return Err(at("either aws or secret and token")),
        Some(_) if matches!(kind, Kind::Merge { .. } | Kind::Lines { .. }) => {
            return Err(at("aws is for overflow = \"queue\" or \"refuse\""));
        }
        Some(name) => Some(
            signers
                .aws
                .iter()
                .find(|a| a.name == name)
                .ok_or_else(|| at(&format!("no [aws.{name}]")))?
                .clone(),
        ),
    };
    let mut signature: Vec<String> = Vec::new();
    if aws.is_some() {
        signature.extend(aws::OWN.map(str::to_string));
        if aws
            .as_ref()
            .is_some_and(|a| matches!(a.key, AwsKey::Role(_)))
        {
            signature.push(aws::SESSION.into());
        }
    }
    if let Some(h) = &hmac {
        signature.extend(h.headers.iter().map(|(n, _)| n.clone()));
        if let Place::Header(name, _) = &h.place {
            signature.push(name.clone());
        }
    }
    let signs = |n: &str| signature.iter().any(|s| s.eq_ignore_ascii_case(n));
    let own = auth.iter().map(|a| &a.header);
    if let Some(name) = own.chain(headers.iter().map(|(n, _)| n)).find(|n| signs(n)) {
        return Err(at(&format!("{name} is set by the signature")));
    }
    // Ключ из `secret` и токен добавляет к списку сама отправка.
    let mut keys: Vec<String> = Vec::new();
    if let Some(AwsKey::Fixed { secret, .. }) = aws.as_ref().map(|a| &a.key) {
        keys.push(secret.clone());
    }
    if let Some(h) = &hmac {
        let parts = h.headers.iter().flat_map(|(_, v)| v).chain(&h.text);
        // Закрытый ключ с запросом не уходит, искать его в ответе незачем.
        if matches!(h.how, How::Hmac(..)) {
            keys.push(h.secret.clone());
        }
        keys.extend(parts.filter_map(|p| match p {
            Part::Secret(name) => Some(name.clone()),
            _ => None,
        }));
    }
    for text in headers.iter().map(|(_, v)| v.as_str()).chain([to]) {
        keys.extend(secrets_in(text).unwrap_or_default());
    }
    let has_key = auth.is_some()
        || aws.is_some()
        || cert.is_some()
        || hmac.is_some()
        || !keys.is_empty();
    // Секрет не уходит открытым текстом.
    if has_key
        && ["http://", "tcp://"]
            .iter()
            .any(|p| to.starts_with(p) && !to.starts_with(LOCAL))
    {
        return Err(at("secret is sent only over https://"));
    }
    // Хост называет программа: своим сервером в этом домене она взяла бы ключ.
    // Подпись AWS ключа не выдаёт.
    let is_open = matches!(&kind, Kind::Refuse { to: To::Any(_), .. });
    let own = auth.is_some() || cert.is_some() || hmac.is_some();
    let of_customers = matches!(&kind, Kind::Refuse { customers: Some(_), .. });
    if of_customers && (cert.is_some() || aws.is_some() || hmac.is_some()) {
        return Err(at("customers is not for cert, aws and hmac"));
    }
    let of_code = matches!(&auth, Some(Auth { key: Key::Token(i), .. })
        if matches!(tokens[*i].grant, Grant::Code { .. }));
    let has_token = matches!(&auth, Some(Auth { key: Key::Token(_), .. }));
    if of_code != (of_customers && has_token) {
        return Err(at("customers and a token with grant = \"authorization_code\" go together"));
    }
    // Хост клиента записан вместе с ключом: программа его не меняет.
    if is_open && !of_customers && (own || headers.iter().any(|(_, v)| v.contains('{'))) {
        return Err(at("the key would go to any host of the domain: name the host"));
    }
    let dynamic = matches!(&kind, Kind::Queue(q) if q.dynamic.is_some());
    // С `customers` хост называет тоже программа, когда сохраняет ключ клиента:
    // уйти туда может только сам этот ключ.
    let auth_secret = auth.iter().filter_map(|a| match &a.key {
        Key::Secret(name) => Some(name),
        Key::Token(_) => None,
    });
    if is_open && of_customers && keys.iter().chain(auth_secret).any(|k| k != customers::NAME) {
        return Err(at("a shared secret would go to any host of the domain: only {customer} may"));
    }
    if has_key && dynamic {
        return Err(at("secret would go to every address: use sign"));
    }
    let forward = any.list("forward")?;
    if !forward.is_empty() && matches!(kind, Kind::Merge { .. } | Kind::Lines { .. }) {
        return Err(at("forward is for overflow = \"queue\" or \"refuse\""));
    }
    if let Some(f) = forward.iter().find(|f| {
        !is_header_name(f)
            || signs(f)
            || auth
                .as_ref()
                .is_some_and(|a| f.eq_ignore_ascii_case(&a.header))
            || headers.iter().any(|(n, _)| f.eq_ignore_ascii_case(n))
            || OWN_HEADERS.contains(&f.to_ascii_lowercase().as_str())
    }) {
        return Err(at(&format!(
            "forward: {f} is set by the gateway or is not a header name"
        )));
    }
    Ok(Channel {
        name: s.name.clone(),
        auth,
        cert,
        http2,
        aws,
        hmac,
        signature,
        headers,
        keys,
        forward: forward.to_vec(),
        kind,
    })
}

const LOCAL: &str = "http://127.0.0.1:";
const TO_ALERTS: &str = "to is https://… or \"secret:NAME\"";
const TO_LOGS: &str = "to is https://…, http://…, tcp://NAME:PORT or \"secret:NAME\"";
const TO_KEYS: &str =
    "to is https://NAME[:PORT][/PATH], {SECRET} may stand in the path, or \"secret:NAME\"";

fn address(to: &str, schemes: &[&str]) -> Option<To> {
    if let Some(name) = to.strip_prefix("secret:") {
        return is_secret(name).then(|| To::Secret(name.into()));
    }
    (is_url(to, schemes) && secrets_in(to).is_some()).then(|| To::Url(to.into()))
}

/// Имена секретов из `{ИМЯ}`; `None` — скобка без пары или без имени. В хосте
/// скобок нет ([`is_url`]): куда уходит ключ, видно в правилах.
pub fn secrets_in(text: &str) -> Option<Vec<String>> {
    let mut parts = text.split('{');
    let mut names = Vec::new();
    if parts.next()?.contains('}') {
        return None;
    }
    for part in parts {
        let (name, rest) = part.split_once('}')?;
        if !is_secret(name) || rest.contains('}') {
            return None;
        }
        names.push(name.to_string());
    }
    Some(names)
}

/// `headers = ["ИМЯ: ЗНАЧЕНИЕ"]`.
pub fn parse_headers(
    list: &[String],
    auth: Option<&Auth>,
) -> Result<Vec<(String, String)>, String> {
    let mut out: Vec<(String, String)> = Vec::new();
    for text in list {
        let bad = || format!("headers: {text:?} is not NAME: VALUE, {{SECRET}} may stand in VALUE");
        let (name, value) = text.split_once(':').ok_or_else(bad)?;
        let (name, value) = (name.trim(), value.trim());
        if !is_header_name(name) || value.is_empty() || value.chars().any(char::is_control) {
            return Err(bad());
        }
        let low = name.to_ascii_lowercase();
        let own = OWN_HEADERS.contains(&low.as_str()) && low != "accept" && low != "user-agent";
        if own
            || low == "idempotency-key"
            || auth.is_some_and(|a| a.header.eq_ignore_ascii_case(name))
            || out.iter().any(|(n, _)| n.eq_ignore_ascii_case(name))
        {
            return Err(format!("headers: {name} is set by the gateway or twice"));
        }
        out.push((name.into(), value.into()));
    }
    Ok(out)
}

/// Адрес с одной из схем, с именем хоста, без `имя@`, пробелов и `#`.
pub fn is_url(url: &str, schemes: &[&str]) -> bool {
    let Some(rest) = schemes
        .iter()
        .find(|s| url.starts_with(**s))
        .and_then(|_| url.split_once("://"))
        .map(|(_, rest)| rest)
    else {
        return false;
    };
    let host = rest.split('/').next().unwrap_or("");
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-:".contains(&b))
        && url.bytes().all(|b| b.is_ascii_graphic() && b != b'#')
}

/// Имя хоста или `*.ДОМЕН`, где домен — не меньше двух частей.
fn is_host_pattern(text: &str) -> bool {
    let name = text.strip_prefix("*.").unwrap_or(text);
    is_host(name) && name.contains('.')
}

fn is_host(name: &str) -> bool {
    let part = |p: &str| {
        !p.is_empty()
            && !p.starts_with('-')
            && !p.ends_with('-')
            && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    // Последняя часть из цифр — это адрес, а не имя.
    let last = name.rsplit('.').next().unwrap_or("");
    name.len() <= 253 && name.split('.').all(part) && !last.bytes().all(|b| b.is_ascii_digit())
}

/// Подходит ли хост под имя или `*.ДОМЕН`; сам домен под `*.` не подходит.
pub fn host_matches(pattern: &str, host: &str) -> bool {
    let (host, pattern) = (host.to_ascii_lowercase(), pattern.to_ascii_lowercase());
    is_host(&host)
        && match pattern.strip_prefix('*') {
            Some(tail) => host.ends_with(tail),
            None => host == pattern,
        }
}

fn is_secret(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}

fn is_header_name(n: &str) -> bool {
    !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn parse_auth(
    k: &Keys,
    tokens: &[Token],
    at: &impl Fn(&str) -> String,
) -> Result<Option<Auth>, String> {
    let header = k.str("header")?;
    let key = match (k.str("secret")?, k.str("token")?) {
        (None, None) if header.is_none() => return Ok(None),
        (None, None) => return Err(at("header needs secret or token")),
        (Some(_), Some(_)) => return Err(at("either secret or token")),
        (Some(name), None) if is_secret(name) => Key::Secret(name.into()),
        (Some(_), None) => return Err(at("secret is a name from secrets of the manifest")),
        (None, Some(name)) => Key::Token(
            tokens
                .iter()
                .position(|t| t.name == name)
                .ok_or_else(|| at(&format!("no [token.{name}]")))?,
        ),
    };
    let (header, value) = header
        .unwrap_or("Authorization: Bearer {}")
        .split_once(':')
        .map(|(n, v)| (n.trim(), v.trim()))
        .filter(|(n, v)| is_header_name(n) && v.matches("{}").count() == 1)
        .ok_or_else(|| at("header is NAME: VALUE with {} for the key"))?;
    Ok(Some(Auth {
        key,
        header: header.into(),
        value: value.into(),
    }))
}

/// Чем каналы подписывают запросы.
struct Signers {
    aws: Vec<Aws>,
    hmac: Vec<Hmac>,
}

fn parse_hmac(s: &Section) -> Result<Hmac, String> {
    let at = |why: &str| format!("line {}: hmac {}: {why}", s.line, s.name);
    let k = Keys::new(
        s,
        &[
            "secret",
            "algorithm",
            "key",
            "hash",
            "text",
            "output",
            "time",
            "time_field",
            "headers",
            "header",
            "query",
        ],
    )?;
    let secret = k.need("secret")?;
    if !is_secret(secret) {
        return Err(at("secret is a name from secrets of the manifest"));
    }
    let template = |text: &str| {
        hmac::parse(text, is_secret).ok_or_else(|| {
            at("in braces there may be time, method, path, query, body and names of secrets")
        })
    };
    let field = |key: &str| -> Result<Option<String>, String> {
        match k.str(key)? {
            Some(n) if !is_secret(n) => Err(at(&format!("{key} is a name of a field"))),
            n => Ok(n.map(str::to_string)),
        }
    };
    let text = template(k.need("text")?)?;
    // Подпись одного только времени подошла бы к любому запросу.
    if !text
        .iter()
        .any(|p| matches!(p, Part::Path | Part::Query | Part::Body))
    {
        return Err(at("text must cover {path}, {query} or {body}"));
    }
    let place = match (k.str("header")?, field("query")?) {
        (Some(h), None) => {
            let (name, value) = h.split_once(':').unwrap_or((h, ""));
            let (name, value) = (name.trim(), value.trim());
            // Имя проверяется так же, как у обычных заголовков.
            parse_headers(&[format!("{name}: x")], None).map_err(|e| at(&e))?;
            if value.matches("{}").count() != 1 || value.chars().any(char::is_control) {
                return Err(at("header is NAME: VALUE with {} for the signature"));
            }
            Place::Header(name.into(), value.into())
        }
        (None, Some(name)) => Place::Query(name),
        _ => return Err(at("either header or query says where the signature goes")),
    };
    let mut headers = Vec::new();
    for (name, value) in parse_headers(k.list("headers")?, None).map_err(|e| at(&e))? {
        let value = template(&value)?;
        // Тело в заголовок не поместится, а перевод строки его разорвёт.
        if value.contains(&Part::Body) {
            return Err(at("headers: {body} is for text only"));
        }
        if matches!(&place, Place::Header(n, _) if n.eq_ignore_ascii_case(&name)) {
            return Err(at(&format!("{name} is set twice")));
        }
        headers.push((name, value));
    }
    Ok(Hmac {
        name: s.name.clone(),
        secret: secret.into(),
        how: match k.str("algorithm")? {
            None => How::Hmac(
                key_form(&k).ok_or_else(|| at("key is text, hex or base64"))?,
                hash(&k).ok_or_else(|| at("hash is sha256 or sha512"))?,
            ),
            Some(_) if k.str("key")?.is_some() || k.str("hash")?.is_some() => {
                return Err(at("key and hash are for HMAC, algorithm is for a private key"));
            }
            Some("rsa-sha256") => How::Key(Algorithm::Rsa),
            Some("rsa-pss-sha256") => How::Key(Algorithm::RsaPss),
            Some("ecdsa-p256-sha256") => How::Key(Algorithm::Ecdsa),
            Some("ecdsa-p256-sha256-raw") => How::Key(Algorithm::EcdsaRaw),
            Some("ed25519") => How::Key(Algorithm::Ed25519),
            Some(_) => {
                return Err(at(
                    "algorithm is rsa-sha256, rsa-pss-sha256, ecdsa-p256-sha256, ecdsa-p256-sha256-raw or ed25519",
                ));
            }
        },
        text,
        output: output_form(&k).ok_or_else(|| at("output is hex or base64"))?,
        time: match k.str("time")? {
            None | Some("s") => Clock::Seconds,
            Some("ms") => Clock::Millis,
            Some("iso") => Clock::Iso,
            Some(_) => return Err(at("time is s, ms or iso")),
        },
        time_field: field("time_field")?,
        headers,
        place,
    })
}

fn parse_aws(s: &Section) -> Result<Aws, String> {
    let at = |why: &str| format!("line {}: aws {}: {why}", s.line, s.name);
    let k = Keys::new(s, &["key_id", "secret", "role", "region", "service"])?;
    let key = match k.str("role")? {
        Some("ec2") if k.str("key_id")?.is_none() && k.str("secret")?.is_none() => AwsKey::Role(0),
        Some("ec2") => return Err(at("either role or key_id and secret")),
        Some(_) => return Err(at("role is ec2")),
        None => {
            let (id, secret) = (k.need("key_id")?, k.need("secret")?);
            if !is_secret(id) {
                return Err(at("key_id is the access key ID, not a secret"));
            }
            if !is_secret(secret) {
                return Err(at("secret is a name from secrets of the manifest"));
            }
            AwsKey::Fixed {
                id: id.into(),
                secret: secret.into(),
            }
        }
    };
    let (region, service) = (k.need("region")?, k.need("service")?);
    if ![region, service].iter().all(|t| {
        t.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    }) {
        return Err(at(
            "region and service are like \"eu-central-1\" and \"s3\"",
        ));
    }
    Ok(Aws {
        name: s.name.clone(),
        key,
        region: region.into(),
        service: service.into(),
    })
}

fn parse_token(s: &Section) -> Result<Token, String> {
    let at = |why: &str| format!("line {}: token {}: {why}", s.line, s.name);
    let any = Keys { section: s };
    const ALL: [&str; 5] = ["grant", "url", "secret", "scope", "params"];
    let keys = |own: &[&str]| Keys::new(s, &[&ALL[..], own].concat());
    let grant = match any.need("grant")? {
        "client_credentials" => {
            let k = keys(&["client_id", "client_auth"])?;
            Grant::Client {
                id: k.need("client_id")?.into(),
                basic: match k.str("client_auth")? {
                    None | Some("body") => false,
                    Some("basic") => true,
                    Some(_) => return Err(at("client_auth is body or basic")),
                },
            }
        }
        "authorization_code" => {
            let k = Keys::new(
                s,
                &["grant", "url", "secret", "params", "client_id", "client_auth"],
            )?;
            Grant::Code {
                id: k.need("client_id")?.into(),
                basic: match k.str("client_auth")? {
                    None | Some("body") => false,
                    Some("basic") => true,
                    Some(_) => return Err(at("client_auth is body or basic")),
                },
            }
        }
        "service_account" => Grant::Account {
            subject: keys(&["subject"])?.str("subject")?.map(str::to_string),
        },
        "refresh_token" => {
            let k = keys(&["client_id", "client_auth", "client_secret"])?;
            let client = k.str("client_secret")?;
            if client.is_some_and(|n| !is_secret(n)) {
                return Err(at("client_secret is a name from secrets of the manifest"));
            }
            Grant::Refresh {
                id: k.need("client_id")?.into(),
                basic: match k.str("client_auth")? {
                    None | Some("body") => false,
                    Some("basic") if client.is_some() => true,
                    Some("basic") => return Err(at("client_auth = \"basic\" needs client_secret")),
                    Some(_) => return Err(at("client_auth is body or basic")),
                },
                client: client.map(str::to_string),
            }
        }
        "jwt" => {
            // Адреса нет: ключ никуда не уходит.
            const OWN: [&str; 10] = [
                "grant", "secret", "scope", "params", "algorithm", "key_id", "issuer", "subject",
                "audience", "life",
            ];
            let k = Keys::new(s, &OWN)?;
            let text = |key: &str| k.str(key).map(|v| v.map(str::to_string));
            Grant::Jwt {
                algorithm: match k.need("algorithm")? {
                    "RS256" => Algorithm::Rsa,
                    "PS256" => Algorithm::RsaPss,
                    "ES256" => Algorithm::EcdsaRaw,
                    "EdDSA" => Algorithm::Ed25519,
                    _ => return Err(at("algorithm is RS256, PS256, ES256 or EdDSA")),
                },
                key_id: text("key_id")?,
                issuer: text("issuer")?,
                subject: text("subject")?,
                audience: text("audience")?,
                life_s: Some(k.duration("life", 600)?)
                    .filter(|s| (60..=86400).contains(s))
                    .ok_or_else(|| at("life is 1m..1d"))?,
            }
        }
        _ => {
            return Err(at(
                "grant is client_credentials, service_account, refresh_token, authorization_code or jwt",
            ));
        }
    };
    let is_jwt = matches!(grant, Grant::Jwt { .. });
    let url = if is_jwt { "" } else { any.need("url")? };
    let is_plain = is_url(url, &["https://", LOCAL]) && !url.contains(['{', '}']);
    if !is_jwt && !is_plain {
        return Err(at("url is https://NAME[:PORT]/PATH, without secrets"));
    }
    let secret = any.need("secret")?;
    if !is_secret(secret) {
        return Err(at("secret is a name from secrets of the manifest"));
    }
    let params = any.pairs("params")?;
    const STANDARD: [&str; 11] = [
        "code",
        "redirect_uri",
        "code_verifier",
        "refresh_token",
        "grant_type",
        "client_id",
        "client_secret",
        "scope",
        "assertion",
        "client_assertion",
        "client_assertion_type",
    ];
    const CLAIMS: &[&str] = &["iss", "sub", "aud", "iat", "exp", "nbf", "jti", "scope"];
    let own = if is_jwt { CLAIMS } else { &STANDARD };
    for (i, (name, _)) in params.iter().enumerate() {
        if own.contains(name) || params[..i].iter().any(|(n, _)| n == name) {
            return Err(at(&format!(
                "params: {name} is set by the gateway or twice"
            )));
        }
    }
    Ok(Token {
        name: s.name.clone(),
        url: url.into(),
        secret: secret.into(),
        scope: any.str("scope")?.map(str::to_string),
        params: params
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect(),
        grant,
    })
}

fn parse_queue(s: &Section, to: &str) -> Result<Queue, String> {
    let at = |why: &str| format!("line {}: channel {}: {why}", s.line, s.name);
    let mut known = COMMON.to_vec();
    known.extend([
        "sign",
        "per_minute",
        "per_day",
        "queue_max",
        "queue_mib",
        "keep",
        "final",
    ]);
    let is_dynamic = to == "dynamic";
    if is_dynamic {
        known.extend(["new_per_day", "total", "hold", "approve", "per_target_day"]);
    }
    let k = Keys::new(s, &known)?;
    let sign = k.str("sign")?;
    if sign.is_some_and(|n| !is_secret(n)) {
        return Err(at("sign is a name from secrets of the manifest"));
    }
    let dynamic = is_dynamic
        .then(|| {
            // Без подписи получатель не отличит чужой запрос от нашего.
            if sign.is_none() {
                return Err(at("to = \"dynamic\" needs sign"));
            }
            Ok(Dynamic {
                new_per_day: k.need_count("new_per_day")?,
                total: usize::try_from(k.need_count("total")?)
                    .ok()
                    .filter(|n| *n <= 10_000)
                    .ok_or_else(|| at("total is up to 10000"))?,
                hold_s: k.duration("hold", 600)?,
                approve: k.bool("approve")?,
                per_target_day: k.need_count("per_target_day")?,
            })
        })
        .transpose()?;
    let to = match dynamic {
        Some(_) => None,
        None => Some(address(to, &["https://", LOCAL]).ok_or_else(|| at(TO_KEYS))?),
    };
    let finals = k
        .list("final")?
        .iter()
        .map(|c| {
            // 408 и 429 — просьба повторить, 5xx — сбой получателя.
            c.parse::<u16>()
                .ok()
                .filter(|c| (400..500).contains(c) && *c != 408 && *c != 429)
                .ok_or_else(|| at("final is a list of codes \"400\"..\"499\", not 408 or 429"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Queue {
        to,
        finals,
        dynamic,
        sign: sign.map(str::to_string),
        per_minute: k.count("per_minute", None)?,
        per_day: k.count("per_day", None)?,
        max: k
            .count("queue_max", Some(1000))?
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| *n <= 100_000)
            .ok_or_else(|| at("queue_max is 1..100000"))?,
        max_bytes: k
            .count("queue_mib", Some(16))?
            .unwrap_or(16)
            .saturating_mul(1 << 20),
        keep_s: k.duration("keep", 3 * 86400)?.max(1),
        writers: 1,
    })
}

/// Пределы `refuse`: у канала целиком либо в каждом правиле.
fn check_refuse(c: &Channel, s: &Section) -> Result<(), String> {
    let Kind::Refuse {
        to,
        rules,
        per_minute,
        per_day,
        customers,
        ..
    } = &c.kind
    else {
        return Ok(());
    };
    let at = |why: &str| Err(format!("line {}: channel {}: {why}", s.line, s.name));
    let uses = c.keys.iter().any(|k| k == customers::NAME)
        || match &c.auth {
            Some(Auth { key: Key::Secret(k), .. }) => k == customers::NAME,
            // Токен клиента: пару проверил `parse_channel`.
            Some(Auth { key: Key::Token(_), .. }) => true,
            None => false,
        };
    match customers {
        Some(_) if rules.is_empty() => return at("customers needs [allow.*] rules"),
        Some(_) if !uses => {
            return at("customers needs {customer} or secret = \"customer\" where the key goes");
        }
        _ => {}
    }
    if rules.is_empty() {
        return if matches!(to, To::Any(_)) {
            at("https://*.DOMAIN needs [allow.*] rules")
        } else if *per_day == 0 {
            at("per_day or [allow.*] rules are required")
        } else {
            Ok(())
        };
    }
    if *per_day != 0 || per_minute.is_some() {
        return at("with [allow.*] rules the limits are in the rules");
    }
    if let Some(r) = rules.iter().find(|r| r.is_orphan(rules)) {
        return at(&format!(
            "allow {}: no rule with body = \"websocket\" and this path",
            r.name
        ));
    }
    if c.http2 && rules.iter().any(|r| r.body == BodyKind::WebSocket) {
        return at("a WebSocket needs HTTP/1.1: leave http2 out");
    }
    // Заголовок правила уходит один раз и таким, как в правиле.
    let set = |n: &str| {
        c.auth
            .as_ref()
            .is_some_and(|a| a.header.eq_ignore_ascii_case(n))
            || c.headers.iter().any(|(h, _)| h.eq_ignore_ascii_case(n))
            || c.forward.iter().any(|h| h.eq_ignore_ascii_case(n))
            || c.signature.iter().any(|h| h.eq_ignore_ascii_case(n))
    };
    for rule in rules {
        if let Some((name, _)) = rule.headers.iter().find(|(n, _)| set(n)) {
            return at(&format!(
                "{name} is set by [allow.{}] and by the channel",
                rule.name
            ));
        }
    }
    match to {
        // Путь запроса программы приписывается к этому.
        To::Url(url) if !url.split('?').next().unwrap_or("").ends_with('/') => Ok(()),
        // Правило кладёт секрет в тело, а хост вместе с ключом клиента называет
        // программа.
        To::Any(_)
            if customers.is_some()
                && rules.iter().flat_map(|r| r.keys()).any(|k| k != customers::NAME) =>
        {
            at("a shared secret in values would go to any host of the domain")
        }
        To::Any(_) => Ok(()),
        To::Url(_) => at("with [allow.*] rules to does not end with /"),
        // Правила пишут под известный хост: он должен быть в подписанном файле.
        To::Secret(_) => {
            at("with [allow.*] rules only a part of to is a secret: https://NAME/{SECRET}")
        }
    }
}

fn parse_verify(s: &Section) -> Result<Verify, String> {
    let at = |why: &str| format!("line {}: verify {}: {why}", s.line, s.name);
    const ANY: [&str; 3] = ["secret", "scheme", "max_age"];
    let named = |scheme| Keys::new(s, &ANY).map(|_| scheme);
    let any = Keys { section: s };
    let secret = any.need("secret")?;
    if !is_secret(secret) {
        return Err(at("secret is a name from secrets of the manifest"));
    }
    let (scheme, age) = match any.str("scheme")? {
        Some("telegram-mini-app") => (named(Scheme::TelegramMiniApp)?, 86400),
        Some("telegram-login") => (named(Scheme::TelegramLogin)?, 86400),
        Some(_) => return Err(at("scheme is telegram-mini-app or telegram-login")),
        None => (parse_signed_header(s, &at)?, 300),
    };
    if matches!(&scheme, Scheme::Header { time: None, .. }) && any.str("max_age")?.is_some() {
        return Err(at("max_age needs time_header"));
    }
    Ok(Verify {
        name: s.name.clone(),
        secret: secret.into(),
        scheme,
        max_age: Duration::from_secs(any.duration("max_age", age)?.max(1)),
    })
}

/// `[verify.*]` без `scheme`: подпись в заголовке запроса.
fn parse_signed_header(s: &Section, at: &dyn Fn(&str) -> String) -> Result<Scheme, String> {
    let k = Keys::new(
        s,
        &[
            "secret",
            "max_age",
            "key",
            "hash",
            "text",
            "output",
            "header",
            "time",
            "time_header",
        ],
    )?;
    let text = hmac::parse(k.str("text")?.unwrap_or("{body}"), |_| false)
        .filter(|parts| {
            let known = |p: &Part| matches!(p, Part::Text(_) | Part::Time | Part::Body);
            parts.contains(&Part::Body) && parts.iter().all(known)
        })
        .ok_or_else(|| at("text has {body} and may have {time}"))?;
    let (name, value) = k
        .need("header")?
        .split_once(':')
        .map(|(n, v)| (n.trim(), v.trim()))
        .filter(|(n, v)| is_header_name(n) && !v.chars().any(char::is_control))
        .ok_or_else(|| at("header is NAME: VALUE with {} for the signature"))?;
    let (before, after) = value
        .split_once("{}")
        .filter(|(_, after)| !after.contains("{}"))
        .ok_or_else(|| at("header is NAME: VALUE with {} for the signature"))?;
    let clock = match k.str("time")? {
        None | Some("s") => Clock::Seconds,
        Some("ms") => Clock::Millis,
        Some(_) => return Err(at("time is s or ms")),
    };
    let time = match (k.str("time_header")?, text.contains(&Part::Time)) {
        (None, false) => None,
        (Some(n), true) if is_header_name(n) => Some((n.to_string(), clock)),
        // Неподписанное время подставит кто угодно.
        _ => return Err(at("time_header names the header with {time} of text")),
    };
    Ok(Scheme::Header {
        key: key_form(&k).ok_or_else(|| at("key is text, hex or base64"))?,
        hash: hash(&k).ok_or_else(|| at("hash is sha256 or sha512"))?,
        output: output_form(&k).ok_or_else(|| at("output is hex or base64"))?,
        text,
        name: name.into(),
        before: before.into(),
        after: after.into(),
        time,
    })
}

fn key_form(k: &Keys) -> Option<Form> {
    match k.str("key").ok()? {
        None | Some("text") => Some(Form::Text),
        Some("hex") => Some(Form::Hex),
        Some("base64") => Some(Form::Base64),
        Some(_) => None,
    }
}

fn hash(k: &Keys) -> Option<Hash> {
    match k.str("hash").ok()? {
        None | Some("sha256") => Some(Hash::Sha256),
        Some("sha512") => Some(Hash::Sha512),
        Some(_) => None,
    }
}

fn output_form(k: &Keys) -> Option<Form> {
    match k.str("output").ok()? {
        None | Some("hex") => Some(Form::Hex),
        Some("base64") => Some(Form::Base64),
        Some(_) => None,
    }
}

fn parse_app(s: &Section, channels: &[Channel], verify: &[Verify]) -> Result<App, String> {
    let k = Keys::new(s, &["listen", "channels", "verify"])?;
    let at = |why: &str| format!("line {}: app {}: {why}", s.line, s.name);
    let listen = k
        .int("listen")?
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p != 0)
        .ok_or_else(|| at("listen is a port"))?;
    let mut own = Vec::new();
    for name in k.list("channels")? {
        let i = channels
            .iter()
            .position(|c| c.name == *name)
            .ok_or_else(|| at(&format!("no [channel.{name}]")))?;
        if own.contains(&i) {
            return Err(at(&format!("channel {name} is named twice")));
        }
        if matches!(channels[i].kind, Kind::Lines { .. }) {
            return Err(at(&format!(
                "channel {name} takes the log, programs do not write to it"
            )));
        }
        own.push(i);
    }
    let checks = k
        .list("verify")?
        .iter()
        .map(|name| {
            verify
                .iter()
                .position(|v| v.name == *name)
                .ok_or_else(|| at(&format!("no [verify.{name}]")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if own.is_empty() && checks.is_empty() {
        return Err(at("no channels"));
    }
    Ok(App {
        name: s.name.clone(),
        listen,
        channels: own,
        verify: checks,
        large: Arc::default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Файл из docs/technical/EGRESS.md: пример обязан разбираться.
    fn example() -> &'static str {
        let doc = include_str!("../../../../docs/technical/EGRESS.md");
        let from = doc.find("```toml\n[app.").expect("example") + "```toml\n".len();
        &doc[from..from + doc[from..].find("```").unwrap()]
    }

    #[test]
    fn the_documented_example_is_valid() {
        let p = Policy::parse(example()).unwrap();
        assert!(p.reads_log() && p.has_dynamic() && p.needs_volume());
        let names: Vec<_> = p.channels.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["alerts", "logs", "hooks", "mail", "refund", "pay"]);
        let hooks = p.channels.iter().find(|c| c.name == "hooks").unwrap();
        let Kind::Queue(q) = &hooks.kind else {
            panic!()
        };
        let d = q.dynamic.as_ref().unwrap();
        assert_eq!((d.new_per_day, d.total, d.hold_s), (10, 500, 600));
        assert!(!d.approve);
    }

    #[test]
    fn a_channel_of_a_domain_has_no_key() {
        let parse = |to: &str, more: &str, allow: bool| {
            let rule = "[allow.x]\nchannel = \"c\"\nrequest = \"GET /x\"\n";
            Policy::parse(&format!(
                "[app.a]\nlisten = 1\nchannels = [\"c\"]\n[channel.c]\nto = \"{to}\"\noverflow = \"refuse\"\n{more}\n{}",
                if allow { rule } else { "" }
            ))
        };
        let any = "https://*.cdn.test";
        assert!(parse(any, "follow = [\"*.a.test\", \"b.test\"]", true).is_ok());
        for (to, more, allow, want) in [
            (any, "", false, "needs [allow.*] rules"),
            (any, "secret = \"k\"", true, "name the host"),
            (any, "headers = [\"X-Key: {k}\"]", true, "name the host"),
            (any, "cert = \"k\"", true, "name the host"),
            ("https://*.test", "", true, "to is https://"),
            ("https://*.cdn.test/x", "", true, "to is https://"),
            ("https://a.*.test", "", true, "to is https://"),
            ("http://*.cdn.test", "", true, "to is https://"),
            ("https://a.test", "follow = [\"*\"]", true, "follow: *"),
            ("https://a.test", "follow = [\"*.com\"]", true, "follow: *.com"),
            ("https://a.test", "follow = [\"10.0.0.1\"]", true, "follow: 10"),
            ("https://a.test", "follow = [\"b.test:8443\"]", true, "follow: b"),
        ] {
            let e = parse(to, more, allow).unwrap_err();
            assert!(e.contains(want), "{to} {more}: {e}");
        }
    }

    #[test]
    fn the_documented_private_keys_are_valid() {
        let doc = include_str!("../../../../docs/technical/EGRESS.md").replace("\r\n", "\n");
        let example = |mark: &str| {
            let found = doc.split("```toml\n").skip(1).find(|t| t.contains(mark));
            found.unwrap().split("```").next().unwrap().to_string()
        };
        assert!(Policy::parse(&example("customers = 500")).is_ok());
        assert!(Policy::parse(&example("grant = \"authorization_code\"")).is_ok());
        let push = example("http2 = true");
        assert!(Policy::parse(&push).unwrap().channels[0].http2);
        let e = Policy::parse(&push.replace("body = \"json\"\nfields = [\"aps.*\"]", "body = \"websocket\"").replace("POST ", "GET ")).unwrap_err();
        assert!(e.contains("needs HTTP/1.1"), "{e}");
        let p = Policy::parse(&example("grant = \"jwt\"")).unwrap();
        assert!(matches!(p.tokens[0].grant, Grant::Jwt { life_s: 900, .. }));
        let channel = "[app.a]\nlisten = 1\nchannels = [\"c\"]\n[channel.c]\nto = \"https://a.test\"\nhmac = \"bank\"\noverflow = \"refuse\"\nper_day = 1\n";
        let text = format!("{channel}{}", example("algorithm = \"rsa-sha256\""));
        let p = Policy::parse(&text).unwrap();
        assert!(matches!(p.channels[0].hmac, Some(Hmac { how: How::Key(Algorithm::Rsa), .. })));
        // Закрытый ключ в ответе не ищут: он не уходит.
        assert!(p.channels[0].keys.is_empty() && p.channels[0].has_key());
        let e = Policy::parse(&text.replace("algorithm", "hash = \"sha256\"\nalgorithm"));
        assert!(e.unwrap_err().contains("key and hash are for HMAC"));
        let e = Policy::parse(&text.replace("rsa-sha256", "md5"));
        assert!(e.unwrap_err().contains("algorithm is rsa-sha256"));
    }

    #[test]
    fn the_documented_checks_are_valid() {
        let doc = include_str!("../../../../docs/technical/EGRESS.md").replace("\r\n", "\n");
        let text = doc
            .split("```toml\n")
            .find(|t| t.contains("[verify."))
            .and_then(|t| t.split("```").next())
            .unwrap();
        let p = Policy::parse(text).unwrap();
        assert_eq!((p.verify.len(), p.apps[0].verify.len()), (3, 3));
        assert!(!p.needs_volume());
    }

    /// Правила из руководства docs/EXTERNAL-APIS.md обязаны разбираться.
    #[test]
    fn the_examples_of_the_guide_are_valid() {
        let doc = include_str!("../../../../docs/EXTERNAL-APIS.md").replace("\r\n", "\n");
        let examples: Vec<&str> = doc
            .split("```toml\n")
            .skip(1)
            .map(|t| t.split("```").next().unwrap())
            .filter(|t| t.contains("[channel."))
            .collect();
        assert!(examples.len() >= 3, "{}", examples.len());
        for text in examples {
            let p = Policy::parse(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
            assert!(p.needs_volume());
            assert!(p.channels.iter().all(Channel::has_key), "{text}");
        }
    }

    #[test]
    fn tokens_are_checked() {
        let text = |channel: &str, token: &str| {
            format!(
                "[app.a]\nlisten = 7001\nchannels = [\"c\"]\n[token.t]\n{token}\n[channel.c]\nto = \"https://a.test/x\"\noverflow = \"refuse\"\nper_day = 1\n{channel}\n"
            )
        };
        let client = "url = \"https://t.test/t\"\nsecret = \"k\"\ngrant = \"client_credentials\"\nclient_id = \"i\"";
        let account = "url = \"https://t.test/t\"\nsecret = \"k\"\ngrant = \"service_account\"\nscope = \"s\"";
        let used = "token = \"t\"";
        let refresh = "url = \"https://t.test/t\"\nsecret = \"k\"\ngrant = \"refresh_token\"\nclient_id = \"i\"";
        for good in [client, account, refresh] {
            let p = Policy::parse(&text(used, good)).unwrap();
            assert!(p.channels[0].has_key());
        }
        for (channel, token) in [
            // Токен никому не нужен, не тот, вместе с секретом.
            ("", client.to_string()),
            ("token = \"other\"", client.into()),
            ("token = \"t\"\nsecret = \"k\"", client.into()),
            // Токен не уходит открытым текстом и чужим адресам.
            (used, client.replace("https://t", "http://t")),
            (used, client.replace("/t\"", "/{k}\"")),
            (used, client.replace("\nclient_id = \"i\"", "")),
            (used, client.replace("client_credentials", "password")),
            (used, format!("{client}\nsubject = \"u\"")),
            (used, format!("{client}\nclient_auth = \"jwt\"")),
            (used, format!("{client}\nparams = [\"client_id=x\"]")),
            (used, format!("{client}\nparams = [\"a=1\", \"a=2\"]")),
            (used, format!("{account}\nclient_id = \"i\"")),
            (used, refresh.replace("\nclient_id = \"i\"", "")),
            (used, format!("{refresh}\nclient_auth = \"basic\"")),
            (used, format!("{refresh}\nclient_secret = \"a b\"")),
            (used, format!("{refresh}\nparams = [\"refresh_token=x\"]")),
        ] {
            let text = text(channel, &token);
            assert!(Policy::parse(&text).is_err(), "{text}");
        }
        let plain = text(used, client).replace("https://a", "http://a");
        assert!(Policy::parse(&plain).is_err());
        let merge = plain.replace("\"refuse\"\nper_day = 1", "\"merge\"");
        assert!(
            Policy::parse(&merge)
                .unwrap_err()
                .contains("only over https")
        );
    }

    #[test]
    fn websocket_rules_are_checked() {
        let good = "[app.a]\nlisten = 7001\nchannels = [\"c\"]\n[channel.c]\nto = \"https://a.test\"\noverflow = \"refuse\"\n[allow.open]\nchannel = \"c\"\nrequest = \"GET /\"\nbody = \"websocket\"\nfields = [\"?v\"]\n[allow.hello]\nchannel = \"c\"\nrequest = \"SEND /\"\nbody = \"json\"\nfields = [\"op\", \"token\"]\nvalues = [\"op=2\", \"token={bot}\"]\nper_minute = 5\n";
        let p = Policy::parse(good).unwrap();
        assert_eq!(p.channels[0].keys, ["bot"]);
        for (from, to) in [
            ("GET /", "POST /"),
            ("GET /", "GET /x"),
            ("SEND /", "SEND /x"),
            ("[\"?v\"]", "[\"v\"]"),
            ("\"json\"", "\"form\""),
            ("\"json\"", "\"json\"\ntype = \"a/b\""),
            ("\"json\"", "\"json\"\nheaders = [\"A: b\"]"),
            ("per_minute = 5\n", ""),
            ("\"token={bot}\"", "\"token={bot} x\""),
            (
                "\"https://a.test\"",
                "\"https://a.test\"\nforward = [\"Upgrade\"]",
            ),
        ] {
            assert!(good.contains(from), "{from}");
            assert!(Policy::parse(&good.replacen(from, to, 1)).is_err(), "{to}");
        }
    }

    #[test]
    fn a_client_certificate_needs_tls() {
        let good = "[app.a]\nlisten = 7001\nchannels = [\"c\"]\n[channel.c]\nto = \"https://a.test/x\"\ncert = \"bank\"\nsecret = \"k\"\noverflow = \"refuse\"\nper_day = 1\n";
        let p = Policy::parse(good).unwrap();
        assert_eq!(p.channels[0].cert.as_deref(), Some("bank"));
        for (from, to) in [
            ("https://", "http://"),
            ("\"bank\"", "\"/etc/bank\""),
            ("\"refuse\"\nper_day = 1", "\"merge\""),
        ] {
            assert!(Policy::parse(&good.replace(from, to)).is_err(), "{to}");
        }
    }

    #[test]
    fn hmac_signatures_are_checked() {
        let good = "[app.a]\nlisten = 7001\nchannels = [\"c\"]\n[hmac.main]\nsecret = \"k\"\ntext = \"{time}{path}{id}\"\nheader = \"X-Sign: {}\"\nheaders = [\"X-Time: {time}\"]\n[channel.c]\nto = \"https://a.test/x\"\nhmac = \"main\"\noverflow = \"refuse\"\nper_day = 1\n";
        let p = Policy::parse(good).unwrap();
        assert_eq!(p.channels[0].keys, ["k", "id"]);
        // Ключ доступа рядом с подписью — обычное дело.
        let key = "hmac = \"main\"\nsecret = \"api\"\nheader = \"X-Api-Key: {}\"";
        assert!(Policy::parse(&good.replace("hmac = \"main\"", key)).is_ok());
        for (from, to) in [
            ("hmac = \"main\"\n", ""),
            ("hmac = \"main\"", "hmac = \"other\""),
            ("hmac = \"main\"", "hmac = \"main\"\nforward = [\"x-time\"]"),
            (
                "hmac = \"main\"",
                "hmac = \"main\"\nheaders = [\"x-sign: 1\"]",
            ),
            (
                "hmac = \"main\"",
                "hmac = \"main\"\nsecret = \"api\"\nheader = \"X-Sign: {}\"",
            ),
            ("https://", "http://"),
            ("\"refuse\"\nper_day = 1", "\"merge\""),
            ("{time}{path}{id}", "{time}"),
            ("{time}{path}{id}", "{path}{no such}"),
            ("X-Sign: {}", "X-Sign"),
            ("X-Sign: {}", "Host: {}"),
            ("X-Sign: {}", "X-Time: {}"),
            ("X-Sign: {}\"", "X-Sign: {}\"\nquery = \"sign\""),
            ("X-Time: {time}", "X-Time: {body}"),
            ("secret = \"k\"", "secret = \"k\"\nhash = \"md5\""),
        ] {
            let text = good.replace(from, to);
            assert!(Policy::parse(&text).is_err(), "{text}");
        }
    }

    #[test]
    fn aws_signatures_are_checked() {
        let good = "[app.a]\nlisten = 7001\nchannels = [\"c\"]\n[aws.main]\nkey_id = \"AKIA1\"\nsecret = \"k\"\nregion = \"eu-central-1\"\nservice = \"s3\"\n[channel.c]\nto = \"https://a.test/x\"\naws = \"main\"\noverflow = \"refuse\"\nper_day = 1\n";
        let p = Policy::parse(good).unwrap();
        assert!(p.channels[0].has_key());
        assert_eq!(p.channels[0].keys, ["k"]);
        let role = good.replace("key_id = \"AKIA1\"\nsecret = \"k\"", "role = \"ec2\"");
        let p = Policy::parse(&role).unwrap();
        assert!(p.channels[0].has_key() && p.channels[0].keys.is_empty());
        assert_eq!(p.roles, ["main"]);
        for (from, to) in [
            ("\"ec2\"", "\"ecs\""),
            ("\"ec2\"", "\"ec2\"\nkey_id = \"AKIA1\""),
            ("https://", "http://"),
            (
                "aws = \"main\"",
                "aws = \"main\"\nforward = [\"X-Amz-Security-Token\"]",
            ),
        ] {
            assert!(Policy::parse(&role.replace(from, to)).is_err(), "{to}");
        }
        for (from, to) in [
            ("aws = \"main\"\n", ""),
            ("aws = \"main\"", "aws = \"other\""),
            ("aws = \"main\"", "aws = \"main\"\nsecret = \"k\""),
            (
                "aws = \"main\"",
                "aws = \"main\"\nforward = [\"Authorization\"]",
            ),
            (
                "aws = \"main\"",
                "aws = \"main\"\nheaders = [\"X-Amz-Date: 1\"]",
            ),
            ("https://", "http://"),
            ("\"refuse\"\nper_day = 1", "\"merge\""),
            ("eu-central-1", "EU central"),
            ("AKIA1", "a/b"),
            ("service = \"s3\"\n", ""),
        ] {
            let text = good.replace(from, to);
            assert!(Policy::parse(&text).is_err(), "{text}");
        }
    }

    #[test]
    fn mistakes_are_errors() {
        let ok = "[app.shop]\nlisten = 7001\nchannels = [\"c\"]\n[channel.c]\n";
        let check = |body: &str| Policy::parse(&format!("{ok}{body}"));
        let merge = "to = \"secret:u\"\noverflow = \"merge\"\n";
        let queue = "to = \"https://a.test/x\"\noverflow = \"queue\"\n";
        let refuse = "to = \"https://a.test/x\"\noverflow = \"refuse\"\nper_day = 1\n";
        let hooks = "to = \"dynamic\"\noverflow = \"queue\"\nsign = \"k\"\nnew_per_day = 1\ntotal = 1\nper_target_day = 1\n";
        for good in [merge, queue, refuse, hooks] {
            check(good).unwrap();
        }
        for (base, extra) in [
            (merge, "per_day = 1"),
            (merge, "per_hour = 0"),
            (merge, "per_hour = 1001"),
            (merge, "repeat = \"1w\""),
            (merge, "repeat = \"\""),
            (merge, "from = \"stdin\""),
            (merge, "from = \"log\""),
            (merge, "header = \"X: {}\""),
            (merge, "forward = [\"X-A\"]"),
            (queue, "from = \"kernel\""),
            (queue, "new_per_day = 1"),
            (queue, "queue_max = 0"),
            (queue, "forward = [\"Webhook-Id\"]"),
            (refuse, "secret = \"a/b\""),
            (refuse, "secret = \"k\"\nheader = \"Authorization\""),
            (hooks, "secret = \"k\""),
            (hooks, "approve = 1"),
            (hooks, "headers = [\"X-Key: {k}\"]"),
            (queue, "wait = \"60s\""),
            (queue, "final = [\"429\"]"),
            (queue, "final = [\"408\"]"),
            (queue, "final = [\"500\"]"),
            (queue, "final = [\"4xx\"]"),
            (refuse, "final = [\"403\"]"),
            (refuse, "wait = \"0s\""),
            (refuse, "wait = \"3m\""),
            (refuse, "headers = [\"X-Key\"]"),
            (refuse, "headers = [\"X-Key:\"]"),
            (refuse, "headers = [\"X-Key: {}\"]"),
            (refuse, "headers = [\"X-Key: {k\"]"),
            (refuse, "headers = [\"X-Key: k}\"]"),
            (refuse, "headers = [\"Host: a\"]"),
            (refuse, "headers = [\"Accept-Encoding: gzip\"]"),
            (refuse, "forward = [\"Accept-Encoding\"]"),
            (refuse, "stream = 1"),
            (queue, "stream = true"),
            (queue, "body_mib = 1"),
            (refuse, "body_mib = 0"),
            (refuse, "body_mib = 65"),
            (refuse, "headers = [\"X-A: 1\", \"x-a: 2\"]"),
            (refuse, "headers = [\"X-A: 1\"]\nforward = [\"X-A\"]"),
            (refuse, "headers = [\"Authorization: 1\"]\nsecret = \"k\""),
        ] {
            let text = format!("{base}{extra}\n");
            assert!(check(&text).is_err(), "{text}");
        }
        for body in [
            "to = \"https://a.test\"\n",
            "overflow = \"merge\"\n",
            "to = \"https://a.test/x\"\noverflow = \"refuse\"\n",
            "to = \"http://a.test/x\"\noverflow = \"refuse\"\nper_day = 1\n",
            "to = \"http://a.test/x\"\noverflow = \"merge\"\nsecret = \"k\"\n",
            "to = \"https://u@a.test/x\"\noverflow = \"queue\"\n",
            "to = \"https://\"\noverflow = \"queue\"\n",
            // Ключ — не в хосте, не открытым текстом, с именем и парой скобок.
            "to = \"https://{k}.a.test/x\"\noverflow = \"queue\"\n",
            "to = \"https://a.test/{}\"\noverflow = \"queue\"\n",
            "to = \"https://a.test/{k\"\noverflow = \"queue\"\n",
            "to = \"https://a.test/k}\"\noverflow = \"queue\"\n",
            "to = \"http://a.test/{k}\"\noverflow = \"merge\"\n",
            "to = \"http://a.test/\"\noverflow = \"merge\"\nheaders = [\"X-Key: {k}\"]\n",
            "to = \"tcp://a.test:1\"\noverflow = \"merge\"\n",
            "to = \"dynamic\"\noverflow = \"queue\"\nnew_per_day = 1\ntotal = 1\nper_target_day = 1\n",
            "to = \"dynamic\"\noverflow = \"merge\"\n",
        ] {
            assert!(check(body).is_err(), "{body}");
        }
        // Канал без писателя и канал лога у программы.
        assert!(Policy::parse("[channel.c]\nto = \"secret:u\"\noverflow = \"merge\"\n").is_err());
        assert!(Policy::parse("").is_err());
    }
}
