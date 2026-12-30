//! Токены OAuth 2.0 (`[token.ИМЯ]` в правилах): шлюз сам меняет постоянный
//! ключ на короткий токен, хранит его в памяти и обновляет до истечения.
//! Адрес выдачи — только из подписанных правил: `token_uri` из файла ключа не
//! читается, подменённый секрет никуда ключ не уведёт.

use super::aws::{Creds, encoded};
use super::policy::{Channel, Grant, Key, Token};
use super::signer::{self, Algorithm};
use super::{Core, json, rules, unix};
use crate::https::{Limits, Res, find};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use std::fmt::Write as _;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};
use wsos_manifest::keys::{base64_decode, base64_encode};
use wsos_manifest::tls::days_from_civil;

/// Сервер токенов отвечает быстро: программа ждёт вместе с запросом.
const LIMITS: Limits = Limits {
    deadline: Duration::from_secs(20),
    silence: Duration::from_secs(10),
    public_only: false,
    dials: None,
};
/// Пауза после неудач подряд: 1, 2, 4… секунды, не больше этой.
const PAUSE_MAX: u64 = 60;
/// Срок, если сервер его не назвал.
const LIFE: u64 = 300;
/// Токен моложе не отзывается по 401: иначе поставщик, который отказывает
/// всегда, превращал бы каждый запрос программы в запрос токена.
const YOUNG: Duration = Duration::from_secs(60);

/// Откуда берётся то, что лежит в памяти.
enum Source<'a> {
    Token(&'a Token),
    /// Роль машины EC2 для `[aws.ИМЯ]`.
    Role(&'a str),
}

impl Source<'_> {
    fn name(&self) -> String {
        match self {
            Source::Token(t) => format!("token {}", t.name),
            Source::Role(name) => format!("aws {name}"),
        }
    }
}

/// Токен в работе.
struct Held {
    /// У роли — ключ, секрет и токен сеанса через перевод строки.
    text: String,
    /// Из какого секрета получен: новый секрет действует сразу.
    made_of: String,
    since: Instant,
    /// Пора обновить.
    stale: Instant,
    /// Больше не годится.
    until: Instant,
    /// Простаивающий токен не обновляется.
    used: bool,
}

/// Неудачи подряд.
#[derive(Default)]
struct Pause {
    failures: u32,
    made_of: String,
    not_before: Option<Instant>,
    why: String,
}

#[derive(Default)]
struct Slot {
    held: Mutex<Option<Held>>,
    /// Закрыт на время запроса: за токеном ходит один поток.
    fetch: Mutex<Pause>,
    /// Новый refresh token, который не записался на том, и из чего он.
    unsaved: Mutex<Option<(String, String)>>,
}

pub struct Tokens(Vec<Slot>);

impl Tokens {
    pub fn new(count: usize) -> Tokens {
        Tokens((0..count).map(|_| Slot::default()).collect())
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Slot {
    fn valid(&self, secret: &str) -> Option<String> {
        let mut held = lock(&self.held);
        let t = held
            .as_mut()
            .filter(|t| t.made_of == secret && Instant::now() < t.until)?;
        t.used = true;
        Some(t.text.clone())
    }
}

impl Core {
    /// Сначала токены, за ними роли.
    fn source(&self, i: usize) -> Source<'_> {
        match self.policy.tokens.get(i) {
            Some(t) => Source::Token(t),
            None => Source::Role(&self.policy.roles[i - self.policy.tokens.len()]),
        }
    }

    /// Из чего получают: у роли машины секрета нет.
    fn made_of(&self, source: &Source) -> Res<String> {
        match source {
            Source::Token(t) => match &t.grant {
                Grant::Refresh { client, .. } => {
                    let client = match client {
                        Some(name) => self.secret(name)?,
                        None => String::new(),
                    };
                    Ok(format!("{}\n{client}", self.secret(&t.secret)?))
                }
                _ => self.raw_secret(&t.secret),
            },
            Source::Role(_) => Ok(String::new()),
        }
    }

    /// Временный ключ роли машины.
    pub fn role(&self, i: usize) -> Res<Creds> {
        let text = self.token(i)?;
        let mut parts = text.split('\n').map(str::to_string);
        match (parts.next(), parts.next(), parts.next()) {
            (Some(id), Some(secret), session @ Some(_)) => Ok(Creds {
                id,
                secret,
                session,
            }),
            _ => Err("bad key of the role".into()),
        }
    }

    /// Токен `i`: из памяти либо новый.
    pub fn token(&self, i: usize) -> Res<String> {
        let (rule, slot) = (&self.source(i), &self.tokens.0[i]);
        let secret = self.made_of(rule)?;
        if let Some(text) = slot.valid(&secret) {
            return Ok(text);
        }
        let mut pause = lock(&slot.fetch);
        // Пока ждали, токен мог получить другой поток.
        if let Some(text) = slot.valid(&secret) {
            return Ok(text);
        }
        self.obtain(rule, slot, &secret, &mut pause)
    }

    /// Обновляет токены, которыми пользуются, до истечения: запросы программ
    /// этого не ждут.
    pub fn refresh_tokens(&self) {
        for (i, slot) in self.tokens.0.iter().enumerate() {
            let rule = &self.source(i);
            let due = || {
                lock(&slot.held)
                    .as_ref()
                    .is_some_and(|t| t.used && Instant::now() >= t.stale)
            };
            if due()
                && let Ok(secret) = self.made_of(rule)
            {
                let mut pause = lock(&slot.fetch);
                // Пока ждали, токен мог обновить запрос программы.
                if due() {
                    let _ = self.obtain(rule, slot, &secret, &mut pause);
                }
            }
        }
    }

    /// Поставщик ответил 401: токен отозван раньше срока, следующий запрос
    /// возьмёт новый.
    pub fn unauthorized(&self, c: &Channel) {
        if let Some(Key::Token(i)) = c.auth.as_ref().map(|a| &a.key) {
            let mut held = lock(&self.tokens.0[*i].held);
            if held.as_ref().is_some_and(|t| t.since.elapsed() >= YOUNG) {
                *held = None;
            }
        }
    }

    fn obtain(&self, rule: &Source, slot: &Slot, secret: &str, pause: &mut Pause) -> Res<String> {
        if pause.made_of == secret && pause.not_before.is_some_and(|t| Instant::now() < t) {
            return Err(pause.why.clone());
        }
        let asked = Instant::now();
        let got = match rule {
            Source::Token(t) => self.ask(t, slot, secret),
            Source::Role(_) => self.ask_role(),
        };
        let name = rule.name();
        match got {
            Ok((text, life)) => {
                if pause.failures > 0 {
                    say!("{name}: received again");
                }
                *pause = Pause::default();
                *lock(&slot.held) = Some(Held {
                    text: text.clone(),
                    made_of: secret.into(),
                    since: asked,
                    stale: asked + Duration::from_secs(life - (life / 4).min(300)),
                    until: asked + Duration::from_secs(life - (life / 8).min(30)),
                    used: false,
                });
                Ok(text)
            }
            Err(Failed { why, refused }) => {
                let why = format!("{name}: {why}");
                // О следующих неудачах подряд молчим.
                if pause.failures == 0 || pause.made_of != secret {
                    say!("ERROR: {why}");
                }
                // Ключ отозван или правило неверно: само не пройдёт.
                if refused {
                    self.warn_hourly(&name, || why.clone());
                }
                pause.failures += 1;
                let seconds = (1 << (pause.failures - 1).min(6)).min(PAUSE_MAX);
                pause.not_before = Some(Instant::now() + Duration::from_secs(seconds));
                pause.made_of = secret.into();
                pause.why = why.clone();
                Err(why)
            }
        }
    }

    fn refresh_path(&self, rule: &Token) -> String {
        format!("{}/token-{}", self.state, encoded(&rule.name))
    }

    /// Действующий refresh token: последний, который выдал сервер, либо
    /// исходный из секрета. Запись от прежнего секрета не расшифруется.
    ///
    /// Запись есть, но не читается — ошибка: с исходным токеном сервер счёл бы
    /// его украденным и отозвал все.
    fn refresh_token(&self, rule: &Token, slot: &Slot, secret: &str) -> Result<String, String> {
        let first = secret.split('\n').next().unwrap_or("");
        if let Some((made_of, token)) = &*lock(&slot.unsaved)
            && made_of == secret
        {
            return Ok(token.clone());
        }
        let kept = match std::fs::read(self.refresh_path(rule)) {
            Ok(sealed) => open(first, &rule.name, sealed),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("the saved refresh token cannot be read: {e}")),
        };
        Ok(kept.unwrap_or_else(|| first.to_string()))
    }

    /// Сервер сменил refresh token: прежний скоро или уже не годится.
    fn keep_refresh(&self, rule: &Token, slot: &Slot, secret: &str, token: &str) {
        let first = secret.split('\n').next().unwrap_or("");
        let saved = seal(first, &rule.name, token).and_then(|sealed| {
            super::quota::save(&self.refresh_path(rule), &sealed).map_err(|e| e.to_string())
        });
        *lock(&slot.unsaved) = match saved {
            Ok(()) => None,
            Err(e) => {
                let name = format!("token {}", rule.name);
                say!("ERROR: {name}: the new refresh token is not saved: {e}");
                self.warn_hourly(&format!("{name}/save"), || {
                    format!("{name}: the new refresh token is not saved, a restart will lose access: {e}")
                });
                Some((secret.into(), token.into()))
            }
        };
    }

    /// Токен и срок его жизни в секундах.
    fn ask(&self, rule: &Token, slot: &Slot, secret: &str) -> Result<(String, u64), Failed> {
        if let Grant::Jwt { life_s, .. } = rule.grant {
            return Ok((jwt(rule, secret, unix())?, life_s - EARLY));
        }
        let refresh = match rule.grant {
            Grant::Refresh { .. } => self.refresh_token(rule, slot, secret)?,
            _ => String::new(),
        };
        let (headers, body) = request(rule, secret, &refresh, unix())?;
        let headers: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
        let kind = "application/x-www-form-urlencoded";
        let body = Some((kind, body.as_bytes()));
        let r = self
            .http
            .request_within("POST", &rule.url, &headers, body, LIMITS)
            .map_err(String::from)?;
        let fields = rules::json(&r.body).unwrap_or_default();
        let field = |name: &str| fields.iter().find(|(n, _)| n == name).map(|(_, v)| v);
        let is_token = |t: &&String| {
            (1..=16 << 10).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_graphic())
        };
        if r.status != 200 {
            let sent = match rule.grant {
                Grant::Refresh { .. } => secret.split('\n').chain([refresh.as_str()]).collect(),
                _ => vec![secret.trim()],
            };
            let mut why = format!("HTTP {}", r.status);
            for text in ["error", "error_description"].into_iter().filter_map(field) {
                let text: String = text.chars().filter(|c| !c.is_control()).collect();
                // До обрезки: от ключа на её месте осталось бы начало.
                if !sent.iter().any(|s| echoes(&text, s)) {
                    let _ = write!(why, ": {text:.200}");
                }
            }
            let refused = (400..500).contains(&r.status) && r.status != 408 && r.status != 429;
            return Err(Failed { why, refused });
        }
        // До проверки остального: прежний мог уже отмениться.
        if !refresh.is_empty()
            && let Some(new) = field("refresh_token").filter(is_token)
            && *new != refresh
        {
            self.keep_refresh(rule, slot, secret, new);
        }
        let text = field("access_token")
            .filter(is_token)
            .ok_or_else(|| "no access_token in the answer".to_string())?;
        let life = field("expires_in")
            .and_then(|v| v.parse().ok())
            .unwrap_or(LIFE)
            .clamp(10, 86400);
        Ok((text.clone(), life))
    }

    /// Ключ роли у сервиса метаданных EC2 (IMDSv2): токен сеанса, имя роли,
    /// сам ключ.
    fn ask_role(&self) -> Result<(String, u64), Failed> {
        let ask = |method: &str, path: &str, header: (&str, &str)| -> Result<String, Failed> {
            let url = format!("{}/latest/{path}", self.metadata);
            let r = self
                .http
                .request_within(method, &url, &[header], None, LIMITS)
                .map_err(String::from)?;
            if r.status != 200 {
                return Err(Failed {
                    why: format!("metadata service: {path}: HTTP {}", r.status),
                    // Роли у машины нет.
                    refused: r.status == 404,
                });
            }
            String::from_utf8(r.body).map_err(|_| "metadata service: not UTF-8".to_string().into())
        };
        let session = ask(
            "PUT",
            "api/token",
            ("X-aws-ec2-metadata-token-ttl-seconds", "60"),
        )?;
        let session = ("X-aws-ec2-metadata-token", session.trim());
        const PATH: &str = "meta-data/iam/security-credentials/";
        let role = ask("GET", PATH, session)?;
        let role = role.lines().next().unwrap_or("").trim();
        if role.is_empty()
            || !role
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-".contains(&b))
        {
            return Err("metadata service: no role".to_string().into());
        }
        let key = ask("GET", &format!("{PATH}{role}"), session)?;
        let fields = rules::json(key.as_bytes()).unwrap_or_default();
        let field = |name: &str| {
            fields
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
                .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_graphic()))
                .ok_or_else(|| format!("metadata service: no {name} in the key of {role}"))
        };
        let life = moment(field("Expiration")?)
            .and_then(|at| at.checked_sub(unix()))
            .filter(|left| *left > 0)
            .ok_or_else(|| {
                "metadata service: the key has expired; is the clock right?".to_string()
            })?;
        let parts = [
            field("AccessKeyId")?,
            field("SecretAccessKey")?,
            field("Token")?,
        ];
        Ok((parts.join("\n"), life.clamp(10, 86400)))
    }

    /// Строки для команды `out`.
    pub fn token_status(&self, out: &mut String) {
        for (i, slot) in self.tokens.0.iter().enumerate() {
            // Токены клиентов считает `customers_status`.
            if let Source::Token(t) = self.source(i)
                && matches!(t.grant, Grant::Code { .. })
            {
                continue;
            }
            let name = self.source(i).name();
            let now = Instant::now();
            let left = lock(&slot.held)
                .as_ref()
                .map(|t| t.until.saturating_duration_since(now).as_secs() / 60);
            // Занято — токен как раз запрашивают.
            let why = slot.fetch.try_lock().map(|p| p.why.clone());
            let _ = match (why, left) {
                (Ok(why), _) if !why.is_empty() => writeln!(out, "{why}"),
                (_, Some(left)) => writeln!(out, "{name}: {left} min left"),
                (_, None) => writeln!(out, "{name}: not requested yet"),
            };
        }
    }
}

/// Секунды Unix из `2026-12-22T09:08:57Z`.
fn moment(text: &str) -> Option<u64> {
    let (date, time) = text.strip_suffix('Z')?.split_once('T')?;
    let numbers = |t: &str, by: char| -> Option<[u32; 3]> {
        let all: Vec<u32> = t.split(by).map(|n| n.parse().ok()).collect::<Option<_>>()?;
        all.try_into().ok()
    };
    let [year, month, day] = numbers(date, '-')?;
    let [hour, minute, second] = numbers(time.split('.').next()?, ':')?;
    if year > 9999
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let days = u64::try_from(days_from_civil(year.into(), month.into(), day.into())).ok()?;
    Some(days * 86400 + u64::from(hour * 3600 + minute * 60 + second))
}

/// Почему токена нет; `refused` — сервер отказал, а не сломался.
struct Failed {
    why: String,
    refused: bool,
}

impl From<String> for Failed {
    fn from(why: String) -> Failed {
        Failed {
            why,
            refused: false,
        }
    }
}

type Request = (Vec<(&'static str, String)>, String);

/// Ключ записи на томе — из исходного refresh token: он лежит только в
/// секретах, без него копия тома бесполезна.
fn sealing(first: &str, name: &str) -> Res<LessSafeKey> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, first.as_bytes());
    let key = hmac::sign(&key, format!("wsos-out refresh token {name}").as_bytes());
    let key = UnboundKey::new(&CHACHA20_POLY1305, key.as_ref()).map_err(|_| "bad key")?;
    Ok(LessSafeKey::new(key))
}

pub fn seal(first: &str, name: &str, token: &str) -> Res<Vec<u8>> {
    let mut nonce = [0; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| "no random numbers")?;
    let mut data = token.as_bytes().to_vec();
    sealing(first, name)?
        .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut data)
        .map_err(|_| "cannot encrypt")?;
    Ok([&nonce[..], &data].concat())
}

pub fn open(first: &str, name: &str, mut sealed: Vec<u8>) -> Option<String> {
    let (nonce, data) = sealed.split_first_chunk_mut::<NONCE_LEN>()?;
    let text = sealing(first, name)
        .ok()?
        .open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::empty(), data)
        .ok()?;
    String::from_utf8(text.to_vec()).ok()
}

/// Есть ли в ответе сервера `text` присланное ему `sent` — как есть или
/// процентами, целиком или местами.
fn echoes(text: &str, sent: &str) -> bool {
    let within = |text: &[u8]| !sent.is_empty() && find(text, sent.as_bytes()).is_some();
    within(text.as_bytes()) || within(&unescaped(text))
}

/// `%XX` — байтами, остальное без изменений.
fn unescaped(text: &str) -> Vec<u8> {
    let digit = |b: Option<&u8>| char::from(*b?).to_digit(16);
    let (mut out, mut rest) = (Vec::new(), text.as_bytes());
    while let Some((&b, tail)) = rest.split_first() {
        let (byte, next) = match (b, digit(tail.first()), digit(tail.get(1))) {
            (b'%', Some(high), Some(low)) => ((high << 4 | low) as u8, &tail[2..]),
            _ => (b, tail),
        };
        out.push(byte);
        rest = next;
    }
    out
}

/// Имя и секрет приложения: в заголовке (`basic`) либо в теле.
fn client(
    id: &str,
    secret: &str,
    basic: bool,
    headers: &mut Vec<(&'static str, String)>,
    form: &mut Vec<(&str, String)>,
) {
    if basic {
        let pair = format!("{}:{}", encoded(id), encoded(secret));
        let pair = base64_encode(pair.as_bytes(), true);
        headers.push(("Authorization", format!("Basic {pair}")));
        return;
    }
    form.push(("client_id", id.into()));
    if !secret.is_empty() {
        form.push(("client_secret", secret.into()));
    }
}

/// Заголовки и тело запроса токена. `refresh` — действующий refresh token.
fn request(rule: &Token, secret: &str, refresh: &str, now: u64) -> Res<Request> {
    let mut headers = vec![("Accept", "application/json".to_string())];
    let mut form: Vec<(&str, String)> = Vec::new();
    match &rule.grant {
        Grant::Client { id, basic } => {
            let secret = secret.trim();
            if secret.is_empty() || secret.chars().any(char::is_control) {
                return Err(format!("secret {}: one line expected", rule.secret));
            }
            form.push(("grant_type", "client_credentials".into()));
            client(id, secret, *basic, &mut headers, &mut form);
            if let Some(scope) = &rule.scope {
                form.push(("scope", scope.clone()));
            }
        }
        Grant::Refresh { id, basic, .. } => {
            let secret = secret.split_once('\n').map_or("", |(_, client)| client);
            form.push(("grant_type", "refresh_token".into()));
            form.push(("refresh_token", refresh.into()));
            client(id, secret, *basic, &mut headers, &mut form);
            if let Some(scope) = &rule.scope {
                form.push(("scope", scope.clone()));
            }
        }
        Grant::Jwt { .. } | Grant::Code { .. } => {
            return Err("this token is not requested this way".into());
        }
        Grant::Account { subject } => {
            let grant = "urn:ietf:params:oauth:grant-type:jwt-bearer";
            form.push(("grant_type", grant.into()));
            form.push((
                "assertion",
                assertion(rule, subject.as_deref(), secret, now)?,
            ));
        }
    }
    form.extend(rule.params.iter().map(|(n, v)| (n.as_str(), v.clone())));
    let form: Vec<String> = form
        .iter()
        .map(|(n, v)| format!("{}={}", encoded(n), encoded(v)))
        .collect();
    Ok((headers, form.join("&")))
}

/// Что выдал сервер токенов клиенту приложения.
pub struct Issued {
    pub access: String,
    pub refresh: Option<String>,
    /// Кто вошёл (OpenID Connect): это сведения, а не ключ.
    pub id_token: Option<String>,
    pub life: u64,
}

pub enum Refusal {
    /// Код или refresh token не годится: [`GRANT_IS_BAD`].
    Refused(String),
    /// Отказ по другой причине: неверный секрет приложения, запрос, ответ без
    /// объяснения. О самом ключе клиента он ничего не говорит.
    Rejected(String),
    Failed(String),
}

/// Ошибки, которые значат, что не годится сам код или refresh token:
/// RFC 6749, 5.2; остальные — GitHub и Slack.
const GRANT_IS_BAD: [&str; 7] = [
    "invalid_grant",
    "bad_refresh_token",
    "bad_verification_code",
    "invalid_code",
    "invalid_refresh_token",
    "token_expired",
    "token_revoked",
];

impl Core {
    /// Запрос токена для клиента приложения (`authorization_code`,
    /// `refresh_token`): поля — свои у каждого, имя и ключ приложения — из правил.
    pub fn issue(&self, rule: &Token, fields: &[(&str, &str)]) -> Result<Issued, Refusal> {
        let Grant::Code { id, basic } = &rule.grant else {
            return Err(Refusal::Failed("not a token of customers".into()));
        };
        let secret = self.secret(&rule.secret).map_err(Refusal::Failed)?;
        let mut headers = vec![("Accept", "application/json".to_string())];
        let mut form: Vec<(&str, String)> = Vec::new();
        client(id, &secret, *basic, &mut headers, &mut form);
        form.extend(fields.iter().map(|(n, v)| (*n, v.to_string())));
        form.extend(rule.params.iter().map(|(n, v)| (n.as_str(), v.clone())));
        let form: Vec<String> = form
            .iter()
            .map(|(n, v)| format!("{}={}", encoded(n), encoded(v)))
            .collect();
        let form = form.join("&");
        let headers: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
        let body = Some(("application/x-www-form-urlencoded", form.as_bytes()));
        let r = self
            .http
            .request_within("POST", &rule.url, &headers, body, LIMITS)
            .map_err(|e| Refusal::Failed(e.into()))?;
        let answer = rules::json(&r.body).unwrap_or_default();
        let field = |name: &str| {
            answer
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.clone())
                .filter(|t| {
                    (1..=16 << 10).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_graphic())
                })
        };
        // Ошибку GitHub отдаёт с кодом 200.
        // Сервер мог вернуть присланное: ни код, ни токен, ни секрет приложения в
        // ответ программе не попадут. Остальные поля не тайна, и слово из них
        // бывает частью ошибки (`invalid_refresh_token`).
        let hidden = |(name, _): &&(&str, &str)| matches!(*name, "code" | "code_verifier" | "refresh_token");
        let error = field("error").filter(|e| {
            e.len() <= 64
                && !echoes(e, secret.trim())
                && !fields.iter().filter(hidden).any(|(_, v)| echoes(e, v))
        });
        if (400..500).contains(&r.status) && r.status != 408 && r.status != 429
            || r.status == 200 && error.is_some()
        {
            return Err(match error {
                Some(e) if GRANT_IS_BAD.contains(&e.as_str()) => Refusal::Refused(e),
                e => Refusal::Rejected(e.unwrap_or(format!("HTTP {}", r.status))),
            });
        }
        if r.status != 200 {
            return Err(Refusal::Failed(format!("HTTP {}", r.status)));
        }
        Ok(Issued {
            access: field("access_token")
                .ok_or_else(|| Refusal::Failed("no access_token in the answer".into()))?,
            refresh: field("refresh_token"),
            id_token: field("id_token"),
            // Без срока и без refresh token доступ постоянный.
            life: match field("expires_in").and_then(|v| v.parse::<u64>().ok()) {
                Some(n) => n.clamp(10, 366 * 86400),
                None => 366 * 86400,
            },
        })
    }
}

/// Время выдачи в JWT — раньше на столько: часы получателя могут отставать.
const EARLY: u64 = 30;

/// Токен, который шлюз подписывает сам (RFC 7519).
fn jwt(rule: &Token, pem: &str, now: u64) -> Res<String> {
    let Grant::Jwt {
        algorithm,
        key_id,
        issuer,
        subject,
        audience,
        life_s,
    } = &rule.grant
    else {
        return Err("not a JWT".into());
    };
    let name = match algorithm {
        Algorithm::Rsa => "RS256",
        Algorithm::RsaPss => "PS256",
        Algorithm::Ecdsa | Algorithm::EcdsaRaw => "ES256",
        Algorithm::Ed25519 => "EdDSA",
    };
    let mut head = format!("{{\"alg\":\"{name}\",\"typ\":\"JWT\"");
    if let Some(id) = key_id {
        let _ = write!(head, ",\"kid\":{}", json(id));
    }
    head.push('}');
    let from = now.saturating_sub(EARLY);
    let mut claims = format!("{{\"iat\":{from},\"exp\":{}", from + life_s);
    let own = [
        ("iss", issuer),
        ("sub", subject),
        ("aud", audience),
        ("scope", &rule.scope),
    ];
    let own = own.iter().filter_map(|(n, v)| Some((*n, v.as_ref()?)));
    for (n, v) in own.chain(rule.params.iter().map(|(n, v)| (n.as_str(), v))) {
        let _ = write!(claims, ",{}:{}", json(n), json(v));
    }
    claims.push('}');
    let mut text = format!("{}.{}", url64(head.as_bytes()), url64(claims.as_bytes()));
    let tag = signer::sign(*algorithm, &rule.secret, pem, text.as_bytes())?;
    text.push('.');
    text.push_str(&url64(&tag));
    Ok(text)
}

/// Подписанный запрос сервисного аккаунта (RFC 7523, RS256). Секрет — файл
/// ключа JSON, каким его отдаёт Google.
fn assertion(rule: &Token, subject: Option<&str>, secret: &str, now: u64) -> Res<String> {
    let bad = |what: &str| format!("secret {}: {what}", rule.secret);
    let file = rules::json(secret.as_bytes())
        .ok_or_else(|| bad("the JSON key file of a service account is expected"))?;
    let field = |name: &str| {
        file.iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .filter(|v| !v.is_empty())
    };
    let need = |name: &str| field(name).ok_or_else(|| bad(&format!("no {name}")));
    let der: String = need("private_key")?
        .trim()
        .strip_prefix("-----BEGIN PRIVATE KEY-----")
        .and_then(|t| t.strip_suffix("-----END PRIVATE KEY-----"))
        .ok_or_else(|| bad("private_key is not PEM (PRIVATE KEY)"))?
        .split_ascii_whitespace()
        .collect();
    let key = base64_decode(&der)
        .and_then(|der| RsaKeyPair::from_pkcs8(&der).ok())
        .ok_or_else(|| bad("private_key is not an RSA key of 2048 bits or more"))?;
    let mut head = r#"{"alg":"RS256","typ":"JWT""#.to_string();
    if let Some(id) = field("private_key_id") {
        let _ = write!(head, ",\"kid\":{}", json(id));
    }
    head.push('}');
    let mut claims = format!(
        "{{\"iss\":{},\"aud\":{},\"iat\":{now},\"exp\":{}",
        json(need("client_email")?),
        json(&rule.url),
        now + 3600
    );
    if let Some(scope) = &rule.scope {
        let _ = write!(claims, ",\"scope\":{}", json(scope));
    }
    if let Some(subject) = subject {
        let _ = write!(claims, ",\"sub\":{}", json(subject));
    }
    claims.push('}');
    let mut text = format!("{}.{}", url64(head.as_bytes()), url64(claims.as_bytes()));
    let mut signature = vec![0; key.public().modulus_len()];
    key.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        text.as_bytes(),
        &mut signature,
    )
    .map_err(|_| bad("cannot sign"))?;
    text.push('.');
    text.push_str(&url64(&signature));
    Ok(text)
}

fn url64(data: &[u8]) -> String {
    base64_encode(data, false)
        .replace('+', "-")
        .replace('/', "_")
}

#[cfg(test)]
mod tests {
    use super::super::server::tests::upstream;
    use super::super::{scratch, test_core};
    use super::*;
    use std::process::Command;

    fn answer(status: u16, body: &str) -> String {
        format!(
            "HTTP/1.1 {status} -\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    fn issued(token: &str) -> String {
        answer(
            200,
            &format!(r#"{{"access_token":"{token}","expires_in":3600,"token_type":"Bearer"}}"#),
        )
    }

    fn policy(url: &str, token: &str) -> String {
        format!(
            "[app.a]\nlisten = 7001\nchannels = [\"c\"]\n[token.t]\nurl = \"{url}\"\nsecret = \"k\"\n{token}\n[channel.c]\nto = \"http://127.0.0.1:1/x\"\ntoken = \"t\"\noverflow = \"refuse\"\nper_day = 9\n"
        )
    }

    const CLIENT: &str = "grant = \"client_credentials\"\nclient_id = \"app 1\"";

    /// Сдвигает время жизни токена в прошлое.
    fn age(core: &Core, seconds: u64) {
        let mut held = lock(&core.tokens.0[0].held);
        let t = held.as_mut().unwrap();
        for at in [&mut t.since, &mut t.stale, &mut t.until] {
            *at -= Duration::from_secs(seconds);
        }
    }

    #[test]
    fn a_token_is_kept_refreshed_and_replaced() {
        let dir = scratch("token");
        let server = upstream(["t1", "t2", "t3", "t4"].map(issued).to_vec());
        let core = test_core(&dir, &policy(&server.url, CLIENT));
        std::fs::write(dir.join("secrets/k"), "p&ss\n").unwrap();
        let mut text = String::new();
        core.token_status(&mut text);
        assert_eq!(text, "token t: not requested yet\n");

        // Много программ сразу — один запрос.
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| assert_eq!(core.token(0).unwrap(), "t1"));
            }
        });
        // До истечения меньше пяти минут: старый ещё годен, новый — в фоне.
        core.refresh_tokens();
        assert_eq!(core.token(0).unwrap(), "t1");
        age(&core, 3400);
        assert_eq!(core.token(0).unwrap(), "t1");
        core.refresh_tokens();
        assert_eq!(core.token(0).unwrap(), "t2");
        // 401 на свежий токен его не отзывает, на старый — отзывает.
        let c = &core.policy.channels[0];
        core.unauthorized(c);
        assert_eq!(core.token(0).unwrap(), "t2");
        age(&core, 61);
        core.unauthorized(c);
        assert_eq!(core.token(0).unwrap(), "t3");
        // Новый секрет действует сразу.
        std::fs::write(dir.join("secrets/k"), "new").unwrap();
        let own = core.headers(c, None).unwrap();
        assert_eq!(
            own.headers,
            [("Authorization".to_string(), "Bearer t4".to_string())]
        );
        assert_eq!(own.keys, ["t4"]);
        // Простаивающий токен не обновляется: пятого ответа у сервера нет.
        lock(&core.tokens.0[0].held).as_mut().unwrap().used = false;
        age(&core, 3400);
        core.refresh_tokens();
        assert_eq!(lock(&core.tokens.0[0].fetch).failures, 0);

        let bodies = server.bodies();
        let form = "grant_type=client_credentials&client_id=app%201&client_secret=";
        assert_eq!(bodies[0], format!("{form}p%26ss"));
        assert_eq!(bodies[3], format!("{form}new"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_role_of_the_machine_signs_requests() {
        assert_eq!(moment("2012-04-27T22:39:16Z"), Some(1_335_566_356));
        for bad in [
            "",
            "2012-04-27",
            "2012-13-01T00:00:00Z",
            "2012-04-27T22:39Z",
            "x-y-zT1:2:3Z",
        ] {
            assert_eq!(moment(bad), None, "{bad}");
        }
        let dir = scratch("role");
        let key = |id: &str, until: &str| {
            answer(
                200,
                &format!(
                    r#"{{"Code":"Success","Type":"AWS-HMAC","AccessKeyId":"{id}","SecretAccessKey":"s3cret","Token":"ses/sion==","Expiration":"{until}"}}"#
                ),
            )
        };
        let server = upstream(vec![
            answer(200, "imds-1"),
            answer(200, "shop-role"),
            key("ASIA1", "2099-01-01T00:00:00Z"),
            answer(200, "imds-2"),
            answer(200, "shop-role"),
            key("ASIA2", "2001-01-01T00:00:00Z"),
        ]);
        let rules = "[app.a]\nlisten = 7001\nchannels = [\"c\"]\n[aws.main]\nrole = \"ec2\"\nregion = \"eu-central-1\"\nservice = \"s3\"\n[channel.c]\nto = \"https://b.test/x\"\naws = \"main\"\noverflow = \"refuse\"\nper_day = 9\n";
        let mut core = test_core(&dir, rules);
        core.metadata = server.url.clone();
        let c = &core.policy.channels[0];
        // Второй раз — из памяти.
        for _ in 0..2 {
            let own = core.headers(c, None).unwrap();
            assert!(own.keys.iter().any(|k| k == "s3cret"));
            assert!(own.keys.iter().any(|k| k == "ses/sion=="));
            let url = "https://b.test/x".to_string();
            let (_, headers) = core.signed(c, &own, "GET", url, &[], None).unwrap();
            assert!(headers[2].1.contains("Credential=ASIA1/"));
            assert!(headers[2].1.contains(";x-amz-security-token, "));
            assert_eq!(
                headers[3],
                ("X-Amz-Security-Token".to_string(), "ses/sion==".to_string())
            );
        }
        // Просроченный ключ не берётся.
        *lock(&core.tokens.0[0].held) = None;
        let e = core.headers(c, None).err().unwrap();
        assert!(e.starts_with("aws main: ") && e.contains("expired"), "{e}");
        let sent = server.requests();
        assert!(sent[0].starts_with("PUT /latest/api/token HTTP/1.1\r\n"));
        assert!(sent[0].contains("X-aws-ec2-metadata-token-ttl-seconds: 60\r\n"));
        let get = "GET /latest/meta-data/iam/security-credentials/";
        assert!(sent[1].starts_with(&format!("{get} HTTP")));
        assert!(sent[2].starts_with(&format!("{get}shop-role HTTP")));
        assert!(sent[2].contains("X-aws-ec2-metadata-token: imds-1\r\n"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Сменённый сервером refresh token переживает перезапуск; новый секрет
    /// отменяет сохранённое.
    #[test]
    fn a_refresh_token_is_replaced_and_kept() {
        let dir = scratch("token-refresh");
        let pair = |access: &str, refresh: &str| {
            answer(
                200,
                &format!(
                    r#"{{"access_token":"{access}","refresh_token":"{refresh}","expires_in":3600}}"#
                ),
            )
        };
        let server = upstream(vec![
            pair("a1", "r2"),
            pair("a2", "r3"),
            issued("a3"),
            answer(
                400,
                r#"{"error":"invalid_grant","error_description":"r3 is revoked"}"#,
            ),
            pair("a4", "n2"),
            pair("a5", "n3"),
            issued("a6"),
        ]);
        let rules = "grant = \"refresh_token\"\nclient_id = \"app\"\nclient_secret = \"cs\"";
        let rules = policy(&server.url, rules);
        let start = || test_core(&dir, &rules);
        let core = start();
        std::fs::write(dir.join("secrets/k"), "r1\n").unwrap();
        std::fs::write(dir.join("secrets/cs"), "app-key\n").unwrap();
        // Не читается — запрос не уходит.
        std::fs::create_dir(dir.join("token-t")).unwrap();
        assert!(core.token(0).unwrap_err().contains("cannot be read"));
        std::fs::remove_dir(dir.join("token-t")).unwrap();
        let core = start();
        assert_eq!(core.token(0).unwrap(), "a1");
        let kept = std::fs::read(dir.join("token-t")).unwrap();
        assert!(find(&kept, b"r2").is_none());
        assert_eq!(open("r1", "t", kept.clone()).unwrap(), "r2");
        assert!(open("r1", "other", kept.clone()).is_none() && open("x", "t", kept).is_none());
        // Перезапуск.
        assert_eq!(start().token(0).unwrap(), "a2");
        // Сервер не прислал нового — остаётся прежний.
        assert_eq!(start().token(0).unwrap(), "a3");
        let core = start();
        assert_eq!(
            core.token(0).unwrap_err(),
            "token t: HTTP 400: invalid_grant"
        );
        assert!(lock(&core.warned).contains_key("token t"));
        std::fs::write(dir.join("secrets/k"), "n1").unwrap();
        assert_eq!(core.token(0).unwrap(), "a4");
        // Не записалось — новый токен хотя бы в памяти, владелец знает.
        std::fs::create_dir(dir.join("token-t.new")).unwrap();
        for want in ["a5", "a6"] {
            *lock(&core.tokens.0[0].held) = None;
            assert_eq!(core.token(0).unwrap(), want);
        }
        assert!(lock(&core.warned).contains_key("token t/save"));
        let bodies = server.bodies();
        let form = |r: &str| {
            format!(
                "grant_type=refresh_token&refresh_token={r}&client_id=app&client_secret=app-key"
            )
        };
        assert_eq!(bodies, ["r1", "r2", "r3", "r3", "n1", "n2", "n3"].map(form));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_refusal_is_remembered_and_shows_no_secret() {
        let dir = scratch("token-refused");
        let server = upstream(vec![
            answer(
                401,
                r#"{"error":"invalid_client","error_description":"bad key s3cret"}"#,
            ),
            answer(200, r#"{"token_type":"Bearer"}"#),
            answer(200, r#"{"access_token":"a\r\nX: 1"}"#),
            issued("t1"),
        ]);
        let core = test_core(&dir, &policy(&server.url, CLIENT));
        assert!(core.token(0).unwrap_err().contains("secret k"));
        std::fs::write(dir.join("secrets/k"), "s3cret").unwrap();
        let why = "token t: HTTP 401: invalid_client";
        // Второй раз — из памяти: сервер ответил бы иначе.
        for _ in 0..2 {
            assert_eq!(core.token(0).unwrap_err(), why);
        }
        let mut text = String::new();
        core.token_status(&mut text);
        assert_eq!(text, format!("{why}\n"));
        assert!(lock(&core.warned).contains_key("token t"));
        let later = || lock(&core.tokens.0[0].fetch).not_before = None;
        for _ in 0..2 {
            later();
            let e = core.token(0).unwrap_err();
            assert_eq!(e, "token t: no access_token in the answer");
        }
        // Другой ключ паузы не ждёт.
        std::fs::write(dir.join("secrets/k"), "good").unwrap();
        assert_eq!(core.token(0).unwrap(), "t1");
        server.requests();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn what_was_sent_is_found_in_an_answer() {
        for text in ["bad:p/w+1", "bad:p%2Fw%2B1", "bad:p%2fw%2b1!", "p%2fw+1", "%70/w+1"] {
            assert!(echoes(text, "p/w+1"), "{text}");
        }
        for text in ["invalid_grant", "p/w", "p%2Fw%2", "%", "%zz", ""] {
            assert!(!echoes(text, "p/w+1"), "{text}");
        }
        assert!(!echoes("invalid_grant", ""));
        assert!(echoes("a%b", "a%b"));
    }

    /// Ключ на месте обрезки длинного ответа.
    #[test]
    fn a_long_refusal_shows_no_part_of_the_secret() {
        let dir = scratch("token-long");
        let long = format!(r#"{{"error":"no","error_description":"{}s3cret"}}"#, "x".repeat(197));
        let plain = format!(r#"{{"error":"no","error_description":"{}"}}"#, "я".repeat(300));
        let server = upstream(vec![answer(401, &long), answer(401, &plain)]);
        let core = test_core(&dir, &policy(&server.url, CLIENT));
        std::fs::write(dir.join("secrets/k"), "s3cret").unwrap();
        assert_eq!(core.token(0).unwrap_err(), "token t: HTTP 401: no");
        std::fs::write(dir.join("secrets/k"), "other").unwrap();
        assert_eq!(core.token(0).unwrap_err(), format!("token t: HTTP 401: no: {}", "я".repeat(200)));
        server.requests();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn basic_and_extra_fields() {
        let rules = "grant = \"client_credentials\"\nclient_id = \"id:1\"\nclient_auth = \"basic\"\nscope = \"a b\"\nparams = [\"audience=https://x.test/\"]";
        let p = super::super::policy::Policy::parse(&policy("https://a.test/t", rules)).unwrap();
        let (headers, body) = request(&p.tokens[0], "p/w\n", "", 0).unwrap();
        // `:` в имени — процентами: иначе пара разделилась бы не там.
        let pair = base64_encode(b"id%3A1:p%2Fw", true);
        assert_eq!(headers[1], ("Authorization", format!("Basic {pair}")));
        assert_eq!(
            body,
            "grant_type=client_credentials&scope=a%20b&audience=https%3A%2F%2Fx.test%2F"
        );
        assert!(request(&p.tokens[0], "two\nlines", "", 0).is_err());
    }

    /// Токен делается без сети и держится до срока; подпись ES256 сверена в
    /// `signer`, здесь — что подписано.
    #[test]
    fn a_jwt_is_made_here() {
        let dir = scratch("token-jwt");
        let ec = ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"];
        let pem = signer::tests::new_key(&dir, &ec);
        let rules = "[app.a]\nlisten = 7001\nchannels = [\"c\"]\n[token.t]\ngrant = \"jwt\"\nalgorithm = \"ES256\"\nsecret = \"k\"\nkey_id = \"K1\"\nissuer = \"team\"\naudience = \"store-v1\"\nlife = \"20m\"\nparams = [\"bid=com.example\"]\n[channel.c]\nto = \"https://a.test/x\"\ntoken = \"t\"\noverflow = \"refuse\"\nper_day = 1\n";
        let core = test_core(&dir, rules);
        std::fs::write(dir.join("secrets/k"), &pem).unwrap();
        let token = core.token(0).unwrap();
        assert_eq!(token, core.token(0).unwrap());
        let parts: Vec<&str> = token.split('.').collect();
        let read = |t: &str| {
            let t = t.replace('-', "+").replace('_', "/");
            let pad = "=".repeat((4 - t.len() % 4) % 4);
            base64_decode(&format!("{t}{pad}")).unwrap()
        };
        assert_eq!(read(parts[0]), br#"{"alg":"ES256","typ":"JWT","kid":"K1"}"#);
        assert_eq!((parts.len(), read(parts[2]).len()), (3, 64));
        let made = jwt(&core.policy.tokens[0], &pem, 1030).unwrap();
        assert_eq!(
            read(made.split('.').nth(1).unwrap()),
            br#"{"iat":1000,"exp":2200,"iss":"team","aud":"store-v1","bid":"com.example"}"#
        );
        std::fs::write(dir.join("secrets/k"), "not a key").unwrap();
        assert!(core.token(0).unwrap_err().contains("PKCS#8"));

        let fails = |from: &str, to: &str| {
            assert!(rules.contains(from));
            super::super::policy::Policy::parse(&rules.replace(from, to)).unwrap_err()
        };
        assert!(fails("ES256", "HS256").contains("algorithm is RS256"));
        assert!(fails("20m", "2d").contains("life is 1m..1d"));
        assert!(fails("bid=", "exp=").contains("exp is set by the gateway"));
        assert!(fails("key_id", "url").contains("unknown key url"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Подпись сверяет openssl.
    #[test]
    fn a_service_account_signs_its_request() {
        let dir = scratch("token-account");
        let path = |name: &str| dir.join(name).display().to_string();
        let openssl = |args: &[&str]| {
            let done = Command::new("openssl").args(args).output().unwrap();
            assert!(done.status.success(), "{done:?}");
        };
        let (key, public) = (path("key.pem"), path("public.pem"));
        openssl(&["genpkey", "-algorithm", "RSA", "-out", &key]);
        openssl(&["pkey", "-in", &key, "-pubout", "-out", &public]);
        let pem = std::fs::read_to_string(&key).unwrap();
        let file = format!(
            "{{\n  \"type\": \"service_account\",\n  \"private_key_id\": \"k1\",\n  \"private_key\": {},\n  \"client_email\": \"a@b.test\",\n  \"token_uri\": \"https://evil.test/\"\n}}\n",
            pem_json(&pem)
        );
        let rules = "grant = \"service_account\"\nscope = \"s1 s2\"\nsubject = \"user@b.test\"";
        let p = super::super::policy::Policy::parse(&policy("https://a.test/t", rules)).unwrap();
        let (_, body) = request(&p.tokens[0], &file, "", 1000).unwrap();
        let jwt = body
            .strip_prefix(
                "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=",
            )
            .unwrap();
        let (signed, signature) = jwt.rsplit_once('.').unwrap();
        let decode = |t: &str| base64_decode(&t.replace('-', "+").replace('_', "/")).unwrap();
        let (head, claims) = signed.split_once('.').unwrap();
        assert_eq!(decode(head), br#"{"alg":"RS256","typ":"JWT","kid":"k1"}"#);
        assert_eq!(
            String::from_utf8(decode(claims)).unwrap(),
            r#"{"iss":"a@b.test","aud":"https://a.test/t","iat":1000,"exp":4600,"scope":"s1 s2","sub":"user@b.test"}"#
        );
        std::fs::write(path("signature"), decode(signature)).unwrap();
        std::fs::write(path("text"), signed).unwrap();
        let (signature, text) = (path("signature"), path("text"));
        openssl(&[
            "dgst",
            "-sha256",
            "-verify",
            &public,
            "-signature",
            &signature,
            &text,
        ]);
        for (from, to) in [
            ("client_email", "email"),
            ("BEGIN PRIVATE", "BEGIN RSA PRIVATE"),
            ("\"private_key\": \"", "\"private_key\": \"x"),
        ] {
            let e = request(&p.tokens[0], &file.replace(from, to), "", 0).unwrap_err();
            assert!(e.starts_with("secret k: "), "{e}");
        }
        assert!(request(&p.tokens[0], &pem, "", 0).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn pem_json(pem: &str) -> String {
        format!("\"{}\"", pem.replace('\n', "\\n"))
    }
}
