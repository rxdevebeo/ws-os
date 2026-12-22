//! Токены OAuth 2.0 (`[token.ИМЯ]` в правилах): шлюз сам меняет постоянный
//! ключ на короткий токен, хранит его в памяти и обновляет до истечения.
//! Адрес выдачи — только из подписанных правил: `token_uri` из файла ключа не
//! читается, подменённый секрет никуда ключ не уведёт.

use super::policy::{Channel, Grant, Key, Token};
use super::{Core, json, rules, unix};
use crate::https::{Limits, Res, find};
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use std::fmt::Write as _;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};
use wsos_manifest::keys::{base64_decode, base64_encode};

/// Сервер токенов отвечает быстро: программа ждёт вместе с запросом.
const LIMITS: Limits = Limits {
    deadline: Duration::from_secs(20),
    silence: Duration::from_secs(10),
    public_only: false,
};
/// Пауза после неудач подряд: 1, 2, 4… секунды, не больше этой.
const PAUSE_MAX: u64 = 60;
/// Срок, если сервер его не назвал.
const LIFE: u64 = 300;
/// Токен моложе не отзывается по 401: иначе поставщик, который отказывает
/// всегда, превращал бы каждый запрос программы в запрос токена.
const YOUNG: Duration = Duration::from_secs(60);

/// Токен в работе.
struct Held {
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
    /// Токен `i`: из памяти либо новый.
    pub fn token(&self, i: usize) -> Res<String> {
        let (rule, slot) = (&self.policy.tokens[i], &self.tokens.0[i]);
        let secret = self.raw_secret(&rule.secret)?;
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
        for (rule, slot) in self.policy.tokens.iter().zip(&self.tokens.0) {
            let due = || {
                lock(&slot.held)
                    .as_ref()
                    .is_some_and(|t| t.used && Instant::now() >= t.stale)
            };
            if due()
                && let Ok(secret) = self.raw_secret(&rule.secret)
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

    fn obtain(&self, rule: &Token, slot: &Slot, secret: &str, pause: &mut Pause) -> Res<String> {
        if pause.made_of == secret && pause.not_before.is_some_and(|t| Instant::now() < t) {
            return Err(pause.why.clone());
        }
        let asked = Instant::now();
        match self.ask(rule, secret) {
            Ok((text, life)) => {
                if pause.failures > 0 {
                    say!("token {}: received again", rule.name);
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
                let why = format!("token {}: {why}", rule.name);
                // О следующих неудачах подряд молчим.
                if pause.failures == 0 || pause.made_of != secret {
                    say!("ERROR: {why}");
                }
                // Ключ отозван или правило неверно: само не пройдёт.
                if refused {
                    self.warn_hourly(&format!("token/{}", rule.name), || why.clone());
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

    /// Токен и срок его жизни в секундах.
    fn ask(&self, rule: &Token, secret: &str) -> Result<(String, u64), Failed> {
        let (headers, body) = request(rule, secret, unix())?;
        let headers: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
        let kind = "application/x-www-form-urlencoded";
        let body = Some((kind, body.as_bytes()));
        let r = self
            .http
            .request_within("POST", &rule.url, &headers, body, LIMITS)?;
        let fields = rules::json(&r.body).unwrap_or_default();
        let field = |name: &str| fields.iter().find(|(n, _)| n == name).map(|(_, v)| v);
        if r.status != 200 {
            let mut why = format!("HTTP {}", r.status);
            for text in ["error", "error_description"].into_iter().filter_map(field) {
                let text: String = text.chars().filter(|c| !c.is_control()).take(200).collect();
                // Сервер мог вернуть присланное.
                if find(text.as_bytes(), secret.trim().as_bytes()).is_none() {
                    let _ = write!(why, ": {text}");
                }
            }
            let refused = (400..500).contains(&r.status) && r.status != 408 && r.status != 429;
            return Err(Failed { why, refused });
        }
        let text = field("access_token")
            .filter(|t| !t.is_empty() && t.len() <= 16 << 10)
            .filter(|t| t.bytes().all(|b| b.is_ascii_graphic()))
            .ok_or_else(|| "no access_token in the answer".to_string())?;
        let life = field("expires_in")
            .and_then(|v| v.parse().ok())
            .unwrap_or(LIFE)
            .clamp(10, 86400);
        Ok((text.clone(), life))
    }

    /// Строки для команды `out`.
    pub fn token_status(&self, out: &mut String) {
        for (rule, slot) in self.policy.tokens.iter().zip(&self.tokens.0) {
            let now = Instant::now();
            let left = lock(&slot.held)
                .as_ref()
                .map(|t| t.until.saturating_duration_since(now).as_secs() / 60);
            // Занято — токен как раз запрашивают.
            let why = slot.fetch.try_lock().map(|p| p.why.clone());
            let _ = match (why, left) {
                (Ok(why), _) if !why.is_empty() => writeln!(out, "{why}"),
                (_, Some(left)) => writeln!(out, "token {}: {left} min left", rule.name),
                (_, None) => writeln!(out, "token {}: not requested yet", rule.name),
            };
        }
    }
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

/// Заголовки и тело запроса токена.
fn request(rule: &Token, secret: &str, now: u64) -> Res<Request> {
    let mut headers = vec![("Accept", "application/json".to_string())];
    let mut form: Vec<(&str, String)> = Vec::new();
    match &rule.grant {
        Grant::Client { id, basic } => {
            let secret = secret.trim();
            if secret.is_empty() || secret.chars().any(char::is_control) {
                return Err(format!("secret {}: one line expected", rule.secret));
            }
            form.push(("grant_type", "client_credentials".into()));
            if *basic {
                let pair = format!("{}:{}", encoded(id), encoded(secret));
                let pair = base64_encode(pair.as_bytes(), true);
                headers.push(("Authorization", format!("Basic {pair}")));
            } else {
                form.push(("client_id", id.clone()));
                form.push(("client_secret", secret.into()));
            }
            if let Some(scope) = &rule.scope {
                form.push(("scope", scope.clone()));
            }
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

/// Значение для формы и для пары `Basic`: в отличие от адреса канала, `:` и
/// `@` здесь тоже процентами.
fn encoded(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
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
        let own = core.headers(c).unwrap();
        assert_eq!(
            own.headers,
            [("Authorization".to_string(), "Bearer t4".to_string())]
        );
        assert_eq!(own.keys, ["t4", "t4"]);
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
        assert!(lock(&core.warned).contains_key("token/t"));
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
    fn basic_and_extra_fields() {
        let rules = "grant = \"client_credentials\"\nclient_id = \"id:1\"\nclient_auth = \"basic\"\nscope = \"a b\"\nparams = [\"audience=https://x.test/\"]";
        let p = super::super::policy::Policy::parse(&policy("https://a.test/t", rules)).unwrap();
        let (headers, body) = request(&p.tokens[0], "p/w\n", 0).unwrap();
        // `:` в имени — процентами: иначе пара разделилась бы не там.
        let pair = base64_encode(b"id%3A1:p%2Fw", true);
        assert_eq!(headers[1], ("Authorization", format!("Basic {pair}")));
        assert_eq!(
            body,
            "grant_type=client_credentials&scope=a%20b&audience=https%3A%2F%2Fx.test%2F"
        );
        assert!(request(&p.tokens[0], "two\nlines", 0).is_err());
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
        let (_, body) = request(&p.tokens[0], &file, 1000).unwrap();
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
            let e = request(&p.tokens[0], &file.replace(from, to), 0).unwrap_err();
            assert!(e.starts_with("secret k: "), "{e}");
        }
        assert!(request(&p.tokens[0], &pem, 0).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn pem_json(pem: &str) -> String {
        format!("\"{}\"", pem.replace('\n', "\\n"))
    }
}
