//! Шлюз исходящего HTTP `wsos-out` (docs/technical/EGRESS.md): приложения пишут в
//! именованные каналы, а куда они ведут, с каким ключом и сколько можно —
//! в правилах выпуска. Ни адресов, ни ключей у приложения нет.

/// Строка в лог программы.
macro_rules! say {
    ($($a:tt)*) => {{
        use std::io::Write as _;
        println!("wsos-out: {}", format!($($a)*));
        let _ = std::io::stdout().flush();
    }};
}

pub mod actual;
pub mod aws;
pub mod customers;
pub mod hmac;
pub mod klog;
pub mod merge;
pub mod owner;
pub mod policy;
pub mod queue;
pub mod quota;
pub mod rules;
pub mod server;
pub mod signer;
pub mod sink;
pub mod targets;
pub mod token;
pub mod verify;
pub mod ws;

use crate::https::{Http, Res};
use aws::Creds;
use owner::Owner;
use policy::{AwsKey, How, Channel, Key, Policy, To};
use quota::Store;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use token::Tokens;

/// Секунды Unix.
pub fn unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Общее у всех каналов.
pub struct Core {
    pub policy: Policy,
    pub store: Store,
    pub tokens: Tokens,
    pub customers: customers::Customers,
    /// Сервис метаданных облака: у него берётся роль машины.
    pub metadata: String,
    pub http: Http,
    /// Клиенты каналов с `cert` и `http2`: секрет и из чего собран.
    pub identities: Mutex<HashMap<String, (String, Arc<Http>)>>,
    pub owner: Owner,
    /// Каталог состояния на томе.
    pub state: String,
    /// Каталог секретов.
    pub secrets: String,
    /// Имя машины в сообщениях.
    pub host: Mutex<String>,
    /// Имя задано (`OUT_HOST`).
    pub named: bool,
    /// Когда повторяющееся предупреждение ушло владельцу.
    pub warned: Mutex<HashMap<String, Instant>>,
}

/// Что канал добавляет к запросу.
pub struct Own {
    pub headers: Vec<(String, String)>,
    /// Ключи во всех видах, в которых они уходят получателю.
    pub keys: Vec<String>,
    /// Ключ подписи AWS: тот же, который ищут в ответе.
    aws: Option<Creds>,
}

impl Core {
    /// Секрет как есть: файл ключа бывает из многих строк.
    pub fn raw_secret(&self, name: &str) -> Res<String> {
        std::fs::read_to_string(format!("{}/{name}", self.secrets))
            .map_err(|e| format!("secret {name}: {e}"))
    }

    pub fn secret(&self, name: &str) -> Res<String> {
        let text = self.raw_secret(name)?;
        let text = text.trim();
        if text.is_empty() || text.chars().any(char::is_control) {
            return Err(format!("secret {name}: one line expected"));
        }
        Ok(text.to_string())
    }

    /// Секрет или ключ клиента, если имя — `customer`.
    pub fn key(&self, name: &str, customer: Option<&str>) -> Res<String> {
        match customer {
            Some(key) if name == customers::NAME => Ok(key.into()),
            _ => self.secret(name),
        }
    }

    /// Клиент канала с `cert` или `http2`; новый секрет действует сразу.
    pub fn identity(&self, c: &Channel) -> Res<Option<Arc<Http>>> {
        let (name, pem) = match &c.cert {
            Some(name) => (name.as_str(), self.raw_secret(name)?),
            None if c.http2 => ("", String::new()),
            None => return Ok(None),
        };
        let key = format!("{name} {}", c.http2);
        let mut all = self.identities.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((of, http)) = all.get(&key)
            && *of == pem
        {
            return Ok(Some(http.clone()));
        }
        let own = match &c.cert {
            Some(_) => Some(
                self.http
                    .with_identity(pem.as_bytes())
                    .map_err(|e| format!("secret {name}: {e}"))?,
            ),
            None => None,
        };
        let http = match (own, c.http2) {
            (own, true) => own.as_ref().unwrap_or(&self.http).over_http2(),
            (Some(own), false) => own,
            (None, false) => return Ok(None),
        };
        let http = Arc::new(http);
        all.insert(key, (pem, http.clone()));
        Ok(Some(http))
    }

    /// Адрес канала. Из секрета — с той же проверкой, что в правилах.
    pub fn address(&self, to: &To, schemes: &[&str], customer: Option<&str>) -> Res<String> {
        match to {
            To::Url(url) => self.fill(url, true, customer),
            To::Any(_) => Err("the host is named by the program".into()),
            To::Secret(name) => {
                let url = self.secret(name)?;
                if policy::is_url(&url, schemes) {
                    Ok(url)
                } else {
                    Err(format!(
                        "secret {name}: an address with {} is expected",
                        schemes.join(" or ")
                    ))
                }
            }
        }
    }

    /// Ставит секреты на места `{ИМЯ}`. В адресе (`encode`) — процентной
    /// записью: ключ не добавит ни части пути, ни поля.
    fn fill(&self, text: &str, encode: bool, customer: Option<&str>) -> Res<String> {
        let mut out = String::new();
        let mut rest = text;
        while let Some((before, tail)) = rest.split_once('{') {
            let (name, after) = tail.split_once('}').ok_or("{ without }")?;
            let key = self.key(name, customer)?;
            if encode && key.bytes().all(|b| b == b'.') {
                return Err(format!("secret {name}: not a key"));
            }
            out.push_str(before);
            out.push_str(&if encode { percent(&key) } else { key });
            rest = after;
        }
        out.push_str(rest);
        Ok(out)
    }

    /// Заголовки канала — ключ и постоянные — и ключи, которых не должно быть
    /// в ответе. Токен берётся один раз: ищут тот, который ушёл.
    pub fn headers(&self, c: &Channel, customer: Option<&str>) -> Res<Own> {
        let mut headers = Vec::new();
        let mut keys = Vec::new();
        for name in &c.keys {
            keys.push(self.key(name, customer)?);
        }
        if let Some(a) = &c.auth {
            let key = match &a.key {
                Key::Secret(name) => self.key(name, customer)?,
                // Токен клиента уже выбран.
                Key::Token(_) if let Some(key) = customer => key.to_string(),
                Key::Token(i) => self.token(*i)?,
            };
            headers.push((a.header.clone(), a.value.replace("{}", &key)));
            keys.push(key);
        }
        let aws = match c.aws.as_ref().map(|a| &a.key) {
            None => None,
            Some(AwsKey::Fixed { id, secret }) => Some(Creds {
                id: id.clone(),
                secret: self.secret(secret)?,
                session: None,
            }),
            Some(AwsKey::Role(i)) => {
                let key = self.role(*i)?;
                keys.push(key.secret.clone());
                keys.extend(key.session.clone());
                Some(key)
            }
        };
        for (name, value) in &c.headers {
            headers.push((name.clone(), self.fill(value, false, customer)?));
        }
        let keys = keys.iter().flat_map(|k| spellings(k)).collect();
        Ok(Own { headers, keys, aws })
    }

    /// Подписывает запрос канала с `aws` или `hmac`: адрес, каким он уйдёт, и
    /// заголовки подписи. Без них — адрес без изменений.
    pub fn signed(
        &self,
        c: &Channel,
        own: &Own,
        method: &str,
        url: String,
        headers: &[(&str, &str)],
        body: Option<(&str, &[u8])>,
    ) -> Res<(String, Vec<(String, String)>)> {
        match (c.aws.as_ref().zip(own.aws.as_ref()), &c.hmac) {
            (Some((a, key)), _) => aws::sign(a, key, unix(), method, &url, headers, body),
            (None, Some(h)) => {
                let body = body.map_or(&[][..], |(_, b)| b);
                let secret = |name: &str| match h.how {
                    // PEM — это несколько строк.
                    How::Key(_) if name == h.secret => self.raw_secret(name),
                    _ => self.secret(name),
                };
                hmac::sign(h, secret, hmac::now(), method, url, body)
            }
            (None, None) => Ok((url, Vec::new())),
        }
    }

    /// Имя не задано — машину называет её адрес из лога ядра.
    fn set_address(&self, address: &str) {
        if !self.named {
            *self.host.lock().unwrap_or_else(|e| e.into_inner()) = address.into();
        }
    }

    /// Предупреждение, которое может вызвать приложение: не чаще раза в час,
    /// иначе оно закрыло бы собой остальные. `false` — ещё рано.
    pub fn warn_hourly(&self, key: &str, text: impl FnOnce() -> String) -> bool {
        let mut warned = self.warned.lock().unwrap_or_else(|e| e.into_inner());
        if warned
            .get(key)
            .is_some_and(|at| at.elapsed() < Duration::from_secs(3600))
        {
            return false;
        }
        warned.insert(key.into(), Instant::now());
        self.owner.warn(&text());
        true
    }

    pub fn host(&self) -> String {
        self.host.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// Процентная запись всего, что значит в адресе больше, чем буква.
fn percent(key: &str) -> String {
    let mut out = String::new();
    for b in key.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~:@".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Ключ и записи, в которых поставщик может вернуть его в ответе: в адресе — с
/// буквами после `%` в любом регистре, в JSON — и с `\/`, как пишет PHP.
fn spellings(key: &str) -> Vec<String> {
    let strict: String = key
        .bytes()
        .map(|b| match b {
            b if b.is_ascii_alphanumeric() || b"-_.".contains(&b) => char::from(b).to_string(),
            b => format!("%{b:02X}"),
        })
        .collect();
    let lower = |text: &str| {
        let mut parts = text.split('%');
        let mut out = parts.next().unwrap_or("").to_string();
        for part in parts {
            let (code, rest) = part.split_at(2);
            out += &format!("%{}{rest}", code.to_ascii_lowercase());
        }
        out
    };
    let quoted = json(key);
    let quoted = quoted[1..quoted.len() - 1].to_string();
    let loose = percent(key);
    let mut all = vec![
        lower(&strict),
        lower(&loose),
        strict,
        loose,
        quoted.replace('/', "\\/"),
        quoted,
        key.to_string(),
    ];
    all.sort();
    all.dedup();
    all
}

/// Строка JSON в кавычках.
pub fn json(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Каталог теста.
#[cfg(test)]
pub fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("wsos-out-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Ядро теста: правила из текста, секреты и том — в `dir`, лога ядра нет.
#[cfg(test)]
pub fn test_core(dir: &std::path::Path, policy: &str) -> Core {
    let secrets = dir.join("secrets");
    std::fs::create_dir_all(&secrets).unwrap();
    let policy = Policy::parse(policy).unwrap();
    Core {
        tokens: Tokens::new(policy.tokens.len() + policy.roles.len()),
        customers: Default::default(),
        metadata: "http://127.0.0.1:1".into(),
        policy,
        store: Store::open(dir.join("quotas").display().to_string()),
        http: Http::new("wsos-out-test", rustls::RootCertStore::empty()).unwrap(),
        identities: Mutex::default(),
        owner: Owner::new(dir.join("run-out").display().to_string()),
        state: dir.display().to_string(),
        secrets: secrets.display().to_string(),
        host: Mutex::new("edge".into()),
        named: false,
        warned: Mutex::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    const RULES: &str = "[app.a]\nlisten = 7001\nchannels = [\"c\", \"s\"]\n[channel.c]\nto = \"https://a.test/bot{bot}/x\"\ncert = \"own\"\nheaders = [\"X-Key: {bot}\"]\noverflow = \"refuse\"\nper_day = 1\n[channel.s]\nto = \"secret:url\"\noverflow = \"refuse\"\nper_day = 1\n";

    #[test]
    fn a_secret_that_is_not_a_key_or_an_address_is_refused() {
        let dir = scratch("secrets");
        let core = test_core(&dir, RULES);
        let set = |name: &str, text: &str| {
            std::fs::write(dir.join("secrets").join(name), text).unwrap();
        };
        let bot = To::Url("https://a.test/bot{bot}/x".into());
        let address = |to: &To| core.address(to, &["https://"], None);
        assert!(address(&bot).unwrap_err().starts_with("secret bot: "));
        for bad in ["", " \n", "a\nb", "a\tb"] {
            set("bot", bad);
            assert_eq!(address(&bot).unwrap_err(), "secret bot: one line expected");
        }
        // `..` на месте ключа увёл бы запрос на другой путь.
        for bad in [".", ".."] {
            set("bot", bad);
            assert_eq!(address(&bot).unwrap_err(), "secret bot: not a key");
        }
        set("bot", "1:a/b?c#d%\n");
        assert_eq!(
            address(&bot).unwrap(),
            "https://a.test/bot1:a%2Fb%3Fc%23d%25/x"
        );
        // В заголовке ключ — как есть, а искать в ответе надо обе записи.
        let own = core.headers(&core.policy.channels[0], None).unwrap();
        assert_eq!(
            own.headers,
            [("X-Key".to_string(), "1:a/b?c#d%".to_string())]
        );
        for spelling in [
            "1:a/b?c#d%",
            "1:a%2Fb%3Fc%23d%25",
            "1%3Aa%2Fb%3Fc%23d%25",
            "1%3aa%2fb%3fc%23d%25",
            "1:a\\/b?c#d%",
        ] {
            assert!(own.keys.iter().any(|k| k == spelling), "{spelling}");
        }
        assert_eq!(spellings("plain-KEY_1"), ["plain-KEY_1"]);

        let secret = To::Secret("url".into());
        for bad in [
            "http://a.test/",
            "https://",
            "https://a@b/",
            "https://a.test/#x",
        ] {
            set("url", bad);
            let e = address(&secret).unwrap_err();
            assert_eq!(
                e, "secret url: an address with https:// is expected",
                "{bad}"
            );
        }
        set("url", "https://a.test/in\n");
        assert_eq!(address(&secret).unwrap(), "https://a.test/in");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_new_client_certificate_works_at_once() {
        let dir = scratch("identity");
        let core = test_core(&dir, RULES);
        let channel = &core.policy.channels[0];
        assert!(core.identity(&core.policy.channels[1]).unwrap().is_none());
        let http2 = test_core(&dir, &RULES.replace("[channel.s]\n", "[channel.s]\nhttp2 = true\n"));
        assert!(http2.identity(&http2.policy.channels[1]).unwrap().is_some());
        let refused = || core.identity(channel).err().unwrap();
        assert!(refused().starts_with("secret own: "));
        std::fs::write(dir.join("secrets/own"), "not a certificate").unwrap();
        assert!(refused().starts_with("secret own: "));
        let issue = || {
            let status = Command::new("openssl")
                .args(["req", "-x509", "-newkey", "ec", "-pkeyopt"])
                .args(["ec_paramgen_curve:P-256", "-nodes", "-days", "1"])
                .args([
                    "-subj",
                    "/CN=client",
                    "-keyout",
                    "key.pem",
                    "-out",
                    "cert.pem",
                ])
                .current_dir(&dir)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap();
            assert!(status.success(), "openssl failed");
            let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();
            std::fs::write(dir.join("secrets/own"), read("cert.pem") + &read("key.pem")).unwrap();
        };
        issue();
        let first = core.identity(channel).unwrap().unwrap();
        let again = core.identity(channel).unwrap().unwrap();
        assert!(Arc::ptr_eq(&first, &again), "built once");
        issue();
        let second = core.identity(channel).unwrap().unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_repeated_warning_does_not_hide_the_others() {
        let dir = scratch("warn");
        let core = test_core(&dir, RULES);
        assert!(core.warn_hourly("a", || "first".into()));
        assert!(!core.warn_hourly("a", || unreachable!()));
        assert!(core.warn_hourly("b", || "other".into()));
        assert_eq!(*core.owner.warnings.lock().unwrap(), ["first", "other"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_json_string_carries_any_text() {
        assert_eq!(json("a\"b\\c\n\u{2028}я"), "\"a\\\"b\\\\c\\u000a\\u2028я\"");
    }
}
