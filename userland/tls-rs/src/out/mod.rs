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

pub mod klog;
pub mod merge;
pub mod owner;
pub mod policy;
pub mod queue;
pub mod quota;
pub mod rules;
pub mod server;
pub mod sink;
pub mod targets;

use crate::https::{Http, Res};
use owner::Owner;
use policy::{Channel, Policy, To};
use quota::Store;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Mutex;
use std::time::{Duration, Instant};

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
    pub http: Http,
    pub owner: Owner,
    /// Каталог секретов.
    pub secrets: String,
    /// Имя машины в сообщениях.
    pub host: Mutex<String>,
    /// Имя задано (`OUT_HOST`).
    pub named: bool,
    /// Когда повторяющееся предупреждение ушло владельцу.
    pub warned: Mutex<HashMap<String, Instant>>,
}

impl Core {
    pub fn secret(&self, name: &str) -> Res<String> {
        let path = format!("{}/{name}", self.secrets);
        let text = std::fs::read_to_string(&path).map_err(|e| format!("secret {name}: {e}"))?;
        let text = text.trim();
        if text.is_empty() || text.chars().any(char::is_control) {
            return Err(format!("secret {name}: one line expected"));
        }
        Ok(text.to_string())
    }

    /// Адрес канала. Из секрета — с той же проверкой, что в правилах.
    pub fn address(&self, to: &To, schemes: &[&str]) -> Res<String> {
        match to {
            To::Url(url) => self.fill(url, true),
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
    fn fill(&self, text: &str, encode: bool) -> Res<String> {
        let mut out = String::new();
        let mut rest = text;
        while let Some((before, tail)) = rest.split_once('{') {
            let (name, after) = tail.split_once('}').ok_or("{ without }")?;
            let key = self.secret(name)?;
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

    /// Заголовки канала: ключ и постоянные.
    pub fn headers(&self, c: &Channel) -> Res<Vec<(String, String)>> {
        let mut out = Vec::new();
        if let Some(a) = &c.auth {
            let key = self.secret(&a.secret)?;
            out.push((a.header.clone(), a.value.replace("{}", &key)));
        }
        for (name, value) in &c.headers {
            out.push((name.clone(), self.fill(value, false)?));
        }
        Ok(out)
    }

    /// Ключи канала во всех видах, в которых они уходят получателю.
    pub fn keys(&self, c: &Channel) -> Res<Vec<String>> {
        let mut out = Vec::new();
        for name in &c.keys {
            let key = self.secret(name)?;
            out.push(percent(&key));
            out.push(key);
        }
        Ok(out)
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
    Core {
        policy: Policy::parse(policy).unwrap(),
        store: Store::open(dir.join("quotas").display().to_string()),
        http: Http::new("wsos-out-test", rustls::RootCertStore::empty()).unwrap(),
        owner: Owner::new(dir.join("run-out").display().to_string()),
        secrets: secrets.display().to_string(),
        host: Mutex::new("edge".into()),
        named: false,
        warned: Mutex::default(),
    }
}
