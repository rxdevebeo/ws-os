//! Адреса канала `to = "dynamic"`: их добавляет приложение, а решают квота
//! на новые, пауза, подтверждение и запреты владельца. Список лежит на томе:
//! ни перезапуск, ни смена выпуска квоту не возвращают.

use super::policy::Dynamic;
use super::quota::{Charge, Denied, Spend};
use super::{Core, unix};
use crate::https::Res;
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::Mutex;
use wsos_manifest::keys::{base64_decode, base64_encode};

const MAX_URL: usize = 2048;
/// Адресов в ответе команды `out`.
const MAX_SHOWN: usize = 50;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    url: String,
    created: u64,
    /// Владелец разрешил: ни паузы, ни ожидания.
    approved: bool,
}

/// Можно ли слать на адрес.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Active,
    /// Пауза: осталось секунд.
    Held(u64),
    /// Ждёт владельца.
    Waiting,
}

impl State {
    pub fn text(self) -> &'static str {
        match self {
            State::Active => "active",
            State::Held(_) => "held",
            State::Waiting => "waiting for approval",
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct List {
    targets: BTreeMap<String, Target>,
    /// Хосты, запрещённые владельцем.
    denied: BTreeSet<String>,
}

pub struct Targets {
    path: String,
    channel: String,
    list: Mutex<List>,
    /// Файл не прочитан: кто запрещён, неизвестно, канал не работает.
    broken: Option<String>,
}

impl Targets {
    pub fn open(path: String, channel: &str) -> Targets {
        let (list, broken) = match std::fs::read_to_string(&path) {
            Ok(text) => match List::parse(&text) {
                Ok(list) => (list, None),
                Err(e) => (List::default(), Some(format!("{path}: {e}"))),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (List::default(), None),
            Err(e) => (List::default(), Some(format!("{path}: {e}"))),
        };
        Targets {
            path,
            channel: channel.into(),
            list: Mutex::new(list),
            broken,
        }
    }

    pub fn broken(&self) -> Option<&str> {
        self.broken.as_deref()
    }

    fn with<T>(&self, f: impl FnOnce(&mut List) -> T) -> T {
        f(&mut self.list.lock().unwrap_or_else(|e| e.into_inner()))
    }

    fn check(&self) -> Result<(), Denied> {
        match self.broken {
            Some(_) => Err(Denied::new(503, "the list of addresses cannot be read")),
            None => Ok(()),
        }
    }

    /// Меняет список: сначала на томе, потом в памяти.
    fn change(&self, list: &mut List, f: impl FnOnce(&mut List)) -> Result<(), Denied> {
        let mut new = list.clone();
        f(&mut new);
        super::quota::save(&self.path, new.text().as_bytes()).map_err(|e| {
            say!("ERROR: {}: {e}", self.path);
            Denied::new(503, "the list of addresses cannot be saved")
        })?;
        *list = new;
        Ok(())
    }

    /// Добавляет адрес; тот же второй раз — прежний номер. Квота на новые
    /// тратится до записи, удаление её не возвращает.
    pub fn add(
        &self,
        core: &Core,
        d: &Dynamic,
        url: &str,
    ) -> Result<(String, State, bool), Denied> {
        self.check()?;
        let (url, host) = valid_url(url).ok_or_else(|| {
            Denied::new(
                400,
                "url is https://NAME/PATH: a name, port 443, no address or user",
            )
        })?;
        let (id, state, new) = self.with(|list| {
            if let Some((id, t)) = list.targets.iter().find(|(_, t)| t.url == url) {
                return Ok((id.clone(), t.state(d, unix()), false));
            }
            if list.denied.contains(&host) {
                return Err(Denied::new(403, "the owner has denied this host"));
            }
            if list.targets.len() >= d.total {
                return Err(Denied::new(429, "too many addresses: remove unused ones"));
            }
            core.store.take(&Charge {
                day: vec![Spend {
                    key: format!("{}/new", self.channel),
                    add: 1,
                    limit: d.new_per_day,
                    over: "the daily limit of new addresses is used up".into(),
                }],
                minute: None,
            })?;
            let id = random_id('t')?;
            let target = Target {
                url,
                created: unix(),
                approved: false,
            };
            let state = target.state(d, target.created);
            self.change(list, |l| {
                l.targets.insert(id.clone(), target);
            })?;
            Ok((id, state, true))
        })?;
        if new {
            // Только имя хоста: путь вебхука бывает секретом.
            let when = match state {
                State::Active => "used at once".into(),
                State::Held(s) => format!("used in {} min", s.div_ceil(60)),
                State::Waiting => format!("waits for: out approve {} {id}", self.channel),
            };
            core.owner.notice(&format!(
                "{}: new address {id} at {host}, {when}; to forbid: out deny {} {id}",
                self.channel, self.channel
            ));
        }
        Ok((id, state, new))
    }

    pub fn state(&self, d: &Dynamic, id: &str) -> Option<State> {
        self.with(|l| l.targets.get(id).map(|t| t.state(d, unix())))
    }

    pub fn url(&self, id: &str) -> Option<String> {
        self.with(|l| l.targets.get(id).map(|t| t.url.clone()))
    }

    /// `false` — такого нет.
    pub fn remove(&self, id: &str) -> Result<bool, Denied> {
        self.check()?;
        self.with(|list| {
            if !list.targets.contains_key(id) {
                return Ok(false);
            }
            self.change(list, |l| {
                l.targets.remove(id);
            })?;
            Ok(true)
        })
    }

    /// Владелец разрешил адрес или снял запрет с хоста.
    pub fn approve(&self, what: &str) -> Result<String, String> {
        self.check().map_err(|d| d.why)?;
        self.with(|list| {
            if what.contains('.') {
                let what = &what.to_ascii_lowercase();
                if !list.denied.contains(what) {
                    return Err(format!("{what} is not denied"));
                }
                self.change(list, |l| {
                    l.denied.remove(what);
                })
                .map_err(|d| d.why)?;
                return Ok(format!("{what} may be added again"));
            }
            let host = host_of(list.targets.get(what).ok_or("no such address")?);
            self.change(list, |l| {
                if let Some(t) = l.targets.get_mut(what) {
                    t.approved = true;
                }
            })
            .map_err(|d| d.why)?;
            Ok(format!("{what} at {host} is approved"))
        })
    }

    /// Владелец запретил: хост целиком, со всеми его адресами. Возвращает и
    /// номера удалённых.
    pub fn deny(&self, what: &str) -> Result<(String, Vec<String>), String> {
        self.check().map_err(|d| d.why)?;
        self.with(|list| {
            let host = if what.contains('.') {
                // Адреса хранятся строчными: иначе запрет ничего бы не запретил.
                what.to_ascii_lowercase()
            } else {
                host_of(list.targets.get(what).ok_or("no such address")?)
            };
            let removed: Vec<String> = list
                .targets
                .iter()
                .filter(|(_, t)| host_of(t) == host)
                .map(|(id, _)| id.clone())
                .collect();
            self.change(list, |l| {
                l.targets.retain(|_, t| host_of(t) != host);
                l.denied.insert(host.clone());
            })
            .map_err(|d| d.why)?;
            let text = format!("{host} is denied, {} addresses removed", removed.len());
            Ok((text, removed))
        })
    }

    /// Строки для команды `out`: чего ждёт владелец — первым.
    pub fn status(&self, d: &Dynamic, out: &mut String) {
        if let Some(e) = &self.broken {
            let _ = writeln!(out, "{}: does not work: {e}", self.channel);
            return;
        }
        self.with(|list| {
            let now = unix();
            let _ = writeln!(
                out,
                "{}: {} of {} addresses",
                self.channel,
                list.targets.len(),
                d.total
            );
            let mut rows: Vec<(u8, u64, String)> = list
                .targets
                .iter()
                .map(|(id, t)| {
                    let (rank, state) = match t.state(d, now) {
                        State::Waiting => (0, "waits for approval".into()),
                        State::Held(s) => (1, format!("held for {} min", s.div_ceil(60))),
                        State::Active => (2, "active".to_string()),
                    };
                    (
                        rank,
                        u64::MAX - t.created,
                        format!("  {id} {} {state}", host_of(t)),
                    )
                })
                .collect();
            rows.sort();
            for (_, _, row) in rows.iter().take(MAX_SHOWN) {
                let _ = writeln!(out, "{row}");
            }
            if rows.len() > MAX_SHOWN {
                let _ = writeln!(out, "  ({} more)", rows.len() - MAX_SHOWN);
            }
            for host in list.denied.iter().take(MAX_SHOWN) {
                let _ = writeln!(out, "  denied: {host}");
            }
        });
    }
}

impl Target {
    fn state(&self, d: &Dynamic, now: u64) -> State {
        let left = (self.created + d.hold_s).saturating_sub(now);
        match (self.approved, d.approve) {
            (true, _) => State::Active,
            (false, true) => State::Waiting,
            (false, false) if left > 0 => State::Held(left),
            (false, false) => State::Active,
        }
    }
}

impl List {
    fn text(&self) -> String {
        let mut t = String::from("wsos-out targets\n");
        for host in &self.denied {
            let _ = writeln!(t, "denied {host}");
        }
        for (id, a) in &self.targets {
            let (created, approved) = (a.created, u8::from(a.approved));
            let _ = writeln!(t, "target {id} {created} {approved} {}", a.url);
        }
        t
    }

    fn parse(text: &str) -> Res<List> {
        let mut lines = text.lines();
        if lines.next() != Some("wsos-out targets") {
            return Err("not a list of addresses".into());
        }
        let mut list = List::default();
        for (i, line) in lines.enumerate() {
            let words: Vec<&str> = line.split(' ').collect();
            match words[..] {
                ["denied", host] => {
                    list.denied.insert(host.into());
                }
                ["target", id, created, approved, url]
                    if created.parse::<u64>().is_ok() && valid_url(url).is_some() =>
                {
                    let target = Target {
                        url: url.into(),
                        created: created.parse().unwrap_or(0),
                        approved: approved == "1",
                    };
                    list.targets.insert(id.into(), target);
                }
                _ => return Err(format!("line {}: damaged", i + 2)),
            }
        }
        Ok(list)
    }
}

fn host_of(t: &Target) -> String {
    valid_url(&t.url).map_or_else(String::new, |(_, host)| host)
}

/// Адрес веб-хука и имя его хоста. Только `https://ИМЯ/ПУТЬ`: порт 443, без
/// `имя@`, числовых адресов и `#`. Куда имя указывает, проверяется при каждом
/// соединении (`https::Limits`).
fn valid_url(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("https://")?;
    let (host, path) = match rest.split_once('/') {
        Some((host, path)) => (host, path),
        None => (rest, ""),
    };
    let host = host.to_ascii_lowercase();
    let label = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    let (_, last) = host.rsplit_once('.')?;
    let ok = url.len() <= MAX_URL
        && host.len() <= 253
        && host.split('.').all(label)
        && last.starts_with(|c: char| c.is_ascii_alphabetic())
        && path.bytes().all(|b| b.is_ascii_graphic() && b != b'#');
    ok.then(|| (format!("https://{host}/{path}"), host))
}

/// Буква и 16 случайных шестнадцатеричных цифр.
pub fn random_id(letter: char) -> Result<String, Denied> {
    let mut bytes = [0u8; 8];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Denied::new(503, "no random numbers"))?;
    Ok(format!("{letter}{:016x}", u64::from_be_bytes(bytes)))
}

// ----------------------------------------------------------------- подпись

/// Байты ключа из секрета: `whsec_BASE64`, как у Standard Webhooks, или текст
/// целиком.
pub fn key_bytes(secret: &str) -> Vec<u8> {
    secret
        .strip_prefix("whsec_")
        .and_then(base64_decode)
        .unwrap_or_else(|| secret.as_bytes().to_vec())
}

/// Ключ одного адреса: получатель не подделает чужую подпись.
pub fn target_key(master: &[u8], id: &str) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, master);
    hmac::sign(&key, format!("target:{id}").as_bytes())
        .as_ref()
        .to_vec()
}

/// Ключ в том виде, в каком его вводят библиотеки получателя.
pub fn shown_key(key: &[u8]) -> String {
    format!("whsec_{}", base64_encode(key, true))
}

/// Значение `webhook-signature`.
pub fn signature(key: &[u8], id: &str, at: u64, body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut signed = hmac::Context::with_key(&key);
    signed.update(format!("{id}.{at}.").as_bytes());
    signed.update(body);
    format!("v1,{}", base64_encode(signed.sign().as_ref(), true))
}

#[cfg(test)]
mod tests {
    use super::super::{scratch, test_core};
    use super::*;

    fn rules(extra: &str) -> String {
        format!(
            "[app.shop]\nlisten = 7001\nchannels = [\"hooks\"]\n[channel.hooks]\nto = \"dynamic\"\noverflow = \"queue\"\nsign = \"k\"\nnew_per_day = 3\ntotal = 2\nper_target_day = 5\n{extra}\n"
        )
    }

    fn dynamic(core: &Core) -> &Dynamic {
        match &core.policy.channels[0].kind {
            super::super::policy::Kind::Queue(q) => q.dynamic.as_ref().unwrap(),
            _ => panic!(),
        }
    }

    /// Захваченное приложение не добавит адрес сверх квоты ни перезапуском,
    /// ни удалением старых, ни сменой выпуска.
    #[test]
    fn the_quota_of_new_addresses_survives_restarts_and_removals() {
        let dir = scratch("targets");
        let path = dir.join("hooks").display().to_string();
        let open = || {
            let core = test_core(&dir, &rules(""));
            let targets = Targets::open(path.clone(), "hooks");
            (core, targets)
        };
        let (core, t) = open();
        let d = dynamic(&core);
        let (a, state, new) = t.add(&core, d, "https://A.example.com").unwrap();
        assert!(new && matches!(state, State::Held(s) if s > 590));
        let again = t.add(&core, d, "https://a.example.com/").unwrap();
        assert_eq!((again.0.as_str(), again.2), (a.as_str(), false));
        t.add(&core, d, "https://b.example.com/x?y=1").unwrap();
        let full = t.add(&core, d, "https://c.example.com/").unwrap_err();
        assert_eq!((full.status, full.retry_after), (429, None));
        assert!(t.remove(&a).unwrap() && !t.remove(&a).unwrap());
        t.add(&core, d, "https://c.example.com/").unwrap();
        // Три новых за сутки уже были.
        for _ in 0..2 {
            let (core, t) = open();
            let d = dynamic(&core);
            let list: Vec<String> = t.with(|l| l.targets.keys().cloned().collect());
            if let Some(id) = list.first() {
                t.remove(id).unwrap();
            }
            let over = t.add(&core, d, "https://d.example.com/").unwrap_err();
            assert_eq!(over.status, 429);
            assert!(over.why.contains("daily limit"), "{}", over.why);
        }
        let warnings = core.owner.warnings.lock().unwrap().clone();
        assert_eq!(warnings.len(), 3);
        assert!(
            warnings[1].contains("at b.example.com") && !warnings[1].contains("y=1"),
            "{}",
            warnings[1]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_owner_approves_and_denies() {
        let dir = scratch("approve");
        let core = test_core(&dir, &rules("approve = true"));
        let d = dynamic(&core);
        let path = dir.join("hooks").display().to_string();
        let t = Targets::open(path.clone(), "hooks");
        let (a, state, _) = t.add(&core, d, "https://a.example.com/1").unwrap();
        assert_eq!(state, State::Waiting);
        let mut status = String::new();
        t.status(d, &mut status);
        assert!(
            status.contains("a.example.com waits for approval"),
            "{status}"
        );
        t.approve(&a).unwrap();
        assert_eq!(t.state(d, &a), Some(State::Active));
        let (b, ..) = t.add(&core, d, "https://a.example.com/2").unwrap();
        let (_, mut removed) = t.deny(&b).unwrap();
        removed.sort();
        let mut both = vec![a.clone(), b];
        both.sort();
        assert_eq!(removed, both, "the host with all its addresses");
        // Запрет помнится после перезапуска.
        let t = Targets::open(path.clone(), "hooks");
        let no = t.add(&core, d, "https://a.example.com/3").unwrap_err();
        assert_eq!(no.status, 403);
        assert!(t.approve("b.example.com").is_err() && t.approve(&a).is_err());
        t.approve("a.example.com").unwrap();
        t.deny("A.Example.com").unwrap();
        assert!(t.add(&core, d, "https://a.example.com/3").is_err());
        t.approve("A.example.com").unwrap();
        t.add(&core, d, "https://a.example.com/3").unwrap();

        std::fs::write(&path, "wsos-out targets\ntarget x\n").unwrap();
        let t = Targets::open(path, "hooks");
        assert!(t.broken().unwrap().contains("line 2"));
        assert_eq!(
            t.add(&core, d, "https://a.example.com/")
                .unwrap_err()
                .status,
            503
        );
        assert!(t.deny("a.example.com").is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_plain_https_names_are_addresses() {
        for (url, want) in [
            ("https://a.example.com", "https://a.example.com/"),
            (
                "https://A.Example.com/P?q=1&r",
                "https://a.example.com/P?q=1&r",
            ),
            ("https://xn--e1a.xn--p1ai/x", "https://xn--e1a.xn--p1ai/x"),
        ] {
            assert_eq!(valid_url(url).unwrap().0, want);
        }
        for url in [
            "http://a.example.com/",
            "https://localhost/",
            "https://127.0.0.1/",
            "https://0x7f.1/",
            "https://2130706433/",
            "https://[::1]/",
            "https://a.example.com:8443/",
            "https://a.example.com:443/",
            "https://a.example.com./",
            "https://user@a.example.com/",
            "https://a.example.com?x",
            "https://a.example.com/#x",
            "https://a.example.com/ x",
            "https://a.example.com/\r\nX: y",
            "https://a..com/",
            "https://-a.com/",
            "https:///x",
            "",
        ] {
            assert!(valid_url(url).is_none(), "{url}");
        }
        assert!(valid_url(&format!("https://a.example.com/{}", "x".repeat(2048))).is_none());
    }

    /// Пример из описания Standard Webhooks.
    #[test]
    fn the_signature_is_the_one_of_standard_webhooks() {
        let key = key_bytes("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw");
        let got = signature(
            &key,
            "msg_p5jXN8AQM9LWM0D4loKWxJek",
            1_614_265_330,
            b"{\"test\": 2432232314}",
        );
        assert_eq!(got, "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=");
        assert_eq!(key_bytes("plain"), b"plain");
        let (a, b) = (target_key(b"m", "t1"), target_key(b"m", "t2"));
        assert_ne!(a, b);
        assert_eq!(key_bytes(&shown_key(&a)), a);
    }
}
