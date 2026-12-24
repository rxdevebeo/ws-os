//! Ключи клиентов приложения (`customers` в канале): клиент даёт свой ключ,
//! приложение передаёт его шлюзу и дальше называет только номер клиента.
//! Обратно ключ не отдаётся: взломанная программа украдёт лишь те, что придут
//! при ней. Хост клиента записан вместе с ключом, и на другой ключ не уйдёт.

use super::policy::{self, Channel, Kind, To};
use super::quota::Denied;
use super::{Core, rules, token};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;

/// Имя, под которым ключ клиента стоит в правилах.
pub const NAME: &str = "customer";
/// Часть пути, занятая самим хранилищем.
pub const KEYS: &str = "keys";
const MAX_KEY: usize = 4096;
const FIRST: &str = "wsos-out customers";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Customer {
    /// Свой хост клиента, если канал ведёт на `*.ДОМЕН`.
    pub host: Option<String>,
    pub key: String,
}

type List = BTreeMap<String, Customer>;

/// Хранилища каналов: список и секрет, которым он зашифрован.
#[derive(Default)]
pub struct Customers(Mutex<BTreeMap<String, (String, List)>>);

/// Номер клиента выбирает приложение.
fn is_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id != KEYS
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}

fn is_key(key: &str) -> bool {
    (1..=MAX_KEY).contains(&key.len()) && key.bytes().all(|b| b.is_ascii_graphic())
}

impl Core {
    /// Список канала в памяти; `change` — новый список, если его надо сохранить.
    fn customers<T>(
        &self,
        c: &Channel,
        change: impl FnOnce(&List) -> Result<(T, Option<List>), Denied>,
    ) -> Result<T, Denied> {
        let Kind::Refuse {
            customers: Some((_, seal)),
            ..
        } = &c.kind
        else {
            return Err(Denied::new(404, "this channel has no customers"));
        };
        let fail = |what: &str, e: String| {
            say!("ERROR: {}: {what}: {e}", c.name);
            let name = format!("{}/customers", c.name);
            self.warn_hourly(&name, || format!("{}: {what}: {e}", c.name));
            Denied::new(503, what)
        };
        let secret = self
            .secret(seal)
            .map_err(|e| fail("the key of the customer list is not set", e))?;
        let path = format!("{}/customers-{}", self.state, c.name);
        let label = format!("customers of {}", c.name);
        let save = |list: &List| {
            token::seal(&secret, &label, &text(list))
                .and_then(|data| super::quota::save(&path, &data).map_err(|e| e.to_string()))
                .map_err(|e| fail("the customer list cannot be saved", e))
        };
        let mut all = self.customers.0.lock().unwrap_or_else(|e| e.into_inner());
        let list = match all.get(&c.name) {
            Some((of, list)) if *of == secret => list.clone(),
            // Секрет сменили на ходу: список переходит под новый.
            Some((_, list)) => {
                save(list)?;
                list.clone()
            }
            None => match std::fs::read(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => List::new(),
                Err(e) => return Err(fail("the customer list cannot be read", e.to_string())),
                Ok(data) => token::open(&secret, &label, data)
                    .and_then(|t| parse(&t))
                    .ok_or_else(|| {
                        fail(
                            "the customer list cannot be opened",
                            format!("{path} is damaged or secret {seal} was changed while the gateway was off"),
                        )
                    })?,
            },
        };
        let (out, new) = match change(&list) {
            Ok(done) => done,
            Err(e) => {
                all.insert(c.name.clone(), (secret, list));
                return Err(e);
            }
        };
        let list = match new {
            Some(new) => {
                save(&new)?;
                new
            }
            None => list,
        };
        all.insert(c.name.clone(), (secret, list));
        Ok(out)
    }

    pub fn customer(&self, c: &Channel, id: &str) -> Result<Customer, Denied> {
        self.customers(c, |list| match list.get(id) {
            Some(found) => Ok((found.clone(), None)),
            None => Err(Denied::new(404, "no key of this customer")),
        })
    }

    /// `POST /КАНАЛ/keys`: новый ключ или замена. `true` — клиент новый.
    pub fn add_customer(&self, c: &Channel, body: &[u8]) -> Result<bool, Denied> {
        let Kind::Refuse {
            to,
            customers: Some((max, _)),
            ..
        } = &c.kind
        else {
            return Err(Denied::new(404, "this channel has no customers"));
        };
        let domain = match to {
            To::Any(domain) => Some(domain),
            _ => None,
        };
        let bad = || {
            Denied::new(
                400,
                match domain {
                    Some(d) => format!("a JSON object with \"id\", \"key\" and \"host\" in {d} is expected"),
                    None => "a JSON object with \"id\" and \"key\" is expected".into(),
                },
            )
        };
        let fields = rules::json(body).ok_or_else(bad)?;
        let mut left = fields.len();
        let mut take = |name: &str| {
            let found = fields.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone());
            left -= usize::from(found.is_some());
            found
        };
        let (id, key, host) = (take("id"), take("key"), take("host"));
        let id = id.filter(|id| is_id(id)).ok_or_else(bad)?;
        let key = key.filter(|k| is_key(k)).ok_or_else(bad)?;
        let is_host_right = match (&host, domain) {
            (None, None) => true,
            (Some(h), Some(d)) => policy::host_matches(d, h),
            _ => false,
        };
        if !is_host_right || left != 0 {
            return Err(bad());
        }
        let host = host.map(|h| h.to_ascii_lowercase());
        self.customers(c, |list| {
            let is_new = !list.contains_key(&id);
            if is_new && list.len() >= *max {
                return Err(Denied::new(429, "too many customers: remove unused ones"));
            }
            let mut new = list.clone();
            new.insert(id, Customer { host, key });
            Ok((is_new, Some(new)))
        })
    }

    /// `false` — такого нет.
    pub fn remove_customer(&self, c: &Channel, id: &str) -> Result<bool, Denied> {
        self.customers(c, |list| {
            let mut new = list.clone();
            let is_there = new.remove(id).is_some();
            Ok((is_there, is_there.then_some(new)))
        })
    }

    /// Строки для команды `out`.
    pub fn customers_status(&self, out: &mut String) {
        for c in &self.policy.channels {
            let Kind::Refuse {
                customers: Some((max, _)),
                ..
            } = &c.kind
            else {
                continue;
            };
            let _ = match self.customers(c, |list| Ok((list.len(), None))) {
                Ok(n) => writeln!(out, "{}: keys of {n} of {max} customers", c.name),
                Err(d) => writeln!(out, "{}: does not work: {}", c.name, d.why),
            };
        }
    }
}

fn text(list: &List) -> String {
    let mut out = format!("{FIRST}\n");
    for (id, c) in list {
        let host = c.host.as_deref().unwrap_or("-");
        let _ = writeln!(out, "{id} {host} {}", c.key);
    }
    out
}

fn parse(text: &str) -> Option<List> {
    let mut lines = text.lines();
    lines.next().filter(|l| *l == FIRST)?;
    lines
        .map(|line| {
            let mut words = line.split(' ');
            let (id, host, key) = (words.next()?, words.next()?, words.next()?);
            let host = (host != "-").then(|| host.to_string());
            let key = key.to_string();
            (is_id(id) && words.next().is_none()).then(|| (id.to_string(), Customer { host, key }))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::policy::Policy;
    use super::super::server::Gate;
    use super::super::server::tests::{ask, upstream};
    use super::super::{scratch, test_core};

    fn rules(to: &str, more: &str) -> String {
        format!(
            "[app.a]\nlisten = 7001\nchannels = [\"c\"]\n[channel.c]\nto = \"{to}\"\noverflow = \"refuse\"\ncustomers = 2\nseal = \"s\"\n{more}\n[allow.x]\nchannel = \"c\"\nrequest = \"GET /x\"\n"
        )
    }

    /// Запрос и ответ шлюза.
    fn call(gate: &Gate, line: &str, body: &str) -> String {
        let length = body.len();
        ask(
            gate,
            0,
            &format!("{line} HTTP/1.1\r\nHost: out\r\nContent-Length: {length}\r\n\r\n{body}"),
        )
    }

    #[test]
    fn each_customer_is_served_with_their_own_key() {
        let dir = scratch("customers");
        let ok = |body: &str| {
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len())
        };
        let server = upstream(vec![ok("one"), ok("two"), ok("you sent key-of-b"), ok("new")]);
        let policy = rules(
            &format!("{}/bot{{customer}}", server.url),
            "header = \"X-Key: {}\"\nsecret = \"customer\"",
        );
        let open = || Gate::new(test_core(&dir, &policy), &dir.display().to_string());
        let gate = open();
        // Без секрета список не пишется открытым.
        let add = |gate: &Gate, id: &str, key: &str| {
            call(gate, "POST /c/keys", &format!("{{\"id\":\"{id}\",\"key\":\"{key}\"}}"))
        };
        assert!(add(&gate, "a", "key-of-a").starts_with("HTTP/1.1 503 "));
        std::fs::write(dir.join("secrets/s"), "sealing secret").unwrap();
        assert!(add(&gate, "a", "key-of-a").starts_with("HTTP/1.1 201 "));
        assert!(add(&gate, "b", "key-of-b").starts_with("HTTP/1.1 201 "));
        assert!(add(&gate, "c", "key-of-c").contains("too many customers"));
        assert!(call(&gate, "GET /c/a/x", "").ends_with("one"));

        // Перезапуск: список на томе, ключей в нём не видно.
        let file = std::fs::read(dir.join("customers-c")).unwrap();
        assert!(crate::https::find(&file, b"key-of").is_none());
        let gate = open();
        assert!(call(&gate, "GET /c/b/x", "").ends_with("two"));
        // Ключ из ответа поставщика до программы не доходит.
        let out = call(&gate, "GET /c/b/x", "");
        assert!(out.starts_with("HTTP/1.1 502 ") && !out.contains("key-of-b"), "{out}");
        let out = call(&gate, "GET /c/keys/a", "");
        assert!(out.ends_with("{\"saved\":true}\n") && !out.contains("key-of"), "{out}");
        for (line, code) in [
            ("GET /c/other/x", "404"),
            ("GET /c/keys/other", "404"),
            ("DELETE /c/keys/other", "404"),
            ("GET /c/keys", "405"),
            ("GET /c/a/y", "403"),
            ("GET /c/x", "404"),
        ] {
            let out = call(&gate, line, "");
            assert!(out.starts_with(&format!("HTTP/1.1 {code} ")), "{line}: {out}");
        }
        for body in [
            "{\"id\":\"a\"}",
            "{\"id\":\"keys\",\"key\":\"k\"}",
            "{\"id\":\"a/b\",\"key\":\"k\"}",
            "{\"id\":\"a\",\"key\":\"k\\nid - k\"}",
            "{\"id\":\"a\",\"key\":\"k\",\"host\":\"a.test\"}",
            "{\"id\":\"a\",\"key\":\"k\",\"more\":\"1\"}",
        ] {
            let out = call(&gate, "POST /c/keys", body);
            assert!(out.starts_with("HTTP/1.1 400 "), "{body}: {out}");
        }

        // Новый секрет на ходу: список переходит под него.
        std::fs::write(dir.join("secrets/s"), "another secret").unwrap();
        assert!(add(&gate, "a", "key-new").starts_with("HTTP/1.1 200 "));
        let gate = open();
        assert!(call(&gate, "GET /c/a/x", "").ends_with("new"));
        assert!(gate.status().contains("c: keys of 2 of 2 customers"));
        assert!(call(&gate, "DELETE /c/keys/a", "").starts_with("HTTP/1.1 200 "));
        assert!(call(&gate, "GET /c/a/x", "").starts_with("HTTP/1.1 404 "));

        // Сменили без шлюза: чужой список не затирается.
        std::fs::write(dir.join("secrets/s"), "third secret").unwrap();
        let gate = open();
        let before = std::fs::read(dir.join("customers-c")).unwrap();
        assert!(add(&gate, "a", "k").contains("cannot be opened"));
        assert_eq!(std::fs::read(dir.join("customers-c")).unwrap(), before);
        assert!(gate.status().contains("does not work"));
        let sent = server.requests();
        for (i, key) in ["key-of-a", "key-of-b", "key-of-b", "key-new"].iter().enumerate() {
            assert!(sent[i].starts_with(&format!("GET /bot{key}/x ")), "{}", sent[i]);
            assert!(sent[i].contains(&format!("X-Key: {key}\r\n")), "{}", sent[i]);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Хост записан с ключом: другому хосту домена ключ не уйдёт.
    #[test]
    fn a_customer_has_their_own_host() {
        let dir = scratch("customers-host");
        let gate = Gate::new(
            test_core(&dir, &rules("https://*.shops.test", "secret = \"customer\"")),
            &dir.display().to_string(),
        );
        std::fs::write(dir.join("secrets/s"), "sealing secret").unwrap();
        let add = |host: &str| {
            call(&gate, "POST /c/keys", &format!("{{\"id\":\"a\",\"key\":\"k1\"{host}}}"))
        };
        for bad in ["", ",\"host\":\"evil.test\"", ",\"host\":\"shops.test\"", ",\"host\":\"a.shops.test/x\""] {
            assert!(add(bad).starts_with("HTTP/1.1 400 "), "{bad}");
        }
        assert!(add(",\"host\":\"A.shops.test\"").starts_with("HTTP/1.1 201 "));
        assert!(call(&gate, "GET /c/keys/a", "").contains("\"host\":\"a.shops.test\""));
        // Имени нет, поэтому виден только выбор адреса.
        let out = call(&gate, "GET /c/a/x", "");
        assert!(out.contains("no answer from the provider"), "{out}");
        let out = call(&gate, "GET /c/a/evil.shops.test/x", "");
        assert!(out.starts_with("HTTP/1.1 403 "), "{out}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn mistakes_in_the_rules_are_told() {
        let fails = |text: &str, want: &str| {
            let e = Policy::parse(text).unwrap_err();
            assert!(e.contains(want), "{text}: {e}");
        };
        let good = rules("https://a.test", "secret = \"customer\"");
        assert!(Policy::parse(&good).is_ok());
        assert!(Policy::parse(&rules("https://a.test/{customer}", "")).is_ok());
        fails(&rules("https://a.test", ""), "where the key goes");
        fails(&good.replace("seal = \"s\"\n", ""), "needs seal");
        fails(&good.replace("customers = 2", "customers = 20000"), "1..10000");
        fails(&rules("http://a.test", "secret = \"customer\""), "to is https://");
        fails(&good.replace("secret = \"customer\"", "secret = \"customer\"\ncert = \"x\""), "not for cert");
        let (channel, _) = good.split_once("[allow.x]").unwrap();
        fails(channel, "needs [allow.*] rules");
        let two = good.replace("[channel.c]", "[app.b]\nlisten = 7002\nchannels = [\"c\"]\n[channel.c]");
        fails(&two, "it belongs to one app");
    }
}
