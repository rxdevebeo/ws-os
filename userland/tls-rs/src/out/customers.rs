//! Ключи клиентов приложения (`customers` в канале): клиент даёт свой ключ,
//! приложение передаёт его шлюзу и дальше называет только номер клиента.
//! Обратно ключ не отдаётся: взломанная программа украдёт лишь те, что придут
//! при ней. Хост клиента записан вместе с ключом, и на другой ключ не уйдёт.

use super::policy::{self, Channel, Key, Kind, To, Token};
use super::quota::Denied;
use super::token::{Issued, Refusal};
use super::{Core, rules, token};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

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
    pub kind: Kept,
}

/// Чем служит сохранённый ключ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept {
    /// Уходит с запросом как есть.
    Key,
    /// Refresh token: доступ получают по нему.
    Refresh,
}

/// Токен доступа клиента: только в памяти.
#[derive(Clone)]
struct Access {
    text: String,
    /// Из какого refresh token: новый вход действует сразу.
    of: String,
    since: Instant,
    until: Instant,
}

/// Токен моложе не бросают по 401, как и у общих токенов.
const YOUNG: Duration = Duration::from_secs(60);
/// Очередей за токенами: клиенты одной ждут друг друга.
const LANES: usize = 16;
/// Отказов поставщика в минуту на канал: дальше коды входа не передаются.
/// Настоящий вход отказывает редко, а подобрать код без отказов нельзя.
const REFUSED_CODES: u32 = 30;

type List = BTreeMap<String, Customer>;

/// Хранилища каналов: список и секрет, которым он зашифрован.
#[derive(Default)]
pub struct Customers {
    lists: Mutex<BTreeMap<String, (String, Arc<List>)>>,
    access: Mutex<BTreeMap<(String, String), Access>>,
    lanes: [Mutex<()>; LANES],
    /// Отвергнутые поставщиком коды по каналам: с какого времени и сколько.
    refused: Mutex<BTreeMap<String, (Instant, u32)>>,
    /// Refresh token, который не записался: чей, вместо какого и новый.
    /// Прежний сервер уже отменил.
    unsaved: Mutex<BTreeMap<(String, String), (String, String)>>,
}

impl Customers {
    /// Место под отказ на этот код; `None` — отказы канала в эту минуту
    /// исчерпаны. Занимается до обмена: иначе коды, посланные разом, прошли бы
    /// все, пока ни один ответ не пришёл.
    fn attempt(&self, channel: &str) -> Option<Instant> {
        let mut all = lock(&self.refused);
        // Каналов — сколько в правилах.
        let entry = all.entry(channel.into()).or_insert((Instant::now(), 0));
        if entry.0.elapsed() >= Duration::from_secs(60) {
            *entry = (Instant::now(), 0);
        }
        (entry.1 < REFUSED_CODES).then(|| {
            entry.1 += 1;
            entry.0
        })
    }

    /// Код не отвергнут: место из [`Self::attempt`] свободно, если минута та же.
    fn not_refused(&self, channel: &str, minute: Instant) {
        if let Some(entry) = lock(&self.refused).get_mut(channel).filter(|e| e.0 == minute) {
            entry.1 -= 1;
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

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
        let mut all = lock(&self.customers.lists);
        let list = match all.get(&c.name) {
            Some((of, list)) if *of == secret => list.clone(),
            // Секрет сменили на ходу: список переходит под новый.
            Some((_, list)) => {
                save(list)?;
                list.clone()
            }
            None => Arc::new(match std::fs::read(&path) {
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
            }),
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
                Arc::new(new)
            }
            None => list,
        };
        all.insert(c.name.clone(), (secret, list));
        Ok(out)
    }

    pub fn customer(&self, c: &Channel, id: &str) -> Result<Customer, Denied> {
        let mut found = self.customers(c, |list| match list.get(id) {
            Some(found) => Ok((found.clone(), None)),
            None => Err(Denied::new(404, "no key of this customer")),
        })?;
        if let Some((old, new)) = lock(&self.customers.unsaved).get(&(c.name.clone(), id.to_string()))
            && *old == found.key
        {
            found.key = new.clone();
        }
        Ok(found)
    }

    /// Правило, по которому клиенты канала входят сами.
    fn sign_in(&self, c: &Channel) -> Option<&Token> {
        match c.auth.as_ref()?.key {
            Key::Token(i) => self.policy.tokens.get(i),
            Key::Secret(_) => None,
        }
    }

    /// Ключ для запроса: сохранённый либо токен доступа по refresh token.
    pub fn customer_key(&self, c: &Channel, id: &str, own: &Customer) -> Result<String, Denied> {
        let (Kept::Refresh, Some(rule)) = (own.kind, self.sign_in(c)) else {
            return Ok(own.key.clone());
        };
        let name = (c.name.clone(), id.to_string());
        let valid = |of: &str| {
            lock(&self.customers.access)
                .get(&name)
                .filter(|a| a.of == of && Instant::now() < a.until)
                .map(|a| a.text.clone())
        };
        if let Some(text) = valid(&own.key) {
            return Ok(text);
        }
        let lane = id.bytes().fold(0usize, |n, b| n.wrapping_mul(31) + usize::from(b)) % LANES;
        let _turn = lock(&self.customers.lanes[lane]);
        // Пока ждали, токен обновил другой запрос, и refresh token мог смениться.
        // Хост запроса уже выбран: ключ, сохранённый с другим хостом, туда не идёт.
        let changed = || Denied::new(409, "the key of this customer has changed").retry(1);
        let asked = own;
        let own = self.customer(c, id)?;
        if own.host != asked.host {
            return Err(changed());
        }
        if own.kind != Kept::Refresh {
            return Ok(own.key);
        }
        if let Some(text) = valid(&own.key) {
            return Ok(text);
        }
        // Пока идёт запрос к поставщику, клиент может войти заново или другой
        // клиент — занять номер: его запись не трогают. На томе может лежать и
        // прежний токен, если новый не записался.
        let stored = lock(&self.customers.unsaved).get(&name).map(|(old, _)| old.clone());
        let is_same = |now: Option<&Customer>| {
            now.is_some_and(|now| {
                now.kind == own.kind
                    && now.host == own.host
                    && (now.key == own.key || stored.as_ref() == Some(&now.key))
            })
        };
        let fields = [("grant_type", "refresh_token"), ("refresh_token", own.key.as_str())];
        match self.issue(rule, &fields) {
            Ok(got) => {
                let mut kept = own.key.clone();
                if let Some(new) = got.refresh.as_ref().filter(|new| **new != own.key) {
                    kept = new.clone();
                    let mut old = None;
                    let saved = self.customers(c, |list| {
                        if !is_same(list.get(id)) {
                            return Ok((false, None));
                        }
                        let mut list = list.clone();
                        if let Some(own) = list.get_mut(id) {
                            old = Some(std::mem::replace(&mut own.key, new.clone()));
                        }
                        Ok((true, Some(list)))
                    });
                    // Не записалось — владельцу уже сказано; токен хотя бы в
                    // памяти, а записать попробует следующее обновление.
                    let mut unsaved = lock(&self.customers.unsaved);
                    match (&saved, old) {
                        (Err(_), Some(old)) => unsaved.insert(name.clone(), (old, new.clone())),
                        (Err(_), None) => None,
                        (Ok(_), _) => unsaved.remove(&name),
                    };
                    drop(unsaved);
                    if matches!(saved, Ok(false)) {
                        return Err(changed());
                    }
                }
                self.keep_access(name, &got, kept);
                Ok(got.access)
            }
            Err(Refusal::Refused(e)) => {
                say!("{}: customer {id}: {e}: must sign in again", c.name);
                let is_removed = self.customers(c, |list| {
                    let mut new = list.clone();
                    let is_removed = is_same(list.get(id)) && new.remove(id).is_some();
                    Ok((is_removed, is_removed.then_some(new)))
                })?;
                if !is_removed {
                    return Err(changed());
                }
                lock(&self.customers.access).remove(&name);
                Err(Denied::new(401, "the customer must sign in again"))
            }
            // Ключ остаётся: после ошибки в секрете приложения иначе пропали
            // бы ключи всех клиентов, по одному на запрос.
            Err(Refusal::Rejected(e)) => {
                self.warn_hourly(&format!("{}/rejected", c.name), || {
                    format!(
                        "{}: the provider refuses to renew tokens: {e}. Check client_id and the secret of the token; the keys of customers are kept",
                        c.name
                    )
                });
                Err(Denied::new(502, "no token from the provider").retry(60))
            }
            Err(Refusal::Failed(e)) => {
                say!("{}: customer {id}: {e}", c.name);
                Err(Denied::new(502, "no token from the provider").retry(5))
            }
        }
    }

    fn keep_access(&self, name: (String, String), got: &Issued, of: String) {
        let now = Instant::now();
        let access = Access {
            text: got.access.clone(),
            of,
            since: now,
            until: now + Duration::from_secs(got.life - (got.life / 8).min(60)),
        };
        lock(&self.customers.access).insert(name, access);
    }

    /// Поставщик ответил 401: следующий запрос клиента возьмёт новый токен.
    pub fn customer_unauthorized(&self, c: &Channel, id: &str) {
        let mut all = lock(&self.customers.access);
        let name = (c.name.clone(), id.to_string());
        if all.get(&name).is_some_and(|a| a.since.elapsed() >= YOUNG) {
            all.remove(&name);
        }
    }

    /// `POST /КАНАЛ/keys`: новый ключ или замена. `true` — клиент новый; второе —
    /// `id_token`, если клиент вошёл через поставщика.
    pub fn add_customer(&self, c: &Channel, body: &[u8]) -> Result<(bool, Option<String>), Denied> {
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
        let rule = self.sign_in(c);
        let bad = || {
            let key = match rule {
                Some(_) => "\"code\" and \"redirect_uri\"",
                None => "\"key\"",
            };
            let host = domain.map_or(String::new(), |d| format!(", \"host\" in {d}"));
            Denied::new(400, format!("a JSON object with \"id\", {key}{host} is expected"))
        };
        let fields = rules::json(body).ok_or_else(bad)?;
        let mut left = fields.len();
        let mut take = |name: &str| {
            let found = fields.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone());
            left -= usize::from(found.is_some());
            found
        };
        let (id, host) = (take("id"), take("host"));
        let id = id.filter(|id| is_id(id)).ok_or_else(bad)?;
        let key = take(if rule.is_some() { "code" } else { "key" });
        let key = key.filter(|k| is_key(k)).ok_or_else(bad)?;
        let (redirect, verifier) = match rule {
            Some(_) => (take("redirect_uri"), take("code_verifier")),
            None => (None, None),
        };
        if rule.is_some() && redirect.is_none() {
            return Err(bad());
        }
        let is_host_right = match (&host, domain) {
            (None, None) => true,
            (Some(h), Some(d)) => policy::host_matches(d, h),
            _ => false,
        };
        if !is_host_right || left != 0 {
            return Err(bad());
        }
        let host = host.map(|h| h.to_ascii_lowercase());
        let room = |list: &List| {
            let is_new = !list.contains_key(&id);
            if is_new && list.len() >= *max {
                return Err(Denied::new(429, "too many customers: remove unused ones"));
            }
            Ok(is_new)
        };
        let mut own = Customer { host, key, kind: Kept::Key };
        let mut id_token = None;
        let mut got = None;
        if let Some(rule) = rule {
            // Код годится один раз: место проверяется до обмена.
            self.customers(c, |list| Ok((room(list)?, None)))?;
            let Some(minute) = self.customers.attempt(&c.name) else {
                return Err(Denied::new(429, "too many refused codes: try again in a minute"));
            };
            let mut fields = vec![
                ("grant_type", "authorization_code"),
                ("code", own.key.as_str()),
                ("redirect_uri", redirect.as_deref().unwrap_or("")),
            ];
            fields.extend(verifier.as_deref().map(|v| ("code_verifier", v)));
            let answer = self.issue(rule, &fields);
            // Программа могла прислать и негодный запрос: он в счёт, а ошибка
            // в секрете приложения — не подбор кода.
            let is_guess = match &answer {
                Err(Refusal::Refused(_)) => true,
                Err(Refusal::Rejected(e)) => {
                    !matches!(e.as_str(), "invalid_client" | "unauthorized_client" | "incorrect_client_credentials")
                }
                _ => false,
            };
            if !is_guess {
                self.customers.not_refused(&c.name, minute);
            }
            let new = answer.map_err(|e| match e {
                Refusal::Refused(e) => {
                    Denied::new(400, format!("the provider refused the code: {e}"))
                }
                Refusal::Rejected(e) => {
                    say!("{}: sign-in: {e}", c.name);
                    Denied::new(502, format!("the provider refused the request: {e}"))
                }
                Refusal::Failed(e) => {
                    say!("{}: sign-in: {e}", c.name);
                    Denied::new(502, "no token from the provider")
                }
            })?;
            id_token = new.id_token.clone();
            (own.key, own.kind) = match &new.refresh {
                Some(refresh) => (refresh.clone(), Kept::Refresh),
                None => (new.access.clone(), Kept::Key),
            };
            got = Some(new);
        }
        let kept = own.key.clone();
        let is_new = self.customers(c, |list| {
            let is_new = room(list)?;
            let mut new = list.clone();
            new.insert(id.clone(), own);
            Ok((is_new, Some(new)))
        })?;
        if let Some(got) = got.filter(|got| got.refresh.is_some()) {
            self.keep_access((c.name.clone(), id), &got, kept);
        }
        Ok((is_new, id_token))
    }

    /// `false` — такого нет.
    pub fn remove_customer(&self, c: &Channel, id: &str) -> Result<bool, Denied> {
        lock(&self.customers.access).remove(&(c.name.clone(), id.to_string()));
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
        let kind = match c.kind {
            Kept::Key => "key",
            Kept::Refresh => "refresh",
        };
        let _ = writeln!(out, "{id} {host} {kind} {}", c.key);
    }
    out
}

fn parse(text: &str) -> Option<List> {
    let mut lines = text.lines();
    lines.next().filter(|l| *l == FIRST)?;
    lines
        .map(|line| {
            let mut words = line.split(' ');
            let (id, host) = (words.next()?, words.next()?);
            let kind = match words.next()? {
                "key" => Kept::Key,
                "refresh" => Kept::Refresh,
                _ => return None,
            };
            let key = words.next()?;
            let host = (host != "-").then(|| host.to_string());
            let key = key.to_string();
            (is_id(id) && words.next().is_none()).then(|| (id.to_string(), Customer { host, key, kind }))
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

    /// Код меняет шлюз; программа видит только `id_token`.
    #[test]
    fn refused_codes_are_counted_by_channel() {
        use super::{Customers, REFUSED_CODES};
        let c = Customers::default();
        // Все посланы разом, ответов ещё нет: лишних уже не пускают.
        let sent: Vec<_> = (0..REFUSED_CODES).filter_map(|_| c.attempt("a")).collect();
        assert_eq!(sent.len() as u32, REFUSED_CODES);
        assert!(c.attempt("a").is_none() && c.attempt("b").is_some());
        // Один оказался годным: место — следующему, и только одному.
        c.not_refused("a", sent[0]);
        assert!(c.attempt("a").is_some() && c.attempt("a").is_none());
        // Ответ из прошлой минуты нынешнюю не трогает.
        let old = sent[0].checked_sub(std::time::Duration::from_secs(61)).unwrap();
        c.not_refused("a", old);
        assert!(c.attempt("a").is_none());
    }

    /// Поставщик вернул присланное внутри своей ошибки.
    #[test]
    fn an_echoed_code_does_not_reach_the_program() {
        let dir = scratch("customers-code-echo");
        let refused = |error: &str| {
            let body = format!("{{\"error\":\"{error}\"}}");
            format!("HTTP/1.1 400 -\r\nContent-Length: {}\r\n\r\n{body}", body.len())
        };
        let echoes = ["invalid_grant:co/de-1", "invalid_grant:co%2fde-1", "bad:veri-1", "bad:client%20secret"];
        let mut answers: Vec<_> = echoes.iter().map(|e| refused(e)).collect();
        // Слово из `grant_type` — не тайна.
        answers.push(refused("no_authorization_code"));
        let tokens = upstream(answers);
        let policy = format!(
            "[token.t]\ngrant = \"authorization_code\"\nurl = \"{}/token\"\nclient_id = \"app\"\nsecret = \"k\"\n{}",
            tokens.url,
            rules("https://a.test", "token = \"t\"")
        );
        std::fs::create_dir_all(dir.join("secrets")).unwrap();
        for (name, text) in [("k", "client secret"), ("s", "sealing secret")] {
            std::fs::write(dir.join("secrets").join(name), text).unwrap();
        }
        let gate = Gate::new(test_core(&dir, &policy), &dir.display().to_string());
        let body = "{\"id\":\"u1\",\"code\":\"co/de-1\",\"redirect_uri\":\"https://me.test/back\",\"code_verifier\":\"veri-1\"}";
        for echo in echoes {
            let out = call(&gate, "POST /c/keys", body);
            assert!(out.contains("HTTP 400") && !out.contains(echo), "{out}");
        }
        let out = call(&gate, "POST /c/keys", body);
        assert!(out.contains("no_authorization_code"), "{out}");
        tokens.requests();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn customers_sign_in_through_the_gateway() {
        let dir = scratch("customers-code");
        let json = |status: u16, body: &str| {
            format!("HTTP/1.1 {status} -\r\nContent-Length: {}\r\n\r\n{body}", body.len())
        };
        let tokens = upstream(vec![
            json(400, "{\"error\":\"invalid_grant\"}"),
            json(200, "{\"access_token\":\"acc-1\",\"refresh_token\":\"ref-1\",\"expires_in\":3600,\"id_token\":\"who.is.it\"}"),
            // После перезапуска: новый доступ и новый refresh token.
            json(200, "{\"access_token\":\"acc-2\",\"refresh_token\":\"ref-2\",\"expires_in\":3600}"),
            json(500, ""),
            // Ошибка в секрете приложения: ключ клиента ни при чём.
            json(401, "{\"error\":\"invalid_client\"}"),
            json(403, "blocked"),
            json(400, "{\"error\":\"invalid_grant\"}"),
            // Без refresh token: доступ постоянный.
            json(200, "{\"access_token\":\"acc-3\"}"),
        ]);
        let api = upstream(vec![json(200, "1"), json(200, "2"), json(200, "3"), json(200, "4")]);
        let policy = format!(
            "[token.t]\ngrant = \"authorization_code\"\nurl = \"{}/token\"\nclient_id = \"app\"\nsecret = \"k\"\n{}",
            tokens.url,
            rules(&api.url, "token = \"t\"")
        );
        for (name, text) in [("k", "client secret"), ("s", "sealing secret")] {
            std::fs::create_dir_all(dir.join("secrets")).unwrap();
            std::fs::write(dir.join("secrets").join(name), text).unwrap();
        }
        let open = || Gate::new(test_core(&dir, &policy), &dir.display().to_string());
        let gate = open();
        let sign = |gate: &Gate, code: &str| {
            let body = format!("{{\"id\":\"u1\",\"code\":\"{code}\",\"redirect_uri\":\"https://me.test/back\",\"code_verifier\":\"v1\"}}");
            call(gate, "POST /c/keys", &body)
        };
        let out = sign(&gate, "bad");
        assert!(out.starts_with("HTTP/1.1 400 ") && out.contains("invalid_grant"), "{out}");
        assert!(call(&gate, "POST /c/keys", "{\"id\":\"u1\",\"key\":\"k\"}").contains("redirect_uri"));
        let out = sign(&gate, "code-1");
        assert!(out.ends_with("{\"saved\":true,\"id_token\":\"who.is.it\"}\n"), "{out}");
        // Запрещённый путь токена не трогает, разрешённый берёт его из памяти.
        assert!(call(&gate, "GET /c/u1/y", "").starts_with("HTTP/1.1 403 "));
        assert!(call(&gate, "GET /c/u1/x", "").ends_with("\r\n1"));

        let gate = open();
        assert!(call(&gate, "GET /c/u1/x", "").ends_with("\r\n2"));
        assert!(call(&gate, "GET /c/u1/x", "").ends_with("\r\n3"));
        let gate = open();
        let out = call(&gate, "GET /c/u1/x", "");
        assert!(out.starts_with("HTTP/1.1 502 "), "{out}");
        for _ in 0..2 {
            let out = call(&gate, "GET /c/u1/x", "");
            assert!(out.starts_with("HTTP/1.1 502 ") && out.contains("Retry-After: 60"), "{out}");
        }
        // Доступ отозван у поставщика.
        let out = call(&gate, "GET /c/u1/x", "");
        assert!(out.starts_with("HTTP/1.1 401 ") && out.contains("must sign in again"), "{out}");
        assert!(call(&gate, "GET /c/u1/x", "").starts_with("HTTP/1.1 404 "));
        assert!(sign(&gate, "code-2").starts_with("HTTP/1.1 201 "));
        let gate = open();
        assert!(call(&gate, "GET /c/u1/x", "").ends_with("\r\n4"));

        let sent = tokens.bodies();
        let app = "client_id=app&client_secret=client%20secret&";
        let code = |c: &str| format!("{app}grant_type=authorization_code&code={c}&redirect_uri=https%3A%2F%2Fme.test%2Fback&code_verifier=v1");
        let refresh = |r: &str| format!("{app}grant_type=refresh_token&refresh_token={r}");
        assert_eq!(
            sent,
            [code("bad"), code("code-1"), refresh("ref-1"), refresh("ref-2"), refresh("ref-2"), refresh("ref-2"), refresh("ref-2"), code("code-2")]
        );
        for (request, access) in api.requests().iter().zip(["acc-1", "acc-2", "acc-2", "acc-3"]) {
            assert!(request.contains(&format!("Authorization: Bearer {access}\r\n")), "{request}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Поставщик вернул секрет приложения в тексте ошибки: программа его не
    /// увидит.
    #[test]
    fn the_secret_of_the_app_is_not_shown_in_a_refusal() {
        let dir = scratch("customers-echo");
        let json = |body: &str| {
            format!("HTTP/1.1 400 -\r\nContent-Length: {}\r\n\r\n{body}", body.len())
        };
        let tokens = upstream(vec![
            json("{\"error\":\"bad:s3+cret\"}"),
            json("{\"error\":\"bad:s3%2Bcret\"}"),
            json("{\"error\":\"slow_down\"}"),
        ]);
        let policy = format!(
            "[token.t]\ngrant = \"authorization_code\"\nurl = \"{}/token\"\nclient_id = \"app\"\nsecret = \"k\"\n{}",
            tokens.url,
            rules("http://127.0.0.1:1", "token = \"t\"")
        );
        std::fs::create_dir_all(dir.join("secrets")).unwrap();
        for (name, text) in [("k", "s3+cret\n"), ("s", "sealing secret")] {
            std::fs::write(dir.join("secrets").join(name), text).unwrap();
        }
        let gate = Gate::new(test_core(&dir, &policy), &dir.display().to_string());
        let body = "{\"id\":\"u1\",\"code\":\"c\",\"redirect_uri\":\"https://me.test/back\"}";
        for want in ["HTTP 400", "HTTP 400", "slow_down"] {
            let out = call(&gate, "POST /c/keys", body);
            assert!(out.starts_with("HTTP/1.1 502 ") && out.contains(want), "{out}");
            assert!(!out.contains("cret"), "{out}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Новый refresh token не записался: прежний отменён, работает новый.
    #[test]
    fn an_unsaved_refresh_token_stays_in_memory() {
        let dir = scratch("customers-unsaved");
        let json = |body: &str| format!("HTTP/1.1 200 -\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        let pair = |n: u32| {
            json(&format!("{{\"access_token\":\"acc-{n}\",\"refresh_token\":\"ref-{n}\",\"expires_in\":3600}}"))
        };
        let tokens = upstream((1..=4).map(pair).collect());
        let api = upstream((1..=3).map(|n| json(&n.to_string())).collect());
        let policy = format!(
            "[token.t]\ngrant = \"authorization_code\"\nurl = \"{}/token\"\nclient_id = \"app\"\nsecret = \"k\"\n{}",
            tokens.url,
            rules(&api.url, "token = \"t\"")
        );
        std::fs::create_dir_all(dir.join("secrets")).unwrap();
        for name in ["k", "s"] {
            std::fs::write(dir.join("secrets").join(name), "secret").unwrap();
        }
        let gate = Gate::new(test_core(&dir, &policy), &dir.display().to_string());
        let body = "{\"id\":\"u1\",\"code\":\"c\",\"redirect_uri\":\"https://me.test/back\",\"code_verifier\":\"v1\"}";
        assert!(call(&gate, "POST /c/keys", body).starts_with("HTTP/1.1 201 "));
        let blocked = dir.join("customers-c.new");
        std::fs::create_dir(&blocked).unwrap();
        for n in 1..=3 {
            if n == 3 {
                std::fs::remove_dir(&blocked).unwrap();
            }
            super::lock(&gate.core.customers.access).clear();
            assert!(call(&gate, "GET /c/u1/x", "").ends_with(&format!("\r\n{n}")));
        }
        let sent = tokens.bodies();
        for (body, want) in sent[1..].iter().zip(["ref-1", "ref-2", "ref-3"]) {
            assert!(body.ends_with(&format!("refresh_token={want}")), "{body}");
        }
        // Место появилось — записан последний.
        assert!(super::lock(&gate.core.customers.unsaved).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Пока обновлялся токен, под тем же номером вошёл другой: его ключ не
    /// заменяют и не удаляют, а запрос с прежним хостом его не получает.
    #[test]
    fn a_refresh_does_not_touch_a_new_sign_in() {
        use super::{Customer, Kept, List};
        use std::io::{Read, Write};
        use std::sync::Arc;
        let dir = scratch("customers-race");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let policy = format!(
            "[token.t]\ngrant = \"authorization_code\"\nurl = \"http://{}/token\"\nclient_id = \"app\"\nsecret = \"k\"\n{}",
            listener.local_addr().unwrap(),
            rules("https://*.shops.test", "token = \"t\"")
        );
        std::fs::create_dir_all(dir.join("secrets")).unwrap();
        for name in ["k", "s"] {
            std::fs::write(dir.join("secrets").join(name), "secret").unwrap();
        }
        let core = Arc::new(test_core(&dir, &policy));
        let own = |key: &str, host: &str| Customer {
            host: Some(host.into()),
            key: key.into(),
            kind: Kept::Refresh,
        };
        let put = |core: &super::Core, own: Customer| {
            let list = List::from([("u1".to_string(), own)]);
            core.customers(&core.policy.channels[0], |_| Ok(((), Some(list)))).unwrap();
        };
        let (first, second) = (own("ref-1", "a.shops.test"), own("ref-b", "b.shops.test"));
        let answers = [
            "HTTP/1.1 200 -\r\nContent-Length: 43\r\n\r\n{\"access_token\":\"acc\",\"refresh_token\":\"r2\"}",
            "HTTP/1.1 400 -\r\nContent-Length: 25\r\n\r\n{\"error\":\"invalid_grant\"}",
        ];
        let provider = std::thread::spawn({
            let (core, second) = (core.clone(), second.clone());
            move || {
                for answer in answers {
                    let (mut stream, _) = listener.accept().unwrap();
                    let _ = stream.read(&mut [0; 4096]).unwrap();
                    put(&core, second.clone());
                    stream.write_all(answer.as_bytes()).unwrap();
                }
            }
        });
        let c = &core.policy.channels[0];
        for _ in answers {
            put(&core, first.clone());
            assert_eq!(core.customer_key(c, "u1", &first).unwrap_err().status, 409);
            assert_eq!(core.customer(c, "u1").unwrap(), second);
        }
        provider.join().unwrap();
        // Ключ сменился ещё до обновления: к поставщику не ходят.
        assert_eq!(core.customer_key(c, "u1", &first).unwrap_err().status, 409);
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
        // Хост `*.` называет приложение: общий секрет туда не идёт.
        let open = |more: &str| rules("https://*.a.test", more);
        assert!(Policy::parse(&open("secret = \"customer\"")).is_ok());
        fails(&open("secret = \"customer\"\nheaders = [\"X-Partner: {shared}\"]"), "a shared secret would go");
        let filled = |key: &str| {
            open("secret = \"customer\"").replace("\"GET /x\"", "\"POST /x\"")
                + &format!("body = \"json\"\nfields = [\"token\"]\nvalues = [\"token={{{key}}}\"]\nper_day = 5\n")
        };
        Policy::parse(&filled("customer")).unwrap();
        fails(&filled("shared"), "a shared secret in values");
        fails(&open("secret = \"shared\"\nheaders = [\"X-Key: {customer}\"]"), "a shared secret would go");
        fails(&good.replace("customers = 2", "customers = 20000"), "1..10000");
        fails(&rules("http://a.test", "secret = \"customer\""), "to is https://");
        fails(&good.replace("secret = \"customer\"", "secret = \"customer\"\ncert = \"x\""), "not for cert");
        let (channel, _) = good.split_once("[allow.x]").unwrap();
        fails(channel, "needs [allow.*] rules");
        let two = good.replace("[channel.c]", "[app.b]\nlisten = 7002\nchannels = [\"c\"]\n[channel.c]");
        fails(&two, "it belongs to one app");
        let code = "[token.t]\ngrant = \"authorization_code\"\nurl = \"https://a.test/t\"\nclient_id = \"app\"\nsecret = \"k\"\n";
        let signs = format!("{code}{}", rules("https://a.test", "token = \"t\""));
        assert!(Policy::parse(&signs).is_ok());
        fails(&signs.replace("customers = 2\nseal = \"s\"\n", ""), "go together");
        fails(&signs.replace("authorization_code", "client_credentials"), "go together");
    }
}
