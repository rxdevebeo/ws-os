//! Канал `queue`: сообщение принято, когда оно на томе, а уходит позже, с
//! повторами. Доставка «хотя бы раз»: повтор получатель узнаёт по ключу
//! идемпотентности.
//!
//! Файл на сообщение, имя — порядковый номер. У каждого адреса своя очередь
//! и своя пауза: молчащий получатель не держит остальных.
//!
//! В канал с постоянным адресом могут писать несколько программ, и любая из
//! них бывает взломана. Тогда очередь, пауза, место и пределы — свои у каждой,
//! а ключ идемпотентности уходит получателю с её именем: чужой ключ нельзя
//! занять ни здесь, ни у получателя.

use super::policy::{self, Dynamic, Kind};
use super::quota::{Charge, Denied, Spend};
use super::sink::{backoff, is_final};
use super::targets::{self, State, Targets};
use super::{Core, unix};
use crate::https::{Limits, Res};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Запрос к получателю — не дольше.
const DEADLINE: Duration = Duration::from_secs(30);
/// Предел канала исчерпан: проверить снова.
const LIMIT_PAUSE: Duration = Duration::from_secs(60);
/// `Retry-After` получателя слушаем, но не дольше.
const MAX_RETRY_AFTER: u64 = 3600;

struct Message {
    id: String,
    created: u64,
    /// Место на томе.
    size: u64,
    /// Файл записан: до этого не отправляется.
    stored: bool,
    attempts: u32,
    not_before: Instant,
    /// Место в квотах уже занято.
    charged: bool,
    busy: bool,
}

/// Очередь одного адреса или одной программы общего канала.
struct Peer {
    messages: BTreeMap<u64, Message>,
    failures: u32,
    not_before: Instant,
    /// Отправляется сейчас.
    busy: usize,
    /// Когда обслужен: очередь у того, кто ждёт дольше.
    served: u64,
}

struct Table {
    /// Номер адреса (`targets.rs`); у постоянного — имя программы, а если
    /// она в канале одна — пусто.
    peers: BTreeMap<String, Peer>,
    count: usize,
    bytes: u64,
    next: u64,
    turn: u64,
    /// Предел канала исчерпан.
    paused_until: Instant,
    /// Не доставлено и удалено, о чём владелец ещё не знает.
    refused: u64,
    /// Последний код отказа.
    status: u16,
    expired: u64,
}

pub struct Queue {
    /// Номер канала в правилах.
    pub channel: usize,
    dir: PathBuf,
    table: Mutex<Table>,
    wake: Condvar,
    pub targets: Option<Targets>,
    broken: Option<String>,
}

/// Что принять в очередь.
pub struct Incoming<'a> {
    /// Ключ идемпотентности программы.
    pub key: Option<&'a str>,
    pub kind: &'a str,
    /// Заголовки, разрешённые в `forward`.
    pub headers: Vec<(&'a str, String)>,
    pub body: &'a [u8],
}

/// Взятое в отправку.
struct Job {
    target: String,
    seq: u64,
    id: String,
}

struct Stored {
    id: String,
    target: String,
    created: u64,
    kind: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn encode(id: &str, target: &str, created: u64, m: &Incoming) -> Vec<u8> {
    let mut head = format!(
        "id {id}\ntarget {target}\ncreated {created}\ntype {}\n",
        m.kind
    );
    for (name, value) in &m.headers {
        let _ = writeln!(head, "header {name}: {value}");
    }
    head.push('\n');
    let mut out = head.into_bytes();
    out.extend_from_slice(m.body);
    out
}

fn decode(data: &[u8]) -> Option<Stored> {
    let end = crate::https::find(data, b"\n\n")?;
    let head = std::str::from_utf8(&data[..end]).ok()?;
    let mut lines = head.lines();
    let mut field = |name: &str| Some(lines.next()?.strip_prefix(name)?.to_string());
    let (id, target) = (field("id ")?, field("target ")?);
    let (created, kind) = (field("created ")?.parse().ok()?, field("type ")?);
    let headers = lines
        .map(|l| {
            let (name, value) = l.strip_prefix("header ")?.split_once(": ")?;
            Some((name.to_string(), value.to_string()))
        })
        .collect::<Option<_>>()?;
    Some(Stored {
        id,
        target,
        created,
        kind,
        headers,
        body: data[end + 2..].to_vec(),
    })
}

/// Ключ идемпотентности: он же — номер сообщения у получателя.
fn is_key(key: &str) -> bool {
    (1..=64).contains(&key.len())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

impl Peer {
    fn new() -> Peer {
        Peer {
            messages: BTreeMap::new(),
            failures: 0,
            not_before: Instant::now(),
            busy: 0,
            served: 0,
        }
    }
}

impl Table {
    fn remove(&mut self, target: &str, seq: u64) -> Option<Message> {
        let peer = self.peers.get_mut(target)?;
        let m = peer.messages.remove(&seq)?;
        self.count -= 1;
        self.bytes -= m.size;
        if peer.messages.is_empty() && peer.busy == 0 && peer.failures == 0 {
            self.peers.remove(target);
        }
        Some(m)
    }
}

impl Queue {
    /// Читает оставшееся с прошлого запуска.
    pub fn open(core: &Core, channel: usize, state: &str) -> Queue {
        let c = &core.policy.channels[channel];
        let dir = PathBuf::from(state).join("queue").join(&c.name);
        let dynamic = matches!(&c.kind, Kind::Queue(q) if q.dynamic.is_some());
        let targets = dynamic.then(|| {
            let file = format!("{state}/targets-{}", c.name);
            Targets::open(file, &c.name)
        });
        // Чья это очередь, у постоянного адреса решают нынешние правила: одна
        // программа в канале или несколько.
        let is_shared = matches!(&c.kind, Kind::Queue(q) if q.is_shared());
        let (table, broken) = match load(&dir, dynamic || is_shared) {
            Ok(table) => (table, None),
            Err(e) => (Table::new(), Some(format!("{}: {e}", dir.display()))),
        };
        let broken = targets
            .as_ref()
            .and_then(|t| t.broken().map(str::to_string))
            .or(broken);
        if let Some(e) = &broken {
            core.owner
                .warn(&format!("{}: the channel does not work: {e}", c.name));
        } else if table.count > 0 {
            say!(
                "{}: {} messages wait since the last run",
                c.name,
                table.count
            );
        }
        Queue {
            channel,
            dir,
            table: Mutex::new(table),
            wake: Condvar::new(),
            targets,
            broken,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn rules<'a>(&self, core: &'a Core) -> (&'a policy::Channel, &'a policy::Queue) {
        let c = &core.policy.channels[self.channel];
        match &c.kind {
            Kind::Queue(q) => (c, q),
            _ => unreachable!("a queue of another channel"),
        }
    }

    fn file(&self, seq: u64) -> PathBuf {
        self.dir.join(seq.to_string())
    }

    /// Принимает сообщение программы `app`: после ответа оно переживёт
    /// перезагрузку.
    pub fn accept(
        &self,
        core: &Core,
        app: &str,
        target: &str,
        m: &Incoming,
    ) -> Result<String, Denied> {
        let (c, q) = self.rules(core);
        let target = if q.is_shared() { app } else { target };
        if self.broken.is_some() {
            return Err(Denied::new(503, "the queue cannot be read"));
        }
        if m.key.is_some_and(|k| !is_key(k)) {
            return Err(Denied::new(
                400,
                "Idempotency-Key is up to 64 letters, digits, - and _",
            ));
        }
        let control = |t: &str| t.chars().any(char::is_control);
        if control(m.kind) || m.headers.iter().any(|(_, v)| control(v)) {
            return Err(Denied::new(400, "a control character in a header"));
        }
        if let Some(t) = &self.targets
            && t.url(target).is_none()
        {
            return Err(Denied::new(404, "no such address"));
        }
        let id = match m.key {
            // Двоеточия в ключе не бывает: чужое имя так не подставить.
            Some(key) if q.is_shared() => format!("{app}:{key}"),
            Some(key) => key.to_string(),
            None => targets::random_id('m')?,
        };
        let created = unix();
        let data = encode(&id, target, created, m);
        let size = data.len() as u64;
        // Место занимается сразу, файл пишется без блокировки.
        let seq = {
            let mut t = self.lock();
            if let Some(same) = t
                .peers
                .get(target)
                .filter(|_| m.key.is_some())
                .and_then(|p| p.messages.values().find(|m| m.id == id))
            {
                return if same.stored {
                    Ok(id)
                } else {
                    Err(Denied::new(503, "this message is being accepted").retry(1))
                };
            }
            // Один адрес не займёт всю очередь канала: ни числом, ни объёмом.
            let (share, share_bytes) = if self.targets.is_some() {
                (q.max.div_ceil(2), q.max_bytes.div_ceil(2))
            } else {
                (q.max, q.max_bytes)
            };
            let peer = t.peers.get(target);
            let own = peer.map_or(0, |p| p.messages.len());
            let bytes = peer.map_or(0, |p| p.messages.values().map(|m| m.size).sum::<u64>());
            if q.is_shared()
                && (own as u64 >= q.share(q.max as u64) || bytes + size > q.share(q.max_bytes))
            {
                core.warn_hourly(&format!("{}/full/{app}", c.name), || {
                    format!(
                        "{}: the share of {app} in the queue is full ({own} messages, {} KiB): its new ones are refused",
                        c.name,
                        bytes / 1024
                    )
                });
                return Err(Denied::new(503, "the queue of this app is full").retry(60));
            }
            let is_full = t.count >= q.max || t.bytes + size > q.max_bytes;
            // Первое сообщение проходит и крупнее доли: иначе не ушло бы никогда.
            if !is_full && (own >= share || own > 0 && bytes + size > share_bytes) {
                return Err(Denied::new(503, "the queue of this address is full").retry(60));
            }
            if is_full {
                core.warn_hourly(&format!("{}/full", c.name), || {
                    format!(
                        "{}: the queue is full ({} messages, {} KiB): new ones are refused",
                        c.name,
                        t.count,
                        t.bytes / 1024
                    )
                });
                return Err(Denied::new(503, "the queue is full").retry(60));
            }
            let seq = t.next;
            t.next += 1;
            t.count += 1;
            t.bytes += size;
            let message = Message {
                id: id.clone(),
                created,
                size,
                stored: false,
                attempts: 0,
                not_before: Instant::now(),
                charged: false,
                busy: false,
            };
            t.peers
                .entry(target.into())
                .or_insert_with(Peer::new)
                .messages
                .insert(seq, message);
            seq
        };
        let path = self.file(seq);
        if let Err(e) = super::quota::save(&path.display().to_string(), &data) {
            say!("ERROR: {}: {e}", path.display());
            let _ = std::fs::remove_file(&path);
            self.lock().remove(target, seq);
            return Err(Denied::new(503, "the message cannot be saved").retry(60));
        }
        let is_kept = self
            .lock()
            .peers
            .get_mut(target)
            .and_then(|p| p.messages.get_mut(&seq))
            .map(|m| m.stored = true)
            .is_some();
        if !is_kept {
            // Адрес удалили, пока файл писался.
            self.delete(seq);
            return Err(Denied::new(404, "no such address"));
        }
        self.wake.notify_one();
        Ok(id)
    }

    /// Убирает сообщения удалённого адреса.
    pub fn forget(&self, target: &str) {
        let gone: Vec<u64> = {
            let mut t = self.lock();
            let Some(peer) = t.peers.remove(target) else {
                return;
            };
            t.count -= peer.messages.len();
            t.bytes -= peer.messages.values().map(|m| m.size).sum::<u64>();
            peer.messages.into_keys().collect()
        };
        for seq in gone {
            let _ = std::fs::remove_file(self.file(seq));
        }
    }

    /// Поток отправки.
    pub fn work(&self, core: &Core) {
        loop {
            if !self.step(core) {
                let t = self.lock();
                let pause = if t.count > 0 { 1 } else { 60 };
                let _ = self.wake.wait_timeout(t, Duration::from_secs(pause));
            }
        }
    }

    /// Одна отправка; `false` — отправлять пока нечего.
    fn step(&self, core: &Core) -> bool {
        self.expire(core);
        let Some(job) = self.pick(core) else {
            return false;
        };
        let result = self.send(core, &job);
        self.finish(core, &job, result);
        true
    }

    /// Просроченное не отправляется: владелец узнаёт сколько.
    fn expire(&self, core: &Core) {
        let (_, q) = self.rules(core);
        let old = unix().saturating_sub(q.keep_s);
        let mut gone = Vec::new();
        {
            let mut t = self.lock();
            for (target, peer) in &t.peers {
                gone.extend(
                    peer.messages
                        .iter()
                        .take_while(|(_, m)| m.created < old)
                        .filter(|(_, m)| !m.busy && m.stored)
                        .map(|(seq, _)| (target.clone(), *seq)),
                );
            }
            for (target, seq) in &gone {
                t.remove(target, *seq);
            }
        }
        for (_, seq) in &gone {
            let _ = std::fs::remove_file(self.file(*seq));
        }
        self.lock().expired += gone.len() as u64;
        self.report(core);
    }

    /// Говорит владельцу об удалённых сообщениях, не чаще раза в час.
    fn report(&self, core: &Core) {
        let (c, _) = self.rules(core);
        let mut t = self.lock();
        if t.refused == 0 && t.expired == 0 {
            return;
        }
        let told = core.warn_hourly(&format!("{}/dropped", c.name), || {
            let mut text = format!("{}: messages are dropped:", c.name);
            if t.refused > 0 {
                let _ = write!(
                    text,
                    " {} refused by the receiver (HTTP {})",
                    t.refused, t.status
                );
            }
            if t.expired > 0 {
                let _ = write!(text, " {} not delivered in time", t.expired);
            }
            text
        });
        if told {
            (t.refused, t.expired) = (0, 0);
        }
    }

    /// Берёт первое сообщение адреса, который ждёт дольше других.
    fn pick(&self, core: &Core) -> Option<Job> {
        let (c, q) = self.rules(core);
        let now = Instant::now();
        // Отправки, на которых получатель молчит, не занимают все потоки.
        let at_once = if q.dynamic.is_some() {
            1
        } else {
            (4 / q.writers.max(1)).max(1)
        };
        let mut t = self.lock();
        if now < t.paused_until {
            return None;
        }
        let mut order: Vec<(u64, String)> = t
            .peers
            .iter()
            .filter(|(_, p)| p.busy < at_once && p.not_before <= now)
            .map(|(target, p)| (p.served, target.clone()))
            .collect();
        order.sort();
        for (_, target) in order {
            if !self.is_open(q.dynamic.as_ref(), &target) {
                continue;
            }
            let peer = t.peers.get_mut(&target)?;
            let Some((&seq, m)) = peer
                .messages
                .iter_mut()
                .find(|(_, m)| m.stored && !m.busy && m.not_before <= now)
            else {
                continue;
            };
            if !m.charged {
                if let Some(d) = &q.dynamic {
                    let key = format!("{}/{target}", c.name);
                    let day = unix() / super::quota::DAY;
                    if core.store.with(|s| s.spent(&key, day)) >= d.per_target_day {
                        peer.not_before = now + LIMIT_PAUSE;
                        continue;
                    }
                }
                if core.store.take(&charge(&c.name, q, &target)).is_err() {
                    // Своя доля кончилась — остальные программы не ждут.
                    if q.is_shared() {
                        peer.not_before =
                            now + LIMIT_PAUSE.min(minute_share(q.per_minute.map(|n| q.share(n))));
                        continue;
                    }
                    t.paused_until = now + LIMIT_PAUSE.min(minute_share(q.per_minute));
                    return None;
                }
                m.charged = true;
            }
            m.busy = true;
            let id = m.id.clone();
            peer.busy += 1;
            t.turn += 1;
            let turn = t.turn;
            if let Some(peer) = t.peers.get_mut(&target) {
                peer.served = turn;
            }
            return Some(Job { target, seq, id });
        }
        None
    }

    /// Можно ли слать на адрес сейчас.
    fn is_open(&self, d: Option<&Dynamic>, target: &str) -> bool {
        match (&self.targets, d) {
            (Some(t), Some(d)) => t.state(d, target) == Some(State::Active),
            _ => true,
        }
    }

    /// Код ответа и просьба подождать.
    fn send(&self, core: &Core, job: &Job) -> Res<(u16, Option<u64>)> {
        let (c, q) = self.rules(core);
        let data = std::fs::read(self.file(job.seq)).map_err(|e| format!("{}: {e}", job.id))?;
        let m = decode(&data).ok_or_else(|| format!("{}: damaged file", job.id))?;
        let url = match (&q.to, &self.targets) {
            (Some(to), _) => core.address(to, &["https://", "http://127.0.0.1:"], None)?,
            (None, Some(t)) => t.url(&job.target).ok_or("the address is removed")?,
            (None, None) => return Err("no address".into()),
        };
        let mut headers = m.headers;
        headers.push(("Idempotency-Key".into(), m.id.clone()));
        if let Some(name) = &q.sign {
            let mut key = targets::key_bytes(&core.secret(name)?);
            if self.targets.is_some() {
                key = targets::target_key(&key, &job.target);
            }
            let at = unix();
            headers.push(("webhook-id".into(), m.id.clone()));
            headers.push(("webhook-timestamp".into(), at.to_string()));
            let signature = targets::signature(&key, &m.id, at, &m.body);
            headers.push(("webhook-signature".into(), signature));
        }
        let own = core.headers(c, None)?;
        headers.extend(own.headers.iter().cloned());
        let mut headers: Vec<(&str, &str)> = headers
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        let body = Some((m.kind.as_str(), &m.body[..]));
        let (url, signature) = core.signed(c, &own, "POST", url, &headers, body)?;
        headers.extend(signature.iter().map(|(n, v)| (n.as_str(), v.as_str())));
        let limits = Limits {
            deadline: DEADLINE,
            public_only: self.targets.is_some(),
            ..Limits::default()
        };
        let http = core.identity(c)?;
        let http = http.as_deref().unwrap_or(&core.http);
        let mut r = http.begin("POST", &url, &headers, body, limits)?;
        let status = r.head.status;
        if status == 401 {
            core.unauthorized(c);
        }
        let retry = r.head.header("retry-after");
        let retry = retry.and_then(|v| v.trim().parse().ok());
        // Тело не нужно: короткое дочитывается, чтобы соединение осталось
        // следующему сообщению, с длинным оно закрывается. Держать его в
        // памяти нельзя: адрес бывает чужим.
        let mut left = 64 << 10;
        while let Ok(Some(part)) = r.next() {
            left -= part.len().min(left);
            if left == 0 {
                break;
            }
        }
        Ok((status, retry))
    }

    fn finish(&self, core: &Core, job: &Job, result: Res<(u16, Option<u64>)>) {
        let (c, q) = self.rules(core);
        let to = if job.target.is_empty() {
            c.name.clone()
        } else {
            format!("{}: {}", c.name, job.target)
        };
        let now = Instant::now();
        let mut t = self.lock();
        // Адрес удалили, пока сообщение отправлялось.
        let Some(peer) = t.peers.get_mut(&job.target) else {
            return;
        };
        peer.busy = peer.busy.saturating_sub(1);
        let (why, retry, is_answer) = match result {
            Ok((200..300, _)) => {
                if peer.failures > 0 {
                    say!("{to}: delivered again");
                }
                peer.failures = 0;
                peer.not_before = now;
                t.remove(&job.target, job.seq);
                drop(t);
                return self.delete(job.seq);
            }
            Ok((status, _)) if is_final(status) || q.finals.contains(&status) => {
                t.remove(&job.target, job.seq);
                t.refused += 1;
                t.status = status;
                drop(t);
                say!("{to}: {} is dropped: HTTP {status}", job.id);
                return self.delete(job.seq);
            }
            Ok((status, retry)) => (format!("HTTP {status}"), retry, true),
            Err(e) => (e, None, false),
        };
        // О следующих неудачах подряд молчим.
        if peer.failures == 0 {
            say!("{to}: {} is not delivered, will try again: {why}", job.id);
        }
        peer.failures += 1;
        // Ошибка может быть в одном сообщении: остальные ждут только после
        // нескольких подряд.
        let strikes = if is_answer {
            peer.failures.saturating_sub(2)
        } else {
            peer.failures
        };
        if strikes > 0 {
            peer.not_before = now + backoff(strikes);
        }
        if let Some(m) = peer.messages.get_mut(&job.seq) {
            m.busy = false;
            m.attempts += 1;
            let asked = Duration::from_secs(retry.unwrap_or(0).min(MAX_RETRY_AFTER));
            m.not_before = now + backoff(m.attempts).max(asked);
        }
    }

    fn delete(&self, seq: u64) {
        if let Err(e) = std::fs::remove_file(self.file(seq)) {
            say!("ERROR: {}: {e}", self.file(seq).display());
        }
    }

    /// Строки для команды `out`.
    pub fn status(&self, core: &Core, out: &mut String) {
        let (c, q) = self.rules(core);
        if let (Some(t), Some(d)) = (&self.targets, &q.dynamic) {
            t.status(d, out);
        }
        if let Some(e) = self
            .broken
            .as_ref()
            .filter(|_| self.targets.as_ref().is_none_or(|t| t.broken().is_none()))
        {
            let _ = writeln!(out, "{}: does not work: {e}", c.name);
            return;
        }
        let t = self.lock();
        let silent = t.peers.values().filter(|p| p.failures > 0).count();
        if q.is_shared() {
            let _ = writeln!(
                out,
                "{}: {} of {} messages wait, {} KiB, {} per app",
                c.name,
                t.count,
                q.max,
                t.bytes / 1024,
                q.share(q.max as u64)
            );
            for (app, p) in &t.peers {
                let _ = writeln!(
                    out,
                    "{}: {}: {} wait{}",
                    c.name,
                    if app.is_empty() { "earlier" } else { app },
                    p.messages.len(),
                    if p.failures > 0 {
                        ", delivery fails"
                    } else {
                        ""
                    }
                );
            }
            return;
        }
        let _ = writeln!(
            out,
            "{}: {} of {} messages wait, {} KiB{}",
            c.name,
            t.count,
            q.max,
            t.bytes / 1024,
            match silent {
                0 => String::new(),
                n => format!(", {n} receivers fail"),
            }
        );
    }
}

/// Траты одного сообщения.
fn charge(channel: &str, q: &policy::Queue, target: &str) -> Charge {
    let spend = |key: String, limit| Spend {
        key,
        add: 1,
        limit,
        over: String::new(),
    };
    let all = q.per_day.map(|n| spend(format!("{channel}/sent"), n));
    let one = q
        .dynamic
        .as_ref()
        .map(|d| spend(format!("{channel}/{target}"), d.per_target_day));
    if q.is_shared() {
        // Предел канала остаётся общим: число программ могло смениться днём.
        let own = format!("{channel}/sent/{target}");
        let day = q.per_day.map(|n| spend(own.clone(), q.share(n)));
        return Charge {
            day: all.into_iter().chain(day).collect(),
            minute: q.per_minute.map(|n| (own, q.share(n))),
        };
    }
    Charge {
        day: all.into_iter().chain(one).collect(),
        minute: q.per_minute.map(|n| (format!("{channel}/sent"), n)),
    }
}

/// Время, за которое минутный предел пропускает одно сообщение.
fn minute_share(per_minute: Option<u64>) -> Duration {
    per_minute.map_or(LIMIT_PAUSE, |n| {
        Duration::from_millis((60_000 / n.max(1)).max(50))
    })
}

impl Table {
    fn new() -> Table {
        Table {
            peers: BTreeMap::new(),
            count: 0,
            bytes: 0,
            next: 1,
            turn: 0,
            paused_until: Instant::now(),
            refused: 0,
            status: 0,
            expired: 0,
        }
    }
}

/// `is_split` — у канала несколько очередей; иначе всё лежит в одной.
fn load(dir: &std::path::Path, is_split: bool) -> std::io::Result<Table> {
    std::fs::create_dir_all(dir)?;
    let mut t = Table::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let Ok(seq) = name.parse::<u64>() else {
            // Недописанное до сбоя: программе о нём не отвечали.
            if name.ends_with(".new") {
                std::fs::remove_file(&path)?;
            }
            continue;
        };
        t.next = t.next.max(seq + 1);
        let data = std::fs::read(&path)?;
        let Some(m) = decode(&data) else {
            say!("ERROR: {}: damaged, left as it is", path.display());
            continue;
        };
        t.count += 1;
        t.bytes += data.len() as u64;
        let message = Message {
            id: m.id,
            created: m.created,
            size: data.len() as u64,
            stored: true,
            attempts: 0,
            not_before: Instant::now(),
            charged: false,
            busy: false,
        };
        t.peers
            .entry(if is_split { m.target } else { String::new() })
            .or_insert_with(Peer::new)
            .messages
            .insert(seq, message);
    }
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::super::server::tests::receiver;
    use super::super::{scratch, test_core};
    use super::*;
    use std::path::Path;

    fn rules(extra: &str) -> String {
        format!(
            "[app.shop]\nlisten = 7001\nchannels = [\"mail\"]\n[channel.mail]\nto = \"secret:url\"\noverflow = \"queue\"\n{extra}\n"
        )
    }

    fn open(dir: &Path, extra: &str) -> (Core, Queue) {
        let core = test_core(dir, &rules(extra));
        let queue = Queue::open(&core, 0, &dir.display().to_string());
        (core, queue)
    }

    fn message<'a>(key: Option<&'a str>, body: &'a [u8]) -> Incoming<'a> {
        Incoming {
            key,
            kind: "application/json",
            headers: vec![("X-Tag", "a: b".into())],
            body,
        }
    }

    /// Все паузы кончились.
    fn wake(q: &Queue) {
        let now = Instant::now();
        let mut t = q.lock();
        t.paused_until = now;
        for p in t.peers.values_mut() {
            p.not_before = now;
            for m in p.messages.values_mut() {
                m.not_before = now;
            }
        }
    }

    fn point(dir: &Path, url: &str) {
        std::fs::write(dir.join("secrets/url"), url).unwrap();
    }

    /// Принятое доставлено после перезапуска и недоступности получателя.
    #[test]
    fn accepted_messages_survive_a_restart_and_a_silent_receiver() {
        let dir = scratch("queue");
        let (core, q) = open(&dir, "sign = \"k\"\nforward = [\"X-Tag\"]");
        std::fs::write(dir.join("secrets/k"), "whsec_a2V5").unwrap();
        point(&dir, "http://127.0.0.1:1/x");
        let id = q
            .accept(&core, "shop", "", &message(None, b"one\n\ntwo"))
            .unwrap();
        q.accept(&core, "shop", "", &message(Some("order-7"), b"{}"))
            .unwrap();
        let same = q.accept(&core, "shop", "", &message(Some("order-7"), b"{}"));
        assert_eq!(same.unwrap(), "order-7");
        assert!(q.step(&core), "tried and failed");
        assert!(!q.step(&core), "the receiver is silent: both wait");
        // Больше часа попыток с растущей паузой: сообщения остаются.
        for _ in 0..20 {
            wake(&q);
            assert!(q.step(&core));
        }
        assert_eq!(q.lock().count, 2);
        drop(q);
        std::fs::write(dir.join("queue/mail/99.new"), "half").unwrap();
        std::fs::write(dir.join("queue/mail/98"), "damaged").unwrap();

        let (core, q) = open(&dir, "sign = \"k\"\nforward = [\"X-Tag\"]");
        assert!(!dir.join("queue/mail/99.new").exists());
        assert_eq!(q.lock().count, 2);
        assert_eq!(q.lock().next, 99);
        let server = receiver(vec![204, 204]);
        point(&dir, &format!("{}/x", server.url));
        assert!(q.step(&core) && q.step(&core) && !q.step(&core));
        assert_eq!(q.lock().bytes, 0);
        let seen = server.requests();
        assert!(seen[0].contains(&format!("Idempotency-Key: {id}\r\n")));
        assert!(seen[0].contains(&format!("webhook-id: {id}\r\n")));
        assert!(seen[0].contains("webhook-signature: v1,"), "{}", seen[0]);
        assert!(seen[0].contains("X-Tag: a: b\r\n"));
        assert!(seen[0].ends_with("\r\n\r\none\n\ntwo"), "{}", seen[0]);
        assert!(seen[1].contains("webhook-id: order-7\r\n"));
        let left = std::fs::read_dir(dir.join("queue/mail")).unwrap().count();
        assert_eq!(left, 1, "only the damaged one");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_full_queue_refuses_and_warns_once() {
        let dir = scratch("full");
        let (core, q) = open(&dir, "queue_max = 2\nqueue_mib = 1");
        let big = vec![b'x'; 700 << 10];
        q.accept(&core, "shop", "", &message(None, &big)).unwrap();
        for _ in 0..2 {
            let d = q
                .accept(&core, "shop", "", &message(None, &big))
                .unwrap_err();
            assert_eq!((d.status, d.retry_after), (503, Some(60)));
        }
        q.accept(&core, "shop", "", &message(None, b"small"))
            .unwrap();
        assert_eq!(
            q.accept(&core, "shop", "", &message(None, b"x"))
                .unwrap_err()
                .why,
            "the queue is full"
        );
        let warnings = core.owner.warnings.lock().unwrap().clone();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("the queue is full (1 messages"));
        // Том недоступен: принятым не считается.
        std::fs::remove_dir_all(dir.join("queue")).unwrap();
        q.lock().remove("", 1);
        assert_eq!(
            q.accept(&core, "shop", "", &message(None, b"x"))
                .unwrap_err()
                .why,
            "the message cannot be saved"
        );
        assert_eq!(q.lock().count, 1);
        for bad in ["", "a b", &"x".repeat(65)] {
            let d = q
                .accept(&core, "shop", "", &message(Some(bad), b"x"))
                .unwrap_err();
            assert_eq!(d.status, 400);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn one_bad_message_does_not_hold_the_others() {
        let dir = scratch("poison");
        let (core, q) = open(&dir, "keep = \"1h\"");
        let server = receiver(vec![500, 204, 400, 503, 503, 503]);
        point(&dir, &format!("{}/x", server.url));
        for id in ["a", "b", "c"] {
            q.accept(&core, "shop", "", &message(Some(id), b"{}"))
                .unwrap();
        }
        // «a» — 500 и ждёт, «b» доставлено, «c» отвергнуто навсегда.
        assert!(q.step(&core) && q.step(&core) && q.step(&core) && !q.step(&core));
        assert_eq!(q.lock().count, 1);
        let first = core.owner.warnings.lock().unwrap()[0].clone();
        assert_eq!(
            first,
            "mail: messages are dropped: 1 refused by the receiver (HTTP 400)"
        );
        for _ in 0..3 {
            wake(&q);
            assert!(q.step(&core));
        }
        assert!(q.lock().peers[""].not_before > Instant::now());
        assert_eq!(server.requests().len(), 6);
        // Срок хранения вышел.
        if let Some(m) = q.lock().peers.get_mut("").unwrap().messages.get_mut(&1) {
            m.created -= 3602;
        }
        assert!(!q.step(&core));
        assert_eq!(q.lock().count, 0);
        assert!(!dir.join("queue/mail/1").exists());
        // Второе предупреждение — через час, счёт до него не теряется.
        assert_eq!(core.owner.warnings.lock().unwrap().len(), 1);
        core.warned.lock().unwrap().clear();
        assert!(!q.step(&core));
        assert_eq!(
            core.owner.warnings.lock().unwrap()[1],
            "mail: messages are dropped: 1 not delivered in time"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Коды из `final` не повторяются и не задерживают канал.
    #[test]
    fn codes_named_final_drop_the_message() {
        let dir = scratch("final");
        let (core, q) = open(&dir, "final = [\"403\"]");
        let server = receiver(vec![403, 403, 403, 403, 401, 204]);
        point(&dir, &format!("{}/x", server.url));
        for id in ["a", "b", "c", "d", "e", "f"] {
            q.accept(&core, "shop", "", &message(Some(id), b"{}"))
                .unwrap();
        }
        for _ in 0..6 {
            assert!(q.step(&core));
        }
        assert_eq!(server.requests().len(), 6);
        // Остался только «e»: 401 здесь не назван.
        assert_eq!(q.lock().count, 1);
        assert!(q.lock().peers[""].messages.values().all(|m| m.id == "e"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn over_the_daily_limit_messages_wait() {
        let dir = scratch("perday");
        let (core, q) = open(&dir, "per_day = 1");
        let server = receiver(vec![503, 204]);
        point(&dir, &format!("{}/x", server.url));
        q.accept(&core, "shop", "", &message(Some("a"), b"{}"))
            .unwrap();
        q.accept(&core, "shop", "", &message(Some("b"), b"{}"))
            .unwrap();
        // Повтор места в квоте не занимает.
        assert!(q.step(&core));
        assert!(!q.step(&core));
        wake(&q);
        assert!(q.step(&core));
        wake(&q);
        assert!(!q.step(&core), "b waits for tomorrow");
        assert_eq!(q.lock().count, 1);
        server.requests();
        let mut status = String::new();
        q.status(&core, &mut status);
        assert_eq!(status, "mail: 1 of 1000 messages wait, 0 KiB\n");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn one_address_takes_half_of_the_bytes() {
        let dir = scratch("dynamic-bytes");
        let policy = "[app.shop]\nlisten = 7001\nchannels = [\"hooks\"]\n[channel.hooks]\nto = \"dynamic\"\noverflow = \"queue\"\nsign = \"k\"\nnew_per_day = 9\ntotal = 9\nper_target_day = 1\nqueue_max = 1000\nqueue_mib = 1\n";
        let core = test_core(&dir, policy);
        std::fs::write(dir.join("secrets/k"), "master").unwrap();
        let q = Queue::open(&core, 0, &dir.display().to_string());
        let d = q.rules(&core).1.dynamic.as_ref().unwrap();
        let targets = q.targets.as_ref().unwrap();
        let (a, ..) = targets.add(&core, d, "https://a.example.com/").unwrap();
        let (b, ..) = targets.add(&core, d, "https://b.example.com/").unwrap();
        let body = vec![b'x'; 200 << 10];
        let send = |to: &str| q.accept(&core, "shop", to, &message(None, &body)).map_err(|e| e.why);
        assert!(send(&a).is_ok() && send(&a).is_ok());
        assert_eq!(send(&a).unwrap_err(), "the queue of this address is full");
        assert!(send(&b).is_ok() && send(&b).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn addresses_of_the_app_wait_for_the_owner_and_never_lead_inside() {
        let dir = scratch("dynamic");
        let policy = "[app.shop]\nlisten = 7001\nchannels = [\"hooks\"]\n[channel.hooks]\nto = \"dynamic\"\noverflow = \"queue\"\nsign = \"k\"\nnew_per_day = 9\ntotal = 9\nper_target_day = 1\nqueue_max = 4\n";
        let core = test_core(&dir, policy);
        std::fs::write(dir.join("secrets/k"), "master").unwrap();
        let q = Queue::open(&core, 0, &dir.display().to_string());
        let d = q.rules(&core).1.dynamic.as_ref().unwrap();
        let targets = q.targets.as_ref().unwrap();
        let (id, ..) = targets.add(&core, d, "https://a.example.com/").unwrap();
        let none = q
            .accept(&core, "shop", "t0", &message(None, b"{}"))
            .unwrap_err();
        assert_eq!(none.status, 404);
        q.accept(&core, "shop", &id, &message(None, b"{}")).unwrap();
        q.accept(&core, "shop", &id, &message(None, b"{}")).unwrap();
        // Половина очереди: остальное — другим адресам.
        let own = q
            .accept(&core, "shop", &id, &message(None, b"{}"))
            .unwrap_err();
        assert_eq!(own.why, "the queue of this address is full");
        assert!(!q.step(&core), "held");
        targets.approve(&id).unwrap();
        let job = q.pick(&core).unwrap();
        assert_eq!(job.target, id);
        assert!(q.pick(&core).is_none(), "one at a time");
        q.finish(&core, &job, Ok((204, None)));
        wake(&q);
        assert!(q.pick(&core).is_none(), "one message a day");
        assert_eq!(q.lock().count, 1);
        targets.remove(&id).unwrap();
        q.forget(&id);
        assert_eq!(q.lock().count, 0);
        assert_eq!(q.lock().bytes, 0);
        let left = std::fs::read_dir(dir.join("queue/hooks")).unwrap().count();
        assert_eq!(left, 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    const SHARED: &str = "[app.shop]\nlisten = 7001\nchannels = [\"mail\"]\n[app.blog]\nlisten = 7002\nchannels = [\"mail\"]\n[channel.mail]\nto = \"secret:url\"\noverflow = \"queue\"\n";

    fn open_shared(dir: &Path, extra: &str) -> (Core, Queue) {
        let core = test_core(dir, &format!("{SHARED}{extra}\n"));
        let queue = Queue::open(&core, 0, &dir.display().to_string());
        (core, queue)
    }

    /// Взломанная программа заранее занимает угаданный ключ соседки: письмо
    /// соседки всё равно принято и уходит со своим ключом.
    #[test]
    fn a_key_of_one_app_does_not_swallow_a_message_of_another() {
        let dir = scratch("sharedkey");
        let (core, q) = open_shared(&dir, "");
        let key = Some("order-7");
        q.accept(&core, "blog", "", &message(key, b"fake")).unwrap();
        let id = q.accept(&core, "shop", "", &message(key, b"real")).unwrap();
        assert_eq!(id, "shop:order-7");
        let again = q.accept(&core, "shop", "", &message(key, b"real"));
        assert_eq!(again.unwrap(), id);
        assert_eq!(q.lock().count, 2);
        let named = message(Some("shop:order-8"), b"fake");
        assert_eq!(q.accept(&core, "blog", "", &named).unwrap_err().status, 400);
        // После перезапуска ключи всё так же раздельны.
        drop(q);
        let (core, q) = open_shared(&dir, "");
        assert_eq!(
            q.accept(&core, "shop", "", &message(key, b"real")).unwrap(),
            id
        );
        assert_eq!(q.lock().count, 2);
        let server = receiver(vec![204, 204]);
        point(&dir, &format!("{}/x", server.url));
        assert!(q.step(&core) && q.step(&core));
        let seen = server.requests();
        let sent = |id: &str, body: &str| {
            let id = format!("Idempotency-Key: {id}\r\n");
            seen.iter().any(|r| r.contains(&id) && r.ends_with(body))
        };
        assert!(sent("shop:order-7", "real") && sent("blog:order-7", "fake"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn one_app_does_not_take_the_queue_of_another() {
        let dir = scratch("sharedfull");
        let (core, q) = open_shared(&dir, "queue_max = 5\nqueue_mib = 1");
        for _ in 0..2 {
            q.accept(&core, "blog", "", &message(None, b"x")).unwrap();
        }
        let full = q
            .accept(&core, "blog", "", &message(None, b"x"))
            .unwrap_err();
        assert_eq!(
            (full.status, full.why.as_str()),
            (503, "the queue of this app is full")
        );
        // Место в байтах — тоже поровну.
        let big = vec![b'x'; 300 << 10];
        q.accept(&core, "shop", "", &message(None, &big)).unwrap();
        assert!(q.accept(&core, "shop", "", &message(None, &big)).is_err());
        q.accept(&core, "shop", "", &message(None, b"x")).unwrap();
        let warnings = core.owner.warnings.lock().unwrap().clone();
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].contains("the share of blog"), "{warnings:?}");
        let mut status = String::new();
        q.status(&core, &mut status);
        assert_eq!(
            status,
            "mail: 4 of 5 messages wait, 300 KiB, 2 per app\nmail: blog: 2 wait\nmail: shop: 2 wait\n"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Свой суточный и минутный предел: исчерпала одна — вторая отправляет.
    #[test]
    fn one_app_does_not_spend_the_limits_of_another() {
        for limit in ["per_day = 2", "per_minute = 2"] {
            let dir = scratch("sharedlimit");
            let (core, q) = open_shared(&dir, limit);
            for id in ["a", "b", "c"] {
                q.accept(&core, "blog", "", &message(Some(id), b"{}"))
                    .unwrap();
            }
            let server = receiver(vec![204, 204]);
            point(&dir, &format!("{}/x", server.url));
            assert!(q.step(&core), "{limit}");
            assert!(!q.step(&core), "{limit}: blog has used its share");
            q.accept(&core, "shop", "", &message(Some("a"), b"{}"))
                .unwrap();
            assert!(q.step(&core), "{limit}: shop has its own");
            assert_eq!(q.lock().count, 2);
            assert!(server.requests()[1].contains("Idempotency-Key: shop:a\r\n"));
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// Сообщения, на которых получатель молчит или отвечает ошибкой, держат
    /// только свою программу.
    #[test]
    fn failures_of_one_app_do_not_hold_another() {
        let dir = scratch("sharedslow");
        let (core, q) = open_shared(&dir, "");
        for id in ["a", "b", "c", "d"] {
            q.accept(&core, "blog", "", &message(Some(id), b"{}"))
                .unwrap();
        }
        q.accept(&core, "shop", "", &message(Some("a"), b"{}"))
            .unwrap();
        let jobs: Vec<Job> = std::iter::from_fn(|| q.pick(&core)).collect();
        let of = |app: &str| jobs.iter().filter(|j| j.target == app).count();
        assert_eq!((of("blog"), of("shop")), (2, 1));
        for job in jobs.iter().filter(|j| j.target == "blog") {
            q.finish(&core, job, Err("silence".into()));
        }
        assert!(q.pick(&core).is_none(), "blog waits");
        q.accept(&core, "shop", "", &message(Some("b"), b"{}"))
            .unwrap();
        assert_eq!(q.pick(&core).unwrap().id, "shop:b");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Сообщений и очередей.
    fn sizes(q: &Queue) -> (usize, usize) {
        let t = q.lock();
        (t.count, t.peers.len())
    }

    /// Очередь переживает выпуск, в котором канал стал общим или перестал.
    #[test]
    fn the_queue_survives_a_change_of_writers() {
        let dir = scratch("writers");
        let (core, q) = open(&dir, "");
        q.accept(&core, "shop", "", &message(Some("a"), b"{}"))
            .unwrap();
        drop(q);
        let (core, q) = open_shared(&dir, "");
        q.accept(&core, "shop", "", &message(Some("b"), b"{}"))
            .unwrap();
        assert_eq!(sizes(&q), (2, 2));
        drop((core, q));
        let (core, q) = open(&dir, "");
        assert_eq!(sizes(&q), (2, 1));
        let server = receiver(vec![204, 204]);
        point(&dir, &format!("{}/x", server.url));
        assert!(q.step(&core) && q.step(&core));
        assert_eq!(q.lock().count, 0);
        let seen = server.requests();
        assert!(seen[0].contains("Idempotency-Key: a\r\n"));
        assert!(seen[1].contains("Idempotency-Key: shop:b\r\n"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_share_too_small_for_an_app_is_an_error() {
        for few in ["per_day = 1", "per_minute = 1", "queue_max = 1"] {
            let e = policy::Policy::parse(&format!("{SHARED}{few}\n")).unwrap_err();
            assert!(e.contains("2 apps share"), "{e}");
            assert!(policy::Policy::parse(&rules(few)).is_ok());
        }
    }
}
