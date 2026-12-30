//! Приём запросов программ на петле: `POST /КАНАЛ`.
//!
//! Кто просит, решает ядро: у каждой программы свой порт, а соединиться с ним
//! может только та, в `outbound` которой он назван. Канал не из её списка —
//! 404.

use super::actual;
use super::merge::Merge;
use super::policy::{self, App, Channel, Dynamic, Kind, To};
use super::queue::{self, Queue};
use super::quota::{Charge, DAY, Denied, Spend};
use super::rules::{self, Ask, Rule, method_name};
use super::targets;
use super::verify;
use super::ws;
use super::{Core, json, unix};
use crate::https::{self, Limits};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use wsos_http1::{Body, Chunked, Method};

/// Соединений программы сразу: одна не займёт места другой.
const MAX_CONNECTIONS: usize = 32;
/// Байт тела запроса; у алерта — меньше.
const MAX_BODY: usize = 256 * 1024;
const MAX_ALERT: usize = 8 * 1024;
/// Тел больше [`MAX_BODY`] (`body_mib`) в памяти сразу, на программу.
const MAX_LARGE: usize = 2;
/// Запрос должен прийти целиком за это время, большой — за [`LARGE_TIME`].
const REQUEST_TIME: Duration = Duration::from_secs(15);
const LARGE_TIME: Duration = Duration::from_secs(60);
/// Ответ по частям (`stream = true`) — не дольше.
const STREAM_TIME: Duration = Duration::from_secs(3600);
/// Соединение без запросов держится столько.
const IDLE_TIME: Duration = Duration::from_secs(30);

/// Шлюз целиком.
pub struct Gate {
    pub core: Core,
    pub merges: Vec<Merge>,
    pub queues: Vec<Queue>,
    /// Доля каждой программы в новых соединениях, по порядку `policy.apps`.
    dials: Vec<&'static https::Dials>,
}

impl Gate {
    pub fn new(core: Core, state: &str) -> Gate {
        let of = |wanted: fn(&Kind) -> bool| {
            core.policy
                .channels
                .iter()
                .enumerate()
                .filter(move |(_, c)| wanted(&c.kind))
                .map(|(i, _)| i)
                .collect::<Vec<_>>()
        };
        let merges = of(|k| matches!(k, Kind::Merge { .. }))
            .into_iter()
            .map(|i| Merge::new(&core, i))
            .collect();
        let queues = of(|k| matches!(k, Kind::Queue(_)))
            .into_iter()
            .map(|i| Queue::open(&core, i, state))
            .collect();
        let mut gate = Gate {
            core,
            merges,
            queues,
            dials: Vec::new(),
        };
        gate.share_dials(None);
        gate
    }

    /// Делит между программами `per_min` новых соединений в минуту — столько
    /// ядро даёт шлюзу. Зовётся один раз при запуске.
    pub fn share_dials(&mut self, per_min: Option<u32>) {
        let apps = self.core.policy.apps.len();
        let share = || &*Box::leak(Box::new(https::Dials::share(per_min, apps)));
        self.dials = (0..apps).map(|_| share()).collect();
    }

    fn dials(&self, app: &App) -> Option<&'static https::Dials> {
        let at = self.core.policy.apps.iter().position(|a| a.name == app.name)?;
        self.dials.get(at).copied()
    }

    /// Решение владельца об адресе.
    pub fn decide(&self, d: &super::owner::Decision) -> Result<String, String> {
        let (q, targets) = self
            .queues
            .iter()
            .find(|q| self.core.policy.channels[q.channel].name == d.channel)
            .and_then(|q| Some((q, q.targets.as_ref()?)))
            .ok_or_else(|| format!("no channel {} with addresses of an app", d.channel))?;
        if d.approve {
            return targets.approve(&d.what);
        }
        let (text, removed) = targets.deny(&d.what)?;
        for id in removed {
            q.forget(&id);
        }
        Ok(text)
    }

    /// Текст команды `out`.
    pub fn status(&self) -> String {
        let mut out = String::new();
        if let Some(e) = &self.core.store.broken {
            out.push_str(&format!("quotas cannot be read: {e}\n"));
        }
        self.core.token_status(&mut out);
        self.core.customers_status(&mut out);
        for m in &self.merges {
            m.status(&self.core, &mut out);
        }
        for q in &self.queues {
            q.status(&self.core, &mut out);
        }
        out
    }
}

/// Кто на другом конце соединения с этой машины; файл — у ядра.
const PEER: &str = "/sys/wsos/peer/";

/// Отказ, если на порт программы `app` пришла другая: широкое правило
/// `outbound` пустило бы её тратить чужие квоты и ключи (аудит 2026-12-28,
/// S-3). Имени нет — соединение не от программы или система без такого файла:
/// решает `outbound`, как прежде. Имя держит принятый сокет: закрыв свой конец,
/// чужая программа его не скроет.
fn stranger(dir: &str, app: &str, peer: SocketAddr) -> Option<Denied> {
    let name = match std::fs::read_to_string(format!("{dir}{peer}")) {
        Ok(name) => name,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => return Some(Denied::new(503, format!("who has connected is not known: {e}"))),
    };
    let name = name.trim_end();
    (name != app).then(|| Denied::new(403, format!("this port is for the program {app}, not {name}")))
}

/// Принимает соединения программы.
pub fn accept(gate: &Arc<Gate>, app: usize, listener: &TcpListener) {
    let busy = Arc::new(AtomicUsize::new(0));
    loop {
        let Ok((stream, peer)) = listener.accept() else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        if busy.fetch_add(1, Ordering::AcqRel) >= MAX_CONNECTIONS {
            busy.fetch_sub(1, Ordering::AcqRel);
            let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
            refuse(
                &stream,
                &Denied::new(503, "too many requests at once").retry(1),
            );
            continue;
        }
        let (gate, count) = (gate.clone(), busy.clone());
        let spawned = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || {
                let app = &gate.core.policy.apps[app];
                if let Some(d) = stranger(PEER, &app.name, peer) {
                    gate.core
                        .warn_hourly(&format!("{}/stranger", app.name), || format!("refused: {}", d.why));
                    refuse(&stream, &d);
                } else {
                    serve(&gate, app, stream, &|| {
                        count.load(Ordering::Acquire) > MAX_CONNECTIONS / 2
                    });
                }
                count.fetch_sub(1, Ordering::AcqRel);
            });
        if spawned.is_err() {
            busy.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// Запросы одного соединения. Следующий принимается после ответа каналов
/// `merge` и `queue`, если соединений у программы немного (`crowded`).
fn serve(gate: &Gate, app: &App, mut stream: TcpStream, crowded: &dyn Fn() -> bool) {
    let _ = stream.set_write_timeout(Some(REQUEST_TIME));
    let _ = stream.set_nodelay(true);
    let mut wire = Vec::new();
    let mut first = true;
    loop {
        if !first && wire.is_empty() && !wait(&mut stream, &mut wire) {
            return;
        }
        first = false;
        let room = |target: &str| Room {
            limit: body_limit(gate, app, target),
            large: &app.large,
        };
        let mut request = match read_request(&mut stream, &mut wire, Instant::now(), &room) {
            Ok(Some(r)) => r,
            Ok(None) => return,
            Err((status, why)) => return refuse(&stream, &Denied::new(status, why)),
        };
        let answered = match channel(gate, app, &request.target) {
            Some((_, c)) if c.aws.is_some() => unwrap(&mut request),
            _ => Ok(()),
        };
        match answered.and_then(|()| answer(gate, app, &request, &mut stream)) {
            Ok(None) => return,
            Ok(Some((status, body))) => {
                let keep = request.keep_alive && !crowded();
                let connection = if keep { "keep-alive" } else { "close" };
                let head = format!(
                    "HTTP/1.1 {status} -\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {connection}\r\n\r\n{body}",
                    body.len()
                );
                if stream.write_all(head.as_bytes()).is_err() || !keep {
                    return;
                }
            }
            Err(d) => {
                say!("{}: refused: {}: {}", app.name, request.shown(), d.why);
                return refuse(&stream, &d);
            }
        }
    }
}

/// Ждёт начала следующего запроса.
fn wait(stream: &mut TcpStream, wire: &mut Vec<u8>) -> bool {
    let _ = stream.set_read_timeout(Some(IDLE_TIME));
    let mut chunk = [0u8; 8192];
    match stream.read(&mut chunk) {
        Ok(n) => {
            wire.extend_from_slice(&chunk[..n]);
            n > 0
        }
        Err(_) => false,
    }
}

/// Ответ JSON; `None` — ответ получателя уже передан программе.
type Answer = Result<Option<(u16, String)>, Denied>;

/// Имя канала и остаток адреса.
fn split(target: &str) -> (&str, &str) {
    let path = target.strip_prefix('/').unwrap_or("");
    path.split_at(path.find(['/', '?']).unwrap_or(path.len()))
}

/// Канал, в который пишет программа, если он ей дан.
fn channel<'a>(gate: &'a Gate, app: &App, target: &str) -> Option<(usize, &'a Channel)> {
    let name = split(target).0;
    app.channels
        .iter()
        .map(|&i| (i, &gate.core.policy.channels[i]))
        .find(|(_, c)| c.name == name)
}

/// `POST /verify/ИМЯ` с пришедшим телом и заголовками: верна ли подпись.
/// Несовпадение — обычное дело: в лог не пишется, соединение живёт дальше.
fn verified(core: &Core, app: &App, r: &Incoming, name: &str) -> Answer {
    let v = app
        .verify
        .iter()
        .map(|&i| &core.policy.verify[i])
        .find(|v| v.name == name)
        .ok_or_else(|| Denied::new(404, "this app has no such check"))?;
    if r.method != Method::Post {
        return Err(Denied::new(405, "only POST is accepted here"));
    }
    let wrong = core
        .secret(&v.secret)
        .and_then(|key| verify::check(v, &key, super::hmac::now(), &r.headers, &r.body))
        .map_err(|e| {
            say!("ERROR: verify {name}: {e}");
            Denied::new(503, "the key of this check is not set")
        })?;
    Ok(Some(match wrong {
        None => (200, "{\"valid\":true}\n".into()),
        Some(why) => (
            403,
            format!("{{\"valid\":false,\"error\":{}}}\n", json(why)),
        ),
    }))
}

fn answer(gate: &Gate, app: &App, r: &Incoming, stream: &mut TcpStream) -> Answer {
    if let Some(name) = r.target.strip_prefix("/verify/")
        && !gate.core.policy.verify.is_empty()
    {
        return verified(&gate.core, app, r, name);
    }
    let (i, c) = channel(gate, app, &r.target)
        .ok_or_else(|| Denied::new(404, "this app has no such channel"))?;
    let rest = split(&r.target).1;
    // Тело сжато или обёрнуто (`aws-chunked`), а заголовок об этом дальше не
    // идёт: получатель принял бы испорченное содержимое.
    if let Some((name, _)) = r.headers.iter().find(|(n, v)| {
        n.eq_ignore_ascii_case("content-encoding")
            && !v.eq_ignore_ascii_case("identity")
            && !c.forward.iter().any(|f| f.eq_ignore_ascii_case(n))
    }) {
        return Err(Denied::new(415, format!("{name} is not in forward")));
    }
    match &c.kind {
        Kind::Merge { .. } => {
            only_post(r, rest)?;
            let merge = gate.merges.iter().find(|m| m.channel == i);
            alert(merge, app, r).map(Some)
        }
        Kind::Queue(q) => {
            let queue = gate
                .queues
                .iter()
                .find(|q| q.channel == i)
                .ok_or_else(|| Denied::new(503, "no queue"))?;
            match &q.dynamic {
                Some(d) => dynamic(&gate.core, app, c, d, queue, r, rest).map(Some),
                None => {
                    only_post(r, rest)?;
                    enqueue(&gate.core, app, c, queue, "", r).map(Some)
                }
            }
        }
        Kind::Refuse {
            customers: Some(_), ..
        } if rest == "/keys" || rest.starts_with("/keys/") => customer_keys(&gate.core, c, r, rest).map(Some),
        Kind::Refuse { .. } => forward(&gate.core, gate.dials(app), app, c, r, rest, stream).map(|()| None),
        Kind::Lines { .. } => Err(Denied::new(404, "this app has no such channel")),
    }
}

/// Снимает обёртку AWS SDK. Старые клиенты называют её только в
/// `x-amz-content-sha256`: без проверки она осталась бы внутри файла.
fn unwrap(r: &mut Incoming) -> Result<(), Denied> {
    let named = |name: &str| {
        let mut all = r
            .headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name));
        all.next().map(|(_, v)| v.trim())
    };
    let coded = named("content-encoding").is_some_and(|v| v.eq_ignore_ascii_case("aws-chunked"));
    let streamed = named("x-amz-content-sha256").is_some_and(|v| v.starts_with("STREAMING-"));
    if !coded && !streamed {
        return Ok(());
    }
    let bad = || Denied::new(400, "bad aws-chunked body");
    let length = named("x-amz-decoded-content-length")
        .map(|v| v.parse::<usize>().map_err(|_| bad()))
        .transpose()?;
    super::aws::unwrap(&mut r.body).ok_or_else(bad)?;
    if length.is_some_and(|n| n != r.body.len()) {
        return Err(bad());
    }
    if coded {
        r.headers
            .retain(|(n, _)| !n.eq_ignore_ascii_case("content-encoding"));
    }
    Ok(())
}

fn only_post(r: &Incoming, rest: &str) -> Result<(), Denied> {
    if r.method != Method::Post {
        return Err(Denied::new(405, "only POST is accepted here"));
    }
    if !rest.is_empty() {
        return Err(Denied::new(404, "the path is /CHANNEL"));
    }
    Ok(())
}

/// Алерт: текст или объект JSON с полем `text`.
fn alert(merge: Option<&Merge>, app: &App, r: &Incoming) -> Result<(u16, String), Denied> {
    if r.body.len() > MAX_ALERT {
        return Err(Denied::new(413, "an alert is up to 8 KiB"));
    }
    let is_json = r
        .content_type
        .as_deref()
        .and_then(|t| t.split(';').next())
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json"));
    let text = if is_json {
        rules::json(&r.body)
            .and_then(|fields| fields.into_iter().find(|(name, _)| name == "text"))
            .map(|(_, text)| text)
            .ok_or_else(|| Denied::new(400, "a JSON object with \"text\" is expected"))?
    } else {
        String::from_utf8(r.body.clone()).map_err(|_| Denied::new(400, "not UTF-8"))?
    };
    if text.trim().is_empty() {
        return Err(Denied::new(400, "the text is empty"));
    }
    let event: String = text.chars().take(2000).collect();
    let event = format!("{{\"time\":{},\"text\":{}}}", unix(), json(&event));
    merge
        .and_then(|m| {
            m.with(Some(&app.name), |f| {
                f.push(Instant::now(), None, &text, event);
            })
        })
        .ok_or_else(|| Denied::new(503, "no channel"))?;
    Ok((202, "{\"accepted\":true}\n".into()))
}

fn enqueue(
    core: &Core,
    app: &App,
    c: &Channel,
    queue: &Queue,
    target: &str,
    r: &Incoming,
) -> Result<(u16, String), Denied> {
    let key = |name: &str| name.eq_ignore_ascii_case("idempotency-key");
    let is_shared = matches!(&c.kind, Kind::Queue(q) if q.is_shared());
    let m = queue::Incoming {
        key: r
            .headers
            .iter()
            .find(|(n, _)| key(n))
            .map(|(_, v)| v.as_str()),
        kind: r
            .content_type
            .as_deref()
            .unwrap_or("application/octet-stream"),
        // Общую очередь получатель видит одним клиентом: чужой ключ повтора
        // занимать нельзя и здесь.
        headers: forwarded(c, r)
            .filter(|(n, _)| !key(n))
            .map(|(n, v)| match is_shared && is_retry_key(n) {
                true => (n, retry_key(&app.name, v)),
                false => (n, v.to_string()),
            })
            .collect(),
        body: &r.body,
    };
    let id = queue.accept(core, &app.name, target, &m)?;
    Ok((202, format!("{{\"id\":{}}}\n", json(&id))))
}

/// Заголовки программы, которые идут получателю.
fn forwarded<'a>(c: &'a Channel, r: &'a Incoming) -> impl Iterator<Item = (&'a str, &'a str)> {
    r.headers
        .iter()
        .filter(|(n, _)| c.forward.iter().any(|f| f.eq_ignore_ascii_case(n)))
        .map(|(n, v)| (n.as_str(), v.as_str()))
}

/// Ключ повтора — чтобы поставщик не выполнил операцию дважды.
fn is_retry_key(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.contains("idempoten") || name == "paypal-request-id"
}

/// Ключ повтора программы `app` в общем канале. Поставщик видит одного
/// клиента: под своим именем ключа взломанная программа заняла бы чужой, и
/// платёж соседа не прошёл бы, а она получила бы ответ на него. Вид UUID
/// принимают все: у одних поставщиков ключ не длиннее 36–64 знаков, другие
/// ждут именно UUID.
fn retry_key(app: &str, key: &str) -> String {
    let text = format!("{app}\n{key}");
    let hash = ring::digest::digest(&ring::digest::SHA256, text.as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&hash.as_ref()[..16]);
    b[6] = b[6] & 0x0f | 0x80; // версия 8: содержимое своё
    b[8] = b[8] & 0x3f | 0x80;
    let hex: String = b.iter().map(|b| format!("{b:02x}")).collect();
    let part = |r: std::ops::Range<usize>| &hex[r];
    format!(
        "{}-{}-{}-{}-{}",
        part(0..8),
        part(8..12),
        part(12..16),
        part(16..20),
        part(20..32)
    )
}

/// `POST /КАНАЛ/targets` — добавить адрес, `GET` и `DELETE
/// /КАНАЛ/targets/НОМЕР` — состояние и удаление, `POST /КАНАЛ/НОМЕР` —
/// сообщение.
fn dynamic(
    core: &Core,
    app: &App,
    c: &Channel,
    d: &Dynamic,
    queue: &Queue,
    r: &Incoming,
    rest: &str,
) -> Result<(u16, String), Denied> {
    let targets = queue
        .targets
        .as_ref()
        .ok_or_else(|| Denied::new(503, "no addresses"))?;
    let unknown = || Denied::new(404, "no such address");
    let parts: Vec<&str> = rest.split('/').skip(1).collect();
    match (r.method, &parts[..]) {
        (Method::Post, ["targets"]) => {
            let url = rules::json(&r.body)
                .and_then(|fields| match &fields[..] {
                    [(name, url)] if name == "url" => Some(url.clone()),
                    _ => None,
                })
                .ok_or_else(|| Denied::new(400, "a JSON object with \"url\" is expected"))?;
            // Нет ключа — отказ до траты квоты.
            let master = master_key(core, c)?;
            let (id, state, new) = targets.add(core, d, &url)?;
            let secret = targets::shown_key(&targets::target_key(&master, &id));
            let body = format!(
                "{{\"id\":\"{id}\",\"state\":\"{}\",\"secret\":\"{secret}\"}}\n",
                state.text()
            );
            Ok((if new { 201 } else { 200 }, body))
        }
        (Method::Get, ["targets", id]) => {
            let state = targets.state(d, id).ok_or_else(unknown)?;
            Ok((
                200,
                format!("{{\"id\":\"{id}\",\"state\":\"{}\"}}\n", state.text()),
            ))
        }
        (Method::Delete, ["targets", id]) => {
            if !targets.remove(id)? {
                return Err(unknown());
            }
            queue.forget(id);
            Ok((200, "{\"removed\":true}\n".into()))
        }
        (Method::Post, [id]) => enqueue(core, app, c, queue, id, r),
        _ => Err(Denied::new(
            404,
            "the path is /CHANNEL/targets or /CHANNEL/ID",
        )),
    }
}

/// `POST /КАНАЛ/keys` — ключ клиента, `GET` и `DELETE /КАНАЛ/keys/НОМЕР` —
/// есть ли он и удаление. Самого ключа в ответах нет.
fn customer_keys(
    core: &Core,
    c: &Channel,
    r: &Incoming,
    rest: &str,
) -> Result<(u16, String), Denied> {
    let id = rest.strip_prefix("/keys/");
    match (r.method, id) {
        (Method::Post, None) => {
            let (is_new, id_token) = core.add_customer(c, &r.body)?;
            let id_token = id_token.map_or(String::new(), |t| format!(",\"id_token\":{}", json(&t)));
            Ok((
                if is_new { 201 } else { 200 },
                format!("{{\"saved\":true{id_token}}}\n"),
            ))
        }
        (Method::Get, Some(id)) => {
            let host = core.customer(c, id)?.host;
            let host = host.map_or(String::new(), |h| format!(",\"host\":{}", json(&h)));
            Ok((200, format!("{{\"saved\":true{host}}}\n")))
        }
        (Method::Delete, Some(id)) => match core.remove_customer(c, id)? {
            true => Ok((200, "{\"removed\":true}\n".into())),
            false => Err(Denied::new(404, "no key of this customer")),
        },
        _ => Err(Denied::new(
            405,
            "POST /CHANNEL/keys, GET or DELETE /CHANNEL/keys/ID",
        )),
    }
}

/// Общий ключ подписи канала: из него — ключ каждого адреса.
fn master_key(core: &Core, c: &Channel) -> Result<Vec<u8>, Denied> {
    let Kind::Queue(policy::Queue {
        sign: Some(name), ..
    }) = &c.kind
    else {
        return Err(Denied::new(503, "no key"));
    };
    let secret = core.secret(name).map_err(|e| {
        say!("ERROR: {}: {e}", c.name);
        Denied::new(503, "the key of this channel is not set")
    })?;
    Ok(targets::key_bytes(&secret))
}

/// Канал `refuse`: запрос уходит сразу, программа получает ответ поставщика.
/// Квота засчитывается до отправки и не возвращается: что стало с операцией
/// после обрыва, неизвестно.
fn forward(
    core: &Core,
    dials: Option<&'static https::Dials>,
    app: &App,
    c: &Channel,
    r: &Incoming,
    rest: &str,
    stream: &mut TcpStream,
) -> Result<(), Denied> {
    let Kind::Refuse {
        to,
        rules,
        per_minute,
        per_day,
        wait_s,
        stream: by_parts,
        writers,
        follow,
        customers,
        ..
    } = &c.kind
    else {
        return Err(Denied::new(503, "no channel"));
    };
    // `/КАНАЛ/ХОСТ/ПУТЬ`: правила сравнивают путь после хоста.
    // `/КАНАЛ/КЛИЕНТ/ПУТЬ`: ключ и хост — те, что записаны.
    let (customer, rest) = match customers {
        Some(_) => {
            let (id, path) = split(rest);
            let path = if path.is_empty() { "/" } else { path };
            (Some((id, core.customer(c, id)?)), path)
        }
        None => (None, rest),
    };
    let (host, rest) = match to {
        To::Any(_) if let Some((_, own)) = &customer => (own.host.as_deref(), rest),
        To::Any(domain) => {
            let (host, path) = split(rest);
            if !policy::host_matches(domain, host) {
                return Err(Denied::new(
                    403,
                    format!("the path is /CHANNEL/HOST/PATH, the host is {domain}"),
                ));
            }
            (Some(host), if path.is_empty() { "/" } else { path })
        }
        _ => (None, rest),
    };
    let (rule, charge, kind) = if rules.is_empty() {
        only_post(r, rest)?;
        let kind = r
            .content_type
            .as_deref()
            .unwrap_or("application/octet-stream");
        let key = format!("{}/all", c.name);
        let charge = Charge {
            day: vec![Spend {
                key: key.clone(),
                add: 1,
                limit: *per_day,
                over: "the daily limit is used up".into(),
            }],
            minute: per_minute.map(|n| (key, n)),
        };
        (None, charge, Some(kind))
    } else {
        let ask = Ask {
            method: r.method,
            target: rest,
            content_type: r.content_type.as_deref(),
            headers: &r.headers,
            body: &r.body,
        };
        let (rule, charge) = rules::admit(&c.name, rules, &ask)?;
        let kind = match rule.body {
            _ if rule.content_type.is_some() => rule.content_type.as_deref(),
            // С границей частей, которую проверил разбор.
            rules::BodyKind::Multipart => r.content_type.as_deref(),
            rules::BodyKind::Raw => Some(
                r.content_type
                    .as_deref()
                    .unwrap_or("application/octet-stream"),
            ),
            other => other.content_type(),
        };
        (Some(rule), charge, kind)
    };
    let charge = charge.of_app(&app.name, *writers);
    // Не WebSocket — отказ до квоты.
    let socket = match rule {
        Some(rule) if rule.body == rules::BodyKind::WebSocket => {
            if !r.websocket {
                return Err(Denied::new(400, "a WebSocket handshake is expected here"));
            }
            Some((rule, ws::asked(&r.headers)?))
        }
        _ => None,
    };
    let unauthorized = || match &customer {
        Some((id, _)) => core.customer_unauthorized(c, id),
        None => core.unauthorized(c),
    };
    let no_key = |e| {
        say!("ERROR: {}: {e}", c.name);
        Denied::new(503, "the key of this channel is not set or gives no token")
    };
    // Ключ — до квоты: пока его нет, она не тратится, запрос не уйдёт. Токен
    // клиента обновляется только ради запроса, который разрешён правилами.
    let key = match &customer {
        Some((id, own)) => Some(core.customer_key(c, id, own)?),
        None => None,
    };
    let key = key.as_deref();
    let own = core.headers(c, key).map_err(no_key)?;
    let http = core.identity(c).map_err(no_key)?;
    let http = http.as_deref().unwrap_or(&core.http);
    let day = unix() / DAY;
    // Успешный ответ целиком: расход — тот, который он назвал.
    let settle = |told: actual::Reader| {
        if let Some(rule) = rule {
            let told = rule.told(&charge, &told.done());
            core.store.correct(&told, day);
        }
    };
    let reader = |answer: &https::Resp| {
        let fields = rule.filter(|_| (200..300).contains(&answer.status));
        actual::Reader::new(
            fields.into_iter().flat_map(Rule::answer_fields),
            answer.header("content-type").unwrap_or(""),
        )
    };
    let asked: Vec<(&str, String)> = forwarded(c, r)
        .map(|(name, value)| match *writers > 1 && is_retry_key(name) {
            true => (name, retry_key(&app.name, value)),
            false => (name, value.to_string()),
        })
        .collect();
    let mut headers: Vec<(&str, &str)> = own
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    headers.extend(asked.iter().map(|(name, value)| (*name, value.as_str())));
    if let Some(rule) = rule {
        let own = rule.headers.iter();
        headers.extend(own.map(|(name, value)| (name.as_str(), value.as_str())));
    }
    let mut url = match host {
        Some(host) => format!("https://{host}"),
        None => core
            .address(to, &["https://", "http://127.0.0.1:"], key)
            .map_err(no_key)?,
    };
    let mut hidden = own.keys.clone();
    // Адрес из секрета программа тоже не узнаёт.
    if matches!(to, To::Secret(_)) {
        hidden.extend(secret_parts(&url));
    }
    if rule.is_some() {
        url = join(&url, rest);
    }
    let shown = match rule {
        Some(rule) => format!("{}: {}", rule.name, r.shown()),
        None => r.shown(),
    };
    let filled = match rule {
        Some(rule) => rule
            .fill(&r.body, |name| core.key(name, key))
            .map_err(no_key)?,
        None => None,
    };
    let body = kind.map(|kind| (kind, filled.as_deref().unwrap_or(&r.body)));
    let method = method_name(r.method);
    let (url, signature) = core
        .signed(c, &own, method, url, &headers, body)
        .map_err(no_key)?;
    headers.extend(signature.iter().map(|(n, v)| (n.as_str(), v.as_str())));
    let limits = Limits {
        silence: Duration::from_secs(*wait_s),
        // Хост назвала программа: частную сеть она так не достанет.
        public_only: host.is_some(),
        dials,
        ..Limits::default()
    };
    // Всё, что может отказать до отправки, позади.
    core.store.take(&charge)?;
    // Запрос не ушёл — трата за сутки возвращается, а место в минуте нет: оно
    // сдерживает и попытки. Ушёл ли он, неизвестно — не возвращается, и повтор
    // — с ключом идемпотентности.
    let no_answer = |e: https::Failed| {
        let is_busy = e == https::Failed::Busy;
        if is_busy || matches!(e, https::Failed::Unsent(_)) {
            let back: Vec<(&Spend, u64)> = charge.day.iter().map(|s| (s, 0)).collect();
            core.store.correct(&back, day);
        }
        let e = String::from(e);
        say!("{}: {shown}: {e}", c.name);
        if is_busy {
            return busy(e);
        }
        Denied::new(502, "no answer from the provider")
    };
    let hops = Hops {
        core,
        c,
        follow,
        hidden: &hidden,
        shown: &shown,
        // Ключи, постоянные заголовки и подпись другому хосту не идут.
        headers: asked.iter().map(|(n, v)| (*n, v.as_str())).collect(),
        method,
    };
    if let Some((rule, asked_key)) = socket {
        let own_key = ws::new_key().map_err(no_key)?;
        headers.extend([
            ("Connection", "Upgrade"),
            ("Upgrade", "websocket"),
            ("Sec-WebSocket-Version", "13"),
            ("Sec-WebSocket-Key", &own_key),
        ]);
        let limits = Limits {
            deadline: ws::LIFE + REQUEST_TIME,
            ..limits
        };
        let reply = http
            .begin(method, &url, &headers, body, limits)
            .map_err(no_answer)?;
        say!("{}: {shown}: {}", c.name, reply.head.status);
        if reply.head.status == 401 {
            unauthorized();
        }
        if reply.head.status != 101 {
            return relay(core, c, reply, &hidden, false, stream, |_| ()).map(|_| ());
        }
        let named = |name| reply.head.header(name);
        if named("sec-websocket-accept") != Some(&ws::accept(&own_key))
            || named("sec-websocket-extensions").is_some()
        {
            return Err(no_answer(https::Failed::Sent("a bad WebSocket handshake".into())));
        }
        let mut head = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n",
            ws::accept(&asked_key)
        );
        if let Some(v) = named("sec-websocket-protocol").filter(|v| !leaks(&hidden, v.as_bytes())) {
            head.push_str(&format!("Sec-WebSocket-Protocol: {v}\r\n"));
        }
        head.push_str("\r\n");
        if stream.write_all(head.as_bytes()).is_err() {
            return Ok(());
        }
        let mut judge = Messages {
            core,
            app,
            writers: *writers,
            c,
            rules,
            opened: rule,
            hidden: &hidden,
            key,
            big: None,
        };
        let why = ws::run(stream, reply.into_duplex(), &mut judge);
        say!("{}: {shown}: {why}", c.name);
        return Ok(());
    }
    if *by_parts {
        let limits = Limits {
            deadline: STREAM_TIME,
            ..limits
        };
        let mut reply = http
            .begin(method, &url, &headers, body, limits)
            .map_err(no_answer)?;
        say!("{}: {shown}: {}", c.name, reply.head.status);
        if reply.head.status == 401 {
            unauthorized();
        }
        let mut told = reader(&reply.head);
        for _ in 0..MAX_HOPS {
            let Some(url) = hops.next(&reply.head)? else {
                break;
            };
            reply = core
                .http
                .begin(method, &url, &hops.headers, None, hops.limits(limits))
                .map_err(|e| hops.failed(e))?;
            // Расход называет поставщик, а не хранилище файлов.
            told = no_reader();
        }
        let head = r.method == Method::Head;
        let mut big = None;
        if relay(core, c, reply, &hidden, head, stream, |part| {
            // Нет места держать ответ — расход останется списанным.
            match hold(&mut big, told.held() + part.len(), &app.name, core) {
                true => told.feed(part),
                false => told.fail(),
            }
        })? {
            settle(told);
        }
        return Ok(());
    }
    let app_name = app.name.as_str();
    let alone = core.policy.apps.len() == 1;
    let mut answer = http
        .begin(method, &url, &headers, body, limits)
        .and_then(|reply| whole(reply, app_name, alone, limits.deadline))
        .map_err(no_answer)?;
    say!("{}: {shown}: {}", c.name, answer.status);
    if answer.status == 401 {
        unauthorized();
    }
    let mut told = reader(&answer);
    for _ in 0..MAX_HOPS {
        let Some(url) = hops.next(&answer)? else {
            break;
        };
        answer = core
            .http
            .begin(method, &url, &hops.headers, None, hops.limits(limits))
            .and_then(|reply| whole(reply, app_name, alone, limits.deadline))
            .map_err(|e| hops.failed(e))?;
        told = no_reader();
    }
    told.feed(&answer.body);
    settle(told);
    // Отладочный адрес поставщика, который возвращает заголовки, выдал бы
    // ключ программе.
    if leaks(&hidden, &answer.body) {
        return Err(withheld(core, c));
    }
    let mut head = answer_head(core, c, &answer, &hidden)?;
    if r.method == Method::Head {
        head.push_str(&named_length(&answer));
    } else if answer.status != 204 && answer.status != 304 {
        head.push_str(&format!("Content-Length: {}\r\n", answer.body.len()));
    }
    head.push_str("\r\n");
    let _ = stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(&answer.body));
    Ok(())
}

/// Доля программы в новых соединениях кончилась: место вернётся за секунды.
fn busy(why: String) -> Denied {
    Denied::new(503, why).retry(5)
}

/// Что из секретного адреса узнают в ответе: он весь, его путь — серверы
/// называют в ошибках только путь — и длинные части пути и строки запроса.
/// Короткие — обычные слова: ответ с ними не утечка.
fn secret_parts(url: &str) -> Vec<String> {
    const LONG: usize = 16;
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let path = rest.find('/').map_or("", |i| &rest[i..]);
    let own_path = path.split('?').next().unwrap_or("");
    let parts = path.split(['/', '?', '&', '=']);
    let long = [path, own_path, own_path.trim_end_matches('/')]
        .into_iter()
        .chain(parts)
        .filter(|p| p.len() >= LONG);
    let mut all: Vec<String> = std::iter::once(url).chain(long).flat_map(super::spellings).collect();
    all.sort();
    all.dedup();
    all
}

/// Ответ, который держат в памяти целиком, — не больше.
const MAX_WHOLE: usize = 4 << 20;
/// Ответ длиннее занимает место [`Big`]: 32 соединения по [`MAX_WHOLE`] не
/// поместились бы в память шлюза.
const SMALL_WHOLE: usize = 256 << 10;
/// Мест на весь шлюз и на одну программу, если их несколько.
const MAX_BIG: usize = 6;
const MAX_BIG_APP: usize = 3;

/// Кто сейчас держит большие ответы.
static BIG: Mutex<Vec<String>> = Mutex::new(Vec::new());
static BIG_FREED: Condvar = Condvar::new();

/// Место большого ответа.
struct Big(String);

impl Big {
    /// Ждёт место не дольше `wait`: запрос уже исполнен, и отказ стоил бы
    /// программе ответа.
    fn take(app: &str, alone: bool, wait: Duration) -> Option<Big> {
        let most = if alone { MAX_BIG } else { MAX_BIG_APP };
        let all = BIG.lock().unwrap_or_else(|e| e.into_inner());
        let (mut all, _) = BIG_FREED
            .wait_timeout_while(all, wait, |all| {
                all.len() >= MAX_BIG || all.iter().filter(|a| *a == app).count() >= most
            })
            .unwrap_or_else(|e| e.into_inner());
        if all.len() >= MAX_BIG || all.iter().filter(|a| *a == app).count() >= most {
            return None;
        }
        all.push(app.into());
        Some(Big(app.into()))
    }
}

impl Drop for Big {
    fn drop(&mut self) {
        let mut all = BIG.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(i) = all.iter().position(|a| *a == self.0) {
            all.swap_remove(i);
        }
        BIG_FREED.notify_all();
    }
}

/// Ответ целиком вместе с занятым местом.
struct Whole {
    answer: https::Resp,
    _big: Option<Big>,
}

impl std::ops::Deref for Whole {
    type Target = https::Resp;
    fn deref(&self) -> &https::Resp {
        &self.answer
    }
}

fn whole(mut reply: https::Reply, app: &str, alone: bool, wait: Duration) -> Result<Whole, https::Failed> {
    let mut big = None;
    let mut body = Vec::new();
    while let Some(part) = reply.next().map_err(https::Failed::Sent)? {
        let len = body.len() + part.len();
        if len > MAX_WHOLE {
            return Err(https::Failed::Sent("response too large".into()));
        }
        if len > SMALL_WHOLE && big.is_none() {
            let place = Big::take(app, alone, wait)
                .ok_or_else(|| https::Failed::Sent("too many large responses at once".into()))?;
            big = Some(place);
            // Одним куском: рост удвоением держал бы две копии.
            body.reserve_exact(MAX_WHOLE - body.len());
        }
        body.extend_from_slice(&part);
    }
    reply.head.body = body;
    Ok(Whole {
        answer: reply.head,
        _big: big,
    })
}

/// Перенаправлений подряд.
const MAX_HOPS: usize = 3;

/// Перенаправления `GET` и `HEAD` на хосты из `follow`: файл часто лежит не у
/// самого поставщика, а программе туда хода нет.
struct Hops<'a> {
    core: &'a Core,
    c: &'a Channel,
    follow: &'a [String],
    hidden: &'a [String],
    shown: &'a str,
    /// Заголовки программы из `forward`, например `Range`.
    headers: Vec<(&'a str, &'a str)>,
    method: &'a str,
}

impl Hops<'_> {
    /// Куда идти дальше; `None` — этот ответ и есть последний.
    fn next(&self, answer: &https::Resp) -> Result<Option<String>, Denied> {
        if !matches!(answer.status, 301 | 302 | 303 | 307 | 308)
            || !matches!(self.method, "GET" | "HEAD")
        {
            return Ok(None);
        }
        let Some((url, host)) = answer.header("location").and_then(|to| {
            let url = to.split('#').next()?;
            let host = url.strip_prefix("https://")?.split(['/', '?']).next()?;
            Some((url, host))
        }) else {
            return Ok(None);
        };
        if !self.follow.iter().any(|f| policy::host_matches(f, host)) {
            return Ok(None);
        }
        if leaks(self.hidden, url.as_bytes()) {
            return Err(withheld(self.core, self.c));
        }
        say!("{}: {}: {}: on to {host}", self.c.name, self.shown, answer.status);
        Ok(Some(match url.split_once('?') {
            // Без `/` строка запроса попала бы в имя хоста.
            Some((base, query)) if base.len() == "https://".len() + host.len() => {
                format!("{base}/?{query}")
            }
            _ => url.into(),
        }))
    }

    /// Адрес назвал чужой ответ: частную сеть он не откроет.
    fn limits(&self, limits: Limits) -> Limits {
        Limits {
            public_only: true,
            ..limits
        }
    }

    fn failed(&self, e: https::Failed) -> Denied {
        let is_busy = e == https::Failed::Busy;
        let e = String::from(e);
        say!("{}: {}: {e}", self.c.name, self.shown);
        if is_busy {
            return busy(e);
        }
        Denied::new(502, "no answer from the host of the redirect")
    }
}

/// Расхода в этом ответе не ищут.
fn no_reader() -> actual::Reader<'static> {
    actual::Reader::new(std::iter::empty(), "")
}

/// Есть ли в тексте ключ канала.
fn leaks(hidden: &[String], text: &[u8]) -> bool {
    hidden
        .iter()
        .any(|key| https::find(text, key.as_bytes()).is_some())
}

/// Ответ с ключом внутри: владельцу — предупреждение, программе — отказ.
fn withheld(core: &Core, c: &Channel) -> Denied {
    core.warn_hourly(&format!("{}/leak", c.name), || {
        format!(
            "{}: the answer of the provider contains the key: withheld",
            c.name
        )
    });
    Denied::new(502, "the answer contains the key")
}

/// Ответ на `HEAD`: длина — только со слов поставщика.
fn named_length(answer: &https::Resp) -> String {
    answer
        .header("content-length")
        .and_then(|v| v.parse::<u64>().ok())
        .map_or(String::new(), |n| format!("Content-Length: {n}\r\n"))
}

/// Эти заголовки поставщика программе не идут: они про соединение с ним,
/// шлюз пишет их сам, либо (`Set-Cookie`) заменяют ключ.
const NOT_PASSED: [&str; 14] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authentication-info",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "content-type",
    "retry-after",
    "set-cookie",
    "alt-svc",
];

/// Начало ответа программе: код и заголовки, которые она видит. Без длины и
/// пустой строки.
fn answer_head(
    core: &Core,
    c: &Channel,
    answer: &https::Resp,
    hidden: &[String],
) -> Result<String, Denied> {
    let kind = answer
        .header("content-type")
        .unwrap_or("application/octet-stream");
    let retry = answer.header("retry-after");
    if [Some(kind), retry]
        .into_iter()
        .flatten()
        .any(|v| leaks(hidden, v.as_bytes()))
    {
        return Err(withheld(core, c));
    }
    let mut head = format!(
        "HTTP/1.1 {} -\r\nContent-Type: {kind}\r\nConnection: close\r\n",
        answer.status
    );
    if let Some(v) = retry {
        head.push_str(&format!("Retry-After: {v}\r\n"));
    }
    // Названное в `Connection` — тоже только про то соединение.
    let hop = answer.header("connection").unwrap_or("");
    let hop: Vec<&str> = hop.split(',').map(str::trim).collect();
    for (name, value) in &answer.headers {
        if NOT_PASSED.iter().any(|n| name.eq_ignore_ascii_case(n))
            || hop.iter().any(|n| name.eq_ignore_ascii_case(n))
        {
            continue;
        }
        // Ссылка на следующую страницу бывает с ключом из адреса: без неё
        // ответ годен, поэтому пропадает только заголовок.
        if leaks(hidden, value.as_bytes()) || leaks(hidden, name.as_bytes()) {
            let _ = withheld(core, c);
            continue;
        }
        // Библиотека программы сама пошла бы по адресу перенаправления, а
        // ядро приняло бы это соединение за признак взлома.
        let name = if (300..400).contains(&answer.status) && name.eq_ignore_ascii_case("location") {
            "X-Redirect-Location"
        } else {
            name
        };
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    Ok(head)
}

/// Сколько последних байт `text` ждут следующей части: в них мог начаться
/// ключ. С самим ключом хвост не сравнивается: программа видит, где кончилась
/// часть, и по ней подобрала бы ключ знак за знаком. Управляющих байтов в
/// ключах нет ([`Core::secret`]), поэтому событие SSE уходит сразу. Длина
/// ключа видна только с точностью до 64 байт.
fn held(hidden: &[String], text: &[u8]) -> usize {
    let longest = hidden.iter().map(String::len).max().unwrap_or(0);
    let tail = text.iter().rev().take(longest.next_multiple_of(64));
    tail.take_while(|b| !b.is_ascii_control()).count()
}

/// Канал со `stream = true`: части ответа уходят программе по мере прихода.
/// Обрыв и ключ в ответе — соединение закрывается без признака конца: принять
/// начало за целый ответ программа не может. `seen` видит каждую часть;
/// `true` — ответ пришёл и ушёл целиком.
fn relay(
    core: &Core,
    c: &Channel,
    mut reply: https::Reply,
    hidden: &[String],
    is_head: bool,
    stream: &mut TcpStream,
    mut seen: impl FnMut(&[u8]),
) -> Result<bool, Denied> {
    let mut head = answer_head(core, c, &reply.head, hidden)?;
    if is_head {
        head.push_str(&named_length(&reply.head));
    }
    let empty = is_head || matches!(reply.head.status, 204 | 304);
    let chunked = !empty && reply.length.is_none();
    if chunked {
        head.push_str("Transfer-Encoding: chunked\r\n");
    } else if let Some(n) = reply.length {
        head.push_str(&format!("Content-Length: {n}\r\n"));
    }
    head.push_str("\r\n");
    if stream.write_all(head.as_bytes()).is_err() {
        return Ok(false);
    }
    let mut data: Vec<u8> = Vec::new();
    loop {
        let more = match reply.next() {
            Ok(part) => part,
            Err(e) => {
                say!("{}: the answer is cut short: {e}", c.name);
                return Ok(false);
            }
        };
        let last = more.is_none();
        let more = more.unwrap_or_default();
        seen(&more);
        data.extend(more);
        if leaks(hidden, &data) {
            withheld(core, c);
            return Ok(false);
        }
        let ready = data.len() - if last { 0 } else { held(hidden, &data) };
        let mut wire = Vec::with_capacity(ready + 16);
        if chunked && ready > 0 {
            wire.extend_from_slice(format!("{ready:x}\r\n").as_bytes());
        }
        wire.extend(data.drain(..ready));
        if chunked && ready > 0 {
            wire.extend_from_slice(b"\r\n");
        }
        if chunked && last {
            wire.extend_from_slice(b"0\r\n\r\n");
        }
        // Программа ушла: соединение с поставщиком закрывается вместе с
        // `reply`, за остаток ответа никто не платит.
        let gone = stream.write_all(&wire).is_err();
        if gone || last {
            return Ok(last);
        }
    }
}

/// Правила о сообщениях одного соединения WebSocket.
struct Messages<'a> {
    core: &'a Core,
    app: &'a App,
    writers: usize,
    c: &'a Channel,
    rules: &'a [rules::Rule],
    opened: &'a rules::Rule,
    hidden: &'a [String],
    /// Ключ клиента, если канал с `customers`.
    key: Option<&'a str>,
    /// Место сообщения больше [`SMALL_WHOLE`].
    big: Option<Big>,
}

impl ws::Judge for Messages<'_> {
    fn send(&mut self, text: bool, data: Vec<u8>) -> Result<Vec<u8>, Denied> {
        let name = &self.c.name;
        let (rule, charge) = rules::admit_message(name, self.rules, self.opened, text, &data)?;
        let filled = rule
            .fill(&data, |name| self.core.key(name, self.key))
            .map_err(|e| {
                say!("ERROR: {name}: {e}");
                Denied::new(503, "the key of this channel is not set")
            })?;
        let charge = charge.of_app(&self.app.name, self.writers);
        self.core.store.take(&charge)?;
        Ok(filled.unwrap_or(data))
    }

    fn leaks(&mut self, data: &[u8]) -> bool {
        let found = leaks(self.hidden, data);
        if found {
            withheld(self.core, self.c);
        }
        found
    }

    fn room(&mut self, size: usize) -> bool {
        hold(&mut self.big, size, &self.app.name, self.core)
    }
}

/// Держит место [`Big`], пока в памяти больше [`SMALL_WHOLE`] байт одного
/// ответа; `false` — мест нет.
fn hold(big: &mut Option<Big>, size: usize, app: &str, core: &Core) -> bool {
    if size <= SMALL_WHOLE {
        *big = None;
    } else if big.is_none() {
        let alone = core.policy.apps.len() == 1;
        *big = Big::take(app, alone, Duration::from_secs(5));
        return big.is_some();
    }
    true
}

/// Путь и строка запроса программы — после пути и строки запроса канала.
fn join(base: &str, rest: &str) -> String {
    let Some((path, own)) = base.split_once('?') else {
        return format!("{base}{rest}");
    };
    match rest.split_once('?') {
        Some((more, query)) if !query.is_empty() => format!("{path}{more}?{own}&{query}"),
        Some((more, _)) => format!("{path}{more}?{own}"),
        None => format!("{path}{rest}?{own}"),
    }
}

struct Incoming {
    method: Method,
    target: String,
    content_type: Option<String>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    keep_alive: bool,
    /// Просит соединение WebSocket.
    websocket: bool,
    /// Держит место большого тела, пока запрос в работе.
    _large: Option<Large>,
}

/// Сколько может занять тело запроса.
struct Room<'a> {
    limit: usize,
    large: &'a Arc<AtomicUsize>,
}

impl Room<'_> {
    /// Тело в `n` байт помещается: место большого занимается один раз.
    fn take(&self, n: usize, held: &mut Option<Large>) -> Result<(), Bad> {
        if n > self.limit {
            return Err((413, "body too large"));
        }
        if n > MAX_BODY && held.is_none() {
            let place = Large(self.large.clone());
            if self.large.fetch_add(1, Ordering::AcqRel) >= MAX_LARGE {
                return Err((503, "too many large requests at once"));
            }
            *held = Some(place);
        }
        Ok(())
    }

    fn time(&self) -> Duration {
        if self.limit > MAX_BODY {
            LARGE_TIME
        } else {
            REQUEST_TIME
        }
    }
}

/// Занятое место большого тела.
struct Large(Arc<AtomicUsize>);

impl Drop for Large {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Предел тела у канала, в который пишет программа.
fn body_limit(gate: &Gate, app: &App, target: &str) -> usize {
    channel(gate, app, target)
        .and_then(|(_, c)| match c.kind {
            Kind::Refuse { max_body, .. } => max_body,
            _ => None,
        })
        .unwrap_or(MAX_BODY)
}

impl Incoming {
    /// Для лога: без строки запроса, в ней бывают данные клиентов.
    fn shown(&self) -> String {
        let path = self.target.split('?').next().unwrap_or("");
        let path: String = path.chars().take(120).collect();
        format!("{} {path}", method_name(self.method))
    }
}

/// Код ответа и причина.
type Bad = (u16, &'static str);
const SHORT: Bad = (400, "request cut short");

/// Читает запрос; `wire` — уже полученные байты, в нём же остаётся начало
/// следующего.
fn read_request<'a>(
    stream: &mut TcpStream,
    wire: &mut Vec<u8>,
    started: Instant,
    room: &dyn Fn(&str) -> Room<'a>,
) -> Result<Option<Incoming>, Bad> {
    let len = loop {
        match wsos_http1::head_len(wire).map_err(|r| (r.status(), r.reason()))? {
            Some(n) => break n,
            None if more(stream, wire, started, REQUEST_TIME)? == 0 => {
                return if wire.is_empty() {
                    Ok(None)
                } else {
                    Err(SHORT)
                };
            }
            None => {}
        }
    };
    let rest = wire.split_off(len);
    let head = std::mem::replace(wire, rest);
    let r = wsos_http1::parse_request(&head).map_err(|r| (r.status(), r.reason()))?;
    let text = |b: &[u8]| {
        std::str::from_utf8(b)
            .map(str::to_string)
            .map_err(|_| (400, "not UTF-8"))
    };
    let target = text(r.target(&head))?;
    let room = room(&target);
    let mut large = None;
    if let Body::Length(n) = r.body {
        let n = usize::try_from(n).unwrap_or(usize::MAX);
        room.take(n, &mut large)?;
    }
    if r.expect_continue {
        stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .map_err(|_| SHORT)?;
    }
    let mut body = Vec::new();
    let mut keep_alive = r.keep_alive;
    match r.body {
        Body::None | Body::UntilClose => {}
        Body::Length(n) => {
            let n = usize::try_from(n).unwrap_or(usize::MAX);
            wire.reserve_exact(n.saturating_sub(wire.len()));
            while wire.len() < n {
                if more(stream, wire, started, room.time())? == 0 {
                    return Err(SHORT);
                }
            }
            let rest = wire.split_off(n);
            body = std::mem::replace(wire, rest);
        }
        Body::Chunked => {
            keep_alive = false;
            let mut chunked = Chunked::default();
            loop {
                let done = chunked
                    .feed_with(wire, |d| body.extend_from_slice(d))
                    .map_err(|_| (400, "bad chunked body"))?;
                room.take(body.len(), &mut large)?;
                if done.is_some() {
                    break;
                }
                wire.clear();
                if more(stream, wire, started, room.time())? == 0 {
                    return Err(SHORT);
                }
            }
        }
    }
    let mut headers = Vec::new();
    for (name, value) in r.fields(&head) {
        headers.push((text(name)?, text(value)?));
    }
    Ok(Some(Incoming {
        method: r.method,
        target,
        content_type: r.header(&head, b"content-type").map(text).transpose()?,
        headers,
        body,
        keep_alive,
        websocket: r.websocket,
        _large: large,
    }))
}

fn more(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    started: Instant,
    time: Duration,
) -> Result<usize, Bad> {
    let left = time
        .checked_sub(started.elapsed())
        .filter(|d| !d.is_zero())
        .ok_or((408, "request timeout"))?;
    let _ = stream.set_read_timeout(Some(left));
    let mut chunk = [0u8; 8192];
    let n = stream
        .read(&mut chunk)
        .map_err(|_| (408, "request timeout"))?;
    buf.extend_from_slice(&chunk[..n]);
    Ok(n)
}

fn refuse(mut stream: &TcpStream, d: &Denied) {
    let body = format!("{{\"error\":{}}}\n", json(&d.why));
    let retry = d
        .retry_after
        .map_or(String::new(), |s| format!("Retry-After: {s}\r\n"));
    let _ = stream.write_all(
        format!(
            "HTTP/1.1 {} -\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{retry}Connection: close\r\n\r\n{body}",
            d.status,
            body.len()
        )
        .as_bytes(),
    );
}

#[cfg(test)]
pub mod tests {
    use super::super::{scratch, test_core};
    use super::*;
    use std::net::{Ipv4Addr, Shutdown};

    /// Запрос с обычным пределом тела.
    fn read_request(
        stream: &mut TcpStream,
        wire: &mut Vec<u8>,
        started: Instant,
    ) -> Result<Option<Incoming>, Bad> {
        let large = Arc::default();
        super::read_request(stream, wire, started, &|_| Room {
            limit: MAX_BODY,
            large: &large,
        })
    }
    use std::path::Path;
    use std::thread::JoinHandle;

    const POLICY: &str = r#"
[app.shop]
listen = 7001
channels = ["pay", "refund", "alerts", "hooks", "mail"]

[app.other]
listen = 7002
channels = ["alerts"]

[channel.pay]
to = "http://127.0.0.1:PORT"
overflow = "refuse"
secret = "pay_key"
forward = ["Idempotency-Key", "X-Request"]

[allow.get]
channel = "pay"
request = "GET /v1/thing"

[allow.create]
channel = "pay"
request = "POST /v1/things"
body = "form"
fields = ["name"]
values = ["name=widget"]
per_day = 1

[channel.refund]
to = "secret:refund_url"
overflow = "refuse"
per_day = 2

[channel.alerts]
to = "secret:url"
overflow = "merge"

[channel.mail]
to = "secret:url"
overflow = "queue"

[channel.hooks]
to = "dynamic"
overflow = "queue"
sign = "hook_key"
new_per_day = 2
total = 5
per_target_day = 5
"#;

    fn make_gate(dir: &Path, port: u16) -> Gate {
        let core = test_core(dir, &POLICY.replace("PORT", &port.to_string()));
        std::fs::write(dir.join("secrets/pay_key"), "s3cret\n").unwrap();
        Gate::new(core, &dir.display().to_string())
    }

    /// Что вернула бы программа `app` на этот запрос.
    pub fn ask(gate: &Gate, app: usize, raw: &str) -> String {
        let (mut client, server) = pair();
        client.write_all(raw.as_bytes()).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        serve(gate, &gate.core.policy.apps[app], server, &|| false);
        let mut out = String::new();
        client.read_to_string(&mut out).unwrap();
        out
    }

    fn post(path: &str, kind: &str, body: &str) -> String {
        format!(
            "POST {path} HTTP/1.1\r\nHost: out\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    #[test]
    fn a_port_serves_only_its_program() {
        let dir = scratch("peer");
        let dir = format!("{}/", dir.display());
        let peer: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        assert!(stranger(&dir, "shop", peer).is_none(), "nobody known");
        std::fs::write(format!("{dir}{peer}"), "shop\n").unwrap();
        assert!(stranger(&dir, "shop", peer).is_none());
        assert_eq!(stranger(&dir, "other", peer).unwrap().status, 403);
        assert_eq!(stranger(&dir, "sho", peer).unwrap().status, 403);
        // Не прочитать — не значит свой.
        let other: SocketAddr = "127.0.0.1:50001".parse().unwrap();
        std::fs::create_dir(format!("{dir}{other}")).unwrap();
        assert_eq!(stranger(&dir, "shop", other).unwrap().status, 503);
    }

    const FORM: &str = "application/x-www-form-urlencoded";
    const JSON: &str = "application/json";

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        for s in [&client, &server] {
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        }
        (client, server)
    }

    fn parse(raw: &[u8]) -> Result<Option<Incoming>, Bad> {
        let (mut client, mut server) = pair();
        client.write_all(raw).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        read_request(&mut server, &mut Vec::new(), Instant::now())
    }

    /// Получатель на localhost.
    pub struct Receiver {
        pub url: String,
        port: u16,
        thread: JoinHandle<Vec<String>>,
    }

    impl Receiver {
        /// Полученные запросы: ждёт, пока придут все.
        pub fn requests(self) -> Vec<String> {
            self.thread.join().unwrap()
        }

        pub fn bodies(self) -> Vec<String> {
            self.requests()
                .into_iter()
                .map(|r| r.split_once("\r\n\r\n").unwrap().1.to_string())
                .collect()
        }
    }

    /// Отвечает этими кодами по очереди.
    pub fn receiver(statuses: Vec<u16>) -> Receiver {
        let answers = statuses
            .into_iter()
            .map(|s| format!("HTTP/1.1 {s} -\r\nContent-Length: 0\r\n\r\n"));
        upstream(answers.collect())
    }

    pub fn upstream(answers: Vec<String>) -> Receiver {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let thread = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for answer in answers {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut data = Vec::new();
                let mut chunk = [0u8; 16384];
                loop {
                    let n = stream.read(&mut chunk).unwrap();
                    data.extend_from_slice(&chunk[..n]);
                    let end = https::find(&data, b"\r\n\r\n").map(|e| {
                        let head = String::from_utf8_lossy(&data[..e]).to_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length: ")?.parse().ok())
                            .unwrap_or(0);
                        e + 4 + len
                    });
                    if n == 0 || end.is_some_and(|end| data.len() >= end) {
                        break;
                    }
                }
                stream.write_all(answer.as_bytes()).unwrap();
                seen.push(String::from_utf8_lossy(&data).into_owned());
            }
            seen
        });
        Receiver {
            url: format!("http://127.0.0.1:{port}"),
            port,
            thread,
        }
    }

    /// Программа узнаёт, верна ли подпись, и ничего больше; чужая проверка
    /// ей не дана.
    #[test]
    fn an_incoming_signature_is_checked_without_giving_the_key() {
        let dir = scratch("verify");
        let core = test_core(
            &dir,
            "[app.a]\nlisten = 7001\nverify = [\"shop\", \"none\"]\n[app.b]\nlisten = 7002\nverify = [\"none\"]\n[verify.shop]\nsecret = \"k\"\nheader = \"X-Shop: {}\"\noutput = \"base64\"\n[verify.none]\nsecret = \"no-such\"\nscheme = \"telegram-login\"\n",
        );
        std::fs::write(dir.join("secrets/k"), "app secret\n").unwrap();
        let gate = Gate::new(core, dir.to_str().unwrap());
        let ask = |app: usize, line: &str, tag: &str| {
            ask(&gate, app, &format!("{line} HTTP/1.1\r\nHost: out\r\nX-Shop: {tag}\r\nContent-Length: 8\r\n\r\n{{\"id\":1}}"))
        };
        let good = "YqD1pswzpynWyJeRb1EN3WgAdomFDWuY9Wxg/X7ac6A=";
        let out = ask(0, "POST /verify/shop", good);
        assert!(out.starts_with("HTTP/1.1 200 ") && out.ends_with("{\"valid\":true}\n"), "{out}");
        let out = ask(0, "POST /verify/shop", &good.replace(&good[..1], "A"));
        assert!(out.starts_with("HTTP/1.1 403 ") && out.contains("\"valid\":false"), "{out}");
        assert!(!out.contains(good) && !out.contains("app secret"), "{out}");
        for (app, line, code) in [
            (1, "POST /verify/shop", "404"),
            (0, "POST /verify/shop/x", "404"),
            (0, "PUT /verify/shop", "405"),
            (0, "POST /verify/none", "503"),
        ] {
            let out = ask(app, line, good);
            assert!(out.starts_with(&format!("HTTP/1.1 {code} ")), "{line}: {out}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn read_request_parses_bodies_and_reports_cut_input() {
        // Пустое соединение — не запрос; оборванная голова — 400.
        assert!(matches!(parse(b""), Ok(None)));
        assert_eq!(parse(b"GET / HTTP/1.1\r\n").err(), Some(SHORT));
        assert!(parse(b"BAD\r\n\r\n").is_err());
        let get = parse(
            b"GET /v1/thing?x=1 HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nX-Extra: yes\r\n\r\n",
        )
        .ok()
        .unwrap()
        .unwrap();
        assert_eq!(get.method, Method::Get);
        assert_eq!(get.target, "/v1/thing?x=1");
        assert_eq!(get.content_type.as_deref(), Some("application/json"));
        assert!(get.headers.contains(&("X-Extra".into(), "yes".into())));
        assert!(get.body.is_empty());
        assert_eq!(get.shown(), "GET /v1/thing");
        let long = Incoming {
            method: Method::Post,
            target: format!("/{}?q=secret", "a".repeat(130)),
            content_type: None,
            headers: Vec::new(),
            body: Vec::new(),
            keep_alive: false,
            websocket: false,
            _large: None,
        };
        assert_eq!(long.shown().chars().count(), "POST ".len() + 120);
        let post = parse(post("/v1/things", FORM, "name=widget").as_bytes())
            .ok()
            .unwrap()
            .unwrap();
        assert_eq!(post.body, b"name=widget");
        assert_eq!(
            parse(b"POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc").err(),
            Some(SHORT)
        );
        let big = format!(
            "POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY + 1
        );
        assert_eq!(parse(big.as_bytes()).err(), Some((413, "body too large")));
        assert_eq!(
            parse(b"GET / HTTP/1.1\r\nHost: x\r\nX-Bad: \xff\r\n\r\n").err(),
            Some((400, "not UTF-8"))
        );
        // Запрос идёт слишком долго.
        let (_client, mut server) = pair();
        let started = Instant::now()
            .checked_sub(REQUEST_TIME + Duration::from_secs(1))
            .unwrap();
        assert_eq!(
            read_request(&mut server, &mut Vec::new(), started).err(),
            Some((408, "request timeout"))
        );
    }

    #[test]
    fn read_request_reads_chunked_and_expect_continue() {
        let (mut client, mut server) = pair();
        client
            .write_all(
                b"POST /x HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
            )
            .unwrap();
        let request = read_request(&mut server, &mut Vec::new(), Instant::now())
            .ok()
            .unwrap()
            .unwrap();
        assert_eq!(request.body, b"{}");
        let mut reply = [0u8; 25];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"HTTP/1.1 100 Continue\r\n\r\n");

        let head = "POST /x HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n";
        let chunked = |body: &str| parse(format!("{head}{body}").as_bytes());
        let done = chunked("5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n");
        assert_eq!(done.ok().unwrap().unwrap().body, b"hello world");
        assert_eq!(chunked("5\r\nhel").err(), Some(SHORT));
        assert_eq!(chunked("zz\r\n").err(), Some((400, "bad chunked body")));
        let big = format!("40001\r\n{}\r\n0\r\n\r\n", "a".repeat(MAX_BODY + 1));
        assert_eq!(chunked(&big).err(), Some((413, "body too large")));

        // Частичный блок приходит вторым чтением.
        let (mut client, mut server) = pair();
        client
            .write_all(format!("{head}5\r\nhel").as_bytes())
            .unwrap();
        let reader =
            std::thread::spawn(move || read_request(&mut server, &mut Vec::new(), Instant::now()));
        std::thread::sleep(Duration::from_millis(20));
        client.write_all(b"lo\r\n0\r\n\r\n").unwrap();
        let done = reader.join().unwrap().ok().unwrap().unwrap();
        assert_eq!(done.body, b"hello");
    }

    #[test]
    fn a_connection_serves_several_requests_and_errors_close_it() {
        let dir = scratch("keep");
        let gate = make_gate(&dir, 1);
        let two =
            post("/alerts", "text/plain", "one") + &post("/alerts", JSON, "{\"text\":\"two\"}");
        let got = ask(&gate, 0, &two);
        assert_eq!(got.matches("HTTP/1.1 202 -").count(), 2, "{got}");
        assert_eq!(got.matches("Connection: keep-alive").count(), 2);
        let bad = post("/alerts", "text/plain", " ") + &post("/alerts", "text/plain", "next");
        let got = ask(&gate, 0, &bad);
        assert!(got.starts_with("HTTP/1.1 400 -"), "{got}");
        assert!(
            got.contains("Connection: close") && !got.contains("202"),
            "{got}"
        );
        for (app, raw, status) in [
            // Чужой канал, чужой путь, чужой метод.
            (1, post("/mail", JSON, "{}"), 404),
            (0, post("/none", JSON, "{}"), 404),
            (0, post("/alerts/x", JSON, "{\"text\":\"a\"}"), 404),
            (0, post("/alerts?x", JSON, "{\"text\":\"a\"}"), 404),
            (0, "GET /alerts HTTP/1.1\r\nHost: out\r\n\r\n".into(), 405),
            (0, post("/alerts", JSON, "[]"), 400),
            (0, post("/alerts", JSON, "{\"msg\":\"a\"}"), 400),
            (
                0,
                post("/alerts", "text/plain", &"x".repeat(MAX_ALERT + 1)),
                413,
            ),
            (0, "BAD\r\n\r\n".into(), 400),
        ] {
            let got = ask(&gate, app, &raw);
            assert!(got.starts_with(&format!("HTTP/1.1 {status} -")), "{got}");
        }
        assert_eq!(ask(&gate, 0, ""), "");
        // Много соединений: следующий запрос — в новом.
        let (mut client, server) = pair();
        client.write_all(two.as_bytes()).unwrap();
        serve(&gate, &gate.core.policy.apps[0], server, &|| true);
        let mut got = String::new();
        let _ = client.read_to_string(&mut got);
        assert_eq!(got.matches("HTTP/1.1 202 -").count(), 1, "{got}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn refusals_have_exact_shape() {
        let (mut client, server) = pair();
        refuse(&server, &Denied::new(429, "too \"many\"\\now").retry(7));
        drop(server);
        let mut out = String::new();
        client.read_to_string(&mut out).unwrap();
        assert!(out.starts_with("HTTP/1.1 429 -\r\n"));
        assert!(out.contains("Retry-After: 7\r\n"));
        assert!(out.ends_with("{\"error\":\"too \\\"many\\\"\\\\now\"}\n"));
    }

    #[test]
    fn rules_quota_and_answers_of_the_provider() {
        let dir = scratch("serve");
        let server = upstream(vec![
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nRetry-After: 9\r\nContent-Length: 8\r\n\r\n{\"ok\":1}".into(),
            "HTTP/1.1 304 Not Modified\r\n\r\n".into(),
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\nok".into(),
        ]);
        let gate = make_gate(&dir, server.port);
        let get = ask(
            &gate,
            0,
            "GET /pay/v1/thing HTTP/1.1\r\nHost: pay\r\nIdempotency-Key: abc\r\nX-Request: yes\r\nX-Hidden: no\r\n\r\n",
        );
        assert!(get.starts_with("HTTP/1.1 200 -\r\n"), "{get}");
        assert!(get.contains("Content-Type: application/json\r\n"), "{get}");
        assert!(get.contains("Retry-After: 9\r\n"), "{get}");
        assert!(
            get.ends_with("Content-Length: 8\r\n\r\n{\"ok\":1}"),
            "{get}"
        );
        let bare = ask(&gate, 0, "GET /pay/v1/thing HTTP/1.1\r\nHost: pay\r\n\r\n");
        assert!(bare.starts_with("HTTP/1.1 304 -\r\n"), "{bare}");
        assert!(bare.contains("Content-Type: application/octet-stream\r\n"));
        assert!(!bare.contains("Content-Length:"));

        let create = post("/pay/v1/things", FORM, "name=widget");
        let done = ask(&gate, 0, &create);
        assert!(done.starts_with("HTTP/1.1 200 -\r\n"), "{done}");
        let saved = std::fs::read_to_string(dir.join("quotas")).unwrap();
        assert!(saved.contains("pay/create 1\n"), "{saved}");
        // Второй запрос упирается в per_day = 1 и до поставщика не доходит.
        let limited = ask(&gate, 0, &create);
        assert!(limited.starts_with("HTTP/1.1 429 -\r\n"), "{limited}");
        assert!(limited.contains("Retry-After: 3600\r\n"), "{limited}");
        for raw in [
            post("/pay/v1/things", FORM, "name=other"),
            post("/pay/v1/things/", FORM, "name=widget"),
            post("/pay", FORM, "name=widget"),
            "GET /pay/v1/thing?x=1 HTTP/1.1\r\nHost: pay\r\n\r\n".into(),
        ] {
            let no = ask(&gate, 0, &raw);
            assert!(no.starts_with("HTTP/1.1 403 -\r\n"), "{raw}: {no}");
        }
        let seen = server.requests();
        let first = &seen[0];
        assert!(first.starts_with("GET /v1/thing HTTP/1.1\r\n"), "{first}");
        assert!(
            first.contains("Authorization: Bearer s3cret\r\n"),
            "{first}"
        );
        assert!(first.contains("Idempotency-Key: abc\r\n"), "{first}");
        assert!(first.contains("X-Request: yes\r\n"), "{first}");
        assert!(!first.contains("X-Hidden"), "{first}");
        assert!(seen[2].contains(&format!("Content-Type: {FORM}\r\n")));
        assert!(seen[2].ends_with("\r\n\r\nname=widget"), "{}", seen[2]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    const SHARED: &str = r#"
[app.shop]
listen = 7001
channels = ["pay"]

[app.blog]
listen = 7002
channels = ["pay"]

[channel.pay]
to = "http://127.0.0.1:PORT"
overflow = "refuse"
secret = "pay_key"
forward = ["Idempotency-Key", "X-Request"]

[allow.create]
channel = "pay"
request = "POST /v1/things"
body = "form"
fields = ["n"]
per_day = 4
day_total = ["n=100"]
"#;

    /// Две программы в одном канале: у каждой своя доля пределов и свои ключи
    /// повтора у поставщика.
    #[test]
    fn apps_of_a_refuse_channel_do_not_hinder_each_other() {
        let dir = scratch("refuse-shared");
        let ok = || "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_string();
        let server = upstream(vec![ok(), ok(), ok()]);
        let core = test_core(&dir, &SHARED.replace("PORT", &server.port.to_string()));
        std::fs::write(dir.join("secrets/pay_key"), "s3cret\n").unwrap();
        let gate = Gate::new(core, &dir.display().to_string());
        let pay = |app: usize, n: u64| {
            let body = format!("n={n}");
            let raw = format!(
                "POST /pay/v1/things HTTP/1.1\r\nHost: pay\r\nIdempotency-Key: order-1\r\nX-Request: order-1\r\nContent-Type: {FORM}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            ask(&gate, app, &raw)
        };
        assert!(pay(1, 1).starts_with("HTTP/1.1 200 "));
        // Больше доли — отказ, и ничего не потрачено.
        let over = pay(1, 50);
        assert!(over.starts_with("HTTP/1.1 429 "), "{over}");
        assert!(over.contains("the share of blog"), "{over}");
        assert!(pay(1, 49).starts_with("HTTP/1.1 200 "));
        assert!(pay(1, 0).starts_with("HTTP/1.1 429 "));
        assert!(pay(0, 50).starts_with("HTTP/1.1 200 "));
        let seen = server.requests();
        let key = |text: &str| {
            let at = text.find("Idempotency-Key: ").unwrap() + 17;
            text[at..].split("\r\n").next().unwrap().to_string()
        };
        let keys: Vec<String> = seen.iter().map(|s| key(s)).collect();
        assert_eq!(keys[0], keys[1], "a retry keeps its key");
        assert_ne!(keys[1], keys[2], "another app has another key");
        assert_eq!(keys[0].len(), 36);
        assert!(seen.iter().all(|s| s.contains("X-Request: order-1\r\n")));
        std::fs::remove_dir_all(&dir).unwrap();
        let few = SHARED
            .replace("PORT", "1")
            .replace("per_day = 4", "per_day = 1");
        let e = policy::Policy::parse(&few).unwrap_err();
        assert!(e.contains("2 apps share"), "{e}");
    }

    /// Ключи в пути, в строке запроса и в заголовке; свой `User-Agent`.
    #[test]
    fn keys_stand_in_the_address_and_in_headers() {
        let dir = scratch("keys");
        let ok = || "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_string();
        let echo = |text: &str| {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{text}",
                text.len()
            )
        };
        let server = upstream(vec![ok(), ok(), echo("a 12:Ab-c b"), echo("k%2F%261")]);
        let policy = r#"
[app.bot]
listen = 7001
channels = ["tg", "maps"]

[channel.tg]
to = "http://127.0.0.1:PORT/bot{tg}"
headers = ["User-Agent: DiscordBot (https://example.com, 1)", "X-Key: Bot {odd}"]
overflow = "refuse"

[allow.updates]
channel = "tg"
request = "GET /getUpdates"
body = "query"
fields = ["offset"]

[channel.maps]
to = "http://127.0.0.1:PORT/v1?key={odd}"
overflow = "refuse"

[allow.find]
channel = "maps"
request = "GET /find"
body = "query"
fields = ["q"]
"#;
        let core = test_core(&dir, &policy.replace("PORT", &server.port.to_string()));
        std::fs::write(dir.join("secrets/tg"), "12:Ab-c\n").unwrap();
        let gate = Gate::new(core, &dir.display().to_string());
        let get = |path: &str| {
            ask(
                &gate,
                0,
                &format!("GET {path} HTTP/1.1\r\nHost: out\r\n\r\n"),
            )
        };
        let none = get("/tg/getUpdates?offset=5");
        assert!(
            none.contains("503") && none.contains("is not set"),
            "{none}"
        );
        std::fs::write(dir.join("secrets/odd"), "k/&1").unwrap();
        assert!(get("/tg/getUpdates?offset=5").ends_with("\r\n\r\nok"));
        assert!(get("/maps/find?q=a").ends_with("\r\n\r\nok"));
        for path in ["/tg/getUpdates", "/maps/find"] {
            let leak = get(path);
            assert!(leak.contains("the answer contains the key"), "{leak}");
        }
        let seen = server.requests();
        assert!(
            seen[0].starts_with("GET /bot12:Ab-c/getUpdates?offset=5 HTTP/1.1\r\n"),
            "{}",
            seen[0]
        );
        assert!(seen[0].contains("X-Key: Bot k/&1\r\n"), "{}", seen[0]);
        assert_eq!(seen[0].matches("User-Agent:").count(), 1);
        assert!(seen[0].contains("User-Agent: DiscordBot (https://example.com, 1)\r\n"));
        assert!(
            seen[1].starts_with("GET /v1/find?key=k%2F%261&q=a HTTP/1.1\r\n"),
            "{}",
            seen[1]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn join_keeps_the_query_of_the_channel() {
        for (base, rest, want) in [
            ("https://a/b", "/c?x=1", "https://a/b/c?x=1"),
            ("https://a/b?k=1", "/c", "https://a/b/c?k=1"),
            ("https://a/b?k=1", "/c?", "https://a/b/c?k=1"),
            ("https://a/b?k=1", "/c?x=1", "https://a/b/c?k=1&x=1"),
        ] {
            assert_eq!(join(base, rest), want);
        }
    }

    /// Файл больше обычного предела: по правилам доходит как есть, больших
    /// тел в памяти — не больше двух.
    #[test]
    fn a_large_file_passes_by_the_rules() {
        let dir = scratch("upload");
        let server = upstream(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".into(),
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".into(),
        ]);
        let policy = format!(
            "[app.a]\nlisten = 7001\nchannels = [\"up\", \"small\"]\n[channel.up]\nto = \"{0}\"\noverflow = \"refuse\"\nbody_mib = 1\n[allow.file]\nchannel = \"up\"\nrequest = \"POST /file\"\nbody = \"multipart\"\nfiles = [\"f\"]\nper_day = 9\n[channel.small]\nto = \"{0}/x\"\noverflow = \"refuse\"\nper_day = 9\n",
            server.url
        );
        let gate = Arc::new(Gate::new(
            test_core(&dir, &policy),
            &dir.display().to_string(),
        ));
        const KIND: &str = "multipart/form-data; boundary=b0";
        let body = |n: usize| {
            format!(
                "--b0\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\"\r\n\r\n{}\r\n--b0--\r\n",
                "y".repeat(n)
            )
        };
        // Тело не помещается в буфер сокета: читать и писать надо разом.
        let send = |raw: String| {
            let (mut client, stream) = pair();
            client
                .set_read_timeout(Some(Duration::from_secs(20)))
                .unwrap();
            let g = gate.clone();
            let served =
                std::thread::spawn(move || serve(&g, &g.core.policy.apps[0], stream, &|| false));
            let _ = client.write_all(raw.as_bytes());
            let _ = client.shutdown(Shutdown::Write);
            let mut out = Vec::new();
            let _ = client.read_to_end(&mut out);
            served.join().unwrap();
            String::from_utf8(out).unwrap()
        };
        let large = body(700 << 10);
        assert!(send(post("/up/file", KIND, &large)).ends_with("\r\n\r\nok"));
        assert_eq!(gate.core.policy.apps[0].large.load(Ordering::Acquire), 0);
        let chunked = format!(
            "POST /up/file HTTP/1.1\r\nHost: out\r\nContent-Type: {KIND}\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{large}\r\n0\r\n\r\n",
            large.len()
        );
        assert!(send(chunked).ends_with("\r\n\r\nok"));
        assert_eq!(gate.core.policy.apps[0].large.load(Ordering::Acquire), 0);
        for request in server.requests() {
            assert!(request.contains(&format!("Content-Type: {KIND}\r\n")));
            assert!(request.ends_with(&format!("\r\n\r\n{large}")));
        }

        // Предел — у канала: сверх него и в соседнем канале — отказ сразу.
        let head = |path: &str, n: usize| {
            format!("POST {path} HTTP/1.1\r\nHost: out\r\nContent-Length: {n}\r\n\r\n")
        };
        assert!(send(head("/up/file", (1 << 20) + 1)).starts_with("HTTP/1.1 413 -"));
        assert!(send(head("/small", MAX_BODY + 1)).starts_with("HTTP/1.1 413 -"));
        // Два больших тела уже в работе.
        let busy = &gate.core.policy.apps[0].large;
        busy.store(MAX_LARGE, Ordering::Release);
        assert!(send(head("/up/file", MAX_BODY + 1)).starts_with("HTTP/1.1 503 -"));
        assert_eq!(busy.load(Ordering::Acquire), MAX_LARGE);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Соединение WebSocket целиком: ключ в первом сообщении, правила для
    /// остальных, ключ в сообщении поставщика.
    #[test]
    fn a_websocket_is_checked_message_by_message() {
        use ws::tests::{masked, plain};
        let dir = scratch("websocket");
        std::fs::create_dir_all(dir.join("secrets")).unwrap();
        std::fs::write(dir.join("secrets/bot"), "s3cret").unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let policy = format!(
            "[app.a]\nlisten = 7001\nchannels = [\"c\"]\n[channel.c]\nto = \"http://127.0.0.1:{}\"\noverflow = \"refuse\"\n[allow.open]\nchannel = \"c\"\nrequest = \"GET /\"\nbody = \"websocket\"\nfields = [\"?v\"]\n[allow.hello]\nchannel = \"c\"\nrequest = \"SEND /\"\nbody = \"json\"\nfields = [\"op\", \"token\"]\nvalues = [\"op=2\", \"token={{bot}}\"]\nper_day = 2\n",
            listener.local_addr().unwrap().port()
        );
        let provider = std::thread::spawn(move || {
            for leak in [false, true] {
                let (mut s, _) = listener.accept().unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let mut b = [0];
                    s.read_exact(&mut b).unwrap();
                    head.push(b[0]);
                }
                let head = String::from_utf8(head).unwrap();
                assert!(head.starts_with("GET /?v=10 HTTP/1.1\r\n"), "{head}");
                assert!(head.contains("\r\nConnection: Upgrade\r\n") && !head.contains("close"));
                let key = head.split("Sec-WebSocket-Key: ").nth(1).unwrap();
                let key = key.split("\r\n").next().unwrap();
                // Первый кадр — сразу вслед за заголовками.
                let mut hello = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                    ws::accept(key)
                )
                .into_bytes();
                hello.extend(plain(1, b"hello"));
                s.write_all(&hello).unwrap();
                let mut frame = [0; 6];
                s.read_exact(&mut frame).unwrap();
                let mut body = vec![0; usize::from(frame[1] & 0x7f)];
                s.read_exact(&mut body).unwrap();
                for (i, b) in body.iter_mut().enumerate() {
                    *b ^= frame[2 + i % 4];
                }
                assert_eq!(body, br#"{"op":2,"token":"s3cret"}"#);
                s.write_all(&plain(1, if leak { b"it is s3cret" } else { b"ready" }))
                    .unwrap();
                let mut rest = Vec::new();
                let _ = s.read_to_end(&mut rest);
                // Дальше — только закрытие, без причины.
                assert_eq!((rest[0], rest[1], rest.len()), (0x88, 0x82, 8));
            }
        });
        let gate = Arc::new(Gate::new(
            test_core(&dir, &policy),
            &dir.display().to_string(),
        ));
        let open = "GET /c/?v=10 HTTP/1.1\r\nHost: out\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
        for leak in [false, true] {
            let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let mut app = TcpStream::connect(port.local_addr().unwrap()).unwrap();
            let (stream, _) = port.accept().unwrap();
            let gate = gate.clone();
            let served = std::thread::spawn(move || {
                serve(&gate, &gate.core.policy.apps[0], stream, &|| false);
            });
            app.write_all(open.as_bytes()).unwrap();
            let mut expect = |want: &[u8]| {
                let mut got = vec![0; want.len()];
                app.read_exact(&mut got).unwrap();
                assert_eq!(String::from_utf8_lossy(&got), String::from_utf8_lossy(want));
            };
            expect(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n");
            expect(&plain(1, b"hello"));
            app.write_all(&masked(9, b"p")).unwrap();
            app.write_all(&masked(1, br#"{"op":2,"token":"{bot}"}"#))
                .unwrap();
            let mut expect = |want: &[u8]| {
                let mut got = vec![0; want.len()];
                app.read_exact(&mut got).unwrap();
                assert_eq!(String::from_utf8_lossy(&got), String::from_utf8_lossy(want));
            };
            expect(&plain(10, b"p"));
            if !leak {
                expect(&plain(1, b"ready"));
                app.write_all(&masked(1, br#"{"op":3,"note":"x"}"#))
                    .unwrap();
            }
            let mut rest = Vec::new();
            app.read_to_end(&mut rest).unwrap();
            let why = if leak {
                "the message contains the key"
            } else {
                "this message is not allowed"
            };
            assert_eq!(
                rest,
                plain(8, &[&1008u16.to_be_bytes()[..], why.as_bytes()].concat())
            );
            served.join().unwrap();
        }
        provider.join().unwrap();
        // Обычный запрос на этот путь соединения не открывает.
        let answer = ask(&gate, 0, "GET /c/?v=10 HTTP/1.1\r\nHost: out\r\n\r\n");
        assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Чем кончается соединение: программа узнаёт причину, поставщик — код.
    #[test]
    fn a_websocket_ends_with_a_reason() {
        use ws::tests::{masked, plain};
        let dir = scratch("websocket-end");
        std::fs::create_dir_all(dir.join("secrets")).unwrap();
        std::fs::write(dir.join("secrets/bot"), "s3cret").unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let policy = format!(
            "[app.a]\nlisten = 7001\nchannels = [\"c\"]\n[channel.c]\nto = \"http://127.0.0.1:{}\"\noverflow = \"refuse\"\n[allow.open]\nchannel = \"c\"\nrequest = \"GET /\"\nbody = \"websocket\"\n[allow.hello]\nchannel = \"c\"\nrequest = \"SEND /\"\nbody = \"json\"\nfields = [\"op\", \"token\"]\nvalues = [\"op=2\", \"token={{bot}}\"]\nper_day = 2\n",
            listener.local_addr().unwrap().port()
        );
        let gate = Gate::new(test_core(&dir, &policy), &dir.display().to_string());
        let close = |code: u16, why: &str| [&code.to_be_bytes()[..], why.as_bytes()].concat();
        // Кадры поставщика (`None` — он обрывает соединение) и программы; что
        // получит программа; кадры, которые получит поставщик.
        type Frames = Vec<(u8, Vec<u8>)>;
        type Case = (&'static str, Option<Vec<u8>>, Vec<u8>, Vec<u8>, Frames);
        let cases: Vec<Case> = vec![
            (
                "ping of the provider is answered, its reason is passed",
                Some(
                    [
                        plain(9, b"hi"),
                        plain(2, b"\x00\x01"),
                        plain(8, &close(4001, "bye")),
                    ]
                    .concat(),
                ),
                vec![],
                [plain(2, b"\x00\x01"), plain(8, &close(4001, "bye"))].concat(),
                vec![(10, b"hi".to_vec()), (8, close(4001, ""))],
            ),
            (
                "a key in the reason is withheld",
                Some(plain(8, &close(4004, "bad token s3cret"))),
                vec![],
                plain(8, &close(4004, "")),
                vec![(8, close(4004, ""))],
            ),
            (
                "a bad frame of the provider",
                Some(vec![0xc1, 0]),
                vec![],
                plain(8, &close(1002, "a bad frame from the provider")),
                vec![(8, close(1002, ""))],
            ),
            (
                "a bad frame of the application",
                Some(vec![]),
                plain(1, b"no mask"),
                plain(8, &close(1002, "a bad frame from the application")),
                vec![(8, close(1002, ""))],
            ),
            (
                "the application closes; its words stay here",
                Some(vec![]),
                [masked(10, b""), masked(8, &close(1000, "my secrets"))].concat(),
                plain(8, &close(1000, "")),
                vec![(8, close(1000, ""))],
            ),
            (
                "the provider is gone",
                None,
                vec![],
                plain(8, &close(1014, "the provider closed the connection")),
                vec![],
            ),
        ];
        let open = "GET /c/ HTTP/1.1\r\nHost: out\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
        for (name, far, near, app_gets, far_gets) in cases {
            std::thread::scope(|scope| {
                let listener = &listener;
                let provider = scope.spawn(move || {
                    let (mut s, _) = listener.accept().unwrap();
                    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        let mut b = [0];
                        s.read_exact(&mut b).unwrap();
                        head.push(b[0]);
                    }
                    let head = String::from_utf8(head).unwrap();
                    let key = head.split("Sec-WebSocket-Key: ").nth(1).unwrap();
                    let key = ws::accept(key.split("\r\n").next().unwrap());
                    write!(s, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {key}\r\n\r\n").unwrap();
                    let Some(far) = far else {
                        return Vec::new();
                    };
                    s.write_all(&far).unwrap();
                    let mut wire = Vec::new();
                    s.read_to_end(&mut wire).unwrap();
                    let mut frames = Vec::new();
                    let mut rest = &wire[..];
                    while let [op, len, m0, m1, m2, m3, tail @ ..] = rest {
                        let (body, after) = tail.split_at(usize::from(len & 0x7f));
                        let mask = [m0, m1, m2, m3];
                        let body = body.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]);
                        frames.push((op & 0x0f, body.collect()));
                        rest = after;
                    }
                    frames
                });
                let (mut app, stream) = pair();
                app.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                let gate = &gate;
                scope.spawn(move || serve(gate, &gate.core.policy.apps[0], stream, &|| false));
                app.write_all(open.as_bytes()).unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let mut b = [0];
                    app.read_exact(&mut b).unwrap();
                    head.push(b[0]);
                }
                assert!(head.starts_with(b"HTTP/1.1 101 "), "{name}");
                app.write_all(&near).unwrap();
                let mut got = Vec::new();
                app.read_to_end(&mut got).unwrap();
                assert_eq!(
                    String::from_utf8_lossy(&got),
                    String::from_utf8_lossy(&app_gets),
                    "{name}"
                );
                drop(app);
                assert_eq!(provider.join().unwrap(), far_gets, "{name}");
            });
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Знак вне ASCII в пути и строка запроса рядом с телом доходят как есть.
    #[test]
    fn an_encoded_path_and_a_query_reach_the_provider() {
        let dir = scratch("encoded");
        let server = upstream(vec!["HTTP/1.1 204 No Content\r\n\r\n".into()]);
        let policy = format!(
            "[app.a]\nlisten = 7001\nchannels = [\"c\"]\n[channel.c]\nto = \"{}\"\noverflow = \"refuse\"\n[allow.put]\nchannel = \"c\"\nrequest = \"PUT /r/*\"\nbody = \"json\"\nfields = [\"a\", \"?wait\"]\nper_day = 9\n",
            server.url
        );
        let gate = Arc::new(Gate::new(
            test_core(&dir, &policy),
            &dir.display().to_string(),
        ));
        let answer = ask(
            &gate,
            0,
            "PUT /c/r/%F0%9F%91%8D?wait=true HTTP/1.1\r\nHost: out\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\r\n{\"a\":1}",
        );
        assert!(answer.starts_with("HTTP/1.1 204"), "{answer}");
        let sent = server.requests();
        assert!(
            sent[0].starts_with("PUT /r/%F0%9F%91%8D?wait=true HTTP/1.1\r\n"),
            "{}",
            sent[0]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Перенаправление: на названный хост шлюз идёт сам и с ключом в адресе не
    /// идёт никуда. Имя `cdn.test` не находится — дальше первого шага тут
    /// видно только решение, весь путь проходит tools/test-out.sh.
    #[test]
    fn redirects_go_only_to_the_named_hosts() {
        for stream in [false, true] {
            let dir = scratch("follow");
            let to = |status: &str, url: &str| {
                format!("HTTP/1.1 {status} -\r\nLocation: {url}\r\nContent-Length: 0\r\n\r\n")
            };
            let server = upstream(vec![
                to("302", "https://a.cdn.test/f"),
                to("302", "https://a.cdn.test/f?key=s3cret"),
                to("302", "https://cdn.test/f"),
                to("302", "http://a.cdn.test/f"),
                to("302", "https://a.cdn.test:8443/f"),
                to("302", "https://a.cdn.test@evil.test/f"),
                to("302", "https://a.cdn.test.evil.test/f"),
                to("302", "/f"),
                to("200", "https://a.cdn.test/f"),
                to("307", "https://a.cdn.test/f"),
            ]);
            let core = test_core(
                &dir,
                &format!(
                    "[app.a]\nlisten = 7001\nchannels = [\"c\"]\n[channel.c]\nto = \"{}\"\nsecret = \"k\"\noverflow = \"refuse\"\nstream = {stream}\nfollow = [\"*.cdn.test\"]\n[allow.get]\nchannel = \"c\"\nrequest = \"GET /x\"\n[allow.post]\nchannel = \"c\"\nrequest = \"POST /x\"\nper_day = 5\n",
                    server.url
                ),
            );
            std::fs::write(dir.join("secrets/k"), "s3cret").unwrap();
            let gate = Arc::new(Gate::new(core, &dir.display().to_string()));
            let get = |method: &str| {
                ask(&gate, 0, &format!("{method} /c/x HTTP/1.1\r\nHost: out\r\nContent-Length: 0\r\n\r\n"))
            };
            let answer = get("GET");
            assert!(answer.contains("no answer from the host of the redirect"), "{answer}");
            let answer = get("GET");
            assert!(answer.contains("the answer contains the key"), "{answer}");
            for _ in 0..6 {
                let answer = get("GET");
                assert!(answer.starts_with("HTTP/1.1 302 "), "{answer}");
                assert!(answer.contains("X-Redirect-Location: "), "{answer}");
            }
            assert!(get("GET").starts_with("HTTP/1.1 200 "));
            assert!(get("POST").starts_with("HTTP/1.1 307 "));
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// `to = "https://*.ДОМЕН"`: хост — первая часть пути, правила — для
    /// остального.
    #[test]
    fn a_channel_of_a_domain_takes_the_host_from_the_path() {
        let dir = scratch("domain");
        let core = test_core(
            &dir,
            "[app.a]\nlisten = 7001\nchannels = [\"c\"]\n[channel.c]\nto = \"https://*.cdn.test\"\noverflow = \"refuse\"\n[allow.get]\nchannel = \"c\"\nrequest = \"GET /x\"\n",
        );
        let gate = Gate::new(core, &dir.display().to_string());
        for (path, want) in [
            ("/c/a.cdn.test/x", "no answer from the provider"),
            ("/c/A.b.CDN.test/x", "no answer from the provider"),
            ("/c/a.cdn.test/y", "\"error\""),
            ("/c/a.cdn.test", "\"error\""),
            ("/c/cdn.test/x", "the host is *.cdn.test"),
            ("/c/evil.test/x", "the host is *.cdn.test"),
            ("/c/a.cdn.test:22/x", "the host is *.cdn.test"),
            ("/c/a@b.cdn.test/x", "the host is *.cdn.test"),
            ("/c/.cdn.test/x", "the host is *.cdn.test"),
            ("/c/x", "the host is *.cdn.test"),
            ("/c", "the host is *.cdn.test"),
        ] {
            let out = ask(&gate, 0, &format!("GET {path} HTTP/1.1\r\nHost: out\r\n\r\n"));
            assert!(out.contains(want), "{path}: {out}");
            let is_sent = want.starts_with("no answer");
            assert_eq!(out.contains(" 502 "), is_sent, "{path}: {out}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Заголовки поставщика программа видит, кроме чужих ей и с ключом.
    #[test]
    fn answers_keep_their_headers() {
        for stream in [false, true] {
            let dir = scratch("headers");
            let server = upstream(vec![
                "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nX-RateLimit-Remaining: 7\r\nLink: <https://a.test/?key=s3cret>\r\nLocation: /things/1\r\nSet-Cookie: id=1\r\nConnection: close, X-Hop\r\nX-Hop: 1\r\nX-Split: a\nX-Evil: 1\r\nBad Name: 1\r\nContent-Length: 2\r\n\r\nok".into(),
                "HTTP/1.1 302 Found\r\nLocation: https://cdn.test/f\r\nContent-Length: 0\r\n\r\n".into(),
                "HTTP/1.1 200 OK\r\nETag: \"v2\"\r\nContent-Length: 1234\r\n\r\n".into(),
            ]);
            let policy = format!(
                "[app.a]\nlisten = 7001\nchannels = [\"c\"]\n[channel.c]\nto = \"{}\"\nsecret = \"k\"\noverflow = \"refuse\"\nstream = {stream}\n[allow.get]\nchannel = \"c\"\nrequest = \"GET /x\"\n[allow.head]\nchannel = \"c\"\nrequest = \"HEAD /x\"\n",
                server.url
            );
            let core = test_core(&dir, &policy);
            std::fs::write(dir.join("secrets/k"), "s3cret").unwrap();
            let gate = Arc::new(Gate::new(core, &dir.display().to_string()));
            let get = "GET /c/x HTTP/1.1\r\nHost: out\r\n\r\n";

            let answer = ask(&gate, 0, get);
            assert!(answer.ends_with("\r\n\r\nok"), "{answer}");
            for line in [
                "ETag: \"v1\"",
                "X-RateLimit-Remaining: 7",
                "Location: /things/1",
            ] {
                assert!(
                    answer.contains(&format!("\r\n{line}\r\n")),
                    "{line}: {answer}"
                );
            }
            for no in [
                "Link", "s3cret", "Cookie", "X-Hop", "X-Split", "X-Evil", "Bad Name",
            ] {
                assert!(!answer.contains(no), "{no}: {answer}");
            }
            assert_eq!(answer.matches("Content-Length").count(), 1);
            assert_eq!(gate.core.owner.warnings.lock().unwrap().len(), 1);

            let answer = ask(&gate, 0, get);
            assert!(answer.contains("\r\nX-Redirect-Location: https://cdn.test/f\r\n"));
            assert!(!answer.contains("\r\nLocation:"));

            // Размер файла без самого файла; тела у ответа на HEAD нет.
            let answer = ask(&gate, 0, &get.replacen("GET", "HEAD", 1));
            assert!(answer.contains("\r\nContent-Length: 1234\r\n"), "{answer}");
            assert!(answer.contains("ETag: \"v2\"") && answer.ends_with("\r\n\r\n"));
            assert_eq!(answer.matches("\r\n\r\n").count(), 1, "{answer}");
            assert!(!answer.contains("chunked"), "{answer}");
            server.requests();
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// Заголовок и тип тела — из правила, а не от программы, и подписаны.
    #[test]
    fn a_rule_sets_the_operation_and_the_type() {
        let dir = scratch("operation");
        let server = upstream(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".into(),
        ]);
        let policy = format!(
            "[app.shop]\nlisten = 7001\nchannels = [\"db\"]\n[aws.main]\nkey_id = \"AKIA1\"\nsecret = \"aws_key\"\nregion = \"eu-central-1\"\nservice = \"dynamodb\"\n[channel.db]\nto = \"http://127.0.0.1:{}\"\naws = \"main\"\noverflow = \"refuse\"\n[allow.get]\nchannel = \"db\"\nrequest = \"POST /\"\nbody = \"json\"\ntype = \"application/x-amz-json-1.0\"\nheaders = [\"X-Amz-Target: DB.Get\"]\nfields = [\"a\"]\nper_day = 9\n",
            server.port
        );
        let core = test_core(&dir, &policy);
        std::fs::write(dir.join("secrets/aws_key"), "s3cret").unwrap();
        let gate = Arc::new(Gate::new(core, &dir.display().to_string()));
        assert!(ask(&gate, 0, &post("/db/", JSON, "{\"a\":1}")).ends_with("\r\n\r\nok"));
        let sent = &server.requests()[0];
        assert!(sent.starts_with("POST / HTTP/1.1\r\n"), "{sent}");
        assert_eq!(sent.matches("Content-Type:").count(), 1);
        assert!(sent.contains("\r\nContent-Type: application/x-amz-json-1.0\r\n"));
        assert!(sent.contains("\r\nX-Amz-Target: DB.Get\r\n"));
        assert!(sent.contains(
            "SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-target,"
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Подпись AWS уходит с запросом, ключ — нет; обёртка и подпись AWS SDK
    /// сняты.
    #[test]
    fn a_signed_upload_carries_no_key() {
        let dir = scratch("aws");
        let server = upstream(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".into(),
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".into(),
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".into(),
        ]);
        let policy = format!(
            "[app.shop]\nlisten = 7001\nchannels = [\"s3\"]\n[aws.main]\nkey_id = \"AKIA1\"\nsecret = \"aws_key\"\nregion = \"eu-central-1\"\nservice = \"s3\"\n[channel.s3]\nto = \"{}\"\naws = \"main\"\noverflow = \"refuse\"\n[allow.put]\nchannel = \"s3\"\nrequest = \"PUT /*\"\nbody = \"raw\"\nfields = [\"?x-id\"]\nper_day = 9\n",
            server.url
        );
        let core = test_core(&dir, &policy);
        std::fs::write(dir.join("secrets/aws_key"), "s3cret").unwrap();
        let gate = Arc::new(Gate::new(core, &dir.display().to_string()));
        let put = post("/s3/a@b.txt", "text/plain", "hello").replacen("POST", "PUT", 1);
        for (coding, status) in [
            ("gzip", 415),
            ("aws-chunked, gzip", 415),
            ("aws-chunked", 400),
        ] {
            let wrapped = put.replacen("\r\n", &format!("\r\nContent-Encoding: {coding}\r\n"), 1);
            let answer = ask(&gate, 0, &wrapped);
            assert!(
                answer.starts_with(&format!("HTTP/1.1 {status} -")),
                "{answer}"
            );
        }
        assert!(ask(&gate, 0, &put).ends_with("\r\n\r\nok"));
        // Как у SDK: своя подпись ненастоящим ключом и тело частями.
        let sdk = |extra: &str| {
            post(
                "/s3/b.txt?x-id=PutObject",
                "text/plain",
                "5;chunk-signature=ab\r\nhello\r\n0;chunk-signature=cd\r\nx-amz-checksum-crc32:NhCmhg==\r\n\r\n",
            )
            .replacen("POST", "PUT", 1)
            .replacen(
                "\r\n",
                &format!("\r\nAuthorization: AWS4-HMAC-SHA256 Credential=FAKE/1\r\nX-Amz-Date: 1\r\nX-Amz-Trailer: x-amz-checksum-crc32\r\n{extra}\r\n"),
                1,
            )
        };
        let streamed = "X-Amz-Content-Sha256: STREAMING-UNSIGNED-PAYLOAD-TRAILER";
        let short = format!("{streamed}\r\nX-Amz-Decoded-Content-Length: 4");
        assert!(ask(&gate, 0, &sdk(&short)).starts_with("HTTP/1.1 400 -"));
        let full = "Content-Encoding: aws-chunked\r\nX-Amz-Decoded-Content-Length: 5";
        for extra in [streamed, full] {
            assert!(ask(&gate, 0, &sdk(extra)).ends_with("\r\n\r\nok"));
        }
        let requests = server.requests();
        let sent = &requests[0];
        assert!(!sent.contains("s3cret"));
        assert!(sent.contains("/a%40b.txt HTTP/1.1\r\n"), "{sent}");
        assert!(sent.contains("\r\nAuthorization: AWS4-HMAC-SHA256 Credential=AKIA1/"));
        assert!(sent.contains("SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date,"));
        assert!(sent.ends_with("\r\n\r\nhello"));
        for sent in &requests[1..] {
            assert!(sent.ends_with("\r\n\r\nhello"), "{sent}");
            assert!(
                sent.contains("Credential=AKIA1/") && !sent.contains("FAKE"),
                "{sent}"
            );
            let lower = sent.to_ascii_lowercase();
            assert!(
                !lower.contains("streaming-") && !lower.contains("aws-chunked"),
                "{sent}"
            );
            assert!(!lower.contains("x-amz-trailer"), "{sent}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_tail_that_waits_does_not_depend_on_the_key() {
        let keys = ["abcab".to_string(), "xy".to_string()];
        let long = "z".repeat(200);
        for (text, want) in [
            ("", 0),
            ("zz", 2),
            // Начало ключа и другой текст ждут одинаково.
            ("zzabca", 6),
            ("zzqqqq", 6),
            ("data: 1\n\n", 0),
            ("data: 1\n\ndat", 3),
            (&long, 64),
        ] {
            assert_eq!(held(&keys, text.as_bytes()), want, "{text}");
            let other = ["q".repeat(5)];
            assert_eq!(held(&other, text.as_bytes()), want, "{text}");
        }
        assert_eq!(held(&[], b"zz"), 0);
    }

    #[test]
    fn a_secret_address_is_known_by_its_path_too() {
        let hidden = secret_parts("https://hooks.test/services/T0/B0/abcdefgh12345678XY?sig=0123456789abcdefg");
        for text in [
            "Cannot POST /services/T0/B0/abcdefgh12345678XY",
            "{\"path\":\"\\/services\\/T0\\/B0\\/abcdefgh12345678XY\"}",
            "/services/T0/B0/abcdefgh12345678XY/",
            "no such hook: abcdefgh12345678XY",
            "bad 0123456789abcdefg",
            "%2Fservices%2FT0%2FB0%2Fabcdefgh12345678XY",
        ] {
            assert!(leaks(&hidden, text.as_bytes()), "{text}");
        }
        assert!(!leaks(&hidden, b"services T0 B0 hooks.test"));
        // Короткий путь — обычные слова.
        assert!(!leaks(&secret_parts("https://a.test/v1/events"), b"/v1/events"));
    }

    #[test]
    fn an_app_has_its_own_share_of_new_connections() {
        let share = https::Dials::share(Some(20), 2);
        let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap().local_addr().unwrap().port();
        let http = https::Http::new("t", rustls::RootCertStore::empty()).unwrap();
        let limits = Limits {
            dials: Some(Box::leak(Box::new(share))),
            ..Limits::default()
        };
        let ask = || http.request_within("GET", &format!("http://127.0.0.1:{port}/"), &[], None, limits);
        // (20 - 2) / 2: десятая часть — самому шлюзу.
        for _ in 0..9 {
            assert!(matches!(ask(), Err(https::Failed::Unsent(_))));
        }
        assert_eq!(ask().unwrap_err(), https::Failed::Busy);
        // Без предела у шлюза его нет и у программы.
        let free = https::Dials::share(None, 1);
        assert!((0..5000).all(|_| free.take("127.0.0.1:1")));
        // Вопросов DNS — (600 - 60) / 2, соединений — 900. Отказ из-за имён
        // соединений не тратит: остаток достаётся адресам.
        let both = https::Dials::share(Some(2000), 2);
        let taken = |to: &str| (0..5000).filter(|_| both.take(to)).count();
        let named = taken("share.invalid:443");
        assert!((270..300).contains(&named), "{named}");
        let rest = taken("127.0.0.1:1");
        assert!((900 - named..930).contains(&rest), "{named} {rest}");
    }

    /// Поставщик, который шлёт части по команде теста; канал `llm` со
    /// `stream = true` и ключом `s3cret`.
    fn streaming(
        name: &str,
    ) -> (
        std::path::PathBuf,
        Arc<Gate>,
        std::sync::mpsc::Sender<&'static [u8]>,
        TcpStream,
        JoinHandle<()>,
    ) {
        let dir = scratch(name);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (send, parts) = std::sync::mpsc::channel::<&'static [u8]>();
        let provider = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.read(&mut [0; 4096]);
            for part in parts {
                if s.write_all(part).is_err() {
                    return;
                }
            }
        });
        let policy = format!(
            "[app.a]\nlisten = 7001\nchannels = [\"llm\"]\n[channel.llm]\nto = \"http://127.0.0.1:{port}/x\"\nsecret = \"k\"\noverflow = \"refuse\"\nper_day = 9\nstream = true\n"
        );
        let core = test_core(&dir, &policy);
        std::fs::write(dir.join("secrets/k"), "s3cret").unwrap();
        let gate = Arc::new(Gate::new(core, &dir.display().to_string()));
        let (mut client, server) = pair();
        client
            .write_all(post("/llm", JSON, "{}").as_bytes())
            .unwrap();
        let g = gate.clone();
        std::thread::spawn(move || serve(&g, &g.core.policy.apps[0], server, &|| false));
        (dir, gate, send, client, provider)
    }

    /// Читает, пока не придёт `end`; дольше срока сокета не ждёт.
    fn until(client: &mut TcpStream, end: &str) -> String {
        let mut got = String::new();
        let mut chunk = [0; 4096];
        while !got.ends_with(end) {
            let n = client
                .read(&mut chunk)
                .unwrap_or_else(|e| panic!("{e}: {got}"));
            assert!(n > 0, "closed: {got}");
            got.push_str(std::str::from_utf8(&chunk[..n]).unwrap());
        }
        got
    }

    const EVENTS: &[u8] =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";

    #[test]
    fn parts_of_an_answer_arrive_before_its_end() {
        let (dir, _gate, send, mut client, provider) = streaming("stream");
        send.send(EVENTS).unwrap();
        let head = until(&mut client, "\r\n\r\n");
        assert!(head.starts_with("HTTP/1.1 200 -\r\n"), "{head}");
        assert!(head.contains("Content-Type: text/event-stream\r\n"));
        assert!(head.contains("Transfer-Encoding: chunked\r\n"));
        // Ответ ещё не кончился, а событие уже у программы.
        send.send(b"9\r\ndata: 1\n\n\r\n").unwrap();
        until(&mut client, "9\r\ndata: 1\n\n\r\n");
        // Блок поставщика разрезан посередине, хвост похож на начало ключа.
        send.send(b"9\r\n2\n").unwrap();
        until(&mut client, "2\r\n2\n\r\n");
        send.send(b"ta: s3c\r\n").unwrap();
        send.send(b"0\r\n\r\n").unwrap();
        until(&mut client, "7\r\nta: s3c\r\n0\r\n\r\n");
        drop(send);
        provider.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_key_split_between_parts_never_reaches_the_app() {
        let (dir, gate, send, mut client, provider) = streaming("streamleak");
        send.send(EVENTS).unwrap();
        send.send(b"5\r\nok\ns3\r\n").unwrap();
        until(&mut client, "3\r\nok\n\r\n");
        send.send(b"4\r\ncret\r\n0\r\n\r\n").unwrap();
        let mut rest = String::new();
        client.read_to_string(&mut rest).unwrap();
        assert_eq!(rest, "", "neither the key nor the end of the body");
        assert_eq!(gate.core.owner.warnings.lock().unwrap().len(), 1);
        drop(send);
        provider.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Расход из ответа заменяет списанное, если ответ пришёл целиком.
    #[test]
    fn the_answer_tells_what_was_spent() {
        const USAGE: &[u8] = b"2c\r\ndata: {\"usage\":{\"output_tokens\":30}}\n\ndata: \r\n";
        for (name, streamed, cut, spent) in [
            ("spentall", true, false, 30),
            ("spentcut", true, true, 100),
            ("spentjson", false, false, 30),
        ] {
            let dir = scratch(name);
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            let provider = std::thread::spawn(move || {
                let (mut s, _) = listener.accept().unwrap();
                let _ = s.read(&mut [0; 4096]);
                if streamed {
                    s.write_all(EVENTS).unwrap();
                    s.write_all(USAGE).unwrap();
                    if !cut {
                        s.write_all(b"0\r\n\r\n").unwrap();
                    }
                } else {
                    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n{\"usage\":{\"output_tokens\":30}}").unwrap();
                }
            });
            let policy = format!(
                "[app.a]\nlisten = 7001\nchannels = [\"llm\"]\n[channel.llm]\nto = \"http://127.0.0.1:{port}\"\nsecret = \"k\"\noverflow = \"refuse\"\nstream = {streamed}\n\
                 [allow.ask]\nchannel = \"llm\"\nrequest = \"POST /v1\"\nbody = \"json\"\nfields = [\"n\"]\nper_day = 9\nday_total = [\"n=100\"]\nday_actual = [\"n=usage.output_tokens\"]\n"
            );
            let core = test_core(&dir, &policy);
            std::fs::write(dir.join("secrets/k"), "s3cret").unwrap();
            let gate = Gate::new(core, &dir.display().to_string());
            let got = ask(&gate, 0, &post("/llm/v1", JSON, "{\"n\":100}"));
            assert!(got.contains("output_tokens"), "{got}");
            provider.join().unwrap();
            let day = unix() / DAY;
            let sum = gate.core.store.with(|q| q.spent("llm/ask/n", day));
            assert_eq!(sum, spent * 1_000_000, "{name}");
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn a_broken_stream_has_no_end() {
        for (name, head, body) in [
            ("cutchunk", EVENTS, &b"5\r\nhel\n"[..]),
            (
                "cutlength",
                &b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n"[..],
                &b"hel\n"[..],
            ),
        ] {
            let (dir, _gate, send, mut client, provider) = streaming(name);
            send.send(head).unwrap();
            send.send(body).unwrap();
            drop(send);
            provider.join().unwrap();
            let mut got = String::new();
            client.read_to_string(&mut got).unwrap();
            assert!(got.contains("hel"), "{got}");
            assert!(!got.contains("0\r\n\r\n"), "{got}");
            if name == "cutlength" {
                assert!(got.contains("Content-Length: 9\r\n"), "{got}");
            }
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn other_answers_of_a_streaming_channel_keep_their_shape() {
        for (name, raw, want) in [
            (
                "until",
                &b"HTTP/1.0 200 OK\r\n\r\nhello"[..],
                "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            ),
            (
                "none",
                &b"HTTP/1.1 204 No Content\r\n\r\n"[..],
                "Connection: close\r\n\r\n",
            ),
            (
                "zero",
                &b"HTTP/1.1 429 No\r\nRetry-After: 7\r\nContent-Length: 0\r\n\r\n"[..],
                "Retry-After: 7\r\nContent-Length: 0\r\n\r\n",
            ),
            (
                "headleak",
                &b"HTTP/1.1 200 OK\r\nContent-Type: s3cret\r\n\r\nx"[..],
                "{\"error\":\"the answer contains the key\"}\n",
            ),
            (
                "badhead",
                &b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n"[..],
                "{\"error\":\"no answer from the provider\"}\n",
            ),
        ] {
            let (dir, _gate, send, mut client, provider) = streaming(name);
            send.send(raw).unwrap();
            drop(send);
            provider.join().unwrap();
            let mut got = String::new();
            client.read_to_string(&mut got).unwrap();
            assert!(got.ends_with(want), "{name}: {got}");
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// Больше 4 МиБ: предел ответа, который собирается целиком, здесь не
    /// действует, а программа ушла — поставщика закрывают.
    #[test]
    fn a_long_answer_passes_and_a_gone_app_stops_the_provider() {
        let (dir, _gate, send, mut client, provider) = streaming("big");
        const PART: &[u8] = &[b'x'; 64 * 1024];
        send.send(b"HTTP/1.1 200 OK\r\nContent-Length: 6553600\r\n\r\n")
            .unwrap();
        for _ in 0..100 {
            send.send(PART).unwrap();
        }
        let mut got = Vec::new();
        client.read_to_end(&mut got).unwrap();
        assert!(got.len() > 6_553_600, "{}", got.len());
        drop(send);
        provider.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();

        let (dir, _gate, send, client, provider) = streaming("gone");
        send.send(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        drop(client);
        // Поток поставщика кончается сам: запись в закрытое соединение.
        let started = Instant::now();
        while !provider.is_finished() {
            assert!(started.elapsed() < Duration::from_secs(10));
            let _ = send.send(PART);
            std::thread::sleep(Duration::from_millis(5));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `wait` — сколько поставщик может молчать.
    #[test]
    fn a_silent_provider_is_waited_for_as_long_as_the_channel_says() {
        let dir = scratch("wait");
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let thread = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut s, _) = listener.accept().unwrap();
                let _ = s.read(&mut [0; 4096]);
                std::thread::sleep(Duration::from_millis(2000));
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        });
        let rules = |name: &str, wait: &str| {
            format!(
                "[channel.{name}]\nto = \"http://127.0.0.1:{port}/x\"\noverflow = \"refuse\"\nper_day = 9\nwait = \"{wait}\"\n"
            )
        };
        let policy = format!(
            "[app.a]\nlisten = 7001\nchannels = [\"short\", \"long\"]\n{}{}",
            rules("short", "1s"),
            rules("long", "20s")
        );
        let gate = Gate::new(test_core(&dir, &policy), &dir.display().to_string());
        let app = &gate.core.policy.apps[0];
        let send = |path: &str| {
            let (mut client, server) = pair();
            client
                .set_read_timeout(Some(Duration::from_secs(20)))
                .unwrap();
            client.write_all(post(path, JSON, "{}").as_bytes()).unwrap();
            serve(&gate, app, server, &|| false);
            let mut out = String::new();
            client.read_to_string(&mut out).unwrap();
            out
        };
        assert!(send("/short").starts_with("HTTP/1.1 502 -"));
        assert!(send("/long").ends_with("\r\n\r\nok"));
        thread.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_channel_without_rules_has_one_limit() {
        let dir = scratch("refund");
        let gate = make_gate(&dir, 1);
        let refund = post("/refund", JSON, "{\"id\":1}");
        let none = ask(&gate, 0, &refund);
        assert!(
            none.contains("503") && none.contains("is not set"),
            "{none}"
        );
        let ok = || "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_string();
        let server = upstream(vec![ok(), ok()]);
        let url = format!("{}/v1/refunds", server.url);
        std::fs::write(dir.join("secrets/refund_url"), &url).unwrap();
        // Пока адреса не было, место не тратилось: уходят оба из двух.
        for _ in 0..2 {
            assert!(ask(&gate, 0, &refund).ends_with("\r\n\r\nok"));
        }
        assert!(ask(&gate, 0, &refund).starts_with("HTTP/1.1 429 -"));
        assert!(ask(&gate, 0, &post("/refund/x", JSON, "{}")).starts_with("HTTP/1.1 404 -"));
        assert!(server.requests()[0].starts_with("POST /v1/refunds HTTP/1.1\r\n"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Место за сутки тратит только запрос, который мог уйти.
    #[test]
    fn the_daily_count_is_given_back_when_nothing_was_sent() {
        let dir = scratch("unsent");
        let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let create = post("/pay/v1/things", FORM, "name=widget");
        let gate = make_gate(&dir, port);
        for _ in 0..3 {
            let no = ask(&gate, 0, &create);
            assert!(no.starts_with("HTTP/1.1 502 -\r\n"), "{no}");
        }
        let saved = std::fs::read_to_string(dir.join("quotas")).unwrap();
        assert!(saved.contains("pay/create 0\n"), "{saved}");
        std::fs::remove_dir_all(&dir).unwrap();

        // Принял запрос и оборвал связь: что с ним стало, неизвестно.
        let dir = scratch("cut");
        let server = upstream(vec![String::new()]);
        let gate = make_gate(&dir, server.port);
        assert!(ask(&gate, 0, &create).starts_with("HTTP/1.1 502 -\r\n"));
        assert!(ask(&gate, 0, &create).starts_with("HTTP/1.1 429 -\r\n"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn leaked_keys_are_withheld_and_failures_reported() {
        let dir = scratch("leak");
        let server = upstream(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\ns3cret".into(),
            "HTTP/1.1 200 OK\r\nContent-Type: s3cret\r\nContent-Length: 2\r\n\r\nok".into(),
            "HTTP/1.1 200 OK\r\nRetry-After: s3cret\r\nContent-Length: 2\r\n\r\nok".into(),
        ]);
        let gate = make_gate(&dir, server.port);
        let get = "GET /pay/v1/thing HTTP/1.1\r\nHost: pay\r\n\r\n";
        for _ in 0..3 {
            let answer = ask(&gate, 0, get);
            assert!(answer.starts_with("HTTP/1.1 502 -\r\n"), "{answer}");
            assert!(answer.contains("the answer contains the key"), "{answer}");
        }
        assert_eq!(gate.core.owner.warnings.lock().unwrap().len(), 1);
        server.requests();
        // Поставщик не отвечает.
        let answer = ask(&gate, 0, get);
        assert!(
            answer.contains("502") && answer.contains("no answer from the provider"),
            "{answer}"
        );
        // Нет ключа.
        std::fs::remove_file(dir.join("secrets/pay_key")).unwrap();
        let answer = ask(&gate, 0, get);
        assert!(answer.contains("503") && answer.contains("is not set"));
        std::fs::write(dir.join("secrets/pay_key"), "s3cret").unwrap();
        // Квоту не записать — запрос не уходит.
        std::fs::create_dir(dir.join("quotas.new")).unwrap();
        let answer = ask(&gate, 0, &post("/pay/v1/things", FORM, "name=widget"));
        assert!(
            answer.contains("503") && answer.contains("quotas cannot be saved"),
            "{answer}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn queues_and_addresses_over_http() {
        let dir = scratch("hooks");
        let gate = make_gate(&dir, 1);
        let mail = ask(&gate, 0, &post("/mail", JSON, "{}"));
        assert!(
            mail.starts_with("HTTP/1.1 202 -") && mail.contains("{\"id\":\"m"),
            "{mail}"
        );
        let add = |url: &str| post("/hooks/targets", JSON, &format!("{{\"url\":{url:?}}}"));
        let no_key = ask(&gate, 0, &add("https://a.example.com/x"));
        assert!(no_key.starts_with("HTTP/1.1 503 -"), "{no_key}");
        std::fs::write(dir.join("secrets/hook_key"), "master").unwrap();
        let added = ask(&gate, 0, &add("https://a.example.com/x"));
        assert!(added.starts_with("HTTP/1.1 201 -"), "{added}");
        assert!(added.contains("\"state\":\"held\",\"secret\":\"whsec_"));
        let again = ask(&gate, 0, &add("https://a.example.com/x"));
        assert!(again.starts_with("HTTP/1.1 200 -"), "{again}");
        let body = |answer: &str| answer.split_once("\r\n\r\n").unwrap().1.to_string();
        assert_eq!(body(&added), body(&again));
        let id = body(&added)[7..24].to_string();
        let sent = ask(&gate, 0, &post(&format!("/hooks/{id}"), JSON, "{}"));
        assert!(sent.starts_with("HTTP/1.1 202 -"), "{sent}");
        assert!(gate.status().contains("hooks: 1 of 1000 messages wait"));
        let of = |method: &str| {
            let raw = format!("{method} /hooks/targets/{id} HTTP/1.1\r\nHost: out\r\n\r\n");
            ask(&gate, 0, &raw)
        };
        assert!(of("GET").contains("\"state\":\"held\""));
        assert!(of("DELETE").contains("removed"));
        assert!(of("GET").starts_with("HTTP/1.1 404 -"));
        assert!(gate.status().contains("hooks: 0 of 1000 messages wait"));

        ask(&gate, 0, &add("https://b.example.com/x"));
        let decide = |approve, what: &str| {
            gate.decide(&super::super::owner::Decision {
                id: 1,
                approve,
                channel: "hooks".into(),
                what: what.into(),
            })
        };
        assert!(
            decide(false, "b.example.com")
                .unwrap()
                .contains("1 addresses")
        );
        assert!(decide(true, "t1").is_err());
        let denied = ask(&gate, 0, &add("https://b.example.com/y"));
        assert!(denied.starts_with("HTTP/1.1 403 -"), "{denied}");
        let over = ask(&gate, 0, &add("https://c.example.com/"));
        assert!(over.starts_with("HTTP/1.1 429 -"), "{over}");
        let bad = ask(&gate, 0, &add("https://10.0.0.1/"));
        assert!(bad.starts_with("HTTP/1.1 400 -"), "{bad}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
