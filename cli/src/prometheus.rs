//! `wsos prometheus HOST...`: счётчики серверов для Prometheus.
//!
//! Prometheus сам ходит только по HTTP, а порт со счётчиками на сервере не
//! открыт. Этот мост держит с каждым сервером один сеанс SSH с потоком
//! `watch --json` и отдаёт последние числа на 127.0.0.1. Вход на каждый опрос
//! заполнил бы журнал сервера: каждый вход в нём — запись. Хватает ключа с
//! группой `status`.
//!
//! `/targets` — список серверов в формате `http_sd_configs`, `/metrics/N` —
//! счётчики N-го. Ответ сервера — данные: строка, которая не похожа на
//! счётчик, испортила бы Prometheus весь опрос, поэтому она пропускается.
//! Старые числа не отдаются: для Prometheus такой сервер не отвечает.

use crate::console::{Console, Refusal};
use crate::json::Value;
use crate::screen::Stream;
use crate::ui::http::{self, Request};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Порт по умолчанию.
const PORT: u16 = 9469;
const MAX_CONNECTIONS: usize = 32;
/// Больше серия и её имя быть не могут: сервер не займёт память Prometheus.
const MAX_SERIES: usize = 20_000;
const MAX_NAME: usize = 512;
/// Числа старше периода на столько — уже не ответ.
const LATE: Duration = Duration::from_secs(10);
/// Пауза перед новым соединением: растёт вдвое, пока сервер не ответит.
const RETRY: Duration = Duration::from_secs(5);
const RETRY_MAX: Duration = Duration::from_secs(60);
/// Ключ не принят: за частые входы сервер закрыл бы этот адрес.
const REFUSED: Duration = Duration::from_secs(600);

pub struct Options {
    pub port: Option<u16>,
    /// Период потока, с.
    pub seconds: u32,
}

enum State {
    Waiting,
    Known { at: Instant, text: String },
    Lost(String),
}

struct Server {
    host: String,
    state: Mutex<State>,
}

impl Server {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Ответ на опрос: счётчики или почему их нет.
    fn scrape(&self, fresh: Duration) -> (u16, String) {
        match &*self.state() {
            State::Known { at, text } if at.elapsed() <= fresh => (200, text.clone()),
            State::Known { .. } => (503, "the server is silent\n".into()),
            State::Waiting => (503, "not connected yet\n".into()),
            State::Lost(why) => (503, format!("{why}\n")),
        }
    }
}

/// Имя машины без пользователя и `ssh://`: метка `instance`.
fn instance(host: &str) -> &str {
    let host = host.strip_prefix("ssh://").unwrap_or(host);
    host.rsplit_once('@').map_or(host, |(_, h)| h)
}

fn word(s: &str, colon: bool) -> bool {
    !s.starts_with(|c: char| c.is_ascii_digit())
        && !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || colon && b == b':')
}

/// `имя` или `имя{метка="значение",…}`.
fn series(name: &str) -> bool {
    let Some((name, labels)) = name.split_once('{') else { return word(name, true) };
    let Some(mut rest) = labels.strip_suffix('}') else { return false };
    if !word(name, true) {
        return false;
    }
    loop {
        let Some((label, value)) = rest.split_once("=\"") else { return false };
        if !word(label, false) {
            return false;
        }
        // Закрывающая кавычка — первая без косой черты перед ней.
        let mut escaped = false;
        let end = value.char_indices().find_map(|(i, c)| match c {
            _ if escaped => {
                escaped = false;
                // Других замен формат не знает.
                (!matches!(c, '\\' | '"' | 'n')).then_some(None)
            }
            '\\' => {
                escaped = true;
                None
            }
            '"' => Some(Some(i)),
            c if c.is_control() => Some(None),
            _ => None,
        });
        let Some(Some(end)) = end else { return false };
        match &value[end + 1..] {
            "" => return true,
            more => match more.strip_prefix(',') {
                Some(more) => rest = more,
                None => return false,
            },
        }
    }
}

/// Строка потока — в текст для Prometheus. Строки одного счётчика идут подряд:
/// так требует формат.
fn exposition(line: &str) -> Result<String, Refusal> {
    let v = Value::parse(line).map_err(Refusal::from)?;
    if v.get("error").get("text").str().is_some() {
        return Err(Refusal::answer(&v, line));
    }
    let mut rows: Vec<(String, String)> = v
        .get("metrics")
        .get("metrics")
        .numbers()
        .into_iter()
        .filter(|(name, value)| name.len() <= MAX_NAME && series(name) && value.parse::<f64>().is_ok())
        .take(MAX_SERIES)
        .collect();
    if rows.is_empty() {
        return Err(Refusal::from("the answer has no counters".to_string()));
    }
    let family = |name: &str| name.split('{').next().unwrap_or_default().to_string();
    rows.sort_by_key(|(a, _)| family(a));
    Ok(rows.into_iter().map(|(name, value)| format!("{name} {value}\n")).collect())
}

/// Список для `http_sd_configs`.
fn targets(servers: &[Server], port: u16) -> String {
    let one = |(n, s): (usize, &Server)| {
        let mut j = wsos_manifest::json::Json::object();
        j.key("targets").arr(|j| {
            j.str(&format!("127.0.0.1:{port}"));
        });
        j.key("labels").obj(|j| {
            j.key("__metrics_path__").str(&format!("/metrics/{}", n + 1));
            j.key("instance").str(instance(&s.host));
        });
        j.end()
    };
    let all: Vec<String> = servers.iter().enumerate().map(one).collect();
    format!("[{}]", all.join(","))
}

/// Держит поток одного сервера, пока жив процесс.
fn follow(server: &Server, seconds: u32) {
    let console = Console::new(&server.host);
    let mut pause = RETRY;
    let mut said = String::new();
    loop {
        let why = match Stream::open(&console, &["watch"], seconds) {
            Ok(mut stream) => loop {
                match stream.next(seconds).and_then(|line| exposition(&line).map_err(|e| e.to_string())) {
                    Ok(text) => {
                        if !matches!(&*server.state(), State::Known { .. }) {
                            eprintln!("wsos: {}: connected", server.host);
                            said.clear();
                        }
                        *server.state() = State::Known { at: Instant::now(), text };
                        pause = RETRY;
                    }
                    Err(why) => break why,
                }
            },
            Err(why) => why,
        };
        // Та же причина — одной строкой, сколько бы попыток ни было.
        if said != why {
            eprintln!("wsos: {}: {why}; trying again", server.host);
            said.clone_from(&why);
        }
        let refused = why.contains("Permission denied");
        *server.state() = State::Lost(why);
        std::thread::sleep(if refused { REFUSED } else { pause });
        pause = (pause * 2).min(RETRY_MAX);
    }
}

fn serve(mut stream: TcpStream, servers: &[Server], port: u16, fresh: Duration) -> std::io::Result<()> {
    let limit = Some(Duration::from_secs(10));
    stream.set_read_timeout(limit)?;
    stream.set_write_timeout(limit)?;
    const TEXT: &str = "text/plain; version=0.0.4";
    let (code, kind, body) = match Request::read(&stream).and_then(|r| r.guard().map(|()| r)) {
        Err((code, why)) => (code, "text/plain", format!("{why}\n")),
        Ok(r) if r.method != "GET" => (405, "text/plain", "GET only\n".into()),
        Ok(r) if r.path == "/targets" => (200, "application/json", targets(servers, port)),
        Ok(r) => {
            let n = r.path.strip_prefix("/metrics/").and_then(|n| n.parse::<usize>().ok());
            match n.and_then(|n| servers.get(n.checked_sub(1)?)) {
                Some(server) => {
                    let (code, body) = server.scrape(fresh);
                    (code, TEXT, body)
                }
                None => (404, "text/plain", "see /targets\n".into()),
            }
        }
    };
    http::answer(&mut stream, code, kind, body.as_bytes())
}

pub fn run(hosts: &[&str], o: &Options) -> Result<(), String> {
    for (n, host) in hosts.iter().enumerate() {
        if hosts[..n].iter().any(|h| instance(h) == instance(host)) {
            return Err(format!("{host}: named twice"));
        }
    }
    let port = o.port.unwrap_or(PORT);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).map_err(|e| format!("port {port}: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let servers: Arc<[Server]> =
        hosts.iter().map(|h| Server { host: h.to_string(), state: Mutex::new(State::Waiting) }).collect();
    let (seconds, fresh) = (o.seconds, Duration::from_secs(o.seconds.into()) + LATE);
    for n in 0..servers.len() {
        let servers = servers.clone();
        std::thread::spawn(move || follow(&servers[n], seconds));
    }
    eprintln!("wsos: counters of {} servers at http://127.0.0.1:{port}. For prometheus.yml:", servers.len());
    eprintln!("scrape_configs:\n  - job_name: wsos\n    http_sd_configs:\n      - url: http://127.0.0.1:{port}/targets");
    let open = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        if open.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            open.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let (servers, open) = (servers.clone(), open.clone());
        std::thread::spawn(move || {
            let _ = serve(stream, &servers, port, fresh);
            open.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_counters_get_through() {
        for good in ["up", "a:b_1", "x{le=\"+Inf\"}", "b{program=\"a b\",pid=\"7\",q=\"\\\"\\\\\"}"] {
            assert!(series(good), "{good}");
        }
        for bad in [
            "", "1a", "a b", "a-b", "a{", "a{}x", "a{b}", "a{b=\"c}", "a{b=\"c\"", "a{b=\"c\"d=\"e\"}", "a{b=\"c\",}",
            "a{1b=\"c\"}", "a{b=\"\\x\"}", "a{b=\"\n\"}", "{b=\"c\"}", "a{b=\"c\"} 1\nfake",
        ] {
            assert!(!series(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_line_becomes_text() {
        let line = r#"{"schema":1,"metrics":{"schema":1,"metrics":{"req_b":2,"req{le=\"5\"}":1,"req{le=\"9\"}":3,"bad name":4,"word":"x","part":0.5}}}"#;
        assert_eq!(exposition(line).unwrap(), "part 0.5\nreq{le=\"5\"} 1\nreq{le=\"9\"} 3\nreq_b 2\n");
        assert!(exposition(r#"{"schema":1,"metrics":{"metrics":{}}}"#).is_err());
        assert!(exposition("{").is_err());
        let e = exposition(r#"{"schema":1,"error":{"code":"denied","text":"no right"}}"#).unwrap_err();
        assert!(e.to_string().contains("no right"));
    }

    #[test]
    fn old_numbers_are_not_an_answer() {
        let server = |state| Server { host: "wsos@[::1]".into(), state: Mutex::new(state) };
        let known = || State::Known { at: Instant::now(), text: "up 1\n".into() };
        assert_eq!(server(known()).scrape(LATE), (200, "up 1\n".into()));
        assert_eq!(server(known()).scrape(Duration::ZERO).0, 503);
        assert_eq!(server(State::Waiting).scrape(LATE).0, 503);
        assert_eq!(server(State::Lost("no route".into())).scrape(LATE), (503, "no route\n".into()));
    }

    #[test]
    fn lists_targets() {
        let one = |h: &str| Server { host: h.into(), state: Mutex::new(State::Waiting) };
        let all = targets(&[one("wsos@10.0.0.1"), one("ssh://wsos@b:2222")], 9469);
        let v = Value::parse(&all).unwrap();
        let label = |n: usize, l: &str| v.items()[n].get("labels").get(l).str().map(String::from);
        assert_eq!(v.items().len(), 2);
        assert_eq!(v.items()[0].get("targets").items()[0].str(), Some("127.0.0.1:9469"));
        assert_eq!(label(0, "instance").as_deref(), Some("10.0.0.1"));
        assert_eq!(label(1, "instance").as_deref(), Some("b:2222"));
        assert_eq!(label(1, "__metrics_path__").as_deref(), Some("/metrics/2"));
    }
}
