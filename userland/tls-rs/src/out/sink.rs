//! Приёмник канала `merge`: одна отправка и паузы после неудач.

use super::Core;
use super::policy::{Channel, Kind, To};
use crate::https::{self, Res};
use std::io::Write;
use std::net::TcpStream;
use std::time::{Duration, Instant};

const BACKOFF_FIRST: Duration = Duration::from_secs(5);
const BACKOFF_MAX: Duration = Duration::from_secs(300);

/// Пауза после `failures` неудач подряд (с первой).
pub fn backoff(failures: u32) -> Duration {
    (BACKOFF_FIRST * (1 << failures.saturating_sub(1).min(6))).min(BACKOFF_MAX)
}

/// Содержимое не нравится получателю: повтор ничего не изменит.
pub fn is_final(status: u16) -> bool {
    matches!(status, 400 | 410 | 413 | 415 | 422)
}

pub struct Sink {
    what: String,
    failures: u32,
    not_before: Instant,
    /// Для `tcp://`: адрес и соединение.
    stream: Option<(String, TcpStream)>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Sent {
    Yes,
    /// Приёмник не примет это никогда.
    Refused,
    Later,
}

impl Sink {
    pub fn new(what: &str) -> Sink {
        Sink {
            what: what.into(),
            failures: 0,
            not_before: Instant::now(),
            stream: None,
        }
    }

    pub fn ready(&self) -> bool {
        Instant::now() >= self.not_before
    }

    pub fn send(
        &mut self,
        core: &Core,
        channel: &Channel,
        to: &To,
        kind: &str,
        body: &[u8],
    ) -> Sent {
        let result = self.attempt(core, channel, to, kind, body);
        self.record(result, Instant::now())
    }

    /// Адрес и ключ читаются каждый раз: новый секрет действует сразу.
    fn attempt(
        &mut self,
        core: &Core,
        channel: &Channel,
        to: &To,
        kind: &str,
        body: &[u8],
    ) -> Res<u16> {
        let headers = core.headers(channel, None)?.headers;
        // Ключ не уходит открытым текстом.
        let schemes: &[&str] = match (&channel.kind, !channel.has_key()) {
            (_, false) => &["https://", "http://127.0.0.1:"],
            (Kind::Lines { .. }, true) => &["https://", "http://", "tcp://"],
            _ => &["https://", "http://"],
        };
        let url = core.address(to, schemes, None)?;
        if let Some(authority) = url.strip_prefix("tcp://") {
            let (to, mut stream) = match self.stream.take().filter(|(to, _)| to == authority) {
                Some(open) => open,
                None => (authority.to_string(), https::connect(authority, 514)?.1),
            };
            stream
                .write_all(body)
                .map_err(|e| format!("{authority}: {e}"))?;
            self.stream = Some((to, stream));
            return Ok(200);
        }
        self.stream = None;
        let headers: Vec<(&str, &str)> = headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        let r = core
            .http
            .request("POST", &url, &headers, Some((kind, body)))?;
        if r.status == 401 {
            core.unauthorized(channel);
        }
        Ok(r.status)
    }

    fn record(&mut self, result: Res<u16>, now: Instant) -> Sent {
        let (why, refused) = match result {
            Ok(200..300) => {
                if self.failures > 0 {
                    say!("{}: delivered again", self.what);
                }
                self.failures = 0;
                return Sent::Yes;
            }
            Ok(code) if is_final(code) => (format!("HTTP {code}: dropped"), true),
            Ok(code) => (format!("HTTP {code}"), false),
            Err(e) => (e, false),
        };
        // Об остальных неудачах подряд молчим: эта строка сама попадает в лог.
        if self.failures == 0 || refused {
            say!("{}: not delivered: {why}", self.what);
        }
        self.failures += 1;
        self.not_before = now + backoff(self.failures);
        if refused { Sent::Refused } else { Sent::Later }
    }

    /// Не ждать конца паузы.
    #[cfg(test)]
    pub fn retry_now(&mut self) {
        self.not_before = Instant::now();
    }
}

#[cfg(test)]
mod tests {
    use super::super::{scratch, test_core};
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    #[test]
    fn retries_wait_longer_and_reset_after_success() {
        let mut now = Instant::now();
        let mut sink = Sink::new("fixture");
        for seconds in [5, 10, 20, 40, 80, 160, 300, 300] {
            assert_eq!(sink.record(Ok(503), now), Sent::Later);
            assert_eq!(sink.not_before - now, Duration::from_secs(seconds));
            now = sink.not_before;
        }
        assert_eq!(sink.record(Ok(204), now), Sent::Yes);
        assert_eq!(sink.record(Err("closed".into()), now), Sent::Later);
        assert_eq!(sink.not_before - now, BACKOFF_FIRST);
        for status in [400, 410, 413, 415, 422] {
            assert_eq!(sink.record(Ok(status), now), Sent::Refused);
        }
        for status in [302, 401, 408, 429, 500] {
            assert_eq!(sink.record(Ok(status), now), Sent::Later);
        }
    }

    #[test]
    fn the_address_is_read_again_from_the_secret() {
        let dir = scratch("sink");
        let core = test_core(
            &dir,
            "[channel.logs]\nto = \"secret:log_url\"\noverflow = \"merge\"\nfrom = \"log\"\n",
        );
        let c = &core.policy.channels[0];
        let to = To::Secret("log_url".into());
        let mut sink = Sink::new("logs");
        let mut send = |body: &[u8]| {
            sink.retry_now();
            sink.send(&core, c, &to, "text/plain", body)
        };
        assert_eq!(send(b"no secret"), Sent::Later);
        for bad in ["ftp://127.0.0.1:1", "two\nlines", " "] {
            std::fs::write(dir.join("secrets/log_url"), bad).unwrap();
            assert_eq!(send(b"bad"), Sent::Later, "{bad:?}");
        }
        for _ in 0..2 {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("tcp://{}\n", listener.local_addr().unwrap());
            std::fs::write(dir.join("secrets/log_url"), url).unwrap();
            assert_eq!(send(b"one\n"), Sent::Yes);
            assert_eq!(send(b"two\n"), Sent::Yes);
            let mut lines = BufReader::new(listener.accept().unwrap().0).lines();
            assert_eq!(lines.next().unwrap().unwrap(), "one");
            assert_eq!(lines.next().unwrap().unwrap(), "two");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
