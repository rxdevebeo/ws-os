//! Клиент HTTPS для программ рядом с терминатором (`wsos-acme`,
//! `wsos-out`): имя — запросом A к серверам из
//! `/etc/resolv.conf`. На запрос — своё соединение, а у клиента
//! [`Http::reusing`] оно остаётся следующему запросу к тому же серверу.

mod http2;

use ring::rand::SystemRandom;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use wsos_http1::Chunked;

pub type Res<T> = Result<T, String>;

/// Почему запрос остался без ответа.
#[derive(Debug, PartialEq)]
pub enum Failed {
    /// Соединения не было: сервер запроса не получал.
    Unsent(String),
    /// Программа исчерпала свою долю новых соединений ([`Dials`]).
    Busy,
    /// Запрос мог дойти.
    Sent(String),
}

impl Failed {
    fn sent(e: String) -> Failed {
        Failed::Sent(e)
    }
}

/// До отправки все отказы — строки.
impl From<String> for Failed {
    fn from(e: String) -> Failed {
        Failed::Unsent(e)
    }
}

impl From<Failed> for String {
    fn from(e: Failed) -> String {
        match e {
            Failed::Unsent(e) | Failed::Sent(e) => e,
            Failed::Busy => "the program opens too many connections".into(),
        }
    }
}

pub fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

#[derive(Debug)]
pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub struct Http {
    agent: &'static str,
    roots: Arc<rustls::RootCertStore>,
    config: Arc<rustls::ClientConfig>,
    idle: Option<Arc<Idle>>,
    /// Только HTTP/2.
    http2: bool,
}

/// Соединение ждёт следующего запроса столько. Сервер вправе закрыть его в
/// любой миг, и запрос, ушедший в этот миг, пропадёт: серверы держат соединения
/// от 5 с, поэтому своё закрываем раньше.
const IDLE_TIME: Duration = Duration::from_secs(4);
/// Свободных соединений у клиента.
const MAX_IDLE: usize = 8;

/// Кому (`https://имя:порт`), до какого срока и само соединение.
type Free = (String, Instant, Box<dyn Stream>);

/// Свободные соединения.
#[derive(Default)]
struct Idle(Mutex<Vec<Free>>);

impl Idle {
    fn put(&self, to: String, time: Duration, stream: Box<dyn Stream>) {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        all.retain(|(_, until, _)| *until > now);
        if all.len() == MAX_IDLE {
            all.remove(0);
        }
        all.push((to, now + time, stream));
    }

    /// Соединение, которое сервер ещё не закрыл и в которое не прислал лишнего.
    fn take(&self, to: &str, limits: Limits) -> Option<Box<dyn Stream>> {
        loop {
            let mut stream = {
                let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
                let now = Instant::now();
                all.retain(|(_, until, _)| *until > now);
                let at = all.iter().rposition(|(t, ..)| t == to)?;
                all.remove(at).2
            };
            if stream.renew(limits) && stream.tcp().set_nonblocking(true).is_ok() {
                let quiet = matches!(stream.read(&mut [0]), Err(e) if e.kind() == ErrorKind::WouldBlock);
                if stream.tcp().set_nonblocking(false).is_ok() && quiet {
                    return Some(stream);
                }
            }
        }
    }
}

/// Сколько можно держать соединение после ответа: сервер бывает против или
/// называет свой срок (`Keep-Alive: timeout=5`).
fn idle_time(head: &Resp) -> Option<Duration> {
    let closes = head
        .headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("connection"))
        .any(|(_, v)| v.split(',').any(|v| v.trim().eq_ignore_ascii_case("close")));
    let said = head.header("keep-alive").and_then(|v| {
        let mut parts = v.split(',').filter_map(|p| p.trim().split_once('='));
        let (_, v) = parts.find(|(n, _)| n.trim().eq_ignore_ascii_case("timeout"))?;
        v.trim().parse().ok()
    });
    let time = said.map_or(IDLE_TIME, |s: u64| {
        IDLE_TIME.min(Duration::from_secs(s.saturating_sub(1)))
    });
    (!closes && !time.is_zero()).then_some(time)
}

/// Весь запрос — не дольше: сервер, который шлёт по байту, укладывался бы в
/// срок каждого чтения и держал бы программу часами.
const DEADLINE: Duration = Duration::from_secs(180);

/// Пределы запроса.
#[derive(Clone, Copy)]
pub struct Limits {
    /// Весь запрос.
    pub deadline: Duration,
    /// Столько сервер может молчать.
    pub silence: Duration,
    /// Только имя, которое указывает наружу: адрес выбрал не владелец, а
    /// пользователь приложения. Проверяется ответ DNS этого соединения.
    pub public_only: bool,
    /// Чья доля тратится на новое соединение; `None` — самого шлюза.
    pub dials: Option<&'static Dials>,
}

/// Новые соединения и вопросы DNS одной программы. Ядро считает их на весь
/// шлюз: без долей одна захваченная программа забрала бы все, и запросы
/// соседей с предупреждениями ядра не ушли бы.
pub struct Dials {
    conns: Mutex<Minute>,
    names: Mutex<Minute>,
}

/// Счёт событий в минуту с запасом на минуту.
struct Minute {
    per_min: f64,
    left: f64,
    since: Instant,
}

impl Minute {
    fn new(per_min: u32) -> Mutex<Minute> {
        let per_min = f64::from(per_min);
        Mutex::new(Minute {
            per_min,
            left: per_min,
            since: Instant::now(),
        })
    }

    /// Счёт, пополненный к этому времени.
    fn now(this: &Mutex<Minute>) -> MutexGuard<'_, Minute> {
        let mut m = this.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let earned = now.duration_since(m.since).as_secs_f64() / 60.0 * m.per_min;
        m.left = (m.left + earned).min(m.per_min);
        m.since = now;
        m
    }
}

impl Dials {
    /// Доля одной из `apps` программ: десятая часть остаётся самому шлюзу.
    /// `conns` — `outbound_conns_min` программы шлюза, если задан.
    #[allow(dead_code)] // `wsos-acme` ходит только сам.
    pub fn share(conns: Option<u32>, apps: usize) -> Dials {
        let apps = u32::try_from(apps).unwrap_or(u32::MAX).max(1);
        let share = |all: u32| ((all - all.div_ceil(10)) / apps).max(1);
        Dials {
            conns: Minute::new(conns.map_or(u32::MAX, share)),
            names: Minute::new(share(DNS_PER_MIN)),
        }
    }

    pub fn take(&self, authority: &str) -> bool {
        let host = authority.split(':').next().unwrap_or("");
        let asks = host.parse::<Ipv4Addr>().is_err() && !NAMES.knows(host);
        // Списывается всё или ничего: отказ из-за имён не тратит соединения.
        let mut conns = Minute::now(&self.conns);
        let mut names = asks.then(|| Minute::now(&self.names));
        if conns.left < 1.0 || names.as_ref().is_some_and(|n| n.left < 1.0) {
            return false;
        }
        conns.left -= 1.0;
        if let Some(names) = &mut names {
            names.left -= 1.0;
        }
        true
    }
}

/// Столько вопросов DNS в минуту ядро даёт программе
/// (`kernel/src/user/netbudget.rs`).
const DNS_PER_MIN: u32 = 600;

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            deadline: DEADLINE,
            silence: Duration::from_secs(30),
            public_only: false,
            dials: None,
        }
    }
}

/// Адрес в интернете: не петля, не частная сеть, не метаданные облака.
fn is_public(ip: Ipv4Addr) -> bool {
    let [a, b, c, d] = ip.octets();
    !(ip.is_private()
        // Служба узла Azure: адрес публичный, а отвечает своя машина.
        || [a, b, c, d] == [168, 63, 129, 16]
        || ip.is_loopback()
        || ip.is_link_local()
        || matches!(a, 0 | 224..=255)
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19)))
}

fn public(host: &str, ip: Ipv4Addr) -> Res<Ipv4Addr> {
    if is_public(ip) {
        Ok(ip)
    } else {
        Err(format!("{host}: points to {ip}, not to the internet"))
    }
}

/// Соединение с общим сроком: каждая операция ждёт не дольше остатка.
struct Timed {
    tcp: TcpStream,
    until: Instant,
    silence: Duration,
}

impl Timed {
    fn wait(&self) -> std::io::Result<Duration> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(ErrorKind::TimedOut, "deadline"));
        }
        Ok(left.min(self.silence))
    }
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.tcp.set_read_timeout(Some(self.wait()?))?;
        self.tcp.read(buf)
    }
}

impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.tcp.set_write_timeout(Some(self.wait()?))?;
        self.tcp.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}

/// Соединение с сервером: с TLS или без.
trait Stream: Read + Write + Send {
    fn tcp(&self) -> &TcpStream;

    /// Начинает сроки заново для следующего запроса; `false` — соединение для
    /// него не годится.
    fn renew(&mut self, limits: Limits) -> bool;

    /// Чтение, которое сперва не дописывает неотправленное: запись в это
    /// соединение уже не проходит.
    fn read_only(&mut self, buf: &mut [u8]) -> std::io::Result<usize>;
}

/// Соединение, в которое запрос не ушёл целиком: сервер мог ответить до конца
/// тела (например, `413`) и закрыть его. Читается только ответ; нет его —
/// ошибка отправки.
struct Refused {
    stream: Box<dyn Stream>,
    error: Option<std::io::Error>,
}

impl Read for Refused {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let got = self.stream.read_only(buf);
        match (got, self.error.take()) {
            // Причину назвал сам сервер (TLS: например, нужен сертификат).
            (Err(e), Some(_)) if e.kind() == ErrorKind::InvalidData => Err(e),
            (Ok(0) | Err(_), Some(error)) => Err(error),
            (got, _) => got,
        }
    }
}

impl Write for Refused {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(ErrorKind::BrokenPipe.into())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Err(ErrorKind::BrokenPipe.into())
    }
}

impl Stream for Refused {
    fn tcp(&self) -> &TcpStream {
        self.stream.tcp()
    }

    fn renew(&mut self, _: Limits) -> bool {
        false
    }

    fn read_only(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.read(buf)
    }
}

impl Stream for Timed {
    fn tcp(&self) -> &TcpStream {
        &self.tcp
    }

    fn renew(&mut self, limits: Limits) -> bool {
        self.until = Instant::now() + limits.deadline;
        self.silence = limits.silence;
        true
    }

    fn read_only(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.read(buf)
    }
}

impl Stream for rustls::StreamOwned<rustls::ClientConnection, Timed> {
    fn tcp(&self) -> &TcpStream {
        &self.sock.tcp
    }

    fn renew(&mut self, limits: Limits) -> bool {
        self.sock.renew(limits)
    }

    fn read_only(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            match self.conn.reader().read(buf) {
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                done => return done,
            }
            // Конец соединения `reader` потом покажет сам.
            self.conn.read_tls(&mut self.sock)?;
            self.conn
                .process_new_packets()
                .map_err(|e| std::io::Error::new(ErrorKind::InvalidData, e))?;
        }
    }
}

/// Добавляет корни из PEM.
pub fn add_roots(roots: &mut rustls::RootCertStore, pem: &[u8]) -> Res<()> {
    for c in CertificateDer::pem_slice_iter(pem) {
        let c = c.map_err(|e| format!("root certificate: {e:?}"))?;
        roots.add(c).map_err(|e| format!("root certificate: {e}"))?;
    }
    Ok(())
}

/// Соединение TCP с `имя:порт` (порт по умолчанию — `port`): имя хоста и поток.
pub fn connect(authority: &str, port: u16) -> Res<(&str, TcpStream)> {
    connect_with(authority, port, resolve)
}

fn connect_with(
    authority: &str,
    port: u16,
    resolve: impl FnOnce(&str) -> Res<Ipv4Addr>,
) -> Res<(&str, TcpStream)> {
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().map_err(|_| format!("{authority}: bad port"))?),
        None => (authority, port),
    };
    let ip = match host.parse::<Ipv4Addr>() {
        Ok(ip) => ip,
        Err(_) => resolve(host)?,
    };
    let tcp = TcpStream::connect_timeout(&SocketAddr::from((ip, port)), Duration::from_secs(15))
        .map_err(|e| {
            // Сервер мог переехать: следующий запрос спросит имя заново.
            NAMES.forget(host);
            format!("{host}:{port}: {e}")
        })?;
    tcp.set_read_timeout(Some(Duration::from_secs(30))).ok();
    tcp.set_write_timeout(Some(Duration::from_secs(30))).ok();
    Ok((host, tcp))
}

impl Http {
    pub fn new(agent: &'static str, roots: rustls::RootCertStore) -> Res<Http> {
        Http::build(agent, Arc::new(roots), None)
    }

    /// Клиент, который оставляет соединение следующему запросу: без нового
    /// рукопожатия TCP и TLS ответ приходит на два круга раньше.
    #[allow(dead_code)] // `wsos-acme` просит редко.
    pub fn reusing(self) -> Http {
        Http {
            idle: Some(Arc::default()),
            ..self
        }
    }

    /// Такой же клиент для серверов, которым нужен HTTP/2.
    #[allow(dead_code)] // `wsos-acme` хватает HTTP/1.1.
    pub fn over_http2(&self) -> Http {
        let mut config = (*self.config).clone();
        config.alpn_protocols = vec![b"h2".to_vec()];
        Http {
            agent: self.agent,
            roots: self.roots.clone(),
            config: Arc::new(config),
            idle: self.idle.as_ref().map(|_| Arc::default()),
            http2: true,
        }
    }

    /// Такой же клиент, который показывает серверу сертификат: `pem` — цепочка
    /// и закрытый ключ.
    #[allow(dead_code)] // `wsos-acme` сертификат не показывает.
    pub fn with_identity(&self, pem: &[u8]) -> Res<Http> {
        let http = Http::build(self.agent, self.roots.clone(), Some(pem))?;
        // Соединения с сертификатом — отдельно от остальных.
        Ok(match self.idle {
            Some(_) => http.reusing(),
            None => http,
        })
    }

    fn build(
        agent: &'static str,
        roots: Arc<rustls::RootCertStore>,
        identity: Option<&[u8]>,
    ) -> Res<Http> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS: {e}"))?
            .with_root_certificates(roots.clone());
        let config = match identity {
            None => config.with_no_client_auth(),
            Some(pem) => {
                let chain: Vec<_> = CertificateDer::pem_slice_iter(pem)
                    .collect::<Result<_, _>>()
                    .map_err(|_| "a certificate in PEM is expected")?;
                if chain.is_empty() {
                    return Err("no certificate in PEM".into());
                }
                let key = PrivateKeyDer::from_pem_slice(pem)
                    .map_err(|_| "no private key without a password in PEM")?;
                config
                    .with_client_auth_cert(chain, key)
                    .map_err(|e| format!("client certificate: {e}"))?
            }
        };
        Ok(Http {
            agent,
            roots,
            config: Arc::new(config),
            idle: None,
            http2: false,
        })
    }

    /// Запрос HTTP/1.1; `body` — тип и содержимое.
    /// Адрес в ошибках — только имя хоста: путь вебхука бывает секретом.
    pub fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<(&str, &[u8])>,
    ) -> Res<Resp> {
        Ok(self.request_within(method, url, headers, body, Limits::default())?)
    }

    /// [`Http::request`] в пределах `limits`.
    pub fn request_within(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<(&str, &[u8])>,
        limits: Limits,
    ) -> Result<Resp, Failed> {
        if self.idle.is_none() {
            let (host, mut s) = self.send(method, url, headers, body, limits, None)?;
            return read_whole(&host, &mut *s, method).map_err(Failed::sent);
        }
        let mut reply = self.begin(method, url, headers, body, limits)?;
        while let Some(part) = reply.next().map_err(Failed::sent)? {
            if reply.head.body.len() + part.len() > MAX_WHOLE {
                return Err(Failed::Sent(format!("{}: response too large", reply.host)));
            }
            reply.head.body.extend_from_slice(&part);
        }
        Ok(reply.head)
    }

    /// Как [`Http::request_within`], но возвращается с заголовками ответа:
    /// тело читают по мере прихода ([`Reply::next`]), предела размера нет.
    pub fn begin(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<(&str, &[u8])>,
        limits: Limits,
    ) -> Result<Reply, Failed> {
        let has = |name| headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(name));
        let ask = |limits, old| {
            let (host, stream) = self.send(method, url, headers, body, limits, old)?;
            Reply::read(host, stream, method == "HEAD", has("upgrade")).map_err(Failed::sent)
        };
        // Адрес выбрал пользователь приложения: имя проверяется каждый раз.
        let idle = self.idle.as_ref().filter(|_| !limits.public_only && !has("connection"));
        let Some(idle) = idle else {
            return ask(limits, None);
        };
        let to = &url[..url.len() - path_of(url).len()];
        let started = Instant::now();
        let mut reply = match idle.take(to, limits) {
            None => ask(limits, None)?,
            old => match ask(limits, old) {
                // Сервер закрыл соединение навстречу запросу. Чтение повторить
                // можно, остальное — решает тот, кто просил.
                Err(Failed::Sent(_)) if matches!(method, "GET" | "HEAD") => {
                    let deadline = limits.deadline.saturating_sub(started.elapsed());
                    // Первый запрос мог дойти, чем бы ни кончился второй.
                    ask(Limits { deadline, ..limits }, None).map_err(|e| Failed::Sent(e.into()))?
                }
                other => other?,
            },
        };
        reply.keep = idle_time(&reply.head).map(|time| (idle.clone(), to.into(), time));
        reply.finish(false);
        Ok(reply)
    }

    /// Отправляет запрос в соединение `old` или в новое; имя хоста — для ошибок.
    fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<(&str, &[u8])>,
        limits: Limits,
        old: Option<Box<dyn Stream>>,
    ) -> Result<(String, Box<dyn Stream>), Failed> {
        let (tls, rest) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
            (Some(rest), _) => (true, rest),
            (_, Some(rest)) => (false, rest),
            _ => {
                return Err(Failed::Unsent(
                    "the address is not http:// or https://".into(),
                ));
            }
        };
        let (authority, path) = rest
            .find('/')
            .map_or((rest, "/"), |i| (&rest[..i], &rest[i..]));
        // Ни одно поле не разрывает строку запроса: CR, LF, управляющие
        // байты и пробел (в значениях заголовков — кроме пробела) — отказ
        // (аудит 2026-12-16, M10).
        let bad = |t: &str, space: bool| {
            t.bytes()
                .any(|b| b < 0x20 || b == 0x7f || (!space && b == b' '))
        };
        if method.is_empty()
            || bad(method, false)
            || bad(path, false)
            || authority.is_empty()
            || bad(authority, false)
            || headers
                .iter()
                .any(|(n, v)| n.is_empty() || bad(n, false) || n.contains(':') || bad(v, true))
            || body.is_some_and(|(kind, _)| bad(kind, true))
        {
            return Err(Failed::Unsent("bad request line or header".into()));
        }
        let host = authority.split(':').next().unwrap_or("");
        let mut s = match old {
            Some(s) => s,
            None if limits.dials.is_some_and(|d| !d.take(authority)) => return Err(Failed::Busy),
            None => self.dial(tls, authority, limits)?,
        };
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {authority}\r\n");
        // Свои заголовки вызывающего заменяют обычные.
        for (name, value) in [
            ("Connection", if self.idle.is_some() { "keep-alive" } else { "close" }),
            ("User-Agent", self.agent),
            ("Accept", "*/*"),
        ] {
            if !headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(name)) {
                req.push_str(&format!("{name}: {value}\r\n"));
            }
        }
        for (name, value) in headers {
            req.push_str(&format!("{name}: {value}\r\n"));
        }
        if let Some((kind, b)) = body {
            req.push_str(&format!(
                "Content-Type: {kind}\r\nContent-Length: {}\r\n",
                b.len()
            ));
        } else if matches!(method, "POST" | "PUT" | "PATCH")
            && !headers
                .iter()
                .any(|(n, _)| n.eq_ignore_ascii_case("content-length"))
        {
            // Без длины часть серверов отвечает 411 (RFC 9110, 8.6).
            req.push_str("Content-Length: 0\r\n");
        }
        req.push_str("\r\n");
        let mut out = req.into_bytes();
        let content = body.map_or(&[][..], |(_, b)| b);
        // Малое тело — одним пакетом с заголовками, большое — без копии.
        let small = content.len() <= 64 << 10;
        if small {
            out.extend_from_slice(content);
        }
        let rest = if small { &[][..] } else { content };
        let sent = s
            .write_all(&out)
            .and_then(|()| s.write_all(rest))
            .and_then(|()| s.flush());
        match sent {
            Ok(()) => Ok((host.to_string(), s)),
            Err(e) if matches!(e.kind(), ErrorKind::BrokenPipe | ErrorKind::ConnectionReset) => {
                let stream = Refused {
                    stream: s,
                    error: Some(e),
                };
                Ok((host.to_string(), Box::new(stream)))
            }
            Err(e) => Err(Failed::Sent(format!("{host}: {e}"))),
        }
    }

    fn dial(&self, tls: bool, authority: &str, limits: Limits) -> Res<Box<dyn Stream>> {
        let port = if tls { 443 } else { 80 };
        let (host, tcp) = if limits.public_only {
            let host = authority.split(':').next().unwrap_or("");
            if host.parse::<Ipv4Addr>().is_ok() {
                return Err(format!("{host}: a name is expected, not an address"));
            }
            let (host, tcp) = connect_with(authority, port, |h| public(h, resolve(h)?))?;
            // Имя указывает на саму машину: её входная точка доверяла бы нам.
            match (tcp.local_addr(), tcp.peer_addr()) {
                (Ok(own), Ok(peer)) if own.ip() != peer.ip() => (host, tcp),
                _ => return Err(format!("{host}: points to this machine")),
            }
        } else {
            connect(authority, port)?
        };
        let mut tcp = Timed {
            tcp,
            until: Instant::now() + limits.deadline,
            silence: limits.silence,
        };
        let stream: Box<dyn Stream> = if tls {
            let name =
                ServerName::try_from(host.to_string()).map_err(|_| format!("{host}: bad name"))?;
            let mut conn = rustls::ClientConnection::new(self.config.clone(), name)
                .map_err(|e| format!("TLS: {e}"))?;
            // Рукопожатие — до запроса: пока оно не прошло, запрос не ушёл.
            while conn.is_handshaking() {
                conn.complete_io(&mut tcp)
                    .map_err(|e| format!("{host}: {e}"))?;
            }
            if self.http2 && conn.alpn_protocol() != Some(b"h2") {
                return Err(format!("{host}: the server has no HTTP/2"));
            }
            Box::new(rustls::StreamOwned::new(conn, tcp))
        } else {
            Box::new(tcp)
        };
        Ok(if self.http2 {
            let stream = http2::Http2::new(stream).map_err(|e| format!("{host}: {e}"))?;
            Box::new(stream)
        } else {
            stream
        })
    }
}

/// Путь адреса вместе с `/`; пусто, если его нет.
fn path_of(url: &str) -> &str {
    let from = url.find("://").map_or(0, |i| i + 3);
    url[from..].find('/').map_or("", |i| &url[from + i..])
}

/// Байт тела в ответе, который отдаётся целиком.
const MAX_WHOLE: usize = 4 << 20;

/// Ответ целиком, до [`MAX_WHOLE`].
fn read_whole(host: &str, s: &mut dyn Stream, method: &str) -> Res<Resp> {
    let mut data = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    // Ответ блоками (`chunked`) разбирается целиком заново: только когда
    // он может быть закончен, иначе на мелких чтениях — квадратично
    // (аудит 2026-12-17, проход 3, M4). Заголовки ищутся в новых байтах.
    let mut chunked: Option<bool> = None;
    let mut interim = 0;
    // Закрыто как положено: у ответа без длины это и есть его конец.
    let mut closed = false;
    loop {
        match s.read(&mut chunk) {
            Ok(0) => {
                closed = true;
                break;
            }
            Ok(n) => {
                data.extend_from_slice(&chunk[..n]);
                if data.len() > MAX_WHOLE {
                    return Err(format!("{host}: response too large"));
                }
                if chunked.is_none() {
                    let seen = data.len() - n;
                    match final_head(&mut data, seen, &mut interim, false) {
                        Ok(Some(end)) => chunked = Some(is_chunked(&data[..end - 4])),
                        Ok(None) => continue,
                        Err(e) => return Err(format!("{host}: {e}")),
                    }
                }
                if chunked == Some(true) && method != "HEAD" && !data.ends_with(b"\r\n\r\n") {
                    continue;
                }
            }
            // Закрытие без close_notify: ответ целиком — проверяется длиной.
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(format!("{host}: {e}")),
        }
        if let Some(r) = complete(&data, method == "HEAD") {
            return r;
        }
    }
    if closed && let Some(r) = until_close(&data) {
        return Ok(r);
    }
    complete(&data, method == "HEAD").unwrap_or_else(|| {
        let head = data
            .iter()
            .position(|&b| b == b'\r')
            .map_or(&data[..0], |i| &data[..i]);
        Err(format!(
            "{host}: incomplete response ({} bytes: {})",
            data.len(),
            String::from_utf8_lossy(head)
        ))
    })
}

/// Чем кончается тело ответа.
enum Framing {
    /// Осталось байт.
    Length(u64),
    Chunked(Chunked),
    /// Закрытием соединения.
    Close,
}

/// Ответ, тело которого читают по частям.
pub struct Reply {
    pub head: Resp,
    /// Длина тела, если сервер её назвал.
    pub length: Option<u64>,
    host: String,
    /// `None` — ответ кончился, и соединение ушло в свободные.
    stream: Option<Box<dyn Stream>>,
    /// Куда вернуть соединение, под каким именем и на сколько.
    keep: Option<(Arc<Idle>, String, Duration)>,
    framing: Framing,
    /// Пришло вместе с заголовками.
    early: Vec<u8>,
    done: bool,
}

impl Reply {
    /// `upgrade` — запрос просил сменить протокол: ответ 101 допустим.
    fn read(
        host: String,
        mut stream: Box<dyn Stream>,
        head_only: bool,
        upgrade: bool,
    ) -> Res<Reply> {
        let mut data = Vec::new();
        let mut interim = 0;
        let mut chunk = [0u8; 16 * 1024];
        let end = loop {
            let n = stream
                .read(&mut chunk)
                .map_err(|e| format!("{host}: {e}"))?;
            if n == 0 {
                return Err(format!("{host}: incomplete response headers"));
            }
            let seen = data.len();
            data.extend_from_slice(&chunk[..n]);
            let end = final_head(&mut data, seen, &mut interim, upgrade);
            if let Some(end) = end.map_err(|e| format!("{host}: {e}"))? {
                break end;
            }
        };
        let head = complete(&data[..end], true).ok_or("bad response headers")??;
        let empty = head_only || head.status == 204 || head.status == 304;
        let (framing, length) = match (
            head.header("transfer-encoding"),
            head.header("content-length"),
        ) {
            _ if empty => (Framing::Length(0), None),
            (Some(t), _) if t.eq_ignore_ascii_case("chunked") => {
                (Framing::Chunked(Chunked::new()), None)
            }
            (Some(_), _) => return Err(format!("{host}: unknown transfer encoding")),
            (None, Some(n)) => {
                let n = n
                    .parse()
                    .map_err(|_| format!("{host}: bad content length"))?;
                (Framing::Length(n), Some(n))
            }
            (None, None) => (Framing::Close, None),
        };
        Ok(Reply {
            done: matches!(framing, Framing::Length(0)),
            early: data.split_off(end),
            head,
            length,
            host,
            stream: Some(stream),
            keep: None,
            framing,
        })
    }

    /// После ответа 101 это соединение — уже не HTTP.
    #[allow(dead_code)] // Нужно только `wsos-out`.
    pub fn into_duplex(self) -> Duplex {
        Duplex {
            stream: self.stream.expect("a reply that has not ended"),
            early: self.early,
        }
    }

    /// Тело кончилось — соединение отдаётся следующему запросу; `extra` — после
    /// тела пришло что-то ещё, и такое соединение не годится.
    fn finish(&mut self, extra: bool) {
        if !self.done || extra || !self.early.is_empty() || matches!(self.framing, Framing::Close) {
            return;
        }
        if let (Some((idle, to, time)), Some(s)) = (self.keep.take(), self.stream.take()) {
            idle.put(to, time, s);
        }
    }

    /// Следующая часть тела; `None` — тело кончилось. Обрыв до конца тела —
    /// ошибка.
    pub fn next(&mut self) -> Res<Option<Vec<u8>>> {
        while !self.done {
            let mut data = std::mem::take(&mut self.early);
            if data.is_empty() {
                data.resize(16 * 1024, 0);
                let stream = self.stream.as_mut().expect("a reply that has not ended");
                let n = match stream.read(&mut data) {
                    Ok(0) if matches!(self.framing, Framing::Close) => {
                        self.done = true;
                        break;
                    }
                    Ok(0) => return Err(format!("{}: incomplete response", self.host)),
                    Ok(n) => n,
                    Err(e) => return Err(format!("{}: {e}", self.host)),
                };
                data.truncate(n);
            }
            let mut extra = false;
            let part = match &mut self.framing {
                Framing::Close => data,
                Framing::Length(left) => {
                    let left_now = usize::try_from(*left).unwrap_or(usize::MAX);
                    extra = data.len() > left_now;
                    data.truncate(left_now);
                    *left -= data.len() as u64;
                    self.done = *left == 0;
                    data
                }
                Framing::Chunked(c) => {
                    let mut part = Vec::new();
                    let end = c
                        .feed_with(&data, |d| part.extend_from_slice(d))
                        .map_err(|_| format!("{}: bad chunk", self.host))?;
                    self.done = end.is_some();
                    extra = end.is_some_and(|end| end < data.len());
                    part
                }
            };
            self.finish(extra);
            // Разметка блока без данных — ещё не часть тела.
            if !part.is_empty() {
                return Ok(Some(part));
            }
        }
        Ok(None)
    }
}

/// Соединение, в котором обе стороны пишут, когда хотят.
#[allow(dead_code)]
pub struct Duplex {
    stream: Box<dyn Stream>,
    /// Пришло вместе с заголовками ответа.
    pub early: Vec<u8>,
}

#[allow(dead_code)]
impl Duplex {
    pub fn fd(&self) -> std::os::fd::RawFd {
        std::os::fd::AsRawFd::as_raw_fd(self.stream.tcp())
    }

    /// Дописывает в `buf` то, что уже пришло, и не ждёт остального. `true` —
    /// могло остаться ещё: TLS держит его у себя, `poll` о нём не скажет.
    pub fn read_now(&mut self, buf: &mut Vec<u8>) -> Res<bool> {
        let block = |s: &Self, on: bool| {
            let done = s.stream.tcp().set_nonblocking(on);
            done.map_err(|e| e.to_string())
        };
        block(self, true)?;
        let mut chunk = [0; 16 << 10];
        let mut out = Ok(true);
        for _ in 0..16 {
            match self.stream.read(&mut chunk) {
                Ok(0) => {
                    out = Err("the connection is closed".into());
                    break;
                }
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    out = Ok(false);
                    break;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => {
                    out = Err(e.to_string());
                    break;
                }
            }
        }
        block(self, false)?;
        out
    }

    pub fn write(&mut self, data: &[u8]) -> Res<()> {
        self.stream
            .write_all(data)
            .and_then(|()| self.stream.flush())
            .map_err(|e| e.to_string())
    }
}

/// Предел заголовков ответа.
pub(crate) const MAX_HEAD: usize = 64 << 10;

/// Конец заголовков окончательного ответа или `None` — читать дальше. До `seen`
/// конца заголовков в `data` нет. Промежуточные ответы (1xx, RFC 9110, 15.2)
/// вырезаются: принятый за окончательный, 103 отдал бы вызывающему чужой код и
/// настоящий ответ вместо тела. Их размер вместе с заголовками ограничен
/// `MAX_HEAD`. Ответ 101 — окончательный, но только на просьбу о нём.
fn final_head(
    data: &mut Vec<u8>,
    seen: usize,
    interim: &mut usize,
    upgrade: bool,
) -> Res<Option<usize>> {
    let mut from = seen.saturating_sub(3);
    loop {
        let end = find(&data[from..], b"\r\n\r\n").map(|at| from + at + 4);
        if *interim + end.unwrap_or(data.len()) > MAX_HEAD {
            return Err("response headers too large".into());
        }
        let Some(end) = end else {
            return Ok(None);
        };
        match status_of(&data[..end]) {
            Some(101) if !upgrade => return Err("unexpected switch of protocols".into()),
            Some(100 | 102..=199) => {
                *interim += end;
                data.drain(..end);
                from = 0;
            }
            _ => return Ok(Some(end)),
        }
    }
}

fn status_of(head: &[u8]) -> Option<u16> {
    let line = head.split(|&b| b == b'\r').next()?;
    let line = std::str::from_utf8(line).ok()?;
    line.split_whitespace().nth(1)?.parse().ok()
}

/// Заголовки `head` (без пустой строки) объявляют ответ блоками.
fn is_chunked(head: &[u8]) -> bool {
    String::from_utf8_lossy(head)
        .split("\r\n")
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .any(|(n, v)| {
            n.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.trim().eq_ignore_ascii_case("chunked")
        })
}

/// Ответ без длины и без блоков: тело — всё до закрытия (RFC 9112, 6.3).
fn until_close(data: &[u8]) -> Option<Resp> {
    let end = find(data, b"\r\n\r\n")? + 4;
    let mut r = complete(&data[..end], true)?.ok()?;
    if r.header("content-length").is_some() || r.header("transfer-encoding").is_some() {
        return None;
    }
    if r.status != 204 && r.status != 304 {
        r.body = data[end..].to_vec();
    }
    Some(r)
}

/// Ответ целиком (`Some`) или нужно читать дальше (`None`).
fn complete(data: &[u8], head_only: bool) -> Option<Res<Resp>> {
    let end = find(data, b"\r\n\r\n")? + 4;
    let head = String::from_utf8_lossy(&data[..end]);
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok());
    let Some(status) = status else {
        return Some(Err("bad HTTP status line".into()));
    };
    // Имя — слово, в значении нет управляющих знаков: одиночный `\n` разорвал
    // бы заголовок у того, кому его перешлют.
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
        .filter(|(n, v)| {
            !n.is_empty()
                && n.bytes().all(|b| b.is_ascii_graphic())
                && !v.chars().any(|c| c.is_control() && c != '\t')
        })
        .collect();
    let mut r = Resp {
        status,
        headers,
        body: Vec::new(),
    };
    let rest = &data[end..];
    if head_only || status == 204 || status == 304 {
        return Some(Ok(r));
    }
    if r.header("transfer-encoding")
        .is_some_and(|t| t.eq_ignore_ascii_case("chunked"))
    {
        let mut i = 0;
        loop {
            let line_end = find(&rest[i..], b"\r\n")? + i;
            let size_text = String::from_utf8_lossy(&rest[i..line_end]);
            // Блок больше ответа целиком не бывает; без предела `i + size + 2`
            // переполнялось (аудит 2026-12-16, M10).
            let size =
                match usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16) {
                    Ok(size) if size <= 4 << 20 => size,
                    _ => return Some(Err("bad chunk size".into())),
                };
            i = line_end + 2;
            if size == 0 {
                return Some(Ok(r));
            }
            if rest.len() < i + size + 2 {
                return None;
            }
            r.body.extend_from_slice(&rest[i..i + size]);
            i += size;
            if &rest[i..i + 2] != b"\r\n" {
                return Some(Err("bad chunk end".into()));
            }
            i += 2;
        }
    }
    match r
        .header("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        Some(n) if rest.len() >= n => {
            r.body = rest[..n].to_vec();
            Some(Ok(r))
        }
        Some(_) => None,
        // Без длины — до закрытия: здесь не узнать.
        None => None,
    }
}

// ---------------------------------------------------------------- DNS

/// Серверы IPv4 из содержимого `/etc/resolv.conf`.
fn resolv_servers(conf: &str) -> Vec<Ipv4Addr> {
    conf.lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|a| a.trim().parse().ok())
        .collect()
}

/// Запрос A для имени.
fn dns_query(host: &str, id: [u8; 2]) -> Res<Vec<u8>> {
    let mut q = vec![id[0], id[1], 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("{host}: bad name"));
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    Ok(q)
}

/// Адрес живёт столько, сколько сказал сервер DNS, но в этих границах, с.
/// Верхняя — меньше минуты, на которую ядро пускает к адресу имени
/// (`kernel/src/net/names.rs`): его счёт начат раньше, с ответа DNS.
const NAME_LIFE: (u32, u32) = (1, 55);
/// Имён в памяти: свыше — просроченные забываются.
const NAMES_MAX: usize = 256;

/// Что известно об имени и до какого времени.
type Known = Option<(Res<Ipv4Addr>, Instant)>;

/// Адреса имён. Без них каждый запрос наружу — вопрос к DNS, а их ядро даёт
/// программе 600 в минуту: через шлюз идут запросы всех приложений.
#[derive(Default)]
struct Names(Mutex<HashMap<String, Arc<Mutex<Known>>>>);

static NAMES: LazyLock<Names> = LazyLock::new(Names::default);

impl Names {
    /// Адрес из памяти или от `ask` (адрес и TTL). Пока один спрашивает,
    /// остальные ждут его ответа, и отказа тоже: он годен секунду.
    fn get(&self, host: &str, ask: impl FnOnce() -> Res<(Ipv4Addr, u32)>) -> Res<Ipv4Addr> {
        let slot = {
            let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            if all.len() >= NAMES_MAX {
                let now = Instant::now();
                // Занятое имя сейчас спрашивают.
                all.retain(|_, slot| {
                    slot.try_lock()
                        .map_or(true, |k| k.as_ref().is_some_and(|(_, until)| *until > now))
                });
            }
            all.entry(host.to_ascii_lowercase()).or_default().clone()
        };
        let mut known = slot.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((answer, until)) = &*known
            && *until > Instant::now()
        {
            return answer.clone();
        }
        let asked = ask();
        let life = asked.as_ref().map_or(NAME_LIFE.0, |(_, ttl)| *ttl);
        let until =
            Instant::now() + Duration::from_secs(life.clamp(NAME_LIFE.0, NAME_LIFE.1).into());
        let answer = asked.map(|(ip, _)| ip);
        *known = Some((answer.clone(), until));
        answer
    }

    /// Есть ли в памяти годный ответ об имени.
    fn knows(&self, host: &str) -> bool {
        let all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        all.get(&host.to_ascii_lowercase()).is_some_and(|slot| {
            // Занятое имя сейчас спрашивает другой: вопрос общий.
            slot.try_lock()
                .map_or(true, |k| k.as_ref().is_some_and(|(_, until)| *until > Instant::now()))
        })
    }

    fn forget(&self, host: &str) {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        all.remove(&host.to_ascii_lowercase());
    }
}

/// Адрес IPv4 имени: из памяти или запросом A серверам из /etc/resolv.conf.
pub fn resolve(host: &str) -> Res<Ipv4Addr> {
    NAMES.get(host, || {
        let conf = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
        resolve_conf(&conf, 53, Duration::from_secs(3), host)
    })
}

/// Адрес и TTL, с.
fn resolve_conf(conf: &str, port: u16, wait: Duration, host: &str) -> Res<(Ipv4Addr, u32)> {
    let servers = resolv_servers(conf);
    if servers.is_empty() {
        return Err(format!("{host}: no nameserver in /etc/resolv.conf"));
    }
    let mut id = [0u8; 2];
    let _ = ring::rand::SecureRandom::fill(&SystemRandom::new(), &mut id);
    let q = dns_query(host, id)?;
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("DNS: {e}"))?;
    sock.set_read_timeout(Some(wait)).ok();
    for _ in 0..2 {
        for ns in &servers {
            if sock.send_to(&q, (*ns, port)).is_err() {
                continue;
            }
            let mut buf = [0u8; 1500];
            let deadline = Instant::now() + wait;
            while Instant::now() < deadline {
                let Ok((n, from)) = sock.recv_from(&mut buf) else {
                    break;
                };
                // Ответ — с адреса и порта сервера, на наш номер и наш
                // вопрос (аудит 2026-12-17, проход 3, M4).
                if from != std::net::SocketAddr::from((*ns, port)) || n < 12 || buf[..2] != id {
                    continue;
                }
                if !is_reply_to(&buf[..n], &q) {
                    continue;
                }
                match answer_a(&buf[..n]) {
                    Some(found) => return Ok(found),
                    None => return Err(format!("{host}: no A record")),
                }
            }
        }
    }
    Err(format!("{host}: DNS did not answer"))
}

fn skip_name(m: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let l = *m.get(i)? as usize;
        if l == 0 {
            return Some(i + 1);
        }
        if l & 0xc0 == 0xc0 {
            return Some(i + 2);
        }
        i += 1 + l;
    }
}

/// Ответ (бит QR) с тем же единственным вопросом, что в запросе `query`
/// (имя без учёта регистра, тип и класс).
fn is_reply_to(m: &[u8], query: &[u8]) -> bool {
    let question = &query[12..];
    m.len() >= 12 + question.len()
        && m[2] & 0x80 != 0
        && m[4..6] == [0, 1]
        && m[12..12 + question.len()].eq_ignore_ascii_case(question)
}

/// Первый адрес и наименьший TTL записей до него: имя-псевдоним живёт не
/// дольше любого звена цепочки.
fn answer_a(m: &[u8]) -> Option<(Ipv4Addr, u32)> {
    if m.len() < 12 || m[3] & 0x0f != 0 {
        return None;
    }
    let qd = u16::from_be_bytes([m[4], m[5]]);
    let an = u16::from_be_bytes([m[6], m[7]]);
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(m, i)? + 4;
    }
    let mut life = u32::MAX;
    for _ in 0..an {
        i = skip_name(m, i)?;
        let t = u16::from_be_bytes([*m.get(i)?, *m.get(i + 1)?]);
        let class = u16::from_be_bytes([*m.get(i + 2)?, *m.get(i + 3)?]);
        let len = u16::from_be_bytes([*m.get(i + 8)?, *m.get(i + 9)?]) as usize;
        life = life.min(u32::from_be_bytes(m.get(i + 4..i + 8)?.try_into().ok()?));
        i += 10;
        if t == 1 && class == 1 && len == 4 {
            let a = m.get(i..i + 4)?;
            return Some((Ipv4Addr::new(a[0], a[1], a[2], a[3]), life));
        }
        i += len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_provider_is_never_inside() {
        for inside in ["10.0.0.1", "127.0.0.1", "169.254.169.254", "100.100.100.200", "168.63.129.16", "0.0.0.0", "224.0.0.1"] {
            assert!(!is_public(inside.parse().unwrap()), "{inside}");
        }
        for outside in ["1.1.1.1", "168.63.129.17", "172.32.0.1"] {
            assert!(is_public(outside.parse().unwrap()), "{outside}");
        }
    }

    use rustls::pki_types::PrivateKeyDer;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::process::{Command, Stdio};
    use std::sync::OnceLock;

    const TEST_CERT: &str = include_str!("../../../manifest/tests/fixtures/tls-cert.pem");

    fn http() -> Http {
        Http::new("fixture", rustls::RootCertStore::empty()).unwrap()
    }

    /// Одноразовый HTTP-сервер: читает запрос и отдаёт заданные байты.
    fn once(response: Vec<u8>, ignore_write_errors: bool) -> (String, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let authority = listener.local_addr().unwrap().to_string();
        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
            }
            let mut stream = stream;
            if ignore_write_errors {
                for chunk in response.chunks(16 * 1024) {
                    if stream.write_all(chunk).is_err() {
                        break;
                    }
                }
            } else {
                stream.write_all(&response).unwrap();
            }
        });
        (authority, handle)
    }

    /// Сервер без TLS рукопожатия не пройдёт: запроса он не получил.
    /// Сервер: на каждое соединение — сколько ответов дать, прежде чем закрыть;
    /// возвращает запросы по соединениям.
    fn serving(
        answer: &'static str,
        connections: Vec<usize>,
    ) -> (String, std::thread::JoinHandle<Vec<Vec<String>>>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let thread = std::thread::spawn(move || {
            let mut all = Vec::new();
            for answers in connections {
                let (mut stream, _) = listener.accept().unwrap();
                let (mut seen, mut data) = (Vec::new(), Vec::new());
                // Запрос после последнего ответа читается, но остаётся без него.
                while seen.len() <= answers {
                    let mut chunk = [0; 1024];
                    let n = stream.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    data.extend_from_slice(&chunk[..n]);
                    if find(&data, b"\r\n\r\n").is_some() {
                        let text = String::from_utf8(std::mem::take(&mut data)).unwrap();
                        seen.push(text.lines().next().unwrap().to_string());
                        if seen.len() <= answers {
                            stream.write_all(answer.as_bytes()).unwrap();
                        }
                    }
                }
                all.push(seen);
            }
            all
        });
        (url, thread)
    }

    fn ask(http: &Http, method: &str, url: &str) -> Res<Vec<u8>> {
        http.request(method, url, &[], None).map(|r| r.body)
    }

    const LENGTH: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    const CHUNKS: &str = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n";

    #[test]
    fn a_connection_serves_the_next_request() {
        for answer in [LENGTH, CHUNKS] {
            let (url, server) = serving(answer, vec![3]);
            let http = http().reusing();
            for path in ["/a", "/b", "/c"] {
                assert_eq!(ask(&http, "POST", &format!("{url}{path}")).unwrap(), b"ok");
            }
            drop(http);
            let seen = server.join().unwrap();
            assert_eq!(seen, [["POST /a HTTP/1.1", "POST /b HTTP/1.1", "POST /c HTTP/1.1"]]);
        }
        // Обычный клиент и адрес, который выбрал не владелец, — без остатка.
        let (url, server) = serving(LENGTH, vec![1, 1]);
        let http = http();
        ask(&http, "GET", &url).unwrap();
        ask(&http, "GET", &url).unwrap();
        drop(http);
        assert_eq!(server.join().unwrap().len(), 2);
    }

    #[test]
    fn a_connection_is_not_kept_against_its_rules() {
        for answer in [
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok",
            "HTTP/1.1 200 OK\r\nConnection: x, Close\r\nContent-Length: 2\r\n\r\nok",
            "HTTP/1.1 200 OK\r\nKeep-Alive: timeout=1, max=9\r\nContent-Length: 2\r\n\r\nok",
            // Лишнее после тела стало бы ответом на чужой запрос.
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokHTTP/1.1 200 OK\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\nHTTP/1.1",
        ] {
            let (url, server) = serving(answer, vec![1, 1]);
            let http = http().reusing();
            assert_eq!(ask(&http, "POST", &url).unwrap(), b"ok", "{answer}");
            assert_eq!(ask(&http, "POST", &url).unwrap(), b"ok", "{answer}");
            drop(http);
            assert_eq!(server.join().unwrap().len(), 2, "{answer}");
        }
        // Недочитанный ответ.
        let (url, server) = serving(LENGTH, vec![1, 1]);
        let http = http().reusing();
        drop(http.begin("GET", &url, &[], None, Limits::default()).unwrap());
        ask(&http, "GET", &url).unwrap();
        drop(http);
        assert_eq!(server.join().unwrap().len(), 2);
    }

    #[test]
    fn a_connection_closed_by_the_server_costs_no_post() {
        // Закрыто до запроса: видно заранее, POST идёт в новое соединение.
        let (url, server) = serving(LENGTH, vec![0, 1]);
        let http = http().reusing();
        let stream = TcpStream::connect(url.strip_prefix("http://").unwrap()).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let old = Timed {
            tcp: stream,
            until: Instant::now(),
            silence: Duration::ZERO,
        };
        while old.tcp.peek(&mut [0]).unwrap() != 0 {}
        http.idle.as_ref().unwrap().put(url.clone(), IDLE_TIME, Box::new(old));
        assert_eq!(ask(&http, "POST", &url).unwrap(), b"ok");
        drop(http);
        assert_eq!(server.join().unwrap(), [vec![], vec!["POST / HTTP/1.1"]]);
        // Закрыто навстречу запросу: чтение повторяется, POST — нет.
        let (url, server) = serving(LENGTH, vec![1, 1]);
        let http = self::http().reusing();
        ask(&http, "GET", &url).unwrap();
        assert_eq!(ask(&http, "GET", &url).unwrap(), b"ok");
        drop(http);
        assert_eq!(server.join().unwrap(), [vec!["GET / HTTP/1.1"; 2], vec!["GET / HTTP/1.1"]]);
        let (url, server) = serving(LENGTH, vec![1]);
        let http = self::http().reusing();
        ask(&http, "POST", &url).unwrap();
        ask(&http, "POST", &url).unwrap_err();
        assert_eq!(server.join().unwrap(), [vec!["POST / HTTP/1.1"; 2]]);
    }

    #[test]
    fn idle_connections_are_few_and_short_lived() {
        let idle = Idle::default();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let stream = || {
            let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (until, silence) = (Instant::now(), Duration::ZERO);
            Box::new(Timed { tcp, until, silence })
        };
        for i in 0..MAX_IDLE + 3 {
            idle.put(format!("http://{i}"), IDLE_TIME, stream());
        }
        assert_eq!(idle.0.lock().unwrap().len(), MAX_IDLE);
        assert!(idle.take("http://0", Limits::default()).is_none());
        assert!(idle.take("http://5", Limits::default()).is_some());
        assert!(idle.take("http://5", Limits::default()).is_none());
        idle.put("http://x".into(), Duration::ZERO, stream());
        assert!(idle.take("http://x", Limits::default()).is_none());
    }

    #[test]
    fn a_failed_handshake_is_not_a_sent_request() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut hello = [0; 5];
            s.read_exact(&mut hello).unwrap();
            s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").unwrap();
        });
        let http = Http::new("test", rustls::RootCertStore::empty()).unwrap();
        let url = format!("https://127.0.0.1:{port}/");
        let e = http.request_within("GET", &url, &[], None, Limits::default());
        assert!(matches!(e, Err(Failed::Unsent(_))), "{:?}", e.err());
        server.join().unwrap();
    }

    #[test]
    fn only_addresses_of_the_internet_are_public() {
        for ip in [
            "0.0.0.0",
            "10.0.0.5",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.1.1",
            "192.0.0.8",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.255",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            assert!(public("name", ip.parse().unwrap()).is_err(), "{ip}");
        }
        for ip in [
            "1.1.1.1",
            "100.63.0.1",
            "100.128.0.1",
            "172.32.0.1",
            "192.0.1.1",
            "198.20.0.1",
        ] {
            assert!(public("name", ip.parse().unwrap()).is_ok(), "{ip}");
        }
        let limits = Limits {
            public_only: true,
            ..Limits::default()
        };
        let error = http()
            .request_within("GET", "https://127.0.0.1/", &[], None, limits)
            .map_err(String::from)
            .unwrap_err();
        assert!(error.contains("a name is expected"), "{error}");
    }

    #[test]
    fn rejects_request_injection_and_invalid_addresses() {
        let http = http();
        for url in ["ftp://example.test/", "example.test/"] {
            assert_eq!(
                http.request("GET", url, &[], None).unwrap_err(),
                "the address is not http:// or https://"
            );
        }
        let bad =
            |method: &str, url: &str, headers: &[(&str, &str)], body: Option<(&str, &[u8])>| {
                assert_eq!(
                    http.request(method, url, headers, body).unwrap_err(),
                    "bad request line or header",
                    "{method} {url}"
                );
            };
        let base = "http://127.0.0.1:1/";
        bad("", base, &[], None);
        bad("GET\r\nX: y", base, &[], None);
        bad("GET", "http://127.0.0.1:1/bad path", &[], None);
        bad("GET", "http://127.0.0.1:1/\r\nX: y", &[], None);
        bad("GET", "http://", &[], None);
        bad("GET", "http://bad host/", &[], None);
        bad("GET", base, &[("", "value")], None);
        bad("GET", base, &[("X:Bad", "value")], None);
        bad("GET", base, &[("X-Bad\r\nInjected", "value")], None);
        bad("GET", base, &[("X-Bad", "value\r\nInjected: yes")], None);
        bad("POST", base, &[], Some(("text/plain\r\nX: y", b"ok")));
        // Пробел в значении заголовка допустим и не считается инъекцией.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let authority = listener.local_addr().unwrap().to_string();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 1024];
            let n = stream.read(&mut request).unwrap();
            let request = String::from_utf8_lossy(&request[..n]).into_owned();
            assert!(request.contains("X-Bad: two words\r\n"));
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });
        let url = format!("http://{authority}/");
        assert_eq!(
            http.request("GET", &url, &[("X-Bad", "two words")], None)
                .unwrap()
                .status,
            204
        );
        server.join().unwrap();
    }

    #[test]
    fn parses_complete_status_chunks_and_rejects_bad_framing() {
        assert_eq!(
            complete(b"HTTP/1.1 nope OK\r\n\r\n", false)
                .unwrap()
                .unwrap_err(),
            "bad HTTP status line"
        );
        for size in ["zz", "400001", ""] {
            let wire = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{size}\r\n");
            assert_eq!(
                complete(wire.as_bytes(), false).unwrap().unwrap_err(),
                "bad chunk size",
                "size {size:?}"
            );
        }
        let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nokXX0\r\n\r\n";
        assert_eq!(complete(wire, false).unwrap().unwrap_err(), "bad chunk end");
        let no_length = b"HTTP/1.1 200 OK\r\n\r\nbody";
        assert!(complete(no_length, false).is_none());
        let short = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhe";
        assert!(complete(short, false).is_none());
        let exact = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        assert_eq!(complete(exact, false).unwrap().unwrap().body, b"ok");
    }

    #[test]
    fn reports_truncated_and_too_large_responses() {
        let (authority, server) = once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhe".to_vec(),
            false,
        );
        let error = http()
            .request("GET", &format!("http://{authority}/small"), &[], None)
            .unwrap_err();
        assert!(
            error.contains("incomplete response (40 bytes: HTTP/1.1 200 OK)"),
            "{error}"
        );
        server.join().unwrap();

        let mut big = b"HTTP/1.1 200 OK\r\nContent-Length: 9999999\r\n\r\n".to_vec();
        big.resize(big.len() + (4 << 20) + 32 * 1024, b'x');
        let (authority, server) = once(big, true);
        let error = http()
            .request("GET", &format!("http://{authority}/big"), &[], None)
            .unwrap_err();
        assert!(error.ends_with(": response too large"), "{error}");
        server.join().unwrap();
    }

    #[test]
    fn adds_roots_and_connects_with_explicit_ports() {
        let mut roots = rustls::RootCertStore::empty();
        add_roots(&mut roots, TEST_CERT.as_bytes()).unwrap();
        let error = add_roots(
            &mut roots,
            b"-----BEGIN CERTIFICATE-----\n@@@\n-----END CERTIFICATE-----\n",
        )
        .unwrap_err();
        assert!(error.contains("root certificate"), "{error}");

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept = std::thread::spawn(move || listener.accept().unwrap().0);
        let authority = format!("127.0.0.1:{port}");
        let (host, mut stream) = connect(&authority, 80).unwrap();
        assert_eq!(host, "127.0.0.1");
        stream.write_all(b"ping").unwrap();
        let mut peer = accept.join().unwrap();
        let mut got = [0; 4];
        peer.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ping");

        let error = connect("127.0.0.1:not-a-port", 80).unwrap_err();
        assert_eq!(error, "127.0.0.1:not-a-port: bad port");
        let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let error = connect(&format!("127.0.0.1:{port}"), 80).unwrap_err();
        assert!(error.starts_with(&format!("127.0.0.1:{port}: ")), "{error}");

        // Без порта в адресе используется переданный по умолчанию.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept = std::thread::spawn(move || listener.accept().unwrap().0);
        let (host, mut stream) = connect("127.0.0.1", port).unwrap();
        assert_eq!(host, "127.0.0.1");
        stream.write_all(b"dflt").unwrap();
        let mut peer = accept.join().unwrap();
        let mut got = [0; 4];
        peer.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"dflt");

        // Имя хоста уходит резолверу; адрес — из его ответа.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept = std::thread::spawn(move || listener.accept().unwrap().0);
        let (host, _stream) = connect_with("service.example.test", port, |name| {
            assert_eq!(name, "service.example.test");
            Ok(Ipv4Addr::LOCALHOST)
        })
        .unwrap();
        assert_eq!(host, "service.example.test");
        accept.join().unwrap();
    }

    #[test]
    fn detects_chunked_responses_from_headers_only() {
        assert!(is_chunked(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding:  Chunked"
        ));
        assert!(!is_chunked(b"HTTP/1.1 200 OK\r\nContent-Length: 2"));
        assert!(!is_chunked(b"Transfer-Encoding: chunked\r\nX: 1"));
    }

    #[test]
    fn parses_dns_answers_with_compressed_names() {
        assert_eq!(skip_name(b"\xc0\x0c", 0), Some(2));
        assert_eq!(skip_name(b"\x03www\x00rest", 0), Some(5));
        assert_eq!(skip_name(b"\x03www", 0), None);
        assert_eq!(skip_name(b"", 0), None);

        let mut message = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
        message.extend_from_slice(b"\x03www\x07example\x03com\x00");
        message.extend_from_slice(&[0, 1, 0, 1]);
        // CNAME на тот же вопрос, затем A с указателем на имя.
        message.extend_from_slice(&[0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 30, 0, 2, 0xc0, 0x0c]);
        message.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
        assert_eq!(answer_a(&message), Some((Ipv4Addr::new(192, 0, 2, 7), 30)));

        let mut bad_rcode = message.clone();
        bad_rcode[3] = 0x83;
        assert_eq!(answer_a(&bad_rcode), None);
        assert_eq!(answer_a(&message[..message.len() - 1]), None);
        let mut no_a = message.clone();
        let type_byte = no_a.len() - 13;
        no_a[type_byte] = 28;
        assert_eq!(answer_a(&no_a), None);
        let mut chaos = message.clone();
        chaos[type_byte + 2] = 3;
        assert_eq!(answer_a(&chaos), None);

        let query = dns_query("WWW.example.com", [0x12, 0x34]).unwrap();
        assert!(is_reply_to(&message, &query));
        let mut not_reply = message.clone();
        not_reply[2] &= 0x7f;
        assert!(!is_reply_to(&not_reply, &query));
        let other = dns_query("www.example.org", [0x12, 0x34]).unwrap();
        assert!(!is_reply_to(&message, &other));
        assert!(!is_reply_to(&message[..20], &query));
    }

    fn self_signed_127() -> &'static (Vec<u8>, Vec<u8>) {
        static PAIR: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
        PAIR.get_or_init(|| {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir =
                std::env::temp_dir().join(format!("wsos-https-{}-{nonce}", std::process::id()));
            std::fs::create_dir(&dir).unwrap();
            let cert = dir.join("cert.pem");
            let key = dir.join("key.pem");
            let status = Command::new("openssl")
                .args([
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:P-256",
                    "-nodes",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=127.0.0.1",
                    "-addext",
                    "subjectAltName=IP:127.0.0.1",
                    "-addext",
                    "basicConstraints=critical,CA:FALSE",
                ])
                .arg("-out")
                .arg(&cert)
                .arg("-keyout")
                .arg(&key)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap();
            assert!(status.success(), "openssl failed");
            let cert_pem = std::fs::read(&cert).unwrap();
            let key_pem = std::fs::read(&key).unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            (cert_pem, key_pem)
        })
    }

    #[test]
    fn a_client_certificate_is_shown() {
        let (cert, key) = self_signed_127();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        add_roots(&mut roots, cert).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots.clone()),
            provider.clone(),
        )
        .build()
        .unwrap();
        let certs = CertificateDer::pem_slice_iter(cert)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, PrivateKeyDer::from_pem_slice(key).unwrap())
            .unwrap();
        let config = Arc::new(config);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let url = format!(
            "https://127.0.0.1:{}/",
            listener.local_addr().unwrap().port()
        );
        let server = std::thread::spawn(move || {
            for shown in [false, true] {
                let (tcp, _) = listener.accept().unwrap();
                let tls = rustls::ServerConnection::new(config.clone()).unwrap();
                let mut stream = rustls::StreamOwned::new(tls, tcp);
                let mut chunk = [0u8; 1024];
                assert_eq!(stream.read(&mut chunk).is_ok(), shown);
                if shown {
                    stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .unwrap();
                }
            }
        });
        let http = Http::new("fixture", roots).unwrap();
        assert!(http.request("GET", &url, &[], None).is_err());
        let own = http.with_identity(&[&cert[..], &key[..]].concat()).unwrap();
        assert_eq!(own.request("GET", &url, &[], None).unwrap().body, b"ok");
        server.join().unwrap();
        for bad in [&b""[..], cert, key] {
            assert!(http.with_identity(bad).is_err());
        }
    }

    #[test]
    fn requests_https_with_a_pinned_root() {
        let (cert_pem, key_pem) = self_signed_127();
        let cert_pem = cert_pem.clone();
        let key_pem = key_pem.clone();

        let certs = CertificateDer::pem_slice_iter(&cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(&key_pem).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let tls = rustls::ServerConnection::new(Arc::new(config)).unwrap();
            let mut stream = rustls::StreamOwned::new(tls, tcp);
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            while find(&request, b"\r\n\r\n").is_none() {
                let n = stream.read(&mut chunk).unwrap();
                assert!(n > 0);
                request.extend_from_slice(&chunk[..n]);
            }
            let request = String::from_utf8_lossy(&request);
            assert!(request.starts_with("GET /secure HTTP/1.1\r\n"));
            assert!(request.contains(&format!("Host: 127.0.0.1:{port}\r\n")));
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 6\r\n\r\nsecure",
                )
                .unwrap();
            stream.flush().unwrap();
        });
        let mut roots = rustls::RootCertStore::empty();
        add_roots(&mut roots, &cert_pem).unwrap();
        let http = Http::new("fixture", roots).unwrap();
        let response = http
            .request(
                "GET",
                &format!("https://127.0.0.1:{port}/secure"),
                &[],
                None,
            )
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"secure");
        server.join().unwrap();

        // Тот же сервер не должен приниматься без доверенного корня.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let tls = rustls::ServerConnection::new(Arc::new(
                rustls::ServerConfig::builder_with_provider(Arc::new(
                    rustls::crypto::ring::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    CertificateDer::pem_slice_iter(&cert_pem)
                        .collect::<Result<Vec<_>, _>>()
                        .unwrap(),
                    PrivateKeyDer::from_pem_slice(&key_pem).unwrap(),
                )
                .unwrap(),
            ))
            .unwrap();
            let mut stream = rustls::StreamOwned::new(tls, tcp);
            let _ = stream.read(&mut [0; 1]);
        });
        let error = Http::new("fixture", rustls::RootCertStore::empty())
            .unwrap()
            .request(
                "GET",
                &format!("https://127.0.0.1:{port}/secure"),
                &[],
                None,
            )
            .unwrap_err();
        assert!(
            error.starts_with("127.0.0.1: ")
                && (error.contains("certificate") || error.contains("UnknownIssuer")),
            "{error}"
        );
        server.join().unwrap();
    }

    /// Сервер отказал до конца тела и закрыл соединение: виден его ответ, а не
    /// ошибка отправки. Без ответа — ошибка отправки.
    #[test]
    fn an_early_refusal_is_the_answer() {
        const REFUSAL: &[u8] =
            b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbig";
        let (cert_pem, key_pem) = self_signed_127();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let certs = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let config = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, PrivateKeyDer::from_pem_slice(key_pem).unwrap())
                .unwrap(),
        );
        let body = vec![b'x'; 16 << 20];
        for (tls, answer, by_parts) in [
            (false, REFUSAL, false),
            (false, REFUSAL, true),
            (true, REFUSAL, false),
            (true, REFUSAL, true),
            (false, &b""[..], false),
            (true, &b""[..], false),
        ] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            let config = config.clone();
            let server = std::thread::spawn(move || {
                fn refuse(stream: &mut (impl Read + Write), answer: &[u8]) {
                    let mut got = Vec::new();
                    let mut chunk = [0; 1024];
                    while find(&got, b"\r\n\r\n").is_none() {
                        let n = stream.read(&mut chunk).unwrap();
                        got.extend_from_slice(&chunk[..n]);
                    }
                    stream.write_all(answer).unwrap();
                    stream.flush().unwrap();
                    // Клиент упирается в полные буферы и ждёт места.
                    std::thread::sleep(Duration::from_millis(200));
                }
                let (mut tcp, _) = listener.accept().unwrap();
                if tls {
                    let conn = rustls::ServerConnection::new(config).unwrap();
                    refuse(&mut rustls::StreamOwned::new(conn, tcp), answer);
                } else {
                    refuse(&mut tcp, answer);
                }
            });
            let mut roots = rustls::RootCertStore::empty();
            add_roots(&mut roots, cert_pem).unwrap();
            let http = Http::new("fixture", roots).unwrap();
            let url = format!("{}://127.0.0.1:{port}/", if tls { "https" } else { "http" });
            let body = Some(("text/plain", &body[..]));
            let case = format!("tls {tls}, by parts {by_parts}");
            let got = if by_parts {
                http.begin("POST", &url, &[], body, Limits::default())
                    .map_err(String::from)
                    .map(|mut reply| {
                        let mut all = Vec::new();
                        while let Some(part) = reply.next().unwrap() {
                            all.extend_from_slice(&part);
                        }
                        (reply.head.status, all)
                    })
            } else {
                http.request("POST", &url, &[], body)
                    .map(|r| (r.status, r.body))
            };
            if answer.is_empty() {
                let error = got.unwrap_err();
                assert!(error.contains("os error"), "{case}: {error}");
            } else {
                assert_eq!(got.expect(&case), (413, b"big".to_vec()), "{case}");
            }
            server.join().unwrap();
        }
    }

    #[test]
    fn a_post_without_a_body_says_so() {
        for (method, wants) in [
            ("POST", true),
            ("PUT", true),
            ("PATCH", true),
            ("GET", false),
            ("DELETE", false),
        ] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let url = format!("http://{}/", listener.local_addr().unwrap());
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(20)))
                    .unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    head.push(byte[0]);
                }
                stream
                    .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                    .unwrap();
                String::from_utf8(head).unwrap()
            });
            let http = Http::new("fixture", rustls::RootCertStore::empty()).unwrap();
            assert_eq!(http.request(method, &url, &[], None).unwrap().status, 204);
            let head = server.join().unwrap();
            assert_eq!(
                head.contains("\r\nContent-Length: 0\r\n"),
                wants,
                "{method}: {head}"
            );
        }
    }

    #[test]
    fn reads_a_complete_response_without_waiting_for_peer_close() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let authority = listener.local_addr().unwrap();
        let url = format!("http://{authority}/items");
        let request = format!(
            "POST /items HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nUser-Agent: fixture\r\nAccept: */*\r\nX-Fixture: local\r\nContent-Type: text/plain\r\nContent-Length: 3\r\n\r\nnew"
        );
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(20)))
                    .unwrap();
                let mut received = vec![0; request.len()];
                stream.read_exact(&mut received).unwrap();
                assert_eq!(received, request.as_bytes());
                stream
                    .write_all(
                        b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\nX-Result: saved\r\n\r\nok",
                    )
                    .unwrap();
                assert_eq!(stream.read(&mut [0]).unwrap(), 0, "client must close first");
            });
            let http = Http::new("fixture", rustls::RootCertStore::empty()).unwrap();
            let response = http
                .request(
                    "POST",
                    &url,
                    &[("X-Fixture", "local")],
                    Some(("text/plain", b"new")),
                )
                .unwrap();
            assert_eq!(response.status, 201);
            assert_eq!(response.header("x-result"), Some("saved"));
            assert_eq!(response.body, b"ok");
        });
    }

    #[test]
    fn interim_responses_are_not_the_answer() {
        const HINTS: &str = "HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n";
        const GO_ON: &str = "HTTP/1.1 100 Continue\r\n\r\n";
        let finals = [
            "HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok",
            "HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
            "HTTP/1.1 201 Created\r\n\r\nok",
        ];
        let read = |wire: &str| {
            let (at, server) = once(wire.into(), false);
            let whole = http().request("GET", &format!("http://{at}/"), &[], None);
            server.join().unwrap();
            let (at, server) = once(wire.into(), false);
            let limits = Limits::default();
            let parts = http().begin("GET", &format!("http://{at}/"), &[], None, limits);
            let parts = parts.map_err(String::from).and_then(|mut reply| {
                let mut body = Vec::new();
                while let Some(part) = reply.next()? {
                    body.extend_from_slice(&part);
                }
                Ok((reply.head.status, body))
            });
            server.join().unwrap();
            (whole.map(|r| (r.status, r.body)), parts)
        };
        for answer in finals {
            let good = Ok((201, b"ok".to_vec()));
            let (whole, parts) = read(&format!("{GO_ON}{HINTS}{answer}"));
            assert_eq!((&whole, &parts), (&good, &good), "{answer}");
        }
        // Без окончательного ответа, с непрошеным 101 и без конца — отказ.
        for (wire, why) in [
            (HINTS.to_string(), "incomplete"),
            (
                "HTTP/1.1 101 Switching Protocols\r\n\r\n".into(),
                "protocols",
            ),
            (
                HINTS.repeat(MAX_HEAD / HINTS.len() + 1) + finals[0],
                "too large",
            ),
        ] {
            let (whole, parts) = read(&wire);
            assert!(whole.unwrap_err().contains(why), "{why}");
            assert!(parts.unwrap_err().contains(why), "{why}");
        }
    }

    /// Конец заголовков находится, где бы ни порвался поток.
    #[test]
    fn interim_responses_may_come_byte_by_byte() {
        let wire = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\n";
        let (mut data, mut interim) = (Vec::new(), 0);
        for (i, &b) in wire.iter().enumerate() {
            let seen = data.len();
            data.push(b);
            let end = final_head(&mut data, seen, &mut interim, false).unwrap();
            assert_eq!(end.is_some(), i + 1 == wire.len());
        }
        assert_eq!(data, b"HTTP/1.1 200 OK\r\n\r\n");
    }

    #[test]
    fn head_and_bodyless_statuses_complete_at_the_headers() {
        let only_headers = b"HTTP/1.1 200 OK\r\nContent-Length: 123\r\n\r\n";
        assert!(complete(only_headers, false).is_none());
        assert!(
            complete(only_headers, true)
                .unwrap()
                .unwrap()
                .body
                .is_empty()
        );
        for status in [204, 304] {
            let response = format!("HTTP/1.1 {status} OK\r\n\r\n");
            let response = complete(response.as_bytes(), false).unwrap().unwrap();
            assert_eq!(response.status, status);
            assert!(response.body.is_empty());
        }
    }

    #[test]
    fn waits_for_the_last_chunk_of_a_normal_response() {
        let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhe\r\n3;fixture=1\r\nllo\r\n0\r\n\r\n";
        assert!(complete(&wire[..wire.len() - 5], false).is_none());
        assert_eq!(complete(wire, false).unwrap().unwrap().body, b"hello");
        let partial = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhe";
        assert!(complete(partial, false).is_none());
    }

    fn dns_reply(query: &[u8], ip: Ipv4Addr, rcode: u8, answer: bool) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&query[..2]);
        m.extend_from_slice(&[0x81, 0x80 | rcode]);
        m.extend_from_slice(&[0, 1]);
        m.extend_from_slice(&[0, u8::from(answer)]);
        m.extend_from_slice(&[0, 0, 0, 0]);
        m.extend_from_slice(&query[12..]);
        if answer {
            m.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            m.extend_from_slice(&ip.octets());
        }
        m
    }

    #[test]
    fn resolves_a_records_over_udp_and_retries() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = server.local_addr().unwrap().port();
        let ip = Ipv4Addr::new(192, 0, 2, 77);
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let mut queries = 0;
            loop {
                let (n, from) = server.recv_from(&mut buf).unwrap();
                queries += 1;
                let query = &buf[..n];
                assert_eq!(&query[2..12], b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00");
                assert_eq!(
                    &query[12..],
                    b"\x01a\x07example\x04test\x00\x00\x01\x00\x01"
                );
                if queries == 1 {
                    // Первый запрос потерян: клиент должен повторить.
                    continue;
                }
                server.send_to(b"\0", from).unwrap();
                let mut wrong_id = dns_reply(query, ip, 0, true);
                wrong_id[0] ^= 1;
                server.send_to(&wrong_id, from).unwrap();
                server
                    .send_to(&dns_reply(query, ip, 0, true), from)
                    .unwrap();
                break;
            }
        });
        let conf = "search example.test\nnameserver bogus\nnameserver 127.0.0.1\n";
        assert_eq!(
            resolve_conf(conf, port, Duration::from_millis(40), "a.example.test.").unwrap(),
            (ip, 60)
        );
        handle.join().unwrap();
    }

    #[test]
    fn a_name_is_asked_once_while_its_answer_lives() {
        let names = Names::default();
        let asked = std::sync::atomic::AtomicU32::new(0);
        let count = || asked.load(std::sync::atomic::Ordering::Relaxed);
        let ip = Ipv4Addr::new(192, 0, 2, 7);
        let ask = |answer: Res<(Ipv4Addr, u32)>| {
            asked.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            std::thread::sleep(Duration::from_millis(50));
            answer
        };
        // Запросы сразу ждут одного ответа.
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| assert_eq!(names.get("A.test", || ask(Ok((ip, 600)))), Ok(ip)));
            }
        });
        assert_eq!(count(), 1);
        assert_eq!(names.get("a.TEST", || ask(Err("asked".into()))), Ok(ip));
        // Срок — не больше того, на который пускает ядро.
        let until = names.0.lock().unwrap()["a.test"]
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .1;
        assert!(until <= Instant::now() + Duration::from_secs(60));
        names.forget("A.test");
        assert_eq!(
            names.get("a.test", || ask(Err("no".into()))),
            Err("no".into())
        );
        assert_eq!(names.get("a.test", || ask(Ok((ip, 0)))), Err("no".into()));
        assert_eq!(count(), 2);
        std::thread::sleep(Duration::from_millis(1100));
        assert_eq!(names.get("a.test", || ask(Ok((ip, 0)))), Ok(ip));
        std::thread::sleep(Duration::from_millis(1100));
        assert_eq!(names.get("a.test", || ask(Ok((ip, 1)))), Ok(ip));
        assert_eq!(count(), 4);
        // Просроченные имена места не держат.
        for i in 0..2 * NAMES_MAX {
            let _ = names.get(&format!("n{i}.test"), || Err(String::new()));
        }
        std::thread::sleep(Duration::from_millis(1100));
        let _ = names.get("last.test", || Ok((ip, 60)));
        assert_eq!(names.0.lock().unwrap().len(), 1);
    }

    #[test]
    fn resolve_rejects_wrong_source_names_and_reports_no_record() {
        let server = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0)).unwrap();
        let port = server.local_addr().unwrap().port();
        let spoof = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, from) = server.recv_from(&mut buf).unwrap();
            let query = &buf[..n];
            // Ответ с правильным ID, но с чужого адреса, игнорируется.
            spoof
                .send_to(
                    &dns_reply(query, Ipv4Addr::new(192, 0, 2, 9), 0, true),
                    from,
                )
                .unwrap();
            let err = dns_reply(query, Ipv4Addr::UNSPECIFIED, 3, false);
            server.send_to(&err, from).unwrap();
        });
        let conf = "nameserver 127.0.0.2\n";
        let err =
            resolve_conf(conf, port, Duration::from_millis(200), "nx.example.test").unwrap_err();
        assert_eq!(err, "nx.example.test: no A record");
        handle.join().unwrap();

        assert_eq!(
            resolve_conf("", 53, Duration::from_millis(10), "x.test").unwrap_err(),
            "x.test: no nameserver in /etc/resolv.conf"
        );
        assert_eq!(
            resolve_conf("nameserver bad\n", 53, Duration::from_millis(10), "x.test").unwrap_err(),
            "x.test: no nameserver in /etc/resolv.conf"
        );
        assert_eq!(
            resolve_conf(
                "nameserver 127.0.0.1\n",
                53,
                Duration::from_millis(10),
                "a..b"
            )
            .unwrap_err(),
            "a..b: bad name"
        );
        let long = format!("{}.test", "a".repeat(64));
        assert!(
            resolve_conf(
                "nameserver 127.0.0.1\n",
                53,
                Duration::from_millis(10),
                &long
            )
            .unwrap_err()
            .ends_with(": bad name")
        );

        let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = silent.local_addr().unwrap().port();
        let started = Instant::now();
        assert_eq!(
            resolve_conf(
                "nameserver 127.0.0.1\n",
                port,
                Duration::from_millis(20),
                "slow.example.test"
            )
            .unwrap_err(),
            "slow.example.test: DNS did not answer"
        );
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn reports_tls_close_without_notify_as_truncated() {
        let (cert_pem, key_pem) = self_signed_127();
        let certs = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(key_pem).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let tls = rustls::ServerConnection::new(Arc::new(config)).unwrap();
            let mut stream = rustls::StreamOwned::new(tls, tcp);
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            while find(&request, b"\r\n\r\n").is_none() {
                let n = stream.read(&mut chunk).unwrap();
                assert!(n > 0);
                request.extend_from_slice(&chunk[..n]);
            }
            // Разрыв TCP без TLS close_notify.
            stream.sock.shutdown(std::net::Shutdown::Both).unwrap();
        });
        let mut roots = rustls::RootCertStore::empty();
        add_roots(&mut roots, cert_pem).unwrap();
        let error = Http::new("fixture", roots)
            .unwrap()
            .request(
                "GET",
                &format!("https://127.0.0.1:{port}/abrupt"),
                &[],
                None,
            )
            .unwrap_err();
        assert!(error.contains("incomplete response"), "{error}");
        server.join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn reports_connection_reset_while_reading_response() {
        use std::os::fd::AsRawFd;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            while find(&request, b"\r\n\r\n").is_none() {
                let n = stream.read(&mut chunk).unwrap();
                assert!(n > 0);
                request.extend_from_slice(&chunk[..n]);
            }
            let linger = libc::linger {
                l_onoff: 1,
                l_linger: 0,
            };
            // SAFETY: stream открыт, структура linger корректна.
            unsafe {
                libc::setsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_LINGER,
                    &linger as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::linger>() as libc::socklen_t,
                );
            }
            drop(stream);
        });
        let error = Http::new("fixture", rustls::RootCertStore::empty())
            .unwrap()
            .request("GET", &format!("http://127.0.0.1:{port}/reset"), &[], None)
            .unwrap_err();
        assert!(error.starts_with("127.0.0.1: "), "{error}");
        server.join().unwrap();
    }
}
