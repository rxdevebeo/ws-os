//! Клиент ACME WS-OS (этап 14): выпускает сертификаты
//! серверам манифеста с `ssl_certificate = "acme"` проверкой HTTP-01
//! (RFC 8555).
//!
//! Ядро даёт задание в `/run/wsos/acme` (каталог, серверы, `due` — нужен
//! выпуск) и принимает туда же готовый пакет (`server ИМЯ`, цепочка, ключ);
//! дальше — как `tls set`: проверка имён, перезагрузка терминатора, откат.
//! Ответы на проверку HTTP-01 программа отдаёт на своём порту (`PORT`):
//! входная точка шлёт ей `/.well-known/acme-challenge/` серверов с ACME.
//!
//! Ключ учётной записи — `/data/acme/account.pk8` (том данных). Задание
//! перечитывается раз в час и по SIGHUP (`tls renew СЕРВЕР`); после неудачи
//! сервер ждёт 15 минут, затем вдвое дольше, до суток.
//!
//! Окружение: `PORT` (от ядра), `ACME_EMAIL` — контакт учётной записи,
//! `ACME_CA_FILE` — PEM дополнительного корня (свой УЦ, тестовый сервер).
//! Корни Let's Encrypt (ISRG X1, X2) встроены.

#[path = "../https.rs"]
#[allow(dead_code)] // ответ по частям читает только wsos-out
mod https;

use https::{Http, Res, Resp, find};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair,
};
use std::collections::{HashMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const STATUS: &str = "/run/wsos/acme";
const ACCOUNT_DIR: &str = "/data/acme";
const ACCOUNT: &str = "/data/acme/account.pk8";
const CHALLENGE: &str = "/.well-known/acme-challenge/";
const ROOTS: [&str; 2] = [
    include_str!("../../roots/isrg-root-x1.pem"),
    include_str!("../../roots/isrg-root-x2.pem"),
];
/// Пауза после первой неудачи; дальше вдвое, до [`BACKOFF_MAX`].
const BACKOFF_FIRST: Duration = Duration::from_secs(15 * 60);
/// Пауза после сбоя связи (нет ответа сервера ACME: DNS, соединение,
/// тайм-аут); дальше вдвое, до [`BACKOFF_FIRST`]. Такой сбой не доходит до
/// проверок УЦ и его лимитов на неудачи, а ждать четверть часа из-за одного
/// потерянного ответа — долго (EC2 2026-12-11: ClientHello без ответа 30 с).
const BACKOFF_NET_FIRST: Duration = Duration::from_secs(60);
const BACKOFF_MAX: Duration = Duration::from_secs(24 * 3600);
/// Заказов за [`ORDERS_WINDOW`] не больше: Let's Encrypt принимает от учётной
/// записи 300 за 3 часа, и сотни серверов с неудачами исчерпали бы их, а с
/// ними и выпуск исправных. Запас — владельцу и перезапуску.
const ORDERS_MOST: usize = 250;
const ORDERS_WINDOW: Duration = Duration::from_secs(3 * 3600);
const IDLE: Duration = Duration::from_secs(3600);
#[cfg(not(test))]
const POLL_WAIT: Duration = Duration::from_millis(500);
#[cfg(test)]
const POLL_WAIT: Duration = Duration::from_millis(10);
/// Пауза перед повторным опросом статуса проверки/заказа.
#[cfg(not(test))]
const CHECK_WAIT: Duration = Duration::from_secs(2);
#[cfg(test)]
const CHECK_WAIT: Duration = Duration::from_millis(10);

static WAKE: AtomicBool = AtomicBool::new(false);
thread_local! {
    /// Последняя попытка выпуска на этом потоке кончилась сбоем связи ([`Http::request`]).
    static NET_FAILED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn set_net_failed(failed: bool) {
    NET_FAILED.with(|f| f.set(failed));
}

fn net_failed() -> bool {
    NET_FAILED.with(std::cell::Cell::get)
}

extern "C" fn on_hup(_: libc::c_int) {
    WAKE.store(true, Ordering::Relaxed);
}

macro_rules! say {
    ($($a:tt)*) => {{
        println!("wsos-acme: {}", format!($($a)*));
        let _ = std::io::stdout().flush();
    }};
}

/// Токен → ответ (key authorization) для проверки HTTP-01.
type Tokens = Arc<Mutex<HashMap<String, String>>>;

fn listen_port(get: &impl Fn(&str) -> Option<String>) -> u16 {
    get("PORT").and_then(|p| p.parse().ok()).unwrap_or(3900)
}

fn main() {
    let port = listen_port(&|key| std::env::var(key).ok());
    let tokens: Tokens = Arc::new(Mutex::new(HashMap::new()));
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            say!("cannot listen on 127.0.0.1:{port}: {e}");
            std::process::exit(1);
        }
    };
    {
        let tokens = tokens.clone();
        std::thread::spawn(move || serve_challenges(listener, tokens));
    }
    // SA_RESTART не ставится: сон прерывается, задание читается сразу.
    unsafe {
        libc::signal(libc::SIGHUP, on_hup as *const () as libc::sighandler_t);
    }
    let http = match client() {
        Ok(h) => h,
        Err(e) => {
            say!("{e}");
            std::process::exit(1);
        }
    };
    say!("HTTP-01 on 127.0.0.1:{port}");
    let mut daemon = Daemon::new(http, tokens);
    loop {
        if WAKE.swap(false, Ordering::Relaxed) {
            daemon.wake = true;
        }
        daemon.tick();
        // Спит до часа, но не дольше ближайшей паузы после неудачи: иначе
        // повтор «через минуту» ждал бы этого часа.
        let now = Instant::now();
        let until = daemon.wait_until(now);
        while Instant::now() < until && !WAKE.load(Ordering::Relaxed) {
            std::thread::sleep(POLL_WAIT);
        }
    }
}

/// Демон выпуска: задание ядра, задание в ACME и паузы после неудач.
struct Daemon {
    http: Http,
    tokens: Tokens,
    status: String,
    account_dir: String,
    account_path: String,
    rng: SystemRandom,
    account: Option<Account>,
    /// Сервер → (неудач подряд, не раньше).
    backoff: HashMap<String, (u32, Instant)>,
    /// Время последних заказов, не старше [`ORDERS_WINDOW`].
    orders: VecDeque<Instant>,
    /// SIGHUP: сбросить паузы на следующем проходе.
    wake: bool,
}

impl Daemon {
    fn new(http: Http, tokens: Tokens) -> Self {
        Self::with_paths(http, tokens, STATUS, ACCOUNT_DIR, ACCOUNT)
    }

    fn with_paths(
        http: Http,
        tokens: Tokens,
        status: &str,
        account_dir: &str,
        account_path: &str,
    ) -> Self {
        Self {
            http,
            tokens,
            status: status.to_string(),
            account_dir: account_dir.to_string(),
            account_path: account_path.to_string(),
            rng: SystemRandom::new(),
            account: None,
            backoff: HashMap::new(),
            orders: VecDeque::new(),
            wake: false,
        }
    }

    fn issue(&mut self, directory: &str, names: &[String]) -> Res<(String, String)> {
        if self.account.is_none() {
            self.account = Some(Account::load_at(
                &self.account_dir,
                &self.account_path,
                &self.rng,
            )?);
        }
        let acct = self.account.as_mut().unwrap();
        let issued = Acme::new(&self.http, directory, acct, &self.rng)?.issue(names, &self.tokens);
        if self.account.as_ref().is_some_and(|a| a.deactivated) {
            self.retire_account();
        }
        issued
    }

    /// Отключённая запись не оживает (RFC 8555, 7.3.6), и с её ключом новой не
    /// завести: прежний ключ откладывается, следующая попытка создаст другой.
    fn retire_account(&mut self) {
        let old = format!("{}.deactivated", self.account_path);
        match std::fs::rename(&self.account_path, &old) {
            Err(e) if e.kind() != ErrorKind::NotFound => {
                say!("the account is deactivated, but its key stays: {}: {e}", self.account_path);
            }
            _ => say!("the account is deactivated: the next try makes a new one, the old key is in {old}"),
        }
        self.account = None;
    }

    fn tick(&mut self) {
        if std::mem::take(&mut self.wake) {
            self.backoff.clear();
        }
        match std::fs::read_to_string(&self.status) {
            Err(e) => say!("{}: {e}", self.status),
            Ok(text) => {
                let mut job = Job::parse(&text);
                // Неудачные — последними: при нехватке заказов ждут они.
                job.due.sort_by_key(|(s, _)| self.backoff.get(s).map_or(0, |b| b.0));
                for (server, names) in job.due {
                    if self
                        .backoff
                        .get(&server)
                        .is_some_and(|(_, t)| Instant::now() < *t)
                    {
                        continue;
                    }
                    if self.next_order(Instant::now()).is_some() {
                        say!("{server}: waiting: {ORDERS_MOST} orders in 3 hours");
                        break;
                    }
                    say!("{server}: issuing for {}", names.join(" "));
                    set_net_failed(false);
                    let r = self.issue(&job.directory, &names);
                    // Без связи заказа не было.
                    if !net_failed() {
                        self.orders.push_back(Instant::now());
                    }
                    match r {
                        Ok((chain, key)) => {
                            let bundle = format!("server {server}\n{chain}{key}");
                            match std::fs::write(&self.status, bundle) {
                                Ok(()) => say!("{server}: certificate handed to the kernel"),
                                Err(e) => {
                                    say!("{server}: the kernel did not take the certificate: {e}")
                                }
                            }
                            // Ядро ставит пакет секунды; задание перечитается позже.
                            self.backoff
                                .insert(server, (0, Instant::now() + Duration::from_secs(600)));
                        }
                        Err(e) => {
                            let n = self.backoff.get(&server).map_or(0, |b| b.0) + 1;
                            let wait = retry_delay(n, net_failed());
                            say!(
                                "{server}: failed: {e}; next try in {} min",
                                wait.as_secs() / 60
                            );
                            self.backoff.insert(server, (n, Instant::now() + wait));
                        }
                    }
                }
            }
        }
    }

    /// Когда можно сделать следующий заказ; `None` — сейчас.
    fn next_order(&mut self, now: Instant) -> Option<Instant> {
        while self.orders.front().is_some_and(|&t| now >= t + ORDERS_WINDOW) {
            self.orders.pop_front();
        }
        let first = *self.orders.front()?;
        (self.orders.len() >= ORDERS_MOST).then(|| first + ORDERS_WINDOW)
    }

    fn wait_until(&self, now: Instant) -> Instant {
        let order = self.orders.front().filter(|_| self.orders.len() >= ORDERS_MOST);
        self.backoff
            .values()
            .map(|&(_, t)| t)
            .chain(order.map(|&t| t + ORDERS_WINDOW))
            .filter(|&t| t > now)
            .fold(now + IDLE, Instant::min)
    }
}

fn retry_delay(attempt: u32, network_failure: bool) -> Duration {
    let (initial, limit) = if network_failure {
        (BACKOFF_NET_FIRST, BACKOFF_FIRST)
    } else {
        (BACKOFF_FIRST, BACKOFF_MAX)
    };
    initial
        .saturating_mul(1 << attempt.saturating_sub(1).min(10))
        .min(limit)
}

/// Задание ядра из `/run/wsos/acme`.
struct Job {
    directory: String,
    due: Vec<(String, Vec<String>)>,
}

impl Job {
    fn parse(text: &str) -> Job {
        let mut job = Job {
            directory: String::new(),
            due: Vec::new(),
        };
        let mut current: Option<(String, Vec<String>, bool)> = None;
        for line in text.lines() {
            let mut w = line.split_whitespace();
            match (w.next(), w.next(), w.next()) {
                (Some("directory"), Some(d), _) => job.directory = d.to_string(),
                (Some("server"), Some(s), state) => {
                    if let Some((s, n, true)) = current.take() {
                        job.due.push((s, n));
                    }
                    current = Some((s.to_string(), Vec::new(), state == Some("due")));
                }
                (Some("name"), Some(n), _) => {
                    if let Some(c) = current.as_mut() {
                        c.1.push(n.to_string());
                    }
                }
                _ => {}
            }
        }
        if let Some((s, n, true)) = current {
            job.due.push((s, n));
        }
        job
    }
}

// ---------------------------------------------------------------- HTTP-01

/// Соединений проверки одновременно — не больше: путь проверки открыт до
/// правил сервера, и поток на каждое соединение без предела кончился бы
/// паникой `spawn` и смертью слушателя (аудит 2026-12-16, M6). УЦ ходит по
/// одному-два соединения.
const CHALLENGE_CONNS: usize = 16;
/// Простой соединения проверки.
const CHALLENGE_IDLE: Duration = Duration::from_secs(10);

fn serve_challenges(listener: TcpListener, tokens: Tokens) {
    use std::sync::atomic::AtomicUsize;
    let active = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let Ok(conn) = conn else { continue };
        if active.fetch_add(1, Ordering::AcqRel) >= CHALLENGE_CONNS {
            active.fetch_sub(1, Ordering::AcqRel);
            continue;
        }
        let (tokens, count) = (tokens.clone(), active.clone());
        let spawned = std::thread::Builder::new().spawn(move || {
            let _ = challenge_conn(conn, &tokens);
            count.fetch_sub(1, Ordering::AcqRel);
        });
        if spawned.is_err() {
            active.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// Запросы одного соединения входной точки (keep-alive): GET по токену.
fn challenge_conn(mut s: TcpStream, tokens: &Tokens) -> std::io::Result<()> {
    s.set_read_timeout(Some(CHALLENGE_IDLE))?;
    s.set_write_timeout(Some(CHALLENGE_IDLE))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        let end = loop {
            if let Some(i) = find(&buf, b"\r\n\r\n") {
                break i + 4;
            }
            if buf.len() > 16 * 1024 {
                return Ok(());
            }
            let n = s.read(&mut chunk)?;
            if n == 0 {
                return Ok(());
            }
            buf.extend_from_slice(&chunk[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..end]).into_owned();
        buf.drain(..end);
        let mut first = head.lines().next().unwrap_or("").split_whitespace();
        let head_only = first.next() == Some("HEAD");
        let target = first.next().unwrap_or("");
        // Тело здесь не читают: оставшись в буфере, оно стало бы следующим
        // запросом, и ответ на него получил бы чужой клиент входной точки.
        let is_last = head.lines().skip(1).any(|line| {
            let (name, value) = line.split_once(':').unwrap_or((line, ""));
            let name = name.trim();
            name.eq_ignore_ascii_case("Transfer-Encoding")
                || name.eq_ignore_ascii_case("Content-Length") && value.trim() != "0"
        });
        let close = if is_last { "Connection: close\r\n" } else { "" };
        let answer = target
            .strip_prefix(CHALLENGE)
            .and_then(|t| tokens.lock().unwrap().get(t).cloned());
        let resp = match answer {
            // HEAD — без тела: иначе тело читалось бы как следующий ответ.
            Some(a) => format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n{close}\r\n{}",
                a.len(),
                if head_only { "" } else { a.as_str() }
            ),
            None => format!("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n{close}\r\n"),
        };
        s.write_all(resp.as_bytes())?;
        if is_last {
            return Ok(());
        }
    }
}

// ---------------------------------------------------------------- ACME

/// Файл с ключом: читает его только владелец, и виден он лишь целиком —
/// обрыв записи оставил бы половину ключа навсегда.
fn save_private(path: &str, data: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let part = format!("{path}.new");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&part)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&part, path)?;
    // Без этого после сбоя питания новое имя пропадает, а с ним — ключ
    // учётной записи.
    match std::path::Path::new(path).parent() {
        Some(dir) if !dir.as_os_str().is_empty() => std::fs::File::open(dir)?.sync_all(),
        _ => Ok(()),
    }
}

/// Учётная запись: ключ P-256 и её адрес (`kid`) после newAccount.
struct Account {
    key: EcdsaKeyPair,
    jwk: String,
    thumbprint: String,
    kid: Option<String>,
    /// УЦ ответил, что запись с этим ключом отключена.
    deactivated: bool,
}

impl Account {
    fn load_at(dir: &str, path: &str, rng: &SystemRandom) -> Res<Account> {
        let pk8 = match std::fs::read(path) {
            Ok(b) => b,
            // Новый ключ — только если прежнего нет: после ошибки чтения он
            // затёр бы учётную запись.
            Err(e) if !matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                return Err(format!("{path}: {e}"));
            }
            Err(_) => {
                let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, rng)
                    .map_err(|_| "account key: generation failed")?;
                let _ = std::fs::create_dir_all(dir);
                match save_private(path, doc.as_ref()) {
                    Ok(()) => say!("new account key in {path}"),
                    Err(e) => {
                        say!("new account key, not saved ({path}: {e}): lasts until restart")
                    }
                }
                doc.as_ref().to_vec()
            }
        };
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pk8, rng)
            .map_err(|_| format!("{path}: not a P-256 PKCS#8 key"))?;
        Ok(Account::from_key(key))
    }

    fn from_key(key: EcdsaKeyPair) -> Self {
        let public = key.public_key().as_ref();
        // RFC 7638: члены по алфавиту, без пробелов.
        let jwk = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            b64u(&public[1..33]),
            b64u(&public[33..65])
        );
        let thumbprint = b64u(ring::digest::digest(&ring::digest::SHA256, jwk.as_bytes()).as_ref());
        Account {
            key,
            jwk,
            thumbprint,
            kid: None,
            deactivated: false,
        }
    }

    fn account_payload(email: Option<&str>) -> String {
        let contact = match email {
            Some(e) if !e.is_empty() => format!(r#","contact":["mailto:{}"]"#, esc(e)),
            _ => String::new(),
        };
        format!(r#"{{"termsOfServiceAgreed":true{contact}}}"#)
    }

    fn signed_body(
        &self,
        url: &str,
        nonce: &str,
        payload: Option<&str>,
        rng: &SystemRandom,
    ) -> Res<String> {
        let key = match &self.kid {
            Some(kid) => format!(r#""kid":"{}""#, esc(kid)),
            None => format!(r#""jwk":{}"#, self.jwk),
        };
        let protected = b64u(
            format!(
                r#"{{"alg":"ES256",{key},"nonce":"{}","url":"{}"}}"#,
                esc(nonce),
                esc(url)
            )
            .as_bytes(),
        );
        let payload = b64u(payload.unwrap_or("").as_bytes());
        let sig = self
            .key
            .sign(rng, format!("{protected}.{payload}").as_bytes())
            .map_err(|_| "JWS: signing failed")?;
        Ok(format!(
            r#"{{"protected":"{protected}","payload":"{payload}","signature":"{}"}}"#,
            b64u(sig.as_ref())
        ))
    }
}

struct Acme<'a> {
    http: &'a Http,
    acct: &'a mut Account,
    rng: &'a SystemRandom,
    new_nonce: String,
    new_account: String,
    new_order: String,
    nonce: Option<String>,
    /// `https://хост[:порт]` каталога: все адреса УЦ — только на нём.
    origin: String,
}

/// `https://хост[:порт]` адреса; `None` — не HTTPS.
fn origin(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://")?;
    let end = rest.find('/').unwrap_or(rest.len());
    (end > 0).then(|| &url[..8 + end])
}

impl<'a> Acme<'a> {
    fn new(
        http: &'a Http,
        directory: &str,
        acct: &'a mut Account,
        rng: &'a SystemRandom,
    ) -> Res<Acme<'a>> {
        if directory.is_empty() {
            return Err("no directory in the job".into());
        }
        let origin = origin(directory)
            .ok_or("directory: not https://")?
            .to_string();
        let r = ask(http, "GET", directory, None)?;
        if r.status != 200 {
            return Err(format!("directory {directory}: HTTP {}", r.status));
        }
        let d = r.json()?;
        let field = |k: &str| {
            d.get(k)
                .and_then(J::str)
                .map(String::from)
                .ok_or_else(|| format!("directory: no {k}"))
        };
        Ok(Acme {
            http,
            acct,
            rng,
            new_nonce: field("newNonce")?,
            new_account: field("newAccount")?,
            new_order: field("newOrder")?,
            nonce: None,
            origin,
        })
    }

    /// Адрес из ответа УЦ — только HTTPS на хосте каталога (аудит
    /// 2026-12-16, M10): подменённый ответ не уводит подписанные запросы и
    /// цепочку сертификата на HTTP или на чужой хост.
    fn same_origin<'u>(&self, url: &'u str) -> Res<&'u str> {
        if origin(url) == Some(self.origin.as_str()) {
            Ok(url)
        } else {
            Err(format!(
                "address of the CA is not on {}: refused",
                self.origin
            ))
        }
    }

    /// Подписанный запрос (JWS ES256); `payload` `None` — POST-as-GET.
    fn post(&mut self, url: &str, payload: Option<&str>) -> Res<Resp> {
        for _ in 0..3 {
            let nonce = match self.nonce.take() {
                Some(n) => n,
                None => {
                    let r = ask(self.http, "HEAD", self.same_origin(&self.new_nonce)?, None)?;
                    r.header("replay-nonce")
                        .map(String::from)
                        .ok_or("newNonce: no Replay-Nonce")?
                }
            };
            let url = self.same_origin(url)?;
            let body = self.acct.signed_body(url, &nonce, payload, self.rng)?;
            let r = ask(self.http, "POST", url, Some(body.as_bytes()))?;
            if let Some(n) = r.header("replay-nonce") {
                self.nonce = Some(n.to_string());
            }
            if r.status == 400
                && String::from_utf8_lossy(&r.body).contains("urn:ietf:params:acme:error:badNonce")
            {
                continue;
            }
            return Ok(r);
        }
        Err(format!("{url}: badNonce three times"))
    }

    fn post_ok(&mut self, url: &str, payload: Option<&str>, what: &str) -> Res<Resp> {
        let r = self.post(url, payload)?;
        if !(200..300).contains(&r.status) {
            // Учётной записи у УЦ больше нет: следующая попытка создаст новую.
            if r.problem().contains("accountDoesNotExist") {
                self.acct.kid = None;
            }
            let problem = r.problem();
            if problem.contains("error:unauthorized") && problem.contains("deactivated") {
                // Окончательный ответ — на newAccount: он назван по ключу.
                self.acct.deactivated = self.acct.kid.take().is_none();
            }
            return Err(format!("{what}: HTTP {}: {}", r.status, r.problem()));
        }
        Ok(r)
    }

    fn account(&mut self) -> Res<()> {
        if self.acct.kid.is_some() {
            return Ok(());
        }
        let email = std::env::var("ACME_EMAIL").ok();
        let payload = Account::account_payload(email.as_deref());
        let url = self.new_account.clone();
        let r = self.post_ok(&url, Some(&payload), "newAccount")?;
        let kid = r
            .header("location")
            .ok_or("newAccount: no Location")?
            .to_string();
        say!("account {kid}");
        self.acct.kid = Some(kid);
        Ok(())
    }

    /// Выпуск для `names`: цепочка PEM и ключ (PKCS#8 PEM).
    fn issue(&mut self, names: &[String], tokens: &Tokens) -> Res<(String, String)> {
        self.account()?;
        let ids: Vec<String> = names
            .iter()
            .map(|n| format!(r#"{{"type":"dns","value":"{}"}}"#, esc(n)))
            .collect();
        let url = self.new_order.clone();
        let r = self.post_ok(
            &url,
            Some(&format!(r#"{{"identifiers":[{}]}}"#, ids.join(","))),
            "newOrder",
        )?;
        let order_url = r
            .header("location")
            .ok_or("newOrder: no Location")?
            .to_string();
        let order = r.json()?;
        let finalize = order
            .get("finalize")
            .and_then(J::str)
            .ok_or("order: no finalize")?
            .to_string();
        let authzs: Vec<String> = order
            .get("authorizations")
            .map(J::arr)
            .unwrap_or(&[])
            .iter()
            .filter_map(J::str)
            .map(String::from)
            .collect();
        let mut placed = Vec::new();
        let r = self.authorize(&authzs, tokens, &mut placed);
        let issued = r.and_then(|()| self.finish(names, &order_url, &finalize));
        let mut t = tokens.lock().unwrap();
        for p in placed {
            t.remove(&p);
        }
        issued
    }

    fn authorize(
        &mut self,
        authzs: &[String],
        tokens: &Tokens,
        placed: &mut Vec<String>,
    ) -> Res<()> {
        for a in authzs {
            let authz = self.post_ok(a, None, "authorization")?.json()?;
            let ident = authz
                .get("identifier")
                .and_then(|i| i.get("value"))
                .and_then(J::str)
                .unwrap_or("?")
                .to_string();
            if authz.get("status").and_then(J::str) == Some("valid") {
                continue;
            }
            let ch = authz
                .get("challenges")
                .map(J::arr)
                .unwrap_or(&[])
                .iter()
                .find(|c| c.get("type").and_then(J::str) == Some("http-01"))
                .ok_or_else(|| format!("{ident}: no http-01 challenge"))?;
            let token = ch
                .get("token")
                .and_then(J::str)
                .ok_or("challenge: no token")?
                .to_string();
            let url = ch
                .get("url")
                .and_then(J::str)
                .ok_or("challenge: no url")?
                .to_string();
            tokens
                .lock()
                .unwrap()
                .insert(token.clone(), format!("{token}.{}", self.acct.thumbprint));
            placed.push(token);
            self.post_ok(&url, Some("{}"), "challenge")?;
            let mut tries = 0;
            loop {
                std::thread::sleep(CHECK_WAIT);
                let authz = self.post_ok(a, None, "authorization")?.json()?;
                match authz.get("status").and_then(J::str) {
                    Some("valid") => break,
                    Some("pending" | "processing") if tries < 60 => tries += 1,
                    s => {
                        let detail = authz
                            .get("challenges")
                            .map(J::arr)
                            .unwrap_or(&[])
                            .iter()
                            .find_map(|c| {
                                c.get("error")
                                    .and_then(|e| e.get("detail"))
                                    .and_then(J::str)
                            })
                            .unwrap_or("");
                        return Err(format!(
                            "{ident}: authorization {}: {detail}",
                            s.unwrap_or("?")
                        ));
                    }
                }
            }
            say!("{ident}: http-01 valid");
        }
        Ok(())
    }

    fn finish(
        &mut self,
        names: &[String],
        order_url: &str,
        finalize: &str,
    ) -> Res<(String, String)> {
        let pk8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, self.rng)
            .map_err(|_| "certificate key: generation failed")?;
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, pk8.as_ref(), self.rng)
            .map_err(|_| "certificate key")?;
        let csr = csr(&key, names, self.rng)?;
        let mut order = self
            .post_ok(
                finalize,
                Some(&format!(r#"{{"csr":"{}"}}"#, b64u(&csr))),
                "finalize",
            )?
            .json()?;
        let mut tries = 0;
        while order.get("status").and_then(J::str) != Some("valid") {
            match order.get("status").and_then(J::str) {
                Some("processing" | "ready" | "pending") if tries < 60 => tries += 1,
                s => {
                    return Err(format!(
                        "order {}: {}",
                        s.unwrap_or("?"),
                        order
                            .get("error")
                            .and_then(|e| e.get("detail"))
                            .and_then(J::str)
                            .unwrap_or("")
                    ));
                }
            }
            std::thread::sleep(CHECK_WAIT);
            order = self.post_ok(order_url, None, "order")?.json()?;
        }
        let cert_url = order
            .get("certificate")
            .and_then(J::str)
            .ok_or("order: no certificate")?
            .to_string();
        let chain = self.post_ok(&cert_url, None, "certificate")?;
        let chain = String::from_utf8(chain.body).map_err(|_| "certificate: not text")?;
        if !chain.contains("-----BEGIN CERTIFICATE-----") {
            return Err("certificate: no PEM".into());
        }
        let mut chain = chain.replace("\r\n", "\n");
        if !chain.ends_with('\n') {
            chain.push('\n');
        }
        Ok((chain, pem("PRIVATE KEY", pk8.as_ref())))
    }
}

// ---------------------------------------------------------------- CSR (DER)

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let n = content.len();
    if n < 0x80 {
        v.push(n as u8);
    } else {
        let bytes: Vec<u8> = n
            .to_be_bytes()
            .into_iter()
            .skip_while(|&b| b == 0)
            .collect();
        v.push(0x80 | bytes.len() as u8);
        v.extend(bytes);
    }
    v.extend_from_slice(content);
    v
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    der(0x30, &parts.concat())
}

const OID_EC_PUBLIC_KEY: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P384: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]; // secp384r1
const OID_ECDSA_SHA384: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const OID_CN: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];
const OID_EXTENSION_REQUEST: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e,
];
const OID_SAN: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x11];

/// PKCS#10: CN — первое имя, которое в него помещается (64 байта, RFC 5280,
/// приложение A), а все имена — в subjectAltName.
fn csr(key: &EcdsaKeyPair, names: &[String], rng: &SystemRandom) -> Res<Vec<u8>> {
    if names.is_empty() {
        return Err("no names".into());
    }
    let subject = match names.iter().find(|n| n.len() <= 64) {
        Some(cn) => seq(&[&der(0x31, &seq(&[OID_CN, &der(0x0c, cn.as_bytes())]))]),
        None => seq(&[]),
    };
    let mut point = vec![0u8];
    point.extend_from_slice(key.public_key().as_ref());
    let spki = seq(&[&seq(&[OID_EC_PUBLIC_KEY, OID_P384]), &der(0x03, &point)]);
    let alt: Vec<u8> = names.iter().flat_map(|n| der(0x82, n.as_bytes())).collect();
    let ext = seq(&[OID_SAN, &der(0x04, &der(0x30, &alt))]);
    let attr = seq(&[OID_EXTENSION_REQUEST, &der(0x31, &seq(&[&ext]))]);
    let info = seq(&[&[0x02, 0x01, 0x00], &subject, &spki, &der(0xa0, &attr)]);
    let sig = key.sign(rng, &info).map_err(|_| "CSR: signing failed")?;
    let mut bits = vec![0u8];
    bits.extend_from_slice(sig.as_ref());
    Ok(seq(&[&info, &seq(&[OID_ECDSA_SHA384]), &der(0x03, &bits)]))
}

// ---------------------------------------------------------------- base64, PEM, JSON

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64(data: &[u8], url: bool) -> String {
    let mut s = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            let ch = B64[(n >> (18 - 6 * i) & 63) as usize];
            s.push(match (url, ch) {
                (true, b'+') => '-',
                (true, b'/') => '_',
                _ => ch as char,
            });
        }
        if !url {
            for _ in c.len()..3 {
                s.push('=');
            }
        }
    }
    s
}

fn b64u(data: &[u8]) -> String {
    b64(data, true)
}

fn pem(label: &str, der: &[u8]) -> String {
    let body = b64(der, false);
    let mut s = format!("-----BEGIN {label}-----\n");
    for line in body.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(line).unwrap());
        s.push('\n');
    }
    s.push_str(&format!("-----END {label}-----\n"));
    s
}

/// Строка для JSON.
fn esc(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

enum J {
    Null,
    Bool,
    Num,
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl J {
    fn get(&self, k: &str) -> Option<&J> {
        match self {
            J::Obj(m) => m.iter().find(|(n, _)| n == k).map(|(_, v)| v),
            _ => None,
        }
    }
    fn str(&self) -> Option<&str> {
        match self {
            J::Str(s) => Some(s),
            _ => None,
        }
    }
    fn arr(&self) -> &[J] {
        match self {
            J::Arr(a) => a,
            _ => &[],
        }
    }
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }
    fn eat(&mut self, c: u8) -> Res<()> {
        self.ws();
        if self.s.get(self.i) == Some(&c) {
            self.i += 1;
            Ok(())
        } else {
            Err(format!("JSON: '{}' expected at {}", c as char, self.i))
        }
    }
    fn value(&mut self, depth: u32) -> Res<J> {
        if depth > 32 {
            return Err("JSON: too deep".into());
        }
        self.ws();
        match self.s.get(self.i) {
            Some(b'{') => {
                self.i += 1;
                let mut m = Vec::new();
                self.ws();
                if self.s.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Ok(J::Obj(m));
                }
                loop {
                    self.ws();
                    let k = self.string()?;
                    self.eat(b':')?;
                    m.push((k, self.value(depth + 1)?));
                    self.ws();
                    match self.s.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(J::Obj(m));
                        }
                        _ => return Err("JSON: bad object".into()),
                    }
                }
            }
            Some(b'[') => {
                self.i += 1;
                let mut a = Vec::new();
                self.ws();
                if self.s.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Ok(J::Arr(a));
                }
                loop {
                    a.push(self.value(depth + 1)?);
                    self.ws();
                    match self.s.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(J::Arr(a));
                        }
                        _ => return Err("JSON: bad array".into()),
                    }
                }
            }
            Some(b'"') => Ok(J::Str(self.string()?)),
            Some(b't') if self.s[self.i..].starts_with(b"true") => {
                self.i += 4;
                Ok(J::Bool)
            }
            Some(b'f') if self.s[self.i..].starts_with(b"false") => {
                self.i += 5;
                Ok(J::Bool)
            }
            Some(b'n') if self.s[self.i..].starts_with(b"null") => {
                self.i += 4;
                Ok(J::Null)
            }
            Some(c) if c.is_ascii_digit() || *c == b'-' => {
                while self.i < self.s.len()
                    && matches!(
                        self.s[self.i],
                        b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'
                    )
                {
                    self.i += 1;
                }
                Ok(J::Num)
            }
            _ => Err(format!("JSON: unexpected at {}", self.i)),
        }
    }
    fn string(&mut self) -> Res<String> {
        if self.s.get(self.i) != Some(&b'"') {
            return Err("JSON: string expected".into());
        }
        self.i += 1;
        let mut out = Vec::new();
        loop {
            let c = *self.s.get(self.i).ok_or("JSON: unterminated string")?;
            self.i += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let e = *self.s.get(self.i).ok_or("JSON: bad escape")?;
                    self.i += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'u' => {
                            let hex = self.s.get(self.i..self.i + 4).ok_or("JSON: bad \\u")?;
                            self.i += 4;
                            let mut cp = u32::from_str_radix(
                                std::str::from_utf8(hex).map_err(|_| "JSON: bad \\u")?,
                                16,
                            )
                            .map_err(|_| "JSON: bad \\u")?;
                            if (0xd800..0xdc00).contains(&cp)
                                && self.s[self.i..].starts_with(b"\\u")
                            {
                                let lo = std::str::from_utf8(
                                    &self.s[self.i + 2..(self.i + 6).min(self.s.len())],
                                )
                                .ok()
                                .and_then(|h| u32::from_str_radix(h, 16).ok());
                                if let Some(lo) = lo.filter(|l| (0xdc00..0xe000).contains(l)) {
                                    self.i += 6;
                                    cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
                                }
                            }
                            let ch = char::from_u32(cp).unwrap_or('\u{fffd}');
                            out.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
                        }
                        other => out.push(other),
                    }
                }
                c => out.push(c),
            }
        }
        String::from_utf8(out).map_err(|_| "JSON: not UTF-8".into())
    }
}

// ---------------------------------------------------------------- ответы УЦ

impl Resp {
    fn json(&self) -> Res<J> {
        let mut p = Parser {
            s: &self.body,
            i: 0,
        };
        p.value(0)
    }
    /// Описание ошибки (RFC 7807) для лога.
    fn problem(&self) -> String {
        match self.json() {
            Ok(j) => format!(
                "{} {}",
                j.get("type").and_then(J::str).unwrap_or(""),
                j.get("detail").and_then(J::str).unwrap_or("")
            ),
            Err(_) => String::from_utf8_lossy(&self.body[..self.body.len().min(200)]).into_owned(),
        }
    }
}

/// Запрос; ошибка — всегда сбой связи или разбора ответа (статус HTTP — в
/// `Resp`): отмечается в [`NET_FAILED`].
fn ask(http: &Http, method: &str, url: &str, body: Option<&[u8]>) -> Res<Resp> {
    let body = body.map(|b| ("application/jose+json", b));
    let r = http.request(method, url, &[], body);
    if r.is_err() {
        set_net_failed(true);
    }
    r
}

fn client() -> Res<Http> {
    let ca = std::env::var("ACME_CA_FILE").ok();
    client_with_ca(ca.as_deref())
}

fn client_with_ca(ca_file: Option<&str>) -> Res<Http> {
    let mut roots = rustls::RootCertStore::empty();
    for pem in ROOTS {
        https::add_roots(&mut roots, pem.as_bytes())?;
    }
    if let Some(path) = ca_file {
        let pem = std::fs::read(path).map_err(|e| format!("ACME_CA_FILE {path}: {e}"))?;
        https::add_roots(&mut roots, &pem)?;
    }
    Http::new("wsos-acme", roots)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{ECDSA_P256_SHA256_FIXED, EcdsaSigningAlgorithm, UnparsedPublicKey};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use std::io::{BufRead, BufReader};
    use std::net::{Ipv4Addr, TcpStream};
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::OnceLock;

    fn temp_dir(label: &str) -> PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("wsos-acme-{label}-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn a_body_is_not_the_next_request() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let tokens = Tokens::default();
        tokens.lock().unwrap().insert("t".into(), "answer".into());
        let get = format!("GET {CHALLENGE}t HTTP/1.1\r\nHost: a\r\n");
        let ask = |request: String| {
            let mut s = TcpStream::connect(address).unwrap();
            s.write_all(request.as_bytes()).unwrap();
            s.shutdown(std::net::Shutdown::Write).unwrap();
            let _ = challenge_conn(listener.accept().unwrap().0, &tokens);
            let mut out = Vec::new();
            // Непрочитанное тело сервер сбрасывает вместе с соединением.
            let _ = s.read_to_end(&mut out);
            String::from_utf8(out).unwrap()
        };
        let two = ask(format!("{get}\r\n{get}Content-Length: 0\r\n\r\n"));
        assert_eq!(two.matches("\r\n\r\nanswer").count(), 2, "{two}");
        for header in ["Content-Length: 9", "content-length : 9", "Transfer-Encoding: chunked"] {
            let one = ask(format!("{get}{header}\r\n\r\n{get}\r\n"));
            assert_eq!(one.matches("HTTP/1.1 ").count(), 1, "{header}: {one}");
            assert!(one.contains("Connection: close\r\n"), "{one}");
        }
    }

    fn self_signed() -> (Vec<u8>, Vec<u8>) {
        let dir = temp_dir("tls");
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
    }

    fn tls_parts() -> (Vec<u8>, Arc<rustls::ServerConfig>) {
        static PAIR: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
        let (cert_pem, key_pem) = PAIR.get_or_init(self_signed);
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
        (cert_pem.clone(), Arc::new(config))
    }

    fn pinned_http(cert_pem: &[u8]) -> Http {
        let mut roots = rustls::RootCertStore::empty();
        https::add_roots(&mut roots, cert_pem).unwrap();
        Http::new("wsos-acme-test", roots).unwrap()
    }

    struct Request {
        method: String,
        target: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl Request {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }
    }

    struct Reply {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl Reply {
        fn new(status: u16, body: &str) -> Self {
            Reply {
                status,
                headers: Vec::new(),
                body: body.as_bytes().to_vec(),
            }
        }

        fn header(mut self, name: &str, value: &str) -> Self {
            self.headers.push((name.to_string(), value.to_string()));
            self
        }
    }

    fn read_request<S: Read>(stream: &mut S) -> Request {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        let head_end = loop {
            if let Some(i) = find(&buf, b"\r\n\r\n") {
                break i + 4;
            }
            let n = stream.read(&mut chunk).unwrap();
            assert!(n > 0, "EOF before request headers");
            buf.extend_from_slice(&chunk[..n]);
        };
        let head = String::from_utf8(buf[..head_end].to_vec()).unwrap();
        let mut lines = head.split("\r\n");
        let mut first = lines.next().unwrap().split_whitespace();
        let method = first.next().unwrap().to_string();
        let target = first.next().unwrap().to_string();
        let mut headers = Vec::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let (name, value) = line.split_once(':').unwrap();
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
        let len = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .map_or(0, |(_, value)| value.parse::<usize>().unwrap());
        let mut body = buf[head_end..].to_vec();
        while body.len() < len {
            let n = stream.read(&mut chunk).unwrap();
            assert!(n > 0, "EOF before request body");
            body.extend_from_slice(&chunk[..n]);
        }
        body.truncate(len);
        Request {
            method,
            target,
            headers,
            body,
        }
    }

    fn serve_loop<F>(
        listener: TcpListener,
        config: Arc<rustls::ServerConfig>,
        expected: usize,
        mut handler: F,
    ) -> Vec<Request>
    where
        F: FnMut(&Request, usize) -> Reply,
    {
        let mut seen = Vec::new();
        for i in 0..expected {
            let (tcp, _) = listener.accept().unwrap();
            let tls = rustls::ServerConnection::new(config.clone()).unwrap();
            let mut stream = rustls::StreamOwned::new(tls, tcp);
            let req = read_request(&mut stream);
            let reply = handler(&req, i);
            let mut head = format!("HTTP/1.1 {} Fixture\r\n", reply.status);
            for (name, value) in &reply.headers {
                head.push_str(&format!("{name}: {value}\r\n"));
            }
            head.push_str(&format!("Content-Length: {}\r\n\r\n", reply.body.len()));
            stream.write_all(head.as_bytes()).unwrap();
            stream.write_all(&reply.body).unwrap();
            stream.flush().unwrap();
            seen.push(req);
        }
        seen
    }

    fn signed_jws(req: &Request) -> (J, Vec<u8>, Vec<u8>) {
        let body = json(std::str::from_utf8(&req.body).unwrap());
        let protected = body.get("protected").and_then(J::str).unwrap();
        let payload = body.get("payload").and_then(J::str).unwrap();
        let signature = body.get("signature").and_then(J::str).unwrap();
        (
            json(std::str::from_utf8(&decode_url(protected)).unwrap()),
            decode_url(payload),
            decode_url(signature),
        )
    }

    fn read_head(stream: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            let n = stream.read(&mut byte).unwrap();
            assert_eq!(n, 1, "unexpected EOF in response head");
            buf.push(byte[0]);
        }
        String::from_utf8(buf).unwrap()
    }

    fn read_plain(
        reader: &mut BufReader<TcpStream>,
        head_only: bool,
    ) -> (u16, Vec<(String, String)>, Vec<u8>) {
        let mut status_line = String::new();
        assert!(reader.read_line(&mut status_line).unwrap() > 0);
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let mut headers = Vec::new();
        loop {
            let mut line = String::new();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.trim_end().split_once(':').unwrap();
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
        let len = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .map_or(0, |(_, value)| value.parse::<usize>().unwrap());
        let mut body = vec![0; if head_only { 0 } else { len }];
        reader.read_exact(&mut body).unwrap();
        (status, headers, body)
    }

    fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    #[test]
    fn network_and_ca_errors_use_separate_backoffs() {
        for (attempt, network_seconds, ca_seconds) in [
            (1, 60, 900),
            (2, 120, 1800),
            (4, 480, 7200),
            (5, 900, 14400),
            (8, 900, 86400),
            (u32::MAX, 900, 86400),
        ] {
            assert_eq!(
                retry_delay(attempt, true),
                Duration::from_secs(network_seconds)
            );
            assert_eq!(retry_delay(attempt, false), Duration::from_secs(ca_seconds));
        }
    }

    fn key(algorithm: &'static EcdsaSigningAlgorithm, rng: &SystemRandom) -> EcdsaKeyPair {
        let bytes = EcdsaKeyPair::generate_pkcs8(algorithm, rng).unwrap();
        EcdsaKeyPair::from_pkcs8(algorithm, bytes.as_ref(), rng).unwrap()
    }

    fn json(text: &str) -> J {
        Parser {
            s: text.as_bytes(),
            i: 0,
        }
        .value(0)
        .unwrap()
    }

    fn decode_url(text: &str) -> Vec<u8> {
        assert!(!text.contains(['=', '+', '/']));
        wsos_manifest::keys::base64_decode(&text.replace('-', "+").replace('_', "/")).unwrap()
    }

    #[test]
    fn signs_account_creation_and_post_as_get() {
        let rng = SystemRandom::new();
        let mut account = Account::from_key(key(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng));
        let url = "https://ca.example.test/acme/order";
        let nonce = "test-nonce";
        for (kid, payload) in [
            (None, Some(r#"{"termsOfServiceAgreed":true}"#)),
            (Some("https://ca.example.test/acme/account/123"), None),
        ] {
            account.kid = kid.map(String::from);
            let body = json(&account.signed_body(url, nonce, payload, &rng).unwrap());
            let field = |name| body.get(name).and_then(J::str).unwrap();
            let encoded_header = field("protected");
            let encoded_payload = field("payload");
            let header = json(str::from_utf8(&decode_url(encoded_header)).unwrap());
            assert_eq!(header.get("alg").and_then(J::str), Some("ES256"));
            assert_eq!(header.get("nonce").and_then(J::str), Some(nonce));
            assert_eq!(header.get("url").and_then(J::str), Some(url));
            assert_eq!(header.get("kid").and_then(J::str), kid);
            assert_eq!(header.get("jwk").is_some(), kid.is_none());
            assert_eq!(
                decode_url(encoded_payload),
                payload.unwrap_or("").as_bytes()
            );
            let signature = decode_url(field("signature"));
            assert_eq!(signature.len(), 64);
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, account.key.public_key().as_ref())
                .verify(
                    format!("{encoded_header}.{encoded_payload}").as_bytes(),
                    &signature,
                )
                .unwrap();
        }
    }

    #[test]
    fn openssl_verifies_p384_csr_and_dns_names() {
        let rng = SystemRandom::new();
        let key = key(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng);
        assert!(csr(&key, &[], &rng).is_err());
        let names = [
            String::from("one.example.test"),
            String::from("two.example.test"),
        ];
        let mut process = Command::new("openssl")
            .args(["req", "-inform", "DER", "-verify", "-text", "-noout"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        process
            .stdin
            .take()
            .unwrap()
            .write_all(&csr(&key, &names, &rng).unwrap())
            .unwrap();
        let output = process.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stderr).contains("verify OK"));
        let detail = String::from_utf8(output.stdout).unwrap();
        for entry in [
            "CN = one.example.test",
            "DNS:one.example.test",
            "DNS:two.example.test",
            "ecdsa-with-SHA384",
        ] {
            assert!(detail.contains(entry), "{entry}: {detail}");
        }
    }

    #[test]
    fn parses_jobs_json_escaping_and_encodings() {
        let job = Job::parse(
            "directory https://ca.example.test/acme/dir\n\
             server a.example.test due\n\
             name a.example.test\n\
             name www.a.example.test\n\
             server b.example.test\n\
             name b.example.test\n\
             server c.example.test due\n\
             name c.example.test\n\
             unknown ignored\n",
        );
        assert_eq!(job.directory, "https://ca.example.test/acme/dir");
        assert_eq!(
            job.due,
            vec![
                (
                    "a.example.test".to_string(),
                    vec![
                        "a.example.test".to_string(),
                        "www.a.example.test".to_string()
                    ]
                ),
                (
                    "c.example.test".to_string(),
                    vec!["c.example.test".to_string()]
                ),
            ]
        );
        let idle = Job::parse("server b.example.test\nname b.example.test\n");
        assert!(idle.directory.is_empty());
        assert!(idle.due.is_empty());

        assert_eq!(
            origin("https://ca.example.test/acme/dir"),
            Some("https://ca.example.test")
        );
        assert_eq!(
            origin("https://ca.example.test:8443"),
            Some("https://ca.example.test:8443")
        );
        assert_eq!(origin("http://ca.example.test/acme/dir"), None);
        assert_eq!(origin("https:///dir"), None);
        assert_eq!(origin("https://"), None);

        assert_eq!(
            esc("a\"b\\c\n\t\r\x08\x0c\x1f"),
            "a\\\"b\\\\c\\u000a\\u0009\\u000d\\u0008\\u000c\\u001f"
        );
        assert_eq!(esc("é😀"), "é😀");

        assert_eq!(b64(b"", false), "");
        assert_eq!(b64(b"f", false), "Zg==");
        assert_eq!(b64(b"f", true), "Zg");
        assert_eq!(b64(b"fo", false), "Zm8=");
        assert_eq!(b64(b"foo", false), "Zm9v");
        assert_eq!(b64(b"foobar", false), "Zm9vYmFy");
        assert_eq!(b64(&[0xfb, 0xff, 0xfe], false), "+//+");
        assert_eq!(b64(&[0xfb, 0xff, 0xfe], true), "-__-");
        let pem_bytes = pem("LABEL", &[0u8; 50]);
        let lines: Vec<_> = pem_bytes.lines().collect();
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0], "-----BEGIN LABEL-----");
        assert_eq!(lines[1].len(), 64);
        assert_eq!(lines[2].len(), 4);
        assert_eq!(lines[3], "-----END LABEL-----");
        assert!(pem_bytes.ends_with('\n'));
    }

    #[test]
    fn parses_json_escapes_surrogates_and_rejects_malformed_input() {
        let v = json(r#"{"a":[1,-2.5e3,true,false,null,"x"],"b":{},"c":[]}"#);
        let a = v.get("a").unwrap().arr();
        assert_eq!(a.len(), 6);
        assert_eq!(a[5].str(), Some("x"));
        assert_eq!(v.get("b").unwrap().arr().len(), 0);
        assert_eq!(v.arr().len(), 0);
        assert!(v.get("missing").is_none());
        assert_eq!(v.get("a").unwrap().str(), None);
        assert!(matches!(&a[0], J::Num));
        assert!(matches!(&a[2], J::Bool));
        assert!(matches!(&a[3], J::Bool));
        assert!(matches!(&a[4], J::Null));
        assert!(matches!(json("true"), J::Bool));
        assert!(matches!(json("false"), J::Bool));
        assert!(matches!(json("null"), J::Null));
        assert!(matches!(json("[]"), J::Arr(_)));
        assert!(matches!(json("{}"), J::Obj(_)));

        let parsed = json(r#"{"s":"a\n\t\r\b\f\"\\\/\u0041\u00e9\uD83D\uDE00\uD800"}"#);
        assert_eq!(
            parsed.get("s").and_then(J::str),
            Some("a\n\t\r\x08\x0c\"\\/Aé😀\u{fffd}")
        );
        let lone = json(r#"{"s":"\uD83D\uDE00\uD83D"}"#);
        assert_eq!(lone.get("s").and_then(J::str), Some("😀\u{fffd}"));

        let too_deep = format!("{}{}", "[".repeat(40), "]".repeat(40));
        let parse = |text: &[u8]| Parser { s: text, i: 0 }.value(0).err();
        assert_eq!(parse(too_deep.as_bytes()).unwrap(), "JSON: too deep");
        assert_eq!(
            parse(br#""unterminated"#).unwrap(),
            "JSON: unterminated string"
        );
        assert_eq!(parse(br#""bad\"#).unwrap(), "JSON: bad escape");
        assert_eq!(parse(br#""\u12""#).unwrap(), r"JSON: bad \u");
        assert_eq!(parse(br#""\uZZZZ""#).unwrap(), r"JSON: bad \u");
        assert_eq!(parse(b"\"\xff\"").unwrap(), "JSON: not UTF-8");
        assert_eq!(parse(b"").unwrap(), "JSON: unexpected at 0");
        assert_eq!(parse(b"tru").unwrap(), "JSON: unexpected at 0");
        assert_eq!(parse(b"{bad}").unwrap(), "JSON: string expected");
        assert_eq!(parse(b"{\"a\" 1}").unwrap(), "JSON: ':' expected at 5");
        assert_eq!(parse(b"{\"a\":1").unwrap(), "JSON: bad object");
        assert_eq!(parse(b"[1 2]").unwrap(), "JSON: bad array");

        let resp = |body: &[u8]| Resp {
            status: 500,
            headers: Vec::new(),
            body: body.to_vec(),
        };
        assert_eq!(resp(br#"{"type":"t","detail":"d"}"#).problem(), "t d");
        assert_eq!(resp(b"plain error").problem(), "plain error");
        assert_eq!(resp(&[b'x'; 300]).problem(), "x".repeat(200));

        let http = Http::new("test", rustls::RootCertStore::empty()).unwrap();
        set_net_failed(false);
        let error = ask(&http, "GET", "ftp://bad", None).err().unwrap();
        assert_eq!(error, "the address is not http:// or https://");
        assert!(net_failed());
    }

    #[test]
    fn generates_reuses_and_rejects_account_keys() {
        assert_eq!(
            Account::account_payload(None),
            r#"{"termsOfServiceAgreed":true}"#
        );
        assert_eq!(
            Account::account_payload(Some("")),
            r#"{"termsOfServiceAgreed":true}"#
        );
        assert_eq!(
            Account::account_payload(Some("a\"b@example.test")),
            r#"{"termsOfServiceAgreed":true,"contact":["mailto:a\"b@example.test"]}"#
        );

        let root = temp_dir("account");
        let dir = root.join("data");
        let file = dir.join("account.pk8");
        let rng = SystemRandom::new();
        let first = Account::load_at(dir.to_str().unwrap(), file.to_str().unwrap(), &rng).unwrap();
        assert!(file.is_file());
        assert!(first.jwk.starts_with(r#"{"crv":"P-256","kty":"EC","x":""#));
        let jwk = json(&first.jwk);
        assert_eq!(jwk.get("crv").and_then(J::str), Some("P-256"));
        assert_eq!(jwk.get("kty").and_then(J::str), Some("EC"));
        assert_eq!(decode_url(jwk.get("x").and_then(J::str).unwrap()).len(), 32);
        assert_eq!(decode_url(jwk.get("y").and_then(J::str).unwrap()).len(), 32);
        assert_eq!(
            first.thumbprint,
            b64u(ring::digest::digest(&ring::digest::SHA256, first.jwk.as_bytes()).as_ref())
        );
        let second = Account::load_at(dir.to_str().unwrap(), file.to_str().unwrap(), &rng).unwrap();
        assert_eq!(first.jwk, second.jwk);
        assert_eq!(first.thumbprint, second.thumbprint);

        std::fs::write(&file, b"not a key").unwrap();
        let err = Account::load_at(dir.to_str().unwrap(), file.to_str().unwrap(), &rng)
            .err()
            .unwrap();
        assert!(
            err.ends_with("account.pk8: not a P-256 PKCS#8 key"),
            "{err}"
        );

        let blocker = root.join("blocker");
        std::fs::write(&blocker, b"file").unwrap();
        let blocked = blocker.join("account.pk8");
        let generated =
            Account::load_at(blocker.to_str().unwrap(), blocked.to_str().unwrap(), &rng).unwrap();
        assert!(!blocked.exists());
        assert_eq!(
            generated.thumbprint,
            b64u(ring::digest::digest(&ring::digest::SHA256, generated.jwk.as_bytes()).as_ref())
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn client_loads_builtin_and_optional_ca_roots() {
        let root = temp_dir("client-ca");
        let valid = root.join("ca.pem");
        std::fs::write(
            &valid,
            include_str!("../../../../manifest/tests/fixtures/tls-cert.pem"),
        )
        .unwrap();
        assert!(client_with_ca(None).is_ok());
        assert!(client_with_ca(Some(valid.to_str().unwrap())).is_ok());
        let bad = root.join("bad.pem");
        std::fs::write(
            &bad,
            b"-----BEGIN CERTIFICATE-----\n@@@\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let err = client_with_ca(Some(bad.to_str().unwrap())).err().unwrap();
        assert!(err.contains("root certificate"), "{err}");
        let missing = root.join("missing.pem");
        let err = client_with_ca(Some(missing.to_str().unwrap()))
            .err()
            .unwrap();
        assert!(
            err.starts_with(&format!("ACME_CA_FILE {}", missing.display())),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn serves_http_01_tokens_and_404_on_keep_alive() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let tokens: Tokens = Arc::new(Mutex::new(HashMap::from([(
            "tok123".to_string(),
            "tok123.thumb".to_string(),
        )])));
        let server_tokens = tokens.clone();
        std::thread::spawn(move || serve_challenges(listener, server_tokens));

        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());

        stream
            .write_all(b"GET /.well-known/acme-challenge/tok123 HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();
        let (status, headers, body) = read_plain(&mut reader, false);
        assert_eq!(status, 200);
        assert_eq!(
            header(&headers, "content-type"),
            Some("application/octet-stream")
        );
        assert_eq!(header(&headers, "content-length"), Some("12"));
        assert_eq!(body, b"tok123.thumb");

        // HEAD отдаёт длину, но не тело: иначе оно стало бы началом ответа на
        // следующий запрос в том же соединении.
        stream
            .write_all(b"HEAD /.well-known/acme-challenge/tok123 HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();
        let (status, headers, body) = read_plain(&mut reader, true);
        assert_eq!(status, 200);
        assert_eq!(header(&headers, "content-length"), Some("12"));
        assert!(body.is_empty());

        stream
            .write_all(b"GET /.well-known/acme-challenge/missing HTTP/1.1\r\n\r\n")
            .unwrap();
        let (status, headers, body) = read_plain(&mut reader, false);
        assert_eq!(status, 404);
        assert_eq!(header(&headers, "content-length"), Some("0"));
        assert!(body.is_empty());

        stream
            .write_all(b"GET /other/tok123 HTTP/1.1\r\n\r\n")
            .unwrap();
        let (status, headers, body) = read_plain(&mut reader, false);
        assert_eq!(status, 404);
        assert_eq!(header(&headers, "content-length"), Some("0"));
        assert!(body.is_empty());

        // Незавершённый запрос и слишком длинная шапка закрывают соединение.
        let mut half = TcpStream::connect(("127.0.0.1", port)).unwrap();
        half.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        half.write_all(b"GET /x HTTP/1.1\r\n").unwrap();
        half.shutdown(std::net::Shutdown::Write).unwrap();
        let mut one = [0u8; 1];
        assert_eq!(half.read(&mut one).unwrap(), 0);

        let mut big = TcpStream::connect(("127.0.0.1", port)).unwrap();
        big.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let _ = big.write_all(&vec![b'a'; 17 * 1024]);
        match big.read(&mut one) {
            Ok(n) => assert_eq!(n, 0),
            Err(e) => assert!(
                !matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ),
                "{e}"
            ),
        }
    }

    #[test]
    fn caps_concurrent_challenge_connections_and_recovers() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let tokens: Tokens = Arc::new(Mutex::new(HashMap::new()));
        std::thread::spawn(move || serve_challenges(listener, tokens));

        let mut held = Vec::new();
        for _ in 0..CHALLENGE_CONNS {
            let mut conn = TcpStream::connect(("127.0.0.1", port)).unwrap();
            conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            conn.write_all(b"GET /none HTTP/1.1\r\nHost: x\r\n\r\n")
                .unwrap();
            let head = read_head(&mut conn);
            assert!(head.starts_with("HTTP/1.1 404"), "{head}");
            held.push(conn);
        }

        let mut extra = TcpStream::connect(("127.0.0.1", port)).unwrap();
        extra
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut byte = [0u8; 1];
        let got = extra
            .write_all(b"GET /none HTTP/1.1\r\nHost: x\r\n\r\n")
            .and_then(|()| extra.read(&mut byte));
        match got {
            Ok(n) => assert_eq!(n, 0, "17th connection must be closed"),
            Err(e) => assert!(
                !matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ),
                "{e}"
            ),
        }
        drop(extra);
        drop(held);

        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let mut conn = TcpStream::connect(("127.0.0.1", port)).unwrap();
            conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut buf = [0u8; 64];
            let got = conn
                .write_all(b"GET /none HTTP/1.1\r\nHost: x\r\n\r\n")
                .and_then(|()| conn.read(&mut buf));
            match got {
                Ok(n) if n > 0 => {
                    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 404"));
                    break;
                }
                // Лишнее соединение закрыто с непрочитанным запросом: клиент
                // видит конец потока или сброс, смотря что успело раньше.
                Err(e) if !matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::BrokenPipe) => {
                    panic!("connection failed: {e}")
                }
                _ => {
                    assert!(Instant::now() < deadline, "capacity did not recover");
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }

    #[test]
    fn reports_directory_errors_before_issuing() {
        let (cert, config) = tls_parts();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let authority = listener.local_addr().unwrap().to_string();
        let directory = format!("https://{authority}/directory");
        let server = std::thread::spawn(move || {
            serve_loop(listener, config, 4, |_req, i| match i {
                0 => Reply::new(500, "{}"),
                1 => Reply::new(
                    200,
                    r#"{"newNonce":"https://x/n","newAccount":"https://x/a"}"#,
                ),
                2 => Reply::new(200, "not json"),
                _ => Reply::new(200, "{}"),
            })
        });
        let http = pinned_http(&cert);
        let rng = SystemRandom::new();
        let mut account = Account::from_key(key(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng));

        assert_eq!(
            Acme::new(&http, "", &mut account, &rng).err().unwrap(),
            "no directory in the job"
        );
        assert_eq!(
            Acme::new(&http, "http://127.0.0.1:1/dir", &mut account, &rng)
                .err()
                .unwrap(),
            "directory: not https://"
        );
        let err = Acme::new(&http, &directory, &mut account, &rng)
            .err()
            .unwrap();
        assert_eq!(err, format!("directory {directory}: HTTP 500"));
        let err = Acme::new(&http, &directory, &mut account, &rng)
            .err()
            .unwrap();
        assert_eq!(err, "directory: no newOrder");
        let err = Acme::new(&http, &directory, &mut account, &rng)
            .err()
            .unwrap();
        assert!(err.starts_with("JSON: "), "{err}");
        let err = Acme::new(&http, &directory, &mut account, &rng)
            .err()
            .unwrap();
        assert_eq!(err, "directory: no newNonce");
        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 4);
        assert!(
            seen.iter()
                .all(|r| r.method == "GET" && r.target == "/directory")
        );
    }

    #[test]
    fn issues_certificate_against_local_acme_server() {
        let (cert, config) = tls_parts();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let authority = listener.local_addr().unwrap().to_string();
        let origin = format!("https://{authority}");
        let directory = format!("{origin}/directory");
        let nonce_url = format!("{origin}/new-nonce");
        let account_url = format!("{origin}/new-account");
        let order_url = format!("{origin}/new-order");
        let account_id = format!("{origin}/acme/account/1");
        let order_id = format!("{origin}/acme/order/1");
        let authz_url = format!("{origin}/acme/authz/1");
        let challenge_url = format!("{origin}/acme/challenge/1");
        let finalize_url = format!("{origin}/acme/finalize/1");
        let cert_url = format!("{origin}/acme/cert/1");
        let tokens: Tokens = Arc::new(Mutex::new(HashMap::new()));
        let server_tokens = tokens.clone();
        let acct_for_server = account_id.clone();
        let server = std::thread::spawn(move || {
            serve_loop(listener, config, 9, move |req, i| match i {
                0 => {
                    assert_eq!(
                        (req.method.as_str(), req.target.as_str()),
                        ("GET", "/directory")
                    );
                    Reply::new(
                        200,
                        &format!(
                            r#"{{"newNonce":"{nonce_url}","newAccount":"{account_url}","newOrder":"{order_url}"}}"#
                        ),
                    )
                }
                1 => {
                    assert_eq!(
                        (req.method.as_str(), req.target.as_str()),
                        ("HEAD", "/new-nonce")
                    );
                    Reply::new(200, "").header("Replay-Nonce", "n1")
                }
                2 => {
                    assert_eq!(
                        (req.method.as_str(), req.target.as_str()),
                        ("POST", "/new-account")
                    );
                    let (protected, payload, sig) = signed_jws(req);
                    assert_eq!(protected.get("alg").and_then(J::str), Some("ES256"));
                    assert!(protected.get("jwk").is_some());
                    assert!(protected.get("kid").is_none());
                    assert_eq!(protected.get("nonce").and_then(J::str), Some("n1"));
                    assert_eq!(
                        protected.get("url").and_then(J::str),
                        Some(account_url.as_str())
                    );
                    assert_eq!(
                        std::str::from_utf8(&payload).unwrap(),
                        Account::account_payload(std::env::var("ACME_EMAIL").ok().as_deref())
                    );
                    assert_eq!(sig.len(), 64);
                    assert!(
                        req.header("Content-Type")
                            .is_some_and(|v| v.starts_with("application/jose+json"))
                    );
                    Reply::new(201, "{}")
                        .header("Location", &acct_for_server)
                        .header("Replay-Nonce", "n2")
                }
                3 => {
                    assert_eq!(
                        (req.method.as_str(), req.target.as_str()),
                        ("POST", "/new-order")
                    );
                    let (protected, payload, _) = signed_jws(req);
                    assert_eq!(
                        protected.get("kid").and_then(J::str),
                        Some(acct_for_server.as_str())
                    );
                    assert_eq!(protected.get("nonce").and_then(J::str), Some("n2"));
                    assert_eq!(
                        protected.get("url").and_then(J::str),
                        Some(order_url.as_str())
                    );
                    assert_eq!(
                        String::from_utf8(payload).unwrap(),
                        r#"{"identifiers":[{"type":"dns","value":"a.example.test"}]}"#
                    );
                    let body = format!(
                        r#"{{"status":"pending","finalize":"{finalize_url}","authorizations":["{authz_url}"]}}"#
                    );
                    Reply::new(201, &body)
                        .header("Location", &order_id)
                        .header("Replay-Nonce", "n3")
                }
                4 => {
                    assert_eq!(
                        (req.method.as_str(), req.target.as_str()),
                        ("POST", "/acme/authz/1")
                    );
                    let (protected, payload, _) = signed_jws(req);
                    assert_eq!(protected.get("nonce").and_then(J::str), Some("n3"));
                    assert!(payload.is_empty());
                    let body = format!(
                        r#"{{"identifier":{{"type":"dns","value":"a.example.test"}},"status":"pending","challenges":[{{"type":"http-01","url":"{challenge_url}","token":"tok12345"}}]}}"#
                    );
                    Reply::new(200, &body).header("Replay-Nonce", "n4")
                }
                5 => {
                    assert_eq!(
                        (req.method.as_str(), req.target.as_str()),
                        ("POST", "/acme/challenge/1")
                    );
                    let (protected, payload, _) = signed_jws(req);
                    assert_eq!(protected.get("nonce").and_then(J::str), Some("n4"));
                    assert_eq!(payload, b"{}");
                    let map = server_tokens.lock().unwrap();
                    let auth = map
                        .get("tok12345")
                        .unwrap_or_else(|| panic!("challenge token not published"));
                    assert!(auth.starts_with("tok12345."), "{auth}");
                    assert!(auth.len() > "tok12345.".len());
                    Reply::new(200, "{}").header("Replay-Nonce", "n5")
                }
                6 => {
                    assert_eq!(
                        (req.method.as_str(), req.target.as_str()),
                        ("POST", "/acme/authz/1")
                    );
                    let (protected, payload, _) = signed_jws(req);
                    assert_eq!(protected.get("nonce").and_then(J::str), Some("n5"));
                    assert!(payload.is_empty());
                    let body = format!(
                        r#"{{"identifier":{{"type":"dns","value":"a.example.test"}},"status":"valid","challenges":[{{"type":"http-01","url":"{challenge_url}","token":"tok12345"}}]}}"#
                    );
                    Reply::new(200, &body).header("Replay-Nonce", "n6")
                }
                7 => {
                    assert_eq!(
                        (req.method.as_str(), req.target.as_str()),
                        ("POST", "/acme/finalize/1")
                    );
                    let (protected, payload, _) = signed_jws(req);
                    assert_eq!(protected.get("nonce").and_then(J::str), Some("n6"));
                    let parsed = json(std::str::from_utf8(&payload).unwrap());
                    let csr = decode_url(parsed.get("csr").and_then(J::str).unwrap());
                    assert_eq!(csr.first(), Some(&0x30));
                    let body = format!(r#"{{"status":"valid","certificate":"{cert_url}"}}"#);
                    Reply::new(200, &body).header("Replay-Nonce", "n7")
                }
                8 => {
                    assert_eq!(
                        (req.method.as_str(), req.target.as_str()),
                        ("POST", "/acme/cert/1")
                    );
                    let (protected, payload, _) = signed_jws(req);
                    assert_eq!(protected.get("nonce").and_then(J::str), Some("n7"));
                    assert!(payload.is_empty());
                    Reply::new(
                        200,
                        "-----BEGIN CERTIFICATE-----\r\nQUJD\r\n-----END CERTIFICATE-----",
                    )
                    .header("Content-Type", "application/pem-certificate-chain")
                    .header("Replay-Nonce", "n8")
                }
                _ => unreachable!(),
            })
        });

        let http = pinned_http(&cert);
        let rng = SystemRandom::new();
        let mut account = Account::from_key(key(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng));
        let (chain, key_pem) = {
            let mut acme = Acme::new(&http, &directory, &mut account, &rng).unwrap();
            acme.issue(&[String::from("a.example.test")], &tokens)
                .unwrap()
        };
        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 9);
        assert_eq!(account.kid.as_deref(), Some(account_id.as_str()));
        assert!(tokens.lock().unwrap().is_empty());
        assert_eq!(
            chain,
            "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"
        );
        assert!(key_pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
        assert!(key_pem.ends_with("-----END PRIVATE KEY-----\n"));
        let body: String = key_pem
            .lines()
            .skip(1)
            .take_while(|l| !l.starts_with("-----END"))
            .collect();
        let der = wsos_manifest::keys::base64_decode(&body).unwrap();
        let leaf = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &der, &rng).unwrap();
        assert_eq!(leaf.public_key().as_ref().len(), 97);
    }

    #[test]
    fn post_retries_bad_nonce_and_propagates_problem_errors() {
        let (cert, config) = tls_parts();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let authority = listener.local_addr().unwrap().to_string();
        let origin = format!("https://{authority}");
        let server = std::thread::spawn(move || {
            serve_loop(listener, config, 3, |req, i| match i {
                0 => {
                    assert_eq!(
                        (req.method.as_str(), req.target.as_str()),
                        ("POST", "/order")
                    );
                    let (protected, _, _) = signed_jws(req);
                    assert_eq!(protected.get("nonce").and_then(J::str), Some("stale"));
                    assert!(protected.get("url").and_then(J::str).is_some_and(|u| {
                        u.starts_with("https://127.0.0.1:") && u.ends_with("/order")
                    }));
                    Reply::new(
                        400,
                        r#"{"type":"urn:ietf:params:acme:error:badNonce","detail":"stale"}"#,
                    )
                    .header("Replay-Nonce", "fresh1")
                }
                1 => {
                    assert_eq!(req.target, "/order");
                    let (protected, payload, _) = signed_jws(req);
                    assert_eq!(protected.get("nonce").and_then(J::str), Some("fresh1"));
                    assert!(
                        protected
                            .get("kid")
                            .and_then(J::str)
                            .is_some_and(|k| k.ends_with("/acct/1"))
                    );
                    assert_eq!(payload, b"payload");
                    Reply::new(200, "{}").header("Replay-Nonce", "fresh2")
                }
                _ => {
                    assert_eq!(req.target, "/fail");
                    let (protected, payload, _) = signed_jws(req);
                    assert_eq!(protected.get("nonce").and_then(J::str), Some("fresh2"));
                    assert!(payload.is_empty());
                    Reply::new(
                        403,
                        r#"{"type":"urn:ietf:params:acme:error:accountDoesNotExist","detail":"bad key"}"#,
                    )
                }
            })
        });

        let http = pinned_http(&cert);
        let rng = SystemRandom::new();
        let mut account = Account::from_key(key(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng));
        account.kid = Some(format!("{origin}/acct/1"));
        let mut acme = Acme {
            http: &http,
            acct: &mut account,
            rng: &rng,
            new_nonce: format!("{origin}/new-nonce"),
            new_account: format!("{origin}/new-account"),
            new_order: format!("{origin}/new-order"),
            nonce: Some("stale".into()),
            origin: origin.clone(),
        };
        let err = acme
            .post("https://evil.example/order", Some("{}"))
            .err()
            .unwrap();
        assert!(
            err.contains("address of the CA is not on") && err.contains("refused"),
            "{err}"
        );
        acme.nonce = Some("stale".into());
        let resp = acme
            .post(&format!("{origin}/order"), Some("payload"))
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(acme.nonce.as_deref(), Some("fresh2"));
        let err = acme
            .post_ok(&format!("{origin}/fail"), None, "certificate")
            .err()
            .unwrap();
        assert_eq!(
            err,
            "certificate: HTTP 403: urn:ietf:params:acme:error:accountDoesNotExist bad key"
        );
        assert!(acme.acct.kid.is_none(), "the next attempt makes an account");
        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 3);
        assert!(seen.iter().all(|r| {
            r.header("Content-Type")
                .is_some_and(|v| v.starts_with("application/jose+json"))
        }));
    }

    #[test]
    fn post_gives_up_after_three_bad_nonce_responses() {
        let (cert, config) = tls_parts();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let authority = listener.local_addr().unwrap().to_string();
        let origin = format!("https://{authority}");
        let server = std::thread::spawn(move || {
            serve_loop(listener, config, 6, |req, i| {
                if i % 2 == 0 {
                    assert_eq!(
                        (req.method.as_str(), req.target.as_str()),
                        ("HEAD", "/new-nonce")
                    );
                    Reply::new(200, "").header("Replay-Nonce", &format!("n{}", i / 2 + 1))
                } else {
                    assert_eq!(
                        (req.method.as_str(), req.target.as_str()),
                        ("POST", "/order")
                    );
                    let (protected, _, _) = signed_jws(req);
                    assert_eq!(
                        protected.get("nonce").and_then(J::str),
                        Some(format!("n{}", i / 2 + 1).as_str())
                    );
                    Reply::new(
                        400,
                        r#"{"type":"urn:ietf:params:acme:error:badNonce","detail":"again"}"#,
                    )
                }
            })
        });
        let http = pinned_http(&cert);
        let rng = SystemRandom::new();
        let mut account = Account::from_key(key(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng));
        account.kid = Some(format!("{origin}/acct/1"));
        let mut acme = Acme {
            http: &http,
            acct: &mut account,
            rng: &rng,
            new_nonce: format!("{origin}/new-nonce"),
            new_account: format!("{origin}/new-account"),
            new_order: format!("{origin}/new-order"),
            nonce: None,
            origin: origin.clone(),
        };
        let url = format!("{origin}/order");
        let err = acme.post(&url, None).err().unwrap();
        assert_eq!(err, format!("{url}: badNonce three times"));
        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 6);
        let methods: Vec<_> = seen.iter().map(|r| r.method.as_str()).collect();
        assert_eq!(methods, ["HEAD", "POST", "HEAD", "POST", "HEAD", "POST"]);
    }

    fn acme_for<'a>(
        http: &'a Http,
        origin: &str,
        acct: &'a mut Account,
        rng: &'a SystemRandom,
    ) -> Acme<'a> {
        Acme {
            http,
            acct,
            rng,
            new_nonce: format!("{origin}/new-nonce"),
            new_account: format!("{origin}/new-account"),
            new_order: format!("{origin}/new-order"),
            nonce: None,
            origin: origin.to_string(),
        }
    }

    #[test]
    fn daemon_reads_port_reports_missing_job_and_tracks_backoff() {
        assert_eq!(
            listen_port(&|key| (key == "PORT").then(|| "8443".to_string())),
            8443
        );
        assert_eq!(
            listen_port(&|key| (key == "PORT").then(|| "bad".to_string())),
            3900
        );
        assert_eq!(listen_port(&|_| None), 3900);

        let root = temp_dir("daemon");
        let status = root.join("status");
        let account_dir = root.join("account");
        let account_file = account_dir.join("account.pk8");
        let http = Http::new("fixture", rustls::RootCertStore::empty()).unwrap();
        let tokens: Tokens = Arc::new(Mutex::new(HashMap::new()));
        let mut daemon = Daemon::with_paths(
            http,
            tokens,
            status.to_str().unwrap(),
            account_dir.to_str().unwrap(),
            account_file.to_str().unwrap(),
        );
        daemon.tick();
        assert!(daemon.backoff.is_empty());
        let idle_now = Instant::now();
        assert_eq!(daemon.wait_until(idle_now), idle_now + IDLE);

        daemon.backoff.insert(
            "stale.test".into(),
            (1, Instant::now() + Duration::from_secs(60)),
        );
        daemon.wake = true;
        daemon.tick();
        assert!(daemon.backoff.is_empty());
        assert!(!daemon.wake);

        std::fs::write(
            &status,
            "directory http://127.0.0.1:1/dir\n\
             server a.test due\n\
             name a.test\n\
             server b.test\n\
             name b.test\n",
        )
        .unwrap();
        daemon.tick();
        assert!(account_file.is_file());
        let entry = daemon.backoff.get("a.test").unwrap();
        assert_eq!(entry.0, 1);
        let left = entry.1.duration_since(Instant::now());
        assert!(
            left > Duration::from_secs(800) && left <= Duration::from_secs(900),
            "{left:?}"
        );
        assert!(!daemon.backoff.contains_key("b.test"));

        // Заказы за три часа кончились: ни одной попытки до их срока.
        let made = Instant::now();
        daemon.orders = std::iter::repeat_n(made, ORDERS_MOST).collect();
        daemon.backoff.clear();
        daemon.tick();
        assert!(daemon.backoff.is_empty());
        assert_eq!(daemon.wait_until(made), made + IDLE);
        let late = made + ORDERS_WINDOW - Duration::from_secs(1);
        assert_eq!(daemon.wait_until(late), made + ORDERS_WINDOW);
        assert_eq!(daemon.next_order(late), Some(made + ORDERS_WINDOW));
        assert_eq!(daemon.next_order(made + ORDERS_WINDOW), None);
        assert!(daemon.orders.is_empty());
        daemon.tick();
        let entry = daemon.backoff.get("a.test").unwrap();
        let now = Instant::now();
        assert_eq!(daemon.wait_until(now), entry.1);
        let first_until = entry.1;

        // В паузе повторная попытка не запускается.
        daemon.tick();
        assert_eq!(daemon.backoff.get("a.test").unwrap().0, 1);

        // SIGHUP сбрасывает паузы и повторяет выпуск с первой паузой.
        daemon.wake = true;
        daemon.tick();
        let entry = daemon.backoff.get("a.test").unwrap();
        assert_eq!(entry.0, 1);
        assert!(entry.1 > first_until);
        let left = entry.1.duration_since(Instant::now());
        assert!(
            left > Duration::from_secs(800) && left <= Duration::from_secs(900),
            "{left:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn account_requires_nonce_location_and_reports_http_failures() {
        let (cert, config) = tls_parts();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let authority = listener.local_addr().unwrap().to_string();
        let origin = format!("https://{authority}");
        let account_url = format!("{origin}/acct/7");
        let server_account_url = account_url.clone();
        let server = std::thread::spawn(move || {
            serve_loop(listener, config, 4, move |req, i| match i {
                0 => {
                    assert_eq!(
                        (req.method.as_str(), req.target.as_str()),
                        ("HEAD", "/new-nonce")
                    );
                    Reply::new(200, "")
                }
                1 => {
                    assert_eq!(
                        (req.method.as_str(), req.target.as_str()),
                        ("POST", "/new-account")
                    );
                    Reply::new(500, "boom").header("Replay-Nonce", "n")
                }
                2 => {
                    assert_eq!(req.target, "/new-account");
                    Reply::new(201, "{}").header("Replay-Nonce", "n")
                }
                _ => {
                    assert_eq!(req.target, "/new-account");
                    Reply::new(201, "{}")
                        .header("Replay-Nonce", "n")
                        .header("Location", &server_account_url)
                }
            })
        });
        let http = pinned_http(&cert);
        let rng = SystemRandom::new();
        let mut account = Account::from_key(key(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng));
        let mut acme = acme_for(&http, &origin, &mut account, &rng);
        let url = acme.new_account.clone();
        assert_eq!(
            acme.post(&url, None).err().unwrap(),
            "newNonce: no Replay-Nonce"
        );
        acme.nonce = Some("n".into());
        assert_eq!(acme.account().err().unwrap(), "newAccount: HTTP 500: boom");
        acme.nonce = Some("n".into());
        assert_eq!(acme.account().err().unwrap(), "newAccount: no Location");
        acme.nonce = Some("n".into());
        acme.account().unwrap();
        acme.account().unwrap();
        drop(acme);
        assert_eq!(account.kid.as_deref(), Some(account_url.as_str()));
        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 4);
    }

    #[test]
    fn a_deactivated_account_gets_a_new_key() {
        let (cert, config) = tls_parts();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let authority = listener.local_addr().unwrap().to_string();
        let origin = format!("https://{authority}");
        let base = origin.clone();
        // Каждая попытка читает каталог и берёт nonce.
        let server = std::thread::spawn(move || {
            serve_loop(listener, config, 12, move |req, _| {
                let reply = match req.target.as_str() {
                    "/dir" => Reply::new(
                        200,
                        &format!(
                            r#"{{"newNonce":"{base}/nonce","newAccount":"{base}/account","newOrder":"{base}/order"}}"#
                        ),
                    ),
                    "/nonce" => Reply::new(200, ""),
                    "/order" => Reply::new(
                        401,
                        r#"{"type":"urn:ietf:params:acme:error:unauthorized","detail":"Account is not valid, has status \"deactivated\""}"#,
                    ),
                    _ => Reply::new(
                        403,
                        r#"{"type":"urn:ietf:params:acme:error:unauthorized","detail":"An account with the provided public key exists but is deactivated"}"#,
                    ),
                };
                reply.header("Replay-Nonce", "n")
            })
        });
        let dir = temp_dir("deactivated");
        let path = dir.join("account.pk8");
        let http = pinned_http(&cert);
        let mut daemon = Daemon::with_paths(
            http,
            Arc::new(Mutex::new(HashMap::new())),
            "unused",
            dir.to_str().unwrap(),
            path.to_str().unwrap(),
        );
        let names = [String::from("a.example.test")];
        let directory = format!("{origin}/dir");
        let mut account = Account::load_at(dir.to_str().unwrap(), path.to_str().unwrap(), &daemon.rng).unwrap();
        account.kid = Some(format!("{origin}/acct/1"));
        daemon.account = Some(account);
        let first = std::fs::read(&path).unwrap();
        // Отказ по адресу записи: ключ ещё прежний, адрес забыт.
        assert!(daemon.issue(&directory, &names).is_err());
        assert!(daemon.account.as_ref().unwrap().kid.is_none());
        assert_eq!(std::fs::read(&path).unwrap(), first);
        // Отказ по ключу: он отложен.
        assert!(daemon.issue(&directory, &names).is_err());
        assert!(daemon.account.is_none() && !path.exists());
        assert_eq!(std::fs::read(dir.join("account.pk8.deactivated")).unwrap(), first);
        // Следующая попытка идёт с новым ключом.
        assert!(daemon.issue(&directory, &names).is_err());
        assert_ne!(std::fs::read(dir.join("account.pk8.deactivated")).unwrap(), first);
        // Запросов — 3 на попытку; остальные три закрывают сервер.
        for _ in 0..3 {
            let _ = ask(&daemon.http, "GET", &directory, None);
        }
        assert_eq!(server.join().unwrap().len(), 12);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn issue_reports_order_and_finalize_failures() {
        let (cert, config) = tls_parts();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let authority = listener.local_addr().unwrap().to_string();
        let origin = format!("https://{authority}");
        let order_url = format!("{origin}/order/1");
        let finalize_url = format!("{origin}/finalize/1");
        let order_body = format!(r#"{{"finalize":"{finalize_url}","authorizations":[]}}"#);
        let server_order_url = order_url.clone();
        let server = std::thread::spawn(move || {
            serve_loop(listener, config, 11, move |req, i| {
                let target = match i {
                    5 | 7 | 9 => "/finalize/1",
                    10 => "/order/1",
                    _ => "/new-order",
                };
                assert_eq!(req.method, "POST");
                assert_eq!(req.target, target);
                match i {
                    0 => Reply::new(500, "down").header("Replay-Nonce", "n"),
                    1 => Reply::new(201, "{}").header("Replay-Nonce", "n"),
                    2 => Reply::new(201, "not json")
                        .header("Location", &server_order_url)
                        .header("Replay-Nonce", "n"),
                    3 => Reply::new(201, "{}")
                        .header("Location", &server_order_url)
                        .header("Replay-Nonce", "n"),
                    4 | 6 | 8 => Reply::new(201, &order_body)
                        .header("Location", &server_order_url)
                        .header("Replay-Nonce", "n"),
                    5 => Reply::new(500, "reject").header("Replay-Nonce", "n"),
                    7 => Reply::new(200, r#"{"status":"invalid","error":{"detail":"dns fail"}}"#)
                        .header("Replay-Nonce", "n"),
                    9 => Reply::new(200, r#"{"status":"processing"}"#).header("Replay-Nonce", "n"),
                    _ => Reply::new(
                        200,
                        r#"{"status":"invalid","error":{"detail":"cancelled"}}"#,
                    )
                    .header("Replay-Nonce", "n"),
                }
            })
        });
        let http = pinned_http(&cert);
        let rng = SystemRandom::new();
        let mut account = Account::from_key(key(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng));
        account.kid = Some(format!("{origin}/acct/1"));
        let mut acme = acme_for(&http, &origin, &mut account, &rng);
        let names = [String::from("a.example.test")];
        let tokens: Tokens = Arc::new(Mutex::new(HashMap::new()));
        for (call, expected) in ["newOrder: HTTP 500: down", "newOrder: no Location"]
            .into_iter()
            .enumerate()
        {
            acme.nonce = Some("n".into());
            assert_eq!(
                acme.issue(&names, &tokens).unwrap_err(),
                expected,
                "call {call}"
            );
        }
        acme.nonce = Some("n".into());
        let err = acme.issue(&names, &tokens).unwrap_err();
        assert!(err.starts_with("JSON: "), "{err}");
        for expected in [
            "order: no finalize",
            "finalize: HTTP 500: reject",
            "order invalid: dns fail",
            "order invalid: cancelled",
        ] {
            acme.nonce = Some("n".into());
            assert_eq!(acme.issue(&names, &tokens).unwrap_err(), expected);
        }
        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 11);
    }

    #[test]
    fn finish_rejects_bad_certificate_responses() {
        let (cert, config) = tls_parts();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let authority = listener.local_addr().unwrap().to_string();
        let origin = format!("https://{authority}");
        let order_url = format!("{origin}/order/1");
        let finalize_url = format!("{origin}/finalize/1");
        let cert_url = format!("{origin}/cert/1");
        let order_body = format!(r#"{{"finalize":"{finalize_url}","authorizations":[]}}"#);
        let server_order = order_url.clone();
        let server_cert = cert_url.clone();
        let server = std::thread::spawn(move || {
            serve_loop(listener, config, 8, move |req, i| {
                assert_eq!(req.method, "POST");
                match i {
                    0 | 3 | 6 => {
                        assert_eq!(req.target, "/new-order");
                        Reply::new(201, &order_body)
                            .header("Location", &server_order)
                            .header("Replay-Nonce", "n")
                    }
                    1 | 4 => {
                        assert_eq!(req.target, "/finalize/1");
                        Reply::new(
                            200,
                            &format!(r#"{{"status":"valid","certificate":"{server_cert}"}}"#),
                        )
                        .header("Replay-Nonce", "n")
                    }
                    2 => {
                        assert_eq!(req.target, "/cert/1");
                        Reply {
                            status: 200,
                            headers: vec![("Replay-Nonce".to_string(), "n".to_string())],
                            body: vec![0xff, 0xfe],
                        }
                    }
                    5 => {
                        assert_eq!(req.target, "/cert/1");
                        Reply::new(200, "not a pem").header("Replay-Nonce", "n")
                    }
                    _ => {
                        assert_eq!(req.target, "/finalize/1");
                        Reply::new(200, r#"{"status":"valid"}"#).header("Replay-Nonce", "n")
                    }
                }
            })
        });
        let http = pinned_http(&cert);
        let rng = SystemRandom::new();
        let mut account = Account::from_key(key(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng));
        account.kid = Some(format!("{origin}/acct/1"));
        let mut acme = acme_for(&http, &origin, &mut account, &rng);
        let names = [String::from("a.example.test")];
        let tokens: Tokens = Arc::new(Mutex::new(HashMap::new()));
        for expected in [
            "certificate: not text",
            "certificate: no PEM",
            "order: no certificate",
        ] {
            acme.nonce = Some("n".into());
            assert_eq!(acme.issue(&names, &tokens).unwrap_err(), expected);
        }
        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 8);
    }

    #[test]
    fn authorize_handles_valid_skips_and_errors() {
        let (cert, config) = tls_parts();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let authority = listener.local_addr().unwrap().to_string();
        let origin = format!("https://{authority}");
        let challenge_url = format!("{origin}/challenge/1");
        let server_challenge = challenge_url.clone();
        let server = std::thread::spawn(move || {
            serve_loop(listener, config, 14, move |req, i| {
                assert_eq!(req.method, "POST");
                let challenge_req = matches!(i, 6 | 8 | 11);
                assert_eq!(
                    req.target,
                    if challenge_req {
                        "/challenge/1"
                    } else {
                        "/authz/1"
                    }
                );
                match i {
                    0 => Reply::new(
                        200,
                        r#"{"identifier":{"value":"skip.test"},"status":"valid"}"#,
                    )
                    .header("Replay-Nonce", "n"),
                    1 => Reply::new(
                        200,
                        r#"{"identifier":{"value":"a.test"},"status":"pending","challenges":[{"type":"dns-01"}]}"#,
                    )
                    .header("Replay-Nonce", "n"),
                    2 => Reply::new(
                        200,
                        r#"{"identifier":{"value":"a.test"},"status":"pending","challenges":[{"type":"http-01"}]}"#,
                    )
                    .header("Replay-Nonce", "n"),
                    3 => Reply::new(
                        200,
                        r#"{"identifier":{"value":"a.test"},"status":"pending","challenges":[{"type":"http-01","token":"t"}]}"#,
                    )
                    .header("Replay-Nonce", "n"),
                    4 => Reply::new(500, "down").header("Replay-Nonce", "n"),
                    5 => Reply::new(
                        200,
                        &format!(
                            r#"{{"identifier":{{"value":"a.test"}},"status":"pending","challenges":[{{"type":"http-01","token":"tok6","url":"{server_challenge}"}}]}}"#
                        ),
                    )
                    .header("Replay-Nonce", "n"),
                    6 => Reply::new(500, "nope").header("Replay-Nonce", "n"),
                    7 => Reply::new(
                        200,
                        &format!(
                            r#"{{"identifier":{{"value":"a.test"}},"status":"pending","challenges":[{{"type":"http-01","token":"tok7","url":"{server_challenge}"}}]}}"#
                        ),
                    )
                    .header("Replay-Nonce", "n"),
                    8 | 11 => Reply::new(200, "{}").header("Replay-Nonce", "n"),
                    9 => Reply::new(
                        200,
                        r#"{"identifier":{"value":"a.test"},"status":"invalid","challenges":[{"type":"http-01","error":{"detail":"bad token"}}]}"#,
                    )
                    .header("Replay-Nonce", "n"),
                    10 => Reply::new(
                        200,
                        &format!(
                            r#"{{"identifier":{{"value":"a.test"}},"status":"pending","challenges":[{{"type":"http-01","token":"tok8","url":"{server_challenge}"}}]}}"#
                        ),
                    )
                    .header("Replay-Nonce", "n"),
                    12 => Reply::new(200, r#"{"status":"processing"}"#)
                        .header("Replay-Nonce", "n"),
                    _ => Reply::new(
                        200,
                        r#"{"identifier":{"value":"a.test"},"status":"valid"}"#,
                    )
                    .header("Replay-Nonce", "n"),
                }
            })
        });
        let http = pinned_http(&cert);
        let rng = SystemRandom::new();
        let mut account = Account::from_key(key(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng));
        account.kid = Some(format!("{origin}/acct/1"));
        let mut acme = acme_for(&http, &origin, &mut account, &rng);
        let authz = [format!("{origin}/authz/1")];
        let tokens: Tokens = Arc::new(Mutex::new(HashMap::new()));

        let mut placed = Vec::new();
        acme.nonce = Some("n".into());
        acme.authorize(&authz, &tokens, &mut placed).unwrap();
        assert!(placed.is_empty());

        for expected in [
            "a.test: no http-01 challenge",
            "challenge: no token",
            "challenge: no url",
            "authorization: HTTP 500: down",
        ] {
            let mut placed = Vec::new();
            acme.nonce = Some("n".into());
            assert_eq!(
                acme.authorize(&authz, &tokens, &mut placed).unwrap_err(),
                expected
            );
            assert!(placed.is_empty());
        }

        let mut placed = Vec::new();
        acme.nonce = Some("n".into());
        assert_eq!(
            acme.authorize(&authz, &tokens, &mut placed).unwrap_err(),
            "challenge: HTTP 500: nope"
        );
        assert_eq!(placed, ["tok6"]);
        assert!(tokens.lock().unwrap().contains_key("tok6"));

        let mut placed = Vec::new();
        acme.nonce = Some("n".into());
        assert_eq!(
            acme.authorize(&authz, &tokens, &mut placed).unwrap_err(),
            "a.test: authorization invalid: bad token"
        );
        assert_eq!(placed, ["tok7"]);

        let mut placed = Vec::new();
        acme.nonce = Some("n".into());
        acme.authorize(&authz, &tokens, &mut placed).unwrap();
        assert_eq!(placed, ["tok8"]);
        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 14);
    }

    #[test]
    fn daemon_tick_issues_and_hands_certificate_to_kernel() {
        let (cert, config) = tls_parts();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let authority = listener.local_addr().unwrap().to_string();
        let origin = format!("https://{authority}");
        let directory = format!("{origin}/directory");
        let nonce_url = format!("{origin}/new-nonce");
        let account_url = format!("{origin}/new-account");
        let order_url = format!("{origin}/new-order");
        let order_id = format!("{origin}/order/1");
        let authz_url = format!("{origin}/authz/1");
        let challenge_url = format!("{origin}/challenge/1");
        let finalize_url = format!("{origin}/finalize/1");
        let cert_url = format!("{origin}/cert/1");
        let tokens: Tokens = Arc::new(Mutex::new(HashMap::new()));
        let server_tokens = tokens.clone();
        let server_origin = origin.clone();
        let server = std::thread::spawn(move || {
            serve_loop(listener, config, 8, move |req, i| {
                let targets = [
                    ("GET", "/directory"),
                    ("HEAD", "/new-nonce"),
                    ("POST", "/new-order"),
                    ("POST", "/authz/1"),
                    ("POST", "/challenge/1"),
                    ("POST", "/authz/1"),
                    ("POST", "/finalize/1"),
                    ("POST", "/cert/1"),
                ];
                assert_eq!((req.method.as_str(), req.target.as_str()), targets[i]);
                match i {
                    0 => Reply::new(
                        200,
                        &format!(
                            r#"{{"newNonce":"{nonce_url}","newAccount":"{account_url}","newOrder":"{order_url}"}}"#
                        ),
                    ),
                    1 => Reply::new(200, "").header("Replay-Nonce", "n1"),
                    2 => Reply::new(
                        201,
                        &format!(
                            r#"{{"status":"pending","finalize":"{finalize_url}","authorizations":["{authz_url}"]}}"#
                        ),
                    )
                    .header("Location", &order_id)
                    .header("Replay-Nonce", "n2"),
                    3 => Reply::new(
                        200,
                        &format!(
                            r#"{{"identifier":{{"type":"dns","value":"edge.example.test"}},"status":"pending","challenges":[{{"type":"http-01","url":"{challenge_url}","token":"tok"}}]}}"#
                        ),
                    )
                    .header("Replay-Nonce", "n3"),
                    4 => {
                        let map = server_tokens.lock().unwrap();
                        assert!(map.get("tok").is_some_and(|v| v.starts_with("tok.")));
                        Reply::new(200, "{}").header("Replay-Nonce", "n4")
                    }
                    5 => Reply::new(
                        200,
                        r#"{"identifier":{"type":"dns","value":"edge.example.test"},"status":"valid"}"#,
                    )
                    .header("Replay-Nonce", "n5"),
                    6 => Reply::new(
                        200,
                        &format!(r#"{{"status":"valid","certificate":"{cert_url}"}}"#),
                    )
                    .header("Replay-Nonce", "n6"),
                    _ => {
                        assert!(req.target.starts_with('/'));
                        Reply::new(
                            200,
                            "-----BEGIN CERTIFICATE-----\r\nQUJD\r\n-----END CERTIFICATE-----",
                        )
                        .header("Replay-Nonce", "n7")
                    }
                }
            })
        });
        let _ = server_origin;
        let root = temp_dir("daemon-issue");
        let status = root.join("status");
        let account_file = root.join("account.pk8");
        std::fs::write(
            &status,
            format!(
                "directory {directory}\n\
                 server edge.example.test due\n\
                 name edge.example.test\n"
            ),
        )
        .unwrap();
        let http = pinned_http(&cert);
        let rng = SystemRandom::new();
        let mut account = Account::from_key(key(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng));
        account.kid = Some(format!("{origin}/acct/1"));
        let mut daemon = Daemon::with_paths(
            http,
            tokens.clone(),
            status.to_str().unwrap(),
            root.to_str().unwrap(),
            account_file.to_str().unwrap(),
        );
        daemon.account = Some(account);
        daemon.tick();
        let written = std::fs::read_to_string(&status).unwrap();
        assert!(
            written.starts_with(
                "server edge.example.test\n-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\n"
            ),
            "{written}"
        );
        let entry = daemon.backoff.get("edge.example.test").unwrap();
        assert_eq!(entry.0, 0);
        let now = Instant::now();
        assert_eq!(daemon.wait_until(now), entry.1);
        assert!(tokens.lock().unwrap().is_empty());

        let written = written.clone();
        daemon.tick();
        assert_eq!(std::fs::read_to_string(&status).unwrap(), written);
        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 8);
        let _ = std::fs::remove_dir_all(&root);
    }
}
