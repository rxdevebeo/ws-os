//! SSH-сервер консоли ядра (порт `ssh_port` манифеста).
//!
//! Протокол с клиентом — в процессе кольца 3 (`sshd`, библиотека sunset), по
//! одному на соединение: разбор пакетов анонимного клиента в ядре не идёт.
//! Процесс получает байты соединения каналом, сети и файлов у него нет
//! (профиль `wsos_manifest::Profile::ssh`). В ядре остаётся:
//! - приём соединений, лимиты на адрес, закрытие TCP;
//! - закрытый ключ хоста и решение о входе: подпись клиента ядро проверяет
//!   само, слову процесса не верит (`wsos_sshmon::Monitor`);
//! - консоль (`console.rs`): команда принимается только после такого входа.
//!
//! Вход только по ключу ed25519, паролей нет. Ключи входа и ключ хоста — из
//! образа (секреты или сборка, `tools/build.sh`), а чего в нём нет — машина
//! берёт при первой загрузке сама (`firstboot.rs`).
//! Без ключей входа или без источника случайных чисел SSH не запускается.
//!
//! Время до входа и число попыток ограничивает этот модуль:
//! `config::SSH_AUTH_TIMEOUT_MS` и `SSH_MAX_AUTH_FAILURES`. Лимиты на IP
//! и тайм-аут рукопожатия TCP действуют, как и для HTTP (отдельный пул сокетов).
//!
//! В сеансе один канал: интерактивная консоль (`ssh host`) или одна команда
//! (`ssh host metrics`). Команды — в `console.rs`.
//!
//! Завершение: процесс закрывает канал с кодом выхода (`exit-status`, EOF,
//! CLOSE), клиент после этого сам закрывает соединение. Что бы ни случилось с
//! сеансом, процесс завершается вместе с ним.

use wsos_manifest::hardware::Stamp;
use crate::net::pipe::{self, End};
use crate::net::tcp::{self, TcpConn};
use crate::timer::sleep_ms;
use crate::{config, console, metrics, rng};
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use core::future::poll_fn;
use core::net::IpAddr;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Poll, Waker};
use embassy_futures::select::{Either, Either3, Either4, select, select3, select4};
use picoserve::io::{Read, Socket, Write};
use smoltcp::iface::SocketHandle;
use wsos_sshmon::seats::{Enter, Limited, Seats};
use wsos_sshmon::{HEADER, MAX_PAYLOAD, Monitor, Reply, Request, Step};
use wsos_vault::Zeroizing;

/// Ключ хоста (32 байта зерна ed25519) и разрешённые ключи (по 32 байта),
/// в шестнадцатеричном виде. Ключ хоста — из секретов развёртывания
/// (`secrets.rs`, файл `ssh/host_ed25519`; находка 17), встроенный при
/// сборке — только запасной для локальных сборок. Разрешённые ключи —
/// открытые, задаются при сборке.
pub const HOST_KEY: Option<&str> = option_env!("WSOS_SSH_HOST_KEY");
const AUTHORIZED_KEYS: Option<&str> = option_env!("WSOS_SSH_AUTHORIZED_KEYS");

/// Имена тех же ключей в передаче ядру выпуска (`chain.rs`).
const CHAIN_HOST_KEY: &str = "chain/host-key";
const CHAIN_AUTHORIZED_KEYS: &str = "chain/authorized-keys";

/// Встроенные ключи — всегда от ядра образа: у ядра выпуска свои могли быть
/// от сборочной машины.
pub fn built_in() -> impl Iterator<Item = (&'static str, &'static str)> {
    [(CHAIN_HOST_KEY, HOST_KEY), (CHAIN_AUTHORIZED_KEYS, AUTHORIZED_KEYS)]
        .into_iter()
        .filter_map(|(name, value)| Some((name, value?)))
}

fn built(name: &str) -> Option<&'static str> {
    match crate::chain::handoff() {
        Some(a) => core::str::from_utf8(crate::secrets::find(a, name)?).ok(),
        None => built_in().find(|(n, _)| *n == name).map(|(_, v)| v),
    }
}

pub fn hex32(s: &str) -> Option<[u8; 32]> {
    let s = s.trim().as_bytes();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in s.chunks(2).enumerate() {
        let digit = |c: u8| (c as char).to_digit(16);
        out[i] = (digit(pair[0])? * 16 + digit(pair[1])?) as u8;
    }
    Some(out)
}

/// Ключ хоста образа. Испорченный секрет — ошибка: своим ключом машина его
/// молча не заменяет.
fn host_seed() -> Result<Option<([u8; 32], &'static str)>, ()> {
    if let Some(seed) = crate::secrets::get("ssh/host_ed25519") {
        let seed = core::str::from_utf8(seed).ok().and_then(hex32);
        if seed.is_none() {
            log!("ssh", "secrets: ssh/host_ed25519 is not 64 hex digits");
        }
        return seed.map(|s| Some((s, "secrets of the image"))).ok_or(());
    }
    // Встроенный тоже лежит в образе открыто: с запечатанным ключом
    // хранилища машина делает свой.
    if crate::vaultkey::enforced() {
        return Ok(None);
    }
    Ok(built(CHAIN_HOST_KEY)
        .and_then(hex32)
        .map(|s| (s, "built in")))
}

/// Закрытый ключ хоста (зерно), когда приём соединений начат.
static SEED: crate::sync::IrqMutex<Option<Zeroizing<[u8; 32]>>> =
    crate::sync::IrqMutex::new("ssh-host-seed", None);
/// Открытый ключ хоста и откуда он: для команды `keys`.
static HOST: crate::sync::IrqMutex<Option<([u8; 32], &'static str)>> =
    crate::sync::IrqMutex::new("ssh-host", None);

pub fn host_key() -> Option<([u8; 32], &'static str)> {
    *HOST.lock()
}

/// Ключи образа; действующие (с изменениями с консоли) — `keys.rs`.
/// Встроенные при сборке и из секретов образа: `ssh/authorized_keys` —
/// строки `authorized_keys` (общее ядро образа `wsos-dev` собрано без ключей,
/// ключ разработчика приходит в его ramdisk). Секреты выпуска не читаются
/// (`release.rs`), так что ключ этим путём добавляет только сборщик образа.
/// Строки с правами, сроком и адресами здесь не принимаются: ключи образа —
/// ключи администратора, остальное задаёт команда `key add`.
pub fn image_keys() -> wsos_manifest::keys::Keys {
    let built: Vec<[u8; 32]> = built(CHAIN_AUTHORIZED_KEYS)
        .map(|list| list.split(',').filter_map(hex32).collect())
        .unwrap_or_default();
    let mut keys = wsos_manifest::keys::Keys::from_image(&built);
    if let Some(text) = crate::secrets::get("ssh/authorized_keys") {
        for line in String::from_utf8_lossy(text).lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match wsos_manifest::keys::Key::parse(line) {
                Ok(k) if k.permanent() => keys.add_image(&k),
                Ok(_) => log!(
                    "ssh",
                    "secrets: ssh/authorized_keys: role=, can=, expires= and from= are not taken from secrets: skipped"
                ),
                Err(e) => log!("ssh", "secrets: ssh/authorized_keys: {e}"),
            }
        }
    }
    keys
}

/// Ключи входа с тома, когда ключ хранилища открылся во время работы. `owner` —
/// ключ сеанса, который его открыл.
pub fn reload_keys(owner: Option<[u8; 32]>) {
    let image = image_keys();
    if !image.keys.is_empty() {
        crate::keys::init(image);
        // Список отзывов пропал: при загрузке SSH не включился бы вовсе.
        if crate::volume::lost_login().is_some()
            && let Some(owner) = owner
        {
            crate::keys::only(&owner);
        }
    } else if let Some(keys) = crate::firstboot::saved_keys() {
        crate::keys::init(keys);
    } else if crate::volume::lost_login().is_some() {
        // Ключ, взятый у источников, пока машина была заперта.
        crate::keys::init(image);
    } else {
        crate::keys::reload();
    }
    crate::keylimits::init();
    // Список знакомых адресов зашифрован тем же ключом: иначе следующий вход
    // записал бы поверх него короткий.
    load_known();
}

/// Запускает SSH: сразу, если все ключи уже есть, иначе — когда их добудет
/// `firstboot.rs`.
pub fn spawn() {
    let image = image_keys();
    let own = !image.keys.is_empty();
    crate::keys::init(if own {
        image
    } else {
        crate::firstboot::saved_keys().unwrap_or_default()
    });
    crate::keylimits::init();
    crate::proposals::resume();
    if !rng::ready() {
        log!("ssh", "disabled: no entropy source");
        return;
    }
    let Ok(host) = host_seed() else {
        log!("ssh", "disabled: bad host key in secrets");
        return;
    };
    let sources = crate::apps::get().map_or(&[][..], |m| &m.ssh_keys);
    if own && !sources.is_empty() {
        log!("ssh", "ssh_keys is not used: the image has login keys");
    }
    if crate::keys::count() == 0 && sources.is_empty() {
        log!(
            "ssh",
            "disabled: no login keys in the image and no ssh_keys in the manifest"
        );
        return;
    }
    // Источники первой загрузки отвечают кому угодно, а в пропавшем файле мог
    // быть отзыв ключа образа.
    if let Some(names) = crate::volume::lost_login() {
        log!(
            "ssh",
            "ERROR: disabled: login keys on the volume are lost ({names}): restore the volume, or boot an image with login keys and a new rules_reset"
        );
        return;
    }
    let host = host.or_else(crate::firstboot::saved_host);
    match host {
        Some((seed, origin)) if crate::keys::count() > 0 => start(&seed, origin),
        _ => crate::executor::spawn(crate::firstboot::run(sources, host)),
    }
}

/// Начинает приём соединений.
pub fn start(seed: &[u8; 32], origin: &'static str) {
    if SEED.lock().replace(Zeroizing::new(*seed)).is_some() {
        return;
    }
    load_known();
    let public = wsos_vault::ed25519_public(seed);
    *HOST.lock() = Some((public, origin));
    tcp::init_pool_with_limit(
        config::SSH_MAX_SESSIONS + config::SSH_BACKLOG,
        config::ssh_port(),
        config::SSH_TCP_RX_BUFFER,
        config::SSH_TCP_TX_BUFFER,
        config::SSH_PER_IP_MAX_CONNECTIONS,
        tcp::Listen::Any,
    );
    for slot in 0..config::SSH_MAX_SESSIONS {
        crate::executor::spawn(session_slot(slot));
    }
    crate::executor::spawn(crate::keys::watch());
    if crate::apps::get().is_none_or(|m| m.ssh_allow.is_empty()) {
        log!(
            "ssh",
            "port {} is open to every address: ssh_allow in the manifest narrows it",
            config::ssh_port()
        );
    }
    log!(
        "ssh",
        "listening on port {}, {} sessions, host key ed25519 {} ({origin}), {} authorized keys",
        config::ssh_port(),
        config::SSH_MAX_SESSIONS,
        crate::keys::fingerprint(&public),
        crate::keys::count()
    );
}

async fn session_slot(slot: usize) {
    loop {
        let mut conn = TcpConn::accept(config::ssh_port()).await;
        metrics::SSH_CONNECTIONS.inc();
        metrics::SSH_ACTIVE.inc();
        let result = session(&mut conn).await;
        if let Err(reason) = result {
            log!("ssh", "slot {slot}: session ended: {reason}");
        }
        conn.release();
        metrics::SSH_ACTIVE.sub(1);
    }
}

/// Что клиент попросил в канале.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Shell,
    Exec,
}

/// Общее состояние сеанса между запросами процесса и консолью (одна задача).
struct State {
    authenticated: Cell<bool>,
    failures: Cell<u32>,
    /// Режим и команда (для exec), когда клиент их прислал.
    started: RefCell<Option<(Mode, String)>>,
    /// Консоль ждёт `started`: её будит обработчик запросов.
    waiting: RefCell<Option<Waker>>,
    pty: Cell<bool>,
    /// Адрес клиента (консоль: не закрыть себе SSH изменением правил).
    peer: Option<IpAddr>,
    /// Ключ входа: отзыв обрывает сеанс.
    key: Cell<Option<[u8; 32]>>,
    /// Права ключа при входе: их смена обрывает сеанс.
    rights: Cell<Option<wsos_manifest::keys::Rights>>,
    /// Ключ ограниченный, и сеанс занял место в [`LIMITED`].
    limited: Cell<bool>,
    /// Сокет соединения (защита от вытеснения после входа).
    handle: SocketHandle,
    /// Запись в канал `control`: ответы на запросы и код выхода консоли
    /// пишутся из двух задач, и при полном канале кадры перемешались бы
    /// (аудит 2026-12-16, M13).
    control_write: crate::sync::AsyncLock,
    /// Номер сеанса с загрузки: связывает записи журнала одного входа.
    session: u64,
    started_us: u64,
    /// Байт соединения в обе стороны.
    traffic: Cell<u64>,
}

static SESSIONS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Номер последнего открытого сеанса.
pub fn sessions() -> u64 {
    SESSIONS.load(core::sync::atomic::Ordering::Relaxed)
}

impl State {
    fn passed(&self, bytes: usize) {
        self.traffic.set(self.traffic.get().saturating_add(bytes as u64));
    }

    fn spent(&self) -> wsos_sshmon::Spent {
        wsos_sshmon::Spent {
            bytes: self.traffic.get(),
            seconds: (crate::time::uptime_us() - self.started_us) / 1_000_000,
        }
    }

    fn start(&self, pty: bool, command: Option<&str>) {
        self.pty.set(pty);
        let mode = match command {
            Some(_) => Mode::Exec,
            None => Mode::Shell,
        };
        let command = String::from(command.unwrap_or_default());
        *self.started.borrow_mut() = Some((mode, command));
        if let Some(waker) = self.waiting.borrow_mut().take() {
            waker.wake();
        }
    }
}

async fn session(conn: &mut TcpConn) -> Result<(), &'static str> {
    let peer = crate::net::tcp::with_socket(conn.handle(), |s| s.remote_endpoint())
        .map(|e| IpAddr::from(e.addr));
    // Одно неавторизованное соединение на адрес (С1): чужой адрес не
    // занимает несколько мест пула, пока перебирает ключи или молчит.
    // Отказ — сбросом (`release` в `session_slot`), без ожидания FIN: иначе
    // отказанные соединения держали место пула ещё до 10 с, и два адреса
    // занимали все места (аудит 2026-12-16, M2).
    unauth_enter(peer, conn.handle()).await?;
    let (mut rd, mut wr) = conn.split();
    let state = State {
        session: SESSIONS.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1,
        authenticated: Cell::new(false),
        failures: Cell::new(0),
        started: RefCell::new(None),
        waiting: RefCell::new(None),
        pty: Cell::new(false),
        peer,
        key: Cell::new(None),
        rights: Cell::new(None),
        limited: Cell::new(false),
        handle: conn.handle(),
        control_write: crate::sync::AsyncLock::new("ssh control"),
        started_us: crate::time::uptime_us(),
        traffic: Cell::new(0),
    };
    let run = async {
        let (net, net_end) = pipe::pair(NET_PIPE, None);
        let (control, control_end) = pipe::pair(CONTROL_PIPE, None);
        let (data, data_end) = pipe::pair(DATA_PIPE, None);
        let process = crate::user::spawn_ssh(net_end, control_end, data_end).map_err(|e| {
            log!("ssh", "cannot start the ssh process: {e}");
            "no ssh process"
        })?;
        let process = Reap(process);
        let r = match select4(
            from_client(&mut rd, &net, &state),
            to_client(&net, &mut wr, &state),
            requests(&control, &state),
            console_when_ready(&control, &data, &state),
        )
        .await
        {
            Either4::First(r) | Either4::Second(r) | Either4::Third(r) | Either4::Fourth(r) => r,
        };
        drop(process);
        r
    };
    let auth_deadline = async {
        sleep_ms(config::SSH_AUTH_TIMEOUT_MS).await;
        if !state.authenticated.get() {
            return Err("authentication timeout");
        }
        core::future::pending::<Result<(), &'static str>>().await
    };
    let result = match select3(run, auth_deadline, revoked(&state)).await {
        Either3::First(r) | Either3::Second(r) | Either3::Third(r) => r,
    };
    if state.authenticated.get() {
        LOGGED_IN.fetch_sub(1, Ordering::Relaxed);
        if let Some(key) = state.key.get().filter(|_| state.limited.get()) {
            LIMITED.lock().leave(&key);
        }
    }
    // Корректное закрытие: FIN, подтверждение клиентом, короткое ожидание
    // его FIN. Без входа — с коротким сроком, затем сброс (`release`):
    // клиент, не подтверждающий FIN, не держит место пула 10 с (аудит
    // 2026-12-16, M2), а честный ещё получает последнее сообщение sshd.
    let timeouts = if state.authenticated.get() {
        &SHUTDOWN_TIMEOUTS
    } else {
        &UNAUTH_SHUTDOWN_TIMEOUTS
    };
    let _ = (*conn).shutdown(timeouts, &crate::timer::KernelTimer).await;
    // Без входа место свободно только теперь: закрытие тоже держит обработчик,
    // и клиент, не подтверждающий FIN, занимал бы ими резерв. После входа оно
    // уже освобождено (и могло быть занято другим соединением адреса).
    if !state.authenticated.get() {
        UNAUTH.lock().leave(state.handle, crate::time::uptime_us() / 1000);
    }
    result
}

/// Соединения, ещё не прошедшие вход: кому достаётся обработчик.
static UNAUTH: crate::sync::IrqMutex<Seats<SocketHandle>> = crate::sync::IrqMutex::new("ssh-unauth", Seats::new());
/// Вошедших сеансов: они держат обработчики.
static LOGGED_IN: AtomicUsize = AtomicUsize::new(0);
/// Из них — с ограниченными ключами.
static LIMITED: crate::sync::IrqMutex<Limited> = crate::sync::IrqMutex::new("ssh-limited", Limited::new());

/// Сколько новое соединение ждёт, пока прежнее неавторизованное с того же
/// адреса войдёт или закроется (клиент повторяет попытку сразу после отказа).
/// Коротко: ожидающее соединение занимает место пула (аудит 2026-12-16, M2).
const UNAUTH_WAIT_MS: u64 = 500;

/// Занять место неавторизованного соединения ([`Seats`]); с того же адреса
/// оно может освободиться за [`UNAUTH_WAIT_MS`]. Адреса этой машины (и шлюз
/// при `WSOS_TRUST_GATEWAY`) не ограничиваются.
async fn unauth_enter(peer: Option<IpAddr>, handle: SocketHandle) -> Result<(), &'static str> {
    let Some(a) = peer.filter(|&a| !tcp::is_trusted(a)) else {
        return Ok(());
    };
    let a = wsos_web::admission::client_net(a);
    let mut refused = "another unauthenticated connection from this address";
    for _ in 0..UNAUTH_WAIT_MS / 100 {
        let handlers = config::SSH_MAX_SESSIONS.saturating_sub(LOGGED_IN.load(Ordering::Relaxed));
        let answer = UNAUTH.lock().enter(a, handle, crate::time::uptime_us() / 1000, handlers);
        match answer {
            Enter::Yes(None) => return Ok(()),
            Enter::Yes(Some(slow)) => {
                // Его сеанс увидит конец потока и закончится сам.
                metrics::SSH_UNAUTH_REJECTED.inc();
                tcp::with_socket(slow, |s| s.abort());
                return Ok(());
            }
            Enter::Full => {
                refused = "too many unauthenticated connections";
                break;
            }
            Enter::Busy => sleep_ms(100).await,
        }
    }
    UNAUTH.lock().leave(handle, crate::time::uptime_us() / 1000);
    metrics::SSH_UNAUTH_REJECTED.inc();
    Err(refused)
}

/// Закрытие без входа: секунда на отправку и FIN клиента.
static UNAUTH_SHUTDOWN_TIMEOUTS: picoserve::Timeouts = picoserve::Timeouts {
    start_read_request: picoserve::time::Duration::from_millis(1_000),
    persistent_start_read_request: picoserve::time::Duration::from_millis(1_000),
    read_request: picoserve::time::Duration::from_millis(1_000),
    write: picoserve::time::Duration::from_millis(1_000),
};

static SHUTDOWN_TIMEOUTS: picoserve::Timeouts = picoserve::Timeouts {
    start_read_request: picoserve::time::Duration::from_millis(config::HEADER_TIMEOUT_MS),
    persistent_start_read_request: picoserve::time::Duration::from_millis(
        config::HEADER_TIMEOUT_MS,
    ),
    read_request: picoserve::time::Duration::from_millis(config::HEADER_TIMEOUT_MS),
    write: picoserve::time::Duration::from_millis(config::WRITE_PROGRESS_TIMEOUT_MS),
};

/// Ёмкость каналов к процессу в каждую сторону: байты соединения (вывод
/// команды и `release set` идут через них), кадры запросов, данные консоли.
const NET_PIPE: usize = 64 * 1024;
const CONTROL_PIPE: usize = 4 * 1024;
const DATA_PIPE: usize = 32 * 1024;

/// Завершает процесс вместе с сеансом, чем бы тот ни кончился.
struct Reap(alloc::sync::Arc<crate::user::Process>);

impl Drop for Reap {
    fn drop(&mut self) {
        self.0.kill();
    }
}

/// Байты клиента — процессу.
async fn from_client(rd: &mut impl Read, net: &End, state: &State) -> Result<(), &'static str> {
    let mut buf = [0u8; 2048];
    loop {
        match rd.read(&mut buf).await {
            Ok(0) | Err(_) => return Ok(()),
            Ok(n) => {
                state.passed(n);
                write_all(net, &buf[..n]).await?;
            }
        }
    }
}

/// Байты процесса — клиенту; конец — процесс завершился и всё отдано.
async fn to_client(net: &End, wr: &mut impl Write, state: &State) -> Result<(), &'static str> {
    let mut buf = [0u8; 2048];
    loop {
        match net.read_async(&mut buf).await {
            Ok(0) | Err(_) => return Err("ssh process ended"),
            Ok(n) => {
                wr.write_all(&buf[..n])
                    .await
                    .map_err(|_| "connection closed")?;
                // После отправки: байты, которые клиент не принял, не в счёт.
                state.passed(n);
            }
        }
    }
}

async fn write_all(end: &End, mut data: &[u8]) -> Result<(), &'static str> {
    while !data.is_empty() {
        let n = end
            .write_async(data)
            .await
            .map_err(|_| "ssh process ended")?;
        data = &data[n..];
    }
    Ok(())
}

async fn read_exact(end: &End, mut out: &mut [u8]) -> Result<(), &'static str> {
    while !out.is_empty() {
        match end.read_async(out).await {
            Ok(n) if n > 0 => out = &mut out[n..],
            // Процесс завершился: конец сеанса объявит `to_client`, отдав
            // клиенту остаток.
            _ => core::future::pending().await,
        }
    }
    Ok(())
}

/// Ключи ядра для проверки входа.
/// Ключ хоста на время сеанса: копия затирается с концом сеанса (аудит
/// 2026-12-16, M12).
struct Keys {
    seed: wsos_vault::Zeroizing<[u8; 32]>,
    peer: Option<IpAddr>,
    handle: SocketHandle,
}

impl wsos_sshmon::Keys for Keys {
    fn host_key(&self) -> [u8; 32] {
        wsos_vault::ed25519_public(&self.seed)
    }

    fn sign(&self, hash: &[u8; 32]) -> [u8; 64] {
        wsos_vault::ed25519_sign(&self.seed, hash)
    }

    fn authorized(&self, key: &[u8; 32]) -> bool {
        let ok = crate::keys::authorized(key, self.peer);
        if ok {
            UNAUTH.lock().offer(self.handle);
        }
        ok
    }

    fn verify(
        &self,
        key: &[u8; 32],
        data: &[u8],
        signature: &[u8; 64],
        stamp: Option<&[u8; 5]>,
    ) -> bool {
        let kind = crate::keys::kind(key);
        match crate::keys::check(kind, key, data, signature, stamp.copied().map(Stamp::from_bytes)) {
            Ok(()) => true,
            Err(why) => {
                log!("ssh", "login refused with {}: {why}", crate::keys::fingerprint(key));
                false
            }
        }
    }
}

/// Отвечает на запросы процесса до конца сеанса. Процесс мог быть захвачен:
/// нарушение порядка завершает сеанс.
async fn requests(control: &End, state: &State) -> Result<(), &'static str> {
    let keys = Keys {
        seed: wsos_vault::Zeroizing::new(**SEED.lock().as_ref().ok_or("no host key")?),
        peer: state.peer,
        handle: state.handle,
    };
    let mut monitor = Monitor::new();
    let mut header = [0u8; HEADER];
    let mut payload = [0u8; MAX_PAYLOAD];
    loop {
        // Запросы лежат в канале подряд, и чтение не ждёт: без уступки сроки
        // этого же сеанса не проверялись бы.
        crate::user::yield_now().await;
        read_exact(control, &mut header).await?;
        let len = wsos_sshmon::payload_len(&header).ok_or_else(|| violation("frame length"))?;
        read_exact(control, &mut payload[..len]).await?;
        let request = Request::decode(header[0], &payload[..len])
            .ok_or_else(|| violation("malformed request"))?;
        let reply = match monitor.request(request, &keys, state.spent()).map_err(violation)? {
            Step::Reply(r) => r,
            Step::Failed => {
                fail_auth(state)?;
                Reply::Verdict(false)
            }
            Step::LoggedIn(key) => {
                logged_in(state, key)?;
                Reply::Verdict(true)
            }
            Step::Start { pty, command } => {
                state.start(pty, command);
                continue;
            }
        };
        let _turn = state.control_write.lock().await;
        write_all(control, reply.encode().bytes()).await?;
    }
}

/// Процесс нарушил протокол: исправная программа так не делает.
fn violation(what: &'static str) -> &'static str {
    log!("ssh", "WARNING: the ssh process broke the protocol: {what}");
    crate::audit::record("ssh-process", what);
    "ssh process stopped"
}

/// Адреса, с которых входил администратор: им оставлены места и после
/// перезагрузки, когда чужие заняли бы все остальные.
const KNOWN_FILE: &str = "ssh-known";

async fn save_known() {
    let render = || {
        let seats = UNAUTH.lock();
        seats.known().fold(String::new(), |s, a| s + &alloc::format!("{a}\n")).into_bytes()
    };
    // Не вышло — список останется до перезагрузки, как прежде.
    let _ = crate::volume::write_kernel_file(KNOWN_FILE, render).await;
}

fn load_known() {
    let Some(text) = crate::volume::kernel_file(KNOWN_FILE) else {
        return;
    };
    let text = String::from_utf8_lossy(&text);
    let mut seats = UNAUTH.lock();
    // Последний вошедший записан первым.
    let mut all: Vec<IpAddr> = text.lines().filter_map(|l| l.parse().ok()).collect();
    while let Some(net) = all.pop() {
        seats.login(net);
    }
}

fn logged_in(state: &State, key: [u8; 32]) -> Result<(), &'static str> {
    // Права — нынешние: `revoked` закроет сеанс, если они сменятся.
    let rights = crate::keys::admit(&key, state.peer).map_err(|_| "key no longer accepted")?;
    if rights.role != wsos_manifest::keys::Role::Admin {
        if !LIMITED.lock().enter(key) {
            metrics::SSH_LIMITED_REJECTED.inc();
            log!(
                "ssh",
                "login with {} refused: too many sessions with limited keys",
                crate::keys::fingerprint(&key)
            );
            return Err("too many sessions with limited keys");
        }
        state.limited.set(true);
    }
    state.key.set(Some(key));
    state.rights.set(Some(rights));
    state.authenticated.set(true);
    // Вошедший сеанс чужие соединения не вытесняют, и место
    // неавторизованного на этом адресе освобождается (С1).
    tcp::protect(state.handle);
    LOGGED_IN.fetch_add(1, Ordering::Relaxed);
    {
        let mut seats = UNAUTH.lock();
        seats.admitted(state.handle);
        // Резерв — администратору: адресу ограниченного ключа он не положен.
        if let Some(a) = state.peer.filter(|_| !state.limited.get()) {
            let new = seats.login(wsos_web::admission::client_net(a));
            // Без ключа хранилища тому не писать: запись всё равно отвергнут.
            if new && crate::volume::mounted() && !crate::vaultkey::locked() {
                crate::executor::spawn(save_known());
            }
        }
    }
    metrics::SSH_LOGINS.inc();
    let fp = crate::keys::fingerprint(&key);
    let ip = state
        .peer
        .map(|a| alloc::format!("{a}"))
        .unwrap_or_default();
    crate::audit::record(
        "ssh-login",
        &alloc::format!("{ip} {fp} session={}", state.session),
    );
    log!("ssh", "login from {ip} with {fp}");
    Ok(())
}

/// Обрывает сеанс, когда его ключ отозван (`key del` с консоли), права ключа
/// сменились (`log -f` иначе шёл бы и без права на лог), срок вышел или сеанс
/// длится дольше [`config::SSH_SESSION_MAX_MS`].
async fn revoked(state: &State) -> Result<(), &'static str> {
    let started = crate::time::uptime_us();
    loop {
        sleep_ms(1_000).await;
        if !state.authenticated.get() {
            continue;
        }
        let key = state.key.get().ok_or(wsos_manifest::keys::Deny::Unknown);
        match key.and_then(|k| crate::keys::admit(&k, state.peer)) {
            Ok(rights) if state.rights.get() == Some(rights) => {}
            Ok(_) => {
                log!("ssh", "session closed: the rights of its key have changed");
                return Err("key changed");
            }
            Err(why) => {
                log!("ssh", "session closed: {why}");
                return Err("key no longer accepted");
            }
        }
        if crate::time::uptime_us() - started > config::SSH_SESSION_MAX_MS * 1000 {
            log!("ssh", "session closed: it has lasted too long");
            return Err("session too long");
        }
    }
}

fn fail_auth(state: &State) -> Result<(), &'static str> {
    metrics::SSH_AUTH_FAILURES.inc();
    state.failures.set(state.failures.get() + 1);
    if state.failures.get() >= config::SSH_MAX_AUTH_FAILURES {
        Err("too many authentication failures")
    } else {
        Ok(())
    }
}

/// Ждёт запроса shell или exec и запускает консоль в канале.
async fn console_when_ready(control: &End, data: &End, state: &State) -> Result<(), &'static str> {
    let started = poll_fn(|cx| match state.started.borrow_mut().take() {
        Some(started) => Poll::Ready(started),
        None => {
            *state.waiting.borrow_mut() = Some(cx.waker().clone());
            Poll::Pending
        }
    });
    let (mode, command) = match select(started, sleep_ms(config::SSH_START_TIMEOUT_MS)).await {
        Either::First(started) => started,
        Either::Second(()) => return Err("no shell or exec request"),
    };
    let mut chan = console::Chan(data);
    let code = match mode {
        Mode::Exec => console::exec(&mut chan, &command, state.peer, state.key.get(), state.session).await,
        Mode::Shell => {
            console::shell(
                &mut chan,
                state.pty.get(),
                state.peer,
                state.key.get(),
                state.session,
            )
            .await
        }
    };
    // Код — до конца вывода: процесс прочтёт его, увидев конец.
    // Замок — только на запись: под ним процесс ждал бы подписи для смены
    // ключей все 5 с ниже.
    {
        let _turn = state.control_write.lock().await;
        write_all(control, Reply::Exit(code).encode().bytes()).await?;
    }
    data.shutdown_write();
    // Клиент закрывает соединение сам; если нет — сеанс заканчивается через 5 с.
    sleep_ms(5_000).await;
    Ok(())
}
