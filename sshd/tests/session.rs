//! Сеанс sshd целиком: настоящий клиент sunset против `serve` с поддельным
//! ядром. Проверяется рукопожатие, вход по ключу, канал консоли, ввод-вывод,
//! код выхода и отказы; системных вызовов и сети нет.

use std::{
    collections::VecDeque,
    sync::{Arc, Condvar, Mutex, MutexGuard},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sunset::{
    ChanData, ChanHandle, CliEvent, CliSessionExit, Event, KeyType, Pty, PubKey, Runner, SignKey,
    packets, sshwire::BinString, sshwire::TextString,
};
use wsos_sshd::{Ended, Host, PollFd, serve};
use wsos_sshmon::{
    CONTROL_FD, DATA_FD, HEADER, Monitor, NET_FD, Reply, Request, Spent, Step, payload_len,
};

const EAGAIN: isize = -11;
const POLLIN: u16 = 1;
const POLLOUT: u16 = 4;

/// `serve` кладёт текущее ядро в общий слот подписи: сеансы идут по одному.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostKeyMode {
    Reply,
    WrongReply,
    WrongKind,
    LongLength,
    Eof,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SignMode {
    Reply,
    WrongReply,
    Eof,
}

#[derive(Clone, Debug)]
struct Config {
    hostkey: HostKeyMode,
    sign: SignMode,
    /// Код выхода, отправленный ядром раньше ответа на вход.
    exit_before_reply: Option<u32>,
    /// Консоль сразу печатает это и завершается с кодом `exit`.
    start_output: Vec<u8>,
    start_eof: bool,
    start_exit: Option<u32>,
    /// Сбои записи/чтения дескрипторов процесса.
    net_write_error: bool,
    net_write_limit: Option<usize>,
    net_write_eagain: u32,
    data_read_error: bool,
    data_write_error: bool,
    data_write_eagain: u32,
    control_write_error: bool,
    poll_error: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            hostkey: HostKeyMode::Reply,
            sign: SignMode::Reply,
            exit_before_reply: None,
            start_output: Vec::new(),
            start_eof: true,
            start_exit: None,
            net_write_error: false,
            net_write_limit: None,
            net_write_eagain: 0,
            data_read_error: false,
            data_write_error: false,
            data_write_eagain: 0,
            control_write_error: false,
            poll_error: false,
        }
    }
}

struct Keys {
    host: SigningKey,
    authorized: [u8; 32],
    /// Ложь — ключ проходит запрос `Query`, но не подписанный `Login`.
    accept_login: bool,
}

impl wsos_sshmon::Keys for Keys {
    fn host_key(&self) -> [u8; 32] {
        self.host.verifying_key().to_bytes()
    }
    fn sign(&self, hash: &[u8; 32]) -> [u8; 64] {
        self.host.sign(hash).to_bytes()
    }
    fn authorized(&self, key: &[u8; 32]) -> bool {
        *key == self.authorized
    }
    fn verify(
        &self,
        key: &[u8; 32],
        data: &[u8],
        signature: &[u8; 64],
        _: Option<&[u8; 5]>,
    ) -> bool {
        self.accept_login
            && VerifyingKey::from_bytes(key)
                .is_ok_and(|k| k.verify(data, &Signature::from_bytes(signature)).is_ok())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Started {
    pty: bool,
    command: Option<String>,
}

struct State {
    net_in: VecDeque<u8>,
    net_eof: bool,
    net_out: Vec<u8>,
    control_in: VecDeque<u8>,
    control_eof: bool,
    request_buf: Vec<u8>,
    data_out: VecDeque<u8>,
    data_out_eof: bool,
    data_in: Vec<u8>,
    data_in_eof: bool,
    monitor: Monitor,
    started: Option<Started>,
    refused: u32,
    logins: u32,
    logged_in_key: Option<[u8; 32]>,
    protocol_error: Option<&'static str>,
    exit_before_used: bool,
    net_write_eagain_left: u32,
    data_write_eagain_left: u32,
    data_write_attempts: u32,
    shutdowns: Vec<usize>,
}

impl State {
    fn new() -> Self {
        Self {
            net_in: VecDeque::new(),
            net_eof: false,
            net_out: Vec::new(),
            control_in: VecDeque::new(),
            control_eof: false,
            request_buf: Vec::new(),
            data_out: VecDeque::new(),
            data_out_eof: false,
            data_in: Vec::new(),
            data_in_eof: false,
            monitor: Monitor::new(),
            started: None,
            refused: 0,
            logins: 0,
            logged_in_key: None,
            protocol_error: None,
            exit_before_used: false,
            net_write_eagain_left: 0,
            data_write_eagain_left: 0,
            data_write_attempts: 0,
            shutdowns: Vec::new(),
        }
    }
}

struct Shared {
    state: Mutex<State>,
    cv: Condvar,
    keys: Keys,
    config: Config,
}

impl Shared {
    fn new(host_seed: [u8; 32], authorized: [u8; 32], config: Config) -> Arc<Self> {
        Self::with_login(host_seed, authorized, config, true)
    }

    fn with_login(
        host_seed: [u8; 32],
        authorized: [u8; 32],
        config: Config,
        accept_login: bool,
    ) -> Arc<Self> {
        let mut state = State::new();
        state.net_write_eagain_left = config.net_write_eagain;
        state.data_write_eagain_left = config.data_write_eagain;
        Arc::new(Self {
            state: Mutex::new(state),
            cv: Condvar::new(),
            keys: Keys {
                host: SigningKey::from_bytes(&host_seed),
                authorized,
                accept_login,
            },
            config,
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn feed_net(&self, bytes: &[u8]) {
        let mut st = self.lock();
        st.net_in.extend(bytes);
        self.cv.notify_all();
    }

    fn take_net_out(&self) -> Vec<u8> {
        let mut st = self.lock();
        let out = core::mem::take(&mut st.net_out);
        self.cv.notify_all();
        out
    }

    fn close_net(&self) {
        let mut st = self.lock();
        st.net_eof = true;
        self.cv.notify_all();
    }

    fn push_console(&self, bytes: &[u8]) {
        let mut st = self.lock();
        st.data_out.extend(bytes);
        self.cv.notify_all();
    }

    fn close_console(&self) {
        let mut st = self.lock();
        st.data_out_eof = true;
        self.cv.notify_all();
    }

    fn push_exit(&self, code: u32) {
        let mut st = self.lock();
        st.control_in.extend(Reply::Exit(code).encode().bytes());
        self.cv.notify_all();
    }

    fn push_reply(&self, reply: Reply) {
        let mut st = self.lock();
        st.control_in.extend(reply.encode().bytes());
        self.cv.notify_all();
    }

    fn started(&self) -> Option<Started> {
        self.lock().started.clone()
    }

    fn console_input(&self) -> Vec<u8> {
        self.lock().data_in.clone()
    }

    fn refused(&self) -> u32 {
        self.lock().refused
    }

    fn logins(&self) -> u32 {
        self.lock().logins
    }

    fn logged_in_key(&self) -> Option<[u8; 32]> {
        self.lock().logged_in_key
    }

    fn protocol_error(&self) -> Option<&'static str> {
        self.lock().protocol_error
    }

    fn shutdowns(&self) -> Vec<usize> {
        self.lock().shutdowns.clone()
    }

    fn data_write_attempts(&self) -> u32 {
        self.lock().data_write_attempts
    }

    fn enqueue_reply(st: &mut State, reply: Reply) {
        st.control_in.extend(reply.encode().bytes());
    }

    /// Разобрать кадры запросов процесса и ответить как ядро.
    fn handle_control(&self, st: &mut State, input: &[u8]) {
        st.request_buf.extend_from_slice(input);
        loop {
            if st.request_buf.len() < HEADER {
                break;
            }
            let header: [u8; HEADER] = st.request_buf[..HEADER].try_into().unwrap();
            let Some(len) = payload_len(&header) else {
                st.protocol_error = Some("request length");
                st.control_eof = true;
                break;
            };
            if st.request_buf.len() < HEADER + len {
                break;
            }
            let frame: Vec<u8> = st.request_buf.drain(..HEADER + len).collect();
            let Some(request) = Request::decode(header[0], &frame[HEADER..]) else {
                st.protocol_error = Some("request kind");
                st.control_eof = true;
                break;
            };
            let is_login = matches!(request, Request::Login { .. });
            match request {
                Request::HostKey => match self.config.hostkey {
                    HostKeyMode::Reply => Self::enqueue_reply(
                        st,
                        Reply::HostKey(self.keys.host.verifying_key().to_bytes()),
                    ),
                    HostKeyMode::WrongReply => Self::enqueue_reply(st, Reply::Verdict(true)),
                    HostKeyMode::WrongKind => st.control_in.extend([0x7f, 0, 0]),
                    // 1024 > MAX_PAYLOAD: заголовок обещает слишком длинный кадр.
                    HostKeyMode::LongLength => st.control_in.extend([0x81, 0x00, 0x04]),
                    HostKeyMode::Eof => st.control_eof = true,
                },
                Request::Sign(_) => match self.config.sign {
                    SignMode::Reply => {
                        match st.monitor.request(request, &self.keys, Spent::default()) {
                            Ok(Step::Reply(r)) => Self::enqueue_reply(st, r),
                            Ok(_) => st.protocol_error = Some("sign not reply"),
                            Err(e) => {
                                st.protocol_error = Some(e);
                                st.control_eof = true;
                            }
                        }
                    }
                    SignMode::WrongReply => Self::enqueue_reply(st, Reply::Verdict(true)),
                    SignMode::Eof => st.control_eof = true,
                },
                _ => match st.monitor.request(request, &self.keys, Spent::default()) {
                    Ok(Step::Reply(r)) => Self::enqueue_reply(st, r),
                    Ok(Step::Failed) => {
                        st.refused += 1;
                        Self::enqueue_reply(st, Reply::Verdict(false));
                    }
                    Ok(Step::LoggedIn(key)) => {
                        st.logins += 1;
                        st.logged_in_key = Some(key);
                        if is_login
                            && let Some(code) = self.config.exit_before_reply
                            && !st.exit_before_used
                        {
                            st.exit_before_used = true;
                            Self::enqueue_reply(st, Reply::Exit(code));
                        }
                        Self::enqueue_reply(st, Reply::Verdict(true));
                    }
                    Ok(Step::Start { pty, command }) => {
                        st.started = Some(Started {
                            pty,
                            command: command.map(str::to_owned),
                        });
                        st.data_out.extend(&self.config.start_output);
                        if self.config.start_eof {
                            st.data_out_eof = true;
                        }
                        if let Some(code) = self.config.start_exit {
                            Self::enqueue_reply(st, Reply::Exit(code));
                        }
                    }
                    Err(e) => {
                        st.protocol_error = Some(e);
                        st.control_eof = true;
                    }
                },
            }
        }
    }
}

struct FakeHost {
    shared: Arc<Shared>,
}

impl Host for FakeHost {
    fn read(&mut self, fd: usize, out: &mut [u8]) -> isize {
        let mut st = self.shared.lock();
        let n = match fd {
            NET_FD => {
                if st.net_in.is_empty() {
                    return if st.net_eof { 0 } else { EAGAIN };
                }
                let n = out.len().min(st.net_in.len());
                for byte in out.iter_mut().take(n) {
                    *byte = st.net_in.pop_front().unwrap_or(0);
                }
                n
            }
            CONTROL_FD => {
                if st.control_in.is_empty() {
                    return if st.control_eof { 0 } else { EAGAIN };
                }
                let n = out.len().min(st.control_in.len());
                for byte in out.iter_mut().take(n) {
                    *byte = st.control_in.pop_front().unwrap_or(0);
                }
                n
            }
            DATA_FD => {
                if self.shared.config.data_read_error {
                    return -5;
                }
                if st.data_out.is_empty() {
                    return if st.data_out_eof { 0 } else { EAGAIN };
                }
                let n = out.len().min(st.data_out.len());
                for byte in out.iter_mut().take(n) {
                    *byte = st.data_out.pop_front().unwrap_or(0);
                }
                n
            }
            _ => return -1,
        };
        drop(st);
        self.shared.cv.notify_all();
        n as isize
    }

    fn write(&mut self, fd: usize, input: &[u8]) -> isize {
        match fd {
            CONTROL_FD => {
                if self.shared.config.control_write_error {
                    return -1;
                }
                let mut st = self.shared.lock();
                self.shared.handle_control(&mut st, input);
                drop(st);
                self.shared.cv.notify_all();
                input.len() as isize
            }
            NET_FD => {
                if self.shared.config.net_write_error {
                    return -1;
                }
                let mut st = self.shared.lock();
                if st.net_write_eagain_left > 0 {
                    st.net_write_eagain_left -= 1;
                    return EAGAIN;
                }
                let limit = self
                    .shared
                    .config
                    .net_write_limit
                    .unwrap_or(input.len())
                    .min(input.len());
                let limit = limit.max(1);
                st.net_out.extend(&input[..limit]);
                self.shared.cv.notify_all();
                limit as isize
            }
            DATA_FD => {
                let mut st = self.shared.lock();
                st.data_write_attempts += 1;
                if self.shared.config.data_write_error {
                    return -1;
                }
                if st.data_write_eagain_left > 0 {
                    st.data_write_eagain_left -= 1;
                    return EAGAIN;
                }
                st.data_in.extend_from_slice(input);
                self.shared.cv.notify_all();
                input.len() as isize
            }
            _ => -1,
        }
    }

    fn poll(&mut self, fds: &mut [PollFd]) -> isize {
        if self.shared.config.poll_error {
            return -1;
        }
        let mut st = self.shared.lock();
        loop {
            let mut ready = 0;
            for fd in fds.iter_mut() {
                fd.revents = 0;
                if fd.fd < 0 {
                    continue;
                }
                let mut revents = 0;
                if fd.events & POLLIN != 0 {
                    let readable = match fd.fd as usize {
                        NET_FD => !st.net_in.is_empty() || st.net_eof,
                        DATA_FD => {
                            !st.data_out.is_empty()
                                || st.data_out_eof
                                || self.shared.config.data_read_error
                        }
                        CONTROL_FD => !st.control_in.is_empty() || st.control_eof,
                        _ => false,
                    };
                    if readable {
                        revents |= POLLIN;
                    }
                }
                if fd.events & POLLOUT != 0 {
                    let writable = match fd.fd as usize {
                        NET_FD => {
                            !self.shared.config.net_write_error && st.net_write_eagain_left == 0
                        }
                        DATA_FD => {
                            !self.shared.config.data_write_error && st.data_write_eagain_left == 0
                        }
                        CONTROL_FD => !self.shared.config.control_write_error,
                        _ => false,
                    };
                    if writable {
                        revents |= POLLOUT;
                    }
                }
                if revents != 0 {
                    fd.revents = revents;
                    ready += 1;
                }
            }
            if ready > 0 {
                return ready;
            }
            let (first, timed) = self
                .shared
                .cv
                .wait_timeout(st, Duration::from_secs(3))
                .unwrap_or_else(|e| e.into_inner());
            st = first;
            if timed.timed_out() {
                return -1;
            }
        }
    }

    fn shutdown_write(&mut self, fd: usize) {
        let mut st = self.shared.lock();
        st.shutdowns.push(fd);
        if fd == DATA_FD {
            st.data_in_eof = true;
        }
        self.shared.cv.notify_all();
    }
}

fn spawn_server(shared: Arc<Shared>) -> JoinHandle<Result<(), Ended>> {
    thread::spawn(move || {
        let mut inbuf = [0u8; 4096];
        let mut outbuf = [0u8; 4096];
        let runner = Runner::new_server(&mut inbuf, &mut outbuf);
        serve(runner, FakeHost { shared })
    })
}

fn make_pty() -> Pty {
    let req = packets::PtyReq {
        term: TextString(b"xterm"),
        cols: 80,
        rows: 24,
        width: 640,
        height: 480,
        modes: BinString(&[]),
    };
    Pty::try_from(&req).expect("pty")
}

fn key_pubkey(key: &SignKey) -> [u8; 32] {
    match key.pubkey() {
        PubKey::Ed25519(k) => k.key.0,
        _ => panic!("not ed25519"),
    }
}

#[derive(Clone, Debug)]
enum AuthPlan {
    Key,
    PasswordThenSkip,
}

#[derive(Clone, Debug)]
enum SessionPlan {
    None,
    ShellPty,
    Exec(String),
    /// Слишком длинный exec и подсистема отклоняются, затем запускается shell.
    RejectThenShell,
}

struct ClientSim<'a> {
    runner: Runner<'a, sunset::Client>,
    shared: Arc<Shared>,
    pending_in: Vec<u8>,
    input_data: Vec<u8>,
    key: Option<SignKey>,
    host_key: [u8; 32],
    username: &'static str,
    auth: AuthPlan,
    session: SessionPlan,
    authenticated: bool,
    opened: Option<ChanHandle>,
    channel_closed: bool,
    exit_status: Option<u32>,
    hostkey_checked: bool,
    pubkey_events: u32,
    password_events: u32,
    session_opened_events: u32,
}

impl<'a> ClientSim<'a> {
    fn new(
        runner: Runner<'a, sunset::Client>,
        shared: Arc<Shared>,
        key: SignKey,
        host_key: [u8; 32],
        username: &'static str,
        auth: AuthPlan,
        session: SessionPlan,
    ) -> Self {
        Self {
            runner,
            shared,
            pending_in: Vec::new(),
            input_data: Vec::new(),
            key: Some(key),
            host_key,
            username,
            auth,
            session,
            authenticated: false,
            opened: None,
            channel_closed: false,
            exit_status: None,
            hostkey_checked: false,
            pubkey_events: 0,
            password_events: 0,
            session_opened_events: 0,
        }
    }

    fn pump(&mut self) -> Result<(), sunset::Error> {
        loop {
            let mut progressed = false;
            loop {
                let mut buf = [0u8; 4096];
                let n = self.runner.output(&mut buf);
                if n == 0 {
                    break;
                }
                self.shared.feed_net(&buf[..n]);
                progressed = true;
            }
            let incoming = self.shared.take_net_out();
            if !incoming.is_empty() {
                self.pending_in.extend(incoming);
            }
            if !self.pending_in.is_empty() {
                let n = self.runner.input(&self.pending_in)?;
                if n > 0 {
                    self.pending_in.drain(..n);
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
        Ok(())
    }

    fn drain_channel(&mut self) -> Result<(), sunset::Error> {
        let Some(ch) = &self.opened else {
            return Ok(());
        };
        while let Some((num, dt, _len)) = self.runner.read_channel_ready() {
            if num != ch.num() {
                self.runner.discard_read_channel(ch)?;
                continue;
            }
            let mut buf = [0u8; 1024];
            let n = self.runner.read_channel(ch, dt, &mut buf)?;
            if n == 0 {
                break;
            }
            self.input_data.extend_from_slice(&buf[..n]);
        }
        if self.runner.is_channel_closed(ch) {
            self.channel_closed = true;
        }
        Ok(())
    }

    fn open_session(&mut self) -> Result<(), sunset::Error> {
        if self.opened.is_none() && self.authenticated {
            self.opened = Some(self.runner.open_client_session()?);
        }
        Ok(())
    }

    fn open_extra_session(&mut self) -> Result<(), sunset::Error> {
        let _ = self.runner.open_client_session()?;
        Ok(())
    }

    /// Один шаг клиента: вывод, приём, событие. `Err` ожидаем для отказов.
    fn tick(&mut self) -> Result<(), sunset::Error> {
        self.pump()?;
        self.drain_channel()?;
        let ev = self.runner.progress()?;
        match ev {
            Event::None | Event::Progressed | Event::Serv(_) => {}
            Event::Cli(e) => match e {
                CliEvent::Hostkey(h) => {
                    let k = h.hostkey()?;
                    match k {
                        PubKey::Ed25519(pk) => {
                            assert_eq!(pk.key.0, self.host_key, "host key");
                        }
                        _ => panic!("host key type"),
                    }
                    h.accept()?;
                    self.hostkey_checked = true;
                }
                CliEvent::Username(u) => u.username(self.username)?,
                CliEvent::Password(p) => {
                    self.password_events += 1;
                    match self.auth {
                        AuthPlan::PasswordThenSkip if self.password_events == 1 => {
                            p.password("secret")?
                        }
                        _ => p.skip()?,
                    }
                }
                CliEvent::Pubkey(p) => {
                    self.pubkey_events += 1;
                    match self.auth {
                        AuthPlan::Key if self.key.is_some() => {
                            p.pubkey(self.key.take().unwrap())?
                        }
                        _ => p.skip()?,
                    }
                }
                CliEvent::AgentSign(_) => panic!("agent sign"),
                CliEvent::Authenticated => self.authenticated = true,
                CliEvent::Banner(_) => {}
                CliEvent::SessionOpened(mut o) => {
                    self.session_opened_events += 1;
                    match self.session.clone() {
                        SessionPlan::None => {}
                        SessionPlan::ShellPty => {
                            o.pty(make_pty())?;
                            o.shell()?;
                        }
                        SessionPlan::Exec(cmd) => o.exec(cmd)?,
                        SessionPlan::RejectThenShell => {
                            o.exec("x".repeat(400 + 1))?;
                            o.subsystem("sftp")?;
                            o.shell()?;
                        }
                    }
                }
                CliEvent::SessionExit(exit) => match &exit {
                    CliSessionExit::Status(code) => self.exit_status = Some(*code),
                    CliSessionExit::Signal(_) => self.exit_status = Some(u32::MAX),
                },
                CliEvent::Defunct => {}
                CliEvent::PollAgain => {}
            },
        }
        Ok(())
    }

    fn pump_until<F>(&mut self, deadline: Duration, mut done: F) -> Result<(), String>
    where
        F: FnMut(&Self) -> bool,
    {
        let start = Instant::now();
        loop {
            if let Err(e) = self.tick() {
                return Err(format!("client error: {e:?}"));
            }
            if done(self) {
                let _ = self.pump();
                let _ = self.drain_channel();
                return Ok(());
            }
            if start.elapsed() > deadline {
                return Err(format!(
                    "timeout: auth={} opened={} closed={} exit={:?} events={}/{} started={:?} protocol={:?}",
                    self.authenticated,
                    self.opened.is_some(),
                    self.channel_closed,
                    self.exit_status,
                    self.pubkey_events,
                    self.password_events,
                    self.shared.started(),
                    self.shared.protocol_error(),
                ));
            }
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn feed_channel(&mut self, data: &[u8]) -> Result<(), sunset::Error> {
        let Some(ch) = &self.opened else {
            panic!("no channel");
        };
        let mut off = 0;
        while off < data.len() {
            let n = self
                .runner
                .write_channel(ch, ChanData::Normal, &data[off..])?;
            if n == 0 {
                break;
            }
            off += n;
        }
        self.pump()
    }

    fn send_input(&mut self, data: &[u8]) -> Result<(), String> {
        let start = Instant::now();
        let mut off = 0;
        while off < data.len() {
            let Some(ch) = &self.opened else {
                return Err("no channel".into());
            };
            match self
                .runner
                .write_channel(ch, ChanData::Normal, &data[off..])
            {
                Ok(n) if n > 0 => off += n,
                Ok(_) => {
                    let _ = self.tick();
                }
                Err(e) => return Err(format!("write channel: {e:?}")),
            }
            self.pump().map_err(|e| format!("pump: {e:?}"))?;
            if start.elapsed() > Duration::from_secs(5) {
                return Err("timeout sending input".into());
            }
            thread::sleep(Duration::from_millis(1));
        }
        Ok(())
    }
}

fn client_runner() -> Runner<'static, sunset::Client> {
    let inbuf: &'static mut [u8] = Box::leak(vec![0u8; 4096].into_boxed_slice());
    let outbuf: &'static mut [u8] = Box::leak(vec![0u8; 4096].into_boxed_slice());
    Runner::new_client(inbuf, outbuf)
}

struct Harness {
    shared: Arc<Shared>,
    server: JoinHandle<Result<(), Ended>>,
    client: ClientSim<'static>,
}

fn start(
    config: Config,
    auth: AuthPlan,
    session: SessionPlan,
    accept_login: bool,
    authorize_client: bool,
) -> Harness {
    let client_key = SignKey::generate(KeyType::Ed25519, None).unwrap();
    let client_pubkey = key_pubkey(&client_key);
    let host_seed = [23u8; 32];
    let host_key = SigningKey::from_bytes(&host_seed)
        .verifying_key()
        .to_bytes();
    let authorized = if authorize_client {
        client_pubkey
    } else {
        [0xA5; 32]
    };
    let shared = Shared::with_login(host_seed, authorized, config, accept_login);
    let server = spawn_server(shared.clone());
    let runner = client_runner();
    let client = ClientSim::new(
        runner,
        shared.clone(),
        client_key,
        host_key,
        "root",
        auth,
        session,
    );
    Harness {
        shared,
        server,
        client,
    }
}

fn harness(config: Config, auth: AuthPlan, session: SessionPlan) -> Harness {
    start(config, auth, session, true, true)
}

fn wait_finished(shared: &Arc<Shared>, server: JoinHandle<Result<(), Ended>>) -> Result<(), Ended> {
    let start = Instant::now();
    while !server.is_finished() {
        if start.elapsed() > Duration::from_secs(5) {
            shared.close_net();
            panic!("server did not finish in time");
        }
        thread::sleep(Duration::from_millis(1));
    }
    server.join().unwrap()
}

fn stop_server(shared: &Arc<Shared>, server: JoinHandle<Result<(), Ended>>) -> Result<(), Ended> {
    shared.close_net();
    wait_finished(shared, server)
}

/// Довести клиент до ошибки входа (когда сервер отказывает) и остановить сеанс.
fn expect_client_auth_error(client: &mut ClientSim<'_>) -> sunset::Error {
    let start = Instant::now();
    loop {
        match client.tick() {
            Err(e) => return e,
            Ok(()) => {
                if start.elapsed() > Duration::from_secs(10) {
                    panic!("client did not fail auth");
                }
                thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

#[test]
fn exec_prints_output_and_reports_exit_status() {
    let _guard = serial();
    let client_key = SignKey::generate(KeyType::Ed25519, None).unwrap();
    let authorized = key_pubkey(&client_key);
    let host_seed = [11u8; 32];
    let host_key = SigningKey::from_bytes(&host_seed)
        .verifying_key()
        .to_bytes();
    let config = Config {
        start_output: b"metrics output\n".to_vec(),
        start_exit: Some(3),
        ..Config::default()
    };
    let shared = Shared::new(host_seed, authorized, config);
    let server = spawn_server(shared.clone());
    let mut inbuf = [0u8; 4096];
    let mut outbuf = [0u8; 4096];
    let runner = Runner::new_client(&mut inbuf, &mut outbuf);
    let mut client = ClientSim::new(
        runner,
        shared.clone(),
        client_key,
        host_key,
        "root",
        AuthPlan::Key,
        SessionPlan::Exec("metrics".into()),
    );
    client
        .pump_until(Duration::from_secs(10), |c| c.authenticated)
        .unwrap();
    client.open_session().unwrap();
    client
        .pump_until(Duration::from_secs(10), |c| {
            c.exit_status.is_some() && c.channel_closed
        })
        .unwrap();
    let _ = client.pump();
    let _ = client.drain_channel();
    assert_eq!(client.exit_status, Some(3));
    assert_eq!(client.input_data, b"metrics output\n");
    assert_eq!(client.pubkey_events, 1);
    assert!(client.hostkey_checked);
    assert_eq!(shared.logins(), 1);
    assert_eq!(shared.logged_in_key(), Some(authorized));
    let started = shared.started().expect("console started");
    assert!(!started.pty);
    assert_eq!(started.command.as_deref(), Some("metrics"));
    assert_eq!(shared.protocol_error(), None);
    let result = stop_server(&shared, server);
    assert_eq!(result, Ok(()));
}

#[test]
fn shell_with_pty_roundtrips_input_output_and_exit() {
    let _guard = serial();
    let config = Config {
        start_eof: false,
        data_write_eagain: 1,
        net_write_eagain: 1,
        net_write_limit: Some(256),
        ..Config::default()
    };
    let mut h = harness(config, AuthPlan::Key, SessionPlan::ShellPty);
    h.client
        .pump_until(Duration::from_secs(10), |c| c.authenticated)
        .unwrap();
    h.client.open_session().unwrap();
    h.client
        .pump_until(Duration::from_secs(10), |c| c.shared.started().is_some())
        .unwrap();
    let started = h.shared.started().unwrap();
    assert!(started.pty);
    assert_eq!(started.command, None);

    h.client.send_input(b"whoami\n").unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while h.shared.console_input() != b"whoami\n" {
        h.client.pump().unwrap();
        if Instant::now() > deadline {
            panic!("console did not receive input");
        }
        thread::sleep(Duration::from_millis(1));
    }

    h.shared.push_console(b"root\n");
    h.client
        .pump_until(Duration::from_secs(10), |c| {
            c.input_data.as_slice() == b"root\n"
        })
        .unwrap();

    h.shared.push_exit(9);
    h.shared.close_console();
    h.client
        .pump_until(Duration::from_secs(10), |c| {
            c.exit_status.is_some() && c.channel_closed
        })
        .unwrap();
    assert_eq!(h.client.exit_status, Some(9));
    assert_eq!(h.client.input_data, b"root\n");
    assert_eq!(h.shared.console_input(), b"whoami\n");
    assert!(!h.shared.shutdowns().contains(&DATA_FD));
    assert_eq!(h.shared.protocol_error(), None);
    assert_eq!(stop_server(&h.shared, h.server), Ok(()));
}

#[test]
fn unauthorized_key_is_refused() {
    let _guard = serial();
    let mut h = start(
        Config::default(),
        AuthPlan::Key,
        SessionPlan::None,
        true,
        false,
    );
    let err = expect_client_auth_error(&mut h.client);
    assert!(!format!("{err:?}").is_empty());
    let result = stop_server(&h.shared, h.server);
    assert_eq!(result, Ok(()));
    assert!(h.shared.refused() >= 1);
    assert_eq!(h.shared.logins(), 0);
}

#[test]
fn password_auth_is_refused() {
    let _guard = serial();
    let mut h = harness(
        Config::default(),
        AuthPlan::PasswordThenSkip,
        SessionPlan::None,
    );
    let _ = expect_client_auth_error(&mut h.client);
    let result = stop_server(&h.shared, h.server);
    assert_eq!(result, Ok(()));
    assert!(h.shared.refused() >= 1);
    assert_eq!(h.shared.logins(), 0);
    assert!(h.client.password_events >= 2);
}

#[test]
fn login_is_refused_when_signature_check_fails() {
    let _guard = serial();
    let mut h = start(
        Config::default(),
        AuthPlan::Key,
        SessionPlan::None,
        false,
        true,
    );
    let _ = expect_client_auth_error(&mut h.client);
    let result = stop_server(&h.shared, h.server);
    assert_eq!(result, Ok(()));
    assert_eq!(h.shared.refused(), 1);
    assert_eq!(h.shared.logins(), 0);
}

#[test]
fn long_exec_and_subsystem_are_refused_then_shell_runs() {
    let _guard = serial();
    let config = Config {
        start_output: b"ok\n".to_vec(),
        start_exit: Some(0),
        start_eof: true,
        ..Config::default()
    };
    let mut h = harness(config, AuthPlan::Key, SessionPlan::RejectThenShell);
    h.client
        .pump_until(Duration::from_secs(10), |c| c.authenticated)
        .unwrap();
    h.client.open_session().unwrap();
    h.client.open_extra_session().unwrap();
    h.client
        .pump_until(Duration::from_secs(10), |c| {
            c.exit_status.is_some() && c.channel_closed
        })
        .unwrap();
    assert_eq!(h.client.exit_status, Some(0));
    assert_eq!(h.client.input_data, b"ok\n");
    assert_eq!(h.client.session_opened_events, 1);
    assert_eq!(
        h.shared.started(),
        Some(Started {
            pty: false,
            command: None
        })
    );
    assert_eq!(h.shared.protocol_error(), None);
    assert_eq!(stop_server(&h.shared, h.server), Ok(()));
}

#[test]
fn channel_data_before_shell_is_discarded() {
    let _guard = serial();
    let config = Config {
        start_eof: false,
        ..Config::default()
    };
    let mut h = harness(config, AuthPlan::Key, SessionPlan::None);
    h.client
        .pump_until(Duration::from_secs(10), |c| c.authenticated)
        .unwrap();
    h.client.open_session().unwrap();
    h.client
        .pump_until(Duration::from_secs(10), |c| c.session_opened_events == 1)
        .unwrap();
    h.client.feed_channel(b"early").unwrap();
    let result = stop_server(&h.shared, h.server);
    assert_eq!(result, Ok(()));
    assert_eq!(h.shared.started(), None);
    assert!(h.shared.console_input().is_empty());
    assert_eq!(h.shared.protocol_error(), None);
}

#[test]
fn data_write_error_stops_input_but_output_continues() {
    let _guard = serial();
    let config = Config {
        start_eof: false,
        data_write_error: true,
        ..Config::default()
    };
    let mut h = harness(config, AuthPlan::Key, SessionPlan::Exec("run".into()));
    h.client
        .pump_until(Duration::from_secs(10), |c| c.authenticated)
        .unwrap();
    h.client.open_session().unwrap();
    h.client
        .pump_until(Duration::from_secs(10), |c| c.shared.started().is_some())
        .unwrap();
    h.client.send_input(b"one").unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while h.shared.data_write_attempts() == 0 {
        h.client.pump().unwrap();
        if Instant::now() > deadline {
            panic!("console write not attempted");
        }
        thread::sleep(Duration::from_millis(1));
    }
    h.client.send_input(b"two").unwrap();
    h.shared.push_console(b"done\n");
    h.shared.push_exit(4);
    h.shared.close_console();
    h.client
        .pump_until(Duration::from_secs(10), |c| {
            c.exit_status.is_some() && c.channel_closed
        })
        .unwrap();
    assert_eq!(h.client.exit_status, Some(4));
    assert_eq!(h.client.input_data, b"done\n");
    let result = stop_server(&h.shared, h.server);
    assert_eq!(result, Ok(()));
    assert!(h.shared.console_input().is_empty());
    assert_eq!(h.shared.protocol_error(), None);
}

#[test]
fn closed_channel_stops_the_output() {
    let _guard = serial();
    let config = Config {
        start_eof: false,
        ..Config::default()
    };
    let mut h = harness(config, AuthPlan::Key, SessionPlan::Exec("logs -f".into()));
    h.client
        .pump_until(Duration::from_secs(10), |c| c.authenticated)
        .unwrap();
    h.client.open_session().unwrap();
    h.client
        .pump_until(Duration::from_secs(10), |c| c.shared.started().is_some())
        .unwrap();
    h.shared.push_console(b"one\n");
    h.client
        .pump_until(Duration::from_secs(10), |c| c.input_data == b"one\n")
        .unwrap();
    // Клиент бросил канал, соединение и вывод консоли остаются.
    let channel = h.client.opened.as_ref().unwrap();
    h.client.runner.channel_close(channel).unwrap();
    h.client.pump().unwrap();
    let result = wait_finished(&h.shared, h.server);
    assert_eq!(result, Err(Ended::Failed("channel closed by client")));
}

#[test]
fn console_read_error_ends_output_and_reports_exit() {
    let _guard = serial();
    let config = Config {
        start_eof: false,
        start_exit: Some(6),
        data_read_error: true,
        ..Config::default()
    };
    let mut h = harness(config, AuthPlan::Key, SessionPlan::Exec("run".into()));
    h.client
        .pump_until(Duration::from_secs(10), |c| c.authenticated)
        .unwrap();
    h.client.open_session().unwrap();
    h.client
        .pump_until(Duration::from_secs(10), |c| c.shared.started().is_some())
        .unwrap();
    h.client
        .pump_until(Duration::from_secs(10), |c| {
            c.exit_status.is_some() && c.channel_closed
        })
        .unwrap();
    assert_eq!(h.client.exit_status, Some(6));
    assert!(h.client.input_data.is_empty());
    assert_eq!(stop_server(&h.shared, h.server), Ok(()));
}

#[test]
fn early_exit_reply_is_kept_for_channel_status() {
    let _guard = serial();
    let config = Config {
        exit_before_reply: Some(17),
        start_output: b"z\n".to_vec(),
        start_eof: true,
        start_exit: None,
        ..Config::default()
    };
    let mut h = harness(config, AuthPlan::Key, SessionPlan::Exec("x".into()));
    h.client
        .pump_until(Duration::from_secs(10), |c| c.authenticated)
        .unwrap();
    h.client.open_session().unwrap();
    h.client
        .pump_until(Duration::from_secs(10), |c| {
            c.exit_status.is_some() && c.channel_closed
        })
        .unwrap();
    assert_eq!(h.client.exit_status, Some(17));
    assert_eq!(h.client.input_data, b"z\n");
    assert_eq!(h.shared.logins(), 1);
    assert_eq!(h.shared.protocol_error(), None);
    assert_eq!(stop_server(&h.shared, h.server), Ok(()));
}

#[test]
fn missing_exit_reply_is_a_failure() {
    let _guard = serial();
    let config = Config {
        start_eof: false,
        ..Config::default()
    };
    let mut h = harness(config, AuthPlan::Key, SessionPlan::Exec("run".into()));
    h.client
        .pump_until(Duration::from_secs(10), |c| c.authenticated)
        .unwrap();
    h.client.open_session().unwrap();
    h.client
        .pump_until(Duration::from_secs(10), |c| c.shared.started().is_some())
        .unwrap();
    h.shared.push_reply(Reply::Verdict(true));
    h.shared.close_console();
    let result = wait_finished(&h.shared, h.server);
    assert_eq!(result, Err(Ended::Failed("kernel reply: no exit code")));
}

#[test]
fn host_key_reply_errors_are_reported() {
    let _guard = serial();
    let cases = [
        (
            Config {
                hostkey: HostKeyMode::WrongReply,
                ..Config::default()
            },
            Err(Ended::Failed("no host key")),
        ),
        (
            Config {
                hostkey: HostKeyMode::WrongKind,
                ..Config::default()
            },
            Err(Ended::Failed("kernel reply: kind")),
        ),
        (
            Config {
                hostkey: HostKeyMode::LongLength,
                ..Config::default()
            },
            Err(Ended::Failed("kernel reply: length")),
        ),
        (
            Config {
                hostkey: HostKeyMode::Eof,
                ..Config::default()
            },
            Err(Ended::Quiet),
        ),
        (
            Config {
                control_write_error: true,
                ..Config::default()
            },
            Err(Ended::Quiet),
        ),
    ];
    for (config, expected) in cases {
        let shared = Shared::new([5; 32], [7; 32], config);
        let server = spawn_server(shared.clone());
        let result = wait_finished(&shared, server);
        assert_eq!(result, expected);
    }
}

#[test]
fn sign_reply_errors_stop_the_session() {
    let _guard = serial();
    for (mode, expected) in [
        (
            SignMode::WrongReply,
            Err(Ended::Failed("protocol error: event")),
        ),
        (SignMode::Eof, Err(Ended::Quiet)),
    ] {
        let mut h = start(
            Config {
                sign: mode,
                ..Config::default()
            },
            AuthPlan::Key,
            SessionPlan::Exec("x".into()),
            true,
            true,
        );
        let start_time = Instant::now();
        while !h.server.is_finished() {
            let _ = h.client.pump();
            let _ = h.client.tick();
            if start_time.elapsed() > Duration::from_secs(10) {
                h.shared.close_net();
                panic!("server did not stop on sign failure");
            }
            thread::sleep(Duration::from_millis(1));
        }
        let result = wait_finished(&h.shared, h.server);
        assert_eq!(result, expected);
    }
}

#[test]
fn poll_error_and_bad_net_input_end_serve() {
    let _guard = serial();

    let shared = Shared::new(
        [3; 32],
        [4; 32],
        Config {
            poll_error: true,
            ..Config::default()
        },
    );
    let server = spawn_server(shared.clone());
    assert_eq!(wait_finished(&shared, server), Err(Ended::Failed("poll")));

    let shared = Shared::new([3; 32], [4; 32], Config::default());
    let server = spawn_server(shared.clone());
    shared.feed_net(b"NOTSSH\r\n");
    assert_eq!(
        wait_finished(&shared, server),
        Err(Ended::Failed("protocol error: input"))
    );
}

#[test]
fn network_write_error_ends_quietly() {
    let _guard = serial();
    let shared = Shared::new(
        [3; 32],
        [4; 32],
        Config {
            net_write_error: true,
            ..Config::default()
        },
    );
    let server = spawn_server(shared.clone());
    shared.feed_net(b"SSH-2.0-OpenSSH_9.0\r\n");
    assert_eq!(wait_finished(&shared, server), Ok(()));
}
