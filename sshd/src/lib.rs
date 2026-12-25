//! Логика процесса SSH (`sshd`) без системных вызовов.
//!
//! Протокол с одним клиентом (sunset) ведёт цикл [`serve`]: байты соединения,
//! запросы к ядру (кадры [`wsos_sshmon`]) и консоль по дескрипторам
//! [`wsos_sshmon`]. Всё, что зависит от ОС, — чтение, запись, опрос и
//! `shutdown_write` — приходит через [`Host`]; точка входа с системными
//! вызовами Linux остаётся в `main.rs`. Так цикл проверяется на хосте с
//! поддельным ядром и настоящим клиентом sunset.
#![cfg_attr(not(test), no_std)]
#![deny(unsafe_code)]

use core::cell::{Cell, RefCell};
use sunset::{ChanData, ChanFail, ChanHandle, Event, PubKey, Runner, ServEvent, Server, SignKey};
use wsos_sshmon::{
    CONTROL_FD, DATA_FD, HEADER, MAX_COMMAND, MAX_PAYLOAD, NET_FD, Reply, Request, payload_len,
};

const EAGAIN: isize = -11;
const POLLIN: u16 = 1;
const POLLOUT: u16 = 4;

/// Операции ОС, нужные циклу SSH.
pub trait Host {
    /// `read(2)`: >0 — прочитано, [`EAGAIN`] — данных нет, <=0 — конец/ошибка.
    fn read(&mut self, fd: usize, out: &mut [u8]) -> isize;
    /// `write(2)`: >0 — записано, иначе ошибка.
    fn write(&mut self, fd: usize, input: &[u8]) -> isize;
    /// `poll(2)`: <0 — ошибка, иначе 0 или число готовых дескрипторов.
    fn poll(&mut self, fds: &mut [PollFd]) -> isize;
    /// Конец записи в дескриптор (`SHUT_WR`).
    fn shutdown_write(&mut self, fd: usize);
}

/// `struct pollfd` без приватных полей: можно подменить в тестах.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PollFd {
    pub fd: i32,
    pub events: u16,
    pub revents: u16,
}

impl PollFd {
    /// Без событий дескриптор не участвует (`fd = -1`).
    pub fn new(fd: usize, events: u16) -> Self {
        Self {
            fd: if events == 0 { -1 } else { fd as i32 },
            events,
            revents: 0,
        }
    }
}

/// Чем закончился `serve` без сообщения протокола.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// Выйти с кодом 0: ядро закончило соединение или сеанс.
    Quiet,
    /// Написать причину в stderr и выйти с кодом 1.
    Failed(&'static str),
}

impl From<&'static str> for Ended {
    fn from(reason: &'static str) -> Self {
        Self::Failed(reason)
    }
}

/// Один сеанс SSH: байты соединения и запросы к ядру.
pub fn serve<H: Host>(mut runner: Runner<'_, Server>, host: H) -> Result<(), Ended> {
    let k = Kernel {
        host: RefCell::new(host),
        exit: Cell::new(None),
        failure: Cell::new(None),
        signed: Cell::new(false),
        logged_in: Cell::new(false),
    };
    let _guard = ActiveGuard;
    slot::install(&k);

    let hostkey = host_key(&k)?;
    let mut s = Session::default();
    let mut net = Buf::<4096>::new();
    let mut input = Buf::<4096>::new();
    let mut output = Buf::<2048>::new();
    loop {
        let mut moved = false;
        while step(&mut runner, &k, &mut s, &hostkey)? {
            moved = true;
        }

        // Клиенту.
        while runner.is_output_pending() {
            let n = match k.write(NET_FD, runner.output_buf()) {
                n if n > 0 => n as usize,
                EAGAIN => break,
                _ => return Ok(()),
            };
            runner.consume_output(n);
            moved = true;
        }

        // От клиента.
        if net.is_empty() && runner.is_input_ready() {
            match k.read(NET_FD, &mut net.data) {
                n if n > 0 => net.filled(n as usize),
                EAGAIN => {}
                _ => return Ok(()),
            }
        }
        if !net.is_empty() {
            let n = runner
                .input(net.rest())
                .map_err(|_| "protocol error: input")?;
            check_failure(&k)?;
            net.take(n);
            moved |= n > 0;
        }

        moved |= channel_input(&mut runner, &k, &mut s, &mut input)?;
        moved |= channel_output(&mut runner, &k, &mut s, &mut output)?;
        check_failure(&k)?;

        if !moved {
            // Ждать того, что сдвинет сеанс с места.
            let on = |wanted: bool, event: u16| if wanted { event } else { 0 };
            let mut fds = [
                PollFd::new(
                    NET_FD,
                    on(net.is_empty() && runner.is_input_ready(), POLLIN)
                        | on(runner.is_output_pending(), POLLOUT),
                ),
                PollFd::new(
                    DATA_FD,
                    on(s.started && !s.output_done && output.is_empty(), POLLIN)
                        | on(!input.is_empty(), POLLOUT),
                ),
            ];
            if k.poll(&mut fds) < 0 {
                return Err(Ended::Failed("poll"));
            }
        }
    }
}

/// Состояние ядра и текущего сеанса между вызовами [`Host`].
struct Kernel<H: Host> {
    host: RefCell<H>,
    /// Код выхода консоли, пришедший раньше ответа на запрос.
    exit: Cell<Option<u32>>,
    /// Ошибка обмена с ядром изнутри подписи ключом хоста.
    failure: Cell<Option<Ended>>,
    /// Ключ хоста уже подписал обмен этого соединения.
    signed: Cell<bool>,
    logged_in: Cell<bool>,
}

impl<H: Host> Kernel<H> {
    /// Ключи шифра до входа согласуют один раз. Второй раз просит клиент, а
    /// ядро сочло бы вторую подпись делом захваченного процесса: соединение
    /// кончается здесь.
    fn sign(&self, hash: &[u8; 32]) -> Result<Option<[u8; 64]>, Ended> {
        if self.signed.replace(true) && !self.logged_in.get() {
            return Err(Ended::Failed("second key exchange before login"));
        }
        Ok(match call(self, &Request::Sign(hash))? {
            Some(Reply::Signature(s)) => Some(s),
            _ => None,
        })
    }

    fn with<R>(&self, f: impl FnOnce(&mut H) -> R) -> R {
        let mut host = self.host.borrow_mut();
        f(&mut host)
    }

    fn read(&self, fd: usize, out: &mut [u8]) -> isize {
        self.with(|h| h.read(fd, out))
    }

    fn write(&self, fd: usize, buf: &[u8]) -> isize {
        self.with(|h| h.write(fd, buf))
    }

    fn poll(&self, fds: &mut [PollFd]) -> isize {
        self.with(|h| h.poll(fds))
    }

    fn shutdown_write(&self, fd: usize) {
        self.with(|h| h.shutdown_write(fd))
    }
}

fn check_failure<H: Host>(k: &Kernel<H>) -> Result<(), Ended> {
    if let Some(e) = k.failure.take() {
        return Err(e);
    }
    Ok(())
}

/// Подпись ключом хоста: закрытый ключ у ядра, `sunset` зовёт эту функцию
/// без контекста. Текущий `Kernel` кладётся в статический слот на время
/// [`serve`].
#[allow(unsafe_code)]
mod slot {
    use super::{Host, Kernel};
    use core::cell::UnsafeCell;

    #[derive(Clone, Copy)]
    struct SignSlot {
        data: *const (),
        sign: unsafe fn(*const (), &[u8]) -> Option<[u8; 64]>,
    }

    struct Active(UnsafeCell<Option<SignSlot>>);
    // SAFETY: у процесса sshd один поток; хостовые тесты запускают `serve`
    // по очереди (общий замок в тестах).
    unsafe impl Sync for Active {}
    static ACTIVE: Active = Active(UnsafeCell::new(None));

    pub(super) fn install<H: Host>(k: &Kernel<H>) {
        let slot = SignSlot {
            data: k as *const Kernel<H> as *const (),
            sign: trampoline::<H>,
        };
        // SAFETY: один поток, слот снимается `clear` при выходе из `serve`.
        unsafe { *ACTIVE.0.get() = Some(slot) };
    }

    pub(super) fn clear() {
        // SAFETY: тот же поток, что и в `install`.
        unsafe { *ACTIVE.0.get() = None };
    }

    pub(super) fn sign(hash: &[u8]) -> Option<[u8; 64]> {
        // SAFETY: слот установлен на время `serve` в этом же потоке.
        let slot = unsafe { *ACTIVE.0.get() }?;
        // SAFETY: `data` указывает на живой `Kernel` этого вызова `serve`.
        unsafe { (slot.sign)(slot.data, hash) }
    }

    unsafe fn trampoline<H: Host>(data: *const (), hash: &[u8]) -> Option<[u8; 64]> {
        // SAFETY: `data` — адрес `Kernel<H>` на стеке `serve`.
        let k = unsafe { &*(data as *const Kernel<H>) };
        let hash: &[u8; 32] = hash.try_into().ok()?;
        match k.sign(hash) {
            Ok(signature) => signature,
            Err(e) => {
                if k.failure.get().is_none() {
                    k.failure.set(Some(e));
                }
                None
            }
        }
    }
}

struct ActiveGuard;

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        slot::clear();
    }
}

/// Подпись хеша обмена ключом хоста: ключ у ядра.
fn host_sign(hash: &[u8]) -> Option<[u8; 64]> {
    slot::sign(hash)
}

// Запросы к ядру. Дескриптор блокирующий: ответ приходит сразу.

fn read_exact<H: Host>(k: &Kernel<H>, fd: usize, mut out: &mut [u8]) -> Result<(), Ended> {
    while !out.is_empty() {
        match k.read(fd, out) {
            n if n > 0 => out = &mut out[n as usize..],
            _ => return Err(Ended::Quiet), // ядро закончило соединение
        }
    }
    Ok(())
}

fn reply<H: Host>(k: &Kernel<H>) -> Result<Reply, Ended> {
    let mut header = [0; HEADER];
    read_exact(k, CONTROL_FD, &mut header)?;
    let mut payload = [0; MAX_PAYLOAD];
    let Some(len) = payload_len(&header) else {
        return Err(Ended::Failed("kernel reply: length"));
    };
    read_exact(k, CONTROL_FD, &mut payload[..len])?;
    Reply::decode(header[0], &payload[..len]).ok_or(Ended::Failed("kernel reply: kind"))
}

/// Отправляет запрос; `Ok(false)` — он не помещается в кадр.
fn send<H: Host>(k: &Kernel<H>, request: &Request) -> Result<bool, Ended> {
    let Some(frame) = request.encode() else {
        return Ok(false);
    };
    let mut left = frame.bytes();
    while !left.is_empty() {
        match k.write(CONTROL_FD, left) {
            n if n > 0 => left = &left[n as usize..],
            _ => return Err(Ended::Quiet),
        }
    }
    Ok(true)
}

fn call<H: Host>(k: &Kernel<H>, request: &Request) -> Result<Option<Reply>, Ended> {
    if !send(k, request)? {
        return Ok(None);
    }
    loop {
        match reply(k)? {
            Reply::Exit(code) => k.exit.set(Some(code)),
            r => return Ok(Some(r)),
        }
    }
}

fn allowed<H: Host>(k: &Kernel<H>, request: &Request) -> Result<bool, Ended> {
    Ok(matches!(call(k, request)?, Some(Reply::Verdict(true))))
}

fn exit_code<H: Host>(k: &Kernel<H>) -> Result<u32, Ended> {
    if let Some(code) = k.exit.get() {
        return Ok(code);
    }
    match reply(k)? {
        Reply::Exit(code) => Ok(code),
        _ => Err(Ended::Failed("kernel reply: no exit code")),
    }
}

fn host_key<H: Host>(k: &Kernel<H>) -> Result<SignKey, Ended> {
    let Some(Reply::HostKey(key)) = call(k, &Request::HostKey)? else {
        return Err(Ended::Failed("no host key"));
    };
    SignKey::remote_ed25519(&key, host_sign).map_err(|_| Ended::Failed("bad host key"))
}

/// Байты между чтением и записью.
struct Buf<const N: usize> {
    data: [u8; N],
    start: usize,
    end: usize,
}

impl<const N: usize> Buf<N> {
    const fn new() -> Self {
        Self {
            data: [0; N],
            start: 0,
            end: 0,
        }
    }

    fn is_empty(&self) -> bool {
        self.start == self.end
    }

    fn rest(&self) -> &[u8] {
        &self.data[self.start..self.end]
    }

    fn take(&mut self, n: usize) {
        self.start += n;
    }

    fn filled(&mut self, n: usize) {
        (self.start, self.end) = (0, n);
    }
}

#[derive(Default)]
struct Session {
    channel: Option<ChanHandle>,
    pty: bool,
    /// Консоль запущена.
    started: bool,
    /// Ввода больше не будет: клиент его закончил или консоль не читает.
    input_done: bool,
    /// Консоль закончила вывод.
    output_done: bool,
    /// Клиенту отправлены код выхода и CLOSE.
    closed: bool,
}

/// Данные канала клиента — консоли.
fn channel_input<const N: usize, H: Host>(
    runner: &mut Runner<'_, Server>,
    k: &Kernel<H>,
    s: &mut Session,
    input: &mut Buf<N>,
) -> Result<bool, Ended> {
    let Some(channel) = &s.channel else {
        return Ok(false);
    };
    let mut moved = false;
    if input.is_empty()
        && let Some((num, kind, _)) = runner.read_channel_ready()
    {
        moved = true;
        // Лишнее (до запуска консоли, после её конца) отбрасывается: иначе
        // оно заперло бы остальные пакеты соединения.
        if num != channel.num() || kind != ChanData::Normal || !s.started || s.input_done {
            runner
                .discard_read_channel(channel)
                .map_err(|_| "protocol error: channel data")?;
        } else {
            let n = runner
                .read_channel(channel, kind, &mut input.data)
                .map_err(|_| "protocol error: channel data")?;
            input.filled(n);
        }
    }
    if !input.is_empty() {
        match k.write(DATA_FD, input.rest()) {
            n if n > 0 => {
                input.take(n as usize);
                moved = true;
            }
            EAGAIN => {}
            _ => {
                input.filled(0);
                s.input_done = true;
                moved = true;
            }
        }
    }
    if s.started
        && !s.input_done
        && input.is_empty()
        && runner.read_channel_ready().is_none()
        && runner.is_channel_eof(channel)
    {
        k.shutdown_write(DATA_FD);
        s.input_done = true;
        moved = true;
    }
    Ok(moved)
}

/// Вывод консоли — в канал клиента; в конце — код выхода.
fn channel_output<const N: usize, H: Host>(
    runner: &mut Runner<'_, Server>,
    k: &Kernel<H>,
    s: &mut Session,
    output: &mut Buf<N>,
) -> Result<bool, Ended> {
    let Some(channel) = &s.channel else {
        return Ok(false);
    };
    if !s.started || s.closed {
        return Ok(false);
    }
    // Окно закрытого канала ещё не пусто, и вывод (`logs -f`) шёл бы дальше.
    if runner.is_channel_closed(channel) {
        return Err(Ended::Failed("channel closed by client"));
    }
    let mut moved = false;
    if output.is_empty() && !s.output_done {
        match k.read(DATA_FD, &mut output.data) {
            n if n > 0 => output.filled(n as usize),
            EAGAIN => return Ok(false),
            _ => s.output_done = true,
        }
        moved = true;
    }
    // `Some(0)` — сейчас нельзя (окно клиента, обмен ключами), `None` —
    // клиент закрыл канал.
    let room = runner
        .write_channel_ready(channel, ChanData::Normal)
        .map_err(|_| "protocol error: channel")?;
    match room {
        None => return Err(Ended::Failed("channel closed by client")),
        // Код выхода и CLOSE окна не занимают: им хватит пустого буфера.
        Some(0) if !output.is_empty() || runner.is_output_pending() => {}
        _ if !output.is_empty() => {
            let n = runner
                .write_channel(channel, ChanData::Normal, output.rest())
                .map_err(|_| "channel closed by client")?;
            output.take(n);
            moved |= n > 0;
        }
        _ if s.output_done => {
            runner
                .channel_exit(channel, exit_code(k)?)
                .map_err(|_| "protocol error: exit status")?;
            s.closed = true;
            moved = true;
        }
        _ => {}
    }
    Ok(moved)
}

/// Одно событие sunset; `false` — событий нет.
fn step<H: Host>(
    runner: &mut Runner<'_, Server>,
    k: &Kernel<H>,
    s: &mut Session,
    host: &SignKey,
) -> Result<bool, Ended> {
    let result = runner.progress();
    check_failure(k)?;
    let event = match result.map_err(|_| "protocol error")? {
        Event::Serv(e) => e,
        Event::Progressed => return Ok(true),
        Event::None => return Ok(false),
        Event::Cli(_) => return Err(Ended::Failed("client event")),
    };
    let event_err = |_| Ended::Failed("protocol error: event");
    let done = match event {
        ServEvent::Hostkeys(h) => h.hostkeys(&[host]).map_err(event_err),
        // Вход без проверки не разрешается: отказ (Drop) просит клиента
        // пройти проверку ключом.
        ServEvent::FirstAuth(_) => Ok(()),
        ServEvent::PasswordAuth(_) => {
            allowed(k, &Request::Refused)?;
            Ok(())
        }
        ServEvent::PubkeyAuth(a) => {
            let key = match a.pubkey() {
                Ok(PubKey::Ed25519(k)) => Some(k.key.0),
                Ok(PubKey::SkEd25519(k)) => Some(k.key.0),
                _ => None,
            };
            let ok = match key {
                Some(key) => match a.ed25519_signature() {
                    Some((signature, stamp)) => {
                        let user = a.raw_username().map_err(|_| "user name")?.0;
                        let ok = allowed(
                            k,
                            &Request::Login {
                                key: &key,
                                signature: &signature,
                                stamp: stamp.as_ref(),
                                user,
                            },
                        )?;
                        k.logged_in.set(ok);
                        ok
                    }
                    None => allowed(k, &Request::Query(&key))?,
                },
                None => allowed(k, &Request::Refused)?,
            };
            if ok {
                a.allow().map_err(event_err)
            } else {
                a.reject().map_err(event_err)
            }
        }
        ServEvent::Authenticated => Ok(()),
        ServEvent::OpenSession(o) => {
            if s.channel.is_none() {
                o.accept().map(|c| s.channel = Some(c)).map_err(event_err)
            } else {
                o.reject(ChanFail::SSH_OPEN_ADMINISTRATIVELY_PROHIBITED)
                    .map_err(event_err)
            }
        }
        ServEvent::SessionPty(p) => {
            s.pty = true;
            p.succeed().map_err(event_err)
        }
        ServEvent::SessionShell(e) => {
            if start(s, k, None)? {
                e.succeed().map_err(event_err)
            } else {
                e.fail().map_err(event_err)
            }
        }
        ServEvent::SessionExec(e) => {
            let ok = match e.command() {
                Ok(c) if c.len() <= MAX_COMMAND => start(s, k, Some(c))?,
                _ => false,
            };
            if ok {
                e.succeed().map_err(event_err)
            } else {
                e.fail().map_err(event_err)
            }
        }
        // Подсистемы (sftp) и переменные окружения не поддерживаются. Отказ
        // явный: у запроса переменной окружения в sunset 0.6 нет ответа
        // при удалении, и без него sunset завершает сеанс с BadUsage.
        ServEvent::SessionSubsystem(e) => e.fail().map_err(event_err),
        ServEvent::SessionEnv(e) => e.fail().map_err(event_err),
        ServEvent::Defunct => return Err(Ended::Quiet),
        ServEvent::PollAgain => Ok(()),
    };
    check_failure(k)?;
    done?;
    Ok(true)
}

fn start<H: Host>(s: &mut Session, k: &Kernel<H>, command: Option<&str>) -> Result<bool, Ended> {
    if s.started {
        return Ok(false);
    }
    s.started = send(
        k,
        &Request::Start {
            pty: s.pty,
            command,
        },
    )?;
    Ok(s.started)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buf_hands_out_and_takes_bytes() {
        let mut b = Buf::<8>::new();
        assert!(b.is_empty());
        assert!(b.rest().is_empty());
        b.filled(5);
        b.data[..5].copy_from_slice(b"hello");
        assert!(!b.is_empty());
        assert_eq!(b.rest(), b"hello");
        b.take(2);
        assert_eq!(b.rest(), b"llo");
        b.take(3);
        assert!(b.is_empty());
        b.filled(3);
        assert_eq!(b.rest(), b"hel");
    }

    #[test]
    fn pollfd_without_events_is_disabled() {
        let off = PollFd::new(NET_FD, 0);
        assert_eq!(off.fd, -1);
        assert_eq!(off.events, 0);
        let on = PollFd::new(DATA_FD, POLLIN | POLLOUT);
        assert_eq!(on.fd, DATA_FD as i32);
        assert_eq!(on.events, POLLIN | POLLOUT);
        assert_eq!(on.revents, 0);
    }

    /// Ядро, которое считает запросы и не отвечает.
    struct Silent(usize);

    impl Host for Silent {
        fn read(&mut self, _: usize, _: &mut [u8]) -> isize {
            0
        }
        fn write(&mut self, _: usize, buf: &[u8]) -> isize {
            self.0 += 1;
            buf.len() as isize
        }
        fn poll(&mut self, _: &mut [PollFd]) -> isize {
            0
        }
        fn shutdown_write(&mut self, _: usize) {}
    }

    /// Второй обмен ключами до входа не доходит до ядра: оно приняло бы его за
    /// дело захваченного процесса. После входа ключи меняют сколько нужно.
    #[test]
    fn the_host_key_signs_once_before_login() {
        let k = Kernel {
            host: RefCell::new(Silent(0)),
            exit: Cell::new(None),
            failure: Cell::new(None),
            signed: Cell::new(false),
            logged_in: Cell::new(false),
        };
        let second = Err(Ended::Failed("second key exchange before login"));
        assert_ne!(k.sign(&[1; 32]), second);
        let asked = k.host.borrow().0;
        assert!(asked > 0);
        assert_eq!(k.sign(&[2; 32]), second);
        assert_eq!(k.host.borrow().0, asked);
        k.logged_in.set(true);
        assert_ne!(k.sign(&[3; 32]), second);
        assert!(k.host.borrow().0 > asked);
    }

    #[test]
    fn ended_from_reason_is_a_failure() {
        assert_eq!(Ended::from("x"), Ended::Failed("x"));
        assert_eq!(Ended::Failed("x"), Ended::Failed("x"));
    }
}
