//! Протокол между ядром и процессом SSH (`sshd`, кольцо 3).
//!
//! Протокол SSH с анонимным клиентом (разбор пакетов, обмен ключами, шифр)
//! ведёт процесс: по одному на соединение, без файлов и сети. У ядра остаётся
//! то, что процессу доверить нельзя:
//! - закрытый ключ хоста: процесс получает только подпись хеша обмена;
//! - решение о входе: подпись клиента ядро проверяет само ([`Monitor`]) —
//!   слову процесса «вошёл» оно не верит;
//! - консоль: команда принимается только после такого входа.
//!
//! Дескрипторы процесса: [`NET_FD`] — байты соединения, [`CONTROL_FD`] —
//! кадры этого модуля (запрос процесса, ответ ядра), [`DATA_FD`] — ввод и
//! вывод консоли без кадров (конец записи — EOF).
//!
//! Кадр: вид (байт), длина содержимого (u16, little-endian), содержимое.
#![no_std]
#![forbid(unsafe_code)]

pub mod seats;

pub const NET_FD: usize = 0;
pub const CONTROL_FD: usize = 3;
pub const DATA_FD: usize = 4;

/// Длина команды `ssh host команда`.
pub const MAX_COMMAND: usize = 400;
/// Имя пользователя (у sunset — 31 байт).
pub const MAX_USER: usize = 64;
/// Заголовок кадра.
pub const HEADER: usize = 3;
/// Наибольшее содержимое кадра.
pub const MAX_PAYLOAD: usize = 1 + MAX_COMMAND;
pub const MAX_FRAME: usize = HEADER + MAX_PAYLOAD;

/// Запрос процесса к ядру.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request<'a> {
    /// Открытый ключ хоста.
    HostKey,
    /// Подписать хеш обмена ключами `H`. Первый хеш соединения — его
    /// идентификатор сеанса (RFC 4253, 7.2).
    Sign(&'a [u8; 32]),
    /// Пускает ли ядро с этим ключом (клиент ещё не подписывал).
    Query(&'a [u8; 32]),
    /// Вход: ключ и подпись клиента. `stamp` — флаги и счётчик устройства
    /// FIDO2, `None` — подпись обычного ключа.
    Login {
        key: &'a [u8; 32],
        signature: &'a [u8; 64],
        stamp: Option<&'a [u8; 5]>,
        user: &'a [u8],
    },
    /// Неудачная попытка входа, о которой ядро иначе не узнает (пароль,
    /// ключ не ed25519 и не ed25519-sk).
    Refused,
    /// Запустить консоль: интерактивную (`None`) или одну команду.
    Start { pty: bool, command: Option<&'a str> },
}

/// Ответ ядра. Каждый запрос, кроме `Start`, получает ровно один ответ;
/// [`Reply::Exit`] приходит сам, когда консоль закончила.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    HostKey([u8; 32]),
    Signature([u8; 64]),
    Verdict(bool),
    Exit(u32),
}

const HOST_KEY: u8 = 1;
const SIGN: u8 = 2;
const QUERY: u8 = 3;
const LOGIN: u8 = 4;
const REFUSED: u8 = 5;
const SHELL: u8 = 6;
const EXEC: u8 = 7;
const LOGIN_HARDWARE: u8 = 8;

const R_HOST_KEY: u8 = 0x81;
const R_SIGNATURE: u8 = 0x82;
const R_VERDICT: u8 = 0x83;
const R_EXIT: u8 = 0x84;

/// Собранный кадр.
pub struct Frame {
    buf: [u8; MAX_FRAME],
    len: usize,
}

impl Frame {
    /// `None` — содержимое длиннее [`MAX_PAYLOAD`].
    fn new(kind: u8, parts: &[&[u8]]) -> Option<Self> {
        let mut f = Self {
            buf: [0; MAX_FRAME],
            len: HEADER,
        };
        for p in parts {
            f.buf.get_mut(f.len..f.len + p.len())?.copy_from_slice(p);
            f.len += p.len();
        }
        f.buf[0] = kind;
        f.buf[1..HEADER].copy_from_slice(&((f.len - HEADER) as u16).to_le_bytes());
        Some(f)
    }

    pub fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Длина содержимого кадра по заголовку; `None` — больше допустимого.
pub fn payload_len(header: &[u8; HEADER]) -> Option<usize> {
    let len = usize::from(u16::from_le_bytes([header[1], header[2]]));
    (len <= MAX_PAYLOAD).then_some(len)
}

impl<'a> Request<'a> {
    /// `None` — имя или команда длиннее предела.
    pub fn encode(&self) -> Option<Frame> {
        match *self {
            Self::HostKey => Frame::new(HOST_KEY, &[]),
            Self::Sign(h) => Frame::new(SIGN, &[h]),
            Self::Query(k) => Frame::new(QUERY, &[k]),
            Self::Login {
                key,
                signature,
                stamp,
                user,
            } if user.len() <= MAX_USER => match stamp {
                None => Frame::new(LOGIN, &[key, signature, user]),
                Some(stamp) => Frame::new(LOGIN_HARDWARE, &[key, signature, stamp, user]),
            },
            Self::Login { .. } => None,
            Self::Refused => Frame::new(REFUSED, &[]),
            Self::Start { pty, command: None } => Frame::new(SHELL, &[&[u8::from(pty)]]),
            Self::Start {
                pty,
                command: Some(c),
            } => Frame::new(EXEC, &[&[u8::from(pty)], c.as_bytes()]),
        }
    }

    pub fn decode(kind: u8, p: &'a [u8]) -> Option<Self> {
        Some(match kind {
            HOST_KEY if p.is_empty() => Self::HostKey,
            SIGN => Self::Sign(p.try_into().ok()?),
            QUERY => Self::Query(p.try_into().ok()?),
            LOGIN | LOGIN_HARDWARE => {
                let (key, rest) = p.split_first_chunk()?;
                let (signature, mut user) = rest.split_first_chunk()?;
                let mut stamp = None;
                if kind == LOGIN_HARDWARE {
                    let (s, rest) = user.split_first_chunk()?;
                    stamp = Some(s);
                    user = rest;
                }
                if user.len() > MAX_USER {
                    return None;
                }
                Self::Login {
                    key,
                    signature,
                    stamp,
                    user,
                }
            }
            REFUSED if p.is_empty() => Self::Refused,
            SHELL | EXEC => {
                let (&pty, rest) = p.split_first()?;
                let command = match kind {
                    EXEC if rest.len() <= MAX_COMMAND => Some(core::str::from_utf8(rest).ok()?),
                    SHELL if rest.is_empty() => None,
                    _ => return None,
                };
                Self::Start {
                    pty: pty == 1,
                    command,
                }
            }
            _ => return None,
        })
    }
}

impl Reply {
    pub fn encode(&self) -> Frame {
        match self {
            Self::HostKey(k) => Frame::new(R_HOST_KEY, &[k]),
            Self::Signature(s) => Frame::new(R_SIGNATURE, &[s]),
            Self::Verdict(v) => Frame::new(R_VERDICT, &[&[u8::from(*v)]]),
            Self::Exit(c) => Frame::new(R_EXIT, &[&c.to_le_bytes()]),
        }
        .expect("replies are shorter than MAX_PAYLOAD")
    }

    pub fn decode(kind: u8, p: &[u8]) -> Option<Self> {
        Some(match kind {
            R_HOST_KEY => Self::HostKey(p.try_into().ok()?),
            R_SIGNATURE => Self::Signature(p.try_into().ok()?),
            R_VERDICT => Self::Verdict(p == [1]),
            R_EXIT => Self::Exit(u32::from_le_bytes(p.try_into().ok()?)),
            _ => return None,
        })
    }
}

/// Данные, которые подписывает клиент при входе ключом (RFC 4252, 7).
pub struct SignedData {
    buf: [u8; SIGNED_FIXED + MAX_USER],
    len: usize,
}

/// Всё, кроме имени пользователя.
const SIGNED_FIXED: usize = 181;

const FILE_KEY: &[u8] = b"ssh-ed25519";
const HARDWARE_KEY: &[u8] = b"sk-ssh-ed25519@openssh.com";
/// Приложение аппаратного ключа: другие ядро не принимает.
const APPLICATION: &[u8] = b"ssh:";

impl SignedData {
    /// `None` — имя длиннее [`MAX_USER`].
    pub fn new(session: &[u8; 32], user: &[u8], key: &[u8; 32], hardware: bool) -> Option<Self> {
        if user.len() > MAX_USER {
            return None;
        }
        let mut d = Self {
            buf: [0; SIGNED_FIXED + MAX_USER],
            len: 0,
        };
        d.string(session);
        d.raw(&[50]); // SSH_MSG_USERAUTH_REQUEST
        d.string(user);
        d.string(b"ssh-connection");
        d.string(b"publickey");
        d.raw(&[1]);
        let name = if hardware { HARDWARE_KEY } else { FILE_KEY };
        let application = if hardware { 4 + APPLICATION.len() } else { 0 };
        d.string(name);
        d.raw(&((4 + name.len() + 4 + key.len() + application) as u32).to_be_bytes());
        d.string(name);
        d.string(key);
        if hardware {
            d.string(APPLICATION);
        }
        Some(d)
    }

    fn raw(&mut self, b: &[u8]) {
        self.buf[self.len..self.len + b.len()].copy_from_slice(b);
        self.len += b.len();
    }

    fn string(&mut self, b: &[u8]) {
        self.raw(&(b.len() as u32).to_be_bytes());
        self.raw(b);
    }

    pub fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Ключи ядра, к которым обращается [`Monitor`].
pub trait Keys {
    fn host_key(&self) -> [u8; 32];
    fn sign(&self, hash: &[u8; 32]) -> [u8; 64];
    /// Пускает ли ядро с ключом `key`.
    fn authorized(&self, key: &[u8; 32]) -> bool;
    /// Верна ли подпись `signature` данных `data` ключом `key`. Аппаратный ли
    /// он, решает список ключей, а не наличие `stamp`.
    fn verify(
        &self,
        key: &[u8; 32],
        data: &[u8],
        signature: &[u8; 64],
        stamp: Option<&[u8; 5]>,
    ) -> bool;
}

/// Что делать ядру по запросу.
#[derive(Debug, PartialEq, Eq)]
pub enum Step<'a> {
    /// Ответить процессу.
    Reply(Reply),
    /// Отказ во входе: учесть и ответить `Verdict(false)`.
    Failed,
    /// Вход ключом: учесть и ответить `Verdict(true)`.
    LoggedIn([u8; 32]),
    /// Запустить консоль.
    Start { pty: bool, command: Option<&'a str> },
}

/// Порядок запросов одного соединения. `Err` — процесс нарушил протокол:
/// исправная программа так не делает, ядро завершает её.
#[derive(Default)]
pub struct Monitor {
    session: Option<[u8; 32]>,
    key: Option<[u8; 32]>,
    started: bool,
    /// Подписей ключом хоста за соединение.
    signatures: u32,
    /// Ключ хоста отдан: второй раз он исправному процессу не нужен.
    host_key: bool,
    /// Вопросов о ключах до входа.
    queries: u32,
}

/// Вопросов о разрешённых ключах на соединение — не больше: отказы считает
/// ядро, а на «да» захваченный процесс спрашивал бы без конца, и каждый ответ
/// стоит ядру процессора. Клиент подписывает первым же разрешённым ключом.
pub const MAX_QUERIES: u32 = 32;

/// Подписей ключом хоста на соединение — не больше: смена ключей шифра идёт
/// раз в гигабайт-другой (RFC 4253, 9), а захваченный процесс после входа
/// иначе подписывал бы ключом хоста что угодно без счёта (аудит 2026-12-16,
/// M13).
pub const MAX_SIGNATURES: u32 = 256;

/// Из них — сразу, без оглядки на [`Spent`]: обмен до входа и запас.
pub const FREE_SIGNATURES: u32 = 4;
/// Ещё одна — за столько байт соединения: чаще ключи не меняет и клиент с
/// `RekeyLimit 32K`.
pub const BYTES_PER_SIGNATURE: u64 = 16 * 1024;
/// Или за столько секунд: клиент с `RekeyLimit default 1m` меняет их и в тишине.
pub const SECONDS_PER_SIGNATURE: u64 = 60;

/// Сколько соединение уже передало и длится. Подпись — это чужой обмен
/// ключами, в котором захваченный процесс выдаёт себя за хост: все 256 сразу
/// он не получит.
#[derive(Debug, Default, Clone, Copy)]
pub struct Spent {
    /// Байт в обе стороны.
    pub bytes: u64,
    pub seconds: u64,
}

impl Spent {
    fn signatures(self) -> u32 {
        let earned = (self.bytes / BYTES_PER_SIGNATURE)
            .saturating_add(self.seconds / SECONDS_PER_SIGNATURE);
        let most = u64::from(MAX_SIGNATURES - FREE_SIGNATURES);
        FREE_SIGNATURES + earned.min(most) as u32
    }
}

impl Monitor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn request<'a>(
        &mut self,
        request: Request<'a>,
        keys: &impl Keys,
        spent: Spent,
    ) -> Result<Step<'a>, &'static str> {
        let before_login = matches!(
            request,
            Request::Query(_) | Request::Login { .. } | Request::Refused
        );
        if before_login && self.key.is_some() {
            return Err("authentication after login");
        }
        Ok(match request {
            Request::HostKey => {
                if core::mem::replace(&mut self.host_key, true) {
                    return Err("second host key request");
                }
                Step::Reply(Reply::HostKey(keys.host_key()))
            }
            Request::Sign(h) => {
                // До входа — одна подпись на соединение: захваченный процесс
                // анонима не получает ключ хоста в пользование. После входа
                // клиент меняет ключи шифра, сколько нужно (RFC 4253, 9);
                // идентификатор сеанса остаётся первым.
                if self.session.is_some() && self.key.is_none() {
                    return Err("second host signature before login");
                }
                self.signatures += 1;
                if self.signatures > spent.signatures() {
                    return Err("too many host signatures");
                }
                self.session.get_or_insert(*h);
                Step::Reply(Reply::Signature(keys.sign(h)))
            }
            Request::Query(k) => {
                self.queries += 1;
                if self.queries > MAX_QUERIES {
                    return Err("too many key queries");
                }
                if keys.authorized(k) {
                    Step::Reply(Reply::Verdict(true))
                } else {
                    Step::Failed
                }
            }
            Request::Login {
                key,
                signature,
                stamp,
                user,
            } => {
                let session = self.session.ok_or("login before key exchange")?;
                let data = SignedData::new(&session, user, key, stamp.is_some())
                    .ok_or("user name too long")?;
                if keys.authorized(key) && keys.verify(key, data.bytes(), signature, stamp) {
                    self.key = Some(*key);
                    Step::LoggedIn(*key)
                } else {
                    Step::Failed
                }
            }
            Request::Refused => Step::Failed,
            Request::Start { pty, command } => {
                if self.key.is_none() {
                    return Err("console before login");
                }
                if core::mem::replace(&mut self.started, true) {
                    return Err("second console");
                }
                Step::Start { pty, command }
            }
        })
    }
}
