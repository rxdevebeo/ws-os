//! Аппаратные ключи FIDO2 (`sk-ssh-ed25519@openssh.com`, OpenSSH
//! `PROTOCOL.u2f`): закрытая часть не покидает устройство, и каждая подпись
//! требует касания.
//!
//! Устройство подписывает не сами данные, а `SHA-256(приложение) || флаги ||
//! счётчик || SHA-256(данные)`; флаги и счётчик приходят вместе с подписью.
//! Какой это ключ, решает доверенная запись (секрет образа, список ключей), а
//! не присланная подпись: иначе подпись без касания сошла бы за обычную.
//!
//! Счётчик только проверяется подписью: у многих устройств он общий на все
//! сайты или всегда ноль, порядок по нему не установить.

use alloc::vec::Vec;

/// Имя алгоритма в ключе и подписи.
pub const NAME: &str = "sk-ssh-ed25519@openssh.com";
/// Приложение ключа: то, что `ssh-keygen -t ed25519-sk` ставит само. Другие не
/// принимаются — так ключ, выданный сайту, не подойдёт для входа и выпусков.
pub const APPLICATION: &str = "ssh:";
/// SHA-256 от [`APPLICATION`].
const APPLICATION_SHA256: [u8; 32] = [
    0xe3, 0x06, 0x10, 0xe8, 0xa1, 0x62, 0x11, 0x59, 0x60, 0xfe, 0x1e, 0xc2, 0x23, 0xe6, 0x52, 0x9c,
    0x9f, 0x4b, 0x6e, 0x80, 0x20, 0x0d, 0xcb, 0x5e, 0x5c, 0x32, 0x1c, 0x8a, 0xf1, 0xe2, 0xb1, 0xbf,
];

/// Флаг «пользователь коснулся устройства».
pub const TOUCHED: u8 = 1;
/// Флаг «устройство проверило PIN или отпечаток».
pub const VERIFIED: u8 = 4;

/// Чем подписывает ключ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Kind {
    /// Обычный ключ в файле.
    #[default]
    File,
    /// Устройство, с касанием.
    Touch,
    /// Устройство, с касанием и PIN (`pin=required`).
    Pin,
}

impl Kind {
    /// Имя алгоритма в строке ключа.
    pub fn algorithm(self) -> &'static str {
        match self {
            Kind::File => "ssh-ed25519",
            Kind::Touch | Kind::Pin => NAME,
        }
    }

    /// Как назвать ключ человеку и программам; `None` — обычный.
    pub fn name(self) -> Option<&'static str> {
        match self {
            Kind::File => None,
            Kind::Touch => Some("touch"),
            Kind::Pin => Some("pin"),
        }
    }
}

/// Что устройство добавило к подписи.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    pub flags: u8,
    pub counter: u32,
}

impl Stamp {
    /// Флаги и счётчик, как они стоят в подписи.
    pub fn from_bytes(b: [u8; 5]) -> Stamp {
        Stamp {
            flags: b[0],
            counter: u32::from_be_bytes([b[1], b[2], b[3], b[4]]),
        }
    }
}

/// Байты, которые должна удостоверять подпись Ed25519 ключа вида `kind` под
/// `data`. Отказ — подпись не того вида, без касания или без нужного PIN.
pub fn signed(
    kind: Kind,
    stamp: Option<Stamp>,
    data: &[u8],
    sha256: impl Fn(&[u8]) -> [u8; 32],
) -> Result<Vec<u8>, &'static str> {
    let stamp = match (kind, stamp) {
        (Kind::File, None) => return Ok(data.to_vec()),
        (Kind::File, Some(_)) => {
            return Err("a hardware key signature, and the trusted key is an ordinary one");
        }
        (_, None) => return Err("an ordinary signature, and the trusted key is a hardware one"),
        (_, Some(s)) => s,
    };
    if stamp.flags & TOUCHED == 0 {
        return Err("signed without touching the hardware key");
    }
    if kind == Kind::Pin && stamp.flags & VERIFIED == 0 {
        return Err("signed without the PIN of the hardware key (ssh-keygen -O verify-required)");
    }
    let mut m = Vec::with_capacity(69);
    m.extend_from_slice(&APPLICATION_SHA256);
    m.push(stamp.flags);
    m.extend_from_slice(&stamp.counter.to_be_bytes());
    m.extend_from_slice(&sha256(data));
    Ok(m)
}
