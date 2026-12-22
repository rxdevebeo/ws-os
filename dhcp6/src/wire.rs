//! Сообщения и опции DHCPv6 (RFC 8415, 21; DNS — RFC 3646).

use alloc::vec::Vec;
use core::net::Ipv6Addr;

pub const SOLICIT: u8 = 1;
pub const ADVERTISE: u8 = 2;
pub const REQUEST: u8 = 3;
pub const RENEW: u8 = 5;
pub const REBIND: u8 = 6;
pub const REPLY: u8 = 7;
pub const RELEASE: u8 = 8;

const CLIENT_ID: u16 = 1;
const SERVER_ID: u16 = 2;
const IA_NA: u16 = 3;
const IA_ADDR: u16 = 5;
const OPTION_REQUEST: u16 = 6;
const ELAPSED: u16 = 8;
const STATUS: u16 = 13;
const DNS: u16 = 23;
const SOL_MAX_RT: u16 = 82;

pub const OK: u16 = 0;
pub const NO_BINDING: u16 = 3;
pub const NOT_ON_LINK: u16 = 4;

/// DUID — тип (2 байта) и до 128 байт.
const MAX_DUID: usize = 130;
/// Серверов DNS из ответа.
pub const MAX_DNS: usize = 4;

/// DUID-LL: тип 3, Ethernet, MAC. Не хранится: у той же карты он тот же, и
/// после перезагрузки сервер узнаёт машину.
pub type ClientId = [u8; 10];

pub fn client_id(mac: [u8; 6]) -> ClientId {
    let mut id = [0, 3, 0, 1, 0, 0, 0, 0, 0, 0];
    id[4..].copy_from_slice(&mac);
    id
}

/// Адрес из IA_NA; сроки в секундах, `u32::MAX` — без срока.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Address {
    pub address: Ipv6Addr,
    pub preferred: u32,
    pub valid: u32,
}

/// Проверенный ответ сервера.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub kind: u8,
    pub xid: [u8; 3],
    pub server: Vec<u8>,
    /// Код состояния: сообщения, а если там успех — нашей IA.
    pub status: u16,
    pub t1: u32,
    pub t2: u32,
    /// Годные адреса нашей IA (и отобранные, со сроком 0).
    pub addresses: Vec<Address>,
    pub dns: Vec<Ipv6Addr>,
    pub sol_max_rt: Option<u32>,
}

/// Опции: номер и данные; `None` в конце — оборванная опция.
struct Options<'a>(&'a [u8]);

impl<'a> Iterator for Options<'a> {
    type Item = Option<(u16, &'a [u8])>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            return None;
        }
        let option = (|| {
            let (head, rest) = self.0.split_first_chunk::<4>()?;
            let kind = u16::from_be_bytes([head[0], head[1]]);
            let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
            let (data, rest) = rest.split_at_checked(len)?;
            self.0 = rest;
            Some((kind, data))
        })();
        if option.is_none() {
            self.0 = &[];
        }
        Some(option)
    }
}

fn word(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*data.get(at..)?.first_chunk()?))
}

fn status(data: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(*data.first_chunk()?))
}

/// Годится ли адрес машине: глобальный или частный одноадресный.
fn usable(a: &Ipv6Addr) -> bool {
    !(a.is_unspecified()
        || a.is_loopback()
        || a.is_multicast()
        || a.is_unicast_link_local()
        || a.to_ipv4_mapped().is_some())
}

/// Разбор Advertise или Reply для клиента `id` и его IA `iaid`. `None` —
/// не ответ, оборван, чужой или противоречит себе: такое молча отбрасывается.
pub fn parse(data: &[u8], id: &ClientId, iaid: [u8; 4]) -> Option<Answer> {
    let (head, options) = data.split_first_chunk::<4>()?;
    let kind = head[0];
    if !matches!(kind, ADVERTISE | REPLY) {
        return None;
    }
    let mut answer = Answer {
        kind,
        xid: [head[1], head[2], head[3]],
        server: Vec::new(),
        status: OK,
        t1: 0,
        t2: 0,
        addresses: Vec::new(),
        dns: Vec::new(),
        sol_max_rt: None,
    };
    let (mut ours, mut ia_status, mut ia_seen) = (false, OK, false);
    for option in Options(options) {
        let (kind, data) = option?;
        match kind {
            CLIENT_ID => {
                if ours || data != id {
                    return None;
                }
                ours = true;
            }
            SERVER_ID => {
                if !answer.server.is_empty() || data.len() < 3 || data.len() > MAX_DUID {
                    return None;
                }
                answer.server = data.to_vec();
            }
            IA_NA if data.get(..4) == Some(&iaid) && !ia_seen => {
                let (t1, t2) = (word(data, 4)?, word(data, 8)?);
                // T1 позже T2 — такая IA отбрасывается (21.4).
                if t1 > t2 && t2 > 0 {
                    continue;
                }
                ia_seen = true;
                (answer.t1, answer.t2) = (t1, t2);
                for option in Options(&data[12..]) {
                    let (kind, data) = option?;
                    match kind {
                        IA_ADDR => {
                            let address = Ipv6Addr::from(*data.first_chunk::<16>()?);
                            let (preferred, valid) = (word(data, 16)?, word(data, 20)?);
                            let refused = Options(&data[24..])
                                .flatten()
                                .any(|(kind, d)| kind == STATUS && status(d) != Some(OK));
                            if usable(&address) && preferred <= valid && !refused && answer.addresses.len() < 8 {
                                answer.addresses.push(Address { address, preferred, valid });
                            }
                        }
                        STATUS => ia_status = status(data)?,
                        _ => {}
                    }
                }
            }
            STATUS => answer.status = status(data)?,
            DNS => {
                let servers = data.as_chunks::<16>();
                if !servers.1.is_empty() {
                    continue;
                }
                let servers = servers.0.iter().map(|&a| Ipv6Addr::from(a)).filter(usable);
                answer.dns = servers.take(MAX_DNS).collect();
            }
            SOL_MAX_RT if data.len() == 4 => {
                answer.sol_max_rt = word(data, 0).filter(|s| (60..=86_400).contains(s));
            }
            _ => {}
        }
    }
    if !ours || answer.server.is_empty() {
        return None;
    }
    if answer.status == OK {
        answer.status = ia_status;
    }
    Some(answer)
}

fn option(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

/// Сообщение клиента. `elapsed` — сотые доли секунды с начала обмена.
pub fn message(
    kind: u8,
    xid: [u8; 3],
    id: &ClientId,
    iaid: [u8; 4],
    server: Option<&[u8]>,
    address: Option<Ipv6Addr>,
    elapsed: u16,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.push(kind);
    out.extend_from_slice(&xid);
    option(&mut out, CLIENT_ID, id);
    if let Some(server) = server {
        option(&mut out, SERVER_ID, server);
    }
    option(&mut out, ELAPSED, &elapsed.to_be_bytes());
    // T1, T2 и сроки адреса клиент не навязывает: нули.
    let mut ia = Vec::with_capacity(40);
    ia.extend_from_slice(&iaid);
    ia.extend_from_slice(&[0; 8]);
    if let Some(address) = address {
        let mut data = [0; 24];
        data[..16].copy_from_slice(&address.octets());
        option(&mut ia, IA_ADDR, &data);
    }
    option(&mut out, IA_NA, &ia);
    if kind != RELEASE {
        let wanted = [DNS.to_be_bytes(), SOL_MAX_RT.to_be_bytes()];
        option(&mut out, OPTION_REQUEST, wanted.as_flattened());
    }
    out
}
