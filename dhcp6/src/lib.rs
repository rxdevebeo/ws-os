//! Клиент DHCPv6 (RFC 8415): один адрес (IA_NA) и серверы DNS. Облака, где
//! объявление маршрутизатора велит брать адрес у сервера (флаг M: AWS, Google
//! Cloud), иначе не дают IPv6 вовсе.
//!
//! Обмен: Solicit → Advertise → Request → Reply; в T1 — Renew у того же
//! сервера, в T2 — Rebind у любого, в конце срока адрес пропадает и всё
//! начинается с Solicit. Время, случайные числа и датаграммы даёт
//! вызывающий.
//!
//! Отличия от RFC: берётся первое годное предложение, а не лучшее за секунду
//! (сервер на канале облака один), и первый Solicit ждёт до 0,1 с, а не до 1 с.
//! Не поддержаны: Rapid Commit, Reconfigure, делегирование префикса и запрос
//! одних настроек без адреса (флаг O).
//!
//! Ответы сервера — недоверенный ввод ([`wire::parse`]).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(feature = "check")]
pub mod check;
pub mod wire;

use alloc::vec::Vec;
use core::net::Ipv6Addr;
use wire::{Address, Answer, ClientId};

pub const CLIENT_PORT: u16 = 546;
pub const SERVER_PORT: u16 = 547;
/// Все серверы и ретрансляторы канала.
pub const SERVERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);

const SECOND: u64 = 1_000_000;
/// Без срока: дальше любой работы машины.
const NEVER: u64 = u64::MAX;

/// Аренда. Время — мкс вызывающего.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub address: Ipv6Addr,
    pub dns: Vec<Ipv6Addr>,
    /// Срок адреса; `u64::MAX` — без срока.
    pub valid_until: u64,
    server: Vec<u8>,
    renew_at: u64,
    rebind_at: u64,
}

/// Обмен с сервером: тип запроса и повторы (RFC 8415, 15).
#[derive(Debug, Clone)]
struct Exchange {
    kind: u8,
    xid: [u8; 3],
    /// Первая отправка; `None` — ещё не было.
    started: Option<u64>,
    send_at: u64,
    /// Последний срок повтора, мкс.
    timeout: u64,
    sent: u32,
    /// Кого и о чём просим (Request).
    server: Vec<u8>,
    address: Option<Ipv6Addr>,
}

pub struct Client {
    id: ClientId,
    iaid: [u8; 4],
    lease: Option<Lease>,
    /// `None` — аренда действует, спрашивать не о чем.
    exchange: Option<Exchange>,
    sol_max_rt: u64,
}

impl Client {
    /// Первый Solicit — вскоре после `now`.
    pub fn new(mac: [u8; 6], now: u64, random: u32) -> Client {
        let mut client = Client {
            id: wire::client_id(mac),
            iaid: [mac[2], mac[3], mac[4], mac[5]],
            lease: None,
            exchange: None,
            sol_max_rt: 3600 * SECOND,
        };
        client.begin(wire::SOLICIT, now + u64::from(random) % (SECOND / 10), random);
        client
    }

    pub fn lease(&self) -> Option<&Lease> {
        self.lease.as_ref()
    }

    /// Когда [`Client::poll`] понадобится сам, без ответа сервера.
    pub fn poll_at(&self) -> u64 {
        let lease = self.lease.as_ref();
        let sent = self.exchange.as_ref().map(|e| e.send_at);
        let own = lease.map(|l| match self.exchange.as_ref().map(|e| e.kind) {
            None => l.renew_at,
            Some(wire::RENEW) => l.rebind_at,
            Some(_) => l.valid_until,
        });
        let end = lease.map(|l| l.valid_until);
        [sent, own, end].into_iter().flatten().min().unwrap_or(NEVER)
    }

    /// Датаграмма, которую пора отправить на [`SERVERS`]; заодно отсчитывает
    /// сроки аренды.
    pub fn poll(&mut self, now: u64, random: u32) -> Option<Vec<u8>> {
        if let Some(l) = &self.lease {
            let kind = self.exchange.as_ref().map(|e| e.kind);
            if now >= l.valid_until {
                self.lease = None;
                self.begin(wire::SOLICIT, now, random);
            } else if now >= l.rebind_at && kind != Some(wire::REBIND) {
                self.begin(wire::REBIND, now, random);
            } else if now >= l.renew_at && kind.is_none() {
                self.begin(wire::RENEW, now, random);
            }
        }
        let e = self.exchange.as_mut()?;
        if now < e.send_at {
            return None;
        }
        // Сервер предложил адрес и замолчал: к другому.
        if e.kind == wire::REQUEST && e.sent >= 10 {
            self.begin(wire::SOLICIT, now, random);
            return self.poll(now, random);
        }
        let (first, max) = match e.kind {
            wire::SOLICIT => (SECOND, self.sol_max_rt),
            wire::REQUEST => (SECOND, 30 * SECOND),
            _ => (10 * SECOND, 600 * SECOND),
        };
        let mut base = if e.sent == 0 { first } else { e.timeout * 2 };
        base = base.min(max);
        // ±10 %, первый Solicit — только больше: повторы машин, включённых
        // вместе, расходятся.
        let spread = (u64::from(random >> 12) * (base / 5)) >> 20;
        e.timeout = match (e.kind, e.sent) {
            (wire::SOLICIT, 0) => base + spread / 2 + 1,
            _ => base - base / 10 + spread,
        };
        e.sent = e.sent.saturating_add(1);
        e.send_at = now + e.timeout;
        let started = *e.started.get_or_insert(now);
        let elapsed = u16::try_from((now - started) / 10_000).unwrap_or(u16::MAX);
        let (server, address) = match (e.kind, &self.lease) {
            (wire::REQUEST, _) => (Some(&e.server[..]), e.address),
            (wire::RENEW, Some(l)) => (Some(&l.server[..]), Some(l.address)),
            (wire::REBIND, Some(l)) => (None, Some(l.address)),
            _ => (None, None),
        };
        Some(wire::message(e.kind, e.xid, &self.id, self.iaid, server, address, elapsed))
    }

    /// Ответ сервера; `true` — аренда изменилась (не считая сроков).
    pub fn receive(&mut self, data: &[u8], now: u64, random: u32) -> bool {
        let Some(answer) = wire::parse(data, &self.id, self.iaid) else {
            return false;
        };
        let Some(e) = self.exchange.as_ref().filter(|e| e.sent > 0 && e.xid == answer.xid) else {
            return false;
        };
        let kind = e.kind;
        let expected = match kind {
            wire::SOLICIT => answer.kind == wire::ADVERTISE,
            wire::REQUEST => answer.kind == wire::REPLY && answer.server == e.server,
            wire::RENEW => {
                answer.kind == wire::REPLY && self.lease.as_ref().is_some_and(|l| l.server == answer.server)
            }
            _ => answer.kind == wire::REPLY,
        };
        if !expected {
            return false;
        }
        if let Some(seconds) = answer.sol_max_rt {
            self.sol_max_rt = u64::from(seconds) * SECOND;
        }
        if kind == wire::SOLICIT {
            if let Some(a) = self.pick(&answer).filter(|_| answer.status == wire::OK) {
                self.begin(wire::REQUEST, now, random);
                if let Some(e) = &mut self.exchange {
                    (e.server, e.address) = (answer.server, Some(a.address));
                }
            }
            return false;
        }
        match answer.status {
            wire::OK => {}
            // Сервер нас забыл: тот же адрес просим заново.
            wire::NO_BINDING if kind != wire::REQUEST => {
                let address = self.lease.as_ref().map(|l| l.address);
                self.begin(wire::REQUEST, now + SECOND, random);
                if let Some(e) = &mut self.exchange {
                    (e.server, e.address) = (answer.server, address);
                }
                return false;
            }
            // Адрес не для этого канала: он больше не наш.
            wire::NOT_ON_LINK => return self.lost(now, random),
            // Прочие отказы: спросить ещё раз в свой срок.
            _ => return false,
        }
        let Some(a) = self.pick(&answer) else {
            // Нет годного адреса — ждём другого ответа: повторы ограничены, а
            // прежний адрес живёт до своего срока. Срок 0 у него — отобран.
            let gone = |l: &Lease| answer.addresses.iter().any(|a| a.address == l.address);
            return self.lease.as_ref().is_some_and(gone) && self.lost(now, random);
        };
        let lease = lease(&a, answer, now);
        let same = self
            .lease
            .as_ref()
            .is_some_and(|l| l.address == lease.address && l.dns == lease.dns);
        self.lease = Some(lease);
        self.exchange = None;
        !same
    }

    /// Release: адрес больше не нужен. Ответа не ждём.
    pub fn release(&mut self, random: u32) -> Option<Vec<u8>> {
        let l = self.lease.take()?;
        self.exchange = None;
        Some(wire::message(
            wire::RELEASE,
            xid(random),
            &self.id,
            self.iaid,
            Some(&l.server),
            Some(l.address),
            0,
        ))
    }

    /// Адрес из ответа: свой прежний, иначе первый годный.
    fn pick(&self, answer: &Answer) -> Option<Address> {
        let live = || answer.addresses.iter().filter(|a| a.valid > 0);
        let ours = self.lease.as_ref().map(|l| l.address);
        live().find(|a| Some(a.address) == ours).or_else(|| live().next()).copied()
    }

    fn lost(&mut self, now: u64, random: u32) -> bool {
        let had = self.lease.take().is_some();
        // Не сразу: сервер, который отбирает адреса, иначе гонял бы нас по кругу.
        self.begin(wire::SOLICIT, now + SECOND, random);
        had
    }

    fn begin(&mut self, kind: u8, at: u64, random: u32) {
        self.exchange = Some(Exchange {
            kind,
            xid: xid(random),
            started: None,
            send_at: at,
            timeout: 0,
            sent: 0,
            server: Vec::new(),
            address: None,
        });
    }
}

fn xid(random: u32) -> [u8; 3] {
    let r = random.to_be_bytes();
    [r[1], r[2], r[3]]
}

fn lease(a: &Address, answer: Answer, now: u64) -> Lease {
    let at = |seconds: u32| match seconds {
        u32::MAX => NEVER,
        s => now + u64::from(s) * SECOND,
    };
    // T1 и T2 ноль — на усмотрение клиента: 0,5 и 0,8 желательного срока.
    // Не чаще раза в секунду, и обе не позже конца срока.
    let share = |given: u32, tenths: u64| match (given, a.preferred) {
        (0, u32::MAX) => NEVER,
        (0, p) => now + u64::from(p) * SECOND * tenths / 10,
        (given, _) => at(given),
    };
    let valid_until = at(a.valid);
    let renew_at = share(answer.t1, 5).max(now + SECOND).min(valid_until);
    let rebind_at = share(answer.t2, 8).max(renew_at).min(valid_until);
    Lease {
        address: a.address,
        dns: answer.dns,
        valid_until,
        server: answer.server,
        renew_at,
        rebind_at,
    }
}
