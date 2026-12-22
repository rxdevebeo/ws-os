//! Кому достаётся обработчик SSH до входа.
//!
//! Обработчиков шесть, и десяток адресов, которые подключаются и тянут время,
//! занимал их все: вход владельца становился лотереей (аудит 21 декабря 2026,
//! У-3). Поэтому:
//! - у адреса — одно соединение до входа (FAILURES С1);
//! - [`RESERVE`] обработчиков незнакомым адресам не даётся: они ждут тех, с
//!   кого уже входили;
//! - среди незнакомых место уступает самое давнее, если оно не моложе
//!   [`GRACE_MS`]: вход по ключу столько не длится.

use core::net::IpAddr;

/// Обработчиков, которых незнакомые адреса не занимают.
pub const RESERVE: usize = 2;
/// Столько соединение до входа не вытесняется.
pub const GRACE_MS: u64 = 2_000;
/// Адресов, с которых входили, — последние.
const KNOWN: usize = 16;
/// Больше обработчиков у ядра нет.
const SEATS: usize = 16;

#[derive(Debug, Clone, Copy)]
struct Waiting<H> {
    net: IpAddr,
    handle: H,
    since: u64,
    known: bool,
}

/// Сеансов с ограниченными ключами (`role=deploy`, `backup`, `agent`) — всех
/// вместе и одного ключа. Остальные обработчики ждут администратора: с
/// украденным ключом выкатки иначе занимали бы все шесть, и отозвать его было
/// бы неоткуда.
pub const LIMITED: usize = 4;
pub const LIMITED_PER_KEY: usize = 3;

/// Вошедшие с ограниченными ключами.
#[derive(Debug)]
pub struct Limited([Option<[u8; 32]>; LIMITED]);

impl Default for Limited {
    fn default() -> Self {
        Self::new()
    }
}

impl Limited {
    pub const fn new() -> Self {
        Self([None; LIMITED])
    }

    /// `false` — мест больше нет.
    #[must_use]
    pub fn enter(&mut self, key: [u8; 32]) -> bool {
        if self.0.iter().filter(|k| **k == Some(key)).count() >= LIMITED_PER_KEY {
            return false;
        }
        match self.0.iter_mut().find(|k| k.is_none()) {
            Some(free) => {
                *free = Some(key);
                true
            }
            None => false,
        }
    }

    /// Сеанс, для которого [`Limited::enter`] ответил `true`, кончился.
    pub fn leave(&mut self, key: &[u8; 32]) {
        if let Some(k) = self.0.iter_mut().find(|k| k.as_ref() == Some(key)) {
            *k = None;
        }
    }
}

/// Ответ новому соединению.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enter<H> {
    /// Место есть; соединение `H`, если названо, уступило его и сбрасывается.
    Yes(Option<H>),
    /// С этого адреса уже ждут входа.
    Busy,
    /// Мест для незнакомых нет.
    Full,
}

/// Места до входа. `H` — соединение, адреса — после `client_net`.
#[derive(Debug)]
pub struct Seats<H> {
    waiting: [Option<Waiting<H>>; SEATS],
    /// Последний вошедший — первым.
    known: [Option<IpAddr>; KNOWN],
}

impl<H: Copy + PartialEq> Default for Seats<H> {
    fn default() -> Self {
        Self::new()
    }
}

impl<H: Copy + PartialEq> Seats<H> {
    pub const fn new() -> Self {
        Self {
            waiting: [const { None }; SEATS],
            known: [None; KNOWN],
        }
    }

    /// Соединение `handle` адреса `net`; `handlers` — обработчиков без
    /// вошедших сеансов.
    pub fn enter(&mut self, net: IpAddr, handle: H, now_ms: u64, handlers: usize) -> Enter<H> {
        if self.waiting.iter().flatten().any(|w| w.net == net) {
            return Enter::Busy;
        }
        let known = self.known.contains(&Some(net));
        let mut evicted = None;
        if !known {
            let strangers = || self.waiting.iter().flatten().filter(|w| !w.known);
            if strangers().count() >= handlers.saturating_sub(RESERVE).max(1) {
                let Some(oldest) = strangers()
                    .min_by_key(|w| w.since)
                    .filter(|w| now_ms.saturating_sub(w.since) >= GRACE_MS)
                else {
                    return Enter::Full;
                };
                evicted = Some(oldest.handle);
            }
        }
        if let Some(h) = evicted {
            self.leave(h);
        }
        let Some(free) = self.waiting.iter_mut().find(|w| w.is_none()) else {
            return Enter::Full;
        };
        *free = Some(Waiting {
            net,
            handle,
            since: now_ms,
            known,
        });
        Enter::Yes(evicted)
    }

    /// Соединение закрыто или вошло.
    pub fn leave(&mut self, handle: H) {
        for w in &mut self.waiting {
            if w.is_some_and(|w| w.handle == handle) {
                *w = None;
            }
        }
    }

    /// С адреса вошли по ключу.
    pub fn login(&mut self, net: IpAddr) {
        let at = self.known.iter().position(|k| *k == Some(net)).unwrap_or(KNOWN - 1);
        self.known[..=at].rotate_right(1);
        self.known[0] = Some(net);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, n])
    }

    #[test]
    fn one_connection_per_address() {
        let mut s = Seats::new();
        assert_eq!(s.enter(ip(1), 1, 0, 6), Enter::Yes(None));
        assert_eq!(s.enter(ip(1), 2, 5000, 6), Enter::Busy);
        s.leave(1);
        assert_eq!(s.enter(ip(1), 2, 5000, 6), Enter::Yes(None));
    }

    #[test]
    fn strangers_leave_seats_for_those_who_logged_in() {
        let mut s = Seats::new();
        s.login(ip(200));
        for n in 1..=4 {
            assert_eq!(s.enter(ip(n), n, u64::from(n), 6), Enter::Yes(None));
        }
        assert_eq!(s.enter(ip(5), 5, 100, 6), Enter::Full);
        assert_eq!(s.enter(ip(200), 200, 100, 6), Enter::Yes(None));
        // Вошедшие сеансы сужают места незнакомых, но одно остаётся.
        let mut s = Seats::new();
        assert_eq!(s.enter(ip(1), 1, 0, 1), Enter::Yes(None));
        assert_eq!(s.enter(ip(2), 2, 0, 1), Enter::Full);
    }

    #[test]
    fn the_slowest_stranger_gives_way() {
        let mut s = Seats::new();
        for n in 1..=4 {
            s.enter(ip(n), n, u64::from(n) * 100, 6);
        }
        assert_eq!(s.enter(ip(5), 5, 2099, 6), Enter::Full);
        assert_eq!(s.enter(ip(5), 5, 2100, 6), Enter::Yes(Some(1)));
        // Ушедший закрывается позже, и его уход новому не мешает.
        s.leave(1);
        assert_eq!(s.enter(ip(5), 6, 2100, 6), Enter::Busy);
        assert_eq!(s.enter(ip(1), 7, 2150, 6), Enter::Full);
    }

    #[test]
    fn limited_keys_leave_room_for_the_administrator() {
        let mut s = Limited::new();
        let (a, b) = ([1; 32], [2; 32]);
        for _ in 0..LIMITED_PER_KEY {
            assert!(s.enter(a));
        }
        assert!(!s.enter(a), "one key");
        assert!(s.enter(b));
        assert!(!s.enter(b), "all together");
        s.leave(&a);
        assert!(s.enter(b));
        // Чужой уход места не освобождает.
        s.leave(&[3; 32]);
        assert!(!s.enter(a));
    }

    #[test]
    fn recent_logins_are_remembered() {
        let mut s: Seats<u8> = Seats::new();
        for n in 0..20 {
            s.login(ip(n));
            s.login(ip(0));
        }
        assert!(s.known.contains(&Some(ip(0))) && s.known.contains(&Some(ip(19))));
        assert!(!s.known.contains(&Some(ip(1))));
        assert_eq!(s.known.iter().filter(|k| **k == Some(ip(0))).count(), 1);
    }
}
