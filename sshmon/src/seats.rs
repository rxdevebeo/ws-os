//! Кому достаётся обработчик SSH до входа.
//!
//! Обработчиков шесть, и десяток адресов, которые подключаются и тянут время,
//! занимал их все: вход владельца становился лотереей (аудит 21 декабря 2026,
//! У-3). Поэтому:
//! - у адреса — одно соединение до входа (FAILURES С1);
//! - [`RESERVE`] обработчиков незнакомым адресам не даётся: они ждут тех, с
//!   кого уже входил администратор. Соединение, которое ждёт прежнего с того
//!   же адреса ([`Enter::Busy`]), тоже держит обработчик и считается вместе с
//!   ними (аудит 23 декабря 2026, В-3);
//! - среди незнакомых место уступает самое давнее, если оно не моложе
//!   [`GRACE_MS`]: вход по ключу столько не длится. Соединение, которое
//!   показало принятый ключ ([`Seats::offer`]), уступает последним: ключ на
//!   устройстве ждёт касания. Открытую половину ключа мог показать и чужой,
//!   поэтому и такое место не навсегда.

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
    /// Показан открытый ключ, которому вход разрешён.
    offered: bool,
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
    /// С этого адреса уже ждут входа: можно повторить. Соединение держит
    /// обработчик и посчитано — отказавшись ждать, вызвать [`Seats::leave`].
    Busy,
    /// Мест для незнакомых нет.
    Full,
}

/// Места до входа. `H` — соединение, адреса — после `client_net`.
#[derive(Debug)]
pub struct Seats<H> {
    waiting: [Option<Waiting<H>>; SEATS],
    /// Незнакомые, которым ответили [`Enter::Busy`].
    repeats: [Option<H>; SEATS],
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
            repeats: [const { None }; SEATS],
            known: [None; KNOWN],
        }
    }

    /// Соединение `handle` адреса `net`; `handlers` — обработчиков без
    /// вошедших сеансов.
    pub fn enter(&mut self, net: IpAddr, handle: H, now_ms: u64, handlers: usize) -> Enter<H> {
        let known = self.known.contains(&Some(net));
        // Своё прежнее ожидание место уже не занимает.
        self.repeats
            .iter_mut()
            .filter(|r| **r == Some(handle))
            .for_each(|r| *r = None);
        let strangers = || self.waiting.iter().flatten().filter(|w| !w.known);
        let taken = strangers().count() + self.repeats.iter().flatten().count();
        let full = taken >= handlers.saturating_sub(RESERVE).max(1);
        if self.waiting.iter().flatten().any(|w| w.net == net) {
            if !known {
                let free = self.repeats.iter_mut().find(|r| r.is_none());
                let Some(free) = free.filter(|_| !full) else {
                    return Enter::Full;
                };
                *free = Some(handle);
            }
            return Enter::Busy;
        }
        let mut evicted = None;
        if !known && full {
            let Some(oldest) = strangers()
                .min_by_key(|w| (w.offered, w.since))
                .filter(|w| now_ms.saturating_sub(w.since) >= GRACE_MS)
            else {
                return Enter::Full;
            };
            evicted = Some(oldest.handle);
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
            offered: false,
        });
        Enter::Yes(evicted)
    }

    /// Соединение `handle` показало ключ, которому вход разрешён.
    pub fn offer(&mut self, handle: H) {
        for w in self.waiting.iter_mut().flatten().filter(|w| w.handle == handle) {
            w.offered = true;
        }
    }

    /// Соединение закрыто, вошло или больше не ждёт.
    pub fn leave(&mut self, handle: H) {
        self.repeats
            .iter_mut()
            .filter(|r| **r == Some(handle))
            .for_each(|r| *r = None);
        for w in &mut self.waiting {
            if w.is_some_and(|w| w.handle == handle) {
                *w = None;
            }
        }
    }

    /// Адреса, с которых входили, для записи на том: последний — первым.
    pub fn known(&self) -> impl Iterator<Item = IpAddr> {
        self.known.iter().flatten().copied()
    }

    /// С адреса вошёл администратор; `true` — раньше его в списке не было.
    pub fn login(&mut self, net: IpAddr) -> bool {
        let new = !self.known.contains(&Some(net));
        let at = self.known.iter().position(|k| *k == Some(net)).unwrap_or(KNOWN - 1);
        self.known[..=at].rotate_right(1);
        self.known[0] = Some(net);
        new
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
        assert_eq!(s.enter(ip(5), 6, 2100, 6), Enter::Full);
        assert_eq!(s.enter(ip(1), 7, 2150, 6), Enter::Full);
    }

    #[test]
    fn an_offered_key_gives_way_last() {
        let mut s = Seats::new();
        for n in 1..=4 {
            s.enter(ip(n), n, 0, 6);
        }
        s.offer(1);
        s.offer(9); // нет такого
        assert_eq!(s.enter(ip(5), 5, 2000, 6), Enter::Yes(Some(2)));
        assert_eq!(s.enter(ip(6), 6, 2000, 6), Enter::Yes(Some(3)));
        assert_eq!(s.enter(ip(7), 7, 2000, 6), Enter::Yes(Some(4)));
        // Остальные ещё молоды, но показавшего ключ не трогают.
        assert_eq!(s.enter(ip(8), 8, 2000, 6), Enter::Full);
        // Показали все: уступает самый давний, навсегда места не занять.
        (5..=7).for_each(|n| s.offer(n));
        assert_eq!(s.enter(ip(8), 8, 2000, 6), Enter::Yes(Some(1)));
    }

    #[test]
    fn repeated_connections_do_not_take_the_reserve() {
        // Три адреса по три соединения: обработчиков у них — не больше четырёх.
        let mut s = Seats::new();
        s.login(ip(200));
        let mut held = 0;
        for round in 0..3 {
            for n in 1..=3 {
                held += usize::from(s.enter(ip(n), round * 10 + n, 0, 6) != Enter::Full);
            }
        }
        assert_eq!(held, 4);
        assert_eq!(s.enter(ip(200), 200, 0, 6), Enter::Yes(None));
        // Повтор того же соединения второй раз не считается, и знакомый
        // адрес ждёт своего прежнего соединения.
        assert_eq!(s.enter(ip(1), 11, 100, 6), Enter::Busy);
        assert_eq!(s.enter(ip(200), 201, 100, 6), Enter::Busy);
        // Прежнее закрылось — ждавшее занимает его место.
        s.leave(1);
        assert_eq!(s.enter(ip(1), 11, 200, 6), Enter::Yes(None));
        // Переставшее ждать места не держит.
        assert_eq!(s.enter(ip(2), 12, 200, 6), Enter::Busy);
        assert_eq!(s.enter(ip(4), 4, 200, 6), Enter::Full);
        s.leave(12);
        assert_eq!(s.enter(ip(4), 4, 200, 6), Enter::Yes(None));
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
        assert!(s.login(ip(77)) && !s.login(ip(77)));
        assert!(s.known().eq([ip(77)]));
        for n in 0..20 {
            s.login(ip(n));
            s.login(ip(0));
        }
        assert!(s.known.contains(&Some(ip(0))) && s.known.contains(&Some(ip(19))));
        assert!(!s.known.contains(&Some(ip(1))));
        assert_eq!(s.known.iter().filter(|k| **k == Some(ip(0))).count(), 1);
    }
}
