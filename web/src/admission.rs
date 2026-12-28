//! Допуск запросов: слой, который до обработчика спрашивает у ядра, можно ли
//! обслужить запрос (лимит запросов в секунду с адреса клиента). Отказ —
//! `429 Too Many Requests` с `Retry-After`. Сам веб-сервис адреса клиента не
//! знает: его знает ядро (сокет текущего соединения).

use core::net::{IpAddr, Ipv6Addr};

use picoserve::ResponseSent;
use picoserve::io::Read;
use picoserve::request::RequestParts;
use picoserve::response::{IntoResponse, Response, ResponseWriter, StatusCode};
use picoserve::routing::{Layer, Next};

/// Решение о запросе.
pub trait Admission: Sync {
    /// `Err(секунды)` — отказать и предложить повторить через столько секунд.
    fn admit(&self) -> Result<(), u32>;
}

/// Скорость, поступление жетонов в секунду, и ёмкость ведра (всплеск).
/// Жетоны хранятся в миллионных долях: пополнение за любое число мкс — целое.
/// В тысячных оно при частых обращениях округлялось до нуля, и под потоком
/// ведро не давало ничего.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenBucket {
    micro_tokens: u64,
    last_us: u64,
}

/// Жетон в счёте [`TokenBucket`].
const TOKEN: u64 = 1_000_000;

impl TokenBucket {
    /// Полное ведро на момент `now_us`.
    pub const fn full(burst: u64, now_us: u64) -> Self {
        Self {
            micro_tokens: burst * TOKEN,
            last_us: now_us,
        }
    }

    /// Время последнего обращения, мкс.
    pub fn last_us(&self) -> u64 {
        self.last_us
    }

    /// Пополняет ведро и забирает жетон. `Err(секунды)` — жетона нет, через
    /// столько секунд (не меньше 1) он появится.
    pub fn take(&mut self, now_us: u64, per_sec: u64, burst: u64) -> Result<(), u32> {
        let elapsed = now_us.saturating_sub(self.last_us);
        self.last_us = now_us;
        // per_sec жетонов в секунду = per_sec миллионных жетона в микросекунду.
        let refill = elapsed.saturating_mul(per_sec);
        self.micro_tokens = (self.micro_tokens.saturating_add(refill)).min(burst * TOKEN);
        if self.micro_tokens >= TOKEN {
            self.micro_tokens -= TOKEN;
            Ok(())
        } else if per_sec == 0 {
            Err(u32::MAX)
        } else {
            let missing = TOKEN - self.micro_tokens;
            Err(missing.div_ceil(per_sec).div_ceil(1_000_000).max(1) as u32)
        }
    }
}

/// Клиент, которого считают лимиты: адрес IPv4 или сеть /64 адреса IPv6.
/// Провайдер выдаёт абоненту не меньше /64, и внутри неё адрес меняется
/// сколько угодно раз: счёт по целому адресу не ограничивал бы никого.
pub fn client_net(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(a) => IpAddr::V4(a),
        IpAddr::V6(a) => IpAddr::V6(Ipv6Addr::from_bits(a.to_bits() >> 64 << 64)),
    }
}

/// [`client_net`] числом, ключ [`RateTable`]. IPv4 — в ffff::/16: это
/// групповые адреса IPv6, клиент с таким адресом невозможен.
pub fn client_key(ip: IpAddr) -> u64 {
    match ip.to_canonical() {
        IpAddr::V4(a) => 0xFFFF_FFFF_0000_0000 | u64::from(a.to_bits()),
        IpAddr::V6(a) => (a.to_bits() >> 64) as u64,
    }
}

/// Порты программ и время последнего запроса к каждой, с.
type Visits = [(u16, u32); 8];

/// Таблица вёдер по клиентам ([`client_key`]) с ограниченной памятью.
///
/// - Поиск — по хешу ключа с секретной солью (адреса не подобрать под одну
///   цепочку) в окне из [`RateTable::PROBE`] мест: O(1), без прохода по
///   всей таблице под локом.
/// - Новый адрес занимает пустое место окна или место простаивающего
///   адреса — того, чьё ведро уже наполнилось бы до краёв даже из пустого
///   (`now - last ≥ burst / rate`): вытеснение ничего не прощает.
/// - Сетям одного блока /48 IPv6 — не больше половины окна
///   ([`RateTable::NET_MOST`]): одного такого блока, а его дают каждому,
///   хватило бы на все места, и новые посетители делили бы общее ведро.
/// - Если в окне только активные адреса, новый адрес берёт жетон из общего
///   ведра переполнения: перебор множества адресов не обнуляет вёдра
///   знакомых клиентов, а суммарный поток новых адресов ограничен.
pub struct RateTable {
    /// Адрес, его ведро и порты программ, которым достались его запросы, со
    /// временем последнего, с.
    slots: alloc::vec::Vec<Option<(u64, TokenBucket, Visits)>>,
    salt: u64,
    overflow: TokenBucket,
}

/// Откуда взят жетон (для метрик).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    /// Своё ведро адреса.
    Own,
    /// Общее ведро: в таблице нет места.
    Overflow,
}

/// Время работы в секундах: 136 лет в четырёх байтах.
fn seconds(us: u64) -> u32 {
    u32::try_from(us / 1_000_000).unwrap_or(u32::MAX)
}

impl RateTable {
    /// Мест в окне поиска.
    pub const PROBE: usize = 8;
    /// Мест в окне, которые занимают сети одного блока /48.
    pub const NET_MOST: usize = 4;
    /// Во сколько раз общее ведро переполнения больше ведра адреса.
    pub const OVERFLOW_FACTOR: u64 = 4;

    /// Таблица на `capacity` адресов (округляется вверх до степени двойки);
    /// `salt` — случайное число загрузки.
    pub fn new(capacity: usize, salt: u64) -> Self {
        let n = capacity.max(Self::PROBE).next_power_of_two();
        let mut slots = alloc::vec::Vec::new();
        slots.resize(n, None);
        Self {
            slots,
            salt,
            overflow: TokenBucket::full(0, 0),
        }
    }

    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// Вдвое больше мест; вёдра адресов остаются. Адрес, которому не
    /// хватило окна и в новой таблице, начинает с полного ведра.
    pub fn grow(&mut self) {
        let old = core::mem::take(&mut self.slots);
        self.slots.resize(old.len() * 2, None);
        let mask = self.slots.len() - 1;
        for slot in old.into_iter().flatten() {
            let home = self.home(slot.0);
            let window = (0..Self::PROBE).map(|k| (home + k) & mask);
            if let Some(i) = window.into_iter().find(|&i| self.slots[i].is_none()) {
                self.slots[i] = Some(slot);
            }
        }
    }

    fn home(&self, addr: u64) -> usize {
        // Умножение 64×64 со сложением половин: индекс зависит от всех бит
        // ключа. Младшие биты одного произведения зависят только от младших
        // бит ключа, и сети /64 одного абонента, выбранные с одинаковыми
        // младшими битами, попадали бы в одно окно при любой соли.
        let k = (self.salt.rotate_left(32) ^ 0x9E37_79B9_7F4A_7C15) | 1;
        let h = u128::from(addr ^ self.salt) * u128::from(k);
        ((h >> 64) as u64 ^ h as u64) as usize & (self.slots.len() - 1)
    }

    /// Забирает жетон для `addr` при скорости `rate` в секунду и всплеске
    /// `burst`: откуда взят жетон и `Err(секунды)` — повторить позже.
    pub fn take(
        &mut self,
        addr: u64,
        now_us: u64,
        rate: u64,
        burst: u64,
    ) -> (Slot, Result<(), u32>) {
        let mask = self.slots.len() - 1;
        let home = self.home(addr);
        let mut free = None;
        let is_v6 = addr >> 32 != 0xFFFF_FFFF;
        let mut kin = 0;
        for k in 0..Self::PROBE {
            let i = (home + k) & mask;
            match &mut self.slots[i] {
                Some((a, bucket, _)) if *a == addr => {
                    return (Slot::Own, bucket.take(now_us, rate, burst));
                }
                Some((a, bucket, _)) => {
                    if idle(bucket, now_us, rate, burst) {
                        free = free.or(Some(i));
                    } else {
                        kin += usize::from(is_v6 && *a >> 16 == addr >> 16);
                    }
                }
                None => {
                    if free.is_none() {
                        free = Some(i);
                    }
                }
            }
        }
        match free.filter(|_| kin < Self::NET_MOST) {
            Some(i) => {
                let mut bucket = TokenBucket::full(burst, now_us);
                let r = bucket.take(now_us, rate, burst);
                self.slots[i] = Some((addr, bucket, [(0, 0); 8]));
                (Slot::Own, r)
            }
            None => {
                let (r, b) = (
                    rate.saturating_mul(Self::OVERFLOW_FACTOR),
                    burst.saturating_mul(Self::OVERFLOW_FACTOR),
                );
                if self.overflow.last_us() == 0 {
                    self.overflow = TokenBucket::full(b, now_us);
                }
                (Slot::Overflow, self.overflow.take(now_us, r, b))
            }
        }
    }

    fn find(&self, addr: u64) -> Option<usize> {
        let mask = self.slots.len() - 1;
        let home = self.home(addr);
        (0..Self::PROBE)
            .map(|k| (home + k) & mask)
            .find(|&i| matches!(&self.slots[i], Some(s) if s.0 == addr))
    }

    /// Запрос адреса `addr` достался программе с портом `port`.
    pub fn visit(&mut self, addr: u64, port: u16, now_us: u64) {
        if let Some(i) = self.find(addr)
            && let Some(s) = &mut self.slots[i]
        {
            // Нет своего места — уступает порт, который не звали дольше всех.
            let at = s.2.iter().position(|v| v.0 == port);
            let at = at.or_else(|| (0..s.2.len()).min_by_key(|&k| s.2[k].1));
            if let Some(at) = at {
                s.2[at] = (port, seconds(now_us));
            }
        }
    }

    /// Был ли у программы с портом `port` запрос адреса `addr` за последние
    /// `window_us`. Запросы того же адреса к другим программам не в счёт.
    pub fn visited(&self, addr: u64, port: u16, now_us: u64, window_us: u64) -> bool {
        self.find(addr)
            .and_then(|i| self.slots[i].as_ref())
            .and_then(|s| s.2.iter().find(|v| port != 0 && v.0 == port))
            .is_some_and(|v| u64::from(seconds(now_us).saturating_sub(v.1)) * 1_000_000 < window_us)
    }

    /// Занятых мест.
    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Ведро простаивает: даже пустое, оно уже наполнилось бы до краёв.
/// Время наполнения `burst / rate` одинаково для обычного адреса и
/// ограниченного (у него обе величины в десять раз меньше).
fn idle(bucket: &TokenBucket, now_us: u64, rate: u64, burst: u64) -> bool {
    if rate == 0 {
        return false;
    }
    now_us.saturating_sub(bucket.last_us()) >= burst.saturating_mul(1_000_000) / rate
}

/// Слой допуска на всех маршрутах.
pub struct Admit {
    pub admission: &'static dyn Admission,
}

impl<State, PathParameters> Layer<State, PathParameters> for Admit {
    type NextState = State;
    type NextPathParameters = PathParameters;

    async fn call_layer<
        'a,
        R: Read + 'a,
        NextLayer: Next<'a, R, Self::NextState, Self::NextPathParameters>,
        W: ResponseWriter<Error = R::Error>,
    >(
        &self,
        next: NextLayer,
        state: &State,
        path_parameters: PathParameters,
        _request_parts: RequestParts<'_>,
        response_writer: W,
    ) -> Result<ResponseSent, W::Error> {
        match self.admission.admit() {
            Ok(()) => next.run(state, path_parameters, response_writer).await,
            Err(retry_after) => {
                let connection = next.into_connection().await?;
                Response::new(StatusCode::TOO_MANY_REQUESTS, "too many requests\n")
                    .with_header("Retry-After", retry_after)
                    .write_to(connection, response_writer)
                    .await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_allows_burst_then_rate() {
        let mut b = TokenBucket::full(3, 0);
        assert!(b.take(0, 2, 3).is_ok());
        assert!(b.take(0, 2, 3).is_ok());
        assert!(b.take(0, 2, 3).is_ok());
        // Пусто: 2 жетона в секунду — один через 0,5 с, повторить через 1 с.
        assert_eq!(b.take(0, 2, 3), Err(1));
        assert_eq!(b.take(400_000, 2, 3), Err(1));
        assert!(b.take(500_000, 2, 3).is_ok());
        // Долгий простой не даёт больше ёмкости.
        for _ in 0..3 {
            assert!(b.take(100_000_000, 2, 3).is_ok());
        }
        assert!(b.take(100_000_000, 2, 3).is_err());
    }

    /// Обращение каждые 50 мкс: ведро всё равно даёт свои 10 жетонов в секунду.
    #[test]
    fn a_flood_does_not_stop_the_refill() {
        let mut b = TokenBucket::full(10, 0);
        let taken = (0..20_000u64).filter(|i| b.take(i * 50, 10, 10).is_ok()).count();
        assert!((19..=20).contains(&taken), "{taken}");
    }

    #[test]
    fn retry_after_for_slow_rate() {
        let mut b = TokenBucket::full(1, 0);
        assert!(b.take(0, 1, 1).is_ok());
        assert_eq!(b.take(0, 1, 1), Err(1));
        // 1 жетон в 10 с не выразить целым per_sec; при per_sec = 0 — отказ навсегда.
        let mut z = TokenBucket::full(0, 0);
        assert_eq!(z.take(5_000_000, 0, 0), Err(u32::MAX));
    }

    #[test]
    fn rate_table_keeps_known_clients_under_address_flood() {
        let mut t = RateTable::new(64, 0x1234_5678);
        let (rate, burst) = (20, 40);
        // Знакомый клиент тратит ведро до дна.
        for _ in 0..burst {
            assert_eq!(t.take(7, 1_000, rate, burst), (Slot::Own, Ok(())));
        }
        assert!(t.take(7, 1_000, rate, burst).1.is_err());
        // Поток новых адресов не вытесняет его ведро: оно не простаивает.
        for a in 1000..100_000u64 {
            let _ = t.take(a, 2_000, rate, burst);
        }
        assert!(
            t.take(7, 2_000, rate, burst).1.is_err(),
            "flood must not reset a busy bucket"
        );
        // Новые адреса сверх таблицы — через общее ведро, и оно конечно.
        let admitted = (200_000..201_000u64)
            .filter(|&a| t.take(a, 3_000, rate, burst).1.is_ok())
            .count();
        assert!(
            admitted <= (burst * RateTable::OVERFLOW_FACTOR) as usize + t.capacity(),
            "admitted {admitted}"
        );
    }

    /// Ключи IPv4: сети одного блока /48 IPv6 делили бы свою долю.
    const V4: u64 = 0xFFFF_FFFF_0000_0000;

    /// Один блок /48 не занимает таблицу: новым посетителям место есть.
    #[test]
    fn one_ipv6_block_leaves_room_for_others() {
        let mut t = RateTable::new(1024, 0x1234_5678);
        let block = 0x2001_0db8_0001_0000u64;
        for net in 0..65_536 {
            let _ = t.take(block | net, 1_000, 1, 5);
        }
        let own = |t: &mut RateTable, key: u64| t.take(key, 1_000, 1, 5) == (Slot::Own, Ok(()));
        let visitors = 200;
        let v4 = (0..visitors).filter(|&i| own(&mut t, 0xFFFF_FFFF_0A00_0000 | (i * 7919)));
        assert!(v4.count() as u64 >= visitors * 9 / 10);
        // IPv4 одной сети /16 — разные клиенты.
        let mut t = RateTable::new(64, 5);
        let near = (0..32).filter(|&i| own(&mut t, 0xFFFF_FFFF_0A00_0000 | i));
        assert!(near.count() >= 30);
    }

    #[test]
    fn a_program_knows_only_its_own_clients() {
        let mut t = RateTable::new(64, 5);
        const S: u64 = 1_000_000;
        let known = |t: &RateTable, addr, port| t.visited(addr, port, S, 600 * S);
        t.visit(7, 3000, S);
        assert!(!known(&t, 7, 3000), "адреса нет в таблице");
        let _ = t.take(7, 1, 20, 40);
        t.visit(7, 3000, S);
        assert!(known(&t, 7, 3000));
        assert!(!known(&t, 7, 3001) && !known(&t, 8, 3000) && !known(&t, 7, 0));
        // Порт, отличный на 128, — другая программа.
        assert!(!known(&t, 7, 3128));
        let _ = t.take(7, 2, 20, 40);
        assert!(known(&t, 7, 3000));

        // Визиты к соседу не продлевают знакомство с этой программой.
        let later = 700 * S;
        let _ = t.take(7, later, 20, 40);
        t.visit(7, 3001, later);
        assert!(!t.visited(7, 3000, later, 600 * S));
        assert!(t.visited(7, 3001, later, 600 * S));

        // Мест восемь: уступает тот, к кому не ходили дольше всех.
        for port in 4000..4007 {
            t.visit(7, port, later + S);
        }
        assert!(!t.visited(7, 3000, later + S, 10_000 * S));
        assert!(t.visited(7, 3001, later + S, 600 * S));
    }

    #[test]
    fn ipv6_clients_are_counted_by_64() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(
            client_key(ip("2001:db8:1:2::1")),
            client_key(ip("2001:db8:1:2:ffff::9"))
        );
        assert_ne!(
            client_key(ip("2001:db8:1:2::1")),
            client_key(ip("2001:db8:1:3::1"))
        );
        assert_eq!(client_net(ip("2001:db8:1:2:3:4:5:6")), ip("2001:db8:1:2::"));
        // IPv4 — целиком, в записи IPv6 — тот же клиент.
        assert_eq!(client_net(ip("::ffff:192.0.2.1")), ip("192.0.2.1"));
        assert_eq!(
            client_key(ip("::ffff:192.0.2.1")),
            client_key(ip("192.0.2.1"))
        );
        assert_ne!(client_key(ip("192.0.2.1")), client_key(ip("192.0.2.2")));
        assert_ne!(client_key(ip("0.0.0.1")), client_key(ip("::1")));
    }

    #[test]
    fn rate_table_spreads_networks_with_equal_low_bits() {
        // Сети, выбранные с одинаковыми младшими битами, расходятся по таблице.
        let t = RateTable::new(4096, 0x1234_5678_9ABC_DEF0);
        let homes: alloc::collections::BTreeSet<usize> = (0..256u64)
            .map(|i| t.home(0x2001_0db8_0000_0000 | i << 16))
            .collect();
        assert!(homes.len() > 200, "{}", homes.len());
    }

    #[test]
    fn rate_table_reuses_idle_slots() {
        let mut t = RateTable::new(8, 1);
        let (rate, burst) = (10, 10);
        for a in 0..100u64 {
            assert!(t.take(V4 | a, 0, rate, burst).1.is_ok() || a >= 8);
        }
        assert!(t.len() <= t.capacity());
        // Таблица (8 мест) полна активными: следующий — в общее ведро.
        assert_eq!(t.take(V4 | 500, 1, rate, burst).0, Slot::Overflow);
        // Через burst/rate = 1 с все простаивают: новые адреса получают своё
        // ведро на их местах.
        for a in 1000..1008u64 {
            assert_eq!(t.take(V4 | a, 1_000_001, rate, burst), (Slot::Own, Ok(())));
        }
        // Адрес на своём месте узнаётся.
        assert_eq!(t.take(V4 | 1007, 1_000_002, rate, burst), (Slot::Own, Ok(())));
    }

    #[test]
    fn a_grown_table_keeps_buckets_and_takes_more_addresses() {
        let mut t = RateTable::new(1024, 0x9E37_79B9_7F4A_7C15);
        for _ in 0..5 {
            assert_eq!(t.take(7, 1, 1, 5), (Slot::Own, Ok(())));
        }
        while t.capacity() < 16384 {
            t.grow();
        }
        // Исчерпанное ведро таким и осталось.
        assert!(matches!(t.take(7, 1, 1, 5), (Slot::Own, Err(_))));
        let own = (100..5100).filter(|&a| t.take(V4 | a, 1, 1, 5).0 == Slot::Own).count();
        // Окно поиска короткое: единицам места может не найтись.
        assert!(own > 4900, "{own}");
    }
}
