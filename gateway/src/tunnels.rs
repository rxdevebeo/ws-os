//! Выбор туннеля для вытеснения (`kernel/src/gateway.rs`, `WebSocketSlot`):
//! WebSocket и долгие ответы (`text/event-stream`) делят одно число мест.
//!
//! Места заняты — новому клиенту уступает:
//! 1. туннель, дольше всех молчащий не меньше срока вытеснения;
//! 2. иначе — самый тихий туннель клиента, у которого туннелей больше всех,
//!    если у него их хотя бы на два больше, чем у нового (разбор атак
//!    2026-12-15, п. 8): кто держит места байтом раз в полминуты с
//!    нескольких адресов, не отрезает новых клиентов целиком. Разница в два
//!    — чтобы двое не вытесняли друг друга по кругу.
//!
//! Клиенты за общим адресом (доверенный шлюз) по второму правилу не
//! вытесняются: за ним все.

use core::net::IpAddr;

/// Туннелей по `tunnel` байт к экземпляру программы с кучей ядра `heap` байт:
/// всего и с одного адреса. Туннель держит кучу, пока живёт, и без предела
/// туннели — хоть с одного адреса — забирали бы её всю: программа отвечала бы
/// 503 на каждый запрос. Туннелям — половина, до трёх четвертей вместе с
/// добавками тем, по которым идёт много данных, четверть — коротким запросам.
pub fn room(heap: u64, tunnel: u64) -> (usize, usize) {
    let all = ((heap / 2 / tunnel) as usize).max(1);
    (all, all.div_ceil(2))
}

/// Живой туннель.
#[derive(Debug, Clone, Copy)]
pub struct Live {
    /// Клиент: адрес IPv4 или сеть /64 IPv6.
    pub client: IpAddr,
    /// Когда через туннель шли байты, мкс.
    pub last_us: u64,
    /// Общий адрес многих клиентов (доверенный шлюз).
    pub shared: bool,
}

/// Номер туннеля в `live`, который уступит место клиенту `newcomer`;
/// `None` — уступать некому (503).
pub fn victim(live: &[Live], newcomer: IpAddr, now_us: u64, evict_idle_us: u64) -> Option<usize> {
    let quietest = |of: &dyn Fn(&Live) -> bool| {
        live.iter()
            .enumerate()
            .filter(|(_, t)| of(t))
            .min_by_key(|(_, t)| t.last_us)
            .map(|(i, _)| i)
    };
    if let Some(i) = quietest(&|t| now_us.saturating_sub(t.last_us) >= evict_idle_us) {
        return Some(i);
    }
    let count = |c: IpAddr| live.iter().filter(|t| t.client == c).count();
    let mine = count(newcomer);
    let heaviest = live
        .iter()
        .filter(|t| !t.shared && t.client != newcomer)
        .map(|t| (count(t.client), t.client))
        .max_by_key(|&(n, _)| n)?;
    if heaviest.0 < mine + 2 {
        return None;
    }
    quietest(&|t| t.client == heaviest.1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([198, 51, 100, last])
    }

    fn live(client: u8, last_us: u64) -> Live {
        Live {
            client: ip(client),
            last_us,
            shared: false,
        }
    }

    const IDLE: u64 = 30_000_000;

    #[test]
    fn tunnels_leave_room_for_requests() {
        const TUNNEL: u64 = 24 << 10;
        assert_eq!(room(8 << 20, TUNNEL), (170, 85));
        assert_eq!(room(1 << 20, TUNNEL), (21, 11));
        assert_eq!(room(0, TUNNEL), (1, 1));
        for mib in 1..64 {
            let (all, one) = room(mib << 20, TUNNEL);
            assert!(all as u64 * TUNNEL <= mib << 19 && one <= all, "{mib}");
        }
    }

    #[test]
    fn quiet_tunnel_first() {
        let t = [live(1, 100), live(1, 200), live(2, 0)];
        // Срок не прошёл ни у кого: уступает самый тихий туннель адреса 1,
        // у которого их два (адрес 2 молчит дольше, но туннель у него один).
        assert_eq!(victim(&t, ip(9), 10_000_000, IDLE), Some(0));
        // Срок прошёл у всех: самый давний — у адреса 2.
        assert_eq!(victim(&t, ip(9), 40_000_000, IDLE), Some(2));
    }

    #[test]
    fn fair_share() {
        let now = 1_000_000;
        // Восемь адресов по одному туннелю: новому уступать некому.
        let even: alloc::vec::Vec<Live> = (1..=8).map(|c| live(c, now)).collect();
        assert_eq!(victim(&even, ip(9), now, IDLE), None);
        // У адреса 1 четыре туннеля: новый адрес получает самый тихий из них.
        let t = [
            live(1, 50),
            live(1, 10),
            live(1, 30),
            live(1, 40),
            live(2, 0),
        ];
        assert_eq!(victim(&t, ip(9), now, IDLE), Some(1));
        // Клиент, у которого уже три, у адреса с четырьмя не вытесняет.
        let t = [
            live(1, 50),
            live(1, 10),
            live(1, 30),
            live(1, 40),
            live(9, 5),
            live(9, 6),
            live(9, 7),
        ];
        assert_eq!(victim(&t, ip(9), now, IDLE), None);
        // Свой туннель не вытесняется ради себя же.
        let t = [live(9, 1), live(9, 2), live(9, 3)];
        assert_eq!(victim(&t, ip(9), now, IDLE), None);
    }

    #[test]
    fn shared_address_is_not_a_victim() {
        let now = 1_000_000;
        let mut t = [live(1, 1), live(1, 2), live(1, 3), live(2, 4)];
        for x in &mut t[..3] {
            x.shared = true;
        }
        assert_eq!(victim(&t, ip(9), now, IDLE), None);
    }
}
