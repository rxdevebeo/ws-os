//! Очередь рукопожатий. Подпись ключом RSA стоит около миллисекунды, а поток у
//! терминатора один: без очереди один адрес, который только начинает
//! рукопожатия, задерживал бы все сайты машины. Отказов здесь нет: сначала идут
//! открытые соединения, потом рукопожатия — первыми те адреса, на которые
//! недавно ушло меньше времени, — и только в пределах [`SLICE`] за круг.

use crate::shares::wide_net;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Рукопожатиям — столько за один круг цикла событий, остальным — следующий.
pub const SLICE: Duration = Duration::from_millis(2);
/// За это время потраченное адресом забывается наполовину.
const HALF: Duration = Duration::from_secs(1);
/// Больше сетей не помнится: забываются те, кто потратил меньше всех.
const MOST: usize = 1024;

pub struct Toll {
    /// Сеть адреса → сколько микросекунд недавно ушло на её рукопожатия.
    spent: HashMap<IpAddr, u64>,
    halved: Instant,
}

impl Toll {
    pub fn new(now: Instant) -> Self {
        Self { spent: HashMap::new(), halved: now }
    }

    pub fn charge(&mut self, ip: IpAddr, took: Duration) {
        let us = took.as_micros() as u64;
        if us == 0 {
            return;
        }
        let net = wide_net(ip);
        if self.spent.len() >= MOST && !self.spent.contains_key(&net) {
            let least = self.spent.iter().min_by_key(|(_, us)| **us).map(|(net, _)| *net);
            if let Some(least) = least {
                self.spent.remove(&least);
            }
        }
        *self.spent.entry(net).or_insert(0) += us;
    }

    pub fn spent(&self, ip: IpAddr) -> u64 {
        self.spent.get(&wide_net(ip)).copied().unwrap_or(0)
    }

    /// Забывает старое; вызывается каждый круг.
    pub fn pass(&mut self, now: Instant) {
        let halves = now.duration_since(self.halved).as_millis() / HALF.as_millis();
        if halves == 0 {
            return;
        }
        self.halved = now;
        self.spent.retain(|_, us| {
            *us = us.checked_shr(halves as u32).unwrap_or(0);
            *us > 0
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_busy_address_is_remembered_and_forgotten() {
        let start = Instant::now();
        let mut toll = Toll::new(start);
        let (busy, calm): (IpAddr, IpAddr) = ([192, 0, 2, 1].into(), [192, 0, 2, 2].into());
        toll.charge(busy, Duration::from_millis(8));
        toll.charge(calm, Duration::from_micros(400));
        assert!(toll.spent(busy) > toll.spent(calm));
        toll.pass(start + Duration::from_millis(900));
        assert_eq!(toll.spent(busy), 8000);
        toll.pass(start + Duration::from_secs(1));
        assert_eq!(toll.spent(busy), 4000);
        toll.pass(start + Duration::from_secs(200));
        assert_eq!(toll.spent(busy), 0);
        assert!(toll.spent.is_empty());
    }

    #[test]
    fn addresses_of_one_ipv6_client_share_the_toll() {
        let mut toll = Toll::new(Instant::now());
        toll.charge("2001:db8:1:1::1".parse().unwrap(), Duration::from_millis(3));
        assert_eq!(toll.spent("2001:db8:1:2::9".parse().unwrap()), 3000);
        assert_eq!(toll.spent("2001:db8:2::1".parse().unwrap()), 0);
    }

    #[test]
    fn many_addresses_do_not_push_out_the_busiest() {
        let mut toll = Toll::new(Instant::now());
        let busy: IpAddr = [198, 51, 100, 1].into();
        toll.charge(busy, Duration::from_millis(50));
        for i in 0..5000u32 {
            toll.charge(IpAddr::from((0x0a00_0000 + i).to_be_bytes()), Duration::from_micros(500));
        }
        assert_eq!(toll.spent.len(), MOST);
        assert_eq!(toll.spent(busy), 50_000);
    }
}
