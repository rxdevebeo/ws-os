//! Счёт событий в минуту: остаток пополняется ровно, а не раз в минуту.

const MINUTE_US: u64 = 60_000_000;

/// `per_min` — сколько в минуту; 0 — без предела.
pub struct PerMinute {
    pub per_min: u32,
    left: u32,
    since_us: u64,
}

impl PerMinute {
    /// Полный счёт в момент `now_us`.
    pub const fn new(per_min: u32, now_us: u64) -> Self {
        Self {
            per_min,
            left: per_min,
            since_us: now_us,
        }
    }

    pub fn take(&mut self, now_us: u64) -> bool {
        if self.per_min == 0 {
            return true;
        }
        let per_min = u64::from(self.per_min);
        let earned = now_us.saturating_sub(self.since_us).min(MINUTE_US) * per_min / MINUTE_US;
        if earned > 0 {
            self.left = (u64::from(self.left) + earned).min(per_min) as u32;
            // Остаток деления не теряется: время сдвигается на заработанное.
            self.since_us += earned * MINUTE_US / per_min;
        }
        // Полный счёт дальше не копится, даже доля места: иначе после тишины
        // он дал бы больше предела.
        if self.left == self.per_min {
            self.since_us = now_us;
        }
        if self.left == 0 {
            return false;
        }
        self.left -= 1;
        true
    }

    /// Взятое [`Self::take`] не понадобилось.
    pub fn give_back(&mut self) {
        self.left = self.left.saturating_add(1).min(self.per_min);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn earns_evenly_and_never_more_than_a_minute() {
        let mut m = PerMinute::new(60, 0);
        assert_eq!((0..100).filter(|_| m.take(0)).count(), 60);
        assert!(!m.take(999_999));
        assert!(m.take(1_000_000));
        assert!(!m.take(1_000_000));
        assert_eq!((0..100).filter(|_| m.take(600 * 1_000_000)).count(), 60);
    }

    #[test]
    fn a_short_silence_earns_nothing_over_a_full_count() {
        for per_min in [1, 7, 60] {
            let step = MINUTE_US / u64::from(per_min);
            let mut m = PerMinute::new(per_min, 0);
            let taken = (0..100).filter(|_| m.take(step - 1)).count();
            assert_eq!(taken, per_min as usize);
            assert!(!m.take(step), "{per_min}");
            assert!(m.take(2 * step), "{per_min}");
        }
    }

    #[test]
    fn what_was_not_used_comes_back() {
        let mut m = PerMinute::new(2, 0);
        for _ in 0..10 {
            assert!(m.take(0));
            m.give_back();
        }
        m.give_back();
        assert_eq!((0..10).filter(|_| m.take(0)).count(), 2, "не больше предела");
    }

    #[test]
    fn zero_is_no_limit() {
        let mut m = PerMinute::new(0, 0);
        assert!((0..1000).all(|_| m.take(0)));
        m.give_back();
        assert!(m.take(0));
    }
}
