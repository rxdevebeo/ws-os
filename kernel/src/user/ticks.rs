//! Счёт срабатываний `timerfd`: сроки и периоды в наносекундах часов таймера.
//!
//! Как в Linux, сработавший периодический таймер стоит, пока его не прочтут
//! или не спросят (`read`, `timerfd_gettime`); пропущенные периоды тогда
//! досчитываются делением. Поэтому период в 1 нс будит ядро один раз на
//! чтение, а не миллиард раз в секунду.

#[derive(Debug, Default)]
pub struct Ticks {
    /// Ближайший срок; `None` — таймер выключен.
    next: Option<u64>,
    /// 0 — срабатывает один раз.
    interval: u64,
    /// Срабатываний с прошлого чтения.
    ticks: u64,
    /// Срок `next` прошёл и сосчитан; следующий ещё не назначен.
    expired: bool,
}

impl Ticks {
    pub const fn new() -> Self {
        Self {
            next: None,
            interval: 0,
            ticks: 0,
            expired: false,
        }
    }

    /// Заводит заново (`None` — выключает); несчитанное пропадает.
    pub fn set(&mut self, next: Option<u64>, interval: u64) {
        *self = Self {
            next,
            interval,
            ..Self::new()
        };
    }

    /// Когда смотреть снова; `None` — выключен или ждёт чтения.
    pub fn due(&self) -> Option<u64> {
        self.next.filter(|_| !self.expired)
    }

    pub fn ready(&self) -> bool {
        self.ticks > 0
    }

    /// Сосчитать наступивший срок; `true` — только что наступил.
    pub fn expire(&mut self, now: u64) -> bool {
        if self.due().is_none_or(|at| now < at) {
            return false;
        }
        self.expired = true;
        self.ticks += 1;
        true
    }

    /// Следующий срок сработавшего периодического таймера — после `now`.
    fn forward(&mut self, now: u64) {
        if let Some(at) = self.next
            && self.expired
            && self.interval > 0
        {
            // Часы могли отступить назад: срок всё равно переходит дальше.
            let missed = now.saturating_sub(at) / self.interval;
            self.next = Some(at.saturating_add((missed + 1).saturating_mul(self.interval)));
            self.ticks = self.ticks.saturating_add(missed);
            self.expired = false;
        }
    }

    /// Срабатывания с прошлого чтения; `None` — их не было.
    pub fn take(&mut self, now: u64) -> Option<u64> {
        self.expire(now);
        if self.ticks == 0 {
            return None;
        }
        self.forward(now);
        if self.expired {
            self.next = None;
            self.expired = false;
        }
        Some(core::mem::take(&mut self.ticks))
    }

    /// Остаток до срока (0 — выключен или сработал) и период.
    pub fn left(&mut self, now: u64) -> (u64, u64) {
        self.expire(now);
        self.forward(now);
        // У идущего таймера остаток не 0: ноль значит «выключен».
        let left = self.due().map_or(0, |at| at.saturating_sub(now).max(1));
        (left, self.interval)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn started(next: u64, interval: u64) -> Ticks {
        let mut t = Ticks::new();
        t.set(Some(next), interval);
        t
    }

    #[test]
    fn a_single_shot_fires_once() {
        let mut t = started(100, 0);
        assert_eq!((t.take(99), t.left(99)), (None, (1, 0)));
        assert!(t.expire(100) && !t.expire(101) && t.ready());
        assert_eq!(t.left(101), (0, 0));
        assert_eq!((t.take(500), t.take(501), t.due()), (Some(1), None, None));
    }

    #[test]
    fn missed_periods_are_counted_and_the_phase_is_kept() {
        let mut t = started(100, 10);
        assert_eq!(t.take(135), Some(4));
        assert_eq!(t.due(), Some(140));
        assert_eq!(t.take(139), None);
        assert_eq!(t.take(140), Some(1));
        assert_eq!(t.left(143), (7, 10));
    }

    #[test]
    fn an_unread_timer_waits_for_the_reader() {
        let mut t = started(100, 1);
        assert!(t.expire(100));
        // Пока не прочли, смотреть на него незачем.
        assert_eq!(t.due(), None);
        assert!(!t.expire(1_000_000));
        assert_eq!(t.take(1_000_099), Some(1_000_000));
    }

    #[test]
    fn asking_for_the_rest_keeps_what_was_counted() {
        let mut t = started(100, 10);
        assert_eq!(t.left(125), (5, 10));
        assert!(t.ready());
        assert_eq!(t.take(131), Some(4));
    }

    #[test]
    fn a_new_setting_forgets_the_old_one() {
        let mut t = started(100, 10);
        assert!(t.expire(150));
        t.set(Some(300), 0);
        assert_eq!((t.ready(), t.take(299), t.due()), (false, None, Some(300)));
        t.set(None, 7);
        assert_eq!((t.take(u64::MAX), t.left(u64::MAX)), (None, (0, 7)));
    }

    #[test]
    fn far_terms_and_a_clock_set_back_do_not_overflow() {
        let mut t = started(1, u64::MAX);
        assert_eq!((t.take(5), t.due()), (Some(1), Some(u64::MAX)));
        let mut t = started(100, 10);
        assert!(t.expire(100));
        assert_eq!((t.take(50), t.due()), (Some(1), Some(110)));
        let mut t = started(0, 1);
        assert_eq!(t.take(u64::MAX - 1), Some(u64::MAX));
    }
}
