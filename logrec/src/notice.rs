//! Сообщение о пропущенных строках. Предел пополняется понемногу, и под
//! постоянным потоком пропуск есть перед каждой выведенной строкой: сообщение о
//! каждом само стало бы потоком. Поэтому пропуски копятся, а сообщение — не
//! чаще раза в секунду.

/// Не чаще раза в столько, мкс.
const PERIOD_US: u64 = 1_000_000;

pub struct Notice {
    count: u64,
    /// Время последнего сообщения, мкс.
    at_us: Option<u64>,
}

impl Notice {
    #[expect(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self { count: 0, at_us: None }
    }

    /// Пропущена ещё одна строка.
    pub fn add(&mut self) {
        self.count += 1;
    }

    /// Сколько пропущено с прошлого сообщения, если пора о нём сказать.
    pub fn due(&mut self, now_us: u64) -> Option<u64> {
        let early = self.at_us.is_some_and(|at| now_us.saturating_sub(at) < PERIOD_US);
        if self.count == 0 || early {
            return None;
        }
        self.at_us = Some(now_us);
        Some(core::mem::take(&mut self.count))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn says_once_a_second_and_counts_all() {
        let mut n = Notice::new();
        assert_eq!(n.due(0), None);
        let (mut said, mut total) = (0, 0);
        // Пропуск перед каждой строкой: 500 строк в секунду, 10 секунд.
        for i in 0..5000 {
            n.add();
            if let Some(count) = n.due(i * 2000) {
                said += 1;
                total += count;
            }
        }
        assert_eq!(said, 10);
        total += n.due(10_000_000).unwrap();
        assert_eq!(total, 5000);
        assert_eq!(n.due(20_000_000), None);
    }
}
