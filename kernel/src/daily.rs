//! События последних суток по именам, которые переживают перезагрузку: предел
//! или предупреждение, которое она обнуляла бы, обходят перезагрузкой.
//!
//! Время этой загрузки — по часам от включения, прошлых — по UTC. Второе
//! пересчитывается при каждом вопросе: часы после загрузки ещё сверяются.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

pub const DAY_S: i64 = 24 * 3600;

/// Который час: секунд от включения и по UTC.
#[derive(Clone, Copy)]
pub struct Now {
    pub up: i64,
    pub unix: i64,
}

impl Now {
    #[cfg(target_os = "none")]
    pub fn read() -> Self {
        Self {
            up: (crate::time::uptime_us() / 1_000_000).cast_signed(),
            unix: (crate::clock::now_unix_us() / 1_000_000).cast_signed(),
        }
    }

    pub fn to_unix(self, up: i64) -> i64 {
        self.unix - (self.up - up)
    }
}

/// Момент события.
#[derive(Clone, Copy)]
enum At {
    /// Секунд от включения.
    Up(i64),
    /// UTC, в одной из прошлых загрузок.
    Unix(i64),
}

impl At {
    /// Секунд от включения. Прошлая загрузка была не позже этой, что бы ни
    /// говорили часы: иначе время из будущего держало бы предел годами.
    fn up(self, now: Now) -> i64 {
        match self {
            At::Up(t) => t,
            At::Unix(t) => now.up.saturating_sub(now.unix.saturating_sub(t)).min(0),
        }
    }
}

pub struct Daily {
    list: Vec<(String, At)>,
    /// Больше последних событий одного имени не хранится.
    most: usize,
}

impl Daily {
    pub const fn new(most: usize) -> Self {
        Self {
            list: Vec::new(),
            most,
        }
    }

    fn of(&self, name: &str, now: Now) -> impl Iterator<Item = i64> {
        let own = self.list.iter().filter(move |(n, _)| n == name);
        own.map(move |(_, at)| at.up(now)).filter(move |t| now.up - t < DAY_S)
    }

    pub fn add(&mut self, name: &str, now: Now) {
        self.list.retain(|(_, at)| now.up - at.up(now) < DAY_S);
        if self.count(name, now) >= self.most
            && let Some(i) = self.list.iter().position(|(n, _)| n == name)
        {
            self.list.remove(i);
        }
        self.list.push((name.into(), At::Up(now.up)));
    }

    pub fn count(&self, name: &str, now: Now) -> usize {
        self.of(name, now).count()
    }

    /// Самое раннее из событий, секунд от включения.
    pub fn first(&self, name: &str, now: Now) -> Option<i64> {
        self.of(name, now).min()
    }

    /// Для файла на томе: «UTC имя» по строке, раннее — раньше.
    pub fn render(&self, now: Now) -> Vec<u8> {
        let mut t = String::new();
        for (name, at) in &self.list {
            let _ = writeln!(t, "{} {name}", now.to_unix(at.up(now)));
        }
        t.into_bytes()
    }

    /// События прошлых загрузок — перед своими.
    pub fn restore(&mut self, data: &[u8]) {
        let text = String::from_utf8_lossy(data);
        let old = text.lines().filter_map(|line| {
            let (at, name) = line.split_once(' ')?;
            Some((String::from(name), At::Unix(at.parse().ok()?)))
        });
        self.list.splice(0..0, old);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(up: i64, unix: i64) -> Now {
        Now { up, unix }
    }

    #[test]
    fn a_reboot_keeps_the_count() {
        let mut d = Daily::new(3);
        d.add("shop", at(100, 1_000_100));
        d.add("shop", at(200, 1_000_200));
        d.add("blog", at(200, 1_000_200));
        let file = d.render(at(300, 1_000_300));
        // Загрузка заняла минуту.
        let mut d = Daily::new(3);
        d.restore(&file);
        let now = at(5, 1_000_365);
        assert_eq!((d.count("shop", now), d.count("blog", now), d.count("x", now)), (2, 1, 0));
        assert_eq!(d.first("shop", now), Some(5 - 265));
        d.add("shop", now);
        assert_eq!(d.count("shop", now), 3);
        // Сутки с первого события — и место есть.
        let later = at(5 + DAY_S - 265, 1_000_365 + DAY_S - 265);
        assert_eq!(d.count("shop", later), 2);
    }

    #[test]
    fn only_the_last_ones_are_kept() {
        let mut d = Daily::new(2);
        for i in 0..5 {
            d.add("app", at(i, 1000 + i));
        }
        assert_eq!(d.count("app", at(5, 1005)), 2);
        assert_eq!(d.first("app", at(5, 1005)), Some(3));
    }

    #[test]
    fn a_wrong_clock_does_not_hold_for_longer_than_a_day() {
        let mut d = Daily::new(3);
        d.restore(b"9000000000 shop\nrubbish\n1 shop\n");
        // Время из будущего — как будто перед самой загрузкой.
        assert_eq!(d.first("shop", at(10, 1_000_000)), Some(0));
        assert_eq!(d.count("shop", at(10, 1_000_000)), 1);
        assert_eq!(d.count("shop", at(DAY_S, 1_000_000 + DAY_S)), 0);
        // Часы сверили: возраст пересчитан.
        let mut d = Daily::new(3);
        d.restore(b"1000000 shop\n");
        assert_eq!(d.count("shop", at(10, 5)), 1);
        assert_eq!(d.count("shop", at(20, 1_000_000 + DAY_S)), 0);
    }
}
