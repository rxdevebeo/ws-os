//! Какие обращения программы к секретам попадают в журнал. Программа делает их
//! сколько хочет, а журнал в памяти конечен: без предела захваченная программа
//! вытеснила бы своими `vault-access` чужие записи (аудит 25 декабря 2026,
//! LOG-2). Секундный предел гасит всплеск, минутный — ровный поток под ним.

use alloc::string::String;
use alloc::vec::Vec;

/// Чем кончилось обращение.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Denied,
    Failed,
    Done,
}

const CLASSES: usize = 3;
/// Записей одного вида за секунду: частый читатель своего секрета не вытесняет
/// чужих записей (аудит 2026-12-21, У-7).
pub const PER_SECOND: [u8; CLASSES] = [8, 4, 16];
/// И за минуту.
pub const PER_MINUTE: [u8; CLASSES] = [24, 12, 48];

/// Обращения одной программы.
#[derive(Default)]
pub struct Accesses {
    second: u64,
    in_second: [u8; CLASSES],
    minute: u64,
    in_minute: [u8; CLASSES],
    /// Секреты, чтение которых за эту минуту уже записано.
    read: Vec<String>,
}

impl Accesses {
    /// Записывать ли обращение на секунде `second` от загрузки. `read` —
    /// прочитанный секрет: первое за минуту чтение каждого записывается
    /// всегда, иначе программа исчерпала бы предел своими секретами и прочла
    /// бы приманку без следа. Секретов в манифесте — конечное число.
    pub fn admit(&mut self, second: u64, class: Class, read: Option<&str>) -> bool {
        if self.second != second {
            self.second = second;
            self.in_second = [0; CLASSES];
        }
        if self.minute != second / 60 {
            self.minute = second / 60;
            self.in_minute = [0; CLASSES];
            self.read.clear();
        }
        let i = class as usize;
        let first = read.is_some_and(|name| !self.read.iter().any(|n| n == name));
        if let (true, Some(name)) = (first, read) {
            self.read.push(String::from(name));
        } else if self.in_second[i] >= PER_SECOND[i] || self.in_minute[i] >= PER_MINUTE[i] {
            return false;
        }
        self.in_second[i] = self.in_second[i].saturating_add(1);
        self.in_minute[i] = self.in_minute[i].saturating_add(1);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_steady_stream_is_bounded_by_the_minute() {
        let mut a = Accesses::default();
        let mut written = 0;
        for second in 60..120 {
            for _ in 0..100 {
                written += u32::from(a.admit(second, Class::Denied, None));
                written += u32::from(a.admit(second, Class::Failed, None));
                written += u32::from(a.admit(second, Class::Done, None));
            }
        }
        assert_eq!(written, PER_MINUTE.iter().map(|&n| u32::from(n)).sum::<u32>());
        assert!(a.admit(120, Class::Denied, None), "следующая минута — новый счёт");
    }

    #[test]
    fn a_burst_is_bounded_by_the_second() {
        let mut a = Accesses::default();
        let burst = |a: &mut Accesses, second| {
            (0..100).filter(|_| a.admit(second, Class::Denied, None)).count()
        };
        assert_eq!(burst(&mut a, 0), usize::from(PER_SECOND[0]));
        assert_eq!(burst(&mut a, 1), usize::from(PER_SECOND[0]));
    }

    #[test]
    fn the_first_read_of_a_secret_is_written_past_the_limits() {
        let mut a = Accesses::default();
        for second in 0..60 {
            while a.admit(second, Class::Done, Some("own")) {}
        }
        assert!(a.admit(59, Class::Done, Some("canary")));
        assert!(!a.admit(59, Class::Done, Some("canary")));
        assert!(a.admit(60, Class::Done, Some("canary")), "и раз в каждую минуту");
    }
}
