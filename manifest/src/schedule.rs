//! Расписание задания (`schedule` у `[job.X]`): пять полей cron — минута,
//! час, день месяца, месяц, день недели (0 и 7 — воскресенье). Время — UTC.
//!
//! Поле — `*`, число, диапазон `a-b`, шаг `*/n` и `a-b/n`, список через
//! запятую. Имён месяцев и дней и строк вида `@daily` нет. День подходит, как
//! в cron: ограничены и день месяца, и день недели — хватает любого из двух.

use crate::tls::civil_from_days;
use alloc::string::String;
use core::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schedule {
    text: String,
    /// Биты допустимых значений каждого поля.
    minutes: u64,
    hours: u64,
    days: u64,
    months: u64,
    weekdays: u64,
    /// Поле дня начинается с `*`: день его не ограничивает (правило cron).
    any_day: bool,
    any_weekday: bool,
}

/// Дней поиска: 29 февраля бывает и через 8 лет (2096 → 2104).
const HORIZON_DAYS: i64 = 366 * 9;

/// Число: только цифры, не больше двух.
fn number(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 2 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Поле со значениями `min..=max` — битами.
fn field(s: &str, min: u32, max: u32) -> Option<u64> {
    let mut bits = 0u64;
    for part in s.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((r, n)) => (r, Some(number(n).filter(|&n| n > 0)?)),
            None => (part, None),
        };
        let (from, to) = if range == "*" {
            (min, max)
        } else if let Some((a, b)) = range.split_once('-') {
            (number(a)?, number(b)?)
        } else if step.is_some() {
            // `5/10` cron'ы понимают по-разному.
            return None;
        } else {
            let n = number(range)?;
            (n, n)
        };
        if from < min || to > max || from > to {
            return None;
        }
        for v in (from..=to).step_by(step.unwrap_or(1) as usize) {
            bits |= 1 << v;
        }
    }
    Some(bits)
}

impl Schedule {
    pub fn parse(text: &str) -> Result<Self, &'static str> {
        let mut fields = text.split_ascii_whitespace();
        let mut next = || fields.next().ok_or("schedule: 5 fields, \"0 3 * * *\"");
        let (minute, hour, day, month, weekday) = (next()?, next()?, next()?, next()?, next()?);
        if fields.next().is_some() {
            return Err("schedule: 5 fields, \"0 3 * * *\"");
        }
        let weekdays = field(weekday, 0, 7).ok_or("schedule: day of week 0..7")?;
        let s = Schedule {
            text: [minute, hour, day, month, weekday].join(" "),
            minutes: field(minute, 0, 59).ok_or("schedule: minute 0..59")?,
            hours: field(hour, 0, 23).ok_or("schedule: hour 0..23")?,
            days: field(day, 1, 31).ok_or("schedule: day of month 1..31")?,
            months: field(month, 1, 12).ok_or("schedule: month 1..12")?,
            // 7 — тоже воскресенье.
            weekdays: (weekdays | weekdays >> 7) & 0x7f,
            any_day: day.starts_with('*'),
            any_weekday: weekday.starts_with('*'),
        };
        // `0 0 31 2 *` не наступит никогда: это опечатка.
        s.next_after(0).ok_or("schedule: no such date ever comes")?;
        Ok(s)
    }

    fn on_day(&self, days: i64) -> bool {
        let (_, month, day) = civil_from_days(days);
        // 1970-01-01 — четверг.
        let weekday = (days + 4).rem_euclid(7);
        let (d, w) = (self.days >> day & 1 != 0, self.weekdays >> weekday & 1 != 0);
        self.months >> month & 1 != 0
            && if self.any_day || self.any_weekday {
                d && w
            } else {
                d || w
            }
    }

    /// Ближайшее время строго после `unix` (секунды Unix, UTC).
    pub fn next_after(&self, unix: i64) -> Option<i64> {
        let from = unix.div_euclid(60).checked_add(1)?;
        let (first, minute) = (from.div_euclid(1440), from.rem_euclid(1440));
        for day in first..first.checked_add(HORIZON_DAYS)? {
            if !self.on_day(day) {
                continue;
            }
            let start = if day == first { minute } else { 0 };
            let found = (start..1440)
                .find(|m| self.hours >> (m / 60) & 1 != 0 && self.minutes >> (m % 60) & 1 != 0);
            if let Some(m) = found {
                return Some((day * 1440 + m) * 60);
            }
        }
        None
    }
}

impl fmt::Display for Schedule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}
