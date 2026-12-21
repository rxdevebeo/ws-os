//! Валидаторы ответа и условные запросы (RFC 9110, разделы 8.8 и 13).
//!
//! Файл сайта получает сильный `ETag` из его идентичности, длины и времени
//! изменения и `Last-Modified`. Запрос с `If-None-Match` (или, если его нет, с
//! `If-Modified-Since`), совпавший с текущим файлом, получает `304 Not Modified`
//! без тела. Содержимое сайта во время работы не меняется, но меняется между
//! сборками образа; поэтому `Cache-Control: no-cache`: клиент может хранить
//! копию, но перед использованием проверяет её условным запросом.

use core::fmt;

/// Политика кэширования файлов сайта.
pub const CACHE_CONTROL: &str = "no-cache";

/// Дата и время в UTC с точностью до секунды.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct HttpDate {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Дней в месяце `month` (1–12) года `year`.
fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

impl HttpDate {
    /// Дни от 1970-01-01 (алгоритм days_from_civil).
    fn days_since_epoch(&self) -> i64 {
        let (y, m, d) = (
            i64::from(self.year),
            i64::from(self.month),
            i64::from(self.day),
        );
        let y = if m <= 2 { y - 1 } else { y };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    /// Секунды Unix.
    pub fn unix_seconds(&self) -> i64 {
        self.days_since_epoch() * 86_400
            + i64::from(self.hour) * 3600
            + i64::from(self.minute) * 60
            + i64::from(self.second)
    }

    /// Разбирает IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`). Устаревшие
    /// форматы RFC 850 и asctime не поддерживаются: такой заголовок
    /// игнорируется, и ответ будет полным.
    pub fn parse(s: &str) -> Option<Self> {
        let b = s.trim().as_bytes();
        if b.len() != 29 || &b[3..5] != b", " || &b[25..] != b" GMT" {
            return None;
        }
        let num = |range: core::ops::Range<usize>| -> Option<u16> {
            let part = &b[range];
            part.iter().all(u8::is_ascii_digit).then(|| {
                part.iter()
                    .fold(0u16, |acc, &c| acc * 10 + u16::from(c - b'0'))
            })
        };
        let month = MONTHS.iter().position(|m| m.as_bytes() == &b[8..11])? as u8 + 1;
        let date = Self {
            year: num(12..16)?,
            month,
            day: num(5..7)? as u8,
            hour: num(17..19)? as u8,
            minute: num(20..22)? as u8,
            second: num(23..25)? as u8,
        };
        let separators =
            b[7] == b' ' && b[11] == b' ' && b[16] == b' ' && b[19] == b':' && b[22] == b':';
        let valid = (1..=days_in_month(date.year, date.month)).contains(&date.day)
            && date.hour < 24
            && date.minute < 60
            && date.second < 61;
        (separators && valid).then_some(date)
    }
}

/// Короткий текст заголовка, собранный побайтно: значение на каждом ответе
/// (`Last-Modified`, `ETag`) уходит в `Formatter` одним `write_str`, а не
/// десятком кусков с выравниванием `core::fmt` (~9% CPU под `ab -k`, профиль
/// EC2 2026-12-11).
struct Text<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> Text<N> {
    fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.buf[self.len] = b;
            self.len += 1;
        }
    }

    /// Десятичное число, не меньше `width` цифр (с ведущими нулями).
    fn decimal(&mut self, mut n: u64, width: usize) {
        let mut digits = [b'0'; 20];
        let mut i = digits.len();
        while n > 0 || digits.len() - i < width.max(1) {
            i -= 1;
            digits[i] = b'0' + (n % 10) as u8;
            n /= 10;
        }
        self.push(&digits[i..]);
    }

    /// Шестнадцатеричное число строчными буквами, без ведущих нулей.
    fn hex(&mut self, mut n: u64) {
        let mut digits = [b'0'; 16];
        let mut i = digits.len();
        loop {
            i -= 1;
            digits[i] = b"0123456789abcdef"[(n & 0xf) as usize];
            n >>= 4;
            if n == 0 {
                break;
            }
        }
        self.push(&digits[i..]);
    }

    fn as_str(&self) -> &str {
        // Только ASCII: цифры, имена дней и месяцев, разделители.
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl HttpDate {
    /// IMF-fixdate побайтно (год до 65535 — до 30 байт).
    fn text(&self) -> Text<32> {
        let mut t = Text::new();
        t.push(DAYS[self.days_since_epoch().rem_euclid(7) as usize].as_bytes());
        t.push(b", ");
        t.decimal(u64::from(self.day), 2);
        t.push(b" ");
        t.push(MONTHS[usize::from(self.month.clamp(1, 12)) - 1].as_bytes());
        t.push(b" ");
        t.decimal(u64::from(self.year), 4);
        t.push(b" ");
        t.decimal(u64::from(self.hour), 2);
        t.push(b":");
        t.decimal(u64::from(self.minute), 2);
        t.push(b":");
        t.decimal(u64::from(self.second), 2);
        t.push(b" GMT");
        t
    }
}

/// IMF-fixdate.
impl fmt::Display for HttpDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text().as_str())
    }
}

/// Сильный `ETag` файла: идентичность (у ядра — первый кластер), длина и время
/// изменения в шестнадцатеричном виде, в кавычках.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ETag {
    pub id: u64,
    pub size: u64,
    pub modified: i64,
}

impl ETag {
    /// `"id-size-modified"` побайтно; `modified` — как `{:x}` у `i64`
    /// (отрицательное — в дополнительном коде).
    fn text(&self) -> Text<52> {
        let mut t = Text::new();
        t.push(b"\"");
        t.hex(self.id);
        t.push(b"-");
        t.hex(self.size);
        t.push(b"-");
        t.hex(self.modified as u64);
        t.push(b"\"");
        t
    }
}

impl fmt::Display for ETag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text().as_str())
    }
}

impl ETag {
    /// Совпадает ли с одним из тегов `If-None-Match`. Сравнение слабое
    /// (префикс `W/` не учитывается), как требует RFC 9110 для этого заголовка.
    pub fn matches_if_none_match(&self, header: &str) -> bool {
        let own = self.text();
        let own = own.as_str().as_bytes();
        header
            .split(',')
            .map(str::trim)
            .any(|tag| tag == "*" || tag.strip_prefix("W/").unwrap_or(tag).as_bytes() == own)
    }
}

/// Можно ли ответить `304`: `If-None-Match`, если он есть, иначе `If-Modified-Since`.
pub fn not_modified(
    etag: &ETag,
    modified: Option<HttpDate>,
    if_none_match: Option<&str>,
    if_modified_since: Option<&str>,
) -> bool {
    if let Some(header) = if_none_match {
        return etag.matches_if_none_match(header);
    }
    match (modified, if_modified_since.and_then(HttpDate::parse)) {
        (Some(modified), Some(since)) => modified <= since,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    const DATE: HttpDate = HttpDate {
        year: 1994,
        month: 11,
        day: 6,
        hour: 8,
        minute: 49,
        second: 37,
    };

    #[test]
    fn formats_and_parses_imf_fixdate() {
        assert_eq!(format!("{DATE}"), "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(HttpDate::parse("Sun, 06 Nov 1994 08:49:37 GMT"), Some(DATE));
        assert_eq!(DATE.unix_seconds(), 784_111_777);
        // Несуществующий день — не дата: заголовок игнорируется.
        for day in [
            "31 Feb 2024",
            "30 Feb 2024",
            "29 Feb 2023",
            "29 Feb 2100",
            "31 Apr 2024",
            "00 Jan 2024",
            "32 Jan 2024",
        ] {
            assert_eq!(HttpDate::parse(&format!("Sat, {day} 00:00:00 GMT")), None);
        }
        assert!(HttpDate::parse("Tue, 29 Feb 2000 00:00:00 GMT").is_some());
        let leap = HttpDate {
            year: 2024,
            month: 2,
            day: 29,
            hour: 0,
            minute: 0,
            second: 0,
        };
        assert_eq!(format!("{leap}"), "Thu, 29 Feb 2024 00:00:00 GMT");
        let new_year = HttpDate {
            year: 2027,
            month: 1,
            day: 1,
            hour: 23,
            minute: 59,
            second: 58,
        };
        assert_eq!(format!("{new_year}"), "Fri, 01 Jan 2027 23:59:58 GMT");
        assert_eq!(HttpDate::parse(&format!("{new_year}")), Some(new_year));
        let far = HttpDate {
            year: 12345,
            month: 12,
            day: 31,
            hour: 9,
            minute: 5,
            second: 0,
        };
        assert_eq!(format!("{far}"), "Mon, 31 Dec 12345 09:05:00 GMT");
        let early = HttpDate {
            year: 7,
            month: 3,
            day: 1,
            hour: 0,
            minute: 0,
            second: 0,
        };
        assert_eq!(format!("{early}").get(12..16), Some("0007"));
    }

    #[test]
    fn rejects_other_date_formats() {
        assert_eq!(HttpDate::parse("Sunday, 06-Nov-94 08:49:37 GMT"), None);
        assert_eq!(HttpDate::parse("Sun Nov  6 08:49:37 1994"), None);
        assert_eq!(HttpDate::parse("Sun, 06 Nox 1994 08:49:37 GMT"), None);
        assert_eq!(HttpDate::parse("Sun, 06 Nov 1994 08:49:37 UTC"), None);
        assert_eq!(HttpDate::parse("Sun, 32 Nov 1994 08:49:37 GMT"), None);
        assert_eq!(HttpDate::parse(""), None);
    }

    #[test]
    fn etag_matching() {
        let etag = ETag {
            id: 0x1a,
            size: 775,
            modified: 0x6789,
        };
        assert_eq!(format!("{etag}"), "\"1a-307-6789\"");
        let edge = ETag {
            id: 0,
            size: u64::MAX,
            modified: -1,
        };
        assert_eq!(
            format!("{edge}"),
            format!("\"{:x}-{:x}-{:x}\"", 0u64, u64::MAX, -1i64)
        );
        assert!(etag.matches_if_none_match("\"1a-307-6789\""));
        assert!(etag.matches_if_none_match("W/\"1a-307-6789\""));
        assert!(etag.matches_if_none_match("\"x\", \"1a-307-6789\""));
        assert!(etag.matches_if_none_match("*"));
        assert!(!etag.matches_if_none_match("\"1a-307-678a\""));
        assert!(!etag.matches_if_none_match("1a-307-6789"));
        assert!(!etag.matches_if_none_match(""));
    }

    #[test]
    fn conditional_rules() {
        let etag = ETag {
            id: 1,
            size: 2,
            modified: 3,
        };
        let tag = "\"1-2-3\"";
        let at = "Sun, 06 Nov 1994 08:49:37 GMT";
        let before = "Sun, 06 Nov 1994 08:49:36 GMT";
        assert!(not_modified(&etag, Some(DATE), Some(tag), None));
        // If-None-Match важнее If-Modified-Since.
        assert!(!not_modified(
            &etag,
            Some(DATE),
            Some("\"other\""),
            Some(at)
        ));
        assert!(not_modified(&etag, Some(DATE), None, Some(at)));
        assert!(!not_modified(&etag, Some(DATE), None, Some(before)));
        assert!(!not_modified(&etag, None, None, Some(at)));
        assert!(!not_modified(&etag, Some(DATE), None, Some("garbage")));
        assert!(!not_modified(&etag, Some(DATE), None, None));
    }
}
