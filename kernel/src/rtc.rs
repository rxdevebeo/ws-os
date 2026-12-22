//! Часы реального времени (CMOS RTC). По ним — время при загрузке, дальше его
//! ведёт `clock`; он же пишет сюда время после сверки с серверами
//! ([`write_unix`]). RTC в ВМ (QEMU, VirtualBox, Hetzner) идёт в UTC.
//!
//! CMOS есть не везде: у машины Hyper-V второго поколения (Azure) его нет, и
//! порты отвечают единицами. Тогда [`present`] — `false`, читать нечего.

use crate::arch::{inb, outb};
use crate::sync::IrqMutex;
use core::sync::atomic::{AtomicBool, Ordering};

/// Пара портов 0x70/0x71: индекс и значение — без чужой записи между ними.
static CMOS: IrqMutex<()> = IrqMutex::new("cmos", ());
/// Часы найдены при загрузке ([`init`]).
static PRESENT: AtomicBool = AtomicBool::new(false);
/// Обновление часов идёт до 2 мс; дольше — часы неисправны. Ожидание идёт с
/// выключенными прерываниями, поэтому предел короткий.
const UPDATE_US: u64 = 10_000;
/// То же в чтениях порта: на случай, если стоят часы самого ядра.
const UPDATE_READS: u32 = 100_000;

fn read_reg(reg: u8) -> u8 {
    // SAFETY: порты CMOS 0x70/0x71; бит 7 индекса (NMI) не трогаем.
    unsafe {
        outb(0x70, reg);
        inb(0x71)
    }
}

fn write_reg(reg: u8, value: u8) {
    // SAFETY: как у `read_reg`.
    unsafe {
        outb(0x70, reg);
        outb(0x71, value);
    }
}

fn updating() -> bool {
    read_reg(0x0A) & 0x80 != 0
}

/// Отвечает ли CMOS: без него шина отдаёт единицы из любого регистра.
/// Единицами во всех трёх регистрах состояния исправные часы не отвечают:
/// младшие биты D — всегда нули.
fn responds() -> bool {
    [0x0A, 0x0B, 0x0D].into_iter().any(|reg| read_reg(reg) != 0xFF)
}

#[derive(PartialEq, Eq, Clone, Copy)]
struct Raw([u8; 6]);

/// `None` — часы не выходят из обновления.
fn read_raw() -> Option<Raw> {
    let start = crate::time::uptime_us();
    let mut reads = 0;
    while updating() {
        reads += 1;
        if reads >= UPDATE_READS || crate::time::uptime_us().saturating_sub(start) > UPDATE_US {
            return None;
        }
        core::hint::spin_loop();
    }
    Some(Raw([
        read_reg(0x00),
        read_reg(0x02),
        read_reg(0x04),
        read_reg(0x07),
        read_reg(0x08),
        read_reg(0x09),
    ]))
}

/// Дни от 1970-01-01 (алгоритм days_from_civil).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Дата по дням от 1970-01-01 (алгоритм civil_from_days): год, месяц, день.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// Время RTC в секундах Unix и разобранная дата (для лога); `None` — часов
/// нет или показание не время.
fn read() -> Option<(i64, [i64; 6])> {
    let _cmos = CMOS.lock();
    // Два одинаковых чтения подряд: значение не попало на обновление часов.
    let mut raw = read_raw()?;
    for _ in 0..16 {
        let again = read_raw()?;
        if again == raw {
            break;
        }
        raw = again;
    }
    decode(raw, read_reg(0x0B))
}

/// Показание регистров в формате, который задаёт регистр B.
fn decode(raw: Raw, status_b: u8) -> Option<(i64, [i64; 6])> {
    let bcd = status_b & 0x04 == 0;
    let h24 = status_b & 0x02 != 0;
    let conv = |v: u8| match bcd {
        true if v & 0x0F > 9 || v >> 4 > 9 => None,
        true => Some((v & 0x0F) + (v >> 4) * 10),
        false => Some(v),
    };
    let [sec, min, hour_raw, day, month, year] = raw.0;
    let hour = if h24 {
        conv(hour_raw)?
    } else {
        // Бит 7 — после полудня.
        match conv(hour_raw & 0x7F)? {
            h @ 1..=12 => h % 12 + if hour_raw & 0x80 != 0 { 12 } else { 0 },
            _ => return None,
        }
    };
    let (sec, min, day, month, year) =
        (conv(sec)?, conv(min)?, conv(day)?, conv(month)?, conv(year)?);
    if sec > 59 || min > 59 || hour > 23 || !(1..=31).contains(&day) || !(1..=12).contains(&month) || year > 99 {
        return None;
    }
    let year = 2000 + i64::from(year);
    let days = days_from_civil(year, i64::from(month), i64::from(day));
    let unix = days * 86_400 + i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec);
    Some((
        unix,
        [
            year,
            i64::from(month),
            i64::from(day),
            i64::from(hour),
            i64::from(min),
            i64::from(sec),
        ],
    ))
}

/// Есть ли у машины эти часы.
pub fn present() -> bool {
    PRESENT.load(Ordering::Relaxed)
}

/// Время RTC в секундах Unix; `None` — часов нет или они неисправны.
pub fn read_unix() -> Option<i64> {
    present().then(read)?.map(|(unix, _)| unix)
}

/// Пишет в RTC время `unix` (секунды Unix, годы 2000–2099) в формате, который
/// задан регистром B (BCD или двоичный, 12 или 24 часа). На время записи —
/// бит SET: часы не обновляются посреди записи. Иное время или часов нет —
/// `false`.
pub fn write_unix(unix: i64) -> bool {
    if !present() {
        return false;
    }
    let (days, secs) = (unix.div_euclid(86_400), unix.rem_euclid(86_400));
    let (year, month, day) = civil_from_days(days);
    if !(2000..2100).contains(&year) {
        return false;
    }
    let (hour, min, sec) = (secs / 3600, secs / 60 % 60, secs % 60);
    let _cmos = CMOS.lock();
    let status_b = read_reg(0x0B);
    let bcd = status_b & 0x04 == 0;
    let h24 = status_b & 0x02 != 0;
    let conv = |v: i64| {
        let v = v as u8;
        if bcd { ((v / 10) << 4) | (v % 10) } else { v }
    };
    let hour_reg = if h24 {
        conv(hour)
    } else {
        // 12 часов: 12 вместо 0, бит 7 — после полудня.
        let h12 = if hour % 12 == 0 { 12 } else { hour % 12 };
        conv(h12) | if hour >= 12 { 0x80 } else { 0 }
    };
    // День недели (1 — воскресенье): 1970-01-01 — четверг.
    let weekday = (days + 4).rem_euclid(7) + 1;
    write_reg(0x0B, status_b | 0x80);
    write_reg(0x00, conv(sec));
    write_reg(0x02, conv(min));
    write_reg(0x04, hour_reg);
    write_reg(0x06, conv(weekday));
    write_reg(0x07, conv(day));
    write_reg(0x08, conv(month));
    write_reg(0x09, conv(year - 2000));
    write_reg(0x0B, status_b & !0x80);
    true
}

/// Ищет часы и пишет в лог время при загрузке. `absent` — их нет по ACPI
/// (FADT, «CMOS RTC Not Present»): порты тогда не трогаются.
pub fn init(absent: bool) -> Option<i64> {
    let present = !absent && {
        let _cmos = CMOS.lock();
        responds()
    };
    PRESENT.store(present, Ordering::Relaxed);
    if !present {
        log!("rtc", "this machine has no CMOS clock");
        return None;
    }
    let Some((unix, [year, month, day, hour, min, sec])) = read() else {
        log!("rtc", "WARNING: the CMOS clock does not show a valid time");
        return None;
    };
    log!(
        "rtc",
        "{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02} UTC (unix {unix})"
    );
    Some(unix)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::cmos;

    // 2026-12-21 10:20:30, понедельник.
    const UNIX: i64 = 1_797_848_430;

    fn set(regs: [(u8, u8); 6], status_b: u8) {
        cmos::reset();
        for (reg, value) in regs {
            cmos::set(reg, value);
        }
        cmos::set(0x0A, 0x26);
        cmos::set(0x0B, status_b);
        cmos::set(0x0D, 0x80);
    }

    #[test]
    fn missing_clock_costs_a_few_reads() {
        let _one = cmos::exclusive();
        // Порты без устройства: единицы. Раньше — миллионы чтений и 2255 год.
        cmos::reset();
        assert_eq!(init(false), None);
        assert!(!present());
        assert_eq!(read_unix(), None);
        assert!(!write_unix(UNIX));
        assert!(cmos::reads() <= 3, "{} reads", cmos::reads());
        // ACPI говорит, что часов нет: порты не трогаются вовсе.
        cmos::reset();
        assert_eq!(init(true), None);
        assert_eq!(cmos::reads(), 0);
    }

    #[test]
    fn stuck_update_ends() {
        let _one = cmos::exclusive();
        set([(0, 0x30), (2, 0x20), (4, 0x10), (7, 0x21), (8, 0x12), (9, 0x26)], 0x02);
        cmos::set(0x0A, 0xA6);
        assert_eq!(init(false), None);
        assert!(cmos::reads() <= u64::from(UPDATE_READS) + 3);
    }

    #[test]
    fn formats() {
        let _one = cmos::exclusive();
        // BCD, 24 часа.
        set([(0, 0x30), (2, 0x20), (4, 0x10), (7, 0x21), (8, 0x12), (9, 0x26)], 0x02);
        assert_eq!(init(false), Some(UNIX));
        // Двоичный, 24 часа.
        set([(0, 30), (2, 20), (4, 10), (7, 21), (8, 12), (9, 26)], 0x06);
        assert_eq!(init(false), Some(UNIX));
        // BCD, 12 часов, после полудня; полночь и полдень.
        set([(0, 0x30), (2, 0x20), (4, 0x90), (7, 0x21), (8, 0x12), (9, 0x26)], 0x00);
        assert_eq!(init(false), Some(UNIX + 12 * 3600));
        cmos::set(4, 0x12);
        assert_eq!(read_unix(), Some(UNIX - 10 * 3600));
        cmos::set(4, 0x92);
        assert_eq!(read_unix(), Some(UNIX + 2 * 3600));
    }

    #[test]
    fn nonsense_is_not_a_time() {
        let _one = cmos::exclusive();
        for (reg, value) in [(0, 0x60), (2, 0x7A), (4, 0x24), (7, 0x00), (7, 0x32), (8, 0x13), (9, 0xFF)] {
            set([(0, 0x30), (2, 0x20), (4, 0x10), (7, 0x21), (8, 0x12), (9, 0x26)], 0x02);
            cmos::set(reg, value);
            assert_eq!(init(false), None, "register {reg:#x} = {value:#x}");
        }
    }

    #[test]
    fn written_time_reads_back() {
        let _one = cmos::exclusive();
        for status_b in [0x00, 0x02, 0x04, 0x06] {
            set([(0, 0), (2, 0), (4, 0x12), (7, 1), (8, 1), (9, 0x26)], status_b);
            init(false);
            for unix in [UNIX, UNIX - 10 * 3600, UNIX + 2 * 3600, UNIX + 13 * 3600] {
                assert!(write_unix(unix));
                assert_eq!(read_unix(), Some(unix), "register B {status_b:#x}");
            }
        }
    }
}
