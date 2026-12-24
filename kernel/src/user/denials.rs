//! Отказы программам, по программам манифеста (блок Ж): одна программа,
//! повторяющая запрещённое в цикле, не засыпает лог и журнал и не прячет
//! отказы соседей — счёт у каждой свой.
//!
//! В лог идут первые [`FIRST`] отказов каждого вида и дальше на степенях
//! двойки, а у исходящих — ещё первый отказ на каждый новый адрес, до
//! [`ADDRS`] адресов: шум на один адрес не скрывает другой.

use crate::sync::IrqMutex;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::SocketAddr;

/// Виды отказов.
#[derive(Clone, Copy)]
pub enum Kind {
    /// Адрес не из `outbound`.
    Outbound,
    /// Вопрос к DNS.
    Dns,
    /// `bind` и `listen` на чужой порт.
    Port,
    /// Запись в файлы выпуска.
    Write,
    /// Вызовы без поддержки, которые видно по параметрам.
    Call,
    /// Исполняемое отображение записанного файла (`noexec`).
    Exec,
}

const NAMES: [&str; 6] = ["outbound", "dns", "port", "write", "call", "exec"];
const FIRST: u64 = 8;
const ADDRS: usize = 64;
/// Программа, которой до пробы отказали на стольких адресах, перебирает их:
/// новые — та же беда, а не нарушение нового выпуска. Иначе захваченная
/// программа держала бы пробу, на которой её чинят, и перезагрузка вернула бы
/// прежний выпуск.
const SCAN: usize = 8;

struct Program {
    name: String,
    counts: [u64; NAMES.len()],
    /// Адрес и был ли отказ на него до нынешней пробы выпуска.
    addrs: Vec<(SocketAddr, bool)>,
    /// Отказы из-за пределов (`exhausted.rs`), по имени предела.
    limits: Vec<(&'static str, u64)>,
    /// Счёт при начале пробы.
    before: [u64; NAMES.len()],
    /// До начала пробы адресов было [`SCAN`] или больше.
    scanned: bool,
}

/// Имён столько, сколько программ и заданий в манифесте.
static SEEN: IrqMutex<Vec<Program>> = IrqMutex::new("denials", Vec::new());

fn of<'a>(all: &'a mut Vec<Program>, name: &str) -> &'a mut Program {
    let i = all.iter().position(|p| p.name == name).unwrap_or_else(|| {
        all.push(Program {
            name: String::from(name),
            counts: [0; NAMES.len()],
            addrs: Vec::new(),
            limits: Vec::new(),
            before: [0; NAMES.len()],
            scanned: false,
        });
        all.len() - 1
    });
    &mut all[i]
}

/// Засчитывает программе `name` отказ из-за предела `what`; `true` — о нём
/// пора сказать в логе. Счёт у каждого предела свой: повторы одного не
/// скрывают другой.
pub fn limit(name: &str, what: &'static str) -> bool {
    let mut all = SEEN.lock();
    let p = of(&mut all, name);
    let i = p.limits.iter().position(|l| l.0 == what).unwrap_or_else(|| {
        p.limits.push((what, 0));
        p.limits.len() - 1
    });
    let n = p.limits[i].1;
    p.limits[i].1 += 1;
    n < FIRST || n.is_power_of_two()
}

/// Засчитывает отказ программе `name`; `true` — о нём пора сказать в логе.
/// `to` — адрес исходящего.
pub fn count(name: &str, kind: Kind, to: Option<SocketAddr>) -> bool {
    let mut all = SEEN.lock();
    let p = of(&mut all, name);
    let n = p.counts[kind as usize];
    p.counts[kind as usize] += 1;
    let known = to.and_then(|to| p.addrs.iter().find(|(a, _)| *a == to));
    // Нарушение пробы выпуска — только то, чего до неё не было: программа,
    // которой отказывали и раньше, не держит выпуск без подтверждения.
    let old = match (to, known) {
        (Some(_), Some((_, before))) => *before,
        (Some(_), None) => p.scanned,
        (None, _) => p.before[kind as usize] > 0,
    };
    let new = to.is_some() && known.is_none() && p.addrs.len() < ADDRS;
    if new {
        p.addrs.extend(to.map(|to| (to, false)));
    }
    drop(all);
    if !old && matches!(kind, Kind::Outbound | Kind::Dns) {
        crate::boot::trial_denial(name, crate::boot::TrialDenial::Outbound);
    }
    new || n < FIRST || n.is_power_of_two()
}

/// Начинается проба выпуска: отказы до неё — не её нарушения.
pub fn trial_begins() {
    for p in SEEN.lock().iter_mut() {
        p.before = p.counts;
        p.scanned = p.addrs.len() >= SCAN;
        for (_, before) in &mut p.addrs {
            *before = true;
        }
    }
}

/// Строки консоли (`ps`): у кого были отказы.
pub fn report(out: &mut String) {
    use core::fmt::Write;
    for p in SEEN.lock().iter() {
        let name = if p.name.is_empty() { "-" } else { &p.name };
        let _ = write!(out, "refused {name}:");
        for (what, n) in NAMES.iter().zip(p.counts).filter(|(_, n)| *n > 0) {
            let _ = write!(out, " {what} {n}");
        }
        for (i, (what, n)) in p.limits.iter().enumerate() {
            let _ = write!(out, "{} {what} {n}", if i == 0 { " limits:" } else { "," });
        }
        let _ = writeln!(out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::{IpAddr, Ipv4Addr};
    use std::sync::MutexGuard;

    fn setup() -> MutexGuard<'static, ()> {
        let guard = crate::testing::setup();
        SEEN.lock().clear();
        crate::boot::reset();
        guard
    }

    fn addr(last: u8) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, last)), 443)
    }

    fn trial_log() -> Vec<(String, crate::boot::TrialDenial)> {
        crate::boot::denials()
    }

    #[test]
    fn first_eight_and_powers_of_two_are_logged() {
        let _guard = setup();
        for n in 0..64u64 {
            let logged = count("app", Kind::Write, None);
            assert_eq!(logged, n < FIRST || n.is_power_of_two(), "n={n}");
        }
    }

    #[test]
    fn programs_and_kinds_count_separately() {
        let _guard = setup();
        assert!(count("a", Kind::Write, None));
        assert!(count("a", Kind::Write, None));
        assert!(count("a", Kind::Port, None));
        assert!(count("b", Kind::Write, None));
        let mut out = String::new();
        report(&mut out);
        assert_eq!(out, "refused a: port 1 write 2\nrefused b: write 1\n");
    }

    #[test]
    fn new_addresses_logged_once_up_to_cap() {
        let _guard = setup();
        let first = addr(1);
        for _ in 0..9 {
            assert!(count("app", Kind::Outbound, Some(first)));
        }
        let other = addr(2);
        assert!(count("app", Kind::Outbound, Some(other)));
        assert!(!count("app", Kind::Outbound, Some(other)));
        assert!(!count("app", Kind::Outbound, Some(other)));
        // Все 64 места адресов заняты: 65-й новый адрес уже не пишется.
        for i in 3..=65u8 {
            count("app", Kind::Outbound, Some(addr(i)));
        }
        let after = count("app", Kind::Outbound, Some(addr(200)));
        assert!(!after);
    }

    #[test]
    fn trial_begins_marks_previous_refusals_as_old() {
        let _guard = setup();
        let a = addr(10);
        assert!(count("web", Kind::Outbound, Some(a)));
        assert!(count("web", Kind::Dns, None));
        assert_eq!(trial_log().len(), 2);
        trial_begins();
        // Та же беда после начала пробы — не нарушение пробы.
        assert!(count("web", Kind::Outbound, Some(a)));
        assert!(count("web", Kind::Dns, None));
        assert_eq!(trial_log().len(), 2);
        // Новый адрес всё ещё новый отказ.
        assert!(count("web", Kind::Outbound, Some(addr(11))));
        assert_eq!(trial_log().len(), 3);
        // Не-Outbound/Dns в пробный счёт не попадает.
        assert!(count("web", Kind::Port, Some(addr(12))));
        assert_eq!(trial_log().len(), 3);
    }

    /// Программа перебирала адреса и до пробы: новые её не держат.
    #[test]
    fn a_program_that_scanned_before_the_trial_does_not_hold_it() {
        let _guard = setup();
        for i in 0..SCAN as u8 {
            count("web", Kind::Outbound, Some(addr(i)));
        }
        count("near", Kind::Outbound, Some(addr(0)));
        trial_begins();
        let before = trial_log().len();
        for i in 100..200 {
            count("web", Kind::Outbound, Some(addr(i)));
        }
        assert_eq!(trial_log().len(), before);
        count("near", Kind::Outbound, Some(addr(100)));
        assert_eq!(trial_log().len(), before + 1);
    }

    #[test]
    fn failed_call_without_prior_refusal_counts_for_trial() {
        let _guard = setup();
        assert!(count("new", Kind::Outbound, Some(addr(20))));
        assert_eq!(
            trial_log(),
            vec![("new".to_owned(), crate::boot::TrialDenial::Outbound)]
        );
        assert!(count("other", Kind::Dns, None));
        assert_eq!(trial_log().len(), 2);
        trial_begins();
        assert!(count("other", Kind::Dns, None));
        assert_eq!(trial_log().len(), 2);
    }

    #[test]
    fn limits_count_separately_and_are_reported() {
        let _guard = setup();
        for n in 0..64u64 {
            assert_eq!(limit("app", "data_files"), n < FIRST || n.is_power_of_two());
        }
        // Шум одного предела не скрывает первый отказ другого.
        assert!(limit("app", "fds"));
        count("app", Kind::Port, None);
        let mut out = String::new();
        report(&mut out);
        assert_eq!(out, "refused app: port 1 limits: data_files 64, fds 1\n");
    }

    #[test]
    fn report_skips_empty_kinds_and_handles_empty_name() {
        let _guard = setup();
        assert!(count("", Kind::Call, None));
        let mut out = String::new();
        report(&mut out);
        assert_eq!(out, "refused -: call 1\n");
    }
}
