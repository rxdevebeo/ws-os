//! Кто мог вызвать запрещённое действие программы.
//!
//! Действие — вызов вне профиля, соединение не туда — видно у процесса, а
//! процесс ведёт много запросов сразу. Подозреваемые — все, чьи запросы он
//! обрабатывал в этот миг. Один адрес — виноват он. Несколько — виноват тот,
//! кто остаётся общим для [`REPEATS`] действий подряд, причём каждый раз с
//! новым запросом: честный сосед по времени так не совпадёт, а
//! атакующий повторяет попытку. Остались двое — решения нет.
//!
//! Действие одного вида по вине [`HABIT`] разных адресов — привычка самой
//! программы (забытая строка `outbound`, кэш рядом с кодом) или её захват, а
//! не атака посетителей: они за неё не отвечают. Захваченная программа так
//! отрежет не больше `HABIT - 1` адресов на вид действия.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Действий, после которых общий подозреваемый считается виновным.
pub const REPEATS: u32 = 3;
/// Разных виновных в действии одного вида, с которых виновата программа.
pub const HABIT: usize = 3;
/// Действия дальше друг от друга не связаны, мкс.
pub const WINDOW_US: u64 = 3600 * 1_000_000;
/// Программ, о которых помнится, — с запасом против манифеста.
const PROGRAMS: usize = 64;
/// Разных действий программы, чьи виновные помнятся.
const KINDS: usize = 32;

/// Запрос в работе: его номер и адрес клиента.
pub type Suspect = (u64, IpAddr);

/// Кто виноват.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Фоновая работа, повтор тем же запросом или подозреваемых несколько.
    Unknown,
    Client(IpAddr),
    /// Действие вызывают разные клиенты: программа делает его всегда.
    Program,
}

struct Case {
    program: String,
    at: u64,
    /// Действий с новыми запросами подряд.
    hits: u32,
    /// Кто был под подозрением в каждом из них.
    common: Vec<IpAddr>,
    /// Запросы прошлого действия.
    last: Vec<u64>,
    /// Виновные по действиям.
    accused: Vec<(String, Vec<IpAddr>)>,
}

impl Case {
    fn accuse(&mut self, what: &str, ip: IpAddr) -> Verdict {
        let i = self.accused.iter().position(|a| a.0 == what);
        let i = i.unwrap_or_else(|| {
            if self.accused.len() >= KINDS {
                self.accused.remove(0);
            }
            self.accused.push((what.into(), Vec::new()));
            self.accused.len() - 1
        });
        let who = &mut self.accused[i].1;
        if !who.contains(&ip) && who.len() < HABIT {
            who.push(ip);
        }
        if who.len() >= HABIT {
            Verdict::Program
        } else {
            Verdict::Client(ip)
        }
    }
}

/// Подозрения по программам.
#[derive(Default)]
pub struct Cases(Vec<Case>);

impl Cases {
    pub const fn new() -> Self {
        Cases(Vec::new())
    }

    /// Запрещённое действие `what` программы, пока в работе были `suspects`.
    /// Повтор тем же запросом ничего не добавляет.
    pub fn event(&mut self, program: &str, what: &str, suspects: &[Suspect], now: u64) -> Verdict {
        self.0.retain(|c| now.saturating_sub(c.at) < WINDOW_US);
        let i = self.0.iter().position(|c| c.program == program);
        let known = i.map_or(&[][..], |i| &self.0[i].last);
        let mut fresh: Vec<IpAddr> = suspects
            .iter()
            .filter(|(seq, _)| !known.contains(seq))
            .map(|&(_, ip)| ip)
            .collect();
        fresh.sort_unstable();
        fresh.dedup();
        if fresh.is_empty() {
            return Verdict::Unknown;
        }
        let i = i.unwrap_or_else(|| {
            if self.0.len() >= PROGRAMS {
                self.0.remove(0);
            }
            self.0.push(Case {
                program: program.into(),
                at: now,
                hits: 0,
                common: Vec::new(),
                last: Vec::new(),
                accused: Vec::new(),
            });
            self.0.len() - 1
        });
        let case = &mut self.0[i];
        case.at = now;
        case.last = suspects.iter().map(|s| s.0).collect();
        let first = suspects[0].1;
        if suspects.iter().all(|&(_, ip)| ip == first) {
            (case.hits, case.common) = (0, Vec::new());
            return case.accuse(what, first);
        }
        case.common.retain(|ip| fresh.contains(ip));
        if case.common.is_empty() {
            (case.hits, case.common) = (0, fresh);
        }
        case.hits += 1;
        match case.common[..] {
            [ip] if case.hits >= REPEATS => {
                (case.hits, case.common) = (0, Vec::new());
                case.accuse(what, ip)
            }
            _ => Verdict::Unknown,
        }
    }
}
