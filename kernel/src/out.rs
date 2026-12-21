//! Связь владельца со шлюзом исходящего HTTP (`/bin/wsos-out`, программа с
//! `notify = true`; docs/technical/EGRESS.md): команда консоли `out` и предупреждения
//! шлюза.
//!
//! - Чтение `/run/wsos/out` — решения владельца, на которые шлюз ещё не
//!   ответил, по строке: `НОМЕР approve|deny КАНАЛ ЧТО`.
//! - Запись: `done НОМЕР ok|error ТЕКСТ` — ответ на решение; `status` и со
//!   следующей строки текст — что показать команде `out`; `warning ТЕКСТ` —
//!   предупреждение в лог машины.
//!
//! Шлюзу ядро не доверяет: тексты ограничены и без управляющих знаков,
//! предупреждений — не больше [`WARNINGS`] в час, иначе они вытеснили бы
//! историю остальных.

use crate::sync::IrqMutex;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

pub const PATH: &str = "/run/wsos/out";

const MAX_STATUS: usize = 16 * 1024;
const MAX_LINE: usize = 400;
/// Решений без ответа сразу.
const MAX_PENDING: usize = 8;
const WARNINGS: u32 = 30;
const HOUR_US: u64 = 3600 * 1_000_000;

static STATE: IrqMutex<State> = IrqMutex::new("out", State::new());

struct State {
    last: u64,
    pending: Vec<(u64, String)>,
    /// Ответы, которых ждёт консоль.
    done: Vec<(u64, Result<String, String>)>,
    status: Option<String>,
    /// Начало часа, показано и скрыто предупреждений.
    hour: u64,
    warned: u32,
    hidden: u32,
}

/// Что сделать с записью шлюза.
#[derive(Debug, PartialEq, Eq)]
enum Written {
    Taken,
    /// Предупреждение в лог и сколько скрыто до него.
    Warning(String, u32),
}

impl State {
    const fn new() -> State {
        State {
            last: 0,
            pending: Vec::new(),
            done: Vec::new(),
            status: None,
            hour: 0,
            warned: 0,
            hidden: 0,
        }
    }

    fn ask(&mut self, line: &str) -> Option<u64> {
        if self.pending.len() >= MAX_PENDING {
            return None;
        }
        self.last += 1;
        self.pending.push((self.last, line.into()));
        Some(self.last)
    }

    fn read(&self) -> String {
        let mut out = String::new();
        for (n, line) in &self.pending {
            let _ = writeln!(out, "{n} {line}");
        }
        out
    }

    fn write(&mut self, text: &str, now_us: u64) -> Result<Written, ()> {
        if let Some(text) = text.strip_prefix("warning ") {
            if self.warned == 0 || now_us.saturating_sub(self.hour) >= HOUR_US {
                (self.hour, self.warned) = (now_us, 0);
            }
            if self.warned >= WARNINGS {
                self.hidden = self.hidden.saturating_add(1);
                return Ok(Written::Taken);
            }
            self.warned += 1;
            let hidden = core::mem::take(&mut self.hidden);
            return Ok(Written::Warning(clean(text, MAX_LINE, false), hidden));
        }
        if let Some(text) = text.strip_prefix("status\n") {
            self.status = Some(clean(text, MAX_STATUS, true));
            return Ok(Written::Taken);
        }
        let mut words = text.strip_prefix("done ").ok_or(())?.splitn(3, ' ');
        let n: u64 = words.next().and_then(|n| n.parse().ok()).ok_or(())?;
        let ok = match words.next() {
            Some("ok") => true,
            Some("error") => false,
            _ => return Err(()),
        };
        let text = clean(words.next().unwrap_or(""), MAX_LINE, false);
        let at = self.pending.iter().position(|p| p.0 == n).ok_or(())?;
        self.pending.remove(at);
        self.done.push((n, if ok { Ok(text) } else { Err(text) }));
        Ok(Written::Taken)
    }

    fn answer(&mut self, n: u64) -> Option<Result<String, String>> {
        let at = self.done.iter().position(|d| d.0 == n)?;
        Some(self.done.remove(at).1)
    }

    fn forget(&mut self, n: u64) {
        self.pending.retain(|p| p.0 != n);
        self.done.retain(|d| d.0 != n);
    }
}

/// Текст шлюза для консоли и лога: слова в нём бывают от приложения.
fn clean(text: &str, max: usize, lines: bool) -> String {
    let mut out = String::new();
    for c in text.trim_end().chars() {
        if out.len() >= max {
            break;
        }
        let hidden = c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}');
        out.push(if hidden && !(lines && c == '\n') {
            ' '
        } else {
            c
        });
    }
    out
}

pub fn read() -> String {
    STATE.lock().read()
}

/// Запись шлюза; `false` — не разобрать.
pub fn write(text: &str) -> bool {
    let Ok(written) = STATE.lock().write(text, crate::time::uptime_us()) else {
        return false;
    };
    if let Written::Warning(text, hidden) = written {
        if hidden > 0 {
            log!(
                "out",
                "WARNING: {hidden} warnings of the gateway were not shown"
            );
        }
        log_quoting!("out", "WARNING: {text}");
    }
    true
}

/// Состояние, которое прислал шлюз.
pub fn status() -> Option<String> {
    STATE.lock().status.clone()
}

/// Номер решения; `None` — слишком много ждут.
pub fn ask(line: &str) -> Option<u64> {
    STATE.lock().ask(line)
}

pub fn answer(n: u64) -> Option<Result<String, String>> {
    STATE.lock().answer(n)
}

/// Ответа больше не ждут.
pub fn forget(n: u64) {
    STATE.lock().forget(n);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_decision_waits_for_its_answer() {
        let mut s = State::new();
        let a = s.ask("approve hooks t1").unwrap();
        let b = s.ask("deny hooks a.test").unwrap();
        assert_eq!(s.read(), "1 approve hooks t1\n2 deny hooks a.test\n");
        assert!(s.write("done 7 ok x", 0).is_err(), "not asked");
        for bad in ["done", "done x ok", "done 1 yes", "status x", ""] {
            assert!(s.write(bad, 0).is_err(), "{bad}");
        }
        s.write("done 2 error no such\naddress", 0).unwrap();
        assert!(s.write("done 2 ok again", 0).is_err());
        assert_eq!(s.answer(b), Some(Err("no such address".into())));
        assert_eq!((s.answer(b), s.answer(a)), (None, None));
        s.forget(a);
        assert_eq!(s.read(), "");
        for _ in 0..MAX_PENDING {
            s.ask("x").unwrap();
        }
        assert!(s.ask("x").is_none());
    }

    #[test]
    fn texts_are_bounded_and_clean() {
        let mut s = State::new();
        s.write("status\nmail: 1\x1b[31m\n  t1\n", 0).unwrap();
        assert_eq!(s.status.as_deref(), Some("mail: 1 [31m\n  t1"));
        s.write(&alloc::format!("status\n{}", "x".repeat(MAX_STATUS * 2)), 0)
            .unwrap();
        assert_eq!(s.status.as_ref().unwrap().len(), MAX_STATUS);
        let Written::Warning(text, 0) = s.write("warning a\nkernel: b\u{202e}", 0).unwrap() else {
            panic!()
        };
        assert_eq!(text, "a kernel: b ");
    }

    #[test]
    fn warnings_are_limited_per_hour() {
        let mut s = State::new();
        for i in 0..WARNINGS + 5 {
            let w = s.write("warning x", 1000 + u64::from(i)).unwrap();
            assert_eq!(w == Written::Taken, i >= WARNINGS, "{i}");
        }
        let later = s.write("warning y", 1000 + HOUR_US).unwrap();
        assert_eq!(later, Written::Warning("y".into(), 5));
    }
}
