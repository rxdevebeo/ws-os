//! `setitimer(ITIMER_PROF)` — предел времени процессора на запрос у PHP
//! (`max_execution_time`): когда потоки процесса вместе потратят столько
//! времени, процессу приходит `SIGPROF`. Время — то же, что у
//! `CLOCK_PROCESS_CPUTIME_ID`: ожидание сети и диска не считается.
//!
//! Срок проверяет сам поток на входе в программу и на тике (`run_thread`,
//! `fast::needs_cpu0`), отдельной задачи нет. `ITIMER_REAL` и
//! `ITIMER_VIRTUAL` можно только выключить: взвести — `EINVAL`.

use super::{Process, Thread, signal};
use crate::sync::IrqMutex;
use core::sync::atomic::{AtomicU64, Ordering};

const ITIMER_REAL: i32 = 0;
const ITIMER_VIRTUAL: i32 = 1;
const ITIMER_PROF: i32 = 2;
const SIGPROF: u32 = 27;
const EFAULT: i64 = 14;
const EINVAL: i64 = 22;

pub struct ProfTimer {
    /// Время процессора процесса, при котором пора слать сигнал, мкс;
    /// `u64::MAX` — выключен. Читается без лока на каждом заходе.
    due: AtomicU64,
    interval: IrqMutex<u64>,
}

impl ProfTimer {
    pub const fn new() -> Self {
        Self {
            due: AtomicU64::new(u64::MAX),
            interval: IrqMutex::new("itimer", 0),
        }
    }

    pub fn expired(&self, cpu_us: u64) -> bool {
        cpu_us >= self.due.load(Ordering::Relaxed)
    }

    /// Взводит на `value` мкс от `now` (0 — выключает) и отдаёт прежние
    /// остаток и период.
    fn set(&self, now: u64, value: u64, interval: u64) -> (u64, u64) {
        let mut period = self.interval.lock();
        let due = match value {
            0 => u64::MAX,
            v => now.saturating_add(v).min(u64::MAX - 1),
        };
        let old = self.due.swap(due, Ordering::Relaxed);
        let left = match old {
            u64::MAX => 0,
            // Срок прошёл, сигнал ещё не послан: взведённый таймер не 0.
            d => d.saturating_sub(now).max(1),
        };
        (left, core::mem::replace(&mut *period, interval))
    }
}

/// Срок прошёл — `SIGPROF` процессу; периодический таймер взводится снова.
pub fn fire(proc: &Process) {
    let now = proc.cpu_us.load(Ordering::Relaxed);
    {
        let period = proc.prof.interval.lock();
        // Другой поток успел раньше.
        if !proc.prof.expired(now) {
            return;
        }
        let next = match *period {
            0 => u64::MAX,
            p => now.saturating_add(p).min(u64::MAX - 1),
        };
        proc.prof.due.store(next, Ordering::Relaxed);
    }
    signal::post_kernel(proc, SIGPROF);
}

/// struct timeval: секунды и микросекунды.
fn timeval(b: &[u8]) -> Option<u64> {
    let sec = i64::from_le_bytes(b[..8].try_into().ok()?);
    let usec = i64::from_le_bytes(b[8..16].try_into().ok()?);
    if sec < 0 || !(0..1_000_000).contains(&usec) {
        return None;
    }
    Some(
        (sec as u64)
            .saturating_mul(1_000_000)
            .saturating_add(usec as u64),
    )
}

/// `setitimer(which, new, old)`; `struct itimerval` — период, затем срок.
pub fn setitimer(t: &mut Thread, which: i32, new: u64, old: u64) -> i64 {
    let mut b = [0u8; 32];
    if new != 0 && t.proc.space.lock().read(new, &mut b).is_err() {
        return -EFAULT;
    }
    let (Some(interval), Some(value)) = (timeval(&b[..16]), timeval(&b[16..])) else {
        return -EINVAL;
    };
    let (left, period) = match which {
        ITIMER_PROF => {
            let now = t.proc.cpu_us.load(Ordering::Relaxed);
            t.proc.prof.set(now, value, interval)
        }
        ITIMER_REAL | ITIMER_VIRTUAL if value == 0 => (0, 0),
        _ => return -EINVAL,
    };
    if old != 0 {
        for (at, us) in [(0, period), (16, left)] {
            b[at..at + 8].copy_from_slice(&(us / 1_000_000).to_le_bytes());
            b[at + 8..at + 16].copy_from_slice(&(us % 1_000_000).to_le_bytes());
        }
        if t.proc.space.lock().write(old, &b).is_err() {
            return -EFAULT;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::IrqMutex;
    use crate::user::{Process, Space, Thread, signal};
    use std::sync::MutexGuard;

    fn setup() -> MutexGuard<'static, ()> {
        let guard = crate::testing::setup();
        signal::reset();
        guard
    }

    fn tv(sec: i64, usec: i64) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&sec.to_le_bytes());
        b[8..].copy_from_slice(&usec.to_le_bytes());
        b
    }

    fn itimerval(interval: (i64, i64), value: (i64, i64)) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[..16].copy_from_slice(&tv(interval.0, interval.1));
        b[16..].copy_from_slice(&tv(value.0, value.1));
        b
    }

    fn thread() -> Thread {
        Thread {
            proc: Process {
                pid: 42,
                cpu_us: AtomicU64::new(0),
                prof: ProfTimer::new(),
                space: IrqMutex::new("test space", Space::new(256)),
            },
        }
    }

    #[test]
    fn timeval_checks_ranges_and_length() {
        assert_eq!(timeval(&tv(1, 500_000)), Some(1_500_000));
        assert_eq!(timeval(&tv(0, 0)), Some(0));
        assert_eq!(timeval(&tv(i64::MAX, 999_999)), Some(u64::MAX));
        assert_eq!(timeval(&tv(-1, 0)), None);
        assert_eq!(timeval(&tv(0, -1)), None);
        assert_eq!(timeval(&tv(0, 1_000_000)), None);
    }

    #[test]
    fn prof_timer_set_returns_left_and_period() {
        let t = ProfTimer::new();
        assert!(!t.expired(0));
        assert_eq!(t.set(1_000_000, 500_000, 100_000), (0, 0));
        assert!(!t.expired(1_499_999));
        assert!(t.expired(1_500_000));
        // Перевзвод: остаток до прежнего срока и прежний период.
        assert_eq!(t.set(1_200_000, 2_000_000, 50_000), (300_000, 100_000));
        assert!(!t.expired(3_199_999));
        assert!(t.expired(3_200_000));
        // Выключение отдаёт ненулевой остаток и период.
        assert_eq!(t.set(3_200_000, 0, 0), (1, 50_000));
        assert!(!t.expired(u64::MAX - 1));
        // Уже прошедший срок: взведённый таймер не 0.
        t.set(5_000_000, 100, 0);
        assert_eq!(t.set(5_000_200, 100, 0), (1, 0));
        // Переполнение now + value не превращается в выключение.
        t.set(u64::MAX - 10, 100, 0);
        assert!(!t.expired(u64::MAX - 2));
        assert!(t.expired(u64::MAX - 1));
    }

    #[test]
    fn fire_posts_sigprof_and_rearms() {
        let _guard = setup();
        let proc = {
            let p = thread().proc;
            p.prof.set(1_000, 500, 200);
            p
        };
        proc.cpu_us.store(1_499, Ordering::Relaxed);
        fire(&proc);
        assert!(signal::posted().is_empty());
        assert!(!proc.prof.expired(1_499));
        proc.cpu_us.store(1_500, Ordering::Relaxed);
        fire(&proc);
        assert_eq!(signal::posted(), vec![(42, SIGPROF)]);
        assert!(!proc.prof.expired(1_500));
        assert!(proc.prof.expired(1_700));
        proc.cpu_us.store(1_600, Ordering::Relaxed);
        fire(&proc);
        assert_eq!(signal::posted().len(), 1);
        proc.cpu_us.store(1_700, Ordering::Relaxed);
        fire(&proc);
        assert_eq!(signal::posted().len(), 2);
        assert!(proc.prof.expired(1_900));
        // Одноразовый таймер после сигнала выключается.
        proc.prof.set(2_000, 100, 0);
        proc.cpu_us.store(2_100, Ordering::Relaxed);
        fire(&proc);
        assert_eq!(signal::posted().len(), 3);
        assert!(!proc.prof.expired(u64::MAX - 1));
        proc.cpu_us.store(u64::MAX - 1, Ordering::Relaxed);
        fire(&proc);
        assert_eq!(signal::posted().len(), 3);
    }

    #[test]
    fn setitimer_reads_writes_and_rejects() {
        let _guard = setup();
        let mut t = thread();
        t.proc
            .space
            .lock()
            .write(0x20, &itimerval((1, 0), (0, 500_000)))
            .unwrap();
        t.proc.cpu_us.store(1_000_000, Ordering::Relaxed);
        assert_eq!(setitimer(&mut t, ITIMER_PROF, 0x20, 0x80), 0);
        assert!(!t.proc.prof.expired(1_499_999));
        assert!(t.proc.prof.expired(1_500_000));
        let mut old = [0u8; 32];
        t.proc.space.lock().read(0x80, &mut old).unwrap();
        assert_eq!(old, [0u8; 32]);

        // Снятие: в old — период и остаток.
        t.proc
            .space
            .lock()
            .write(0x40, &itimerval((0, 0), (0, 0)))
            .unwrap();
        t.proc.cpu_us.store(1_200_000, Ordering::Relaxed);
        assert_eq!(setitimer(&mut t, ITIMER_PROF, 0x40, 0xA0), 0);
        let mut old = [0u8; 32];
        t.proc.space.lock().read(0xA0, &mut old).unwrap();
        let mut expected = [0u8; 32];
        expected[..16].copy_from_slice(&tv(1, 0));
        expected[16..].copy_from_slice(&tv(0, 300_000));
        assert_eq!(old, expected);
        assert!(!t.proc.prof.expired(u64::MAX - 1));

        // Нулевой new выключает Prof и отдаёт прежние значения в old.
        t.proc
            .space
            .lock()
            .write(0x20, &itimerval((2, 0), (0, 500_000)))
            .unwrap();
        t.proc.cpu_us.store(1_000_000, Ordering::Relaxed);
        assert_eq!(setitimer(&mut t, ITIMER_PROF, 0x20, 0), 0);
        assert_eq!(setitimer(&mut t, ITIMER_PROF, 0, 0xC0), 0);
        let mut old = [0u8; 32];
        t.proc.space.lock().read(0xC0, &mut old).unwrap();
        let mut expected = [0u8; 32];
        expected[..16].copy_from_slice(&tv(2, 0));
        expected[16..].copy_from_slice(&tv(0, 500_000));
        assert_eq!(old, expected);
        assert!(!t.proc.prof.expired(u64::MAX - 1));

        // Границы и ошибки.
        t.proc
            .space
            .lock()
            .write(0x40, &itimerval((0, 0), (1, -1)))
            .unwrap();
        assert_eq!(setitimer(&mut t, ITIMER_PROF, 0x40, 0), -EINVAL);
        t.proc
            .space
            .lock()
            .write(0x40, &itimerval((0, 0), (1, 0)))
            .unwrap();
        assert_eq!(setitimer(&mut t, ITIMER_REAL, 0x40, 0), -EINVAL);
        assert_eq!(setitimer(&mut t, ITIMER_VIRTUAL, 0x40, 0), -EINVAL);
        assert_eq!(setitimer(&mut t, 3, 0, 0), -EINVAL);
        assert_eq!(setitimer(&mut t, ITIMER_PROF, 0xF0, 0), -EFAULT);
        assert_eq!(setitimer(&mut t, ITIMER_PROF, 0x100, 0), -EFAULT);
        assert_eq!(setitimer(&mut t, ITIMER_PROF, 0, 0xF0), -EFAULT);

        // ITIMER_REAL/VIRTUAL с нулевым сроком только выключаются.
        t.proc
            .space
            .lock()
            .write(0x40, &itimerval((5, 0), (0, 0)))
            .unwrap();
        t.proc.space.lock().write(0xC0, &[0xAA; 32]).unwrap();
        assert_eq!(setitimer(&mut t, ITIMER_REAL, 0x40, 0xC0), 0);
        let mut old = [0u8; 32];
        t.proc.space.lock().read(0xC0, &mut old).unwrap();
        assert_eq!(old, [0u8; 32]);
        t.proc.space.lock().write(0xC0, &[0xAA; 32]).unwrap();
        assert_eq!(setitimer(&mut t, ITIMER_VIRTUAL, 0x40, 0xC0), 0);
        t.proc.space.lock().read(0xC0, &mut old).unwrap();
        assert_eq!(old, [0u8; 32]);
    }
}
