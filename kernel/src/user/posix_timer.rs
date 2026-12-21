//! Таймеры POSIX в одной форме: `timer_create(CLOCK_BOOTTIME или
//! CLOCK_MONOTONIC, SIGEV_THREAD_ID)` — сигнал выбранному потоку процесса,
//! один раз. Так PHP с потоками (FrankenPHP) ограничивает время запроса;
//! без них он не стартует. Прочие формы — `EINVAL`.
//!
//! Взведённый таймер — запись в таймерах ядра (`crate::timer`), чей `Waker`
//! посылает сигнал: отдельной задачи нет, а поток, ждущий в вызове или
//! работающий на другом ядре, будит сам сигнал. Время — по часам: ожидание
//! сети и диска засчитывается, в отличие от `setitimer(ITIMER_PROF)`.

use super::signal::{self, ThreadSig};
use super::syscall::{read_timespec, write_timespec};
use super::{MAX_THREADS, Process, Thread, budget};
use crate::time;
use crate::timer::{Sleep, sleep_until};
use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::task::Wake;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Waker};

const CLOCK_MONOTONIC: u64 = 1;
const CLOCK_BOOTTIME: u64 = 7;
const SIGEV_THREAD_ID: i32 = 4;
const TIMER_ABSTIME: u64 = 1;

const EAGAIN: i64 = 11;
const EFAULT: i64 = 14;
const EINVAL: i64 = 22;

/// Таймеров у процесса: PHP заводит по одному на поток.
const MAX_TIMERS: usize = MAX_THREADS as usize;
/// Сколько кучи ядра занимает таймер с записью в колесе (с запасом).
const TIMER_HEAP: u64 = 512;

/// Кому и какой сигнал послать.
struct Target {
    proc: Weak<Process>,
    thread: Weak<ThreadSig>,
    sig: u32,
    id: u32,
    value: u64,
}

impl Wake for Target {
    /// Срок наступил (`timer::fire_expired`, вне его лока).
    fn wake(self: Arc<Self>) {
        if let (Some(proc), Some(thread)) = (self.proc.upgrade(), self.thread.upgrade()) {
            signal::post_timer(&proc, &thread, self.sig, self.id, self.value);
        }
    }
}

struct Timer {
    target: Arc<Target>,
    /// Срок и запись в таймерах ядра; удаление записи снимает таймер.
    armed: Option<(u64, Sleep)>,
    _heap: budget::Charge,
}

/// Таймеры процесса по номерам.
#[derive(Default)]
pub struct Timers(BTreeMap<u32, Timer>);

/// `timer_create(clock, sigevent, timerid)`.
pub fn create(t: &mut Thread, clock: u64, event: u64, out: u64) -> i64 {
    // struct sigevent: sigev_value, sigev_signo, sigev_notify, поток.
    // NULL (SIGALRM процессу) — та же неподдержанная форма.
    let mut b = [0u8; 20];
    if event == 0 {
        return -EINVAL;
    }
    if t.proc.space.lock().read(event, &mut b).is_err() {
        return -EFAULT;
    }
    let word = |at: usize| i32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    let value = u64::from_le_bytes(b[..8].try_into().unwrap());
    let (sig, notify, tid) = (word(8), word(12), word(16));
    if !matches!(clock, CLOCK_MONOTONIC | CLOCK_BOOTTIME)
        || notify != SIGEV_THREAD_ID
        || !u64::try_from(sig).is_ok_and(signal::valid)
    {
        return -EINVAL;
    }
    let thread = t
        .proc
        .threads
        .lock()
        .iter()
        .find(|th| i64::from(th.tid) == i64::from(tid))
        .map(Arc::downgrade);
    let Some(thread) = thread else {
        return -EINVAL;
    };
    let id = {
        let timers = t.proc.timers.lock();
        if timers.0.len() >= MAX_TIMERS {
            return -EAGAIN;
        }
        // Меньший свободный номер.
        (0..)
            .zip(timers.0.keys())
            .find(|(i, k)| i != *k)
            .map_or(timers.0.len() as u32, |(i, _)| i)
    };
    let Some(heap) = t.proc.heap.charge(TIMER_HEAP) else {
        return -EAGAIN;
    };
    if t.proc.space.lock().write(out, &id.to_le_bytes()).is_err() {
        return -EFAULT;
    }
    let target = Arc::new(Target {
        proc: Arc::downgrade(&t.proc),
        thread,
        sig: sig as u32,
        id,
        value,
    });
    // Вызовы выполняет только CPU 0, не уступая: номер всё ещё свободен.
    t.proc.timers.lock().0.insert(
        id,
        Timer {
            target,
            armed: None,
            _heap: heap,
        },
    );
    0
}

/// `timer_settime(timerid, flags, new, old)`; `struct itimerspec` — период
/// (только 0), затем срок; срок 0 снимает таймер.
pub fn settime(t: &mut Thread, id: u64, flags: u64, new: u64, old: u64) -> i64 {
    if new == 0 {
        return -EINVAL;
    }
    let (interval, value) = match (
        read_timespec(t, new),
        read_timespec(t, new.wrapping_add(16)),
    ) {
        (Ok(i), Ok(v)) => (i, v),
        (Err(e), _) | (_, Err(e)) => return e,
    };
    if interval != 0 {
        return -EINVAL;
    }
    let now = time::uptime_us();
    let (prev, fire) = {
        let mut timers = t.proc.timers.lock();
        let Some(timer) = u32::try_from(id).ok().and_then(|id| timers.0.get_mut(&id)) else {
            return -EINVAL;
        };
        let prev = timer.armed.take();
        let due = match value {
            0 => None,
            v if flags & TIMER_ABSTIME != 0 => Some(v),
            v => Some(now.saturating_add(v)),
        };
        let mut fire = None;
        if let Some(due) = due {
            let waker = Waker::from(timer.target.clone());
            let mut sleep = sleep_until(due);
            // Опрос ставит запись в таймеры ядра; срок уже прошёл — сигнал сразу.
            if Pin::new(&mut sleep)
                .poll(&mut Context::from_waker(&waker))
                .is_ready()
            {
                fire = Some(waker);
            } else {
                timer.armed = Some((due, sleep));
            }
        }
        (prev, fire)
    };
    let left = prev.map_or(0, |(due, _)| due.saturating_sub(now));
    if let Some(waker) = fire {
        waker.wake();
    }
    if old != 0 {
        let (a, b) = (
            write_timespec(t, old, 0),
            write_timespec(t, old.wrapping_add(16), left),
        );
        if a != 0 || b != 0 {
            return -EFAULT;
        }
    }
    0
}

/// `timer_delete(timerid)`.
pub fn delete(t: &mut Thread, id: u64) -> i64 {
    let timer = u32::try_from(id)
        .ok()
        .and_then(|id| t.proc.timers.lock().0.remove(&id));
    if timer.is_some() { 0 } else { -EINVAL }
}
