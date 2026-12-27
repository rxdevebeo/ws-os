//! `timerfd`: таймер, готовность которого видят `epoll`, `poll` и `read`. На
//! нём держатся часы рантайма Haskell (GHC), и его ждёт Boost.Asio.
//!
//! Срок стоит в таймерах ядра (`timer.rs`): waker — сам таймер ([`Core`]). Кто
//! спрашивает готовность раньше, чем исполнитель дошёл до таймеров, считает
//! срок сам ([`Core::look`]): после `nanosleep` дольше срока таймер готов
//! всегда. Числа — `ticks.rs`.

use super::poll::Waiters;
use super::ticks::Ticks;
use super::{Thread, files};
use crate::sync::IrqMutex;
use crate::{clock, time, timer};
use alloc::sync::Arc;
use alloc::task::Wake;
use core::task::Waker;

const EPERM: i64 = 1;
const EBADF: i64 = 9;
const EFAULT: i64 = 14;
const EINVAL: i64 = 22;
const ECANCELED: i64 = 125;

const CLOCK_REALTIME: u64 = 0;
const CLOCK_MONOTONIC: u64 = 1;
const CLOCK_BOOTTIME: u64 = 7;
const CLOCK_REALTIME_ALARM: u64 = 8;
const CLOCK_BOOTTIME_ALARM: u64 = 9;

const TFD_NONBLOCK: u64 = 0o4000;
const TFD_CLOEXEC: u64 = 0o2000000;
const TFD_TIMER_ABSTIME: u64 = 1;
const TFD_TIMER_CANCEL_ON_SET: u64 = 2;

/// Настенные часы подводятся и плавно, и шагом: срок по ним сверяется не реже
/// (как `Deadline::Wall` у `clock_nanosleep`).
const RECHECK_US: u64 = 60_000_000;

const NS: u64 = 1_000_000_000;

struct State {
    ticks: Ticks,
    /// Срок — по настенным часам. Относительный всегда по монотонным.
    wall: bool,
    /// Сколько шагов часов было, когда таймер завели с
    /// `TFD_TIMER_CANCEL_ON_SET`: новый шаг его отменяет.
    steps: Option<u64>,
    /// Запись в таймерах ядра.
    id: Option<timer::Id>,
}

impl State {
    fn now(&self) -> u64 {
        now_ns(self.wall)
    }

    fn cancelled(&self) -> bool {
        self.steps.is_some_and(|n| n != clock::steps())
    }
}

fn now_ns(wall: bool) -> u64 {
    let us = if wall { clock::now_unix_us() } else { time::uptime_us() };
    us.saturating_mul(1000)
}

/// Таймер. Ссылку на него держит и запись в таймерах ядра.
struct Core {
    state: IrqMutex<State>,
    waiters: Waiters,
}

impl Core {
    /// Считает наступивший срок: новое поколение для EPOLLET — одно на
    /// срабатывание, кто бы его ни заметил.
    fn look(&self, s: &mut State) {
        if s.ticks.expire(s.now()) {
            self.waiters.bump();
        }
    }

    /// Ставит срок в таймеры ядра вместо прежнего.
    fn arm(self: &Arc<Self>, s: &mut State) {
        if let Some(id) = s.id.take() {
            timer::cancel(id);
        }
        if let Some(at) = s.ticks.due() {
            let left = at.saturating_sub(s.now()).div_ceil(1000);
            let left = if s.wall { left.min(RECHECK_US) } else { left };
            let at = time::uptime_us().saturating_add(left);
            s.id = Some(timer::wake_at(at, Waker::from(self.clone())));
        }
    }
}

impl Wake for Core {
    fn wake(self: Arc<Self>) {
        let mut s = self.state.lock();
        self.look(&mut s);
        let ready = s.ticks.ready() || s.cancelled();
        // Не готов: настенные часы ещё не дошли, или таймер завели заново, пока
        // срабатывала прежняя запись.
        self.arm(&mut s);
        drop(s);
        if ready {
            self.waiters.wake();
        }
    }
}

pub struct TimerFd {
    core: Arc<Core>,
    /// Часы, для которых таймер создан.
    wall: bool,
}

impl TimerFd {
    fn new(wall: bool) -> Self {
        let state = State {
            ticks: Ticks::new(),
            wall,
            steps: None,
            id: None,
        };
        Self {
            core: Arc::new(Core {
                state: IrqMutex::new("timerfd", state),
                waiters: Waiters::new(),
            }),
            wall,
        }
    }

    pub fn waiters(&self) -> &Waiters {
        &self.core.waiters
    }

    pub fn ready(&self) -> bool {
        let mut s = self.core.state.lock();
        self.core.look(&mut s);
        s.ticks.ready() || s.cancelled()
    }

    pub fn generation(&self) -> u64 {
        let mut s = self.core.state.lock();
        self.core.look(&mut s);
        // Шаг часов — тоже новое состояние.
        let steps = s.steps.map_or(0, |_| clock::steps());
        drop(s);
        self.core.waiters.generation().wrapping_add(steps)
    }

    /// Срабатывания с прошлого чтения; `None` — их не было.
    pub fn take(&self) -> Result<Option<u64>, i64> {
        let mut s = self.core.state.lock();
        if s.cancelled() {
            s.steps = Some(clock::steps());
            let now = s.now();
            s.ticks.take(now);
            self.core.arm(&mut s);
            return Err(-ECANCELED);
        }
        self.core.look(&mut s);
        let now = s.now();
        let n = s.ticks.take(now);
        if n.is_some() {
            self.core.arm(&mut s);
        }
        Ok(n)
    }

    /// Остаток и период, нс.
    fn left(&self) -> (u64, u64) {
        let mut s = self.core.state.lock();
        self.core.look(&mut s);
        self.rest(&mut s)
    }

    fn rest(&self, s: &mut State) -> (u64, u64) {
        let waited = s.ticks.due().is_none();
        let now = s.now();
        let left = s.ticks.left(now);
        // Сработавший периодический таймер пошёл дальше.
        if waited && s.ticks.due().is_some() {
            self.core.arm(s);
        }
        left
    }

    /// Заводит таймер; прежние остаток и период.
    fn set(&self, flags: u64, value: u64, interval: u64) -> (u64, u64) {
        let absolute = flags & TFD_TIMER_ABSTIME != 0;
        let mut s = self.core.state.lock();
        self.core.look(&mut s);
        let old = self.rest(&mut s);
        s.wall = self.wall && absolute;
        s.steps = (s.wall && flags & TFD_TIMER_CANCEL_ON_SET != 0).then(clock::steps);
        let next = match value {
            0 => None,
            v if absolute => Some(v),
            v => Some(s.now().saturating_add(v)),
        };
        s.ticks.set(next, interval);
        self.core.look(&mut s);
        let ready = s.ticks.ready();
        self.core.arm(&mut s);
        drop(s);
        if ready {
            self.core.waiters.wake();
        }
        old
    }
}

impl Drop for TimerFd {
    fn drop(&mut self) {
        let mut s = self.core.state.lock();
        // Выключен: запись, которая срабатывает сейчас на другом ядре, не
        // поставит его снова.
        s.ticks.set(None, 0);
        self.core.arm(&mut s);
    }
}

pub fn create(t: &Thread, clock: u64, flags: u64) -> i64 {
    let (clock, flags) = (clock & 0xffff_ffff, flags & 0xffff_ffff);
    if flags & !(TFD_NONBLOCK | TFD_CLOEXEC) != 0 {
        return -EINVAL;
    }
    let wall = match clock {
        CLOCK_REALTIME => true,
        CLOCK_MONOTONIC | CLOCK_BOOTTIME => false,
        // Будить спящую машину — право, которого у программ нет.
        CLOCK_REALTIME_ALARM | CLOCK_BOOTTIME_ALARM => return -EPERM,
        _ => return -EINVAL,
    };
    files::install_object(t, files::FileKind::TimerFd(TimerFd::new(wall)), flags as u32)
}

pub fn settime(t: &Thread, fd: u64, flags: u64, new: u64, old: u64) -> i64 {
    let flags = flags & 0xffff_ffff;
    let mut b = [0u8; 32];
    if t.proc.space.lock().read(new, &mut b).is_err() {
        return -EFAULT;
    }
    let (Some(interval), Some(value)) = (timespec(&b[..16]), timespec(&b[16..])) else {
        return -EINVAL;
    };
    if flags & !(TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET) != 0 {
        return -EINVAL;
    }
    let was = match with(t, fd, |timer| timer.set(flags, value, interval)) {
        Ok(was) => was,
        Err(e) => return e,
    };
    if old == 0 { 0 } else { write(t, old, was) }
}

pub fn gettime(t: &Thread, fd: u64, to: u64) -> i64 {
    match with(t, fd, TimerFd::left) {
        Ok(now) => write(t, to, now),
        Err(e) => e,
    }
}

fn with<R>(t: &Thread, fd: u64, f: impl FnOnce(&TimerFd) -> R) -> Result<R, i64> {
    let file = files::get(t, fd).ok_or(-EBADF)?;
    match &file.kind {
        files::FileKind::TimerFd(timer) => Ok(f(timer)),
        _ => Err(-EINVAL),
    }
}

/// struct timespec в наносекундах; дальше 584 лет — «никогда».
fn timespec(b: &[u8]) -> Option<u64> {
    let sec = u64::try_from(i64::from_le_bytes(b[..8].try_into().ok()?)).ok()?;
    let nsec = u64::from_le_bytes(b[8..16].try_into().ok()?);
    (nsec < NS).then(|| sec.saturating_mul(NS).saturating_add(nsec))
}

/// struct itimerspec: период, затем остаток.
fn write(t: &Thread, to: u64, (left, interval): (u64, u64)) -> i64 {
    let mut b = [0u8; 32];
    for (part, v) in b.as_chunks_mut::<8>().0.iter_mut().zip([
        interval / NS,
        interval % NS,
        left / NS,
        left % NS,
    ]) {
        *part = v.to_le_bytes();
    }
    match t.proc.space.lock().write(to, &b) {
        Ok(()) => 0,
        Err(_) => -EFAULT,
    }
}
