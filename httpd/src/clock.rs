//! Время ядра без системных вызовов и сроки задач.

use crate::sys;
use core::cell::Cell;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use wsos_httpd::local::Local;
use wsos_runq::wheel::{Id, Wheel};

/// Часы ядра: такт начала отсчёта, микросекунд на такт (доля 2^-32) и
/// Unix-время начала, мс.
static CLOCK: Local<(u64, u64, u64)> = Local::new((0, 0, 0));
static WHEEL: Local<Wheel<Waker>> = Local::new(Wheel::new());

pub fn set(tsc_base: u64, us_per_tick: u64, unix_ms: u64) {
    *CLOCK.get() = (tsc_base, us_per_tick, unix_ms);
}

/// Микросекунд от старта машины, как `time::uptime_us` ядра.
pub fn now_us() -> u64 {
    let (base, rate, _) = *CLOCK.get();
    // Счётчик после снимка или миграции может уйти назад: ноль, а не 2^64.
    let ticks = sys::tsc().saturating_sub(base);
    ((u128::from(ticks) * u128::from(rate)) >> 32) as u64
}

pub fn unix_ms() -> u64 {
    let start = CLOCK.get().2;
    start + now_us() / 1000
}

/// Будит задачи, чей срок вышел.
pub fn expire() {
    let now = now_us();
    let mut due = alloc::vec::Vec::new();
    WHEEL.get().expire(now, |w| due.push(w));
    due.into_iter().for_each(Waker::wake);
}

/// Сколько ждать событий, чтобы не опоздать к ближайшему сроку.
pub fn pause_ms() -> Option<u32> {
    let next = WHEEL.get().next()?;
    Some((next.saturating_sub(now_us()) / 1000 + 1).min(60_000) as u32)
}

/// Ожидание до срока, мкс от старта машины.
pub struct Sleep {
    deadline: u64,
    id: Cell<Option<Id>>,
}

pub fn sleep_until(deadline: u64) -> Sleep {
    Sleep {
        deadline,
        id: Cell::new(None),
    }
}

impl Future for Sleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if now_us() >= self.deadline {
            return Poll::Ready(());
        }
        let mut wheel = WHEEL.get();
        match self.id.get().and_then(|id| wheel.get_mut(id)) {
            Some(waker) => waker.clone_from(cx.waker()),
            None => {
                let id = wheel.insert(self.deadline, cx.waker().clone());
                self.id.set(Some(id));
            }
        }
        Poll::Pending
    }
}

impl Drop for Sleep {
    fn drop(&mut self) {
        if let Some(id) = self.id.get() {
            WHEEL.get().remove(id);
        }
    }
}
