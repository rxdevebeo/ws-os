//! Таймеры для задач ядра и picoserve на основе монотонного времени TSC.
//!
//! Ожидающий `sleep_ms` регистрирует свой waker со сроком; исполнитель на
//! каждой итерации будит истёкшие (`fire_expired`). Точность — 1–2 мс: к
//! ближайшему сроку CPU будит таймер APIC.

use crate::net::tcp::KernelRuntime;
use crate::sync::IrqMutex;
use crate::time;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};
use picoserve::time::Duration;
pub use wsos_runq::wheel::Id;
use wsos_runq::wheel::Wheel;

/// Зарегистрированные ожидания. Их тысячи (по паре на соединение, а
/// соединений входной точки — до 4 096), и почти все отменяются, не наступив.
static TIMERS: IrqMutex<Wheel<Waker>> = IrqMutex::new("timers", Wheel::new());

/// Будит задачи, чей срок наступил.
pub fn fire_expired() {
    let now = time::uptime_us();
    let mut expired = Vec::new();
    {
        let mut timers = TIMERS.lock();
        timers.expire(now, |waker| expired.push(waker));
        crate::metrics::TIMERS_PENDING.set(timers.len() as u64);
    }
    for waker in expired {
        waker.wake();
    }
}

/// До какого момента спит CPU 0, мкс; 0 — не спит дольше тика. Меняется под
/// блокировкой [`TIMERS`].
static ASLEEP_UNTIL: AtomicU64 = AtomicU64::new(0);

/// CPU 0 засыпает: когда будить ждущих, но не позже `until`. Таймер, который
/// поставят раньше этого срока с другого ядра, разбудит его сам.
pub fn sleep_before(until: u64) -> u64 {
    let timers = TIMERS.lock();
    let until = timers.next_before(until);
    ASLEEP_UNTIL.store(until, Ordering::Relaxed);
    until
}

/// CPU 0 проснулся или засыпает только до тика.
pub fn awake() {
    ASLEEP_UNTIL.store(0, Ordering::Relaxed);
}

/// Ставит `waker` на `deadline_us` (по `time::uptime_us`).
pub fn wake_at(deadline_us: u64, waker: Waker) -> Id {
    add(&mut TIMERS.lock(), deadline_us, waker)
}

/// Снимает запись; сработавшей уже нет.
pub fn cancel(id: Id) {
    // Waker сбрасывается уже без блокировки.
    let waker = TIMERS.lock().remove(id);
    drop(waker);
}

/// Запись в `timers`; срок раньше сна CPU 0 будит его.
fn add(timers: &mut Wheel<Waker>, deadline_us: u64, waker: Waker) -> Id {
    let id = timers.insert(deadline_us, waker);
    if deadline_us < ASLEEP_UNTIL.load(Ordering::Relaxed) {
        crate::smp::notify_bsp();
    }
    id
}

/// Ожидание до срока. Пока ждёт, зарегистрировано в `TIMERS`; при удалении
/// (например, отменённый тайм-аут picoserve) запись убирается.
pub struct Sleep {
    deadline_us: u64,
    id: Option<Id>,
}

impl Future for Sleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if time::uptime_us() >= self.deadline_us {
            self.cancel();
            return Poll::Ready(());
        }
        let mut timers = TIMERS.lock();
        // Если записи уже нет (снята fire_expired на границе микросекунды),
        // регистрируемся заново.
        if let Some(id) = self.id
            && let Some(waker) = timers.get_mut(id)
        {
            if !waker.will_wake(cx.waker()) {
                *waker = cx.waker().clone();
            }
            return Poll::Pending;
        }
        self.id = Some(add(&mut timers, self.deadline_us, cx.waker().clone()));
        Poll::Pending
    }
}

impl Sleep {
    fn cancel(&mut self) {
        if let Some(id) = self.id.take() {
            cancel(id);
        }
    }
}

impl Drop for Sleep {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// Завершается в момент `deadline_us` (по `time::uptime_us`).
pub fn sleep_until(deadline_us: u64) -> Sleep {
    Sleep {
        deadline_us,
        id: None,
    }
}

/// Завершается, когда пройдёт `ms` миллисекунд.
pub fn sleep_ms(ms: u64) -> Sleep {
    Sleep {
        deadline_us: time::uptime_us() + ms * 1000,
        id: None,
    }
}

pub struct KernelTimer;

impl picoserve::Timer<KernelRuntime> for KernelTimer {
    fn delay(&self, duration: Duration) -> impl Future<Output = ()> {
        sleep_ms(duration.as_millis())
    }
}
