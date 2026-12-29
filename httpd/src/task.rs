//! Задачи процесса: по одной на соединение, все на одном потоке.
//!
//! Соединения, которые качают много, стоят в своей очереди. Одна на всех была
//! бы хуже: короткий запрос дважды — у чтения и у ответа программы — ждал бы,
//! пока свою порцию перекачает каждое из сотен больших.

use crate::local::Local;
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

type Job = Pin<Box<dyn Future<Output = ()>>>;

struct Slot {
    /// Меняется, когда место достаётся другой задаче: пробуждение прежней
    /// новую не трогает.
    serial: u32,
    /// Уже в очереди.
    queued: bool,
    /// За прошлый ход перекачала [`BULK`]: дальше ждёт в очереди больших.
    bulk: bool,
    /// `None` — место свободно или задача как раз выполняется.
    job: Option<Job>,
}

pub struct Tasks {
    slots: Vec<Slot>,
    free: Vec<u32>,
    ready: VecDeque<u32>,
    /// Готовые из тех, кто качает много.
    bulk: VecDeque<u32>,
    /// Байт перекачано за этот ход.
    moved: usize,
}

/// Ход, перекачавший столько байт (чтение и запись вместе), — большой.
const BULK: usize = 8 * 1024;
/// Большим за круг — столько же тактов, сколько ушло на остальных, но в этих
/// пределах: 0,1–0,2 мс и 0,5–1 мс. Короткий запрос ждёт два таких круга, и без
/// верхнего предела p99 соседа был 25 мс вместо 5–10.
const BULK_TICKS: core::ops::RangeInclusive<u64> = 400_000..=2_000_000;

impl Tasks {
    fn push(&mut self, at: u32) {
        if self.slots[at as usize].bulk {
            self.bulk.push_back(at);
        } else {
            self.ready.push_back(at);
        }
    }
}

static TASKS: Local<Tasks> = Local::new(Tasks {
    slots: Vec::new(),
    free: Vec::new(),
    ready: VecDeque::new(),
    bulk: VecDeque::new(),
    moved: 0,
});

/// Текущая задача прочитала или записала `n` байт.
pub fn moved(n: usize) {
    TASKS.get().moved += n;
}

/// Пробуждение — число: место и номер хозяина. Память оно не занимает.
fn waker(at: u32, serial: u32) -> Waker {
    const VTABLE: RawWakerVTable = RawWakerVTable::new(
        |data| RawWaker::new(data, &VTABLE),
        |data| wake(data as usize),
        |data| wake(data as usize),
        |_| {},
    );
    let data = (u64::from(serial) << 32 | u64::from(at)) as usize;
    let raw = RawWaker::new(core::ptr::without_provenance(data), &VTABLE);
    // SAFETY: `data` — число, а не указатель; копировать и сбрасывать его
    // можно сколько угодно, а поток в процессе один.
    unsafe { Waker::from_raw(raw) }
}

fn wake(data: usize) {
    let (at, serial) = (data as u32, (data as u64 >> 32) as u32);
    let mut tasks = TASKS.get();
    if let Some(slot) = tasks.slots.get_mut(at as usize)
        && slot.serial == serial
        && !slot.queued
    {
        slot.queued = true;
        // Своё место задача занимает в конце хода ([`turn`]): там видно, в
        // какой она очереди.
        if slot.job.is_some() {
            tasks.push(at);
        }
    }
}

pub fn spawn(job: impl Future<Output = ()> + 'static) {
    let job: Job = Box::pin(job);
    let mut tasks = TASKS.get();
    let at = tasks.free.pop().unwrap_or_else(|| {
        tasks.slots.push(Slot {
            serial: 0,
            queued: false,
            bulk: false,
            job: None,
        });
        tasks.slots.len() as u32 - 1
    });
    let slot = &mut tasks.slots[at as usize];
    slot.job = Some(job);
    slot.queued = true;
    slot.bulk = false;
    tasks.ready.push_back(at);
}

/// Выполняет задачи, готовые сейчас; разбуженные по ходу — в следующий раз.
/// Большим — их доля времени ([`BULK_TICKS`], `now` — такты) и не меньше одного
/// хода: поток коротких запросов скачивания не остановит.
pub fn run(now: impl Fn() -> u64) {
    let start = now();
    let (short, bulk) = {
        let tasks = TASKS.get();
        (tasks.ready.len(), tasks.bulk.len())
    };
    for _ in 0..short {
        let next = TASKS.get().ready.pop_front();
        next.into_iter().for_each(turn);
    }
    let from = now();
    let share = from.wrapping_sub(start).clamp(*BULK_TICKS.start(), *BULK_TICKS.end());
    for _ in 0..bulk {
        let next = TASKS.get().bulk.pop_front();
        next.into_iter().for_each(turn);
        if now().wrapping_sub(from) >= share {
            break;
        }
    }
}

/// Один ход задачи `at`.
fn turn(at: u32) {
    let mut tasks = TASKS.get();
    tasks.moved = 0;
    let slot = &mut tasks.slots[at as usize];
    slot.queued = false;
    let (serial, job) = (slot.serial, slot.job.take());
    drop(tasks);
    let Some(mut job) = job else { return };
    let waker = waker(at, serial);
    let done = job.as_mut().poll(&mut Context::from_waker(&waker)).is_ready();
    if done {
        // Сброс задачи закрывает её соединения: состояние уже свободно.
        drop(job);
        let mut tasks = TASKS.get();
        let slot = &mut tasks.slots[at as usize];
        slot.serial = slot.serial.wrapping_add(1);
        // Могла разбудить сама себя перед концом.
        slot.queued = false;
        tasks.free.push(at);
    } else {
        let mut tasks = TASKS.get();
        let bulk = tasks.moved >= BULK;
        let slot = &mut tasks.slots[at as usize];
        slot.job = Some(job);
        slot.bulk = bulk;
        if slot.queued {
            tasks.push(at);
        }
    }
}

/// Пропускает вперёд другие задачи и события.
pub async fn yield_now() {
    let mut passed = false;
    core::future::poll_fn(|cx| {
        if core::mem::replace(&mut passed, true) {
            return Poll::Ready(());
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await
}

/// Есть ли готовые задачи.
pub fn pending() -> bool {
    let tasks = TASKS.get();
    !tasks.ready.is_empty() || !tasks.bulk.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::rc::Rc;
    use core::cell::RefCell;
    use core::future::poll_fn;

    /// Задачи — одни на процесс, а тесты идут в разных потоках.
    static ALONE: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Часы стоят: ни один ход времени не занял.
    fn still() -> u64 {
        0
    }

    /// Готовых в обычной очереди и в очереди больших.
    fn queues() -> (usize, usize) {
        let tasks = TASKS.get();
        (tasks.ready.len(), tasks.bulk.len())
    }

    type Log = Rc<RefCell<Vec<&'static str>>>;

    /// Задача на `turns` ходов: каждый пишет `name` и качает `bytes`.
    fn job(log: &Log, name: &'static str, bytes: usize, turns: usize) {
        let log = log.clone();
        spawn(async move {
            for _ in 0..turns {
                moved(bytes);
                log.borrow_mut().push(name);
                yield_now().await;
            }
        });
    }

    #[test]
    fn short_tasks_pass_the_bulk_ones() {
        let _alone = ALONE.lock();
        let log = Log::default();
        for _ in 0..10 {
            job(&log, "bulk", BULK, 3);
        }
        // Первый ход у всех общий: чем задача занята, ещё не видно.
        run(still);
        log.borrow_mut().clear();
        job(&log, "short", 100, 2);
        // Ход большой задачи занимает всю их долю.
        let clock = {
            let log = log.clone();
            move || log.borrow().iter().filter(|&&w| w == "bulk").count() as u64 * BULK_TICKS.start()
        };
        run(&clock);
        run(&clock);
        assert_eq!(*log.borrow(), ["short", "bulk", "short", "bulk"]);
        while pending() {
            run(still);
        }
        assert_eq!(log.borrow().iter().filter(|&&w| w == "bulk").count(), 20);
    }

    #[test]
    fn short_tasks_leave_the_bulk_ones_their_share() {
        let _alone = ALONE.lock();
        // Любой ход — наименьшая доля: большим столько же, но не больше пяти.
        for (short, bulk) in [(1, 1), (4, 4), (9, 5)] {
            let log = Log::default();
            for _ in 0..10 {
                job(&log, "bulk", BULK, 2);
            }
            run(still);
            log.borrow_mut().clear();
            for _ in 0..short {
                job(&log, "short", 100, 1);
            }
            let clock = {
                let log = log.clone();
                move || log.borrow().len() as u64 * BULK_TICKS.start()
            };
            run(&clock);
            let count = |name| log.borrow().iter().filter(|&&w| w == name).count();
            assert_eq!((count("short"), count("bulk")), (short, bulk));
            while pending() {
                run(still);
            }
        }
    }

    #[test]
    fn a_bulk_task_becomes_short_again() {
        let _alone = ALONE.lock();
        let log = Log::default();
        let l = log.clone();
        spawn(async move {
            for bytes in [BULK, 100, 100] {
                moved(bytes);
                l.borrow_mut().push("mixed");
                yield_now().await;
            }
        });
        run(still);
        assert_eq!(queues(), (0, 1));
        run(still);
        assert_eq!(queues(), (1, 0));
        while pending() {
            run(still);
        }
    }

    #[test]
    fn old_wakers_do_not_touch_new_tasks() {
        let _alone = ALONE.lock();
        let log = Rc::new(RefCell::new(Vec::new()));
        let kept: Rc<RefCell<Option<Waker>>> = Rc::default();
        let (l, k) = (log.clone(), kept.clone());
        spawn(async move {
            let mut first = true;
            poll_fn(|cx| {
                *k.borrow_mut() = Some(cx.waker().clone());
                l.borrow_mut().push("first");
                // Будит себя сама и в последний раз тоже.
                cx.waker().wake_by_ref();
                if core::mem::take(&mut first) {
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            })
            .await;
        });
        run(still);
        assert!(pending());
        run(still);
        assert!(!pending());
        let l = log.clone();
        let second: Rc<RefCell<Option<Waker>>> = Rc::default();
        let s = second.clone();
        spawn(poll_fn(move |cx| {
            l.borrow_mut().push("second");
            *s.borrow_mut() = Some(cx.waker().clone());
            Poll::Pending
        }));
        run(still);
        assert!(!pending());
        kept.borrow_mut().take().unwrap().wake();
        run(still);
        assert!(!pending());
        assert_eq!(*log.borrow(), ["first", "first", "second"]);
        let w = second.borrow_mut().take().unwrap();
        w.wake_by_ref();
        w.wake();
        run(still);
        assert!(!pending());
        assert_eq!(log.borrow().len(), 4);
    }
}
