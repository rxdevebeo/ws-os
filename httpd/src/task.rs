//! Задачи процесса: по одной на соединение, все на одном потоке.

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
    /// `None` — место свободно или задача как раз выполняется.
    job: Option<Job>,
}

pub struct Tasks {
    slots: Vec<Slot>,
    free: Vec<u32>,
    ready: VecDeque<u32>,
}

static TASKS: Local<Tasks> = Local::new(Tasks {
    slots: Vec::new(),
    free: Vec::new(),
    ready: VecDeque::new(),
});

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
        tasks.ready.push_back(at);
    }
}

pub fn spawn(job: impl Future<Output = ()> + 'static) {
    let job: Job = Box::pin(job);
    let mut tasks = TASKS.get();
    let at = tasks.free.pop().unwrap_or_else(|| {
        tasks.slots.push(Slot {
            serial: 0,
            queued: false,
            job: None,
        });
        tasks.slots.len() as u32 - 1
    });
    let slot = &mut tasks.slots[at as usize];
    slot.job = Some(job);
    slot.queued = true;
    tasks.ready.push_back(at);
}

/// Выполняет задачи, готовые сейчас; разбуженные по ходу — в следующий раз.
pub fn run() {
    let count = TASKS.get().ready.len();
    for _ in 0..count {
        let mut tasks = TASKS.get();
        let Some(at) = tasks.ready.pop_front() else {
            break;
        };
        let slot = &mut tasks.slots[at as usize];
        slot.queued = false;
        let (serial, job) = (slot.serial, slot.job.take());
        drop(tasks);
        let Some(mut job) = job else { continue };
        let waker = waker(at, serial);
        let done = job.as_mut().poll(&mut Context::from_waker(&waker)).is_ready();
        if done {
            // Сброс задачи закрывает её соединения: состояние уже свободно.
            drop(job);
            let mut tasks = TASKS.get();
            let slot = &mut tasks.slots[at as usize];
            slot.serial = slot.serial.wrapping_add(1);
            if core::mem::take(&mut slot.queued) {
                // Разбудила сама себя перед концом.
                tasks.ready.retain(|&r| r != at);
            }
            tasks.free.push(at);
        } else {
            TASKS.get().slots[at as usize].job = Some(job);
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
    !TASKS.get().ready.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::rc::Rc;
    use core::cell::RefCell;
    use core::future::poll_fn;

    #[test]
    fn old_wakers_do_not_touch_new_tasks() {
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
        run();
        assert!(pending());
        run();
        assert!(!pending());
        let l = log.clone();
        let second: Rc<RefCell<Option<Waker>>> = Rc::default();
        let s = second.clone();
        spawn(poll_fn(move |cx| {
            l.borrow_mut().push("second");
            *s.borrow_mut() = Some(cx.waker().clone());
            Poll::Pending
        }));
        run();
        assert!(!pending());
        kept.borrow_mut().take().unwrap().wake();
        run();
        assert!(!pending());
        assert_eq!(*log.borrow(), ["first", "first", "second"]);
        let w = second.borrow_mut().take().unwrap();
        w.wake_by_ref();
        w.wake();
        run();
        assert!(!pending());
        assert_eq!(log.borrow().len(), 4);
    }
}
