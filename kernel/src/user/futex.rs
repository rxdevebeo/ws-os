//! futex: ожидание потоков на слове памяти программы.
//!
//! Ключ — (процесс, адрес): все futex частные (`FUTEX_PRIVATE_FLAG` или нет —
//! общей памяти между процессами пока нет). Ожидающий поток кладёт запись в
//! таблицу и спит в своей задаче ядра; `wake` помечает записи и будит задачи.
//! Запись снимается с таблицы и при пробуждении, и при отмене (тайм-аут,
//! выход процесса) — через Drop.

use crate::sync::IrqMutex;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::poll_fn;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use core::task::{Poll, Waker};

/// Отметка о пробуждении: ставится под замком таблицы, снявшим запись.
#[derive(Default)]
struct Woken {
    set: AtomicBool,
    /// Где поток ждал (`requeue` мог перенести) и маска будившего.
    addr: AtomicU64,
    bitset: AtomicU32,
}

impl Woken {
    fn set(&self, addr: u64, bitset: u32) {
        self.addr.store(addr, Ordering::Relaxed);
        self.bitset.store(bitset, Ordering::Relaxed);
        self.set.store(true, Ordering::Release);
    }

    fn is(&self) -> bool {
        self.set.load(Ordering::Acquire)
    }
}

struct Waiter {
    id: u64,
    pid: u32,
    addr: u64,
    bitset: u32,
    woken: Arc<Woken>,
    waker: Option<Waker>,
}

static WAITERS: IrqMutex<Vec<Waiter>> = IrqMutex::new("futex", Vec::new());
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Снимает запись с таблицы при выходе из ожидания любым путём.
struct Entry {
    id: u64,
    pid: u32,
    woken: Arc<Woken>,
    /// Вызов вернёт программе «разбужен»: пробуждение не пропало.
    taken: bool,
}

impl Drop for Entry {
    fn drop(&mut self) {
        WAITERS.lock().retain(|w| w.id != self.id);
        // Вызов прервал сигнал, а `wake` с другого ядра уже засчитал этот
        // поток: пробуждение — следующему ожидающему (аудит 2026-12-21, К3-2).
        if !self.taken && self.woken.is() {
            wake(
                self.pid,
                self.woken.addr.load(Ordering::Relaxed),
                1,
                self.woken.bitset.load(Ordering::Relaxed),
            );
        }
    }
}

/// Ставит поток в ожидание; значение по адресу уже проверено вызывающим (под
/// тем же порядком событий: проверка и постановка без `await` между ними).
///
/// Чем бы ожидание ни кончилось — сном, сроком или сменой слова до сна, —
/// ответ даёт [`Waiting::finish`]: разбуженное `wake` возвращает 0, а не
/// `EAGAIN` или `ETIMEDOUT` — иначе пробуждение пропало бы, и другой
/// ожидающий спал бы дальше (аудиты 2026-12-16, M11, и 2026-12-21, К3-2).
pub fn enqueue(pid: u32, addr: u64, bitset: u32) -> Waiting {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let woken = Arc::new(Woken::default());
    WAITERS.lock().push(Waiter {
        id,
        pid,
        addr,
        bitset,
        woken: woken.clone(),
        waker: None,
    });
    Waiting(Entry {
        id,
        pid,
        woken,
        taken: false,
    })
}

/// Ожидание потока на CPU 0.
pub struct Waiting(Entry);

impl Waiting {
    pub async fn sleep(&self) {
        let entry = &self.0;
        poll_fn(|cx| {
            // Проверка и запись waker — под одним замком: `wake` идёт и на
            // других ядрах и снимает запись, ставя `woken`, под ним же.
            let mut waiters = WAITERS.lock();
            match waiters.iter_mut().find(|w| w.id == entry.id) {
                Some(w) if !entry.woken.is() => {
                    w.waker = Some(cx.waker().clone());
                    Poll::Pending
                }
                _ => Poll::Ready(()),
            }
        })
        .await;
    }

    /// Снимает запись; `true` — поток разбужен (до снятия).
    pub fn finish(self) -> bool {
        finish(self.0)
    }
}

fn finish(mut entry: Entry) -> bool {
    entry.taken = true;
    let woken = entry.woken.clone();
    drop(entry);
    woken.is()
}

/// Ожидание на другом ядре (`fast`): запись с готовым waker потока. Снимается
/// с таблицы в [`Parked::finish`] или при сбросе.
pub struct Parked {
    entry: Entry,
}

impl Parked {
    pub fn woken(&self) -> bool {
        self.entry.woken.is()
    }

    /// Кого будить теперь: ожидание мог продолжить CPU 0.
    pub fn watch(&self, waker: &Waker) {
        let mut waiters = WAITERS.lock();
        if let Some(w) = waiters.iter_mut().find(|w| w.id == self.entry.id)
            && !w.waker.as_ref().is_some_and(|old| old.will_wake(waker))
        {
            w.waker = Some(waker.clone());
        }
    }

    /// Снимает запись; `true` — поток разбужен (до снятия).
    pub fn finish(self) -> bool {
        finish(self.entry)
    }
}

pub fn park(pid: u32, addr: u64, bitset: u32, waker: Waker) -> Parked {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let woken = Arc::new(Woken::default());
    WAITERS.lock().push(Waiter {
        id,
        pid,
        addr,
        bitset,
        woken: woken.clone(),
        waker: Some(waker),
    });
    Parked {
        entry: Entry {
            id,
            pid,
            woken,
            taken: false,
        },
    }
}

/// Будит до `count` потоков, ждущих на (pid, addr) с пересекающейся маской.
pub fn wake(pid: u32, addr: u64, count: u32, bitset: u32) -> u32 {
    let mut woken = 0;
    let mut waiters = WAITERS.lock();
    let mut wakers = Vec::new();
    waiters.retain_mut(|w| {
        if woken < count && w.pid == pid && w.addr == addr && w.bitset & bitset != 0 {
            woken += 1;
            w.woken.set(w.addr, bitset);
            if let Some(waker) = w.waker.take() {
                wakers.push(waker);
            }
            false
        } else {
            true
        }
    });
    drop(waiters);
    wake_outside(wakers);
    woken
}

/// FUTEX_REQUEUE: будит до `count` ждущих на `addr`, ещё до `moved` переносит
/// на `addr2` (они ждут там, как если бы ждали `addr2`). Возврат — (разбужено,
/// перенесено).
pub fn requeue(pid: u32, addr: u64, count: u32, moved: u32, addr2: u64) -> (u32, u32) {
    let (mut woken, mut requeued) = (0, 0);
    let mut waiters = WAITERS.lock();
    let mut wakers = Vec::new();
    waiters.retain_mut(|w| {
        if w.pid != pid || w.addr != addr {
            return true;
        }
        if woken < count {
            woken += 1;
            w.woken.set(w.addr, u32::MAX);
            if let Some(waker) = w.waker.take() {
                wakers.push(waker);
            }
            return false;
        }
        if requeued < moved {
            requeued += 1;
            w.addr = addr2;
        }
        true
    });
    drop(waiters);
    wake_outside(wakers);
    (woken, requeued)
}

/// Будит все потоки процесса (выход процесса).
pub fn wake_all(pid: u32) {
    let mut waiters = WAITERS.lock();
    let mut wakers = Vec::new();
    waiters.retain_mut(|w| {
        if w.pid == pid {
            w.woken.set(w.addr, u32::MAX);
            if let Some(waker) = w.waker.take() {
                wakers.push(waker);
            }
            false
        } else {
            true
        }
    });
    drop(waiters);
    wake_outside(wakers);
}

/// Будит задачи после снятия `WAITERS`: `wake` с другого ядра берёт очередь
/// исполнителя и шлёт IPI CPU 0, а CPU 0 может в это время ждать `WAITERS`
/// с выключенными прерываниями.
fn wake_outside(wakers: Vec<Waker>) {
    for waker in wakers {
        waker.wake();
    }
}
