//! Мьютексы, которые передаёт ядро (`FUTEX_LOCK_PI`, `FUTEX_TRYLOCK_PI`,
//! `FUTEX_UNLOCK_PI`), и мьютексы, переживающие гибель владельца
//! (`set_robust_list`).
//!
//! Слово мьютекса — номер потока владельца, [`WAITERS`], если отпускать
//! должно ядро, и [`OWNER_DIED`], если владелец завершился с мьютексом.
//! Свободный мьютекс программа берёт и отпускает сама, занятый — здесь.
//!
//! Приоритетов у потоков программ нет, поэтому наследовать нечего: остаётся
//! вторая половина договора — мьютекс достаётся ждущему прямо из рук
//! владельца, в порядке очереди.
//!
//! Все операции идут на CPU 0, и между чтением слова и записью в таблицу нет
//! `await`: друг с другом они не соревнуются. Слово одновременно меняет сама
//! программа с других ядер, поэтому меняется оно только обменом с проверкой.
//!
//! glibc проверяет у захвата лишь `ESRCH` и `EDEADLK`, а при остальных ошибках
//! считает мьютекс своим: `EINTR` здесь был бы двумя владельцами. Прерванный
//! сигналом захват перезапускается всегда ([`restarts`]).

use crate::sync::IrqMutex;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::poll_fn;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::task::{Poll, Waker};

pub const WAITERS: u32 = 1 << 31;
pub const OWNER_DIED: u32 = 1 << 30;
pub const TID: u32 = OWNER_DIED - 1;

pub const LOCK: u32 = 6;
pub const UNLOCK: u32 = 7;
pub const TRYLOCK: u32 = 8;
pub const LOCK2: u32 = 13;

/// Записей в списке мьютексов потока, не больше (как в Linux): список ведёт
/// программа, и он может быть замкнут.
const LIST_MAX: usize = 2048;
/// Длина головы списка (`struct robust_list_head`).
pub const HEAD: u64 = 24;

/// Перезапускается ли прерванный вызов futex при любом обработчике сигнала.
pub fn restarts(op: u32) -> bool {
    matches!(op & 0x7f, LOCK | LOCK2)
}

/// Память программы. `None` — адрес недоступен.
pub trait Memory {
    fn word(&mut self, addr: u64) -> Option<u32>;
    fn long(&mut self, addr: u64) -> Option<u64>;
    /// Меняет `old` на `new`; `false` — в слове уже другое.
    fn swap(&mut self, addr: u64, old: u32, new: u32) -> Option<bool>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// Захвачен (отпущен).
    Done,
    /// Занят: встать в очередь.
    Wait,
    /// Программа сменила слово: повторить.
    Again,
    Fault,
    /// Владелец — сам поток.
    Deadlock,
    /// Владельца нет среди потоков процесса.
    NoOwner,
    /// Занят, а ждать не просили.
    Busy,
    /// Отпускает не владелец.
    NotOwner,
}

fn swapped(done: Option<bool>, then: Step) -> Step {
    match done {
        Some(true) => then,
        Some(false) => Step::Again,
        None => Step::Fault,
    }
}

/// Захват мьютекса `addr` потоком `me`. `queued` — его уже кто-то ждёт.
pub fn acquire(
    mem: &mut impl Memory,
    addr: u64,
    me: u32,
    queued: bool,
    wait: bool,
    alive: impl Fn(u32) -> bool,
) -> Step {
    let Some(word) = mem.word(addr) else {
        return Step::Fault;
    };
    match word & TID {
        0 => {
            let waiters = if queued { WAITERS } else { 0 };
            let new = me | word & OWNER_DIED | waiters;
            swapped(mem.swap(addr, word, new), Step::Done)
        }
        owner if owner == me => Step::Deadlock,
        owner if !alive(owner) => Step::NoOwner,
        _ if !wait => Step::Busy,
        _ if word & WAITERS != 0 => Step::Wait,
        _ => swapped(mem.swap(addr, word, word | WAITERS), Step::Wait),
    }
}

/// Поток `me` отпускает мьютекс: он достаётся `next` — номеру потока и
/// признаку, что за ним есть ещё ждущие, — или свободен. `died` — владелец
/// завершился, не отпустив.
pub fn release(
    mem: &mut impl Memory,
    addr: u64,
    me: u32,
    next: Option<(u32, bool)>,
    died: bool,
) -> Step {
    let Some(word) = mem.word(addr) else {
        return Step::Fault;
    };
    if word & TID != me {
        return Step::NotOwner;
    }
    let owner = next.map_or(0, |(tid, more)| tid | if more { WAITERS } else { 0 });
    let new = owner | if died { OWNER_DIED } else { 0 };
    swapped(mem.swap(addr, word, new), Step::Done)
}

/// Помечает мьютекс записи `entry`, если им владеет завершившийся `me`.
/// `false` — запись негодная, и дальше по списку идти нельзя.
fn mark(
    mem: &mut impl Memory,
    (entry, offset): (u64, u64),
    me: u32,
    pending: bool,
    wake: &mut impl FnMut(u64),
) -> bool {
    // Младший бит записи — мьютекс PI: его ждущих ядро знает само.
    let pi = entry & 1 != 0;
    let addr = (entry & !1).wrapping_add(offset);
    if !addr.is_multiple_of(4) {
        return false;
    }
    // Слово меняют и другие ядра: повтор, пока владелец — этот поток.
    for _ in 0..LIST_MAX {
        let Some(word) = mem.word(addr) else {
            return false;
        };
        if word & TID != me {
            // Отпустил, но не успел разбудить.
            if pending && !pi && word == 0 {
                wake(addr);
            }
            return true;
        }
        match mem.swap(addr, word, word & WAITERS | OWNER_DIED) {
            None => return false,
            Some(false) => {}
            Some(true) => {
                if !pi && word & WAITERS != 0 {
                    wake(addr);
                }
                return true;
            }
        }
    }
    true
}

/// Поток `me` завершается: помечает мьютексы из своего списка `head`. `wake` —
/// разбудить одного ждущего на обычном мьютексе.
pub fn bury(mem: &mut impl Memory, head: u64, me: u32, mut wake: impl FnMut(u64)) {
    // Голова: первая запись, смещение слова от записи и запись, которую поток
    // как раз добавлял или убирал.
    let mut field = |n: u64| mem.long(head.checked_add(8 * n)?);
    let (Some(first), Some(offset), Some(pending)) = (field(0), field(1), field(2)) else {
        return;
    };
    let mut entry = first;
    for _ in 0..LIST_MAX {
        if entry & !1 == head {
            break;
        }
        // Следующая — до отметки: мьютекс тут же возьмёт другой поток и
        // перепишет запись под свой список.
        let next = mem.long(entry & !1);
        if entry != pending && !mark(mem, (entry, offset), me, false, &mut wake) {
            return;
        }
        let Some(next) = next else {
            return;
        };
        entry = next;
    }
    if pending & !1 != 0 {
        mark(mem, (pending, offset), me, true, &mut wake);
    }
}

struct Waiter {
    id: u64,
    pid: u32,
    addr: u64,
    tid: u32,
    owns: Arc<AtomicBool>,
    waker: Option<Waker>,
}

static QUEUE: IrqMutex<Vec<Waiter>> = IrqMutex::new("futex pi", Vec::new());
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Поток в очереди на мьютекс; уходит из неё при сбросе. Полученный мьютекс не
/// теряется: опрос видит его раньше срока и сигнала, а между опросом и
/// сбросом CPU 0 другого не выполняет.
pub struct Waiting {
    id: u64,
    owns: Arc<AtomicBool>,
}

pub fn enqueue(pid: u32, addr: u64, tid: u32) -> Waiting {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let owns = Arc::new(AtomicBool::new(false));
    QUEUE.lock().push(Waiter {
        id,
        pid,
        addr,
        tid,
        owns: owns.clone(),
        waker: None,
    });
    Waiting { id, owns }
}

impl Waiting {
    pub async fn sleep(&self) {
        poll_fn(|cx| {
            let mut queue = QUEUE.lock();
            match queue.iter_mut().find(|w| w.id == self.id) {
                Some(w) => {
                    w.waker = Some(cx.waker().clone());
                    Poll::Pending
                }
                None => Poll::Ready(()),
            }
        })
        .await;
    }

    /// Мьютекс уже у этого потока.
    pub fn owns(&self) -> bool {
        self.owns.load(Ordering::Acquire)
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        QUEUE.lock().retain(|w| w.id != self.id);
    }
}

/// Кто получит мьютекс и ждёт ли его кто-то ещё.
pub fn next(pid: u32, addr: u64) -> Option<(u32, bool)> {
    let queue = QUEUE.lock();
    let mut waiting = queue.iter().filter(|w| w.pid == pid && w.addr == addr);
    let first = waiting.next()?.tid;
    Some((first, waiting.next().is_some()))
}

/// Мьютекс записан на первого в очереди: он уходит из неё и просыпается.
pub fn grant(pid: u32, addr: u64) {
    let waker = {
        let mut queue = QUEUE.lock();
        let Some(i) = queue.iter().position(|w| w.pid == pid && w.addr == addr) else {
            return;
        };
        let w = queue.remove(i);
        w.owns.store(true, Ordering::Release);
        w.waker
    };
    // Вне замка, как в `futex::wake_outside`.
    if let Some(waker) = waker {
        waker.wake();
    }
}

/// Поток `me` завершился: мьютексы, которых от него ждут, — следующим.
pub fn inherit(mem: &mut impl Memory, pid: u32, me: u32) {
    let mut from = 0;
    loop {
        let next_addr = {
            let queue = QUEUE.lock();
            let mine = queue.iter().filter(|w| w.pid == pid && w.addr >= from);
            mine.map(|w| w.addr).min()
        };
        let Some(addr) = next_addr else {
            return;
        };
        for _ in 0..LIST_MAX {
            match release(mem, addr, me, next(pid, addr), true) {
                Step::Again => continue,
                Step::Done => grant(pid, addr),
                _ => {}
            }
            break;
        }
        from = addr + 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::MutexGuard;

    fn setup() -> MutexGuard<'static, ()> {
        let guard = crate::testing::setup();
        QUEUE.lock().clear();
        guard
    }

    /// Память из слов по 4 байта; `racing` — что другой поток запишет перед
    /// ближайшим обменом.
    #[derive(Default)]
    struct Words {
        at: BTreeMap<u64, u32>,
        racing: Option<(u64, u32)>,
    }

    impl Words {
        fn one(addr: u64, word: u32) -> Self {
            let mut m = Self::default();
            m.at.insert(addr, word);
            m
        }

        fn put(&mut self, addr: u64, v: u64) {
            self.at.insert(addr, v as u32);
            self.at.insert(addr + 4, (v >> 32) as u32);
        }
    }

    impl Memory for Words {
        fn word(&mut self, addr: u64) -> Option<u32> {
            self.at.get(&addr).copied()
        }

        fn long(&mut self, addr: u64) -> Option<u64> {
            let (lo, hi) = (self.word(addr)?, self.word(addr.checked_add(4)?)?);
            Some(u64::from(lo) | u64::from(hi) << 32)
        }

        fn swap(&mut self, addr: u64, old: u32, new: u32) -> Option<bool> {
            if let Some((a, v)) = self.racing.take() {
                self.at.insert(a, v);
            }
            let word = self.at.get_mut(&addr)?;
            let same = *word == old;
            if same {
                *word = new;
            }
            Some(same)
        }
    }

    const A: u64 = 0x1000;

    fn lock(m: &mut Words, me: u32, queued: bool, wait: bool) -> Step {
        acquire(m, A, me, queued, wait, |tid| tid < 100)
    }

    #[test]
    fn a_free_mutex_is_taken_and_a_busy_one_is_marked() {
        let mut m = Words::one(A, 0);
        assert_eq!(lock(&mut m, 5, false, true), Step::Done);
        assert_eq!(m.at[&A], 5);
        assert_eq!(lock(&mut m, 5, false, true), Step::Deadlock);
        // Проба не заставляет владельца идти в ядро.
        assert_eq!(lock(&mut m, 6, false, false), Step::Busy);
        assert_eq!(m.at[&A], 5);
        assert_eq!(lock(&mut m, 6, false, true), Step::Wait);
        assert_eq!(m.at[&A], 5 | WAITERS);
        // Владельца с таким номером нет.
        m.at.insert(A, 100);
        assert_eq!(lock(&mut m, 6, false, true), Step::NoOwner);
        assert_eq!(acquire(&mut m, 8, 6, false, true, |_| true), Step::Fault);
    }

    #[test]
    fn a_change_from_another_core_is_not_overwritten() {
        let mut m = Words::one(A, 5);
        // Владелец отпустил между чтением и отметкой: повтор возьмёт.
        m.racing = Some((A, 0));
        assert_eq!(lock(&mut m, 6, false, true), Step::Again);
        assert_eq!(m.at[&A], 0);
        assert_eq!(lock(&mut m, 6, false, true), Step::Done);
        m.racing = Some((A, 6 | WAITERS));
        assert_eq!(release(&mut m, A, 6, None, false), Step::Again);
        assert_eq!(release(&mut m, A, 6, None, false), Step::Done);
        assert_eq!(m.at[&A], 0);
    }

    #[test]
    fn the_mutex_goes_from_hand_to_hand_in_order() {
        let _guard = setup();
        let mut m = Words::one(A, 5 | WAITERS);
        let (six, seven) = (enqueue(1, A, 6), enqueue(1, A, 7));
        let other = enqueue(2, A, 8);
        assert_eq!(release(&mut m, A, 6, None, false), Step::NotOwner);
        assert_eq!(next(1, A), Some((6, true)));
        assert_eq!(release(&mut m, A, 5, next(1, A), false), Step::Done);
        grant(1, A);
        assert_eq!(m.at[&A], 6 | WAITERS);
        assert!(six.owns() && !seven.owns() && !other.owns());
        // Не дождался срока — его место снято.
        drop(seven);
        assert_eq!(next(1, A), None);
        assert_eq!(release(&mut m, A, 6, None, false), Step::Done);
        assert_eq!(m.at[&A], 0);
        assert_eq!(next(2, A), Some((8, false)));
    }

    #[test]
    fn a_dead_owner_passes_the_mutex_on() {
        let _guard = setup();
        let mut m = Words::one(A, 5 | WAITERS);
        m.at.insert(A + 64, 9 | WAITERS);
        let heir = enqueue(1, A, 6);
        let still = enqueue(1, A + 64, 7);
        inherit(&mut m, 1, 5);
        assert_eq!(m.at[&A], 6 | OWNER_DIED);
        assert_eq!(m.at[&(A + 64)], 9 | WAITERS, "the owner of this one lives");
        assert!(heir.owns() && !still.owns());
        // Пометка держится, пока её не снимет новый владелец.
        m.at.insert(A, OWNER_DIED);
        assert_eq!(lock(&mut m, 8, false, true), Step::Done);
        assert_eq!(m.at[&A], 8 | OWNER_DIED);
    }

    /// Список из мьютексов: запись за 32 байта после слова, как в glibc.
    fn list(m: &mut Words, head: u64, locks: &[(u64, u32, bool)], pending: u64) {
        let entry = |&(a, _, pi): &(u64, u32, bool)| (a + 32) | u64::from(pi);
        m.put(head, locks.first().map_or(head, entry));
        m.put(head + 8, (-32i64) as u64);
        m.put(head + 16, pending);
        for (i, l) in locks.iter().enumerate() {
            m.at.insert(l.0, l.1);
            m.put(l.0 + 32, locks.get(i + 1).map_or(head, entry));
        }
    }

    #[test]
    fn mutexes_of_a_dead_thread_are_marked() {
        let mut m = Words::default();
        let head = 0x9000;
        let locks = [
            (0x100, 5, false),
            (0x200, 5 | WAITERS, false),
            (0x300, 5 | WAITERS, true),
            (0x400, 6 | WAITERS, false),
        ];
        list(&mut m, head, &locks, 0);
        let mut woken = Vec::new();
        bury(&mut m, head, 5, |a| woken.push(a));
        assert_eq!(woken, [0x200]);
        assert_eq!(m.at[&0x100], OWNER_DIED);
        assert_eq!(m.at[&0x200], OWNER_DIED | WAITERS);
        assert_eq!(m.at[&0x300], OWNER_DIED | WAITERS);
        assert_eq!(m.at[&0x400], 6 | WAITERS, "someone else holds it");
    }

    #[test]
    fn a_mutex_being_released_wakes_its_waiter() {
        let mut m = Words::default();
        list(&mut m, 0x9000, &[], 0x100 + 32);
        m.at.insert(0x100, 0);
        let mut woken = Vec::new();
        bury(&mut m, 0x9000, 5, |a| woken.push(a));
        assert_eq!(woken, [0x100]);
    }

    #[test]
    fn a_hostile_list_ends() {
        let mut m = Words::default();
        // Запись указывает на себя; недоступная; голова у края памяти.
        list(&mut m, 0x9000, &[(0x100, 5, false)], 0);
        m.put(0x100 + 32, 0x100 + 32);
        bury(&mut m, 0x9000, 5, |_| {});
        assert_eq!(m.at[&0x100], OWNER_DIED);
        m.put(0x9000, u64::MAX);
        bury(&mut m, 0x9000, 5, |_| {});
        bury(&mut m, u64::MAX - 3, 5, |_| {});
        bury(&mut m, 0x5555, 5, |_| {});
    }

    #[test]
    fn only_waiting_for_the_mutex_restarts() {
        assert!(restarts(LOCK) && restarts(LOCK | 128) && restarts(LOCK2 | 128 | 256));
        assert!(!restarts(0) && !restarts(9 | 128) && !restarts(UNLOCK) && !restarts(TRYLOCK));
    }
}
