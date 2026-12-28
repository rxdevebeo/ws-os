//! Таблица блокировок файлов ядра: очередь ждущих и взаимное ожидание.

extern crate alloc;

#[path = "../../kernel/src/user/locktable.rs"]
mod locktable;

mod memory {
    pub fn try_with_capacity<T>(n: usize) -> Option<Vec<T>> {
        Some(Vec::with_capacity(n))
    }
}

use locktable::{Lock, MAX_LOCKS_PER_PROGRAM, Owner, Span, Table};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Wake, Waker};

const BUSY: Result<(), i64> = Err(-11);
const DEADLOCK: Result<(), i64> = Err(-35);

#[derive(Default)]
struct Bell(AtomicUsize);

impl Wake for Bell {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn bell() -> (Arc<Bell>, Waker) {
    let b = Arc::new(Bell::default());
    (b.clone(), b.into())
}

fn span(owner: Owner, file: usize, start: u64, end: u64) -> Span {
    let by = 1;
    Span {
        file: (file, 0),
        owner,
        start,
        end,
        by,
    }
}

fn process(pid: u32, file: usize) -> Span {
    span(Owner::Process(pid), file, 0, u64::MAX)
}

fn write(span: Span) -> Lock {
    Lock { span, write: true }
}

fn wake(t: &mut Table) -> usize {
    t.ready().into_iter().map(Waker::wake).count()
}

#[test]
fn a_waiter_wakes_only_when_nothing_blocks_it() {
    let mut t = Table::new();
    let part = |pid, start, end| span(Owner::Process(pid), 7, start, end);
    assert_eq!(t.take(part(1, 0, 10), Some(true)), Ok(()));
    assert_eq!(t.take(part(2, 10, 20), Some(false)), Ok(()));
    let (b, w) = bell();
    assert_eq!(t.take(part(3, 5, 15), Some(true)), BUSY);
    assert_eq!(t.wait(1, write(part(3, 5, 15)), &w), Ok(()));
    assert_eq!(wake(&mut t), 0);
    // Освобождена часть, которая не мешала.
    assert_eq!(t.take(part(1, 0, 5), None), Ok(()));
    assert_eq!(wake(&mut t), 0);
    assert_eq!(t.take(part(1, 5, 10), None), Ok(()));
    assert_eq!(wake(&mut t), 0, "the reader is still there");
    t.release(|s| s.owner == Owner::Process(2));
    assert_eq!((wake(&mut t), wake(&mut t)), (1, 0));
    assert_eq!(b.0.load(Ordering::Relaxed), 1);
    assert_eq!(t.take(part(3, 5, 15), Some(true)), Ok(()));
}

#[test]
fn a_downgrade_wakes_readers() {
    let mut t = Table::new();
    assert_eq!(t.take(process(1, 7), Some(true)), Ok(()));
    let (_, w) = bell();
    let read = Lock {
        span: process(2, 7),
        write: false,
    };
    assert_eq!(t.wait(1, read, &w), Ok(()));
    assert_eq!(t.wait(2, write(process(3, 7)), &w), Ok(()));
    assert_eq!(t.take(process(1, 7), Some(false)), Ok(()));
    assert_eq!(wake(&mut t), 1);
}

#[test]
fn a_cancelled_wait_is_forgotten() {
    let mut t = Table::new();
    assert_eq!(t.take(process(1, 7), Some(true)), Ok(()));
    let (_, w) = bell();
    assert_eq!(t.wait(1, write(process(2, 7)), &w), Ok(()));
    t.cancel(1);
    // И взаимного ожидания уже нет.
    assert_eq!(t.take(process(2, 8), Some(true)), Ok(()));
    assert_eq!(t.wait(2, write(process(1, 8)), &w), Ok(()));
    t.release(|s| s.owner == Owner::Process(1));
    assert_eq!(wake(&mut t), 0);
}

#[test]
fn processes_in_a_ring_get_edeadlk() {
    for n in [2, 3, 10] {
        let mut t = Table::new();
        let (_, w) = bell();
        for i in 0..n {
            assert_eq!(t.take(process(i, i as usize), Some(true)), Ok(()));
        }
        for i in 0..n - 1 {
            let next = process(i, i as usize + 1);
            assert_eq!(t.wait(i.into(), write(next), &w), Ok(()), "{i} of {n}");
        }
        let last = write(process(n - 1, 0));
        assert_eq!(t.wait(99, last, &w), DEADLOCK);
        // Отказ не занимает места в очереди, а уход соседа снимает помеху.
        t.release(|s| s.owner == Owner::Process(0));
        assert_eq!(wake(&mut t), 0);
        assert_eq!(t.take(process(n - 1, 0), Some(true)), Ok(()));
    }
}

/// Мешают двое читателей, и ждёт нас только второй.
#[test]
fn any_of_the_holders_closes_the_ring() {
    let mut t = Table::new();
    let (_, w) = bell();
    for pid in [2, 3] {
        assert_eq!(t.take(process(pid, 7), Some(false)), Ok(()));
    }
    assert_eq!(t.take(process(1, 8), Some(true)), Ok(()));
    assert_eq!(t.wait(1, write(process(3, 8)), &w), Ok(()));
    assert_eq!(t.wait(2, write(process(1, 7)), &w), DEADLOCK);
}

/// У открытых файлов владельца нет: их ожидания `EDEADLK` не дают.
#[test]
fn open_files_never_get_edeadlk() {
    for owner in [Owner::Desc as fn(u64) -> Owner, Owner::Flock] {
        let mut t = Table::new();
        let (_, w) = bell();
        let own = |d, file| span(owner(d), file, 0, u64::MAX);
        assert_eq!(t.take(own(1, 7), Some(true)), Ok(()));
        assert_eq!(t.take(own(2, 8), Some(true)), Ok(()));
        assert_eq!(t.wait(1, write(own(1, 8)), &w), Ok(()));
        assert_eq!(t.wait(2, write(own(2, 7)), &w), Ok(()));
    }
}

/// Двое с LOCK_SH, которым нужен LOCK_EX: первый теряет свою, второй берёт.
#[test]
fn two_flock_upgrades_do_not_hang() {
    let mut t = Table::new();
    let (_, w) = bell();
    let own = |d| span(Owner::Flock(d), 7, 0, u64::MAX);
    assert_eq!(t.take(own(1), Some(false)), Ok(()));
    assert_eq!(t.take(own(2), Some(false)), Ok(()));
    assert_eq!(t.take(own(1), Some(true)), BUSY);
    assert_eq!(t.wait(1, write(own(1)), &w), Ok(()));
    assert_eq!(t.take(own(2), Some(true)), Ok(()));
    assert_eq!(wake(&mut t), 0);
    assert_eq!(t.take(own(2), None), Ok(()));
    assert_eq!(wake(&mut t), 1);
}

/// Экземпляры программы — разные процессы, а доля у них одна.
#[test]
fn instances_of_a_program_share_its_part() {
    let mut t = Table::new();
    let one = |i: u64| span(Owner::Process(i as u32 % 4), 7, 2 * i, 2 * i + 1);
    for i in 0..MAX_LOCKS_PER_PROGRAM as u64 {
        assert_eq!(t.take(one(i), Some(true)), Ok(()));
    }
    assert_eq!(t.take(one(9999), Some(true)), Err(-37));
    let other = Span { by: 2, ..one(9999) };
    assert_eq!(t.take(other, Some(true)), Ok(()));
    assert_eq!(t.take(one(0), None), Ok(()));
}

/// Чужие файлы ждущего не будят и его блокировок не занимают; предел программы
/// — на все её файлы вместе.
#[test]
fn files_do_not_mix() {
    let mut t = Table::new();
    let (bell, w) = bell();
    let _ = &bell;
    assert_eq!(t.take(process(1, 7), Some(true)), Ok(()));
    assert_eq!(t.take(process(1, 8), Some(true)), Ok(()));
    assert_eq!(t.take(process(2, 7), Some(true)), BUSY);
    assert_eq!(t.wait(1, write(process(2, 7)), &w), Ok(()));
    assert_eq!(t.take(process(1, 8), None), Ok(()));
    assert_eq!(wake(&mut t), 0);
    assert!(t.release(|s| s.owner == Owner::Process(1)));
    assert_eq!(wake(&mut t), 1);
    assert!(!t.release(|s| s.owner == Owner::Process(1)));

    let mut t = Table::new();
    for i in 0..MAX_LOCKS_PER_PROGRAM {
        assert_eq!(t.take(process(1, 100 + i), Some(true)), Ok(()));
    }
    assert_eq!(t.take(process(1, 7), Some(true)), Err(-37));
    // Замена своей записи места не требует.
    assert_eq!(t.take(process(1, 100), Some(false)), Ok(()));
    assert_eq!(t.take(process(1, 100), None), Ok(()));
    assert_eq!(t.take(process(1, 7), Some(true)), Ok(()));
}
