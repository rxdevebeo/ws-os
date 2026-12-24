//! Счёт времени ожидания программы (`pressure.rs`).

use std::sync::atomic::{AtomicU64, Ordering};
use wsos_runq::pressure::{Gauge, MIN_SPAN_US};

#[test]
fn overlapping_waits_count_once() {
    let g = Gauge::new();
    g.enter(1_000);
    g.enter(1_500);
    g.leave(2_000);
    g.leave(4_000);
    assert_eq!(g.total(9_000), 3_000);
    // Второе ожидание прибавляется к первому, промежуток между ними — нет.
    g.enter(10_000);
    g.leave(10_700);
    assert_eq!(g.total(20_000), 3_700);
}

#[test]
fn a_wait_in_progress_is_visible() {
    let g = Gauge::new();
    g.enter(1_000);
    assert_eq!(g.total(6_000), 5_000);
    g.leave(7_000);
    assert_eq!(g.total(7_000), 6_000);
}

#[test]
fn wakeup_cost_is_not_a_shortage() {
    let g = Gauge::new();
    for i in 0..1_000 {
        g.enter(i * 1_000);
        g.leave(i * 1_000 + MIN_SPAN_US - 1);
    }
    assert_eq!(g.total(2_000_000), 0);
}

#[test]
fn an_unpaired_leave_changes_nothing() {
    let g = Gauge::new();
    g.leave(5_000);
    g.enter(6_000);
    g.leave(7_000);
    assert_eq!(g.total(8_000), 1_000);
}

/// Ядро прочитало время, а отметку поставило позже: другие успели подождать и
/// закончить. Их время второй раз не считается.
#[test]
fn a_late_mark_does_not_count_the_past_again() {
    let g = Gauge::new();
    g.enter(1_000);
    g.leave(9_000);
    g.enter(500);
    assert_eq!(g.total(9_400), 8_400);
    g.leave(9_500);
    assert_eq!(g.total(9_500), 8_500);
    // Опоздал и конец: он не раньше своего начала.
    g.enter(9_600);
    g.leave(9_550);
    g.enter(9_560);
    g.leave(9_700);
    assert_eq!(g.total(9_700), 8_600);
}

/// Отметки с разных ядер не теряются: после всех пар никто не ждёт, а счёт не
/// больше прошедшего времени.
#[test]
fn marks_from_many_cores_stay_paired() {
    let g = Gauge::new();
    let clock = AtomicU64::new(1);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                for _ in 0..20_000 {
                    g.enter(clock.fetch_add(60, Ordering::Relaxed));
                    g.leave(clock.fetch_add(60, Ordering::Relaxed));
                }
            });
        }
    });
    let end = clock.load(Ordering::Relaxed);
    let total = g.total(end);
    assert!(total > 0 && total <= end, "{total} of {end}");
    assert_eq!(g.total(end + 1_000_000), total, "somebody still waits");
}
