//! Порция массовой записи (`wsos_store::pace`) на модели диска.

use wsos_store::pace::{Pace, SMALL, STEP_MAX, STEP_MIN, TARGET_US, paid_until};

/// Длительность фиксации: сброс кэша и запись со скоростью `mib_s`.
fn disk(bytes: u64, flush_us: u64, mib_s: u64) -> u64 {
    flush_us + bytes * 1_000_000 / (mib_s << 20)
}

#[test]
fn step_follows_the_disk() {
    let mut p = Pace::new();
    let mut settle = |flush: u64, mib_s: u64| {
        for _ in 0..60 {
            p.committed(4096, disk(4096, flush, mib_s));
            let step = p.step(true);
            p.committed(step, disk(step, flush, mib_s));
        }
        p.step(true)
    };
    // Быстрый диск, затем ступенями медленнее и снова быстрый.
    for (flush, mib_s) in [
        (200, 1000),
        (1_000, 100),
        (5_000, 20),
        (1_000, 100),
        (200, 5000),
    ] {
        let step = settle(flush, mib_s);
        let ideal = ((mib_s << 20) * TARGET_US / 1_000_000).clamp(STEP_MIN, STEP_MAX);
        assert!(
            step >= ideal * 8 / 10 && step <= ideal * 12 / 10,
            "{mib_s} МиБ/с: порция {step}, ожидалось {ideal}"
        );
    }
}

#[test]
fn one_commit_moves_the_step_by_a_bound() {
    let mut p = Pace::new();
    let before = p.step(true);
    p.committed(before, 60_000_000);
    assert_eq!(p.step(true), before / 4);
    // Короткие фиксации порцию не меняют.
    p.committed(SMALL, 1);
    assert_eq!(p.step(true), before / 4);
    let mut p = Pace::new();
    p.committed(before, 1);
    assert_eq!(p.step(true), before * 5 / 4);
}

/// Массовый писатель под ожиданием соседей берёт около четверти времени
/// диска, а после простоя — не больше запаса вперёд.
#[test]
fn bulk_gets_a_quarter_of_the_disk() {
    let cost = 10_000;
    let (mut now, mut until, mut busy) = (10_000_000u64, 0u64, 0u64);
    let start = now;
    while now - start < 60_000_000 {
        now = now.max(until) + cost;
        busy += cost;
        until = paid_until(until, now, cost);
    }
    let pct = busy * 100 / (now - start);
    assert!((24..=27).contains(&pct), "{pct}%");
}

/// Сколь угодно долгая фиксация не останавливает программу надолго.
#[test]
fn the_wait_is_bounded() {
    assert_eq!(paid_until(0, 5_000_000, u64::MAX), 6_000_000);
    assert_eq!(paid_until(u64::MAX, 5_000_000, 0), 6_000_000);
    assert!(paid_until(0, 5_000_000, 10_000) <= 5_000_000);
}
