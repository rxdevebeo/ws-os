//! Порция массовой записи (`wsos_store::pace`) на модели диска.

use wsos_store::pace::{Pace, SMALL, STEP_MAX, STEP_MIN, Spent, TARGET_US, paid_until};

/// Длительность фиксации: сброс кэша и запись со скоростью `mib_s`.
fn disk(bytes: u64, flush_us: u64, mib_s: u64) -> u64 {
    flush_us + bytes * 1_000_000 / (mib_s << 20)
}

#[test]
fn step_follows_the_disk() {
    let mut p = Pace::new();
    let mut settle = |flush: u64, mib_s: u64| {
        for _ in 0..60 {
            p.committed(4096, disk(4096, flush, mib_s), 0);
            let step = p.step(true, 1, 0);
            p.committed(step, disk(step, flush, mib_s), 0);
        }
        p.step(true, 1, 0)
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
    let before = p.step(true, 1, 0);
    p.committed(before, 60_000_000, 0);
    assert_eq!(p.step(true, 1, 0), before / 4);
    // Короткие фиксации порцию не меняют.
    p.committed(SMALL, 1, 0);
    assert_eq!(p.step(true, 1, 0), before / 4);
    let mut p = Pace::new();
    p.committed(before, 1, 0);
    assert_eq!(p.step(true, 1, 0), before * 5 / 4);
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

/// Диск с запасом скорости, как у облачного тома: пока запас `credit` есть,
/// пишет `fast`, потом — `slow` МиБ/с.
struct Bursty {
    credit: u64,
    fast: u64,
    slow: u64,
}

impl Bursty {
    fn write(&mut self, bytes: u64) -> u64 {
        let quick = bytes.min(self.credit);
        self.credit -= quick;
        disk(quick, 1_000, self.fast) + disk(bytes - quick, 0, self.slow)
    }
}

/// Одиночный писатель: пишет `total` порциями, пока соседи молчат. Возврат —
/// самая долгая фиксация и всё время, мкс.
fn alone(p: &mut Pace, now: &mut u64, disk: &mut Bursty, total: u64) -> (u64, u64) {
    let (mut longest, start, mut left) = (0, *now, total);
    while left > 0 {
        let bytes = p.step(false, 1, *now).min(left);
        let us = disk.write(bytes);
        *now += us;
        p.committed(bytes, us, *now);
        longest = longest.max(us);
        left -= bytes;
    }
    (longest, *now - start)
}

/// После простоя диск может писать медленнее, чем по прежним фиксациям, и
/// первый `fsync` соседа не должен ждать того, что записано по старой оценке.
#[test]
fn a_disk_that_slowed_down_while_idle_does_not_hold_a_neighbour() {
    for (fast, slow) in [(50, 10), (50, 5), (200, 40), (400, 100)] {
        let (mut p, mut now) = (Pace::new(), 0);
        let mut disk = Bursty { credit: u64::MAX, fast, slow };
        alone(&mut p, &mut now, &mut disk, 512 << 20);
        now += 60_000_000;
        disk.credit = 1 << 20;
        let (longest, _) = alone(&mut p, &mut now, &mut disk, 64 << 20);
        assert!(longest < 200_000, "{fast} -> {slow} МиБ/с: фиксация {longest} мкс");
    }
}

/// Разгон почти ничего не стоит тому, кто пишет один.
#[test]
fn a_lone_writer_keeps_its_speed() {
    for mib_s in [20, 200, 2_000] {
        let (mut p, mut now) = (Pace::new(), 0);
        let mut disk = Bursty { credit: u64::MAX, fast: mib_s, slow: mib_s };
        alone(&mut p, &mut now, &mut disk, 256 << 20);
        now += 60_000_000;
        let (_, us) = alone(&mut p, &mut now, &mut disk, 256 << 20);
        let ideal = (256 << 20) / (mib_s << 20) * 1_000_000 + 256_000_000 / mib_s % 1_000_000;
        assert!(us <= ideal * 105 / 100, "{mib_s} МиБ/с: {us} мкс против {ideal}");
    }
}

/// Программы с массовой записью делят порцию: чужой `fsync` ждёт одну, сколько
/// бы их ни было. Меньше наименьшей порции не бывает.
#[test]
fn writers_share_the_portion() {
    let p = Pace::new();
    let whole = p.step(true, 1, 0);
    assert_eq!(p.step(true, 0, 0), whole);
    for writers in 2..=8 {
        let share = p.step(true, writers, 0);
        assert!(share * writers <= whole && share >= STEP_MIN);
    }
    assert_eq!(p.step(true, 1000, 0), STEP_MIN);
}

/// Возврат места удалённых файлов — до записи данных и после неё — пишущим не
/// достаётся.
#[test]
fn returning_the_space_of_deleted_files_is_not_paid_by_writers() {
    let mut spent = Spent::new(1_000);
    assert_eq!(spent.own(5_000), 4_000);
    spent.for_others(2_000, 902_000);
    spent.for_others(903_000, 953_000);
    assert_eq!(spent.own(955_000), 4_000);
    // Часы не идут назад, но и тогда счёт не переполняется.
    assert_eq!(spent.own(0), 0);
}
