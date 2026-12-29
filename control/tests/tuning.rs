use wsos_control::forecast::{Forecast, QUALIFY_WINDOWS, Scorer};
use wsos_control::tuning::{Mode, ParamSpec, Tuning, Verdict};
use wsos_control::{Config, Controller, LimitConfig};

static SPECS: &[ParamSpec] = &[
    ParamSpec {
        name: "rate",
        default: 200,
        min: 20,
        max: 2000,
        step: 100,
        cooldown_us: 10_000_000,
        unit: "1/s",
    },
    ParamSpec {
        name: "wait",
        default: 2000,
        min: 200,
        max: 10000,
        step: 500,
        cooldown_us: 5_000_000,
        unit: "ms",
    },
];

const OK: Result<(), &str> = Ok(());

#[test]
fn bounds_step_cooldown() {
    let mut t = Tuning::new(SPECS, 15_000_000);
    assert_eq!(t.propose(0, 5000, 0, OK), Verdict::Rejected("out of range"));
    assert_eq!(t.propose(0, 10, 0, OK), Verdict::Rejected("out of range"));
    assert_eq!(
        t.propose(0, 400, 0, OK),
        Verdict::Rejected("larger than step")
    );
    assert_eq!(t.propose(0, 200, 0, OK), Verdict::Rejected("no change"));
    assert_eq!(t.propose(0, 300, 1_000_000, OK), Verdict::Applied);
    assert_eq!(t.value(0), 300);
    assert_eq!(
        t.propose(0, 350, 5_000_000, OK),
        Verdict::Rejected("cooldown")
    );
    // Другой параметр — свой cooldown.
    assert_eq!(t.propose(1, 2500, 5_000_000, OK), Verdict::Applied);
    assert_eq!(t.propose(0, 350, 11_000_000, OK), Verdict::Applied);
    assert_eq!(t.journal().count(), 8);
    let _ = Mode::Shadow;
}

#[test]
fn shadow_records_without_applying() {
    let mut t = Tuning::new(SPECS, 15_000_000);
    assert_eq!(
        t.propose(0, 300, 0, Err("shadow mode")),
        Verdict::Shadow("shadow mode")
    );
    assert_eq!(t.value(0), 200);
    // Нет cooldown после shadow: следующее предложение рассматривается.
    assert_eq!(t.propose(0, 250, 1, OK), Verdict::Applied);
}

#[test]
fn rollback_on_lost_heartbeat_and_exit() {
    let mut t = Tuning::new(SPECS, 15_000_000);
    assert!(
        t.tick(100_000_000).is_empty(),
        "no control process yet: nothing to roll back"
    );
    t.propose(0, 300, 0, OK);
    t.propose(1, 2500, 0, OK);
    assert!(t.tick(10_000_000).is_empty());
    t.heartbeat(10_000_000);
    assert!(t.tick(20_000_000).is_empty());
    assert_eq!(t.tick(25_000_001), vec![0, 1]);
    assert_eq!((t.value(0), t.value(1)), (200, 2000));
    assert!(matches!(
        t.journal().last().unwrap().verdict,
        Verdict::Rollback(_)
    ));
    // После отката cooldown сброшен; выход процесса — тоже откат.
    assert_eq!(t.propose(0, 300, 25_000_002, OK), Verdict::Applied);
    assert_eq!(t.lost(25_000_003), vec![0]);
    assert_eq!(t.value(0), 200);
}

#[test]
fn journal_is_bounded() {
    let mut t = Tuning::new(SPECS, 15_000_000);
    for i in 0..1000 {
        t.propose(0, 5000, i, OK);
    }
    assert_eq!(t.journal().count(), wsos_control::tuning::JOURNAL_LEN);
}

#[test]
fn forecast_qualifies_only_when_stably_better() {
    let mut s = Scorer::new();
    // Нагрузка растёт на 10 запросов/с за окно: наивный прогноз ошибается на
    // 10, прогноз с трендом — на 1.
    let rps = |w: u64| 100_000 + w * 10_000;
    let p95 = |w: u64| 5_000 + w * 100;
    s.close(0, rps(0), p95(0));
    for w in 1..=QUALIFY_WINDOWS as u64 {
        assert!(s.qualified().is_err());
        s.submit(Forecast {
            window: w,
            rps_milli: rps(w) + 1_000,
            p95_us: p95(w) + 10,
        });
        let o = s.close(w, rps(w), p95(w));
        assert_eq!(o.forecast, Some((rps(w) + 1_000, p95(w) + 10)));
        assert_eq!(o.baseline, Some((rps(w - 1), p95(w - 1))));
    }
    assert_eq!(s.qualified(), Ok(()));
    // Одно окно без прогноза — снова не квалифицирован.
    let w = QUALIFY_WINDOWS as u64 + 1;
    s.close(w, rps(w), p95(w));
    assert_eq!(s.qualified(), Err("forecast missing for some windows"));
}

#[test]
fn forecast_worse_than_baseline_does_not_qualify() {
    let mut s = Scorer::new();
    s.close(0, 100_000, 5_000);
    for w in 1..=QUALIFY_WINDOWS as u64 {
        // Нагрузка постоянна: база точна, прогноз ошибается.
        s.submit(Forecast {
            window: w,
            rps_milli: 120_000,
            p95_us: 5_000,
        });
        s.close(w, 100_000, 5_000);
    }
    assert_eq!(
        s.qualified(),
        Err("forecast is not better than the baseline")
    );
}

#[test]
fn stale_forecasts_are_dropped() {
    let mut s = Scorer::new();
    s.submit(Forecast {
        window: 3,
        rps_milli: 1,
        p95_us: 1,
    });
    s.close(5, 10, 10);
    assert_eq!(s.close(3, 10, 10).forecast, None);
    for w in 0..100 {
        s.submit(Forecast {
            window: 1000 + w,
            rps_milli: 1,
            p95_us: 1,
        });
    }
    assert_eq!(
        s.close(1000, 1, 1).forecast,
        None,
        "only the newest 16 kept"
    );
    assert!(s.close(1099, 1, 1).forecast.is_some());
}

#[test]
fn controller_limits_follow_tuning() {
    let cfg = Config {
        limit: LimitConfig {
            min: 4,
            max: 32,
            initial: 32,
            ..LimitConfig::DEFAULT
        },
        ..Config::DEFAULT
    };
    let mut c: Controller<u8> = Controller::new(cfg);
    assert_eq!(c.limit(), 32);
    c.set_limit_max(16);
    assert_eq!(c.limit(), 16);
    c.set_limit_max(2);
    assert_eq!(c.limit(), 4, "not below min");
    c.set_queue_wait_us(500_000);
    assert_eq!(c.config().queue_wait_us, 500_000);
}

#[test]
fn idle_baseline_does_not_qualify_a_zero_forecast() {
    // Простой: 0 запросов и p95 0 во всех окнах. База точна (ошибка 0), и
    // постоянный прогноз 0 тоже — но это не повод отдать ему управление.
    let mut s = Scorer::new();
    s.close(0, 0, 0);
    for w in 1..=QUALIFY_WINDOWS as u64 {
        s.submit(Forecast {
            window: w,
            rps_milli: 0,
            p95_us: 0,
        });
        s.close(w, 0, 0);
    }
    assert_eq!(
        s.qualified(),
        Err("the baseline made no error: nothing to judge the forecast by")
    );
}

#[test]
fn has_forecast_for_window() {
    let mut s = Scorer::new();
    assert!(!s.has(7));
    s.submit(Forecast {
        window: 7,
        rps_milli: 1,
        p95_us: 1,
    });
    assert!(s.has(7));
    s.close(7, 1, 1);
    assert!(!s.has(7));
}

/// Подмена выпуска на ходу: откат возвращает к пределам нового манифеста, а не
/// того, с которым ядро загрузилось.
#[test]
fn rollback_returns_to_the_adopted_manifest() {
    let mut t = Tuning::new(SPECS, 15_000_000);
    assert_eq!(t.propose(0, 300, 1_000_000, OK), Verdict::Applied);
    let mut next = SPECS.to_vec();
    (next[0].default, next[0].max) = (3000, 3000);
    t.adopt(next.leak());
    assert_eq!((t.value(0), t.value(1)), (3000, 2000));
    // Прежнее изменение нового не задерживает, границы — новые.
    assert_eq!(t.propose(0, 2900, 2_000_000, OK), Verdict::Applied);
    assert_eq!(t.lost(3_000_000), [0]);
    assert_eq!(t.value(0), 3000);
}
