//! Проверка контура на случайных операциях (то же, что цель фаззера) и
//! поведение предела и автомата на примерах.
//! `CONTROL_CASES=1000000 cargo test -p wsos-control --release` — долгий прогон.

use std::panic;
use wsos_control::{
    Admit, BreakerConfig, BreakerState, Config, Controller, Gradient, LimitConfig, Outcome, Reason,
    Wait, isqrt,
};

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[test]
fn random_operations() {
    let cases: u64 = std::env::var("CONTROL_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5000);
    let seed0: u64 = std::env::var("CONTROL_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    for case in 0..cases {
        let mut s = seed0.wrapping_mul(1_000_003).wrapping_add(case);
        let len = (splitmix(&mut s) % 400) as usize;
        let data: Vec<u8> = (0..len).map(|_| splitmix(&mut s) as u8).collect();
        if panic::catch_unwind(|| wsos_control::check::run(&data)).is_err() {
            panic!("case {case} (CONTROL_SEED={seed0}) failed, input: {data:?}");
        }
    }
}

#[test]
fn isqrt_values() {
    for n in 0..10_000u64 {
        let r = isqrt(n);
        assert!(r * r <= n && (r + 1) * (r + 1) > n, "isqrt({n}) = {r}");
    }
}

/// Время ответа называет процесс HTTP: никакое не роняет ядро.
#[test]
fn any_reported_latency_is_safe() {
    let huge = 1_844_674_407_370_955_162;
    for samples in [&[huge, 1][..], &[u64::MAX, u64::MAX], &[1, 1, u64::MAX - 8, 0], &[0, u64::MAX, 1]] {
        let mut g = Gradient::new(LimitConfig::DEFAULT);
        for (i, &rtt) in samples.iter().cycle().take(200).enumerate() {
            let busy = g.limit();
            g.on_sample(rtt, busy, i as u64 * 1_000_000);
            assert!(g.limit() > 0);
        }
    }
}

#[test]
fn gradient_grows_while_latency_is_flat_and_shrinks_when_it_rises() {
    // 200 запросов/с: отсчёт каждые 5 мс.
    let mut t = 0;
    let mut g = Gradient::new(LimitConfig {
        initial: 8,
        ..LimitConfig::DEFAULT
    });
    for _ in 0..500 {
        let l = g.limit();
        t += 5_000;
        g.on_sample(10_000, l, t);
    }
    let grown = g.limit();
    assert!(grown > 8, "limit did not grow: {grown}");
    // Задержка выросла вчетверо и держится 30 с (как перегрузка процессора
    // в замере на сервере): предел падает и не дорастает обратно — долгая
    // средняя помнит задержку без перегрузки.
    for _ in 0..6000 {
        let l = g.limit();
        t += 5_000;
        g.on_sample(40_000, l, t);
    }
    assert!(
        g.limit() <= grown / 2,
        "limit did not shrink under sustained overload: {} vs {grown}",
        g.limit()
    );
    // Процессор простаивает — рост задержки предел не уменьшает.
    let mut slow = Gradient::new(LimitConfig {
        initial: 8,
        ..LimitConfig::DEFAULT
    });
    slow.set_cpu_idle(90);
    let mut t = 0;
    for _ in 0..200 {
        let l = slow.limit();
        t += 5_000;
        slow.on_sample(10_000, l, t);
    }
    let before = slow.limit();
    for _ in 0..200 {
        let l = slow.limit();
        t += 5_000;
        slow.on_sample(400_000, l, t);
    }
    assert!(
        slow.limit() >= before,
        "idle CPU: limit shrank {} -> {}",
        before,
        slow.limit()
    );
    // Мало запросов в работе — предел не растёт.
    let mut idle = Gradient::new(LimitConfig {
        initial: 8,
        ..LimitConfig::DEFAULT
    });
    for i in 0..500 {
        idle.on_sample(10_000, 1, i * 5_000);
    }
    assert_eq!(idle.limit(), 8);
    // Потеря — множитель 0,9, но не ниже min.
    let mut d = Gradient::new(LimitConfig {
        initial: 100,
        ..LimitConfig::DEFAULT
    });
    d.on_drop();
    assert_eq!(d.limit(), 90);
    for _ in 0..100 {
        d.on_drop();
    }
    assert_eq!(d.limit(), LimitConfig::DEFAULT.min);
}

#[test]
fn a_short_queue_of_cheap_requests_is_not_an_overload() {
    // Предел после `rtt` на свободной машине и потом `busy` на занятой.
    let after = |rtt: u64, busy: u64| {
        let mut g = Gradient::new(LimitConfig { max: 128, initial: 64, ..LimitConfig::DEFAULT });
        let mut t = 0;
        for i in 0..2_000 {
            t += 1_000;
            g.on_sample(if i < 100 { rtt } else { busy }, g.limit(), t);
        }
        g.limit()
    };
    // 64 соединения с запросом на 0,13 мс: ждут 4 мс, предел остаётся.
    assert!(after(130, 4_000) >= 64, "{}", after(130, 4_000));
    // Та же программа, но ждут уже 40 мс, и страница, ставшая втрое медленнее.
    assert!(after(130, 40_000) <= 8, "{}", after(130, 40_000));
    assert!(after(50_000, 150_000) <= 16, "{}", after(50_000, 150_000));
}

fn cfg(limit: u32) -> Config {
    Config {
        limit: LimitConfig {
            min: limit,
            max: limit,
            initial: limit,
            ..LimitConfig::DEFAULT
        },
        queue_len: 4,
        queue_wait_us: 1000,
        upload_wait_us: 5000,
        min_share: 1,
        share_queue: true,
        breaker: BreakerConfig {
            failures: 3,
            open_min_us: 500,
            open_max_us: 2000,
        },
    }
}

#[test]
fn no_limits_without_pressure() {
    // Один адрес (офис за NAT) берёт весь предел, пока других нет.
    let mut c: Controller<u8> = Controller::new(cfg(8));
    for _ in 0..8 {
        assert!(matches!(c.admit(1, 0), Admit::Go(_)));
    }
}

#[test]
fn fair_share_under_pressure() {
    let mut c: Controller<u8> = Controller::new(cfg(4));
    for _ in 0..4 {
        assert!(matches!(c.admit(1, 0), Admit::Go(_)));
    }
    // Предел занят адресом 1, других нет: его запрос встаёт в очередь (доли нет).
    assert!(matches!(c.admit(1, 0), Admit::Queued(_)));
    // Пришёл адрес 2: он в очередь, а новые запросы адреса 1 — сверх доли.
    assert!(matches!(c.admit(2, 0), Admit::Queued(_)));
    assert_eq!(
        c.admit(1, 0),
        Admit::Reject {
            reason: Reason::Share,
            retry_after_s: 1
        }
    );
}

#[test]
fn share_counts_the_queue() {
    // Предел 4, очередь 4, два адреса: доля ⌈8 / 2⌉ = 4. Каждый держит по
    // 4 запроса (2 в работе и 2 в очереди) без отказов — по прежнему
    // правилу (⌈4 / 2⌉ = 2) вторая пара получила бы 503 при свободной очереди.
    let mut c: Controller<u8> = Controller::new(cfg(4));
    for _ in 0..4 {
        for a in [1, 2] {
            assert!(matches!(c.admit(a, 0), Admit::Go(_) | Admit::Queued(_)));
        }
    }
    assert_eq!((c.inflight(), c.queued()), (4, 4));
    assert_eq!(
        c.admit(1, 0),
        Admit::Reject {
            reason: Reason::Share,
            retry_after_s: 1
        }
    );
}

#[test]
fn full_queue_displaces_the_heaviest_address() {
    let mut c: Controller<u8> = Controller::new(Config {
        min_share: 100,
        queue_len: 2,
        ..cfg(1)
    });
    let Admit::Go(_) = c.admit(1, 0) else {
        panic!()
    };
    let Admit::Queued(_) = c.admit(1, 0) else {
        panic!()
    };
    let Admit::Queued(newest) = c.admit(1, 0) else {
        panic!()
    };
    // Очередь полна адресом 1 (3 запроса), адрес 2 без запросов: снят новейший у 1.
    let Admit::Queued(_) = c.admit(2, 0) else {
        panic!()
    };
    assert_eq!(c.take_woken(), vec![newest]);
    assert_eq!(c.poll(newest, 0), Wait::Expired);
}

#[test]
fn queue_prefers_less_loaded_address_and_expires() {
    let mut c: Controller<u8> = Controller::new(Config {
        min_share: 8,
        ..cfg(2)
    });
    let Admit::Go(a) = c.admit(1, 0) else {
        panic!()
    };
    let Admit::Go(_) = c.admit(2, 0) else {
        panic!()
    };
    let Admit::Queued(q1) = c.admit(1, 0) else {
        panic!()
    };
    let Admit::Queued(q3) = c.admit(3, 0) else {
        panic!()
    };
    c.finish(a, 10, Outcome::Ok { rtt_us: 100 });
    // У адреса 3 в работе ничего, у адреса 1 освободилось одно: равенство — давний (q1).
    assert_eq!(c.poll(q1, 10), Wait::Go);
    assert_eq!(c.poll(q3, 10), Wait::Pending);
    assert_eq!(c.poll(q3, 2000), Wait::Expired);
}

#[test]
fn breaker_opens_and_probes() {
    let mut c: Controller<u8> = Controller::new(cfg(4));
    for who in [1, 2, 3] {
        let Admit::Go(t) = c.admit(who, 0) else {
            panic!()
        };
        c.finish(t, 0, Outcome::Failed);
    }
    assert!(matches!(c.breaker(), BreakerState::Open { .. }));
    assert!(matches!(
        c.admit(2, 100),
        Admit::Reject {
            reason: Reason::Breaker,
            ..
        }
    ));
    let Admit::Go(probe) = c.admit(2, 600) else {
        panic!("no probe")
    };
    assert!(matches!(
        c.admit(3, 600),
        Admit::Reject {
            reason: Reason::Breaker,
            ..
        }
    ));
    c.finish(probe, 700, Outcome::Ok { rtt_us: 100 });
    assert!(matches!(c.breaker(), BreakerState::Closed { .. }));
}

/// Двое, чьи запросы ломают программу, не забирают каждую пробу: сначала её
/// ждут от того, кому программа отвечала.
#[test]
fn the_probe_goes_first_to_an_address_that_was_answered() {
    let mut c: Controller<u8> = Controller::new(cfg(4));
    let go = |a: Admit| match a {
        Admit::Go(t) => t,
        other => panic!("{other:?}"),
    };
    let t = go(c.admit(3, 0));
    c.finish(t, 0, Outcome::Ok { rtt_us: 100 });
    for who in [1, 2, 4] {
        let t = go(c.admit(who, 0));
        c.finish(t, 0, Outcome::Failed);
    }
    let refused = |a: Admit| matches!(a, Admit::Reject { reason: Reason::Breaker, .. });
    assert!(refused(c.admit(1, 600)) && refused(c.admit(2, 600)));
    let t = go(c.admit(3, 700));
    c.finish(t, 800, Outcome::Ok { rtt_us: 100 });
    assert!(matches!(c.breaker(), BreakerState::Closed { .. }));
    // Знакомый не пришёл — проба любому, ждать без конца нельзя.
    for who in [1, 2, 4] {
        let t = go(c.admit(who, 1000));
        c.finish(t, 1000, Outcome::Failed);
    }
    assert!(refused(c.admit(1, 2000)));
    go(c.admit(1, 600_000));
}

#[test]
fn a_restarted_upstream_closes_the_breaker() {
    let (mut c, old) = opened_with_old_request();
    assert!(c.recovered());
    // Сразу все, а не один пробный.
    let (Admit::Go(a), Admit::Go(b)) = (c.admit(1, 10), c.admit(2, 10)) else {
        panic!("refused after the restart")
    };
    // Ошибка запроса к прежнему экземпляру ни о чём не говорит.
    c.finish(old, 20, Outcome::Failed);
    assert_eq!(c.breaker(), BreakerState::Closed { failures: 0 });
    c.finish(a, 20, Outcome::Failed);
    assert_eq!(c.breaker(), BreakerState::Closed { failures: 1 });
    c.finish(b, 20, Outcome::Ok { rtt_us: 10 });
    // Закрытый не трогает: ошибки другого экземпляра продолжают счёт.
    assert!(!c.recovered());
}

#[test]
fn breaker_ignores_errors_from_one_address() {
    // С9: один адрес своими ошибками не закрывает апстрим для остальных.
    let mut c: Controller<u8> = Controller::new(cfg(4));
    for _ in 0..10 {
        let Admit::Go(t) = c.admit(1, 0) else {
            panic!()
        };
        c.finish(t, 0, Outcome::Failed);
    }
    assert!(
        matches!(c.breaker(), BreakerState::Closed { .. }),
        "{:?}",
        c.breaker()
    );
    // Второго мало, ошибка третьего подтверждает серию.
    for who in [2, 3] {
        assert!(matches!(c.breaker(), BreakerState::Closed { .. }), "{who}");
        let Admit::Go(t) = c.admit(who, 0) else {
            panic!()
        };
        c.finish(t, 0, Outcome::Failed);
    }
    assert!(
        matches!(c.breaker(), BreakerState::Open { .. }),
        "{:?}",
        c.breaker()
    );
}

/// Автомат открыт тремя ошибками в момент 0 (пауза 500 мкс), при этом
/// запрос `old` пущен до открытия и ещё в работе.
fn opened_with_old_request() -> (Controller<u8>, wsos_control::Ticket) {
    let mut c: Controller<u8> = Controller::new(cfg(8));
    let Admit::Go(old) = c.admit(9, 0) else {
        panic!()
    };
    for who in [1, 2, 3] {
        let Admit::Go(t) = c.admit(who, 0) else {
            panic!()
        };
        c.finish(t, 0, Outcome::Failed);
    }
    assert!(matches!(c.breaker(), BreakerState::Open { until: 500, .. }));
    (c, old)
}

const LATE: [Outcome; 2] = [Outcome::Ok { rtt_us: 100 }, Outcome::Failed];

#[test]
fn opening_refuses_the_queue_and_lets_the_probe_start() {
    let mut c: Controller<u8> = Controller::new(cfg(4));
    let running: Vec<_> = (1..=4)
        .map(|a| match c.admit(a, 0) {
            Admit::Go(t) => t,
            other => panic!("{other:?}"),
        })
        .collect();
    let queued: Vec<_> = (5..=7)
        .map(|a| match c.admit(a, 0) {
            Admit::Queued(t) => t,
            other => panic!("{other:?}"),
        })
        .collect();
    // Первые ошибки освобождают места двум ждущим, третья открывает автомат.
    for &t in &running[..3] {
        c.finish(t, 10, Outcome::Failed);
    }
    assert!(matches!(c.breaker(), BreakerState::Open { .. }));
    assert_eq!(c.queued(), 0);
    let last = *queued.last().unwrap();
    assert!(c.take_woken().contains(&last));
    // Освободившиеся места до конца паузы никому не достаются.
    c.finish(running[3], 20, Outcome::Ignore);
    assert_eq!(c.poll(last, 20), Wait::Refused { retry_after_s: 1 });
    assert_eq!(c.poll(last, 20), Wait::Expired);
    // Очереди нет — после паузы проба идёт сразу.
    assert!(matches!(c.admit(8, 600), Admit::Go(_)));
}

#[test]
fn late_results_do_not_move_an_open_breaker() {
    for late in LATE {
        let (mut c, old) = opened_with_old_request();
        let before = c.breaker();
        c.finish(old, 100, late);
        assert_eq!(c.breaker(), before, "{late:?}");
    }
}

#[test]
fn only_the_probe_decides_recovery() {
    for late in LATE {
        let (mut c, old) = opened_with_old_request();
        let Admit::Go(probe) = c.admit(3, 600) else {
            panic!("no probe")
        };
        let before = c.breaker();
        c.finish(old, 650, late);
        assert_eq!(c.breaker(), before, "{late:?}");
        assert!(matches!(c.admit(4, 660), Admit::Reject { .. }));
        c.finish(probe, 700, Outcome::Ok { rtt_us: 100 });
        assert_eq!(c.breaker(), BreakerState::Closed { failures: 0 });
    }
}

#[test]
fn late_failure_after_recovery_is_not_counted() {
    let (mut c, old) = opened_with_old_request();
    let Admit::Go(probe) = c.admit(3, 600) else {
        panic!("no probe")
    };
    c.finish(probe, 700, Outcome::Ok { rtt_us: 100 });
    c.finish(old, 800, Outcome::Failed);
    assert_eq!(c.breaker(), BreakerState::Closed { failures: 0 });
}

#[test]
fn shorter_wait_wakes_the_queue() {
    let mut c: Controller<u8> = Controller::new(cfg(1));
    let Admit::Go(_) = c.admit(1, 0) else {
        panic!()
    };
    let Admit::Queued(q) = c.admit(2, 0) else {
        panic!()
    };
    c.set_queue_wait_us(2000);
    assert!(c.take_woken().is_empty(), "a longer wait needs no wakeup");
    c.set_queue_wait_us(300);
    assert_eq!(c.take_woken(), vec![q]);
    assert_eq!(c.next_expiry(), Some(300));
    assert_eq!(c.poll(q, 301), Wait::Expired);
}

fn go(a: Admit) -> wsos_control::Ticket {
    match a {
        Admit::Go(t) => t,
        other => panic!("{other:?}"),
    }
}

#[test]
fn slow_uploads_leave_places_to_the_rest() {
    let mut c: Controller<u8> = Controller::new(cfg(8));
    // Один адрес шлёт тела по капле: в работе — четверть предела, остальные
    // ждут, и это не нагрузка.
    let first = go(c.admit_upload(1, 0));
    go(c.admit_upload(1, 0));
    let Admit::Queued(third) = c.admit_upload(1, 0) else {
        panic!()
    };
    assert!(!c.under_pressure());
    // Второй адрес берёт вторую четверть, третий ждёт.
    go(c.admit_upload(2, 0));
    go(c.admit_upload(2, 0));
    let Admit::Queued(other) = c.admit_upload(3, 0) else {
        panic!()
    };
    // Обычным запросам — вся другая половина, даже от тех же адресов.
    for a in [1, 2, 3, 4] {
        go(c.admit(a, 0));
    }
    assert!(matches!(c.admit(4, 0), Admit::Queued(_)));
    // Обычный запрос ждёт недолго, загрузка — дольше.
    c.pump(1001);
    assert_eq!((c.queued(), c.next_expiry()), (2, Some(5000)));
    // Тело пришло: место загрузок освободилось, предел занят обычными.
    c.received(first, 1001);
    assert_eq!(c.poll(third, 1001), Wait::Pending);
    c.finish(first, 1001, Outcome::Ignore);
    // Первым — адрес, у которого в работе меньше.
    assert_eq!(c.poll(other, 1001), Wait::Go);
    assert_eq!(c.poll(third, 1001), Wait::Pending);
}

#[test]
fn held_uploads_do_not_close_a_shrunk_limit() {
    let mut c: Controller<u8> = Controller::new(Config {
        limit: LimitConfig {
            min: 2,
            max: 8,
            initial: 8,
            ..LimitConfig::DEFAULT
        },
        ..cfg(8)
    });
    for a in [1, 1, 2, 2] {
        go(c.admit_upload(a, 0));
    }
    // Ошибки опускают предел ниже числа загрузок, что уже идут.
    while c.limit() > 2 {
        let t = go(c.admit(3, 0));
        c.finish(t, 0, Outcome::Failed);
        let t = go(c.admit(3, 0));
        c.finish(t, 0, Outcome::Ok { rtt_us: 100 });
        assert!(c.inflight() == 4);
    }
    go(c.admit(3, 0));
}

#[test]
fn slow_upload_does_not_hold_the_probe() {
    let mut c: Controller<u8> = Controller::new(cfg(4));
    for i in 0..3 {
        let t = go(c.admit(i, 0));
        c.finish(t, 0, Outcome::Failed);
    }
    assert!(matches!(c.breaker(), BreakerState::Open { .. }));
    let slow = go(c.admit_upload(1, 600));
    assert!(matches!(c.admit_upload(2, 600), Admit::Reject { .. }));
    let probe = go(c.admit(2, 600));
    assert!(matches!(c.admit(3, 600), Admit::Reject { .. }));
    // Загрузка ушла, не сказав ничего: проба идёт дальше.
    c.finish(slow, 700, Outcome::Ignore);
    assert!(matches!(c.admit(3, 700), Admit::Reject { .. }));
    c.finish(probe, 700, Outcome::Ok { rtt_us: 100 });
    assert!(matches!(c.breaker(), BreakerState::Closed { .. }));
}

/// Предел просел, а места заняли долгие запросы: никто не заканчивает, учиться
/// не на чем. Процессор свободен — очередь возвращает предел к начальному, но
/// не выше, и успевает до своего срока.
#[test]
fn a_standing_queue_brings_a_shrunk_limit_back() {
    let shrunk = |idle: u8| {
        let mut cfg = Config::DEFAULT;
        (cfg.limit.min, cfg.limit.initial, cfg.limit.max) = (8, 64, 128);
        let mut c: Controller<u8> = Controller::new(cfg);
        c.set_cpu_idle(0);
        let mut now = 0;
        // Перегрузка: задержка растёт, пока предел не упадёт до наименьшего.
        while c.limit() > 8 {
            now += 1_000;
            let Admit::Go(t) = c.admit(1, now) else { panic!() };
            let more: Vec<_> = (0..40)
                .filter_map(|_| match c.admit(1, now) {
                    Admit::Go(t) | Admit::Queued(t) => Some(t),
                    _ => None,
                })
                .collect();
            c.finish(t, now, Outcome::Ok { rtt_us: now * 10 });
            more.into_iter().rev().for_each(|t| c.finish(t, now, Outcome::Ignore));
        }
        c.set_cpu_idle(idle);
        (c, now)
    };
    let stand = |c: &mut Controller<u8>, start: u64| {
        let tickets: Vec<_> = (0..70)
            .map(|_| match c.admit(1, start) {
                Admit::Go(t) | Admit::Queued(t) => t,
                r => panic!("{r:?}"),
            })
            .collect();
        c.pump(start);
        c.take_woken();
        // Будят только тех, кому есть что узнать: таймер — у первого в очереди.
        let mut now = start;
        while let Some(at) = tickets.iter().filter_map(|&t| c.next_wake(t)).min() {
            if at > start + 1_900_000 {
                break;
            }
            now = at;
            c.pump(now);
        }
        (c.limit(), c.inflight(), now - start)
    };
    let (mut c, now) = shrunk(90);
    let (limit, inflight, took) = stand(&mut c, now);
    assert_eq!((limit, inflight), (64, 64), "after {took} us");
    // Процессор занят: предел прав, лишние ждут.
    let (mut c, now) = shrunk(5);
    assert_eq!(stand(&mut c, now).0, 8);
    // Программа отвечает ошибками: больше запросов ей не нужно.
    let (mut c, now) = shrunk(90);
    let Admit::Go(t) = c.admit(1, now) else { panic!() };
    c.finish(t, now, Outcome::Failed);
    assert_eq!(stand(&mut c, now).0, 8);
}
