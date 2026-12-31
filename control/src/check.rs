//! Проверка [`Controller`] на случайных последовательностях операций для
//! фаззера и тестов. Байты входа — операции над четырьмя адресами с малыми
//! пределами; после каждой операции проверяются инварианты, а билеты
//! сверяются с независимым учётом (какие в работе, какие в очереди и с
//! какого момента). Расхождение — паника с описанием.
//!
//! Инварианты:
//! - новый запрос идёт к приложению только при свободном месте и пустой
//!   очереди; в работе не больше предела на момент допуска;
//! - загрузок (тело ещё идёт от клиента) в счёт предела — не больше половины,
//!   от адреса — не больше четверти; обычные запросы их очереди не ждут;
//! - очередь не длиннее `queue_len`, запрос в ней не дольше `queue_wait_us`;
//! - контур работает без простоя: после `pump` свободное место и пустая
//!   очередь не бывают одновременно с ждущими;
//! - отказ по доле — только под нагрузкой и только если адрес занял долю;
//!   без нагрузки отказов (кроме автомата) нет;
//! - из очереди первым идёт адрес с наименьшим числом запросов в работе;
//! - предел в границах `min..=max`; открытый автомат отказывает всем;
//!   `failures` ошибок подряд открывают его.

use crate::{
    Admit, BreakerConfig, BreakerState, Config, Controller, LimitConfig, Outcome, Reason, Ticket,
    Wait,
};
use alloc::vec::Vec;

struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Where {
    Running,
    Queued(u64),
}

pub fn run(data: &[u8]) {
    let mut inp = Input(data);
    let (Some(a), Some(b), Some(c)) = (inp.byte(), inp.byte(), inp.byte()) else {
        return;
    };
    let min = u32::from(a % 4) + 1;
    let cfg = Config {
        limit: LimitConfig {
            min,
            max: min + u32::from(b % 8),
            initial: min + u32::from(b % 3),
            ..LimitConfig::DEFAULT
        },
        queue_len: usize::from(c % 5),
        queue_wait_us: 1000 + u64::from(c / 5) * 100,
        upload_wait_us: 3000 + u64::from(c / 5) * 100,
        min_share: u32::from(a / 4 % 3),
        share_queue: a / 12 % 2 == 0,
        breaker: BreakerConfig {
            failures: u32::from(b / 8 % 4) + 1,
            open_min_us: 500,
            open_max_us: 4000,
        },
    };
    let mut ctl: Controller<u8> = Controller::new(cfg);
    let mut model: Vec<Entry> = Vec::new();
    let mut now: u64 = 0;
    let mut consecutive_failures = 0u32;
    // Адреса ошибок серии: автомат открывается только от двух разных (С9).
    let mut fail_addrs: Vec<u8> = Vec::new();
    // Пущенные до последнего открытия автомата: их итоги его не меняют.
    let mut stale: Vec<Ticket> = Vec::new();

    while let Some(op) = inp.byte() {
        let arg = inp.byte().unwrap_or(0);
        // Полнота пробуждений: билет, ушедший из очереди не по воле своей
        // задачи (пущен, снят по сроку, вытеснен), должен быть среди
        // `take_woken` — иначе задача проспала бы до своего таймера.
        let queued_before: Vec<Ticket> = model
            .iter()
            .filter(|m| matches!(m.2, Where::Queued(_)))
            .map(|m| m.0)
            .collect();
        let mut finished: Option<Ticket> = None;
        match op % 7 {
            // Новый запрос.
            0 | 1 => {
                let addr = arg % 4;
                let upload = arg / 4 % 3 == 0;
                let pressure = ctl.under_pressure();
                // Доля — независимо от контроллера, по учёту билетов.
                let held = model.iter().filter(|m| m.1 == addr).count() as u32;
                let mut active: Vec<u8> = model.iter().map(|m| m.1).collect();
                active.push(addr);
                active.sort_unstable();
                active.dedup();
                let share = (ctl.limit()
                    + if cfg.share_queue {
                        cfg.queue_len as u32
                    } else {
                        0
                    })
                .div_ceil(active.len() as u32)
                .max(cfg.min_share);
                assert_eq!(ctl.share(addr), share, "share for {addr}");
                let others = model.iter().any(|m| m.1 != addr);
                // Вытеснение из полной очереди — независимо: самый нагруженный
                // адрес в очереди (при равенстве — с самым новым билетом), если
                // у него больше чем на один запрос больше, чем у `addr`.
                let queued_now: Vec<&Entry> = model
                    .iter()
                    .filter(|m| matches!(m.2, Where::Queued(_)) && m.3 == upload)
                    .collect();
                let full = cfg.queue_len > 0 && queued_now.len() >= cfg.queue_len;
                let load = |a: u8| model.iter().filter(|m| m.1 == a).count() as u32;
                let victim = if full {
                    queued_now
                        .iter()
                        .max_by_key(|m| (load(m.1), m.0))
                        .map(|m| m.1)
                        .filter(|&v| load(v) > held + 1)
                        .and_then(|v| queued_now.iter().filter(|m| m.1 == v).map(|m| m.0).max())
                } else {
                    None
                };
                let queue_full = queued_now.len() >= cfg.queue_len;
                let free = room(&model, ctl.limit(), addr, upload);
                let breaker_open =
                    matches!(ctl.breaker(), BreakerState::Open { until, .. } if now < until);
                let result = match upload {
                    true => ctl.admit_upload(addr, now),
                    false => ctl.admit(addr, now),
                };
                // Под нагрузкой адрес, занявший долю, обязан получить отказ.
                if pressure && others && held >= share && !breaker_open {
                    assert!(
                        matches!(
                            result,
                            Admit::Reject {
                                reason: Reason::Share | Reason::Breaker,
                                ..
                            }
                        ),
                        "addr {addr} holds {held} >= share {share} under pressure, got {result:?}"
                    );
                }
                match result {
                    Admit::Go(t) => {
                        assert!(!breaker_open, "admitted while breaker open");
                        assert!(free, "Go over limit, upload {upload}");
                        assert!(
                            upload
                                || !model.iter().any(|m| matches!(m.2, Where::Queued(_)) && !m.3)
                                || queue_expired(&model, now, &cfg),
                            "Go while others queued"
                        );
                        model.push((t, addr, Where::Running, upload));
                    }
                    Admit::Queued(t) => {
                        assert!(!breaker_open);
                        if full {
                            let v = victim.unwrap_or_else(|| {
                                panic!("queued into a full queue without displacement")
                            });
                            model.retain(|m| m.0 != v);
                            assert_eq!(
                                ctl.poll(v, now),
                                Wait::Expired,
                                "displaced {v:?} still known"
                            );
                        }
                        model.push((t, addr, Where::Queued(now), upload));
                    }
                    Admit::Reject {
                        reason,
                        retry_after_s,
                    } => {
                        assert!(retry_after_s >= 1);
                        match reason {
                            Reason::Share => {
                                assert!(others, "share reject for a lone address");
                                assert!(
                                    pressure || ctl.under_pressure(),
                                    "share reject without pressure"
                                );
                                assert!(held >= share, "share reject: held {held} < share {share}");
                            }
                            Reason::QueueFull => {
                                assert!(
                                    queue_full,
                                    "queue not full: {}",
                                    ctl.queued()
                                );
                                assert!(
                                    victim.is_none(),
                                    "queue full but {victim:?} could be displaced"
                                );
                            }
                            Reason::Breaker => {}
                            Reason::Expired => panic!("admit cannot expire"),
                        }
                    }
                }
            }
            // Завершение запроса (в работе или снятие из очереди).
            2 => {
                if model.is_empty() {
                    continue;
                }
                let i = usize::from(arg) % model.len();
                let (t, who, w, _) = model.remove(i);
                finished = Some(t);
                let outcome = match arg % 3 {
                    0 => Outcome::Ok {
                        rtt_us: 100 + u64::from(arg) * 10,
                    },
                    1 => Outcome::Failed,
                    _ => Outcome::Ignore,
                };
                let late = stale.contains(&t);
                stale.retain(|&s| s != t);
                if w == Where::Running && !late {
                    match outcome {
                        Outcome::Ok { .. } => {
                            consecutive_failures = 0;
                            fail_addrs.clear();
                        }
                        Outcome::Failed => {
                            consecutive_failures += 1;
                            if !fail_addrs.contains(&who) {
                                fail_addrs.push(who);
                            }
                        }
                        Outcome::Ignore => {}
                    }
                }
                let before = ctl.breaker();
                ctl.finish(t, now, outcome);
                if late {
                    assert_eq!(ctl.breaker(), before, "late {outcome:?} moved the breaker");
                }
                if ctl.breaker() != before && matches!(ctl.breaker(), BreakerState::Open { .. }) {
                    // Открылся: вся очередь снята с отказом, никто не пущен.
                    stale.clear();
                    model.retain(|m| {
                        if m.2 == Where::Running {
                            stale.push(m.0);
                            return true;
                        }
                        let w = ctl.poll(m.0, now);
                        assert!(matches!(w, Wait::Refused { .. }), "{:?} is {w:?}", m.0);
                        assert_eq!(ctl.poll(m.0, now), Wait::Expired, "refused twice");
                        false
                    });
                }
                if w == Where::Running
                    && !late
                    && outcome == Outcome::Failed
                    && consecutive_failures >= cfg.breaker.failures
                    && fail_addrs.len() >= crate::WITNESSES
                {
                    assert!(
                        matches!(ctl.breaker(), BreakerState::Open { .. })
                            || !matches!(before, BreakerState::Closed { .. }),
                        "{consecutive_failures} failures did not open the breaker: {:?}",
                        ctl.breaker()
                    );
                }
                if matches!(ctl.breaker(), BreakerState::Open { .. }) {
                    consecutive_failures = 0;
                    fail_addrs.clear();
                }
            }
            // Время идёт; простой процессора меняется.
            3 => {
                now += u64::from(arg) * 20;
                ctl.set_cpu_idle(arg % 101);
            }
            // Тело пришло: запрос в работе становится обычным.
            4 => {
                if model.is_empty() {
                    continue;
                }
                let i = usize::from(arg) % model.len();
                ctl.received(model[i].0, now);
                if model[i].2 == Where::Running {
                    model[i].3 = false;
                }
            }
            // Апстрим поднялся заново.
            5 => {
                let open = !matches!(ctl.breaker(), BreakerState::Closed { .. });
                assert_eq!(ctl.recovered(), open);
                assert!(matches!(ctl.breaker(), BreakerState::Closed { .. }));
                if open {
                    let running = model.iter().filter(|m| m.2 == Where::Running).map(|m| m.0);
                    stale = running.collect();
                    consecutive_failures = 0;
                    fail_addrs.clear();
                }
            }
            // Опрос билета.
            _ => {
                if model.is_empty() {
                    continue;
                }
                let i = usize::from(arg) % model.len();
                let t = model[i].0;
                let w = ctl.poll(t, now);
                sync(&mut ctl, &mut model, now, &cfg);
                let after = model.iter().find(|m| m.0 == t).map(|m| m.2);
                match (w, after) {
                    (Wait::Go, Some(Where::Running))
                    | (Wait::Pending, Some(Where::Queued(_)))
                    | (Wait::Expired, None) => {}
                    _ => panic!("poll {t:?} = {w:?}, model {after:?}"),
                }
                continue;
            }
        }
        sync(&mut ctl, &mut model, now, &cfg);
        if !matches!(ctl.breaker(), BreakerState::Closed { .. }) {
            assert_eq!(ctl.queued(), 0, "queue while {:?}", ctl.breaker());
        }
        let woken = ctl.take_woken();
        for t in queued_before {
            let still = model
                .iter()
                .any(|m| m.0 == t && matches!(m.2, Where::Queued(_)));
            if !still && finished != Some(t) {
                assert!(woken.contains(&t), "{t:?} left the queue without a wakeup");
            }
        }
    }
}

type Entry = (Ticket, u8, Where, bool);

/// Есть ли место запросу адреса — по учёту билетов (`true` — загрузка).
fn room(model: &[Entry], limit: u32, addr: u8, upload: bool) -> bool {
    let running = || model.iter().filter(|m| m.2 == Where::Running);
    let uploads = running().filter(|m| m.3).count() as u32;
    let own = running().filter(|m| m.3 && m.1 == addr).count() as u32;
    let all = (limit / 2).max(1);
    let taken = running().count() as u32 - uploads + uploads.min(all);
    taken < limit && (!upload || (uploads < all && own < (all / 2).max(1)))
}

/// Есть ли в очереди только просроченные (их снимает `pump` до допуска).
fn queue_expired(model: &[Entry], now: u64, cfg: &Config) -> bool {
    let wait = cfg.queue_wait_us;
    model.iter().filter(|m| !m.3).all(|m| match m.2 {
        Where::Queued(since) => now.saturating_sub(since) > wait,
        Where::Running => true,
    })
}

/// Сверяет учёт с контроллером после `pump`: просроченные сняты, ждущие
/// продвинуты на свободные места, адрес продвинутого — с наименьшим числом
/// запросов в работе.
fn sync(ctl: &mut Controller<u8>, model: &mut Vec<Entry>, now: u64, cfg: &Config) {
    let limit = ctl.limit();
    let cfg_limit = ctl.gradient().config();
    assert!(
        limit >= cfg_limit.min && limit <= cfg_limit.max,
        "limit {limit} out of bounds"
    );
    // Просроченные — вон.
    model.retain(|m| match m.2 {
        Where::Queued(since) if m.3 => now.saturating_sub(since) <= cfg.upload_wait_us,
        Where::Queued(since) => now.saturating_sub(since) <= cfg.queue_wait_us,
        Where::Running => true,
    });
    ctl.pump(now);
    // Продвижение: пока есть место, из очереди уходит адрес с наименьшим
    // числом запросов в работе (при равенстве — давний).
    loop {
        let queued: Vec<usize> = (0..model.len())
            .filter(|&i| matches!(model[i].2, Where::Queued(_)))
            .filter(|&i| room(model, limit, model[i].1, model[i].3))
            .collect();
        if queued.is_empty() {
            break;
        }
        let load = |a: u8| {
            model
                .iter()
                .filter(|m| m.1 == a && m.2 == Where::Running)
                .count()
        };
        let best = queued
            .iter()
            .map(|&i| load(model[i].1))
            .min()
            .expect("queued");
        // Среди адресов с наименьшей нагрузкой — самый ранний билет.
        let i = *queued
            .iter()
            .filter(|&&i| load(model[i].1) == best)
            .min_by_key(|&&i| model[i].0)
            .expect("queued");
        model[i].2 = Where::Running;
    }
    let mut running: Vec<Ticket> = model
        .iter()
        .filter(|m| m.2 == Where::Running)
        .map(|m| m.0)
        .collect();
    let mut queued: Vec<Ticket> = model
        .iter()
        .filter(|m| matches!(m.2, Where::Queued(_)))
        .map(|m| m.0)
        .collect();
    running.sort();
    queued.sort();
    for t in &running {
        assert_eq!(
            ctl.poll(*t, now),
            Wait::Go,
            "ticket {t:?} should be running"
        );
    }
    for t in &queued {
        assert_eq!(
            ctl.poll(*t, now),
            Wait::Pending,
            "ticket {t:?} should be queued"
        );
    }
    assert_eq!(ctl.inflight(), running.len(), "inflight");
    assert_eq!(ctl.queued(), queued.len(), "queued");
    assert!(
        !model
            .iter()
            .any(|m| matches!(m.2, Where::Queued(_)) && room(model, limit, m.1, m.3)),
        "idle capacity with a queue"
    );
}
