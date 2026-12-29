//! Интерфейс управления (этап 8): параметры, которые может менять
//! управляющий процесс, журнал решений, откат и оценка прогноза. Логика —
//! в крейте `control` (`tuning`, `forecast`), здесь — значения в деле,
//! окна метрик и текст для файлов `/sys/wsos` (`user/files.rs`).
//!
//! Файлы:
//! - `/sys/wsos/metrics` — счётчики (как `/metrics`), с номером окна;
//! - `/sys/wsos/params` — чтение: параметры; запись (только управляющий
//!   процесс): строки `имя значение` — предложения;
//! - `/sys/wsos/forecast` — чтение: оценка прогноза; запись: строки
//!   `window=N rps=X p95_us=Y` — прогноз на окно N;
//! - `/sys/wsos/journal` — журнал решений;
//! - `/sys/wsos/history` — окна метрик CSV (для обучения моделей вне машины).
//!
//! Любая запись управляющего процесса — пульс; без пульса 15 с или при
//! выходе процесса параметры возвращаются к статическим значениям.

use crate::sync::IrqMutex;
use crate::{config, metrics, time};
use alloc::collections::VecDeque;
use alloc::string::String;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering};
use wsos_control::forecast::{Forecast, Scorer};
use wsos_control::tuning::{ParamSpec, Tuning, Verdict};

/// Параметры. Порядок — индексы [`P`].
static SPECS: &[ParamSpec] = &[
    ParamSpec {
        name: "gw_rate_per_ip",
        default: config::GATEWAY_REQUESTS_PER_SEC,
        min: 20,
        max: 2000,
        step: 100,
        cooldown_us: 10_000_000,
        unit: "requests/s",
    },
    ParamSpec {
        name: "gw_burst_per_ip",
        default: config::GATEWAY_REQUEST_BURST,
        min: 40,
        max: 4000,
        step: 200,
        cooldown_us: 10_000_000,
        unit: "requests",
    },
    ParamSpec {
        name: "gw_queue_wait_ms",
        default: 2000,
        min: 200,
        max: 10_000,
        step: 500,
        cooldown_us: 10_000_000,
        unit: "ms",
    },
    ParamSpec {
        name: "gw_limit_max",
        default: config::GATEWAY_SLOTS as u64,
        min: 4,
        max: config::GATEWAY_SLOTS as u64,
        step: 4,
        cooldown_us: 10_000_000,
        unit: "requests",
    },
    ParamSpec {
        name: "evict_idle_ms",
        default: config::EVICT_IDLE_MS,
        min: 250,
        max: 5000,
        step: 250,
        cooldown_us: 10_000_000,
        unit: "ms",
    },
];

#[derive(Clone, Copy)]
pub enum P {
    RatePerIp = 0,
    BurstPerIp = 1,
    QueueWaitMs = 2,
    LimitMax = 3,
    EvictIdleMs = 4,
}

/// Значения в деле (горячий путь читает без блокировки).
static VALUES: [AtomicU64; 5] = [
    AtomicU64::new(config::GATEWAY_REQUESTS_PER_SEC),
    AtomicU64::new(config::GATEWAY_REQUEST_BURST),
    AtomicU64::new(2000),
    AtomicU64::new(config::GATEWAY_SLOTS as u64),
    AtomicU64::new(config::EVICT_IDLE_MS),
];

pub fn get(p: P) -> u64 {
    VALUES[p as usize].load(Ordering::Relaxed)
}

/// Параметры с исходными значениями из манифеста (`gateway_*`); до
/// [`set_defaults`] — значения ядра.
static LIVE: IrqMutex<Option<&'static [ParamSpec]>> = IrqMutex::new("tuning specs", None);

fn specs() -> &'static [ParamSpec] {
    LIVE.lock().unwrap_or(SPECS)
}

/// Исходные значения из манифеста: к ним же возвращается откат. Вызывается
/// при запуске программ, до управляющего процесса. Границы манифест
/// проверяет теми же числами (`wsos_manifest::GATEWAY_RANGES`).
pub fn set_defaults(g: &wsos_manifest::GatewayLimits) {
    let mut v = SPECS.to_vec();
    let slots = config::gateway_slots() as u64;
    let limit = &mut v[P::LimitMax as usize];
    (limit.default, limit.max) = (slots, slots);
    for (p, value) in [
        (P::RatePerIp, g.rate_per_ip),
        (P::BurstPerIp, g.burst_per_ip),
        (P::QueueWaitMs, g.queue_wait_ms),
        (P::LimitMax, g.limit_max),
    ] {
        if let Some(value) = value {
            let s = &mut v[p as usize];
            // Выше потолка управляющего процесса — решение оператора (замер
            // с одного адреса): потолок поднимается до него, процесс двигает
            // значение только вниз от него.
            s.max = s.max.max(u64::from(value));
            s.default = u64::from(value).clamp(s.min, s.max);
        }
    }
    // Те же числа, что в прошлом выпуске, — тот же список: он живёт вечно.
    let live = specs();
    let v = if v == live {
        live
    } else {
        alloc::boxed::Box::leak(v.into_boxed_slice())
    };
    *LIVE.lock() = Some(v);
    with(|s| s.tuning.adopt(v));
    for (i, s) in v.iter().enumerate() {
        VALUES[i].store(s.default, Ordering::Relaxed);
    }
    crate::gateway::reconfigure(get(P::LimitMax) as u32, get(P::QueueWaitMs) * 1000);
}

/// Пульс без записи: 15 с.
const HEARTBEAT_TIMEOUT_US: u64 = 15_000_000;
/// Окон в истории: 12 часов по 10 с.
const HISTORY: usize = 4320;

/// Окно метрик входной точки.
#[derive(Clone, Copy)]
struct Row {
    window: u64,
    at_ms: u64,
    rps_milli: u64,
    p50_us: u64,
    p95_us: u64,
    p99_us: u64,
    limit: u64,
    cpu_idle: u64,
    forecast: Option<(u64, u64)>,
}

struct State {
    tuning: Tuning,
    scorer: Scorer,
    history: VecDeque<Row>,
    /// Номер открытого окна.
    window: u64,
    /// Когда оно открылось, мкс от загрузки.
    opened_us: u64,
    /// Управляющий процесс: режим (`None` — его нет).
    mode: Option<wsos_manifest::ControlMode>,
}

static STATE: IrqMutex<Option<State>> = IrqMutex::new("tuning", None);

fn with<R>(f: impl FnOnce(&mut State) -> R) -> R {
    let mut s = STATE.lock();
    let s = s.get_or_insert_with(|| State {
        tuning: Tuning::new(specs(), HEARTBEAT_TIMEOUT_US),
        scorer: Scorer::new(),
        history: VecDeque::new(),
        window: 0,
        opened_us: 0,
        mode: None,
    });
    f(s)
}

/// Значение параметра вступает в силу.
fn apply(i: usize, value: u64) {
    VALUES[i].store(value, Ordering::Relaxed);
    if i == P::QueueWaitMs as usize || i == P::LimitMax as usize {
        crate::gateway::reconfigure(get(P::LimitMax) as u32, get(P::QueueWaitMs) * 1000);
    }
}

fn verdict_text(v: &Verdict) -> String {
    match v {
        Verdict::Applied => String::from("applied"),
        Verdict::Shadow(why) => alloc::format!("shadow: {why}"),
        Verdict::Rejected(why) => alloc::format!("rejected: {why}"),
        Verdict::Rollback(why) => alloc::format!("rollback: {why}"),
    }
}

/// Управляющий процесс запущен в режиме `mode`.
pub fn control_started(mode: wsos_manifest::ControlMode) {
    with(|s| s.mode = Some(mode));
}

/// Управляющий процесс завершился: откат.
pub fn control_exited() {
    let changed = with(|s| {
        let c = s.tuning.lost(time::uptime_us());
        c.iter()
            .map(|&i| (i, s.tuning.value(i)))
            .collect::<alloc::vec::Vec<_>>()
    });
    for (i, v) in changed {
        log!(
            "tuning",
            "{}: back to {} (control process exited)",
            specs()[i].name,
            v
        );
        apply(i, v);
    }
}

/// Раз в секунду: откат без пульса.
pub async fn watch() {
    loop {
        crate::timer::sleep_ms(1000).await;
        let changed = with(|s| {
            let c = s.tuning.tick(time::uptime_us());
            c.iter()
                .map(|&i| (i, s.tuning.value(i)))
                .collect::<alloc::vec::Vec<_>>()
        });
        for (i, v) in changed {
            log!(
                "tuning",
                "{}: back to {} (no heartbeat)",
                specs()[i].name,
                v
            );
            apply(i, v);
        }
    }
}

/// Самая длинная запись в `/sys/wsos/params` и `/sys/wsos/forecast`, байт.
pub const WRITE_MAX: usize = 4096;
/// Строк за одну запись не больше: каждая — строка лога и ответа.
const LINES_MAX: usize = 64;

/// Запись управляющего процесса в `/sys/wsos/params`: строки `имя значение`.
/// Возвращает ответ (для лога) по каждой строке.
pub fn write_params(text: &str) -> String {
    let mut out = String::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(LINES_MAX)
    {
        let mut f = line.split_whitespace();
        let (Some(name), Some(value)) = (f.next(), f.next().and_then(|v| v.parse::<u64>().ok()))
        else {
            let _ = writeln!(out, "{line}: expected `name value`");
            continue;
        };
        let now = time::uptime_us();
        let (verdict, applied) = with(|s| {
            let Some(i) = s.tuning.index(name) else {
                return (None, None);
            };
            let active = match s.mode {
                Some(wsos_manifest::ControlMode::Active) => s.scorer.qualified(),
                _ => Err("shadow mode"),
            };
            let v = s.tuning.propose(i, value, now, active);
            (Some(v), (v == Verdict::Applied).then_some(i))
        });
        match verdict {
            None => {
                let _ = writeln!(out, "{name}: unknown parameter");
            }
            Some(v) => {
                log!("tuning", "{name} = {value}: {}", verdict_text(&v));
                let _ = writeln!(out, "{name} = {value}: {}", verdict_text(&v));
            }
        }
        if let Some(i) = applied {
            apply(i, value);
        }
    }
    out
}

/// Сколько после открытия окна принимается прогноз на него, мкс. Управляющий
/// процесс опрашивает метрики раз в секунду (`userland/js/control.js`) и
/// пишет прогноз на окно, как только увидит его номер.
const FORECAST_GRACE_US: u64 = 2_000_000;

/// Запись в `/sys/wsos/forecast`: строки `window=N rps=X p95_us=Y` (rps —
/// дробное с точкой).
pub fn write_forecast(text: &str) {
    for line in text.lines().take(LINES_MAX) {
        let (mut window, mut rps, mut p95) = (None, None, None);
        for kv in line.split_whitespace() {
            match kv.split_once('=') {
                Some(("window", v)) => window = v.parse::<u64>().ok(),
                Some(("rps", v)) => rps = milli(v),
                Some(("p95_us", v)) => p95 = milli(v).map(|m| m / 1000),
                _ => {}
            }
        }
        if let (Some(window), Some(rps_milli), Some(p95_us)) = (window, rps, p95) {
            with(|s| {
                let now = time::uptime_us();
                s.tuning.heartbeat(now);
                // Прогноз на открытое окно — только в его начале и один раз:
                // позже управляющий процесс уже видит факт окна в метриках и
                // «угадал» бы его, пройдя квалификацию без прогноза (аудит
                // 2026-12-17, P2-H4). Будущие окна — как прежде.
                let early = window == s.window
                    && now.saturating_sub(s.opened_us) <= FORECAST_GRACE_US
                    && !s.scorer.has(window);
                if window > s.window || early {
                    s.scorer.submit(Forecast {
                        window,
                        rps_milli,
                        p95_us,
                    });
                }
            });
            metrics::FORECASTS.inc();
        }
    }
}

/// Пульс (любая запись управляющего процесса).
pub fn heartbeat() {
    with(|s| s.tuning.heartbeat(time::uptime_us()));
}

/// `12.5` → 12500 (целыми: в ядре нет SSE). Дробь — до трёх знаков.
fn milli(v: &str) -> Option<u64> {
    let (int, frac) = v.split_once('.').unwrap_or((v, ""));
    if int.is_empty()
        || !int.bytes().all(|b| b.is_ascii_digit())
        || !frac.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let mut f = 0u64;
    for (k, b) in frac.bytes().take(3).enumerate() {
        f += u64::from(b - b'0') * [100, 10, 1][k];
    }
    int.parse::<u64>().ok()?.checked_mul(1000)?.checked_add(f)
}

/// 12500 → `12.500`.
fn decimal(m: u64) -> String {
    alloc::format!("{}.{:03}", m / 1000, m % 1000)
}

/// Окно метрик входной точки закрылось (раз в `METRICS_LOG_PERIOD_MS`).
pub fn window_closed(w: &wsos_web::latency::WindowSummary) {
    let rps_milli = w.rps_x10 * 100;
    let row = with(|s| {
        let window = s.window;
        s.window += 1;
        s.opened_us = time::uptime_us();
        let o = s.scorer.close(window, rps_milli, w.p95_us);
        let row = Row {
            window,
            at_ms: time::uptime_us() / 1000,
            rps_milli,
            p50_us: w.p50_us,
            p95_us: w.p95_us,
            p99_us: w.p99_us,
            limit: metrics::GW_LIMIT.get(),
            cpu_idle: metrics::CPU_IDLE_PCT.get(),
            forecast: o.forecast,
        };
        if s.history.len() >= HISTORY {
            s.history.pop_front();
        }
        s.history.push_back(row);
        let (sum, n) = s.scorer.errors();
        if n > 0 {
            metrics::FORECAST_MAE_RPS_MILLI.set(sum[0] / n as u64);
            metrics::FORECAST_MAE_P95_US.set(sum[1] / n as u64);
            metrics::BASELINE_MAE_RPS_MILLI.set(sum[2] / n as u64);
            metrics::BASELINE_MAE_P95_US.set(sum[3] / n as u64);
        }
        metrics::FORECAST_QUALIFIED.set(u64::from(s.scorer.qualified().is_ok()));
        row
    });
    metrics::GW_WINDOW.set(row.window + 1);
}

/// `/sys/wsos/params`.
pub fn params_text() -> String {
    with(|s| {
        let mut out = String::from("# name value static min max step cooldown_s unit\n");
        for (i, p) in specs().iter().enumerate() {
            let _ = writeln!(
                out,
                "{} {} {} {} {} {} {} {}",
                p.name,
                s.tuning.value(i),
                p.default,
                p.min,
                p.max,
                p.step,
                p.cooldown_us / 1_000_000,
                p.unit
            );
        }
        out
    })
}

/// `/sys/wsos/journal`.
pub fn journal_text() -> String {
    with(|s| {
        let mut out = String::from("# uptime_ms name from to verdict\n");
        for e in s.tuning.journal() {
            let _ = writeln!(
                out,
                "{} {} {} {} {}",
                e.at_us / 1000,
                specs()[e.param].name,
                e.from,
                e.to,
                verdict_text(&e.verdict)
            );
        }
        out
    })
}

/// `/sys/wsos/forecast`.
pub fn forecast_text() -> String {
    with(|s| {
        let (sum, n) = s.scorer.errors();
        let avg = |x: u64| if n == 0 { 0 } else { x / n as u64 };
        let mode = match s.mode {
            None => "none",
            Some(wsos_manifest::ControlMode::Shadow) => "shadow",
            Some(wsos_manifest::ControlMode::Active) => "active",
        };
        let mut out = String::new();
        let _ = writeln!(out, "next_window {}", s.window);
        let _ = writeln!(out, "mode {mode}");
        let _ = writeln!(out, "windows_scored {n}");
        let _ = writeln!(out, "forecast_mae_rps {}", decimal(avg(sum[0])));
        let _ = writeln!(out, "baseline_mae_rps {}", decimal(avg(sum[2])));
        let _ = writeln!(out, "forecast_mae_p95_us {}", avg(sum[1]));
        let _ = writeln!(out, "baseline_mae_p95_us {}", avg(sum[3]));
        let _ = writeln!(
            out,
            "qualified {}",
            match s.scorer.qualified() {
                Ok(()) => "yes",
                Err(why) => why,
            }
        );
        out
    })
}

/// `/sys/wsos/history`: последние `n` окон CSV.
pub fn history_csv(n: usize) -> String {
    with(|s| {
        let mut out = String::from(
            "window,uptime_ms,rps,p50_us,p95_us,p99_us,gw_limit,cpu_idle_pct,forecast_rps,forecast_p95_us\n",
        );
        let skip = s.history.len().saturating_sub(n);
        for r in s.history.iter().skip(skip) {
            let (fr, fp) = r.forecast.map_or((String::new(), String::new()), |(a, b)| {
                (decimal(a), alloc::format!("{b}"))
            });
            let _ = writeln!(
                out,
                "{},{},{},{},{},{},{},{},{fr},{fp}",
                r.window,
                r.at_ms,
                decimal(r.rps_milli),
                r.p50_us,
                r.p95_us,
                r.p99_us,
                r.limit,
                r.cpu_idle
            );
        }
        out
    })
}
