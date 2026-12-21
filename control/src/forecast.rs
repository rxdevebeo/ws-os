//! Оценка прогноза (этап 8): управляющий процесс присылает прогноз нагрузки
//! (запросов в секунду) и задержки (p95) на следующее окно метрик; когда
//! окно закрывается, ядро сравнивает прогноз с фактом и с базовым уровнем —
//! «как в прошлом окне» (наивный прогноз). Прогнозу дают управлять
//! ([`Scorer::qualified`]), только если на последних [`QUALIFY_WINDOWS`]
//! окнах он был у каждого окна и его средняя ошибка по обеим величинам не
//! больше [`QUALIFY_RATIO_PCT`]% ошибки базового уровня.
//!
//! Целые числа: запросы в секунду — в тысячных, задержка — в мкс.

use alloc::collections::VecDeque;

/// Прогноз на окно `window` (номер окна метрик).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Forecast {
    pub window: u64,
    pub rps_milli: u64,
    pub p95_us: u64,
}

/// Итог окна: ошибки прогноза и базового уровня (если они были).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Outcome {
    pub window: u64,
    pub rps_milli: u64,
    pub p95_us: u64,
    pub forecast: Option<(u64, u64)>,
    pub baseline: Option<(u64, u64)>,
}

/// Окон в оценке (по 10 с — 10 минут).
pub const QUALIFY_WINDOWS: usize = 60;
/// Ошибка прогноза — не больше этой доли ошибки базового уровня, %.
pub const QUALIFY_RATIO_PCT: u64 = 90;
const PENDING: usize = 16;

#[derive(Debug, Clone, Default)]
pub struct Scorer {
    pending: VecDeque<Forecast>,
    last: Option<(u64, u64)>,
    /// Последние окна: (ошибка прогноза rps, p95; ошибка базы rps, p95);
    /// `None` — прогноза к окну не было.
    recent: VecDeque<Option<[u64; 4]>>,
    pub windows: u64,
    pub forecasts_scored: u64,
}

impl Scorer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Прогноз на будущее окно (более раннее — на то же окно — заменяется).
    pub fn submit(&mut self, f: Forecast) {
        self.pending.retain(|p| p.window != f.window);
        if self.pending.len() >= PENDING {
            self.pending.pop_front();
        }
        self.pending.push_back(f);
    }

    /// Есть ли прогноз на окно `window`.
    pub fn has(&self, window: u64) -> bool {
        self.pending.iter().any(|p| p.window == window)
    }

    /// Окно `window` закрылось с фактом `rps_milli`, `p95_us`.
    pub fn close(&mut self, window: u64, rps_milli: u64, p95_us: u64) -> Outcome {
        self.windows += 1;
        let forecast = self
            .pending
            .iter()
            .find(|p| p.window == window)
            .map(|p| (p.rps_milli, p.p95_us));
        self.pending.retain(|p| p.window > window);
        let baseline = self.last;
        self.last = Some((rps_milli, p95_us));
        let errors = match (forecast, baseline) {
            (Some(f), Some(b)) => {
                self.forecasts_scored += 1;
                Some([
                    f.0.abs_diff(rps_milli),
                    f.1.abs_diff(p95_us),
                    b.0.abs_diff(rps_milli),
                    b.1.abs_diff(p95_us),
                ])
            }
            _ => None,
        };
        if self.recent.len() >= QUALIFY_WINDOWS {
            self.recent.pop_front();
        }
        self.recent.push_back(errors);
        Outcome {
            window,
            rps_milli,
            p95_us,
            forecast,
            baseline,
        }
    }

    /// Суммы ошибок за последние окна: [прогноз rps, p95, база rps, p95] и
    /// число окон с прогнозом.
    pub fn errors(&self) -> ([u64; 4], usize) {
        let mut sum = [0u64; 4];
        let mut n = 0;
        for e in self.recent.iter().flatten() {
            for k in 0..4 {
                sum[k] = sum[k].saturating_add(e[k]);
            }
            n += 1;
        }
        (sum, n)
    }

    /// Прогноз стабильно лучше базового уровня: окон в оценке
    /// `QUALIFY_WINDOWS`, у каждого прогноз, и по обеим величинам средняя
    /// ошибка не больше `QUALIFY_RATIO_PCT`% ошибки базы.
    pub fn qualified(&self) -> Result<(), &'static str> {
        if self.recent.len() < QUALIFY_WINDOWS {
            return Err("too few windows to judge the forecast");
        }
        let (sum, n) = self.errors();
        if n < QUALIFY_WINDOWS {
            return Err("forecast missing for some windows");
        }
        let better = |f: u64, b: u64| f.saturating_mul(100) <= b.saturating_mul(QUALIFY_RATIO_PCT);
        if !better(sum[0], sum[2]) || !better(sum[1], sum[3]) {
            return Err("forecast is not better than the baseline");
        }
        // База без ошибки (простой: 0 запросов и p95 0 во всех окнах) — судить
        // не по чему: прежде `0 <= 0` квалифицировал постоянный прогноз 0
        // (аудит 2026-12-17, P2-H4).
        if sum[2] == 0 || sum[3] == 0 {
            return Err("the baseline made no error: nothing to judge the forecast by");
        }
        Ok(())
    }
}
