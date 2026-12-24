//! Адаптивный предел одновременных запросов к апстриму: Gradient (по
//! долгой и короткой задержке) с AIMD при потерях. Целые числа: в цели
//! ядра нет SSE, а плавающая точка программная.
//!
//! Идея Gradient: пока апстрим не перегружен, задержка держится около
//! долгосрочной; когда запросов слишком много, они ждут в очереди апстрима,
//! и короткая задержка растёт. Отношение долгой к короткой (градиент, от
//! 0,5 до 1) уменьшает предел; запас `√предел` даёт ему расти, пока
//! задержка не растёт. Ошибка или тайм-аут — умножение на `backoff`.
//!
//! Слабость Gradient: медленная зависимость приложения (база, внешний API)
//! тоже растит задержку, хотя приложение не перегружено, и предел зря
//! падает. У ядра есть сигнал, которого нет у обычного прокси, — загрузка
//! процессора: пока он простаивает больше `idle_pct`, рост задержки предел
//! не уменьшает (только потери).
//!
//! Предел учится на законченных запросах. Если он просел, а все места заняли
//! долгие запросы, учиться не на чём: его возвращает к начальному сама очередь
//! ([`Gradient::recover`]).

/// Настройки предела.
#[derive(Debug, Clone, Copy)]
pub struct LimitConfig {
    pub min: u32,
    pub max: u32,
    pub initial: u32,
    /// Допуск роста задержки, %: при 150 задержка в 1,5 раза выше долгой
    /// ещё не уменьшает предел.
    pub tolerance_pct: u64,
    /// Ещё столько задержки сверх допуска предел не уменьшает, мкс.
    pub slack_us: u64,
    /// Доля нового значения при сглаживании, %.
    pub smoothing_pct: u64,
    /// Множитель при потере (ошибка, тайм-аут), %.
    pub backoff_pct: u64,
    /// Постоянная времени, с которой долгая средняя задержки растёт, мкс.
    /// Вниз она идёт сразу (к меньшей задержке), вверх — медленно: так она
    /// помнит задержку без перегрузки, сколько бы запросов в секунду ни шло
    /// и сколько бы перегрузка ни длилась. Окно в отсчётах при 200 запросах/с
    /// — доли секунды, а симметричное по времени (10 с) за 30 с перегрузки
    /// подтягивалось к ней, и предел дорастал до максимума (замер на сервере).
    pub long_tau_us: u64,
    /// Окно короткой средней, в отсчётах.
    pub short_window: u64,
    /// Простой процессора, %, при котором рост задержки не уменьшает предел
    /// (101 — сигнал выключен).
    pub idle_pct: u8,
}

impl LimitConfig {
    pub const DEFAULT: Self = Self {
        min: 4,
        max: 256,
        initial: 32,
        tolerance_pct: 150,
        // Запрос на 0,1 мс при 64 соединениях ждёт в программе 3 мс: в 30 раз
        // дольше обычного, но это очередь к занятому процессору, а не
        // перегрузка. Предел падал до наименьшего, и каждый запрос проходил
        // ещё и очередь контура: 14,7 тысячи запросов в секунду вместо 20,7
        // (Haswell, 2 vCPU). Для страницы на 50 мс 5 мс ничего не меняют.
        slack_us: 5_000,
        smoothing_pct: 20,
        backoff_pct: 90,
        long_tau_us: 60_000_000,
        short_window: 10,
        // 10, а не 25: когда программа и входная точка делят процессор,
        // задержка растёт от общей очереди, а не от перегрузки программы, и
        // предел сжимался до 6 при простое 20–25%; запросы стояли в очереди
        // входной точки, процессор недогружался — 22 тысячи запросов в
        // секунду против 35 со статическим пределом (этап 11а, CCX33).
        idle_pct: 10,
    };
}

/// Целый квадратный корень (вниз).
pub fn isqrt(n: u64) -> u64 {
    if n < 2 {
        return n;
    }
    let mut x = n;
    let mut y = x.div_ceil(2);
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

#[derive(Debug, Clone)]
pub struct Gradient {
    cfg: LimitConfig,
    /// Предел в тысячных: сглаживание дробное.
    milli: u64,
    /// Скользящие средние задержки, мкс (0 — ещё нет отсчётов).
    long_us: u64,
    short_us: u64,
    /// Время последнего отсчёта, мкс.
    last_us: u64,
    /// Последний известный простой процессора, % (100 — неизвестен: ядро
    /// ещё не сообщило; тогда сигнал не мешает обычному Gradient).
    cpu_idle: u8,
}

impl Gradient {
    pub fn new(cfg: LimitConfig) -> Self {
        let initial = cfg.initial.clamp(cfg.min, cfg.max);
        Self {
            cfg,
            milli: u64::from(initial) * 1000,
            long_us: 0,
            short_us: 0,
            last_us: 0,
            cpu_idle: 0,
        }
    }

    pub fn config(&self) -> &LimitConfig {
        &self.cfg
    }

    /// Текущий предел (в границах `min..=max`).
    pub fn limit(&self) -> u32 {
        u32::try_from(self.milli / 1000)
            .unwrap_or(u32::MAX)
            .clamp(self.cfg.min, self.cfg.max)
    }

    pub fn long_rtt_us(&self) -> u64 {
        self.long_us
    }

    pub fn short_rtt_us(&self) -> u64 {
        self.short_us
    }

    fn set(&mut self, milli: u64) {
        let lo = u64::from(self.cfg.min) * 1000;
        let hi = u64::from(self.cfg.max) * 1000;
        self.milli = milli.clamp(lo, hi);
    }

    /// Верхняя граница предела (параметр управляющего процесса, этап 8);
    /// текущий предел ужимается в новые границы.
    pub fn set_max(&mut self, max: u32) {
        self.cfg.max = max.max(self.cfg.min);
        self.set(self.milli);
    }

    /// Простой процессора, % (от ядра).
    pub fn set_cpu_idle(&mut self, pct: u8) {
        self.cpu_idle = pct.min(100);
    }

    /// Потеря: ошибка или тайм-аут апстрима.
    pub fn on_drop(&mut self) {
        self.set(self.milli * self.cfg.backoff_pct / 100);
    }

    /// Просел ли предел: ниже начального — того, что получает только что
    /// запущенная программа.
    pub fn is_low(&self) -> bool {
        self.limit() < self.cfg.initial.min(self.cfg.max)
    }

    /// Шаг просевшего предела к начальному, `√предел`, если процессор
    /// простаивает.
    pub fn recover(&mut self) {
        if self.cpu_idle < self.cfg.idle_pct || !self.is_low() {
            return;
        }
        let limit = u64::from(self.limit());
        let most = u64::from(self.cfg.initial.min(self.cfg.max));
        self.set((limit + isqrt(limit)).min(most) * 1000);
    }

    /// Отсчёт задержки `rtt_us` при `inflight` запросах в работе (вместе с
    /// этим) в момент `now_us`.
    pub fn on_sample(&mut self, rtt_us: u64, inflight: u32, now_us: u64) {
        let rtt = rtt_us.clamp(1, RTT_MOST_US);
        if self.long_us == 0 {
            self.long_us = rtt;
            self.short_us = rtt;
            self.last_us = now_us;
        }
        self.short_us = ema(self.short_us, rtt, self.cfg.short_window);
        // Долгая средняя: к меньшей задержке — сразу, к большей — по времени
        // (вес отсчёта — прошедшее время / τ).
        let dt = now_us
            .saturating_sub(self.last_us)
            .min(self.cfg.long_tau_us);
        self.last_us = self.last_us.max(now_us);
        if self.short_us < self.long_us {
            self.long_us = self.short_us;
        } else {
            let tau = u128::from(self.cfg.long_tau_us.max(1));
            let up = u128::from(rtt - self.long_us.min(rtt)) * u128::from(dt) / tau;
            self.long_us += u64::try_from(up).unwrap_or(0);
        }
        // Мало запросов в работе: задержка ничего не говорит о пределе, и
        // расти ему незачем.
        if u64::from(inflight) * 2 < u64::from(self.limit()) {
            return;
        }
        let allowed = self.cfg.tolerance_pct * self.long_us / 100 + self.cfg.slack_us;
        let mut gradient_milli = (allowed * 1000 / self.short_us).clamp(500, 1000);
        // Процессор простаивает: задержку растит не перегрузка, а ожидание.
        if self.cpu_idle >= self.cfg.idle_pct {
            gradient_milli = 1000;
        }
        let limit = self.milli / 1000;
        let new_milli = self.milli * gradient_milli / 1000 + isqrt(limit) * 1000;
        let s = self.cfg.smoothing_pct;
        self.set((self.milli * (100 - s) + new_milli * s) / 100);
    }
}

/// Больше отсчёт не бывает. Его называет процесс HTTP, а он может быть взломан:
/// со средним около 2^64 `ema` переполнялась до нуля, и ядро на него делило.
const RTT_MOST_US: u64 = 3_600_000_000;

/// Скользящее среднее с окном `window` отсчётов.
fn ema(avg: u64, sample: u64, window: u64) -> u64 {
    let w = window.max(1);
    (avg * (w - 1) + sample) / w
}
