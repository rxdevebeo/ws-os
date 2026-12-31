//! Сколько несохранённого программа может добавить в общую фиксацию.
//!
//! Фиксация тома одна на всех, и `fsync` соседа ждёт записи всего, что в неё
//! попало: отделить срочное после сборки уже нельзя. Поэтому массовая запись
//! ограничивается до сборки — порцией, которую диск пишет за
//! [`TARGET_US`] сверх пустой фиксации, — а время диска, потраченное на
//! порции, оплачивается ожиданием ([`paid_until`]). Скорость диска заранее
//! неизвестна и меняется: порция подстраивается по длительности фиксаций.

/// Лишняя задержка фиксации из-за чужих данных, мкс.
pub const TARGET_US: u64 = 10_000;
/// Порция: наименьшая, начальная и наибольшая, байт.
pub const STEP_MIN: u64 = 128 << 10;
pub const STEP_START: u64 = 1 << 20;
pub const STEP_MAX: u64 = 16 << 20;
/// Пока соседи тома не ждут, порция больше, самое большее во столько раз:
/// первый `fsync` соседа застанет не больше этого. Множитель растёт вдвое с
/// каждой фиксацией, которая подтвердила скорость диска ([`Pace::committed`]).
pub const IDLE_FACTOR: u64 = 16;
/// Скорость, измеренная раньше, ничего не говорит о следующей записи, мкс.
const STALE_US: u64 = 1_000_000;
/// Фиксация не больше этого — короткая транзакция: по таким видно цену
/// пустой фиксации, и время диска за них не берётся.
pub const SMALL: u64 = 64 << 10;

/// Массовой записи под ожиданием соседей — не больше 1/`SHARE` времени диска.
const SHARE: u64 = 4;
/// Сколько времени диска можно потратить вперёд, мкс (контрольная точка
/// SQLite раз в тысячу транзакций укладывается).
const BURST_US: u64 = 300_000;
/// Дольше этого за один раз не ждут, мкс: запись продвигается всегда.
const WAIT_MAX_US: u64 = 1_000_000;

pub struct Pace {
    /// Сколько диск пишет за [`TARGET_US`], байт.
    step: u64,
    /// Длительность короткой фиксации, мкс.
    base_us: u64,
    /// Множитель порции, пока соседи не ждут.
    idle: u64,
    /// Когда кончилась последняя массовая фиксация, мкс.
    last_us: u64,
}

impl Pace {
    pub const fn new() -> Self {
        Self {
            step: STEP_START,
            base_us: 1_000,
            idle: 1,
            last_us: 0,
        }
    }

    /// Фиксация с `bytes` данных программ заняла `us` и кончилась в `now`.
    pub fn committed(&mut self, bytes: u64, us: u64, now: u64) {
        if bytes <= SMALL {
            self.base_us = (self.base_us * 7 + us) / 8;
            return;
        }
        let idle = self.idle_at(now.saturating_sub(us));
        self.last_us = now;
        self.idle = idle;
        // По фиксациям много меньше порции скорость не видна.
        if bytes < self.step / 2 {
            return;
        }
        let extra = us.saturating_sub(self.base_us).max(1);
        // Сколько диск записал бы за цель. Вверх — по четверти за фиксацию:
        // облачный диск отдаёт накопленный запас рывком, и порция по одной
        // удачной фиксации держала бы следующую секунду. Вниз — до четверти
        // сразу: соседи уже ждут.
        let fits = u128::from(bytes) * u128::from(TARGET_US) / u128::from(extra);
        let fits = u64::try_from(fits).unwrap_or(u64::MAX);
        // Диск вдвое медленнее, чем думали: разгон — сначала.
        if fits < self.step / 2 {
            self.idle = 1;
        } else if bytes >= self.step * idle / 2 {
            self.idle = (idle * 2).min(IDLE_FACTOR);
        }
        self.step = fits
            .clamp(self.step / 4, self.step * 5 / 4)
            .clamp(STEP_MIN / IDLE_FACTOR, STEP_MAX);
    }

    /// Порция несохранённого у одной программы, байт; `contended` — соседи ждут
    /// `fsync`, `writers` — у скольких программ сейчас массовая запись:
    /// фиксация уносит порции всех сразу, и они делят одну.
    pub fn step(&self, contended: bool, writers: u64, now: u64) -> u64 {
        // Наименьшая порция — предел итога, а не оценки скорости: умноженная,
        // она держала бы медленный диск дольше обещанного.
        let times = if contended { 1 } else { self.idle_at(now) };
        (self.step * times / writers.max(1)).max(STEP_MIN)
    }

    fn idle_at(&self, now: u64) -> u64 {
        if now.saturating_sub(self.last_us) < STALE_US { self.idle } else { 1 }
    }
}

impl Default for Pace {
    fn default() -> Self {
        Self::new()
    }
}

/// Время одной фиксации, мкс: из него вычитается работа не ради тех, чьи
/// данные в ней пишутся, — возврат места удалённых файлов.
pub struct Spent {
    since: u64,
    others: u64,
}

impl Spent {
    pub const fn new(now: u64) -> Self {
        Self { since: now, others: 0 }
    }

    /// С `begun` до `now` работали не ради пишущих.
    pub fn for_others(&mut self, begun: u64, now: u64) {
        self.others += now.saturating_sub(begun);
    }

    /// Сколько к `now` потрачено на сами данные.
    pub fn own(&self, now: u64) -> u64 {
        now.saturating_sub(self.since).saturating_sub(self.others)
    }
}

/// До какого времени (мкс) программа расплатилась, если её данные заняли
/// диск ещё на `cost_us`. Раньше этого, пока соседи ждут `fsync`, следующая
/// порция не начинается.
pub fn paid_until(until: u64, now: u64, cost_us: u64) -> u64 {
    until
        .max(now.saturating_sub(BURST_US * SHARE))
        .saturating_add(cost_us.saturating_mul(SHARE))
        .min(now.saturating_add(WAIT_MAX_US))
}
