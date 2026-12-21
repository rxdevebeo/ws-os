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
/// Пока соседи тома не ждут, порция больше во столько раз: первый `fsync`
/// соседа застанет не больше этого.
pub const IDLE_FACTOR: u64 = 16;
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
    step: u64,
    /// Длительность короткой фиксации, мкс.
    base_us: u64,
}

impl Pace {
    pub const fn new() -> Self {
        Self {
            step: STEP_START,
            base_us: 1_000,
        }
    }

    /// Фиксация с `bytes` данных программ заняла `us`.
    pub fn committed(&mut self, bytes: u64, us: u64) {
        if bytes <= SMALL {
            self.base_us = (self.base_us * 7 + us) / 8;
            return;
        }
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
        self.step = fits
            .clamp(self.step / 4, self.step * 5 / 4)
            .clamp(STEP_MIN, STEP_MAX);
    }

    /// Порция несохранённого, байт; `contended` — соседи ждут `fsync`.
    pub fn step(&self, contended: bool) -> u64 {
        if contended {
            self.step
        } else {
            self.step * IDLE_FACTOR
        }
    }
}

impl Default for Pace {
    fn default() -> Self {
        Self::new()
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
