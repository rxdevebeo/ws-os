//! Автомат отключения апстрима (circuit breaker). Серия ошибок подряд
//! открывает его: запросы сразу получают отказ, апстрим не нагружается.
//! Через паузу один пробный запрос: удача закрывает автомат, ошибка снова
//! открывает с удвоенной паузой (до `open_max_us`).
//!
//! Серия ошибок открывает автомат, только если они пришли не от одного
//! адреса (С9, этап 18): иначе один клиент, вызывающий 502/504 своими
//! запросами, закрывал бы апстрим для всех. Пока ошибки от одного адреса,
//! счётчик стоит на пороге, и первая же ошибка другого адреса открывает.
//!
//! Состояние меняют только запросы текущего поколения ([`Breaker::epoch`]):
//! каждое открытие и подъём апстрима начинают новое, и ответы пущенных до него запросов уже ни о
//! чём не говорят — поздний успех не закрывает автомат посреди паузы, поздняя
//! ошибка не удваивает её. Пока автомат не закрыт, в текущем поколении бывает
//! только пробный запрос, поэтому итог восстановления решает он один.

#[derive(Debug, Clone, Copy)]
pub struct BreakerConfig {
    /// Ошибок подряд, открывающих автомат.
    pub failures: u32,
    pub open_min_us: u64,
    pub open_max_us: u64,
}

impl BreakerConfig {
    pub const DEFAULT: Self = Self {
        failures: 5,
        open_min_us: 1_000_000,
        open_max_us: 30_000_000,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Closed {
        failures: u32,
    },
    /// Отказ всем до `until`; следующая пауза — `pause_us`.
    Open {
        until: u64,
        pause_us: u64,
    },
    /// Пауза прошла: один пробный запрос (`probe` — он уже идёт).
    HalfOpen {
        probe: bool,
        pause_us: u64,
    },
}

#[derive(Debug, Clone)]
pub struct Breaker {
    cfg: BreakerConfig,
    state: State,
    epoch: u64,
}

impl Breaker {
    pub fn new(cfg: BreakerConfig) -> Self {
        Self {
            cfg,
            state: State::Closed { failures: 0 },
            epoch: 0,
        }
    }

    /// Поколение допуска: запрос запоминает его при пуске и возвращает в
    /// [`Breaker::record`].
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// Можно ли пустить запрос сейчас. `Ok(true)` — это пробный запрос,
    /// `Err(мкс)` — отказ, повторить не раньше.
    pub fn check(&mut self, now: u64) -> Result<bool, u64> {
        match self.state {
            State::Closed { .. } => Ok(false),
            State::Open { until, pause_us } => {
                if now < until {
                    Err(until - now)
                } else {
                    self.state = State::HalfOpen {
                        probe: false,
                        pause_us,
                    };
                    Ok(true)
                }
            }
            State::HalfOpen { probe: false, .. } => Ok(true),
            State::HalfOpen { probe: true, .. } => Err(self.cfg.open_min_us),
        }
    }

    /// Пробный запрос пущен (после `check` с `Ok(true)`).
    pub fn probe_started(&mut self) {
        if let State::HalfOpen { pause_us, .. } = self.state {
            self.state = State::HalfOpen {
                probe: true,
                pause_us,
            };
        }
    }

    /// Пробный запрос не дошёл до апстрима (клиент ушёл): пробовать снова.
    pub fn probe_abandoned(&mut self) {
        if let State::HalfOpen { pause_us, .. } = self.state {
            self.state = State::HalfOpen {
                probe: false,
                pause_us,
            };
        }
    }

    /// Апстрим поднялся заново: прежние ошибки к нему не относятся. `true` —
    /// автомат был открыт и закрылся; с ним начинается новое поколение.
    pub fn recovered(&mut self) -> bool {
        if matches!(self.state, State::Closed { .. }) {
            return false;
        }
        self.state = State::Closed { failures: 0 };
        self.epoch += 1;
        true
    }

    /// Итог запроса, пущенного в поколении `epoch`; итог прежнего поколения
    /// не учитывается. `corroborated` — ошибки серии получили
    /// достаточно разных адресов ([`crate::WITNESSES`]).
    pub fn record(&mut self, epoch: u64, now: u64, success: bool, corroborated: bool) {
        if epoch != self.epoch {
            return;
        }
        self.state = match (self.state, success) {
            (_, true) => State::Closed { failures: 0 },
            (State::Closed { failures }, false) if failures + 1 < self.cfg.failures => {
                State::Closed {
                    failures: failures + 1,
                }
            }
            (State::Closed { failures }, false) if !corroborated => State::Closed { failures },
            (State::Closed { .. }, false) => State::Open {
                until: now + self.cfg.open_min_us,
                pause_us: self.cfg.open_min_us,
            },
            (State::HalfOpen { pause_us, .. }, false) => {
                let pause = (pause_us * 2).min(self.cfg.open_max_us);
                State::Open {
                    until: now + pause,
                    pause_us: pause,
                }
            }
            // В открытом автомате запросов текущего поколения нет.
            (open @ State::Open { .. }, false) => open,
        };
        if matches!(self.state, State::Open { .. }) {
            self.epoch += 1;
        }
    }
}
