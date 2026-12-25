//! Время машины: ответы SNTP и подстройка часов.
//!
//! Две шкалы, обе в микросекундах: `uptime` — монотонные часы ядра (TSC с
//! загрузки), `unix` — настоящее время. Всё, что известно о настоящем
//! времени, — это его отношение к `uptime`: сдвиг `unix - uptime` и то, на
//! сколько он растёт за секунду (ошибка частоты TSC).
//!
//! - [`request`], [`reply`] — пакет SNTPv4 (RFC 4330). Ответ принимается,
//!   только если возвращает случайную метку запроса.
//! - [`select`] — один ответ из нескольких: большинство должно сойтись.
//! - [`Discipline`] — прямая «сдвиг от uptime» по последним замерам и
//!   частота, с которой часы должны идти сейчас. Назад часы не прыгают:
//!   забежавшие вперёд идут медленнее, пока не сравняются.
//! - [`RtcAhead`] — обычный сдвиг RTC: по нему видно, что машина стояла.
//! - [`stall`] — остановка машины глазами счётчиков самого ядра.

#![no_std]

#[cfg(kani)]
mod proofs;
pub mod stall;

extern crate alloc;
#[cfg(test)]
extern crate std;

use alloc::vec::Vec;

pub const PACKET: usize = 48;
/// Секунд от 1900 (эпоха NTP) до 1970.
const NTP_UNIX: i64 = 2_208_988_800;
const US: i64 = 1_000_000;
/// Раньше этого времени (2025-01-01 UTC) ответов не бывает: метка до 1970
/// или до сборки системы — подделка или сломанный сервер (аудит
/// 2026-12-16, M3: отрицательное время каждую секунду шагало часы и писало
/// в журнал аудита).
pub const MIN_UNIX_US: i64 = 1_735_689_600 * US;

/// Запрос клиента: версия 4, режим 3; `cookie` — случайная метка, которую
/// сервер вернёт (время машины по ней наружу не уходит).
pub fn request(cookie: u64) -> [u8; PACKET] {
    let mut p = [0; PACKET];
    p[0] = 4 << 3 | 3;
    p[40..].copy_from_slice(&cookie.to_be_bytes());
    p
}

/// Замер: сдвиг `unix - uptime` в момент `at` (uptime) с точностью ±`error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sample {
    pub at: i64,
    pub offset: i64,
    pub error: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    Time(Sample),
    /// Сервер просит не спрашивать (kiss-o'-death).
    Refused,
    /// Не ответ на этот запрос или сервер сам не знает времени.
    Invalid,
}

/// Метка NTP в микросекундах Unix. Старший бит секунд 0 — уже следующая эра
/// (после 7 февраля 2036, RFC 4330).
fn timestamp(p: &[u8]) -> Option<i64> {
    let raw = u64::from_be_bytes(p.try_into().ok()?);
    if raw == 0 {
        return None;
    }
    let seconds = (raw >> 32) as i64;
    let era = if seconds & 0x8000_0000 == 0 {
        1 << 32
    } else {
        0
    };
    let fraction = ((raw & 0xFFFF_FFFF) * US as u64) >> 32;
    Some((seconds + era - NTP_UNIX) * US + fraction as i64)
}

/// Ответ на запрос с меткой `cookie`, отправленный в `sent` и полученный в
/// `got` (uptime).
pub fn reply(p: &[u8], cookie: u64, sent: i64, got: i64) -> Reply {
    if p.len() < PACKET || p[24..32] != cookie.to_be_bytes() || p[0] & 7 != 4 {
        return Reply::Invalid;
    }
    let (leap, version, stratum) = (p[0] >> 6, p[0] >> 3 & 7, p[1]);
    if stratum == 0 {
        return Reply::Refused;
    }
    if leap == 3 || !(1..=4).contains(&version) || stratum > 15 || got < sent {
        return Reply::Invalid;
    }
    let (Some(received), Some(answered)) = (timestamp(&p[32..40]), timestamp(&p[40..48])) else {
        return Reply::Invalid;
    };
    if received < MIN_UNIX_US || answered < MIN_UNIX_US {
        return Reply::Invalid;
    }
    // В пути туда и обратно, без времени на сервере.
    let delay = (got - sent) - (answered - received);
    if answered < received || delay < 0 {
        return Reply::Invalid;
    }
    Reply::Time(Sample {
        at: got,
        offset: ((received - sent) + (answered - got)) / 2,
        error: delay / 2 + 1,
    })
}

/// Расхождение серверов сверх их погрешностей, при котором они ещё согласны.
const AGREE_US: i64 = 50_000;

/// Самый точный из ответов, с которыми согласно большинство. `None` — ответов
/// нет или большинства нет (два сервера спорят — неизвестно, кто прав).
pub fn select(samples: &[Sample]) -> Option<Sample> {
    let supporters = |s: &Sample| {
        samples
            .iter()
            .filter(|o| (o.offset - s.offset).abs() <= o.error + s.error + AGREE_US)
            .count()
    };
    samples
        .iter()
        .filter(|s| supporters(s) * 2 > samples.len())
        .min_by_key(|s| s.error)
        .copied()
}

/// Наибольший скачок, которому верят без подтверждения, мкс.
pub const PANIC_US: i64 = 1_000 * US;
/// Расхождение с RTC, по которому видно паузу машины, мкс.
pub const PAUSE_US: i64 = US;

/// Что известно о замере сервера, прежде чем ему поверить.
#[derive(Debug, Clone, Copy)]
pub struct Claim {
    /// С замером согласны два сервера (или он один, и адрес его надёжен).
    pub quorum: bool,
    /// Прежние сверки: `None` — их не было, иначе подтверждены ли они
    /// ([`Trust::Start`]).
    pub synced: Option<bool>,
    /// Насколько замер расходится с часами, мкс.
    pub clock_off: i64,
    /// То же с RTC: у первой сверки — с его показанием, дальше — с учётом
    /// его обычного сдвига. `None` — RTC нет или он заведомо неверен.
    pub rtc_off: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    /// Часы начинаются с этого замера. Без `confirmed` время принято со слов
    /// одного сервера: согласие двух его исправит, на сколько бы они ни
    /// расходились.
    Start { confirmed: bool },
    /// Обычная сверка.
    Follow { confirmed: bool },
    /// Не верить.
    Ignore,
}

/// Верить ли замеру. Ответы SNTP не подписаны, поэтому далёкий от часов замер
/// подтверждает RTC, а первый — RTC или второй сервер. Без RTC и второго
/// сервера первый замер всё же принимается: машина без времени не проверит ни
/// одного сертификата, — но не навсегда.
///
/// Без RTC далёкий замер после подтверждённой сверки принимается с согласия
/// двух серверов: машину без RTC могли остановить и на час, и на неделю, и
/// иначе её часы отстали бы навсегда. Шаги ближе [`PANIC_US`] там и так
/// принимаются со слов серверов.
pub fn trust(c: &Claim) -> Trust {
    let far = |off: i64| off.abs() > PANIC_US;
    match c.synced {
        None => match c.rtc_off {
            _ if c.quorum => Trust::Start { confirmed: true },
            None => Trust::Start { confirmed: false },
            Some(off) if far(off) => Trust::Ignore,
            Some(_) => Trust::Start { confirmed: true },
        },
        // Сдвиг RTC учили по неподтверждённым часам: он не свидетель.
        Some(false) if c.quorum && far(c.clock_off) => Trust::Start { confirmed: true },
        Some(false) if far(c.clock_off) => Trust::Ignore,
        Some(false) => Trust::Follow { confirmed: c.quorum },
        Some(true) => {
            let jump = far(c.clock_off) || c.rtc_off.is_some_and(far);
            match c.rtc_off {
                Some(off) if off.abs() < 10 * PAUSE_US => Trust::Follow { confirmed: true },
                None if jump && c.quorum => Trust::Start { confirmed: true },
                _ if jump => Trust::Ignore,
                _ => Trust::Follow { confirmed: true },
            }
        }
    }
}

/// Показание RTC — целые секунды: прочитанное в случайный момент, с поправкой
/// на середину секунды, ошибается до этого, мкс.
pub const RTC_ROUGH_US: i64 = US / 2;

/// Настоящее время по показанию RTC, прочитанному в случайный момент, мкс.
pub fn rtc_middle(seconds: i64) -> i64 {
    seconds * US + RTC_ROUGH_US
}

/// Насколько RTC обычно впереди настоящего времени.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtcAhead {
    pub us: i64,
    /// Измерен по смене секунды RTC. Иначе — по случайному показанию, с
    /// ошибкой до [`RTC_ROUGH_US`]: так сдвиг известен сразу после сверки, и
    /// пауза в первую минуту после неё тоже видна.
    pub exact: bool,
}

impl RtcAhead {
    /// Погрешность сдвига, мкс.
    pub fn error(self) -> i64 {
        if self.exact { 0 } else { RTC_ROUGH_US }
    }

    /// Машина стояла (или RTC перевели): RTC, измеренный с погрешностью
    /// `error`, ушёл от обычного сдвига дальше [`PAUSE_US`].
    pub fn moved(self, now_ahead: i64, error: i64) -> bool {
        (now_ahead - self.us).abs() > PAUSE_US + self.error() + error
    }
}

/// Точка отсчёта для всего, на что серверы увели часы от RTC. Обычный сдвиг
/// ([`RtcAhead`]) для этого не годится: он переучивается, и серия шагов короче
/// [`PANIC_US`] уводила бы часы без предела (отчёт 25 декабря 2026, H-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Anchor {
    /// Насколько RTC впереди принятого времени.
    ahead: i64,
    /// Показание RTC относительно `uptime` при последней сверке.
    raw: i64,
    /// Когда поставлена, `uptime`.
    since: i64,
}

impl Anchor {
    /// `raw` — показание RTC минус `uptime`, `offset` — принятое время минус
    /// `uptime`.
    pub fn new(raw: i64, offset: i64, now: i64) -> Self {
        Self { ahead: raw - offset, raw, since: now }
    }

    /// Насколько время `offset` ушло от RTC с тех пор.
    pub fn strayed(&self, raw: i64, offset: i64) -> i64 {
        raw - self.ahead - offset
    }

    /// Сколько за это время мог уйти сам RTC: 1000 ppm с запасом, у кварца —
    /// до 200.
    fn drift(&self, now: i64) -> i64 {
        (now - self.since).max(0) / 1000
    }

    /// Можно ли увести часы на `offset`: все шаги вместе — до [`PANIC_US`].
    pub fn allows(&self, raw: i64, offset: i64, now: i64) -> bool {
        self.strayed(raw, offset).abs() <= PANIC_US + self.drift(now)
    }

    /// Годится ли время `offset`, чтобы записать его в RTC: иначе подделка
    /// пережила бы перезагрузку.
    pub fn may_write(&self, raw: i64, offset: i64, now: i64) -> bool {
        self.strayed(raw, offset).abs() <= 10 * PAUSE_US + self.drift(now)
    }

    /// Сверка принята. RTC, который с прошлой прыгнул сам, перевели (`retuned` —
    /// сервер при этом согласен с часами): отсчёт — заново. Прыгнули часы —
    /// остаётся прежним.
    pub fn accepted(&mut self, raw: i64, offset: i64, now: i64, retuned: bool) {
        if retuned && (raw - self.raw).abs() > 5 * PAUSE_US {
            *self = Self::new(raw, offset, now);
        }
        self.raw = raw;
    }

    /// Ядро само перевело RTC на `by`.
    pub fn written(&mut self, by: i64) {
        self.ahead += by;
        self.raw += by;
    }
}

/// Метки времени (с), которые ещё в окне `window` до `now`. Метка из будущего
/// — часы с тех пор перевели назад (или их нет, и каждая загрузка начинает с
/// одного времени): она считается сделанной сейчас, а не забывается.
pub fn recent(marks: &[u64], now: u64, window: u64) -> Vec<u64> {
    marks
        .iter()
        .map(|&t| t.min(now))
        .filter(|&t| now - t < window)
        .collect()
}

/// Часы отстают больше чем на столько — шаг вперёд: машину останавливали
/// (пауза, миграция), догонять медленно незачем.
pub const STEP_US: i64 = 500_000;
/// Часы впереди больше чем на столько — шаг назад: CMOS при загрузке врал, и
/// ждать часами неверное время хуже одного скачка.
pub const STEP_BACK_US: i64 = 10 * US;
/// Замеров в оценке частоты.
const WINDOW: usize = 8;
/// Замер дальше от прямой — это скачок времени, а не уход частоты; два подряд
/// — частота (живая миграция, негодная калибровка).
const JUMP_US: i64 = 250_000;
/// Частота TSC дальше от измеренной при загрузке не бывает, миллиардные доли:
/// 10%. У железа ошибка калибровки — доли промилле, но таймер ВМ может идти
/// по часам хоста, которые в этот момент подгоняют (WSL 2 — на 5%).
const MAX_FREQUENCY: i64 = 100_000_000;
/// Погрешность наклона хуже этой — частоту по замерам ещё не оценить.
const FREQUENCY_ERROR: i64 = 100_000;
/// За сколько секунд убирается остаток ошибки.
const CATCH_UP_S: i64 = 8;
/// Насколько быстрее или медленнее могут идти часы при подстройке: ошибка до
/// 100 мс — 500 ppm (как adjtime в Linux), больше — 2%.
const SLEW_SMALL: i64 = 500_000;
const SLEW_LARGE: i64 = 20_000_000;
const SMALL_US: i64 = 100_000;

/// Что сделать с часами до следующего вызова [`Discipline::adjust`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Adjust {
    /// Идти с такой поправкой частоты, миллиардные доли.
    Rate(i64),
    /// Перевести на столько микросекунд и идти с поправкой.
    Step(i64, i64),
}

/// Прямая настоящего времени относительно `uptime`.
#[derive(Debug, Default)]
pub struct Discipline {
    samples: Vec<Sample>,
    /// Сдвиг `offset` в момент `at`.
    at: i64,
    offset: i64,
    /// На сколько сдвиг растёт, миллиардные доли.
    frequency: i64,
    /// Прошлый замер тоже был далеко от прямой.
    jumped: bool,
}

impl Discipline {
    pub const fn new() -> Self {
        Self {
            samples: Vec::new(),
            at: 0,
            offset: 0,
            frequency: 0,
            jumped: false,
        }
    }

    /// Есть ли замеры: без них [`Self::adjust`] ничего не меняет.
    pub fn ready(&self) -> bool {
        !self.samples.is_empty()
    }

    /// Ошибка частоты TSC, миллиардные доли.
    pub fn frequency(&self) -> i64 {
        self.frequency
    }

    /// Настоящее время в момент `uptime`.
    pub fn unix(&self, uptime: i64) -> i64 {
        let passed = i128::from(uptime) - i128::from(self.at);
        let grown = passed * i128::from(self.frequency) / 1_000_000_000;
        (i128::from(uptime) + i128::from(self.offset) + grown) as i64
    }

    pub fn sample(&mut self, s: &Sample) {
        let expected = self.unix(s.at) - s.at;
        let jumped = self.ready() && (s.offset - expected).abs() > JUMP_US + s.error;
        if jumped {
            // Время прыгнуло, частота — нет: прежние замеры не нужны. Если так
            // было и в прошлый раз, новую частоту даёт он и этот.
            let keep = usize::from(self.jumped);
            self.samples.drain(..self.samples.len() - keep);
        }
        self.jumped = jumped;
        if self.samples.len() == WINDOW {
            self.samples.remove(0);
        }
        self.samples.push(*s);
        self.fit();
    }

    /// Прямая по методу наименьших квадратов; пока замеры близко друг к
    /// другу, — последний замер с прежней частотой.
    fn fit(&mut self) {
        let Some(&last) = self.samples.last() else {
            return;
        };
        (self.at, self.offset) = (last.at, last.offset);
        let first = self.samples[0];
        let span = last.at - first.at;
        let error = self.samples.iter().map(|s| s.error).max().unwrap_or(0);
        if span <= 0
            || i128::from(error) * 1_000_000_000 > i128::from(span) * i128::from(FREQUENCY_ERROR)
        {
            return;
        }
        let n = self.samples.len() as i128;
        let x = |s: &Sample| i128::from(s.at - first.at);
        let y = |s: &Sample| i128::from(s.offset - first.offset);
        let (sx, sy) = self
            .samples
            .iter()
            .fold((0, 0), |(a, b), s| (a + x(s), b + y(s)));
        // Отклонения от среднего, умноженные на n: без дробей.
        let (mut xx, mut xy) = (0i128, 0i128);
        for s in &self.samples {
            let dx = x(s) * n - sx;
            xx += dx * dx;
            xy += dx * (y(s) * n - sy);
        }
        if xx == 0 {
            return;
        }
        let slope = xy * 1_000_000_000 / xx;
        self.frequency = slope.clamp(-i128::from(MAX_FREQUENCY), i128::from(MAX_FREQUENCY)) as i64;
        self.at = first.at + (sx / n) as i64;
        self.offset = first.offset + (sy / n) as i64;
    }

    /// Поправка для часов, которые в момент `uptime` показывают `wall`.
    /// Вызывать раз в секунду.
    pub fn adjust(&self, uptime: i64, wall: i64) -> Adjust {
        if !self.ready() {
            return Adjust::Rate(0);
        }
        let behind = self.unix(uptime) - wall;
        if behind >= STEP_US || behind <= -STEP_BACK_US {
            return Adjust::Step(behind, self.frequency);
        }
        let limit = if behind.abs() > SMALL_US {
            SLEW_LARGE
        } else {
            SLEW_SMALL
        };
        // Микросекунда за секунду — тысяча миллиардных долей.
        let slew = (behind * 1000 / CATCH_UP_S).clamp(-limit, limit);
        Adjust::Rate(self.frequency + slew)
    }
}
