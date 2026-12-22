use wsos_clock::{Adjust, Discipline, Reply, STEP_US, Sample, reply, request, select};

const US: i64 = 1_000_000;
/// 13 декабря 2026, 00:00 UTC.
const NOW: i64 = 1_797_120_000 * US;

fn ntp(unix_us: i64) -> [u8; 8] {
    let seconds = (unix_us.div_euclid(US) + 2_208_988_800) as u64;
    let fraction = ((unix_us.rem_euclid(US) as u64) << 32).div_ceil(US as u64);
    ((seconds & 0xFFFF_FFFF) << 32 | fraction).to_be_bytes()
}

fn answer(cookie: u64, received: i64, answered: i64) -> [u8; 48] {
    let q = request(cookie);
    let mut p = [0; 48];
    p[0] = 4 << 3 | 4;
    p[1] = 2;
    p[24..32].copy_from_slice(&q[40..]);
    p[32..40].copy_from_slice(&ntp(received));
    p[40..48].copy_from_slice(&ntp(answered));
    p
}

#[test]
fn offset_is_independent_of_server_delay() {
    // Загрузка — час назад; 10 мс туда, 30 мс на сервере, 10 мс обратно.
    let sent = 3600 * US;
    let boot = NOW - sent;
    let p = answer(7, NOW + 10_000, NOW + 40_000);
    let Reply::Time(s) = reply(&p, 7, sent, sent + 50_000) else {
        panic!("rejected");
    };
    assert!((s.offset - boot).abs() <= 1, "{}", s.offset - boot);
    assert_eq!(s.error, 10_001);
    // После 2036 года секунды NTP начинаются заново.
    let later = 2_200_000_000 * US;
    let Reply::Time(s) = reply(&answer(7, later, later), 7, 0, 0) else {
        panic!("rejected");
    };
    assert!((s.offset - later).abs() <= 1);
}

#[test]
fn foreign_and_unsynchronized_replies_are_refused() {
    let good = answer(7, NOW, NOW);
    assert_eq!(reply(&good, 8, 0, 10), Reply::Invalid);
    assert_eq!(reply(&good[..47], 7, 0, 10), Reply::Invalid);
    let with = |at: usize, v: u8| {
        let mut p = good;
        p[at] = v;
        reply(&p, 7, 0, 10)
    };
    assert_eq!(with(0, 4 << 3 | 3), Reply::Invalid); // запрос, не ответ
    assert_eq!(with(0, 3 << 6 | 4 << 3 | 4), Reply::Invalid); // часы не сверены
    assert_eq!(with(1, 16), Reply::Invalid);
    assert_eq!(with(1, 0), Reply::Refused);
    let mut empty = good;
    empty[40..].fill(0);
    assert_eq!(reply(&empty, 7, 0, 10), Reply::Invalid);
    // Сервер «думал» дольше, чем шёл обмен.
    assert_eq!(reply(&answer(7, NOW, NOW + 100), 7, 0, 10), Reply::Invalid);
    // До 1970 года и до 2025 — подделка (аудит 2026-12-16, M3).
    let old = -86_400 * US;
    assert_eq!(reply(&answer(7, old, old), 7, 0, 10), Reply::Invalid);
    let y2024 = 1_704_067_200 * US;
    assert_eq!(reply(&answer(7, y2024, y2024), 7, 0, 10), Reply::Invalid);
}

#[test]
fn majority_wins() {
    let s = |offset, error| Sample {
        at: 0,
        offset,
        error,
    };
    assert_eq!(select(&[]), None);
    assert_eq!(select(&[s(5, 9)]), Some(s(5, 9)));
    // Точный, но одинокий — не выбирается.
    let liar = s(3600 * US, 1);
    assert_eq!(select(&[liar, s(100, 900), s(300, 500)]), Some(s(300, 500)));
    assert_eq!(select(&[liar, s(100, 900)]), None);
}

/// Машина, у которой `uptime` идёт с ошибкой `ppm`, а часы подстраивает
/// `Discipline`: замеры каждые `every` секунд с шумом.
struct Machine {
    d: Discipline,
    /// Настоящее время от начала, мкс.
    t: i64,
    uptime: i64,
    wall: i64,
    ppm: i64,
    worst_back: i64,
}

impl Machine {
    fn new(ppm: i64, wrong_by: i64) -> Self {
        Self {
            d: Discipline::new(),
            t: 0,
            uptime: 0,
            wall: NOW + wrong_by,
            ppm,
            worst_back: US,
        }
    }

    fn error(&self) -> i64 {
        self.wall - (NOW + self.t)
    }

    fn run(&mut self, seconds: i64, every: i64) {
        for i in 0..seconds {
            if i % every == 0 {
                let noise = (i * 7919 % 2001) - 1000;
                self.d.sample(&Sample {
                    at: self.uptime,
                    offset: NOW + self.t - self.uptime + noise,
                    error: 1500,
                });
            }
            let up = US + self.ppm;
            let before = self.wall;
            let rate = match self.d.adjust(self.uptime, self.wall) {
                Adjust::Rate(r) => r,
                Adjust::Step(by, r) => {
                    self.wall += by;
                    r
                }
            };
            self.wall += up + (i128::from(up) * i128::from(rate) / 1_000_000_000) as i64;
            self.worst_back = self.worst_back.min(self.wall - before);
            self.uptime += up;
            self.t += US;
        }
    }
}

#[test]
fn slews_to_true_time_without_going_back() {
    // 1,5 с вперёд и частота +180 ppm: назад часы не идут ни на шаг.
    let mut m = Machine::new(180, 1_500_000);
    m.run(60, 16);
    assert!(m.error() > 200_000, "too fast: {}", m.error());
    m.run(4 * 3600, 64);
    assert!(m.error().abs() < 3_000, "{}", m.error());
    assert!(m.worst_back > 900_000, "{}", m.worst_back);
    assert!(
        (m.d.frequency() + 180_000).abs() < 10_000,
        "{}",
        m.d.frequency()
    );
    // Час без серверов: частота уже известна.
    let last = m.d.unix(m.uptime);
    for _ in 0..3600 {
        m.uptime += US + 180;
        m.t += US;
    }
    assert!((m.d.unix(m.uptime) - last - 3600 * US).abs() < 40_000);
}

#[test]
fn steps_forward_after_a_pause() {
    let mut m = Machine::new(-50, 0);
    m.run(3600, 64);
    let frequency = m.d.frequency();
    // Машину остановили на 90 с: настоящее время ушло, uptime — нет.
    m.t += 90 * US;
    m.run(2, 2);
    assert!(m.error().abs() < 5_000, "{}", m.error());
    assert_eq!(m.d.frequency(), frequency);
    assert!(m.worst_back >= 0);
}

#[test]
fn learns_a_frequency_that_is_off_by_percents() {
    let mut m = Machine::new(-17_000, 0);
    m.run(48, 16);
    m.run(600, 64);
    assert!(m.error().abs() < 3_000, "{}", m.error());
    // Живая миграция: частота другая, прежние замеры не годятся.
    m.ppm = 9_000;
    m.run(900, 64);
    assert!(m.error().abs() < 3_000, "{}", m.error());
    assert!((m.d.frequency() + 8_920_000).abs() < 50_000);
}

#[test]
fn large_error_at_boot_is_stepped() {
    for wrong in [-2 * STEP_US, -3600 * US, 7200 * US] {
        let mut m = Machine::new(0, wrong);
        m.run(1, 1);
        assert!(m.error().abs() < 2_000, "{wrong}: {}", m.error());
    }
}

#[test]
fn nothing_changes_without_samples() {
    assert_eq!(Discipline::new().adjust(5, NOW), Adjust::Rate(0));
}

/// Один сервер соврал машине без RTC, пока остальные молчали: часы не остаются
/// с его временем навсегда.
#[test]
fn time_from_a_single_server_is_not_final() {
    use wsos_clock::{Claim, PANIC_US, Trust, trust};
    let far = 2 * PANIC_US;
    let claim = |synced, quorum, clock_off, rtc_off| {
        trust(&Claim { quorum, synced, clock_off, rtc_off })
    };
    // Первая сверка.
    let start = |confirmed| Trust::Start { confirmed };
    assert_eq!(claim(None, false, far, None), start(false));
    assert_eq!(claim(None, true, far, None), start(true));
    assert_eq!(claim(None, false, far, Some(-US)), start(true));
    assert_eq!(claim(None, false, far, Some(far)), Trust::Ignore);
    assert_eq!(claim(None, true, far, Some(far)), start(true));
    // Время со слов одного: исправляют двое, один — нет.
    let follow = |confirmed| Trust::Follow { confirmed };
    assert_eq!(claim(Some(false), false, -far, None), Trust::Ignore);
    assert_eq!(claim(Some(false), true, -far, None), start(true));
    assert_eq!(claim(Some(false), true, -far, Some(-far)), start(true));
    assert_eq!(claim(Some(false), false, US, None), follow(false));
    assert_eq!(claim(Some(false), true, US, None), follow(true));
    // Подтверждённое: далёкий замер — только с согласия RTC.
    for quorum in [false, true] {
        assert_eq!(claim(Some(true), quorum, far, None), Trust::Ignore);
        assert_eq!(claim(Some(true), quorum, far, Some(far)), Trust::Ignore);
        assert_eq!(claim(Some(true), quorum, US, Some(far)), Trust::Ignore);
        assert_eq!(claim(Some(true), quorum, far, Some(5 * US)), follow(true));
        assert_eq!(claim(Some(true), quorum, US, Some(20 * US)), follow(true));
    }
}
