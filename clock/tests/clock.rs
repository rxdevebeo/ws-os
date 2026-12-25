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
    // Подтверждённое: далёкий замер — только с согласия RTC, а где RTC нет —
    // двух серверов: иначе после долгой паузы часы отстали бы навсегда.
    assert_eq!(claim(Some(true), false, far, None), Trust::Ignore);
    assert_eq!(claim(Some(true), true, far, None), start(true));
    assert_eq!(claim(Some(true), false, US, None), follow(true));
    for quorum in [false, true] {
        assert_eq!(claim(Some(true), quorum, far, Some(far)), Trust::Ignore);
        assert_eq!(claim(Some(true), quorum, US, Some(far)), Trust::Ignore);
        assert_eq!(claim(Some(true), quorum, far, Some(5 * US)), follow(true));
        assert_eq!(claim(Some(true), quorum, US, Some(20 * US)), follow(true));
    }
}

/// Пауза видна и по грубому сдвигу RTC, известному сразу после сверки, а
/// округление его секунд паузой не считается.
#[test]
fn a_pause_is_seen_against_the_rtc() {
    use wsos_clock::{PAUSE_US, RTC_ROUGH_US, RtcAhead, rtc_middle};
    assert_eq!(rtc_middle(10), 10 * US + US / 2);
    for exact in [false, true] {
        let usual = RtcAhead { us: 300_000, exact };
        let slack = PAUSE_US + if exact { 0 } else { RTC_ROUGH_US };
        for sign in [-1, 1] {
            assert!(!usual.moved(300_000 + sign * slack, 0));
            assert!(usual.moved(300_000 + sign * (slack + 1), 0));
            assert!(!usual.moved(300_000 + sign * (slack + RTC_ROUGH_US), RTC_ROUGH_US));
        }
    }
}

/// Отметки аварийных загрузок: окно — час, а отметка из будущего не
/// забывается и не живёт вечно.
#[test]
fn marks_from_the_future_count_as_now() {
    use wsos_clock::recent;
    assert_eq!(recent(&[100, 3_000, 5_000], 4_000, 3_600), [3_000, 4_000]);
    assert_eq!(recent(&[400, 401], 4_000, 3_600), [401]);
    assert_eq!(recent(&[], 4_000, 3_600), []);
    assert_eq!(recent(&[u64::MAX], 5, 3_600), [5]);
}

/// Сторож: остановка машины — не зависание, но зависание находится и на ядре,
/// чей таймер приходит редко.
#[test]
fn watchdog_tells_a_pause_from_a_hang() {
    use wsos_clock::stall::{Beat, beat};
    const L: u64 = 45_000_000;
    let s = 1_000_000;
    assert_eq!(beat(100 * s, 60 * s, 99 * s, false, L), Beat::Alive);
    assert_eq!(beat(105 * s, 60 * s, 104 * s, false, L), Beat::Stuck(L));
    // Минуту стояла вся машина: молчал и таймер.
    assert_eq!(beat(160 * s, 99 * s, 100 * s, false, L), Beat::Resumed);
    // Первая проверка на этом ядре: сравнить не с чем.
    assert_eq!(beat(160 * s, 99 * s, 0, false, L), Beat::Stuck(61 * s));
    // Зависание, а таймер — раз в 30 с: простили один раз, затем поймали.
    let (mut mark, mut tick, mut forgiven, mut found) = (100 * s, 100 * s, false, None);
    for now in (130 * s..400 * s).step_by(30 * s as usize) {
        match beat(now, mark, tick, forgiven, L) {
            Beat::Resumed => (mark, forgiven) = (now, true),
            Beat::Stuck(_) => {
                found = Some(now);
                break;
            }
            _ => {}
        }
        tick = now;
    }
    assert!(found.is_some_and(|at| at <= 250 * s), "{found:?}");
    // Счётчик тактов ушёл назад.
    assert_eq!(beat(10 * s, 60 * s, 59 * s, false, L), Beat::Backwards);
    assert_eq!(beat(10 * s, 11 * s, 9 * s, false, L), Beat::Alive);
}

#[test]
fn a_pause_is_not_waiting_for_a_lock() {
    use wsos_clock::stall::Patience;
    let mut p = Patience::new(1_000, 100);
    assert_eq!(p.waited(1_010), 10);
    // Машина стояла: в счёт — только предел скачка.
    assert_eq!(p.waited(9_000_000), 110);
    assert_eq!(p.waited(9_000_005), 115);
    // Назад — не ожидание, и дальше счёт идёт.
    assert_eq!(p.waited(50), 115);
    assert_eq!(p.waited(60), 125);
}

/// Поддельные ответы, каждый ближе `PANIC_US`, вместе уводят часы не дальше
/// него, и в RTC такое время не пишется.
#[test]
fn small_forged_steps_do_not_add_up() {
    use wsos_clock::{Anchor, PANIC_US};
    let raw = NOW;
    for sign in [-1, 1] {
        let mut a = Anchor::new(raw, NOW, 0);
        let (mut offset, mut now) = (NOW, 0);
        for _ in 0..100 {
            now += 1024 * US;
            let next = offset + sign * 900 * US;
            if a.allows(raw, next, now) {
                offset = next;
                a.accepted(raw, offset, now, false);
                // Следующий ответ согласен с часами, а RTC — нет.
                a.accepted(raw, offset, now, true);
            }
        }
        assert!((offset - NOW).abs() <= PANIC_US + now / 1000);
        assert!((offset - NOW).abs() >= 900 * US);
        assert!(!a.may_write(raw, offset, now));
    }
}

#[test]
fn a_pause_and_a_retuned_rtc_keep_the_anchor_right() {
    use wsos_clock::Anchor;
    // RTC и так врал на три часа: на запись это не влияет.
    let ahead = 3 * 3600 * US;
    let mut a = Anchor::new(NOW + ahead, NOW, 0);
    assert!(a.may_write(NOW + ahead, NOW, 0));
    a.written(-ahead);
    assert_eq!(a.strayed(NOW, NOW), 0);
    // Машина стояла неделю: вместе прыгнули RTC и настоящее время.
    let week = 7 * 24 * 3600 * US;
    assert!(a.allows(NOW + week, NOW + week, 60 * US));
    a.accepted(NOW + week, NOW + week, 60 * US, false);
    // RTC перевёл хост: часы и сервер согласны.
    let raw = NOW + week + ahead;
    assert!(!a.allows(raw, NOW + week, 120 * US));
    a.accepted(raw, NOW + week, 120 * US, true);
    assert_eq!(a.strayed(raw, NOW + week), 0);
}
