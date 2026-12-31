//! Настенное время: `CLOCK_REALTIME`, метки журналов, сроки сертификатов.
//!
//! Часы — прямая от TSC: момент, время Unix в этот момент и ход (мкс за
//! такт). Старт — по CMOS (`rtc`), дальше раз в секунду ход чуть меняется
//! так, чтобы часы сошлись с настоящим временем (крейт `clock`). Назад они
//! не идут: спешащие замедляются; шагом переводятся только отставшие на
//! полсекунды и больше (машину останавливали) или спешащие больше чем на
//! 10 с (CMOS врал). Те же числа — у программ в vDSO (`user::vdso`).
//!
//! Откуда настоящее время:
//! - SNTP (`ntp` в манифесте; без него — серверы от DHCP, у AWS и Google —
//!   их внутренний адрес, иначе pool.ntp.org). Ответы не подписаны, поэтому
//!   замер дальше [`PANIC_US`] от RTC не принимается: после первой сверки —
//!   вовсе, при первой — без второго согласного сервера (`accept`). Шаги
//!   короче складываются: вместе они уводят часы от RTC не дальше того же
//!   предела ([`wsos_clock::Anchor`]).
//! - RTC, пока ни один сервер не ответил. Нет его (машина Hyper-V второго
//!   поколения) — часы идут от [`wsos_clock::MIN_UNIX_US`], и первому серверу
//!   верят без второго: сравнить не с чем. После первой сверки он только
//!   показывает паузу машины: его показание уходит от часов на секунду и
//!   больше — серверы спрашиваются сразу, а не по расписанию. Без RTC паузу
//!   видно только по серверам, и длинную подтверждают двое.
//!
//! О шаге часов узнают те, кто решал по прежнему времени (`stepped`): выбор
//! сертификата, выпуск ACME, процесс `wsos:http`.
//!
//! RTC пишется ([`write_rtc`]), когда часы сверены с сервером и сошлись, а RTC
//! ушёл от них дальше [`RTC_WRITE_US`], и при штатной остановке
//! ([`save_rtc`]): после перезагрузки без сети время снова верное (сроки
//! сертификатов, ACME, JWT). Без сверки RTC не пишется — его время и так
//! единственное.

use crate::net::{resolve, udp};
use crate::sync::IrqMutex;
use crate::{metrics, rtc, time};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::net::{IpAddr, SocketAddr};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use wsos_clock::{
    Adjust, Anchor, Claim, Discipline, PAUSE_US, RTC_ROUGH_US, Reply, RtcAhead, Sample, Trust, rtc_middle,
};

// --- Прямая времени ------------------------------------------------------------

/// Нечётный — прямую меняют.
static SEQ: AtomicU32 = AtomicU32::new(0);
static AT_TSC: AtomicU64 = AtomicU64::new(0);
static AT_UNIX_US: AtomicU64 = AtomicU64::new(0);
/// Микросекунды за такт, с фиксированной точкой 2^-32.
static US_PER_TICK: AtomicU64 = AtomicU64::new(0);

/// (такт, мкс за такт 2^-32, время Unix в этот такт) — для vDSO.
pub fn vdso_params() -> (u64, u64, u64) {
    (
        AT_TSC.load(Ordering::Relaxed),
        US_PER_TICK.load(Ordering::Relaxed),
        AT_UNIX_US.load(Ordering::Relaxed),
    )
}

fn at(tsc: u64) -> u64 {
    // Другое ядро могло прочитать TSC чуть раньше точки отсчёта.
    let ticks = tsc.saturating_sub(AT_TSC.load(Ordering::Relaxed));
    let us = (u128::from(ticks) * u128::from(US_PER_TICK.load(Ordering::Relaxed))) >> 32;
    AT_UNIX_US.load(Ordering::Relaxed) + us as u64
}

/// Текущее время Unix в микросекундах.
pub fn now_unix_us() -> u64 {
    // Предел повторов — для отчёта о сбое: он может прервать саму запись.
    for _ in 0..1_000_000 {
        let seq = SEQ.load(Ordering::Acquire);
        if seq % 2 == 0 {
            let now = at(time::rdtsc());
            core::sync::atomic::fence(Ordering::Acquire);
            if SEQ.load(Ordering::Relaxed) == seq {
                return now;
            }
        }
        core::hint::spin_loop();
    }
    at(time::rdtsc())
}

/// Новая прямая от этого момента: время — как было плюс `step_us`, ход — с
/// поправкой `ppb` миллиардных долей. Меняет только CPU 0.
fn set(step_us: i64, ppb: i64) {
    let (_, nominal) = time::vdso_params();
    let rate = i128::from(nominal) * i128::from(1_000_000_000 + ppb) / 1_000_000_000;
    x86_64::instructions::interrupts::without_interrupts(|| {
        let tsc = time::rdtsc();
        let now = at(tsc).saturating_add_signed(step_us);
        SEQ.fetch_add(1, Ordering::AcqRel);
        core::sync::atomic::fence(Ordering::Release);
        AT_TSC.store(tsc, Ordering::Relaxed);
        AT_UNIX_US.store(now, Ordering::Relaxed);
        US_PER_TICK.store(rate as u64, Ordering::Relaxed);
        SEQ.fetch_add(1, Ordering::Release);
        crate::user::vdso_update();
    });
}

/// Время Unix нулевой микросекунды от загрузки по часам на момент их запуска
/// (0 — часы ещё не запущены).
static BOOT_UNIX_US: AtomicU64 = AtomicU64::new(0);

/// Время на момент загрузки — из CMOS. Без него — заведомо прошлое: отставшие
/// часы первая сверка переводит шагом вперёд.
pub fn init() {
    let unix_us = match rtc::init(cfg!(feature = "no-rtc-test") || crate::acpi::no_cmos_clock()) {
        Some(unix) => unix.saturating_mul(1_000_000),
        None => wsos_clock::MIN_UNIX_US,
    };
    set(unix_us, 0);
    BOOT_UNIX_US.store(
        now_unix_us().saturating_sub(time::uptime_us()),
        Ordering::Release,
    );
}

/// Время Unix записи, сделанной до запуска часов, по её времени от загрузки
/// (`None` — часы не запущены). Считается по часам на момент запуска, а не
/// по нынешним: шаг сверки сдвигает только то, что записано после него, и
/// записи до запуска часов не обгоняют записи сразу после.
pub fn before_start_unix_us(uptime_us: u64) -> Option<u64> {
    let boot = BOOT_UNIX_US.load(Ordering::Acquire);
    (boot != 0).then(|| boot + uptime_us)
}

// --- Подстройка ----------------------------------------------------------------

/// Погрешность секунды RTC, мкс: её смена ловится опросом раз в 10 мс.
const RTC_ERROR_US: i64 = 10_000;
const RTC_PERIOD_MS: u64 = 60_000;
/// RTC ушёл от сверенных часов дальше — переписать. Больше секунды: столько
/// показание RTC и так отличается внутри секунды.
const RTC_WRITE_US: i64 = 1_500_000;
/// Сверка не старше (с) и часы от неё не дальше (мкс): только тогда время
/// пишется в RTC.
const RTC_WRITE_SYNC_S: u64 = 2 * MAX_POLL_S;
const RTC_WRITE_CLOCK_US: i64 = 100_000;
/// Записей в RTC: замер [`watch_rtc`], на который попала запись, не в счёт.
static RTC_WRITES: AtomicU32 = AtomicU32::new(0);
/// Между опросами серверов, с: короче — после загрузки, дальше вдвое.
const FIRST_POLL_S: u64 = 16;
const MAX_POLL_S: u64 = 1024;
const MAX_SERVERS: usize = 4;
const REPLY_TIMEOUT_MS: u64 = 1500;

struct Sync {
    discipline: Discipline,
    /// Последняя сверка: когда (uptime), сервер, насколько часы впереди
    /// настоящего времени и погрешность.
    last: Option<(u64, SocketAddr, i64, i64)>,
    /// Время подтвердили RTC или второй сервер (`wsos_clock::trust`).
    confirmed: bool,
    /// Сколько RTC обычно впереди настоящего времени: известно с первой же
    /// сверки, сначала грубо.
    rtc_ahead: Option<RtcAhead>,
    /// От чего меряется весь увод часов; `None` — RTC ещё не с чем сравнить.
    anchor: Option<Anchor>,
    servers: Vec<SocketAddr>,
    source: &'static str,
}

static STATE: IrqMutex<Sync> = IrqMutex::new(
    "clock",
    Sync {
        discipline: Discipline::new(),
        last: None,
        confirmed: false,
        rtc_ahead: None,
        anchor: None,
        servers: Vec::new(),
        source: "",
    },
);
/// Спросить серверы, не дожидаясь срока.
static ASK_NOW: AtomicBool = AtomicBool::new(false);

fn uptime() -> i64 {
    time::uptime_us() as i64
}

/// Показание RTC относительно `uptime`; показывающий прошлое — как его
/// отсутствие.
fn rtc_raw() -> Option<i64> {
    let rtc = rtc_middle(rtc::read_unix()?);
    (rtc >= wsos_clock::MIN_UNIX_US).then(|| rtc - uptime())
}

pub fn spawn(executor: &mut crate::executor::Executor) {
    executor.spawn(keep());
    if rtc::present() {
        executor.spawn(watch_rtc());
    }
    executor.spawn(ask_servers());
}

/// Раз в секунду: ход часов по последним замерам.
async fn keep() {
    loop {
        crate::timer::sleep_ms(1000).await;
        let (adjust, synced) = {
            let state = STATE.lock();
            if !state.discipline.ready() {
                continue;
            }
            let (up, wall) = (uptime(), now_unix_us() as i64);
            let ahead = wall - state.discipline.unix(up);
            metrics::TIME_OFFSET_MS.set(ahead.unsigned_abs() / 1000);
            (
                state.discipline.adjust(up, wall),
                state.last.map_or(0, |(at, ..)| at),
            )
        };
        metrics::TIME_SYNC_AGE_S.set((time::uptime_us() - synced) / 1_000_000);
        match adjust {
            Adjust::Rate(ppb) => set(0, ppb),
            Adjust::Step(by, ppb) => {
                let before = now_unix_us() / 1_000_000;
                set(by, ppb);
                let text = alloc::format!("clock stepped by {} ms", by / 1000);
                log!("time", "{text}, was {}", format(before * 1_000_000));
                crate::audit::record("time", &text);
                stepped(by);
            }
        }
        crate::gateway::ring3::follow_clock();
    }
}

static STEPS: AtomicU64 = AtomicU64::new(0);

/// Сколько раз часы переводили шагом.
pub fn steps() -> u64 {
    STEPS.load(Ordering::Relaxed)
}

/// Часы переведены шагом: решения, принятые по прежнему времени, — заново.
fn stepped(by: i64) {
    STEPS.fetch_add(1, Ordering::Relaxed);
    crate::tls::clock_stepped();
    crate::acme::clock_stepped(by);
}

/// Время Unix (с), которому можно верить: раньше него часы заведомо не
/// выставлены — 19 декабря 2026.
pub const KNOWN_PAST: u64 = 1_797_638_400;

/// Выставлены ли часы вообще: без RTC и до первой сверки они начинаются с
/// 2025 года.
pub fn plausible() -> bool {
    now_unix_us() / 1_000_000 >= KNOWN_PAST
}

/// Время подтверждено: сверено с серверами не со слов одного из них.
pub fn confirmed() -> bool {
    let state = STATE.lock();
    state.last.is_some() && state.confirmed
}

/// Раз в минуту ловит смену секунды RTC: в этот момент настоящее время равно
/// его показанию с точностью [`RTC_ERROR_US`].
async fn watch_rtc() {
    loop {
        crate::timer::sleep_ms(RTC_PERIOD_MS).await;
        let writes = RTC_WRITES.load(Ordering::Acquire);
        let Some(first) = rtc::read_unix() else { continue };
        let mut edge = None;
        for _ in 0..120 {
            crate::timer::sleep_ms(10).await;
            let Some(s) = rtc::read_unix() else { break };
            if s != first {
                edge = Some((s * 1_000_000, uptime()));
                break;
            }
        }
        let Some((unix, at)) = edge else { continue };
        let mut state = STATE.lock();
        if RTC_WRITES.load(Ordering::Acquire) != writes {
            continue;
        }
        if state.last.is_none() {
            state.discipline.sample(&Sample {
                at,
                offset: unix - at,
                error: RTC_ERROR_US,
            });
            continue;
        }
        let ahead = unix - state.discipline.unix(at);
        match state.rtc_ahead {
            Some(usual) if usual.moved(ahead, 0) => {
                log!(
                    "time",
                    "RTC moved {} ms against the clock: the machine was paused?",
                    (ahead - usual.us) / 1000
                );
                ASK_NOW.store(true, Ordering::Release);
            }
            // Обычный сдвиг (не пауза машины: тогда отстали часы, а не RTC).
            _ => {
                state.rtc_ahead = Some(RtcAhead {
                    us: ahead,
                    exact: true,
                });
                if ahead.abs() > RTC_WRITE_US && synced(&state) {
                    drop(state);
                    write_rtc("drifted").await;
                }
            }
        }
    }
}

/// Обычный сдвиг RTC по его показанию прямо сейчас: грубо, зато без минуты
/// ожидания [`watch_rtc`], в которую пауза машины осталась бы незамеченной.
fn rough_ahead(state: &Sync) -> Option<RtcAhead> {
    let rtc = rtc::read_unix()?;
    Some(RtcAhead {
        us: rtc_middle(rtc) - state.discipline.unix(uptime()),
        exact: false,
    })
}

/// Часы сверены недавно, не со слов одного сервера и от сверки не ушли: их
/// время можно писать в RTC. В машине, продолженной из снимка, отстали часы,
/// а не RTC. Часы, которые серверы увели от RTC после первой сверки, — тоже
/// нет: их ответы не подписаны.
fn synced(state: &Sync) -> bool {
    let Some((at, ..)) = state.last else {
        return false;
    };
    let up = uptime();
    let led_away = state.anchor.zip(rtc_raw()).is_some_and(|(anchor, raw)| {
        !anchor.may_write(raw, state.discipline.unix(up) - up, up)
    });
    state.confirmed
        && !led_away
        && !crate::vmgenid::changed()
        && state.discipline.ready()
        && time::uptime_us().saturating_sub(at) <= RTC_WRITE_SYNC_S * 1_000_000
        && (now_unix_us() as i64 - state.discipline.unix(up)).abs() <= RTC_WRITE_CLOCK_US
}

/// Пишет время часов в RTC в момент смены его секунды: с этого момента до
/// следующей смены RTC показывает время, округлённое до секунды (ход
/// делителя запись не сбрасывает, поэтому так точнее, чем в случайный
/// момент). Выученный сдвиг RTC — заново.
async fn write_rtc(why: &str) {
    let Some(first) = rtc::read_unix() else { return };
    for _ in 0..1100 {
        crate::timer::sleep_ms(1).await;
        if rtc::read_unix() != Some(first) {
            break;
        }
    }
    let mut state = STATE.lock();
    let wall = now_unix_us() as i64;
    let was = rtc_middle(rtc::read_unix().unwrap_or(first)) - wall;
    let unix = (wall + 500_000).div_euclid(1_000_000);
    RTC_WRITES.fetch_add(1, Ordering::AcqRel);
    if !rtc::write_unix(unix) {
        drop(state);
        log!("time", "WARNING: RTC not set: {} is outside 2000-2099", format(wall as u64));
        return;
    }
    state.rtc_ahead = Some(RtcAhead {
        us: 0,
        exact: false,
    });
    if let Some(anchor) = &mut state.anchor {
        anchor.written(-was);
    }
    drop(state);
    metrics::TIME_RTC_WRITES.inc();
    log!(
        "time",
        "RTC set to {} ({why}; it was {} ms {})",
        format((unix * 1_000_000) as u64),
        was.unsigned_abs() / 1000,
        if was < 0 { "behind" } else { "ahead" }
    );
}

/// Штатная остановка: часы сверены и RTC от них ушёл — переписать его,
/// иначе следующая загрузка начнётся с его времени. Сдвиг — выученный
/// [`watch_rtc`] (точный, порог — полсекунды); пока он грубый — по показанию
/// RTC сейчас: оно ошибается до секунды, порог — [`RTC_WRITE_US`] (иначе
/// RTC, только что записанный, переписывался бы снова).
///
/// RTC, ушедший от обычного сдвига, не трогаем: машина стояла после последней
/// проверки, отстали часы, и запись испортила бы единственное верное время.
pub async fn save_rtc() {
    let stale = {
        let state = STATE.lock();
        let Some(rtc) = rtc::read_unix() else { return };
        let rough = rtc_middle(rtc) - now_unix_us() as i64;
        match state.rtc_ahead {
            Some(usual) if usual.moved(rough, RTC_ROUGH_US) => {
                drop(state);
                log!(
                    "time",
                    "RTC moved {} ms against the clock: the machine was paused, RTC is left as it is",
                    (rough - usual.us) / 1000
                );
                return;
            }
            // После паузы: длинная и сама делает часы несверенными, а сказать
            // о ней надо.
            _ if !synced(&state) => return,
            Some(RtcAhead { us, exact: true }) => us.abs() > RTC_ROUGH_US + RTC_ERROR_US,
            _ => rough.abs() > RTC_WRITE_US,
        }
    };
    if stale {
        write_rtc("clean stop").await;
    }
}

/// Настоящее время по RTC с его обычным сдвигом: (замер, есть ли сдвиг).
fn by_rtc(state: &Sync) -> Option<Sample> {
    let ahead = state.rtc_ahead?;
    let rtc = rtc::read_unix()?;
    let at = uptime();
    Some(Sample {
        at,
        offset: rtc_middle(rtc) - ahead.us - at,
        error: RTC_ROUGH_US + ahead.error(),
    })
}

async fn ask_servers() {
    let configured = crate::apps::get().and_then(|m| m.ntp.as_deref());
    if configured.is_some_and(<[_]>::is_empty) {
        log!("time", "ntp is off: time follows the RTC");
        return;
    }
    let mut period = FIRST_POLL_S;
    loop {
        let urgent = ASK_NOW.swap(false, Ordering::AcqRel);
        // Отдельной строкой: иначе замок держался бы всё ожидание ответа.
        let known = STATE.lock().servers.clone();
        let mut found = round(&known).await;
        if found.is_none() {
            // Адреса могли смениться.
            let (servers, source) = servers(configured).await;
            found = round(&servers).await;
            let mut state = STATE.lock();
            (state.servers, state.source) = (servers, source);
        }
        // Первая сверка, несогласная с RTC, требует двух согласных. Одного
        // достаточно, если его назвал владелец или это сервер самого облака:
        // адрес из DHCP и DNS подменит и сосед.
        let named = {
            let state = STATE.lock();
            state.servers.len() == 1 && matches!(state.source, "manifest" | "cloud")
        };
        match found {
            Some((server, sample, agree)) => accept(server, &sample, agree >= 2 || named),
            None => {
                metrics::TIME_SYNC_FAILURES.inc();
                let mut state = STATE.lock();
                if urgent && let Some(sample) = by_rtc(&state) {
                    log!("time", "no time server answers: time from the RTC");
                    state.discipline.sample(&sample);
                }
            }
        }
        for _ in 0..period {
            crate::timer::sleep_ms(1000).await;
            if ASK_NOW.load(Ordering::Acquire) {
                period = FIRST_POLL_S;
                break;
            }
        }
        period = (period * 2).min(MAX_POLL_S);
    }
}

/// Замер сервера. `quorum` — с ним согласны два сервера (или он один и назван
/// в манифесте либо облаком).
///
/// Ответы SNTP не подписаны (аудит 2026-12-16, M3; решает
/// [`wsos_clock::trust`]):
/// - первая сверка, дальше [`PANIC_US`] от RTC, принимается, только если
///   согласны два сервера (RTC мог и врать, но тогда серверов двое);
/// - без RTC первой верят и со слов одного, но такое время исправят двое;
/// - после подтверждённой — замер дальше [`PANIC_US`] от RTC с его обычным сдвигом
///   не принимается вовсе: подделка не уводит часы шаг за шагом. Без RTC его
///   подтверждают два сервера: иначе часы машины, стоявшей дольше, остались
///   бы неверными навсегда;
/// - ближе — принимается, пока все такие шаги вместе не ушли от RTC дальше
///   того же предела ([`Anchor::allows`]);
/// - обычный сдвиг RTC подделкой не переучивается: только когда сервер
///   согласен с часами, а RTC — нет (его перевели).
fn accept(server: SocketAddr, sample: &Sample, quorum: bool) {
    let mut state = STATE.lock();
    let wall = now_unix_us() as i64;
    let ahead = wall - (uptime() + sample.offset);
    let synced = state.last.is_some().then_some(state.confirmed);
    let rtc_off = match synced {
        // RTC, показывающий прошлое, — как его отсутствие.
        None => rtc::read_unix()
            .map(|s| s * 1_000_000)
            .filter(|&rtc| rtc >= wsos_clock::MIN_UNIX_US)
            .map(|rtc| rtc - (uptime() + sample.offset)),
        Some(_) => by_rtc(&state).map(|rtc| rtc.offset - sample.offset),
    };
    let (raw, up) = (rtc_raw(), uptime());
    let led_away = state.anchor.zip(raw).filter(|(a, raw)| !a.allows(*raw, sample.offset, up));
    let rtc_off = match (synced, led_away) {
        (Some(true), Some((anchor, raw))) => Some(anchor.strayed(raw, sample.offset)),
        _ => rtc_off,
    };
    let claim = Claim {
        quorum,
        synced,
        clock_off: ahead,
        rtc_off,
    };
    let first = match wsos_clock::trust(&claim) {
        Trust::Ignore => {
            metrics::TIME_SYNC_FAILURES.inc();
            match (synced, rtc_off) {
                (None, Some(off)) => log!(
                    "time",
                    "WARNING: {server} says the RTC is off by {} s, no second server agrees: ignored",
                    off / 1_000_000
                ),
                (Some(false), _) => log!(
                    "time",
                    "WARNING: {server} says the clock is off by {} s, no second server agrees: ignored",
                    -ahead / 1_000_000
                ),
                (_, None) => log!(
                    "time",
                    "WARNING: {server} says the clock is off by {} s, there is no RTC and no second server agrees: ignored",
                    -ahead / 1_000_000
                ),
                _ => log!(
                    "time",
                    "WARNING: {server} says the clock is off by {} s, RTC does not agree: ignored",
                    -ahead / 1_000_000
                ),
            }
            return;
        }
        Trust::Start { confirmed } => {
            if !confirmed {
                log!(
                    "time",
                    "WARNING: only {server} answers and there is no RTC to compare with: its time is used until two servers agree"
                );
            }
            // Замеры RTC — с другой погрешностью и другим сдвигом.
            state.discipline = Discipline::new();
            state.confirmed = confirmed;
            true
        }
        Trust::Follow { confirmed } => {
            state.confirmed = confirmed;
            false
        }
    };
    state.discipline.sample(sample);
    state.last = Some((time::uptime_us(), server, ahead, sample.error));
    metrics::TIME_SYNCS.inc();
    if first || ahead.abs() > 100_000 {
        log!(
            "time",
            "{server}: clock is {} ms {}, +-{} ms",
            ahead.abs() / 1000,
            if ahead < 0 { "behind" } else { "ahead" },
            sample.error / 1000
        );
    }
    // Сервер согласен с часами, RTC — нет: перевели RTC, его сдвиг —
    // заново. Скачок часов сдвиг не трогает: пауза машины RTC не сбивает.
    let retuned = ahead.abs() <= PAUSE_US && rtc_off.is_some_and(|d| d.abs() > 10 * PAUSE_US);
    if first || retuned || state.rtc_ahead.is_none() {
        state.rtc_ahead = rough_ahead(&state);
    }
    if let Some(raw) = raw {
        match &mut state.anchor {
            Some(anchor) if !first => anchor.accepted(raw, sample.offset, up, retuned),
            anchor => *anchor = Some(Anchor::new(raw, sample.offset, up)),
        }
    }
}

/// Спрашивает серверы по очереди; сервер и замер, с которым согласно
/// большинство.
async fn round(servers: &[SocketAddr]) -> Option<(SocketAddr, Sample, usize)> {
    let mut answers: Vec<(SocketAddr, Sample)> = Vec::new();
    for &server in servers {
        let mut cookie = [0; 8];
        crate::rng::fill(&mut cookie).ok()?;
        let cookie = u64::from_le_bytes(cookie);
        let answer = udp::exchange(
            server,
            &wsos_clock::request(cookie),
            REPLY_TIMEOUT_MS,
            |data, sent| match wsos_clock::reply(data, cookie, sent as i64, uptime()) {
                Reply::Invalid => None,
                other => Some(other),
            },
        )
        .await;
        if let Some(Reply::Time(sample)) = answer {
            answers.push((server, sample));
        }
    }
    let samples: Vec<Sample> = answers.iter().map(|(_, s)| *s).collect();
    let best = wsos_clock::select(&samples);
    if best.is_none() && !samples.is_empty() {
        log!("time", "WARNING: time servers disagree: {answers:?}");
    }
    let best = best?;
    let agree = samples
        .iter()
        .filter(|o| (o.offset - best.offset).abs() <= o.error + best.error + PAUSE_US)
        .count();
    answers
        .into_iter()
        .find(|(_, s)| *s == best)
        .map(|(server, s)| (server, s, agree))
}

/// Адреса серверов и откуда они.
async fn servers(
    configured: Option<&[wsos_manifest::NtpServer]>,
) -> (Vec<SocketAddr>, &'static str) {
    let mut out: Vec<SocketAddr> = Vec::new();
    if let Some(list) = configured {
        let each = (MAX_SERVERS / list.len()).max(1);
        for s in list {
            let addrs = match wsos_manifest::parse_ip(&s.host) {
                Some(ip) => alloc::vec![ip],
                None => resolve::lookup(&s.host).await,
            };
            out.extend(addrs.iter().take(each).map(|&a| SocketAddr::new(a, s.port)));
        }
        return (out, "manifest");
    }
    if let Some(ip) = crate::net::cloud_ntp() {
        return (alloc::vec![SocketAddr::new(ip, 123)], "cloud");
    }
    let given: Vec<IpAddr> = crate::net::dhcp_ntp();
    if !given.is_empty() {
        out.extend(
            given
                .iter()
                .take(MAX_SERVERS)
                .map(|&a| SocketAddr::new(a, 123)),
        );
        return (out, "dhcp");
    }
    let pool = resolve::lookup("pool.ntp.org").await;
    out.extend(
        pool.iter()
            .take(MAX_SERVERS)
            .map(|&a| SocketAddr::new(a, 123)),
    );
    (out, "pool.ntp.org")
}

// --- Консоль -------------------------------------------------------------------

/// `2026-12-13 01:02:03.456` UTC.
pub fn format(unix_us: u64) -> String {
    let s = unix_us / 1_000_000;
    let day = s % 86_400;
    alloc::format!(
        "{} {:02}:{:02}:{:02}.{:03}",
        wsos_manifest::tls::date(s as i64),
        day / 3600,
        day / 60 % 60,
        day % 60,
        unix_us / 1000 % 1000
    )
}

/// Команда `time`.
pub fn text() -> String {
    let state = STATE.lock();
    let (up, wall) = (uptime(), now_unix_us());
    let mut text = alloc::format!("{} UTC\n", format(wall));
    match &state.last {
        Some((at, server, ahead, error)) => {
            let now_ahead = wall as i64 - state.discipline.unix(up);
            let _ = writeln!(
                text,
                "synced with {server} {} s ago: the clock was {:+} ms off (+-{} ms), now {:+} ms",
                (time::uptime_us() - at) / 1_000_000,
                ahead / 1000,
                error / 1000,
                now_ahead / 1000
            );
        }
        None if state.discipline.ready() => {
            text.push_str("no time server has answered: time follows the RTC\n")
        }
        None => text.push_str("not synced: time of the RTC at boot\n"),
    }
    if !state.servers.is_empty() {
        let list: Vec<String> = state.servers.iter().map(ToString::to_string).collect();
        let _ = writeln!(text, "servers ({}): {}", state.source, list.join(", "));
    }
    if state.discipline.ready() {
        let _ = writeln!(
            text,
            "TSC frequency correction: {:+} ppm",
            state.discipline.frequency() / 1000
        );
    }
    text
}
