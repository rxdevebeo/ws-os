//! Замер сканеров (шаг 0): сколько адресов и запросов в
//! сутки приходит по четырём признакам. Решений здесь нет — по цифрам
//! выбираются пороги.
//!
//! Итог дня — запись `scans` в журнале и строка лога, они остаются на томе.
//! Счёт начатого дня и список прошедших — в служебном файле [`FILE`]: он
//! пишется перед штатной остановкой и раз в [`PERIOD_US`], если есть новое, и
//! следующая загрузка продолжает с него. Сбой теряет не больше этого срока.
//! Из текста посетителя не хранится ничего: пути — номера из списка ловушек
//! ([`wsos_gateway::scan::TRAPS`]). Сам счёт — [`wsos_gateway::scan::Tally`].

use crate::metrics::{self, Counter};
use crate::sync::IrqMutex;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::net::IpAddr;
use core::sync::atomic::{AtomicBool, Ordering};
pub use wsos_gateway::scan::Kind;
use wsos_gateway::scan::{Day, Ended, KINDS, NAMES, PORTS, Seen, TRAPS, Tally, trap};
use wsos_web::admission::client_net;

const COUNTERS: [&Counter; KINDS] = [
    &metrics::SCAN_PORT,
    &metrics::SCAN_UDP,
    &metrics::SCAN_PATH,
    &metrics::SCAN_HOST,
];
const TOP: usize = 10;

/// Служебный файл со счётом.
const FILE: &str = "scans";
#[cfg(not(feature = "short-trial"))]
const PERIOD_US: u64 = 5 * 60 * 1_000_000;
#[cfg(feature = "short-trial")]
const PERIOD_US: u64 = 5_000_000;
const POLL_MS: u64 = 5_000;
/// Столько ждать сверки часов, если без неё день неизвестен, мкс.
const CLOCK_WAIT_US: u64 = 60_000_000;

static STATE: IrqMutex<Tally> = IrqMutex::new("scans", Tally::new());
/// Счёт прошлой загрузки прочитан: до этого файл не перезаписывать.
static LOADED: AtomicBool = AtomicBool::new(false);
/// Есть незаписанное.
static CHANGED: AtomicBool = AtomicBool::new(false);
/// Кончились сутки: записать сейчас, иначе сбой повторил бы их итог.
static ENDED: AtomicBool = AtomicBool::new(false);

fn date(day: u64) -> String {
    let mut s = crate::clock::format(day * 86_400_000_000);
    s.truncate(10);
    s
}

fn today() -> u64 {
    crate::clock::now_unix_us() / 86_400_000_000
}

/// Итог суток — в лог и журнал. Без замка [`STATE`].
fn report(ended: Option<Ended>) {
    let Some((day, totals)) = ended else { return };
    let line = totals.line();
    log!("scans", "{}: {line}", date(day));
    crate::audit::record("scans", &alloc::format!("day={} {line}", date(day)));
    CHANGED.store(true, Ordering::Release);
    ENDED.store(true, Ordering::Release);
}

/// Переходит к нынешним суткам.
fn roll() {
    let ended = STATE.lock().roll(today());
    report(ended);
}

fn event(kind: Kind, addr: IpAddr, note: impl FnOnce(&mut Seen), day: impl FnOnce(&mut Day)) {
    COUNTERS[kind as usize].inc();
    let ended = {
        let mut st = STATE.lock();
        let ended = st.roll(today());
        if let Some(seen) = st.event(kind, client_net(addr), || crate::memory::heap_allows(1024)) {
            note(seen);
        }
        day(&mut st.today);
        ended
    };
    CHANGED.store(true, Ordering::Release);
    report(ended);
}

/// Продолжает счёт прошлой загрузки и пишет его на том. Без тома счёт — до
/// перезагрузки.
pub fn start() {
    if !crate::volume::mounted() {
        return;
    }
    crate::executor::spawn(async {
        // Под запертым ключом файл не проверить, а с часами из прошлого день
        // счёта был бы не тот.
        while crate::vaultkey::locked()
            || (!crate::clock::plausible() && crate::time::uptime_us() < CLOCK_WAIT_US)
        {
            crate::timer::sleep_ms(POLL_MS).await;
        }
        load();
        let mut due = crate::time::uptime_us() + PERIOD_US;
        loop {
            crate::timer::sleep_ms(POLL_MS).await;
            roll();
            if ENDED.swap(false, Ordering::AcqRel) || crate::time::uptime_us() >= due {
                due = crate::time::uptime_us() + PERIOD_US;
                save().await;
            }
        }
    });
}

fn load() {
    if let Some(data) = crate::volume::kernel_file(FILE) {
        roll();
        match Tally::parse(&data) {
            Some(saved) => {
                let ended = STATE.lock().restore(saved);
                report(ended);
            }
            None => log!("scans", "WARNING: the counts of the previous boot are not readable: counting anew"),
        }
    }
    LOADED.store(true, Ordering::Release);
}

/// Пишет счёт на том, если в нём есть новое.
pub async fn save() {
    if !LOADED.load(Ordering::Acquire)
        || crate::vaultkey::locked()
        || !CHANGED.swap(false, Ordering::AcqRel)
    {
        return;
    }
    let render = || {
        // Память — до замка: под ним прерывания запрещены.
        let len = STATE.lock().encoded_len();
        let mut out = Vec::with_capacity(len + 1024);
        STATE.lock().encode(&mut out);
        out
    };
    if let Err(e) = crate::volume::write_kernel_file(FILE, render).await {
        CHANGED.store(true, Ordering::Release);
        log!("scans", "the counts of today are not saved on the volume (error {e})");
    }
}

/// SYN с адреса `src` на порт `port`.
pub fn syn(src: IpAddr, port: u16) {
    if crate::net::tcp::is_open(port) {
        return;
    }
    event(Kind::Port, src, |seen| seen.port(port), |_| {});
}

/// Датаграмма на закрытый порт.
pub fn udp(src: IpAddr) {
    event(Kind::Udp, src, |_| {}, |_| {});
}

/// Запрос с чужим `Host`.
pub fn host(client: IpAddr) {
    event(Kind::Host, client, |_| {}, |_| {});
}

/// Ответ 404 на путь `path`; `reached` — отвечала программа.
pub fn not_found(client: IpAddr, path: &[u8], reached: bool) {
    let Some(i) = trap(path) else { return };
    event(Kind::Path, client, |seen| seen.traps |= 1 << i, |day| {
        day.traps[i] = day.traps[i].saturating_add(1);
        day.totals.reached += u64::from(reached);
    });
}

/// Команда `scanners`.
pub fn text() -> String {
    roll();
    let st = STATE.lock();
    let mut out = String::from("measurement only: nobody is limited or banned by these signs\n");
    for (day, totals) in &st.past {
        let _ = writeln!(out, "{}  {}", date(*day), totals.line());
    }
    let today = &st.today;
    let _ = writeln!(
        out,
        "{}  {} (today, UTC)",
        date(today.day),
        today.totals.line()
    );
    let mut traps: Vec<_> = today.traps.iter().zip(TRAPS).filter(|t| *t.0 > 0).collect();
    traps.sort_unstable_by(|a, b| b.0.cmp(a.0));
    if !traps.is_empty() {
        out.push_str("trap paths:");
        for (n, path) in traps {
            let _ = write!(out, " {path} {n}");
        }
        out.push('\n');
    }
    let mut top: Vec<_> = today.seen.iter().collect();
    top.sort_unstable_by_key(|(_, s)| core::cmp::Reverse(s.total()));
    for (addr, s) in top.into_iter().take(TOP) {
        let _ = write!(out, "{addr}:");
        for (k, name) in NAMES.iter().enumerate().filter(|(k, _)| s.events[*k] > 0) {
            let _ = write!(out, " {name} {};", s.events[k]);
        }
        let more = if s.ports() == PORTS { " or more" } else { "" };
        let _ = writeln!(
            out,
            " {}{more} ports, {} trap paths",
            s.ports(),
            s.traps.count_ones()
        );
    }
    out
}
