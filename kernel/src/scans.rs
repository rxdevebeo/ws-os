//! Замер сканеров (шаг 0): сколько адресов и запросов в
//! сутки приходит по четырём признакам. Решений здесь нет — по цифрам
//! выбираются пороги.
//!
//! Итог дня — запись `scans` в журнале и строка лога, они остаются на томе.
//! Из текста посетителя не хранится ничего: пути — номера из списка ловушек
//! ([`wsos_gateway::scan::TRAPS`]).

use crate::metrics::{self, Counter};
use crate::sync::IrqMutex;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::net::IpAddr;
use wsos_gateway::scan::{TRAPS, trap};
use wsos_web::admission::client_net;

/// Признак.
#[derive(Clone, Copy)]
pub enum Kind {
    /// SYN на порт без слушателя (Ск1).
    Port = 0,
    /// UDP на закрытый порт (Ск3).
    Udp = 1,
    /// Путь-ловушка с ответом 404 (Ск4).
    Path = 2,
    /// `Host` с чужим именем или адресом (Ск6).
    Host = 3,
}

const KINDS: usize = 4;
const NAMES: [&str; KINDS] = [
    "closed tcp port",
    "closed udp port",
    "trap path",
    "wrong host",
];
const COUNTERS: [&Counter; KINDS] = [
    &metrics::SCAN_PORT,
    &metrics::SCAN_UDP,
    &metrics::SCAN_PATH,
    &metrics::SCAN_HOST,
];
/// Адресов в сутки помнится не больше: остальные — только счётом. Поток с
/// поддельными адресами памяти не займёт.
const ADDRESSES: usize = 4096;
/// Разных портов у адреса.
const PORTS: usize = 8;
const DAYS: usize = 7;
const TOP: usize = 10;

#[derive(Clone, Copy, Default)]
struct Seen {
    events: [u32; KINDS],
    ports: [u16; PORTS],
    /// Виденные ловушки, по биту.
    traps: u64,
}

impl Seen {
    fn total(&self) -> u64 {
        self.events.iter().map(|&n| u64::from(n)).sum()
    }
    fn ports(&self) -> usize {
        self.ports.iter().filter(|&&p| p != 0).count()
    }
}

#[derive(Clone, Copy, Default)]
struct Totals {
    events: [u64; KINDS],
    addresses: [u32; KINDS],
    /// Запросов к ловушкам, которые обслуживала программа.
    reached: u64,
    /// События адресов, которым не хватило места.
    untracked: u64,
}

struct Day {
    /// Дней с 1970 года.
    day: u64,
    totals: Totals,
    seen: BTreeMap<IpAddr, Seen>,
    traps: [u32; TRAPS.len()],
}

impl Day {
    const fn new(day: u64) -> Self {
        Day {
            day,
            totals: Totals {
                events: [0; KINDS],
                addresses: [0; KINDS],
                reached: 0,
                untracked: 0,
            },
            seen: BTreeMap::new(),
            traps: [0; TRAPS.len()],
        }
    }
}

struct State {
    today: Day,
    past: VecDeque<(u64, Totals)>,
}

static STATE: IrqMutex<State> = IrqMutex::new(
    "scans",
    State {
        today: Day::new(0),
        past: VecDeque::new(),
    },
);

fn date(day: u64) -> String {
    let mut s = crate::clock::format(day * 86_400_000_000);
    s.truncate(10);
    s
}

/// Переходит к нынешним суткам; итог прошедших — наружу.
fn roll(st: &mut State) -> Option<(u64, Totals)> {
    let day = crate::clock::now_unix_us() / 86_400_000_000;
    if st.today.day == day {
        return None;
    }
    let old = core::mem::replace(&mut st.today, Day::new(day));
    // Нулевой день — до первого события или до сверки часов.
    if old.day == 0 || old.totals.events == [0; KINDS] {
        return None;
    }
    if st.past.len() >= DAYS {
        st.past.pop_front();
    }
    st.past.push_back((old.day, old.totals));
    Some((old.day, old.totals))
}

fn event(kind: Kind, addr: IpAddr, note: impl FnOnce(&mut Day, Option<IpAddr>)) {
    let k = kind as usize;
    COUNTERS[k].inc();
    let addr = client_net(addr);
    let mut st = STATE.lock();
    let ended = roll(&mut st);
    let day = &mut st.today;
    day.totals.events[k] += 1;
    let known = day.seen.contains_key(&addr)
        || (day.seen.len() < ADDRESSES && crate::memory::heap_allows(1024));
    if known {
        let seen = day.seen.entry(addr).or_default();
        seen.events[k] = seen.events[k].saturating_add(1);
        if seen.events[k] == 1 {
            day.totals.addresses[k] += 1;
        }
    } else {
        day.totals.untracked += 1;
    }
    note(day, known.then_some(addr));
    drop(st);
    if let Some((day, totals)) = ended {
        let line = totals.line();
        log!("scans", "{}: {line}", date(day));
        crate::audit::record("scans", &alloc::format!("day={} {line}", date(day)));
    }
}

/// SYN с адреса `src` на порт `port`.
pub fn syn(src: IpAddr, port: u16) {
    if crate::net::tcp::is_open(port) {
        return;
    }
    event(Kind::Port, src, |day, addr| {
        let Some(seen) = addr.and_then(|a| day.seen.get_mut(&a)) else {
            return;
        };
        if port != 0
            && !seen.ports.contains(&port)
            && let Some(free) = seen.ports.iter_mut().find(|p| **p == 0)
        {
            *free = port;
        }
    });
}

/// Датаграмма на закрытый порт.
pub fn udp(src: IpAddr) {
    event(Kind::Udp, src, |_, _| {});
}

/// Запрос с чужим `Host`.
pub fn host(client: IpAddr) {
    event(Kind::Host, client, |_, _| {});
}

/// Ответ 404 на путь `path`; `reached` — отвечала программа.
pub fn not_found(client: IpAddr, path: &[u8], reached: bool) {
    let Some(i) = trap(path) else { return };
    event(Kind::Path, client, |day, addr| {
        day.traps[i] = day.traps[i].saturating_add(1);
        day.totals.reached += u64::from(reached);
        if let Some(seen) = addr.and_then(|a| day.seen.get_mut(&a)) {
            seen.traps |= 1 << i;
        }
    });
}

impl Totals {
    fn line(&self) -> String {
        let mut s = String::new();
        for (k, name) in NAMES.iter().enumerate() {
            let _ = write!(
                s,
                "{name}: {} from {} addresses, ",
                self.events[k], self.addresses[k]
            );
        }
        let _ = write!(s, "trap paths answered by a program: {}", self.reached);
        if self.untracked > 0 {
            let _ = write!(s, ", from addresses not tracked: {}", self.untracked);
        }
        s
    }
}

/// Команда `scanners`.
pub fn text() -> String {
    let mut st = STATE.lock();
    roll(&mut st);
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
