//! Кэш ответов глазами ядра. Ответы хранит и отдаёт процесс HTTP
//! (`httpd/src/cache.rs`); здесь — его бюджет, команды сброса от программ и
//! консоли и последнее состояние, которое он сообщил. Процессов бывает
//! несколько (`gateway::ring3::PROCS`), у каждого свой кэш: команду выполняют
//! все, кто работает, состояние — сумма.
//!
//! Инвалидация — событием от приложения: запись в `/sys/wsos/cache`
//! (`purge /путь`, `prefix /начало`, `all`; со словом `soft` впереди — прежний
//! ответ отдаётся, пока новый не получен, но не дольше
//! `config::RESPONSE_CACHE_SOFT_PURGE_S`). Писать могут программы с
//! портом входной точки — каждая сбрасывает только свои ответы — и
//! управляющий процесс, он и консоль — чьи угодно; файл недоступен снаружи
//! машины.

use crate::gateway::ring3::PROCS;
use crate::sync::IrqMutex;
use crate::{config, metrics, time};
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use wsos_gateway::ring3::{CacheState, Get, PAGE, Purging, Put};

/// Бюджет кэша в страницах; 0 — выключен.
static PAGES: AtomicU32 = AtomicU32::new(0);
/// Команд в очереди не больше: процесс не успевает — отказ, а не память ядра.
const QUEUE: usize = 1024;
/// Из них от одной программы, и сколько мест программам не достаётся: иначе
/// одна заняла бы очередь, и соседи, консоль и управляющий процесс получали бы
/// отказ (аудит 2026-12-23, С-3).
const QUEUE_PER_OWNER: usize = 256;
const QUEUE_RESERVE: usize = 128;

struct Command {
    ticket: u32,
    owner: Option<u16>,
    soft: bool,
    what: What,
    /// Процессы, которые её ещё не взяли: бит — место процесса.
    left: u8,
}

enum What {
    All,
    Path(String),
    Prefix(String),
}

static COMMANDS: IrqMutex<Commands> = IrqMutex::new(
    "response cache commands",
    Commands {
        list: VecDeque::new(),
        running: 0,
    },
);

struct Commands {
    list: VecDeque<Command>,
    /// Работающие процессы: команда — им. У остальных кэша нет.
    running: u8,
}

/// Последняя отданная команда.
static TICKET: AtomicU32 = AtomicU32::new(0);
/// Команды, итога которых ждут. Порядок замков: [`COMMANDS`], затем этот.
static WAITED: IrqMutex<Vec<Waited>> = IrqMutex::new("response cache purged", Vec::new());

/// Команды одной записи: номера подряд, сколько ответов сброшено и какие
/// процессы ещё не выполнили все.
struct Waited {
    first: u32,
    last: u32,
    purged: usize,
    left: u8,
}

/// Ждущий ушёл (дождался, срок, обрыв сеанса) — запись снимается.
struct Waiting(u32);

impl Drop for Waiting {
    fn drop(&mut self) {
        WAITED.lock().retain(|w| w.last != self.0);
    }
}
/// Состояние кэша каждого процесса и доли программ в нём: порт, записи,
/// страницы.
static STATE: IrqMutex<[(CacheState, Vec<[u32; 3]>); PROCS]> = IrqMutex::new(
    "response cache state",
    [const {
        (
            CacheState {
                entries: 0,
                pages: 0,
                in_use: 0,
                share: 0,
                purged: 0,
                evicted: 0,
            },
            Vec::new(),
        )
    }; PROCS],
);

/// Включает кэш с бюджетом `mib` (0 — выключен). Один раз за загрузку: подмена
/// выпуска бюджета не меняет.
pub fn init(mib: u32) {
    if PAGES.load(Ordering::Relaxed) != 0 {
        return;
    }
    if mib == 0 {
        log!("gateway", "response cache: off");
        return;
    }
    let pages = mib * (1024 * 1024 / PAGE as u32);
    PAGES.store(pages, Ordering::Relaxed);
    metrics::GW_CACHE_BUDGET.set(u64::from(pages) * PROCS as u64);
    log!(
        "gateway",
        "response cache: {mib} MiB ({pages} frames), objects up to {} KiB",
        object() / 1024
    );
    crate::gateway::ring3::settings_changed();
}

/// Бюджет каждого процесса, байт.
pub fn budget() -> u64 {
    u64::from(PAGES.load(Ordering::Relaxed)) * PAGE as u64
}

/// Наибольший ответ в кэше с заголовком, байт.
pub fn object() -> u64 {
    let pages = PAGES.load(Ordering::Relaxed) as usize;
    let max = config::RESPONSE_CACHE_MAX_OBJECT_KIB * 1024 / PAGE + 3;
    (max.min(pages / 4).max(1) * PAGE) as u64
}

/// Разбирает команды: строки `purge /путь`, `prefix /начало`, `all`, мягко —
/// `soft …`.
fn parse(text: &str, owner: Option<u16>) -> Result<Vec<Command>, &'static str> {
    let limit = if owner.is_some() {
        QUEUE_PER_OWNER
    } else {
        QUEUE
    };
    let mut out = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let (soft, line) = match line.strip_prefix("soft ") {
            Some(rest) => (true, rest),
            None => (false, line),
        };
        let mut words = line.split_whitespace();
        let words = (words.next(), words.next(), words.next());
        let fits = |p: &str| p.starts_with('/') && p.len() <= Purging::MAX_PATH;
        let what = match words {
            (Some("purge"), Some(p), None) if fits(p) => What::Path(p.into()),
            (Some("prefix"), Some(p), None) if fits(p) => What::Prefix(p.into()),
            (Some("all"), None, None) => What::All,
            _ => return Err("expected: [soft] purge /path | prefix /path | all"),
        };
        // До разбора остального: в мегабайте строк — сотни тысяч команд.
        if out.len() == limit {
            return Err("too many purges in one write");
        }
        out.push(Command {
            ticket: 0,
            owner,
            soft,
            what,
            left: 0,
        });
    }
    Ok(out)
}

/// Команд сброса от одной программы в секунду: выполняет их поток, который
/// обслуживает всех.
const PER_SECOND: usize = 2 * QUEUE_PER_OWNER;

/// Сколько команд прислала программа с портом в эту секунду.
static SENT: IrqMutex<Vec<(u16, u64, usize)>> = IrqMutex::new("purges sent", Vec::new());

/// Укладывается ли программа `owner` в [`PER_SECOND`] ещё с `n` командами.
fn within_rate(owner: u16, n: usize) -> bool {
    let second = time::uptime_us() / 1_000_000;
    let mut sent = SENT.lock();
    let at = sent.iter().position(|s| s.0 == owner).unwrap_or_else(|| {
        // Портов — сколько программ в манифесте.
        sent.push((owner, second, 0));
        sent.len() - 1
    });
    let entry = &mut sent[at];
    if entry.1 != second {
        (entry.1, entry.2) = (second, 0);
    }
    let fits = entry.2 + n <= PER_SECOND;
    entry.2 += if fits { n } else { 0 };
    fits
}

/// Инвалидация (`/sys/wsos/cache`, консоль). `owner` — только ответы программы
/// с этим портом, во всех поколениях; `None` — все. Процесс HTTP выполнит
/// команду раньше, чем возьмётся за следующий запрос.
pub fn command(text: &str, owner: Option<u16>) -> Result<(), &'static str> {
    enqueue(text, owner, false).map(drop)
}

/// То же; `wait` — итог нужен. `None` — сбрасывать нечего.
fn enqueue(text: &str, owner: Option<u16>, wait: bool) -> Result<Option<Waiting>, &'static str> {
    let parsed = parse(text, owner)?;
    if budget() == 0 || parsed.is_empty() {
        return Ok(None);
    }
    if owner.is_some_and(|port| !within_rate(port, parsed.len())) {
        return Err("too many purges in a second");
    }
    let waiting = {
        let mut queue = COMMANDS.lock();
        let running = queue.running;
        let own = queue.list.iter().filter(|c| c.owner == owner).count();
        let full = match owner {
            Some(_) => {
                own + parsed.len() > QUEUE_PER_OWNER
                    || queue.list.len() + parsed.len() > QUEUE - QUEUE_RESERVE
            }
            None => queue.list.len() + parsed.len() > QUEUE,
        };
        if full {
            return Err("too many purges in progress");
        }
        let first = TICKET.load(Ordering::Relaxed).wrapping_add(1);
        for mut c in parsed {
            c.ticket = TICKET.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
            c.left = running;
            // Некому выполнять — и сбрасывать нечего.
            if running != 0 {
                queue.list.push_back(c);
            }
        }
        let last = TICKET.load(Ordering::Relaxed);
        // До того, как команду увидит процесс HTTP: он мог бы ответить раньше.
        wait.then(|| {
            WAITED.lock().push(Waited {
                first,
                last,
                purged: 0,
                left: running,
            });
            Waiting(last)
        })
    };
    crate::gateway::ring3::purge();
    Ok(waiting)
}

/// Карантин: сбросить всё, что ответила программа с портом `owner`. Её
/// прежние команды это заменяет, поэтому места ждать не нужно: своей очередью
/// взломанная программа сброс не отменит.
pub fn forget_owner(owner: u16) {
    if budget() == 0 {
        return;
    }
    {
        let mut queue = COMMANDS.lock();
        let running = queue.running;
        queue.list.retain(|c| c.owner != Some(owner));
        if running != 0 {
            queue.list.push_back(Command {
                ticket: TICKET.fetch_add(1, Ordering::Relaxed).wrapping_add(1),
                owner: Some(owner),
                soft: false,
                what: What::All,
                left: running,
            });
        }
    }
    crate::gateway::ring3::purge();
}

/// Команда консоли: ждёт, пока её выполнят, и возвращает число сброшенных
/// ответов.
pub async fn purge(text: &str) -> Result<usize, &'static str> {
    let Some(waiting) = enqueue(text, None, true)? else {
        return Ok(0);
    };
    let late = time::uptime_us() + 2_000_000;
    while time::uptime_us() < late {
        let done = WAITED
            .lock()
            .iter()
            .find(|w| w.last == waiting.0 && w.left == 0)
            .map(|w| w.purged);
        if let Some(n) = done {
            return Ok(n);
        }
        crate::timer::sleep_ms(1).await;
    }
    Err("the HTTP process does not answer")
}

/// Следующая команда — процессу HTTP места `slot`. Снимается с очереди, когда
/// её взяли все.
pub fn next_command(slot: usize, out: &mut Put<'_>) -> bool {
    let mut queue = COMMANDS.lock();
    let Some(at) = queue.list.iter().position(|c| c.left & (1 << slot) != 0) else {
        return false;
    };
    let c = &mut queue.list[at];
    c.left &= !(1 << slot);
    let taken = c.left == 0;
    let path = match &c.what {
        What::All => "",
        What::Path(p) | What::Prefix(p) => p,
    };
    Purging {
        ticket: c.ticket,
        owner: c.owner.unwrap_or(0),
        soft: c.soft,
        all: matches!(c.what, What::All),
        prefix: matches!(c.what, What::Prefix(_)),
        path: path.as_bytes(),
    }
    .put(out);
    let gone = taken.then(|| queue.list.remove(at));
    // Память команды освобождается вне замка.
    drop(queue);
    drop(gone);
    true
}

/// Процесс HTTP места `slot` выполнил команду `ticket`. Выполняет он их по
/// порядку: команда позже последней ждущего значит, что его прежние позади.
pub fn purged(slot: usize, ticket: u32, n: u64) {
    let reached = |own: u32| ticket.wrapping_sub(own) as i32 >= 0;
    let bit = 1 << slot;
    for w in WAITED.lock().iter_mut().filter(|w| reached(w.first) && w.left & bit != 0) {
        if !reached(w.last) || ticket == w.last {
            w.purged = w.purged.saturating_add(n as usize);
        }
        if reached(w.last) {
            w.left &= !bit;
        }
    }
}

/// Новое состояние кэша от процесса HTTP места `slot`.
pub fn report(slot: usize, buf: &[u8]) -> Option<()> {
    let g = &mut Get(buf);
    let state = CacheState::get(g)?;
    // Программ с портом в манифесте немного: лишнее — не от нашего процесса.
    let mut owners = Vec::new();
    while let (Some(port), Some(entries), Some(pages)) = (g.u32(), g.u32(), g.u32()) {
        owners.push([port, entries, pages]);
    }
    metrics::GW_CACHE_PURGED.add(state.purged.into());
    metrics::GW_CACHE_EVICTED.add(state.evicted.into());
    set_state(slot, (state, owners));
    Some(())
}

fn set_state(slot: usize, new: (CacheState, Vec<[u32; 3]>)) {
    let mut all = STATE.lock();
    let old = core::mem::replace(&mut all[slot], new);
    let sum = |f: fn(&CacheState) -> u32| all.iter().map(|s| u64::from(f(&s.0))).sum();
    metrics::GW_CACHE_ENTRIES.set(sum(|s| s.entries));
    metrics::GW_CACHE_FRAMES.set(sum(|s| s.in_use));
    drop(all);
    drop(old);
}

/// Процесс HTTP места `slot` сейчас запустится: команды — и ему. До запуска, а
/// не после: он мог бы успеть сохранить ответ, о сбросе которого не узнает.
pub fn started(slot: usize) {
    COMMANDS.lock().running |= 1 << slot;
}

/// Процесса HTTP места `slot` нет, и его кэша тоже: команд от него не ждут.
pub fn stopped(slot: usize) {
    let bit = 1 << slot;
    {
        let mut queue = COMMANDS.lock();
        queue.running &= !bit;
        queue.list.retain_mut(|c| {
            c.left &= !bit;
            c.left != 0
        });
        for w in WAITED.lock().iter_mut() {
            w.left &= !bit;
        }
    }
    set_state(slot, Default::default());
}

/// `/sys/wsos/cache` программе с портом `owner`: только своё.
pub fn own_text(owner: u16) -> String {
    if budget() == 0 {
        return String::from("off\n");
    }
    let all = STATE.lock();
    let own = all.iter().flat_map(|s| &s.1).filter(|o| o[0] == u32::from(owner));
    let (entries, pages) = own.fold((0, 0), |(e, p), o| (e + u64::from(o[1]), p + u64::from(o[2])));
    let share: u64 = all.iter().map(|s| u64::from(s.0.share)).sum();
    alloc::format!("entries {entries}\nframes {pages}\nshare {share}\n")
}

/// Состояние для `/sys/wsos/cache` и консоли.
pub fn text() -> String {
    use core::fmt::Write as _;
    let mut s = String::new();
    let budget = u64::from(PAGES.load(Ordering::Relaxed)) * PROCS as u64;
    if budget == 0 {
        return String::from("off\n");
    }
    let (entries, frames) = STATE.lock().iter().fold((0, 0), |(e, p), s| {
        (e + u64::from(s.0.entries), p + u64::from(s.0.pages))
    });
    let hits = metrics::GW_CACHE_HITS.get();
    let stale = metrics::GW_CACHE_STALE.get();
    let misses = metrics::GW_CACHE_MISSES.get()
        + metrics::GW_CACHE_COALESCED.get()
        + metrics::GW_CACHE_PASS.get();
    let served = hits + stale;
    let pct = |a: u64, b: u64| (a * 1000).checked_div(b).unwrap_or(0);
    let ratio = pct(served, served + misses);
    let stale_share = pct(stale, served);
    let _ = writeln!(s, "entries {entries}");
    let _ = writeln!(
        s,
        "frames {frames} of {budget} (in use with evicted: {})",
        metrics::GW_CACHE_FRAMES.get()
    );
    let _ = writeln!(s, "hit_ratio {}.{}%", ratio / 10, ratio % 10);
    let _ = writeln!(s, "stale_share {}.{}%", stale_share / 10, stale_share % 10);
    for (name, c) in [
        ("hits", &metrics::GW_CACHE_HITS),
        ("stale", &metrics::GW_CACHE_STALE),
        ("stale_if_error", &metrics::GW_CACHE_STALE_IF_ERROR),
        ("misses", &metrics::GW_CACHE_MISSES),
        ("coalesced", &metrics::GW_CACHE_COALESCED),
        ("pass", &metrics::GW_CACHE_PASS),
        ("bypass", &metrics::GW_CACHE_BYPASS),
        ("stored", &metrics::GW_CACHE_STORED),
        ("rejected", &metrics::GW_CACHE_REJECTED),
        ("uncacheable", &metrics::GW_CACHE_UNCACHEABLE),
        ("evicted", &metrics::GW_CACHE_EVICTED),
        ("purged", &metrics::GW_CACHE_PURGED),
        ("refreshes", &metrics::GW_CACHE_REFRESHES),
        ("refresh_failed", &metrics::GW_CACHE_REFRESH_FAILED),
        ("upstream", &metrics::GW_UPSTREAM),
    ] {
        let _ = writeln!(s, "{name} {}", c.get());
    }
    s
}
