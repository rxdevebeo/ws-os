//! Атака дошла до программы: та сделала то, чего в штатной работе не делает.
//!
//! Действия ([`Act`]) видит ядро там, где отказывает. Каждое:
//! - записывается вместе с запросами, которые экземпляр вёл в этот миг
//!   (`request_trace.rs`), — команда `breaches`;
//! - оповещает предупреждением в логе — его шлёт `wsos-out` — и записью
//!   `breach` в журнале: о действии одного вида у программы — раз в
//!   [`ALERT_US`], дальше счётом;
//! - даёт сигнал `breach` адресу, если виновный один
//!   ([`wsos_gateway::breach`]): порог по умолчанию — жёсткое решение сразу.
//!
//! Пока идёт проба выпуска, решений нет: новый код мог просто выйти за
//! старый манифест. Путь запроса — от посетителя: без параметров и с
//! экранированием.

use crate::net::filter::{self, Signal};
use crate::request_trace::{self, Working};
use crate::sync::IrqMutex;
use crate::user::Process;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::Ordering;
use wsos_gateway::breach::{Cases, Verdict};

/// Запрещённое действие.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Act {
    /// Вызов, за который процесс завершён: штатный код его не делает.
    Syscall,
    /// Вызов, снятый печатью, получил `ENOSYS`: бывает и у библиотек, поэтому
    /// только запись.
    Sealed,
    /// Соединение не из `outbound`.
    Outbound,
    /// Запись в файлы выпуска после печати: код.
    Write,
    /// То же, но не код: бывает и у честных программ, улика слабая.
    Touch,
    /// Чужой секрет.
    Secret,
}

impl Act {
    fn name(self) -> &'static str {
        match self {
            Act::Syscall => "forbidden system call",
            Act::Sealed => "sealed system call",
            Act::Outbound => "forbidden connection",
            Act::Write => "write to release files",
            Act::Touch => "write to release files, not code",
            Act::Secret => "secret of another program",
        }
    }

    /// Улика против клиента: у честного запроса такого не бывает.
    fn is_proof(self) -> bool {
        self != Act::Sealed
    }
}

/// Об одном виде действий программы оповещение не чаще, мкс.
const ALERT_US: u64 = 600 * 1_000_000;
/// Действие в цикле: чаще не разбирается, только считается, мкс. Запросы в
/// работе должны быть те же: другой клиент — другое действие.
const SAME_US: u64 = 20_000;
/// Записей для команды.
const KEPT: usize = 64;
/// Запросов в записи.
const SHOWN: usize = 8;

struct Event {
    at: u64,
    program: String,
    pid: u32,
    act: Act,
    what: String,
    requests: Vec<Working>,
    /// Всего в работе, если больше [`SHOWN`].
    total: usize,
    verdict: Verdict,
    /// Таких же подряд.
    repeats: u64,
}

/// Вид действия программы: когда оповещали и сколько с тех пор.
struct Alert {
    program: String,
    act: Act,
    at: u64,
    since: u64,
}

struct State {
    cases: Cases,
    events: VecDeque<Event>,
    alerts: Vec<Alert>,
}

static STATE: IrqMutex<State> = IrqMutex::new(
    "breaches",
    State {
        cases: Cases::new(),
        events: VecDeque::new(),
        alerts: Vec::new(),
    },
);

/// Отклонена запись в файл выпуска `path`.
pub fn write(proc: &Process, path: &str) {
    let act = if wsos_gateway::breach::is_code(path) { Act::Write } else { Act::Touch };
    report(proc, act, path);
}

/// Процесс `proc` сделал запрещённое: `what` — вызов, адрес или путь.
pub fn report(proc: &Process, act: Act, what: &str) {
    let program = &proc.policy.name;
    // Отказ проверке конфига не улика против программы и её посетителей.
    if program.is_empty() || proc.policy.is_unrestricted() || proc.policy.is_ssh() || proc.policy.is_check() {
        return;
    }
    let now = crate::time::uptime_us();
    let port = proc.instance_port.load(Ordering::Relaxed);
    let mut requests = request_trace::working(port);
    let same = |old: &[Working]| {
        old.len() == requests.len().min(SHOWN)
            && old.iter().zip(&requests).all(|(a, b)| a.seq == b.seq)
    };
    let mut st = STATE.lock();
    let soft = act == Act::Touch;
    if !soft && let Some(e) = st.events.iter_mut().rev().find(|e| {
        e.pid == proc.pid && e.act == act && now.saturating_sub(e.at) < SAME_US && same(&e.requests)
    }) {
        e.repeats += 1;
        crate::metrics::BREACHES.inc();
        return;
    }
    let suspects: Vec<_> = requests
        .iter()
        .map(|r| (r.seq, wsos_web::admission::client_net(r.client)))
        .collect();
    let trial = crate::release::trial_running();
    let verdict = if soft {
        // Туда программа уже писала: её привычка, а не событие.
        let Some(v) = st.cases.soft(program, act.name(), what, &suspects, now) else { return };
        v
    } else if act.is_proof() {
        // Вид действия, а не адрес или путь: их захваченная программа меняет
        // на каждой попытке и так банила бы кого угодно (аудит 21 декабря
        // 2026, П-1).
        st.cases.event(program, act.name(), &suspects, now)
    } else {
        Verdict::Unknown
    };
    crate::metrics::BREACHES.inc();
    let total = requests.len();
    requests.truncate(SHOWN);
    let event = Event {
        at: now,
        program: program.clone(),
        pid: proc.pid,
        act,
        what: what
            .chars()
            .take(160)
            .map(|c| if c.is_control() { '?' } else { c })
            .collect(),
        requests,
        total,
        verdict,
        repeats: 0,
    };
    // Слабая улика видна в `breaches`, а тревога — когда нашёлся виновный.
    let loud = !soft || matches!(verdict, Verdict::Client(_));
    let alert = match st
        .alerts
        .iter_mut()
        .find(|a| a.program == *program && a.act == act)
    {
        _ if !loud => None,
        Some(a) if now.saturating_sub(a.at) < ALERT_US => {
            a.since += 1;
            None
        }
        Some(a) => {
            a.at = now;
            Some(core::mem::take(&mut a.since))
        }
        None => {
            st.alerts.push(Alert {
                program: program.clone(),
                act,
                at: now,
                since: 0,
            });
            Some(0)
        }
    };
    let line = alert.map(|skipped| {
        let mut line = event.line();
        if skipped > 0 {
            let _ = write!(line, " ({skipped} more since the last alert)");
        }
        line
    });
    if st.events.len() >= KEPT {
        // Место уступает программа, у которой записей больше всех: одна в цикле
        // не вытесняет улик против другой.
        let of = |e: &Event| st.events.iter().filter(|x| x.program == e.program).count();
        // Из равных — самая старая: `max_by_key` взял бы последнюю.
        let at = (0..st.events.len()).rev().max_by_key(|&i| of(&st.events[i]));
        if let Some(at) = at {
            st.events.remove(at);
        }
    }
    st.events.push_back(event);
    drop(st);
    if let Some(line) = line {
        crate::serial::record(
            Some(wsos_logrec::Level::Warning),
            "breach",
            format_args!("{line} (ssh HOST breaches)"),
            &[(wsos_logrec::QUOTES, true.into())],
        );
    }
    let accused = match verdict {
        Verdict::Client(ip) => Some(ip),
        _ => None,
    };
    if alert.is_some() || accused.is_some() {
        crate::audit::record(
            "breach",
            &alloc::format!(
                "{program} pid={} {}: {what}; requests={total} accused={}",
                proc.pid,
                act.name(),
                accused.map_or(String::from("-"), crate::audit::ip),
            ),
        );
    }
    if let Some(addr) = accused
        && !trial
    {
        filter::signal_from(addr, Signal::Breach, Some(program));
    }
}

impl Event {
    fn line(&self) -> String {
        let mut s = alloc::format!(
            "{}[{}]: {}: {}",
            self.program,
            self.pid,
            self.act.name(),
            self.what
        );
        if self.requests.is_empty() {
            s.push_str("; no requests in work");
            return s;
        }
        s.push_str("; requests in work: ");
        for (i, r) in self.requests.iter().enumerate() {
            if i > 0 {
                s.push_str(", ");
            }
            r.describe(&mut s);
        }
        if self.total > self.requests.len() {
            let _ = write!(s, " and {} more", self.total - self.requests.len());
        }
        match self.verdict {
            Verdict::Client(a) => {
                let _ = write!(s, "; suspect {a}");
            }
            Verdict::Program => {
                s.push_str("; many clients cause it: the program itself, nobody is banned")
            }
            Verdict::Unknown => {}
        }
        s
    }
}

/// Команда `breaches`: последние — внизу.
pub fn text() -> String {
    let st = STATE.lock();
    if st.events.is_empty() {
        return String::from("no forbidden actions of programs since boot\n");
    }
    let mut out = String::new();
    for e in &st.events {
        let ago = crate::time::uptime_us().saturating_sub(e.at);
        let at = crate::clock::now_unix_us().saturating_sub(ago);
        let _ = write!(out, "{} {}", crate::clock::format(at), e.line());
        if e.repeats > 0 {
            let _ = write!(out, " (x{})", e.repeats + 1);
        }
        out.push('\n');
    }
    out
}
