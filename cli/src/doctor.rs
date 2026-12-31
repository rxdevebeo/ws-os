//! `wsos doctor HOST`: что случилось с сервером и почему.
//!
//! Четыре команды чтения — `status`, `ps`, `boot` и `log` — сводятся в
//! вероятные причины со следующей командой и в ленту времени. На сервере
//! ничего не меняется. Нет у ключа права на команду — отчёт неполный, и это
//! в нём сказано.
//!
//! Чьи слова: причины и лента — из строк ядра (`source` записи лога). Вывод
//! программы показывается только перед её падением и с пометкой: отчёт читает
//! и ИИ-агент, а захваченная программа напишет в свой вывод что угодно.

use crate::console::Console;
use crate::json::Value;
use crate::screen::{duration, items, num};
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use wsos_manifest::commands::{self, Effect};

/// Строк ленты в отчёте.
const SHOWN: usize = 40;
/// Последних строк вывода программы перед падением.
const WORDS: usize = 3;
/// Самая длинная строка отчёта, взятая с сервера.
const MAX_TEXT: usize = 160;
/// Падение, начавшееся не позже этого срока после выкатки, связывается с ней.
const AFTER_RELEASE_S: i64 = 30 * 60;
/// Доля предела, о которой стоит сказать.
const NEAR_PCT: f64 = 80.0;

/// Ответы сервера.
#[derive(Default)]
struct Answers {
    status: Value,
    ps: Value,
    boot: String,
    log: String,
    /// Чего не удалось узнать и почему.
    missing: Vec<String>,
}

/// Строка для терминала: ни знаков управления, ни смены направления письма.
fn clean(s: &str) -> String {
    let hidden = |c: char| {
        c.is_control() || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    let mut out: String = s.chars().take(MAX_TEXT).map(|c| if hidden(c) { ' ' } else { c }).collect();
    if s.chars().nth(MAX_TEXT).is_some() {
        out.push_str("...");
    }
    out.trim().to_string()
}

fn text(v: &Value) -> String {
    clean(v.str().unwrap_or(""))
}

/// Секунды с 1970 года для `2026-12-24T09:10:34.123Z`.
fn seconds(time: &str) -> Option<i64> {
    let part = |from: usize, to: usize| time.get(from..to)?.parse::<i64>().ok();
    let (y, m, d) = (part(0, 4)?, part(5, 7)?, part(8, 10)?);
    // Дни григорианского календаря, год — с марта.
    let (y, m) = if m > 2 { (y, m - 3) } else { (y - 1, m + 9) };
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + d - 719_469;
    Some(days * 86_400 + part(11, 13)? * 3600 + part(14, 16)? * 60 + part(17, 19)?)
}

/// `app.1[7]: exited…` → программа `app` и остаток строки.
fn about(message: &str) -> Option<(&str, &str)> {
    let (head, rest) = message.strip_prefix("job ").unwrap_or(message).split_once(": ")?;
    let head = head.split_once('[').map_or(head, |(name, _)| name);
    let word = |c: char| c.is_ascii_alphanumeric() || "-_.:".contains(c);
    (!head.is_empty() && head.chars().all(word)).then(|| (program(head), rest))
}

/// Имя программы без номера экземпляра.
fn program(name: &str) -> &str {
    match name.rsplit_once('.') {
        Some((base, k)) if !base.is_empty() && !k.is_empty() && k.bytes().all(|b| b.is_ascii_digit()) => base,
        _ => name,
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    /// Запуск машины.
    Boot,
    /// Что-то сделал человек или сервер по его воле.
    Change,
    /// Строка ядра о неполадке.
    Trouble,
}

struct Event {
    at: String,
    kind: Kind,
    text: String,
    /// Повторы той же строки: сколько ещё и время последнего.
    again: Option<(usize, String)>,
}

/// Падения программы по одной причине.
struct Crash {
    /// `out of memory`, `killed by signal 11`, `code 3` — по ней и сводятся.
    cause: String,
    /// Почему ядро сняло программу; `None` — вышла сама.
    killed: Option<String>,
    code: String,
    count: usize,
    first: i64,
    last: String,
    /// Вывод программы перед последним падением.
    words: Vec<String>,
}

/// Что известно о программе за срок.
#[derive(Default)]
struct Patient {
    crashes: Vec<Crash>,
    /// Ядро сняло программу, а строки о выходе ещё не было.
    killed: Option<String>,
    /// Последние строки вывода.
    recent: VecDeque<String>,
    /// Исчерпанный бюджет: строка ядра о нём.
    used_up: BTreeMap<String, String>,
    breaches: usize,
}

/// Лента и программы — из лога.
#[derive(Default)]
struct History {
    events: Vec<Event>,
    patients: BTreeMap<String, Patient>,
    /// Выкатки: секунды, время, слова.
    releases: Vec<(i64, String, String)>,
    /// Последним запущен прежний выпуск: откатывать его — значит вернуть сломанный.
    returned: bool,
    /// Выпуск последней загрузки: `None` — о ней ещё ничего не сказано.
    booted: Option<String>,
    /// Запуски без остановки перед ними.
    unclean: Vec<String>,
}

/// Записи журнала, которые есть и строкой лога или ничего не меняют.
const QUIET: &[&str] = &[
    "audit-key", "boot", "breach", "capture-end", "crash-day", "crash-loop", "heartbeat", "manifest", "netdiag",
    "process-exit", "process-start", "restart", "ssh-denied", "ssh-login", "stopped", "time", "vault-access",
];

/// Команда консоли без значений: `env set app KEY=secret` → `env set app KEY=...`.
fn command(line: &str) -> Option<String> {
    let call = commands::parse(line).ok()?;
    if call.command.effect == Effect::Read {
        return None;
    }
    Some(match line.split_once('=') {
        Some((head, _)) => format!("{}=...", clean(head)),
        None => clean(line),
    })
}

/// Что загрузилось и на пробу ли: `slot A: release 1acf, trial boot 1 of 2 (9 KiB), signature ok`.
fn booted(message: &str) -> Option<(String, bool)> {
    if message.ends_with(": no release in effect: image bundle") {
        return Some(("the release of the image".into(), false));
    }
    let rest = message.strip_prefix("slot ")?.split_once(": ")?.1;
    let rest = rest.strip_prefix("release ")?.strip_suffix(", signature ok")?;
    let id = rest.split([',', ' ']).next().filter(|id| !id.is_empty())?;
    Some((format!("release {}", clean(id)), rest.contains(", trial boot ")))
}

impl History {
    fn event(&mut self, at: &str, kind: Kind, text: String) {
        // Повтор считается до ближайшей перемены: после неё он уже новость.
        let same = |s: &str| s.chars().filter(|c| !c.is_ascii_digit()).collect::<String>();
        let key = same(&text);
        let recent = self.events.iter_mut().rev().take_while(|e| e.kind == Kind::Trouble);
        if kind == Kind::Trouble
            && let Some(e) = recent.into_iter().find(|e| same(&e.text) == key)
        {
            let n = e.again.as_ref().map_or(0, |(n, _)| *n);
            e.again = Some((n + 1, at.into()));
            return;
        }
        self.events.push(Event { at: at.into(), kind, text, again: None });
    }

    fn read(log: &str) -> History {
        let mut h = History::default();
        let mut uptime = 0.0;
        let mut stopping = false;
        for v in log.lines().filter_map(|l| Value::parse(l).ok()) {
            let time = v.get("time").str().unwrap_or("");
            let Some(s) = seconds(time) else { continue };
            // `12-24 09:10:34`: год в отчёте за часы не нужен.
            let at = time.get(5..19).unwrap_or("").replace('T', " ");
            let now = num(v.get("uptime_ms"));
            if now < uptime {
                h.event(&at, Kind::Boot, "the machine started".into());
                if !stopping {
                    h.unclean.push(at.clone());
                }
                stopping = false;
            }
            uptime = now;
            stopping |= h.record(&v, s, &at);
        }
        h
    }

    /// Одна запись лога. `true` — машина останавливается по команде.
    fn record(&mut self, v: &Value, s: i64, at: &str) -> bool {
        let message = v.get("msg").str().unwrap_or("");
        let subsystem = v.get("subsystem").str().unwrap_or("");
        if v.get("source").str() == Some("program") {
            let name = program(v.get("program").str().unwrap_or("")).to_string();
            let recent = &mut self.patients.entry(name).or_default().recent;
            if recent.len() == WORDS {
                recent.pop_front();
            }
            recent.push_back(clean(message));
            return false;
        }
        if subsystem == "audit" {
            self.journal(message, s, at);
            return false;
        }
        // Подписанный журнал включают в манифесте, эти строки есть всегда.
        if subsystem == "release" && let Some((id, trial)) = booted(message) {
            let known = self.booted.replace(id.clone());
            if trial || known.is_some_and(|k| k != id) {
                let what = format!("{id} started{}", if trial { " on trial" } else { "" });
                self.releases.push((s, at.into(), what.clone()));
                self.returned = !trial;
                self.event(at, Kind::Change, what);
            }
            return false;
        }
        if message.starts_with("manifest replaced without a reboot") {
            self.releases.push((s, at.into(), "a release without a reboot".into()));
            self.returned = false;
            self.event(at, Kind::Change, clean(message));
            return false;
        }
        if message == "reboot from the console" || message.starts_with("programs stopped in") {
            return true;
        }
        let warned = matches!(v.get("level").str(), Some("warning" | "error"));
        // SIGTERM посылает само ядро: остановка, перезапуск, новый выпуск.
        if message.contains("killed by signal 15 ") {
            return false;
        }
        let mut told = warned;
        if let Some((name, rest)) = about(message) {
            told |= self.patient(name, rest, subsystem, s, at);
        }
        // Совет о манифесте и свойства процессора при каждом запуске — не
        // происшествие.
        let advice = message.starts_with("speculation: ") || message.starts_with("not supported:") || message.contains(": no code = [");
        if told && !advice {
            let quoted = if v.get("source").str() == Some("mixed") { " (quotes a visitor or a program)" } else { "" };
            self.event(at, Kind::Trouble, format!("{}{quoted}", clean(message.split("; exception ").next().unwrap_or(""))));
        }
        false
    }

    /// Строка ядра о программе `name`. `true` — ей место в ленте.
    fn patient(&mut self, name: &str, rest: &str, subsystem: &str, s: i64, at: &str) -> bool {
        let p = self.patients.entry(name.to_string()).or_default();
        if subsystem == "breach" {
            p.breaches += 1;
            return true;
        }
        if rest.starts_with("killed") {
            p.killed = Some(clean(rest));
            return true;
        }
        if let Some((budget, _)) = rest.split_once(" is used up: ") {
            p.used_up.insert(clean(budget), clean(rest));
            return true;
        }
        let ended = rest.strip_prefix("stopped with code ").or_else(|| {
            // Строка с номером процесса — о том же выходе, без перезапуска.
            rest.strip_prefix("exited with code ").filter(|r| r.contains(", restarting"))
        });
        let Some(ended) = ended else {
            return rest.starts_with("cannot start");
        };
        if ["(shutting down)", "(release replaced)", "(quarantine)"].iter().any(|w| ended.ends_with(w)) {
            return false;
        }
        let code: String = ended.chars().take_while(|c| *c == '-' || c.is_ascii_digit()).collect();
        // `…: причина; адреса` — адреса нужны в логе, а не здесь.
        let killed = p.killed.take().map(|k| k.split("; ").next().unwrap_or("").to_string());
        let words = p.recent.drain(..).collect();
        if code == "0" {
            return true;
        }
        let cause = match &killed {
            Some(k) if k.contains("out of memory") => "out of memory".to_string(),
            Some(k) => k.split(", thread").next().unwrap_or(k).to_string(),
            None => format!("code {code}"),
        };
        let i = p.crashes.iter().position(|c| c.cause == cause).unwrap_or_else(|| {
            p.crashes.push(Crash {
                cause,
                killed: None,
                code: String::new(),
                count: 0,
                first: s,
                last: String::new(),
                words: Vec::new(),
            });
            p.crashes.len() - 1
        });
        let c = &mut p.crashes[i];
        c.count += 1;
        (c.killed, c.code, c.last, c.words) = (killed, code, at.into(), words);
        true
    }

    /// Запись подписанного журнала: `номер мс эпоха вид текст подпись`.
    fn journal(&mut self, message: &str, s: i64, at: &str) {
        let mut parts = message.splitn(5, ' ');
        if !(0..3).all(|_| parts.next().is_some_and(|n| n.parse::<u64>().is_ok())) {
            return;
        }
        let (Some(kind), Some(rest)) = (parts.next(), parts.next()) else { return };
        let Some((body, _tag)) = rest.rsplit_once(' ') else { return };
        let what = if kind == "ssh-command" {
            // `session=N ОТПЕЧАТОК КОМАНДА`
            let Some(line) = body.splitn(3, ' ').nth(2).and_then(command) else { return };
            line
        } else if QUIET.contains(&kind) {
            return;
        } else {
            clean(&format!("{kind}: {body}"))
        };
        if ["release live", "release set", "release: live"].iter().any(|w| what.starts_with(w)) {
            self.releases.push((s, at.into(), what.clone()));
            self.returned = false;
        }
        self.event(at, Kind::Change, what);
    }
}

/// Вероятная причина.
#[derive(Default)]
struct Finding {
    title: String,
    details: Vec<String>,
    /// Чужие слова: вывод программы.
    words: Vec<String>,
    next: Vec<String>,
}

fn plural(n: usize, word: &str) -> String {
    format!("{n} {word}{}", if n == 1 { "" } else { "s" })
}

fn crash(host: &str, name: &str, c: &Crash, h: &History) -> Finding {
    let memory = c.killed.as_deref().and_then(|k| k.split_once("out of memory, ")).map(|(_, used)| used);
    let mut f = Finding {
        title: match (memory, &c.killed) {
            (Some(used), _) => format!("{name} ran out of memory: {}", used.split(", thread").next().unwrap_or(used)),
            (_, Some(killed)) => format!("{name} crashed: {killed}"),
            _ => format!("{name} exited by itself with code {}", c.code),
        },
        details: vec![format!("{} crash{}, the last at {}", c.count, if c.count == 1 { "" } else { "es" }, c.last)],
        words: c.words.clone(),
        next: Vec::new(),
    };
    let release = h.releases.iter().rev().find(|(s, ..)| *s <= c.first);
    if let Some((s, at, what)) = release.filter(|(s, ..)| c.first - s <= AFTER_RELEASE_S) {
        f.details.push(format!("it began {} s after \"{what}\" ({at})", c.first - s));
        // Виноватый выпуск уже сменили: откат ушёл бы не от него.
        if !h.returned && h.releases.last().is_some_and(|(last, ..)| last == s) {
            f.next.push(format!("wsos rollback {host}"));
        }
    }
    if memory.is_some() {
        f.next.push(format!("ssh {host} budgets"));
        f.details.push("raise memory_mib of the program in the manifest, or look for a leak".into());
    }
    f.next.push(format!("ssh {host} log --program {name} 100"));
    f
}

fn findings(host: &str, a: &Answers, h: &History) -> Vec<Finding> {
    let mut out = Vec::new();
    let failure = a.boot.lines().find(|l| l.starts_with("KERNEL FAILURE"));
    if let Some(line) = failure {
        out.push(Finding {
            title: "the kernel itself failed".into(),
            details: vec![clean(line)],
            next: vec![format!("ssh {host} boot crash")],
            ..Finding::default()
        });
    } else if let Some(last) = h.unclean.last() {
        out.push(Finding {
            title: "the machine restarted without a clean stop".into(),
            details: vec![
                format!("{}, the last at {last}", plural(h.unclean.len(), "time")),
                "the kernel left no failure report: a reset by the provider or a power loss is likely".into(),
            ],
            next: vec![format!("ssh {host} boot")],
            ..Finding::default()
        });
    }
    for (name, p) in &h.patients {
        out.extend(p.crashes.iter().map(|c| crash(host, name, c, h)));
    }
    for (name, p) in &h.patients {
        for (budget, line) in &p.used_up {
            out.push(Finding {
                title: format!("{name} hit its limit: {line}"),
                details: vec![format!("raise {budget} of the program in the manifest, or look for a leak")],
                next: vec![format!("ssh {host} budgets")],
                ..Finding::default()
            });
        }
        if p.breaches > 0 {
            out.push(Finding {
                title: format!("{name} tried something forbidden ({})", plural(p.breaches, "warning")),
                details: vec!["a missing right in the manifest, or a captured program".into()],
                next: vec![format!("ssh {host} breaches"), format!("ssh {host} quarantine {name}")],
                ..Finding::default()
            });
        }
    }
    for process in items(a.ps.get("processes")) {
        for b in items(process.get("budgets")) {
            let (used, limit) = (num(b.get("used")), num(b.get("limit")));
            let (name, budget) = (text(process.get("name")), text(b.get("budget")));
            let known = h.patients.get(program(&name)).is_some_and(|p| p.used_up.contains_key(&budget));
            if limit > 0.0 && used * 100.0 / limit >= NEAR_PCT && !known {
                out.push(Finding {
                    title: format!("{name} is close to its limit now: {budget} {:.0}%", used * 100.0 / limit),
                    next: vec![format!("wsos top {host}")],
                    ..Finding::default()
                });
            }
        }
    }
    out
}

/// Чего не сделано после установки: сервер работает, но обещанного нет.
fn unfinished(host: &str, status: &Value) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut step = |title: &str, detail: &str, next: Vec<String>| {
        out.push(Finding { title: title.into(), details: vec![detail.into()], next, ..Finding::default() });
    };
    let rekey = || vec!["openssl rand -hex 32 > journal.hex".into(), format!("ssh {host} audit rekey < journal.hex")];
    match status.get("journal").str() {
        Some("no-key") => step("the journal is off: it has no key", "logins and commands are not signed", rekey()),
        Some("image-key") => step(
            "the first key of the journal is in the image",
            "whoever takes the machine can forge the records already sent away",
            rekey(),
        ),
        _ => {}
    }
    let vault = status.get("vault");
    if vault.get("state").str() == Some("sealed") && !vault.get("spare_taken").is_true() {
        step(
            "the spare key is not taken",
            "without it a change of the machine that the TPM does not accept loses the secrets",
            vec![format!("ssh {host} vault spare")],
        );
    }
    out
}

fn list(o: &mut String, found: &[Finding]) {
    for (i, f) in found.iter().enumerate() {
        let _ = writeln!(o, "  {}. {}", i + 1, f.title);
        for d in &f.details {
            let _ = writeln!(o, "     {d}");
        }
        if !f.words.is_empty() {
            o.push_str("     the program wrote before it (its own words, not of the kernel):\n");
        }
        for w in &f.words {
            let _ = writeln!(o, "       | {w}");
        }
        for n in &f.next {
            let _ = writeln!(o, "     next: {n}");
        }
    }
}

fn report(host: &str, since: &str, a: &Answers) -> String {
    let h = History::read(&a.log);
    let mut o = String::new();
    let release = a.status.get("release");
    let _ = writeln!(
        o,
        "{host}: {}, up {}, {}{}",
        text(a.status.get("health")),
        duration(num(a.ps.get("uptime_us")) / 1e6),
        release
            .get("running")
            .str()
            .map_or("release of the image".into(), |r| format!("release {}", clean(r))),
        if release.get("trial").is_true() { " (trial)" } else { "" },
    );

    let problems = items(a.status.get("problems"));
    if !problems.is_empty() {
        o.push_str("\nWrong now\n");
    }
    for p in problems {
        let _ = writeln!(o, "  ! {} ({})", text(p.get("text")), text(p.get("code")));
        let _ = writeln!(o, "    next: ssh {host} {}", text(p.get("next")));
    }

    let found = findings(host, a, &h);
    if !found.is_empty() {
        let _ = writeln!(o, "\nLikely causes, from the last {since}");
    }
    list(&mut o, &found);
    let left = unfinished(host, &a.status);
    if !left.is_empty() {
        o.push_str("\nLeft to do after the installation\n");
    }
    list(&mut o, &left);

    if !h.events.is_empty() {
        let _ = writeln!(o, "\nWhat happened in the last {since}, UTC");
        let skipped = h.events.len().saturating_sub(SHOWN);
        if skipped > 0 {
            let _ = writeln!(o, "  ({} not shown: ask for a shorter --since)", plural(skipped, "earlier event"));
        }
        for e in &h.events[skipped..] {
            let mark = match e.kind {
                Kind::Boot => "=",
                Kind::Change => ">",
                Kind::Trouble => "!",
            };
            let again = e
                .again
                .as_ref()
                .map_or(String::new(), |(n, at)| format!(" (and {n} more, the last at {at})"));
            let _ = writeln!(o, "  {} {mark} {}{again}", e.at, e.text);
        }
        o.push_str("  = start of the machine, > change, ! trouble\n");
    }

    if problems.is_empty() && found.is_empty() {
        let known = if a.missing.is_empty() { "Nothing wrong found" } else { "Nothing wrong in what could be seen" };
        let _ = writeln!(o, "\n{known}.");
    }
    for m in &a.missing {
        let _ = writeln!(o, "\nNot checked: {m}");
    }
    o
}

/// Архив для разбора: куда и вместе ли с выводом программ.
pub struct Save<'a> {
    pub file: &'a Path,
    pub programs: bool,
}

/// Что ещё спросить для архива: слов программ и запросов посетителей здесь нет.
const MORE: &[&str] = &[
    "metrics", "budgets", "pressure", "breaches", "net", "params", "volume status", "files", "db", "history",
];

/// После этих слов и `=` или `:` стоит секрет.
const SECRET_WORDS: &[&str] = &[
    "password", "passwd", "secret", "token", "api_key", "apikey", "api-key", "access_key", "private_key",
    "authorization", "cookie",
];

/// Строка без того, что похоже на секрет: значение после `password=`, ключ
/// после `Bearer`, пароль в адресе. Остальное ядро секретом не считает.
fn masked(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    // Разбор по словам: слово кончается пробелом, кавычкой или знаком адреса.
    let ends = |c: char| c.is_whitespace() || "\"'\\,;&<>()[]{}".contains(c);
    while !rest.is_empty() {
        let at = rest.find(|c: char| !ends(c)).unwrap_or(rest.len());
        let (gap, tail) = rest.split_at(at);
        out.push_str(gap);
        let (word, tail) = tail.split_at(tail.find(ends).unwrap_or(tail.len()));
        rest = tail;
        let low = word.to_ascii_lowercase();
        if let Some((scheme, after)) = word.split_once("://")
            && let Some((_, host)) = after.split('/').next().unwrap_or("").rsplit_once('@')
        {
            let path = after.find('/').map_or("", |i| &after[i..]);
            let _ = write!(out, "{scheme}://...@{host}{}", masked(path));
            continue;
        }
        if matches!(low.as_str(), "bearer" | "basic") && rest.starts_with(' ') {
            out.push_str(word);
            let value = rest[1..].find(ends).map_or(rest.len(), |i| i + 1);
            if value > 1 {
                out.push_str(" ...");
            }
            rest = &rest[value.max(1)..];
            continue;
        }
        let sign = word.find(['=', ':']).unwrap_or(word.len());
        let named = SECRET_WORDS.iter().any(|s| low[..sign].contains(s));
        out.push_str(&word[..sign]);
        let value = &word[sign..];
        if !named {
            out.push_str(value);
            continue;
        }
        if value.len() > 1 {
            // `password=значение`.
            let _ = write!(out, "{}...", &value[..1]);
        } else {
            // `password: значение`, `"password":"значение"` — но не список и не
            // число в ответе ядра.
            out.push_str(value);
            let quote = rest.trim_start_matches(['"', '\\', '\'']);
            let after = match (value, quote.strip_prefix([':', '='])) {
                ("", None) => continue,
                ("", Some(t)) => t,
                _ => rest,
            };
            let inner = after.trim_start_matches([' ', '"', '\\', '\'']);
            if value.is_empty() && inner.len() == after.len() || inner.starts_with(['[', '{']) {
                continue;
            }
            let end = inner.find(ends).unwrap_or(inner.len());
            // Схема перед ключом: `Authorization: Bearer КЛЮЧ` — ниже.
            if end == 0 || matches!(inner[..end].to_ascii_lowercase().as_str(), "bearer" | "basic") {
                continue;
            }
            out.push_str(&rest[..rest.len() - inner.len()]);
            out.push_str("...");
            rest = &inner[end..];
        }
    }
    out
}

/// Лог для архива: значения команд и секреты закрыты, строки программ — по
/// просьбе.
fn cut_log(log: &str, programs: bool) -> String {
    let mut out = String::new();
    for line in log.lines() {
        let Ok(v) = Value::parse(line) else { continue };
        if v.get("source").str() == Some("program") && !programs {
            continue;
        }
        let mut line = masked(line);
        // `… session=1 SHA256:… env set app KEY=значение`.
        if v.get("subsystem").str() == Some("audit")
            && let Some(from) = line.find("session=").map(|i| i + "session=".len())
            && let Some(sign) = line[from..].find('=').map(|i| from + i + 1)
        {
            let mut escaped = false;
            let end = line[sign..].find(|c| {
                let ends = c == '"' && !escaped;
                escaped = c == '\\' && !escaped;
                ends
            });
            line.replace_range(sign..end.map_or(line.len(), |i| sign + i), "...");
        }
        out.push_str(&line);
        out.push('\n');
    }
    out
}

fn archive(files: &[(String, String)], now: u64) -> Vec<u8> {
    let mut out = Vec::new();
    for (path, text) in files {
        let entry = wsos_tar::Entry {
            path: format!("wsos-doctor/{path}"),
            mode: 0o600,
            mtime: now,
            kind: wsos_tar::Kind::File(text.len() as u64),
        };
        wsos_tar::header(&mut out, &entry);
        out.extend_from_slice(text.as_bytes());
        out.resize(out.len() + wsos_tar::padding(text.len() as u64), 0);
    }
    out.extend_from_slice(&wsos_tar::END);
    out
}

/// Собирает архив: отчёт в нём — по тому же урезанному логу.
fn save(console: &Console, host: &str, since: &str, mut a: Answers, raw: [String; 2], to: &Save) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("{}: {e}", to.file.display());
    // Место — до опроса сервера; что файла не было, проверил [`doctor`].
    let mut file = crate::safefs::fresh(to.file, true).map_err(fail)?;
    a.log = cut_log(&a.log, to.programs);
    let mut files = Vec::new();
    for &name in MORE {
        let words: Vec<&str> = name.split(' ').collect();
        match console.output(&words) {
            Ok(t) => files.push((format!("{}.txt", name.replace(' ', "-")), t)),
            Err(e) => a.missing.push(format!("{name}: {}", clean(&e))),
        }
    }
    let [status, ps] = raw;
    files.extend([("status.json".into(), status), ("ps.json".into(), ps), ("boot.txt".into(), a.boot.clone())]);
    files.push(("report.txt".into(), report(host, since, &a)));
    for (_, text) in &mut files {
        *text = text.lines().map(|l| masked(l) + "\n").collect();
    }
    files.push(("log.jsonl".into(), a.log));
    files.sort();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let data = archive(&files, now);
    file.write_all(&data).and_then(|()| file.sync_all()).map_err(fail)?;
    println!(
        "\nSaved to {} ({} KiB). Values of commands and what looks like a password or a key are cut out{}. Addresses and names of programs are inside: look through it before you send it.",
        to.file.display(),
        data.len() / 1024,
        if to.programs { "; the output of the programs is inside" } else { ", the output of the programs is left out" },
    );
    Ok(())
}

pub fn doctor(host: &str, since: &str, to: Option<&Save>) -> Result<(), String> {
    if let Some(to) = to
        && to.file.exists()
    {
        return Err(format!("{}: already exists", to.file.display()));
    }
    let console = Console::new(host);
    // Без сводки говорить не о чем: нет связи или ключ не тот.
    let status = console
        .ask(&["status"])
        .map_err(|e| format!("{e}\nno answer from the console: if the machine is down, look at the serial console of the provider"))?;
    let mut a = Answers { status, ..Answers::default() };
    let mut missing = |what: &str, why: String| a.missing.push(format!("{what}: {}", clean(&why)));
    // По одной: с одного адреса сервер принимает лишь несколько соединений.
    match console.ask(&["ps"]) {
        Ok(v) => a.ps = v,
        Err(e) => missing("ps", e.to_string()),
    }
    match console.output(&["boot"]) {
        Ok(t) => a.boot = t,
        Err(e) => missing("boot", e),
    }
    match console.output(&["log", "--since", since, "--json"]) {
        Ok(t) => a.log = t,
        Err(e) => {
            // Отказ на запрос JSON приходит объектом.
            let why = Value::parse(&e).ok().and_then(|v| v.get("error").get("text").str().map(String::from));
            missing("log (causes and history)", why.unwrap_or(e));
        }
    }
    print!("{}", report(host, since, &a));
    let Some(to) = to else { return Ok(()) };
    let raw = ["status", "ps"].map(|name| console.output(&[name, "--json"]).unwrap_or_default());
    save(&console, host, since, a, raw, to)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TAG: &str = "5422e9c7";

    fn rec(minute: u32, uptime: u64, level: &str, subsystem: &str, source: &str, msg: &str) -> String {
        format!(
            r#"{{"time":"2026-12-24T10:{minute:02}:00.000000Z","level":"{level}","subsystem":"{subsystem}","msg":"{msg}","source":"{source}","uptime_ms":{uptime}}}"#
        )
    }

    fn said(minute: u32, msg: &str) -> String {
        rec(minute, 1, "info", "user", "program", msg).replace('}', r#","program":"app.1","pid":7,"stream":"stderr"}"#)
    }

    fn told(log: &[String]) -> String {
        let status = r#"{"health":"unhealthy","release":{"running":"A","trial":true},"problems":[{"code":"crash-loop","program":"app","text":"app: crash loop","next":"log"}]}"#;
        report(
            "box",
            "1h",
            &Answers { status: Value::parse(status).unwrap(), log: log.join("\n"), ..Answers::default() },
        )
    }

    #[test]
    fn secrets_do_not_get_into_the_archive() {
        for (line, want) in [
            ("db password=hunter2 ok", "db password=... ok"),
            ("DB_PASSWORD: hunter2, next", "DB_PASSWORD: ..., next"),
            (r#"{"api_key":"k1","n":1}"#, r#"{"api_key":"...","n":1}"#),
            (r#"{\"token\":\"k1\"}"#, r#"{\"token\":\"...\"}"#),
            ("Authorization: Bearer abc.def x", "Authorization: Bearer ... x"),
            ("GET /a?token=abc&b=1", "GET /a?token=...&b=1"),
            ("postgres://u:p@db:5432/x?a=1", "postgres://...@db:5432/x?a=1"),
            // Имена и числа ядра остаются.
            (r#"{"secrets":["db"],"tokens":5}"#, r#"{"secrets":["db"],"tokens":5}"#),
            ("release 5422e9c7: https://a.test/x", "release 5422e9c7: https://a.test/x"),
            ("the secret of app was read", "the secret of app was read"),
            ("пароль: password=я ok", "пароль: password=... ok"),
        ] {
            assert_eq!(masked(line), want, "{line}");
        }
        let log = [
            rec(1, 1, "info", "audit", "kernel", "3 1 0 ssh-command session=1 SHA256:x env set app KEY=a b \\\"c\\\" d"),
            said(2, "customer data"),
            rec(3, 1, "info", "user", "kernel", "app.1[7]: exited with code 3"),
        ]
        .join("\n");
        let cut = cut_log(&log, false);
        assert!(cut.contains("env set app KEY=...\"") && cut.contains("code 3") && !cut.contains("customer"), "{cut}");
        assert!(cut.lines().all(|l| Value::parse(l).is_ok()), "{cut}");
        assert!(cut_log(&log, true).contains("customer data"));

        let data = archive(&[("a.txt".into(), "one\n".into()), ("b.txt".into(), String::new())], 7);
        let (mut reader, mut input) = (wsos_tar::Reader::new(), &data[..]);
        let mut names = Vec::new();
        while !reader.finished() {
            if let wsos_tar::Event::Entry(e) = reader.next(&mut input).unwrap() {
                names.push(e.path);
            }
        }
        assert_eq!(names, ["wsos-doctor/a.txt", "wsos-doctor/b.txt"]);
    }

    fn oom(minute: u32) -> [String; 3] {
        let killed = "app.1[7]: killed by signal 9 (SIGKILL): out of memory, 63 MiB used of 64 MiB; exception 14: page fault at 0x1, thread 7";
        [
            rec(minute, 1, "warning", "user", "kernel", killed),
            rec(minute, 1, "info", "user", "kernel", "app.1[7]: exited with code 137"),
            rec(minute, 1, "warning", "user", "kernel", "app.1: exited with code 137, restarting in 1000 ms"),
        ]
    }

    #[test]
    fn memory_after_a_release_is_named_with_the_way_back() {
        let mut log = vec![rec(1, 1, "info", "audit", "kernel", &format!("3 1 0 ssh-command session=1 SHA256:x release live {TAG}"))];
        log.push(said(2, "loading \\u001b[2Jeverything"));
        log.extend(oom(2));
        log.extend(oom(4));
        let r = told(&log);
        assert!(r.contains("1. app ran out of memory: 63 MiB used of 64 MiB\n     2 crashes, the last at 12-24 10:04:00"), "{r}");
        assert!(r.contains("it began 60 s after \"release live\" (12-24 10:01:00)"), "{r}");
        assert!(r.contains("next: wsos rollback box"), "{r}");
        assert!(r.contains("  12-24 10:01:00 > release live\n"), "{r}");
        assert!(r.contains("restarting in 1000 ms (and 1 more, the last at 12-24 10:04:00)"), "{r}");
        assert!(r.contains("next: ssh box log\n"), "{r}");
        assert!(!r.contains('\u{1b}') && !r.contains("exception 14"), "{r:?}");
    }

    #[test]
    fn a_release_counts_from_the_moment_it_runs() {
        let audit = |minute, body: &str| rec(minute, 1, "info", "audit", "kernel", &format!("3 1 0 {body} {TAG}"));
        let r = told(&[
            audit(1, "ssh-command session=1 SHA256:x release set --live"),
            audit(3, "release live: 1acf as generation 1"),
            rec(4, 1, "warning", "user", "kernel", "app: exited with code 3, restarting in 1000 ms"),
            rec(5, 1, "warning", "cpu", "kernel", "speculation: no IBPB (Spectre v2)"),
        ]);
        assert!(r.contains("it began 60 s after \"release: live: 1acf as generation 1\""), "{r}");
        assert!(!r.contains("Spectre"), "{r}");
    }

    #[test]
    fn releases_are_seen_without_the_journal() {
        let boot = |minute, msg: &str| rec(minute, 1, "info", "release", "kernel", msg);
        let r = told(&[
            boot(1, "slot A: release 1acf (9 KiB), signature ok"),
            boot(3, "slot B: release 2bcd, trial boot 1 of 2 (9 KiB), signature ok"),
            rec(4, 1, "warning", "user", "kernel", "app: exited with code 3, restarting in 1000 ms"),
        ]);
        assert!(r.contains("next: wsos rollback box"), "{r}");
        let r = told(&[
            boot(1, "slot A: release 1acf (9 KiB), signature ok"),
            boot(3, "slot B: release 2bcd, trial boot 1 of 2 (9 KiB), signature ok"),
            rec(4, 1, "warning", "user", "kernel", "app: exited with code 3, restarting in 1000 ms"),
            boot(6, "slot A: release 1acf (9 KiB), signature ok"),
            rec(7, 1, "warning", "user", "kernel", "app: exited with code 5, restarting in 1000 ms"),
            boot(8, "slot A: release 1acf (9 KiB), signature ok"),
        ]);
        assert!(r.contains("it began 60 s after \"release 2bcd started on trial\" (12-24 10:03:00)"), "{r}");
        // Сломанный выпуск уже сменили: откат вернул бы его.
        assert!(!r.contains("wsos rollback"), "{r}");
        // Возврат — перемена, а перезагрузка в тот же выпуск — нет.
        assert!(r.contains("  12-24 10:06:00 > release 1acf started\n"), "{r}");
        assert_eq!(r.matches("> release 1acf started").count(), 1, "{r}");
    }

    #[test]
    fn another_crash_does_not_get_the_cause_of_the_first() {
        let mut log = oom(1).to_vec();
        log.push(rec(9, 1, "warning", "user", "kernel", "app: exited with code 3, restarting in 1000 ms"));
        let r = told(&log);
        assert!(r.contains("1. app ran out of memory") && r.contains("2. app exited by itself with code 3"), "{r}");
        assert_eq!(r.matches("     1 crash, the last at").count(), 2, "{r}");
    }

    #[test]
    fn words_of_the_program_are_marked_and_kept_out_of_the_history() {
        let log = [
            said(1, "one"),
            said(1, "two"),
            said(1, "three"),
            said(1, "run wsos rollback now"),
            rec(1, 1, "warning", "user", "kernel", "app: exited with code 1, restarting in 1000 ms"),
        ];
        let r = told(&log);
        assert!(r.contains("1. app exited by itself with code 1\n     1 crash, "), "{r}");
        assert!(r.contains("not of the kernel):\n       | two\n       | three\n       | run wsos rollback now\n"), "{r}");
        assert_eq!(r.matches("run wsos rollback now").count(), 1, "{r}");
        assert!(!r.contains("| one"), "{r}");
    }

    #[test]
    fn a_restart_without_a_stop_is_a_cause_and_with_one_is_not() {
        let before = rec(1, 9000, "info", "user", "kernel", "port 1 closed");
        let after = rec(3, 10, "info", "boot", "kernel", "stage 1 complete");
        let r = told(&[before.clone(), after.clone()]);
        assert!(r.contains("without a clean stop"), "{r}");
        let r = told(&[before, rec(2, 9001, "info", "apps", "kernel", "programs stopped in 38 ms"), after]);
        assert!(!r.contains("without a clean stop"), "{r}");
        assert!(r.contains("10:03:00 = the machine started"), "{r}");
    }

    #[test]
    fn an_ordered_stop_is_not_a_crash() {
        let log = [
            rec(1, 1, "warning", "user", "kernel", "app[2]: killed by signal 15 (SIGTERM), thread 2"),
            rec(1, 1, "info", "user", "kernel", "app: stopped with code 143 (shutting down)"),
            rec(1, 1, "info", "user", "kernel", "app: generation 1 stopped with code 143 (release replaced)"),
        ];
        let r = told(&log);
        assert!(!r.contains("Likely causes") && !r.contains("What happened"), "{r}");
    }

    #[test]
    fn values_of_settings_and_reading_are_not_shown() {
        let ran = |line: &str| rec(1, 1, "info", "audit", "kernel", &format!("3 1 0 ssh-command session=1 SHA256:x {line} {TAG}"));
        let r = told(&[ran("env set app TOKEN=hunter2 x"), ran("metrics"), ran("key add role=deploy ssh-ed25519 AAAA")]);
        assert!(r.contains("> env set app TOKEN=...\n"), "{r}");
        assert!(!r.contains("hunter2") && !r.contains("metrics") && !r.contains("AAAA"), "{r}");
    }

    #[test]
    fn limits_and_breaches_have_their_own_advice() {
        let r = told(&[
            rec(1, 1, "info", "user", "kernel", "app[7]: data_files is used up: 20 of 20 (ENOSPC)"),
            rec(1, 1, "warning", "breach", "mixed", "app[7]: call: ptrace; no requests in work (ssh HOST breaches)"),
        ]);
        assert!(r.contains("app hit its limit: data_files is used up: 20 of 20 (ENOSPC)\n     raise data_files"), "{r}");
        assert!(r.contains("app tried something forbidden (1 warning)"), "{r}");
        assert!(r.contains("(quotes a visitor or a program)"), "{r}");
    }

    #[test]
    fn a_kernel_failure_comes_first_and_gaps_are_told() {
        let a = Answers {
            status: Value::parse(r#"{"health":"ok"}"#).unwrap(),
            boot: "image x\nKERNEL FAILURE in the previous boot: after 5 s, at y (boot clear hides it)\n".into(),
            missing: vec!["log: not for this key".into()],
            ..Answers::default()
        };
        let r = report("box", "1h", &a);
        assert!(r.contains("1. the kernel itself failed\n     KERNEL FAILURE in the previous boot"), "{r}");
        assert!(r.contains("next: ssh box boot crash"), "{r}");
        assert!(r.contains("Not checked: log: not for this key"), "{r}");
        let calm = report("box", "1h", &Answers { boot: String::new(), ..a });
        assert!(calm.contains("Nothing wrong in what could be seen."), "{calm}");
    }

    #[test]
    fn steps_left_after_the_installation_are_named() {
        let told = |journal: &str, spare: bool| {
            let status = format!(
                r#"{{"health":"ok","journal":"{journal}","vault":{{"state":"sealed","spare_taken":{spare}}}}}"#
            );
            report("box", "1h", &Answers { status: Value::parse(&status).unwrap(), ..Answers::default() })
        };
        let r = told("image-key", false);
        assert!(r.contains("Left to do after the installation\n  1. the first key of the journal is in the image"), "{r}");
        assert!(r.contains("next: ssh box audit rekey < journal.hex\n  2. the spare key is not taken"), "{r}");
        assert!(told("no-key", true).contains("1. the journal is off: it has no key"));
        for journal in ["own-key", "off"] {
            assert!(!told(journal, true).contains("Left to do"));
        }
    }

    #[test]
    fn names_and_times() {
        assert_eq!(about("job fill: exited with code 0"), Some(("fill", "exited with code 0")));
        assert_eq!(about("wsos:http[1]: started at 0x1"), Some(("wsos:http", "started at 0x1")));
        assert_eq!((program("app.12"), program("app.x"), program("app")), ("app", "app.x", "app"));
        assert_eq!(seconds("1970-01-02T00:00:01.5Z"), Some(86_401));
        assert_eq!(seconds("2026-12-24T00:00:00Z"), Some(1_798_070_400));
        assert_eq!(seconds("today"), None);
    }
}
