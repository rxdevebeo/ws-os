//! `wsos dev report` — сводка сеанса `wsos dev` (этап 19, блок Г, шаг 3).
//!
//! Источники:
//! - лог ядра и программ всех загрузок сеанса — `.wsos/run/console.log`
//!   (его пишет `wsos dev`): вызовы после старта, отказы профиля и
//!   запечатывания с именами вызовов, отказы `outbound` с адресом,
//!   перезапуски;
//! - консоль работающей машины: пики бюджетов (`budgets`) и заполнение тома
//!   (`metrics`: `vol_used_blocks`, `vol_blocks`). Машина не работает —
//!   этих строк нет, сводка по логу всё равно выводится.
//!
//! Код возврата — вход для CI приложения: 1, если были отказы профиля,
//! запечатывания или `outbound` (то, что на сервере завершило бы процесс
//! или отказало в соединении). Так трасса вызова вне профиля (долг блока В)
//! снимается до подписи выпуска: `wsos dev --no-watch`, тесты приложения,
//! `wsos dev report`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// Отказ вызова: вызов, запечатан ли, что получил процесс.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Denied {
    pub call: String,
    pub sealed: bool,
    pub outcome: String,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Program {
    pub after_start: BTreeSet<String>,
    pub denied: BTreeSet<Denied>,
    pub outbound: BTreeSet<String>,
    pub restarts: u32,
    pub last_code: Option<String>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub programs: BTreeMap<String, Program>,
    pub boots: u32,
}

impl Summary {
    pub fn failures(&self) -> (usize, usize) {
        self.programs.values().fold((0, 0), |(d, o), p| {
            (d + p.denied.len(), o + p.outbound.len())
        })
    }
}

/// Текст записи без метки времени: `[    7967] user: …` → `user: …`.
fn body(line: &str) -> &str {
    let line = line.trim_end_matches('\r');
    match line.strip_prefix('[').and_then(|r| r.split_once("] ")) {
        Some((_, rest)) => rest,
        None => line,
    }
}

/// `ИМЯ[PID]: остальное` → (ИМЯ, остальное).
fn process(text: &str) -> Option<(&str, &str)> {
    let (head, rest) = text.split_once("]: ")?;
    let (name, pid) = head.rsplit_once('[')?;
    pid.bytes()
        .all(|b| b.is_ascii_digit())
        .then_some((name, rest))
}

/// Имя вызова из `NR (имя)`.
fn call_name(s: &str) -> Option<&str> {
    let (_, rest) = s.split_once(" (")?;
    rest.split_once(')').map(|(n, _)| n)
}

pub fn parse(log: &str) -> Summary {
    let mut s = Summary::default();
    for line in log.lines() {
        let b = body(line);
        // Каждая загрузка разбирает секреты образа (у wsos dev они есть всегда).
        if b.starts_with("secrets: ") {
            s.boots += 1;
            continue;
        }
        let Some(text) = b.strip_prefix("user: ") else {
            continue;
        };
        let text = text.strip_prefix("WARNING: ").unwrap_or(text);
        // `ИМЯ: exited with code N, restarting in M ms` — без PID.
        if let Some((name, rest)) = text.split_once(": exited with code ")
            && let Some((code, _)) = rest.split_once(", restarting in ")
            && !name.contains('[')
        {
            let p = s.programs.entry(name.to_string()).or_default();
            p.restarts += 1;
            p.last_code = Some(code.to_string());
            continue;
        }
        let Some((name, rest)) = process(text) else {
            continue;
        };
        if let Some(call) = rest.strip_prefix("after start: ").and_then(call_name) {
            s.programs
                .entry(name.to_string())
                .or_default()
                .after_start
                .insert(call.to_string());
        } else if let Some(r) = rest.strip_prefix("syscall ")
            && let Some((what, outcome)) = r.split_once(": ")
            && what.contains(" is outside profile ")
            && let Some(call) = call_name(what)
        {
            s.programs
                .entry(name.to_string())
                .or_default()
                .denied
                .insert(Denied {
                    call: call.to_string(),
                    sealed: what.ends_with(" (sealed)"),
                    outcome: outcome.to_string(),
                });
        } else if let Some(r) = rest.strip_prefix("outbound ")
            && let Some((to, _)) = r.split_once(" is not in the manifest")
        {
            s.programs
                .entry(name.to_string())
                .or_default()
                .outbound
                .insert(to.to_string());
        }
    }
    s
}

/// Пик бюджета из `budgets` консоли.
#[derive(Debug, PartialEq, Eq)]
pub struct Peak {
    pub program: String,
    pub budget: String,
    pub peak: u64,
    pub limit: Option<u64>,
}

pub fn parse_budgets(text: &str) -> Vec<Peak> {
    text.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            let (program, budget, peak, limit) = (w.next()?, w.next()?, w.next()?, w.next()?);
            Some(Peak {
                program: program.into(),
                budget: budget.into(),
                peak: peak.parse().ok()?,
                limit: limit.parse().ok(),
            })
        })
        .collect()
}

/// (занято, всего) блоков тома из ответа `metrics`.
pub fn volume_fill(metrics: &BTreeMap<String, String>) -> Option<(u64, u64)> {
    let get = |name: &str| metrics.get(name)?.parse().ok();
    Some((get("vol_used_blocks")?, get("vol_blocks")?))
}

/// Живые данные машины: `None` — не отвечает.
pub struct Live {
    pub budgets: Vec<Peak>,
    pub volume: Option<(u64, u64)>,
}

/// Сводка текстом и код возврата.
pub fn render(s: &Summary, live: Option<&Live>) -> (String, u8) {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "boots in session: {}", s.boots);
    let mut names: BTreeSet<&str> = s.programs.keys().map(String::as_str).collect();
    if let Some(l) = live {
        names.extend(l.budgets.iter().map(|p| p.program.as_str()));
    }
    for name in names {
        let _ = writeln!(out, "\nprogram {name}");
        let empty = Program::default();
        let p = s.programs.get(name).unwrap_or(&empty);
        if !p.after_start.is_empty() {
            let calls: Vec<&str> = p.after_start.iter().map(String::as_str).collect();
            let _ = writeln!(
                out,
                "  syscalls after start ({}): {}",
                calls.len(),
                calls.join(" ")
            );
        }
        for d in &p.denied {
            let _ = writeln!(
                out,
                "  PROFILE DENIAL: {}{} -> {}",
                d.call,
                if d.sealed { " (after sealing)" } else { "" },
                d.outcome
            );
        }
        for to in &p.outbound {
            let _ = writeln!(
                out,
                "  OUTBOUND DENIAL: {to} is not in the manifest's outbound"
            );
        }
        if p.restarts > 0 {
            let _ = writeln!(
                out,
                "  restarts: {} (last code {})",
                p.restarts,
                p.last_code.as_deref().unwrap_or("?")
            );
        }
        if let Some(l) = live {
            let peaks: Vec<String> = l
                .budgets
                .iter()
                .filter(|b| b.program == name)
                .map(|b| match b.limit {
                    Some(lim) => format!("{} {} of {lim}", b.budget, b.peak),
                    None => format!("{} {} (no limit)", b.budget, b.peak),
                })
                .collect();
            if !peaks.is_empty() {
                let _ = writeln!(out, "  peaks: {}", peaks.join(", "));
            }
        }
    }
    match live {
        Some(Live {
            volume: Some((used, total)),
            ..
        }) if *total > 0 => {
            let _ = writeln!(
                out,
                "\nvolume: {used} of {total} blocks used ({:.1}%)",
                *used as f64 * 100.0 / *total as f64
            );
        }
        Some(_) => {
            let _ = writeln!(out, "\nvolume: none (no volume = true in the manifest)");
        }
        None => {
            let _ = writeln!(
                out,
                "\nmachine does not answer: no budget peaks or volume, summary from the log only"
            );
        }
    }
    let (denied, outbound) = s.failures();
    let code = u8::from(denied + outbound > 0);
    let _ = writeln!(
        out,
        "\ntotal: profile denials {denied}, outbound {outbound}{}",
        if code == 0 {
            String::new()
        } else {
            ": on a server that is a killed process or a refused connection; add the syscalls to the profile (or seal_keep) and the addresses to outbound".into()
        }
    );
    (out, code)
}

pub fn read_log(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| {
        format!(
            "{}: {e} (the summary reads a wsos dev session in this directory)",
            path.display()
        )
    })?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = "\
[    1185] bundle: secrets: 1 KiB
[    2602] secrets: 4 files
[   11027] user: app[1]: listening: calls after start are logged
[   11042] user: app[1]: after start: 202 (futex)
[   11066] user: app[1]: after start: 2 (open)
[   12000] user: app[1]: syscall 16 (ioctl) is outside profile bun (sealed): ENOSYS
[   12001] user: app[1]: syscall 165 (mount) is outside profile bun: killed
[   12002] user: app: exited with code 159, restarting in 500 ms
[   13000] user: app[2]: outbound 203.0.113.5:443 is not in the manifest: EACCES
[   13001] user: app[2]: outbound 203.0.113.5:443 is not in the manifest: EACCES
[   14000] secrets: 4 files
[   14100] user: worker[7]: after start: 2 (open)
[   14200] user: worker[7]: syscall 41 (socket) is outside profile bun: ENOSYS (trial release: logged only; add it to the profile)
";

    #[test]
    fn summary_from_log() {
        let s = parse(LOG);
        assert_eq!(s.boots, 2);
        let app = &s.programs["app"];
        assert_eq!(
            app.after_start
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["futex", "open"]
        );
        assert_eq!(app.denied.len(), 2);
        assert!(
            app.denied
                .iter()
                .any(|d| d.call == "ioctl" && d.sealed && d.outcome == "ENOSYS")
        );
        assert!(
            app.denied
                .iter()
                .any(|d| d.call == "mount" && !d.sealed && d.outcome == "killed")
        );
        assert_eq!(app.outbound.len(), 1, "a repeat is one line");
        assert_eq!((app.restarts, app.last_code.as_deref()), (1, Some("159")));
        let w = &s.programs["worker"];
        assert!(
            w.denied
                .iter()
                .any(|d| d.call == "socket" && d.outcome.contains("logged only"))
        );
        assert_eq!(s.failures(), (3, 1));
        let (text, code) = render(&s, None);
        assert_eq!(code, 1);
        assert!(text.contains("PROFILE DENIAL: mount -> killed"), "{text}");
        assert!(text.contains("OUTBOUND DENIAL: 203.0.113.5:443"), "{text}");
    }

    #[test]
    fn clean_session_exits_zero_with_peaks_and_volume() {
        let s = parse("[1] secrets: 4 files\n[2] user: app[1]: after start: 202 (futex)\n");
        let live = Live {
            budgets: parse_budgets("app memory_mib 120 512\napp threads 9 -\n"),
            volume: volume_fill(&BTreeMap::from([
                ("vol_used_blocks".into(), "50".into()),
                ("vol_blocks".into(), "1000".into()),
            ])),
        };
        assert_eq!(live.budgets[1].limit, None);
        let (text, code) = render(&s, Some(&live));
        assert_eq!(code, 0);
        assert!(
            text.contains("peaks: memory_mib 120 of 512, threads 9 (no limit)"),
            "{text}"
        );
        assert!(
            text.contains("volume: 50 of 1000 blocks used (5.0%)"),
            "{text}"
        );
    }
}
