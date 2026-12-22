//! Пороги решений по адресам во время работы (`net/filter.rs`): значения
//! ядра, секции `[signal.ИМЯ]` манифеста и изменения с консоли
//! (`signals`, `signal ИМЯ КЛЮЧ ЗНАЧЕНИЕ`) в служебном файле тома
//! `.wsos/signals`. Логика изменений — `wsos_manifest::signals` (тесты на
//! хосте). Изменение действует сразу; каждое — запись `signal` в защищённом
//! журнале.

use crate::sync::IrqMutex;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use wsos_manifest::signals::{self, Change, Policies, Policy};

pub const FILE: &str = "signals";

struct State {
    manifest: Policies,
    policies: Policies,
    changes: Vec<Change>,
}

static STATE: IrqMutex<Option<State>> = IrqMutex::new("signals", None);

/// Пороги манифеста и изменения с тома; зовётся до запуска программ.
///
/// Второй раз — когда открылся ключ хранилища: сделанное с консоли без него
/// остаётся поверх изменений с тома (`true` — такое есть).
pub fn init(m: &wsos_manifest::Manifest) -> bool {
    let manifest = m.signals.clone();
    let (mut policies, mut changes) = match crate::volume::kernel_file(FILE) {
        Some(text) => {
            let text = String::from_utf8_lossy(&text);
            let (p, applied, skipped) = signals::replay(&manifest, &text, m.rules_reset.as_deref());
            for (line, why) in &skipped {
                log!("signals", "skipped \"{line}\": {why}");
            }
            log!(
                "signals",
                "{} changes over the manifest from the volume, {} skipped",
                applied.len(),
                skipped.len()
            );
            (p, applied)
        }
        None => (manifest.clone(), Vec::new()),
    };
    let before = STATE.lock().as_ref().map_or_else(Vec::new, |st| st.changes.clone());
    let made = before.len();
    let refused = signals::apply_all(&mut policies, &mut changes, before);
    let carried = refused.len() < made;
    if policies != Policies::default() {
        log!("signals", "thresholds: {}", one_line(&policies));
    }
    *STATE.lock() = Some(State {
        manifest,
        policies,
        changes,
    });
    carried
}

/// Пороги нового манифеста с теми же изменениями консоли (подмена на ходу).
pub fn adopt(m: &wsos_manifest::Manifest) {
    let mut st = STATE.lock();
    let Some(st) = st.as_mut() else { return };
    if st.manifest == m.signals {
        return;
    }
    let reset = m.rules_reset.as_deref();
    let text = signals::render(reset, &st.changes);
    let (policies, changes, skipped) = signals::replay(&m.signals, &text, reset);
    *st = State {
        manifest: m.signals.clone(),
        policies,
        changes,
    };
    for (line, why) in &skipped {
        log!("signals", "skipped \"{line}\": {why}");
    }
}

fn one_line(p: &Policies) -> String {
    let mut s = String::new();
    for (name, p) in &p.0 {
        let _ = write!(
            s,
            "{name} {}/{}s soft {} hard {}; ",
            p.soft_at, p.window_s, p.soft_ttl_s, p.hard_ttl_s
        );
    }
    s.truncate(s.trim_end_matches([';', ' ']).len());
    s
}

/// Пороги сигнала (по умолчанию, если манифеста нет).
pub fn policy(name: &str) -> Policy {
    STATE
        .lock()
        .as_ref()
        .and_then(|s| s.policies.get(name).copied())
        .unwrap_or(Policy::default_of(name))
}

/// Текст команды `signals`.
pub fn text() -> String {
    let st = STATE.lock();
    let (policies, changes) = match st.as_ref() {
        Some(s) => (s.policies.clone(), s.changes.clone()),
        None => (Policies::default(), Vec::new()),
    };
    drop(st);
    let mut t = String::from("signal         window_s soft_at hard_at soft_ttl_s hard_ttl_s\n");
    for (name, p) in &policies.0 {
        let _ = writeln!(
            t,
            "{name:<14} {:>8} {:>7} {:>7} {:>10} {:>10}",
            p.window_s, p.soft_at, p.hard_at, p.soft_ttl_s, p.hard_ttl_s
        );
    }
    if changes.is_empty() {
        t.push_str("no changes over the manifest\n");
    } else {
        let _ = writeln!(t, "changes over the manifest ({}):", changes.len());
        for c in &changes {
            let _ = writeln!(
                t,
                "  {} {} {} (manifest {})",
                c.name, c.key, c.value, c.base
            );
        }
    }
    if !crate::volume::mounted() {
        t.push_str("no data volume: changes last until reboot\n");
    }
    t
}

/// Пороги и изменения над манифестом `m` (`state export`).
pub fn current(m: &wsos_manifest::Manifest) -> (Policies, Vec<Change>) {
    STATE.lock().as_ref().map_or_else(
        || (m.signals.clone(), Vec::new()),
        |st| (st.policies.clone(), st.changes.clone()),
    )
}

/// Заменяет изменения консоли (`state apply`); на том и в журнал их пишет
/// вызывающий.
pub fn put(policies: Policies, changes: Vec<Change>) {
    if let Some(st) = STATE.lock().as_mut() {
        st.policies = policies;
        st.changes = changes;
    }
}

/// Файл изменений на момент записи.
pub fn file() -> Vec<u8> {
    let reset = crate::apps::get().and_then(|m| m.rules_reset.as_deref());
    let st = STATE.lock();
    let changes = st.as_ref().map_or(&[][..], |st| &st.changes);
    signals::render(reset, changes).into_bytes()
}

/// Команда консоли `signal ИМЯ КЛЮЧ ЗНАЧЕНИЕ`.
pub async fn command(line: &str) -> Result<String, String> {
    {
        let mut guard = STATE.lock();
        let st = guard.get_or_insert_with(|| State {
            manifest: Policies::default(),
            policies: Policies::default(),
            changes: Vec::new(),
        });
        let c = Change::parse(line, &st.manifest)?;
        let mut policies = st.policies.clone();
        let mut changes = st.changes.clone();
        signals::apply(&mut policies, &mut changes, c)?;
        st.policies = policies;
        st.changes = changes;
    }
    let summary = line
        .split_whitespace()
        .skip(1)
        .collect::<Vec<_>>()
        .join(" ");
    crate::audit::record("signal", &summary);
    log!("signals", "{summary}");
    let mut out = alloc::format!("{summary}\n");
    if crate::volume::mounted() {
        match crate::volume::write_kernel_file(FILE, file).await {
            Ok(()) => out.push_str("saved on the data volume\n"),
            Err(e) => {
                let _ = writeln!(
                    out,
                    "in effect, but not saved on the volume (error {e}): lasts until reboot"
                );
            }
        }
    } else {
        out.push_str("in effect until reboot: no data volume\n");
    }
    Ok(out)
}
