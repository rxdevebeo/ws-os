//! Настройки программ без выпуска (этап 16): `env set ПРОГРАММА ИМЯ=ЗНАЧЕНИЕ`,
//! `env del ПРОГРАММА ИМЯ`, `env`. Логика значений и их файла —
//! `wsos_manifest::envset` (тесты на хосте); здесь — действующие значения
//! ядра, файл на томе и команды консоли.
//!
//! - Файл — служебный файл тома `.wsos/env` (`volume.rs`): переживает
//!   перезагрузку и новое развёртывание. Без тома значения действуют до
//!   перезагрузки (консоль об этом говорит).
//! - Значение применяется при запуске процесса: программа видит его после
//!   `restart ПРОГРАММА` (перекат по одному экземпляру, без простоя), задание
//!   — при следующем запуске.
//! - Каждое изменение — запись `env` в защищённом журнале, со значением:
//!   настройки не секретны (секреты — `secret set`).
//! - Только ключ администратора (`wsos_manifest::commands`: команды `env` другим не
//!   пускает).

use crate::sync::IrqMutex;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use wsos_manifest::envset::{self, Change, Entry};

/// Файл значений на томе.
pub const FILE: &str = "env";

static ENTRIES: IrqMutex<Vec<Entry>> = IrqMutex::new("env", Vec::new());

/// Значения программы до первого изменения, не проверенного перезапуском
/// (FAILURES В8; как `vault::revert`).
static BEFORE: IrqMutex<Vec<(String, Vec<Entry>)>> = IrqMutex::new("env before", Vec::new());

/// Перезапуск программы прошёл: значения проверены.
pub fn settle(program: &str) {
    BEFORE.lock().retain(|(p, _)| p != program);
}

/// Перезапуск не прошёл: значения программы — как до первого
/// непроверенного изменения. `false` — изменений не было.
pub async fn revert(program: &str) -> bool {
    let before = {
        let mut b = BEFORE.lock();
        let Some(i) = b.iter().position(|(p, _)| p == program) else {
            return false;
        };
        b.swap_remove(i).1
    };
    {
        let mut e = ENTRIES.lock();
        e.retain(|x| x.program != program);
        e.extend(before);
    }
    crate::audit::record("env", &alloc::format!("revert {program}"));
    log!(
        "env",
        "WARNING: {program}: values from the console reverted to those before the failed restart"
    );
    let saved = save().await;
    log!("env", "{program}: {saved}");
    true
}

/// Значения с тома поверх манифеста; зовётся до запуска программ.
///
/// Второй раз — когда открылся ключ хранилища: заданное с консоли без него
/// остаётся поверх значений с тома (`true` — такое есть).
pub fn init(m: &wsos_manifest::Manifest) -> bool {
    let Some(text) = crate::volume::kernel_file(FILE) else {
        return !ENTRIES.lock().is_empty();
    };
    let text = String::from_utf8_lossy(&text);
    let (mut entries, skipped) = envset::replay(m, &text, m.rules_reset.as_deref());
    for (line, why) in &skipped {
        log!("env", "skipped \"{line}\": {why}");
    }
    if !skipped.is_empty() && entries.is_empty() && m.rules_reset.is_some() {
        crate::audit::record(
            "env",
            "console values dropped: rules_reset of the manifest is new",
        );
    }
    log!(
        "env",
        "{} values from the console over the manifest, {} skipped",
        entries.len(),
        skipped.len()
    );
    let mut st = ENTRIES.lock();
    let mut carried = false;
    for e in core::mem::take(&mut *st) {
        carried |= envset::apply(m, &mut entries, &Change::Set(e)).is_ok();
    }
    *st = entries;
    carried
}

/// Окружение процесса из манифеста со значениями консоли.
pub fn env_for(p: &wsos_manifest::Process) -> Vec<String> {
    envset::env(p, &ENTRIES.lock())
}

/// Текст команды `env`: переменные процессов, источник и значение.
pub fn text() -> String {
    let Some(m) = crate::apps::get() else {
        return String::from("no manifest: no environment\n");
    };
    let entries = ENTRIES.lock();
    let mut t = String::from("program        variable             source   value\n");
    for p in m
        .programs
        .iter()
        .map(|p| &p.process)
        .chain(m.jobs.iter().map(|j| &j.process))
    {
        for kv in envset::env(p, &entries) {
            let (name, value) = kv.split_once('=').unwrap_or((kv.as_str(), ""));
            let console = entries
                .iter()
                .any(|e| e.program == p.name && e.name == name);
            let source = match (console, envset::manifest_value(p, name).is_some()) {
                (true, true) => "console*",
                (true, false) => "console",
                _ => "manifest",
            };
            let _ = writeln!(t, "{:<14} {:<20} {:<8} {}", p.name, name, source, value);
        }
        for (var, _) in &p.secret_env {
            let _ = writeln!(t, "{:<14} {:<20} {:<8} (secret)", p.name, var, "secret");
        }
    }
    if t.contains(" console* ") {
        t.push_str(
            "console*: set from the console over the manifest value (env del: back to it)\n",
        );
    }
    if !crate::volume::mounted() {
        t.push_str("no data volume: console values last until reboot\n");
    }
    t
}

/// Значения с консоли (`state export`).
pub fn current() -> Vec<Entry> {
    ENTRIES.lock().clone()
}

/// Заменяет все значения с консоли (`state apply`); `programs` — те, у кого
/// они меняются. На том и в журнал их пишет вызывающий.
pub fn put(new: Vec<Entry>, programs: &[String]) {
    let mut entries = ENTRIES.lock();
    let mut b = BEFORE.lock();
    for name in programs {
        if !b.iter().any(|(p, _)| p == name) {
            let mine = entries.iter().filter(|x| x.program == *name);
            b.push((name.clone(), mine.cloned().collect()));
        }
    }
    *entries = new;
}

/// Файл значений на момент записи: команда, пришедшая следом, не будет
/// затёрта этой.
pub fn file() -> Vec<u8> {
    let reset = crate::apps::get().and_then(|m| m.rules_reset.as_deref());
    envset::render(reset, &ENTRIES.lock()).into_bytes()
}

/// Записать значения на том; строка — что вышло.
async fn save() -> &'static str {
    if !crate::volume::mounted() {
        return "in effect until reboot: no data volume";
    }
    match crate::volume::write_kernel_file(FILE, file).await {
        Ok(()) => "saved on the data volume",
        Err(_) => "in effect, but not saved on the volume: lasts until reboot",
    }
}

/// Команда консоли `env set …` или `env del …` (без слова `env`).
pub async fn command(line: &str) -> Result<String, String> {
    let m = crate::apps::get().ok_or("no manifest: no programs")?;
    let c = Change::parse(line).map_err(String::from)?;
    let target = match &c {
        Change::Set(x) => x.program.as_str(),
        Change::Del { program, .. } => program.as_str(),
    };
    {
        let mut entries = ENTRIES.lock();
        let snapshot: Vec<Entry> = entries
            .iter()
            .filter(|x| x.program == target)
            .cloned()
            .collect();
        envset::apply(m, &mut entries, &c).map_err(|e| match &c {
            Change::Set(x) => alloc::format!("{}/{}: {e}", x.program, x.name),
            Change::Del { program, name } => alloc::format!("{program}/{name}: {e}"),
        })?;
        let mut b = BEFORE.lock();
        if !b.iter().any(|(p, _)| p == target) {
            b.push((String::from(target), snapshot));
        }
    }
    let (program, what) = match &c {
        Change::Set(e) => (
            e.program.as_str(),
            alloc::format!("set {} {}={}", e.program, e.name, e.value),
        ),
        Change::Del { program, name } => (program.as_str(), alloc::format!("del {program} {name}")),
    };
    crate::audit::record("env", &what);
    log!("env", "{what}");
    let saved = save().await;
    Ok(alloc::format!(
        "{what}\n{saved}\nthe program sees it after restart {program}\n(if its first restarted instance does not get ready, the console values of {program} go back to those before)\n"
    ))
}
