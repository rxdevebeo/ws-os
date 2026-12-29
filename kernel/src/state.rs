//! Команды `state export`, `state diff` и `state apply`: изменения консоли
//! поверх манифеста одним файлом. Разбор, сравнение и
//! порядок применения — `wsos_manifest::state` (тесты на хосте); здесь —
//! действующие значения ядра и их замена.
//!
//! - Файл проверяется целиком до первого изменения: негодная строка — отказ,
//!   и ничего не меняется.
//! - На том правила, пороги и окружение пишутся одной фиксацией
//!   (`volume::write_kernel_files`): после сбоя питания — либо всё прежнее,
//!   либо всё новое.
//! - Запись в защищённом журнале одна, с отличиями; в логе — строка на
//!   каждое.
//! - Доступ к SSH — как у `allow ssh`: сеанс себе дверь не закроет, а
//!   изменение ждёт `rules confirm` (до него на томе прежние правила).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::net::IpAddr;
use wsos_manifest::commands::{Code, Refusal};
use wsos_manifest::json::Json;
use wsos_manifest::state::{self, Desired, Diff, State};

/// Сколько отличий помещается в запись журнала, байт.
const RECORD_MAX: usize = 1500;

fn manifest() -> Result<&'static wsos_manifest::Manifest, Refusal> {
    crate::apps::get().ok_or_else(|| Code::Failed.with("no manifest: no state over it"))
}

/// Состояние сейчас.
fn current(m: &wsos_manifest::Manifest) -> Result<State, Refusal> {
    let (lists, rules) = crate::rules::current(m)?;
    let (policies, signals) = crate::signals::current(m);
    let mut facts = crate::keys::facts();
    facts.extend(crate::vault::facts(m));
    facts.extend(crate::tls::facts());
    facts.extend(crate::configs::facts(m));
    Ok(State {
        lists,
        rules,
        policies,
        signals,
        env: crate::envset::current(),
        facts,
    })
}

/// `state export`.
pub fn export() -> Result<String, Refusal> {
    let m = manifest()?;
    if crate::rules::unconfirmed() {
        return Err(Code::Busy
            .with("an SSH access change is not confirmed yet: rules confirm, or wait until it reverts"));
    }
    Ok(current(m)?.render())
}

fn compare(text: &str) -> Result<(Desired, Diff), Refusal> {
    let m = manifest()?;
    let desired = state::parse(m, text).map_err(|e| Code::BadInput.with(e))?;
    let diff = current(m)?.diff(&desired.state);
    Ok((desired, diff))
}

fn notes(t: &mut String, desired: &Desired) {
    for (n, line) in &desired.notes {
        let _ = writeln!(t, "note: line {n} is already so in the manifest: {line}");
    }
}

/// `state diff`.
pub fn diff(text: &str, json: bool) -> Result<String, Refusal> {
    let (desired, diff) = compare(text)?;
    if !json {
        let mut t = diff.text();
        notes(&mut t, &desired);
        return Ok(t);
    }
    let mut j = Json::answer();
    j.key("same").bool(diff.same());
    j.key("drift").bool(diff.drift());
    j.key("add").strs(&diff.add);
    j.key("del").strs(&diff.del);
    j.key("missing").strs(&diff.missing);
    j.key("extra").strs(&diff.extra);
    j.key("restart").strs(&diff.restart);
    j.key("notes")
        .strs(desired.notes.iter().map(|(_, l)| l.as_str()));
    Ok(j.end())
}

/// Правила, пороги и окружение — на том, одной фиксацией.
pub async fn save() -> Result<(), i64> {
    let files: [(&str, &(dyn Fn() -> Vec<u8> + Sync)); 3] = [
        (crate::rules::FILE, &crate::rules::file),
        (crate::signals::FILE, &crate::signals::file),
        (crate::envset::FILE, &crate::envset::file),
    ];
    crate::volume::write_kernel_files(&files).await
}

/// Служебные файлы с настройками консоли и их имена для человека. Отзывы
/// ключей выпуска дописывает только повтор самого отзыва (`release.rs`).
const SETTINGS: [(&str, &str); 8] = [
    (crate::quarantine::FILE, "quarantine"),
    (crate::rules::FILE, "rules"),
    (crate::signals::FILE, "signals"),
    (crate::envset::FILE, "env"),
    (crate::configs::FILE, "config"),
    (crate::vault::FILE, "secrets"),
    (crate::keys::FILE, "keys"),
    (crate::release::REVOKED_FILE, "revoked release keys"),
];

/// Настройки, которые действуют, но не записались на том.
pub fn unsaved() -> Vec<&'static str> {
    let left = SETTINGS.iter().filter(|(file, _)| crate::volume::unsaved(file));
    let mut left: Vec<&'static str> = left.map(|(_, what)| *what).collect();
    if crate::release::header_unwritten() {
        left.push(RELEASES);
    }
    left
}

/// Пишется на диск выпусков, а не на том: повторяет сам `release.rs`.
const RELEASES: &str = "last change of the release disk";

/// Дописывает на том то, что раньше не записалось. Команда, которой менять
/// нечего («уже так»), сама не пишет: без этого повтор после ошибки диска
/// обещал бы сохранённое, а перезагрузка его теряла. Строка — что вышло.
pub async fn save_unsaved() -> Option<String> {
    let saved_later = |what: &&str| !["revoked release keys", RELEASES].contains(what);
    let before: Vec<&str> = unsaved().into_iter().filter(saved_later).collect();
    if before.is_empty() {
        return None;
    }
    let left = crate::volume::unsaved;
    if left(crate::quarantine::FILE) {
        crate::quarantine::save().await;
    }
    if left(crate::rules::FILE) || left(crate::signals::FILE) || left(crate::envset::FILE) {
        let _ = save().await;
    }
    if left(crate::configs::FILE) {
        crate::configs::save().await;
    }
    if left(crate::vault::FILE) {
        crate::vault::save().await;
    }
    if left(crate::keys::FILE) {
        let _ = crate::keys::save().await;
    }
    let after: Vec<&str> = unsaved().into_iter().filter(saved_later).collect();
    let text = if after.is_empty() {
        alloc::format!("earlier changes saved on the data volume: {}", before.join(", "))
    } else {
        alloc::format!(
            "earlier changes are still not saved on the volume: {}: they last until reboot",
            after.join(", ")
        )
    };
    log!("state", "{text}");
    Some(text)
}

/// `state apply`; `peer` — адрес сеанса.
pub async fn apply(text: &str, peer: Option<IpAddr>) -> Result<String, Refusal> {
    let (desired, diff) = compare(text)?;
    let mut t = diff.text();
    notes(&mut t, &desired);
    if diff.same() {
        return Ok(t);
    }
    let State {
        lists,
        rules,
        policies,
        signals,
        env,
        ..
    } = desired.state;
    // Первыми — правила: отказать могут только они.
    let waiting = crate::rules::put(manifest()?, lists, rules, peer)?;
    crate::signals::put(policies, signals);
    crate::envset::put(env, &diff.restart);
    crate::audit::record("state", &alloc::format!("applied {}", diff.summary(RECORD_MAX)));
    for (mark, lines) in [("-", &diff.del), ("+", &diff.add)] {
        for line in lines {
            log!("state", "{mark} {line}");
        }
    }
    if crate::volume::mounted() {
        match save().await {
            Ok(()) => t.push_str("saved on the data volume\n"),
            Err(e) => {
                let _ = writeln!(
                    t,
                    "in effect, but not saved on the volume (error {e}): lasts until reboot"
                );
            }
        }
    } else {
        t.push_str("in effect until reboot: no data volume\n");
    }
    if waiting {
        let _ = writeln!(
            t,
            "SSH access changed: check it from a new session and run rules confirm within {} s, otherwise all rules of this file are taken back",
            crate::rules::CONFIRM_MS / 1000
        );
    }
    for name in &diff.restart {
        let _ = writeln!(t, "{name} sees its new environment after restart {name}");
    }
    Ok(t)
}
