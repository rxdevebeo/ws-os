//! Снимок тома перед миграцией и откат данных.
//!
//! - Перед заданиями `before` нового выпуска — при пробной загрузке и при
//!   подмене на ходу (`swap.rs`) — ядро фиксирует том и закрепляет снимок
//!   `migrate-<SHA выпуска>`. Служебный файл `.wsos/migrate` помнит снимок,
//!   режим, прежний `data_format` и выпуск. Снимок прежней миграции
//!   удаляется: снимок миграции один.
//! - Повторная загрузка того же пробного выпуска (сброс посреди миграции)
//!   снимок не переснимает: он остаётся состоянием до первой попытки.
//! - Подтверждение выпуска снимок отпускает: дальше — только вперёд,
//!   исправляющим выпуском.
//! - Монопольный режим (`mode = "exclusive"` у задания или
//!   `release set --live --exclusive`): при неудаче миграции и при откате
//!   пробы данные возвращаются к снимку вместе с кодом — старый код на новой
//!   схеме не работает. Ручной `release rollback` без `--data` — отказ.
//! - `release rollback --data` — код и данные к снимку в любом режиме;
//!   записи после снимка теряются, поэтому команда сначала показывает,
//!   сколько, и ждёт подтверждения именем снимка.
//! - Возврат данных не трогает служебные файлы ядра (ключи, правила, журнал),
//!   кроме `data_format`: он возвращается к значению до миграции — данные
//!   снова в прежнем формате, и прежний выпуск на них запускается.

use crate::volume::{self, Reply, Request};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use wsos_manifest::{Manifest, When};
use wsos_manifest::commands::{Code, Refusal};

/// Служебный файл тома (`.wsos/migrate`).
const RECORD: &str = "migrate";
/// Начало имени снимка миграции.
pub const PREFIX: &str = "migrate-";

/// Снимок миграции: что и когда закреплено.
#[derive(Clone, Debug)]
pub struct Record {
    pub snapshot: String,
    pub exclusive: bool,
    /// `data_format` на томе до миграции (`None` — не был записан).
    pub format: Option<u32>,
    /// Выпуск, чья миграция (`sha_short`).
    pub release: String,
    /// Время снимка, с Unix.
    pub created: u64,
    /// Поколение тома при снимке.
    pub generation: u64,
    /// Задания миграции с правом на `/db` или `/files`, через запятую: их
    /// записи там снимок не вернёт.
    pub outside: String,
}

/// Задания `before`, которые пишут мимо снимка: в `/db` и `/files`.
fn outside(m: &Manifest) -> String {
    let names: Vec<&str> = m
        .jobs
        .iter()
        .filter(|j| matches!(j.when, When::Before(_)))
        .filter(|j| j.process.db || j.process.files)
        .map(|j| j.process.name.as_str())
        .collect();
    names.join(", ")
}

impl Record {
    fn render(&self) -> Vec<u8> {
        let mut t = format!(
            "snapshot {}\nmode {}\nrelease {}\ncreated {}\ngeneration {}\n",
            self.snapshot,
            if self.exclusive {
                "exclusive"
            } else {
                "compatible"
            },
            self.release,
            self.created,
            self.generation
        );
        if let Some(f) = self.format {
            t.push_str(&format!("format {f}\n"));
        }
        if !self.outside.is_empty() {
            t.push_str(&format!("outside {}\n", self.outside));
        }
        t.into_bytes()
    }

    fn parse(text: &[u8]) -> Option<Self> {
        let text = core::str::from_utf8(text).ok()?;
        let mut r = Record {
            snapshot: String::new(),
            exclusive: false,
            format: None,
            release: String::new(),
            created: 0,
            generation: 0,
            outside: String::new(),
        };
        for line in text.lines() {
            let (key, value) = line.split_once(' ')?;
            match key {
                "snapshot" => r.snapshot = String::from(value),
                "mode" => r.exclusive = value == "exclusive",
                "release" => r.release = String::from(value),
                "created" => r.created = value.parse().ok()?,
                "generation" => r.generation = value.parse().ok()?,
                "format" => r.format = Some(value.parse().ok()?),
                "outside" => r.outside = String::from(value),
                _ => {}
            }
        }
        (!r.snapshot.is_empty()).then_some(r)
    }

    /// Что теряет возврат к снимку.
    pub fn loss(&self) -> String {
        let commits = volume::generation().saturating_sub(self.generation);
        format!(
            "writes to /data after {} UTC ({commits} volume commits) are lost",
            hms(self.created)
        )
    }

    fn mode(&self) -> &'static str {
        if self.exclusive {
            "exclusive"
        } else {
            "compatible"
        }
    }
}

fn hms(unix: u64) -> String {
    let day = unix % 86_400;
    format!(
        "{} {:02}:{:02}:{:02}",
        wsos_manifest::tls::date(unix as i64),
        day / 3600,
        day / 60 % 60,
        day % 60
    )
}

/// Снимок миграции на томе, если есть.
pub fn record() -> Option<Record> {
    Record::parse(&volume::kernel_file(RECORD)?)
}

/// Снимок миграции выпуска с этим SHA-256.
pub fn for_release(sha256: &[u8; 32]) -> Option<Record> {
    record().filter(|r| r.release == wsos_manifest::release::sha_short(sha256))
}

/// Снимок миграции выпуска, который сейчас работает на пробе.
pub fn for_trial() -> Option<Record> {
    if !crate::release::trial_running() {
        return None;
    }
    for_release(&crate::release::running().1?)
}

/// Снимок монопольной миграции выпуска, который больше не работает: его
/// проба брошена без отмены — не подтверждена за отведённые загрузки, и
/// загрузчик выпусков вернулся к прежнему слоту ещё до тома (аудит
/// 2026-12-17, тот же класс, что P2-M1). Прежний код на новой схеме не
/// работает: данные — к снимку до запуска программ.
pub fn abandoned() -> Option<Record> {
    if !volume::mounted() {
        return None;
    }
    let r = record().filter(|r| r.exclusive)?;
    let running = crate::release::running()
        .1
        .map(|sha| wsos_manifest::release::sha_short(&sha));
    (running.as_deref() != Some(r.release.as_str())).then_some(r)
}

/// У программ манифеста есть задания `before` (миграции).
pub fn has_jobs(m: &Manifest) -> bool {
    m.jobs.iter().any(|j| matches!(j.when, When::Before(_)))
}

/// Манифест объявляет монопольную миграцию.
pub fn exclusive_in(m: &Manifest) -> bool {
    m.jobs
        .iter()
        .any(|j| j.exclusive && matches!(j.when, When::Before(_)))
}

async fn snapshots() -> Result<Vec<volume::SnapshotInfo>, String> {
    match volume::ask(Request::Snapshots).await {
        Ok(Reply::Snapshots(list)) => Ok(list),
        Ok(_) => Ok(Vec::new()),
        Err(e) => Err(volume::archive::explain(e)),
    }
}

async fn save(r: Option<&Record>) -> Result<(), String> {
    volume::write_kernel_file(RECORD, || r.map_or_else(Vec::new, Record::render))
        .await
        .map_err(|e| format!("the migration record is not saved (error {e})"))
}

/// Снимок тома перед миграцией выпуска с SHA-256 `sha256`. Без тома —
/// `Ok` без снимка. Ошибка — снимка нет (нет места, все места снимков
/// заняты): решает вызывающий.
pub async fn prepare(m: &Manifest, sha256: &[u8; 32], exclusive: bool) -> Result<(), String> {
    let outside = outside(m);
    if !outside.is_empty() {
        log!(
            "migrate",
            "WARNING: the snapshot covers only /data: what {outside} writes to /db or /files is not returned by a rollback (take a copy first: db export)"
        );
    }
    if !volume::mounted() {
        return Ok(());
    }
    let release = wsos_manifest::release::sha_short(sha256);
    let name = format!("{PREFIX}{release}");
    let list = snapshots().await?;
    if let Some(mut r) = record().filter(|r| r.snapshot == name)
        && list.iter().any(|s| s.name == name)
    {
        // Тот же выпуск снова (сброс посреди пробы): снимок — состояние до
        // первой попытки, его не переснимать.
        if exclusive && !r.exclusive {
            r.exclusive = true;
            save(Some(&r)).await?;
        }
        log!(
            "migrate",
            "snapshot {name} from {} UTC kept: the state before the first attempt",
            hms(r.created)
        );
        return Ok(());
    }
    for s in list.iter().filter(|s| s.name.starts_with(PREFIX)) {
        if let Err(e) = volume::archive::drop_snapshot(&s.name).await {
            log!(
                "migrate",
                "WARNING: old snapshot {} not dropped: {e}",
                s.name
            );
        }
    }
    volume::archive::pin(&name).await?;
    let r = Record {
        snapshot: name.clone(),
        exclusive,
        format: crate::apps::recorded(crate::apps::FORMAT_FILE),
        release,
        created: crate::clock::now_unix_us() / 1_000_000,
        generation: volume::generation(),
        outside,
    };
    save(Some(&r)).await?;
    log!(
        "migrate",
        "snapshot {name} before the migration ({} mode): kept until the release is confirmed",
        r.mode()
    );
    crate::audit::record("migrate", &format!("snapshot {name} ({})", r.mode()));
    Ok(())
}

/// Миграция прошла, и данные годны прежнему коду: откат снимок сам не
/// восстанавливает.
pub async fn made_compatible() {
    let Some(mut r) = record().filter(|r| r.exclusive) else {
        return;
    };
    r.exclusive = false;
    if let Err(e) = save(Some(&r)).await {
        log!("migrate", "WARNING: {e}");
    }
}

/// Задания поколения `generation` данных не изменили: снимок не нужен,
/// откат вернёт только код. `false` — изменили или неизвестно.
pub async fn nothing_changed(m: &Manifest, generation: u32) -> bool {
    let Some(r) = record() else { return false };
    if m.data_format.unwrap_or(0) > r.format.unwrap_or(0)
        || !crate::apps::jobs_changed_nothing(generation)
    {
        return false;
    }
    forget("the migration changed nothing").await;
    record().is_none()
}

/// Выпуск подтверждён (или данные уже возвращены): снимок миграции больше
/// не нужен.
pub async fn forget(why: &str) {
    let Some(r) = record() else { return };
    let present = snapshots()
        .await
        .is_ok_and(|list| list.iter().any(|s| s.name == r.snapshot));
    if present && let Err(e) = volume::archive::drop_snapshot(&r.snapshot).await {
        log!(
            "migrate",
            "WARNING: snapshot {} not dropped: {e}",
            r.snapshot
        );
        return;
    }
    if let Err(e) = save(None).await {
        log!("migrate", "WARNING: {e}");
        return;
    }
    log!("migrate", "snapshot {} dropped: {why}", r.snapshot);
}

/// Файлы программ и `data_format` — к снимку миграции. Программы, пишущие
/// в `/data`, вызывающий уже остановил.
pub async fn restore(why: &str) -> Result<String, String> {
    let r = record().ok_or("no migration snapshot on the volume")?;
    log!(
        "migrate",
        "WARNING: returning /data to snapshot {} ({why}): {}",
        r.snapshot,
        r.loss()
    );
    // `data_format` — той же фиксацией: сбой питания между двумя оставил бы
    // прежние данные с новым номером, и прежний выпуск на них не запустился бы.
    let format = r.format.unwrap_or(0);
    let system = alloc::vec![(
        String::from(crate::apps::FORMAT_FILE),
        format!("{format}\n").into_bytes()
    )];
    let mut text = volume::archive::restore_stopped(&r.snapshot, system).await?;
    crate::audit::record(
        "migrate",
        &format!("data returned to snapshot {}: {why}", r.snapshot),
    );
    if !r.outside.is_empty() {
        let why = format!(
            "WARNING: only /data is back: {} could write to /db or /files, and they have no snapshots; the old code may meet data it does not know",
            r.outside
        );
        log!("migrate", "{why}");
        crate::audit::record("migrate", &why);
        text.push_str(&why);
        text.push('\n');
    }
    text.push_str(&format!(
        "/data is back to snapshot {} of {} UTC (data_format {format})\n",
        r.snapshot,
        hms(r.created)
    ));
    forget("the data is back to it").await;
    Ok(text)
}

/// Строка для `release`: снимок миграции, если есть.
pub fn text() -> Option<String> {
    let r = record()?;
    Some(format!(
        "migration snapshot {} ({} mode) of {} UTC, release {}: release rollback --data returns to it\n",
        r.snapshot,
        r.mode(),
        hms(r.created),
        r.release
    ))
}

/// Проба выпуска с монопольной миграцией отменяется перезагрузкой: перед ней
/// программы останавливаются, данные — к снимку до миграции.
pub async fn undo_trial(why: &str) {
    if !for_trial().is_some_and(|r| r.exclusive) {
        return;
    }
    crate::apps::stop_all().await;
    if let Err(e) = restore(why).await {
        log!("migrate", "WARNING: data not returned to the snapshot: {e}");
    }
}

/// Ручной откат пробы с монопольной миграцией без данных: отказ и почему.
pub fn refuse_code_only() -> Option<String> {
    let r = for_trial().filter(|r| r.exclusive)?;
    Some(format!(
        "the trial release migrated /data in exclusive mode: the previous code does not run on the new schema; release rollback --data returns code and data ({})",
        r.loss()
    ))
}

/// `release cancel` пробы с монопольной миграцией возвращает и данные. Роли
/// `agent` это не положено («откат без данных»), если группа `data` не дана ей
/// отдельно: отказ и почему. Ключу выкатки — можно: так отменяет неудачную
/// выкатку `wsos deploy --check`.
pub fn refuse_cancel(rights: wsos_manifest::keys::Rights) -> Option<String> {
    use wsos_manifest::{commands::Group, keys::Role};
    if rights.role != Role::Agent || rights.can.contains(Group::Data) {
        return None;
    }
    let r = for_trial().filter(|r| r.exclusive)?;
    Some(format!(
        "the trial release migrated /data in exclusive mode: release cancel returns the data too, and this key has no right to it ({})",
        r.loss()
    ))
}

/// Пробная загрузка с монопольной миграцией: `release cancel` — программы
/// стоят, данные к снимку, проба отменена; дальше — перезагрузка.
pub async fn cancel_exclusive() -> Result<String, Refusal> {
    crate::apps::stop_all().await;
    let mut text = restore("release cancel").await?;
    text.push_str(&crate::release::cancel()?);
    text.push_str("programs are stopped until the reboot: ssh HOST reboot\n");
    Ok(text)
}

/// `release rollback --data [SNAPSHOT]`: код и данные пробного выпуска — к
/// состоянию до его миграции. Без имени снимка — что будет потеряно и как
/// подтвердить.
pub async fn rollback_data(confirm: Option<&str>) -> Result<String, Refusal> {
    let r = record().ok_or_else(|| Code::NoTrial.with("no migration snapshot: the release was confirmed or had no before jobs (data goes only forward)"))?;
    if for_trial().is_none() {
        return Err(Code::NoTrial.with(format!(
            "the migration snapshot {} belongs to release {}, which is not on trial: ssh HOST volume restore {} returns only the data ({})",
            r.snapshot,
            r.release,
            r.snapshot,
            r.loss()
        )));
    }
    match confirm {
        None => Ok(format!(
            "release rollback --data returns the code to the release in effect and /data to snapshot {} of {} UTC: {}\nconfirm: release rollback --data {}\n",
            r.snapshot,
            hms(r.created),
            r.loss(),
            r.snapshot
        )),
        Some(name) if name != r.snapshot => Err(Code::NotFound.with(format!(
            "{name} is not the migration snapshot {}",
            r.snapshot
        ))),
        Some(_) => {
            crate::audit::record("release", &format!("rollback --data {}", r.snapshot));
            if crate::swap::can_revert() {
                return crate::swap::revert_with("release rollback --data from the console", true)
                    .await;
            }
            crate::apps::stop_all().await;
            let mut text = restore("release rollback --data").await?;
            text.push_str(&crate::release::rollback().await?);
            text.push_str("programs are stopped until the reboot\n");
            Ok(text)
        }
    }
}
