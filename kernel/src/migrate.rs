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

use crate::sync::IrqMutex;
use crate::volume::{self, Reply, Request};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use wsos_manifest::{Manifest, When};
use wsos_manifest::commands::{Code, Refusal};
use wsos_manifest::migration::{Fate, LOST, Record};

/// Служебный файл тома (`.wsos/migrate`).
const RECORD: &str = "migrate";
/// Начало имени снимка миграции.
pub const PREFIX: &str = "migrate-";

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

/// Что теряет возврат к снимку.
pub fn loss_of(r: &Record) -> String {
    let commits = volume::generation().saturating_sub(r.generation);
    format!(
        "writes to /data after {} UTC ({commits} volume commits) are lost",
        hms(r.created)
    )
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

/// Запись на томе — и та, чей снимок осталось удалить.
fn stored() -> Option<Record> {
    Record::parse(&volume::kernel_file(RECORD)?)
}

/// Снимок миграции на томе, если есть.
pub fn record() -> Option<Record> {
    stored().filter(|r| !r.done)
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

fn fate(r: &Record) -> Fate {
    let trial = match crate::release::running() {
        (Some((_, true)), Some(sha)) => Some(wsos_manifest::release::sha_short(&sha)),
        _ => None,
    };
    r.fate(trial.as_deref(), crate::release::in_effect().as_deref(), &crate::release::lost())
}

/// Почему программы не запускаются: данные не в том состоянии, какого ждёт
/// код, или миграция осталась бы без снимка.
static HELD: IrqMutex<Option<String>> = IrqMutex::new("migration hold", None);

/// Причина, по которой программы ждут (`boot::health`, `swap`).
pub fn held() -> Option<String> {
    HELD.lock().clone()
}

/// Программы не запускать: `why` — в журнал, когда причина новая.
pub fn hold(why: String) {
    let mut held = HELD.lock();
    if held.as_ref() == Some(&why) {
        return;
    }
    *held = Some(why.clone());
    drop(held);
    log!("migrate", "ERROR: {why}: no programs started");
    crate::audit::record("migrate", &format!("programs held: {why}"));
}

fn release_hold() {
    if HELD.lock().take().is_some() {
        log!("migrate", "the programs may start");
    }
}

/// Паузы между повторами, мс: первая и наибольшая.
const RETRY_MIN_MS: u64 = 10_000;
const RETRY_MAX_MS: u64 = 600_000;
/// Как часто смотреть, не удалил ли владелец снимок, мс.
const OWNER_POLL_MS: u64 = 5_000;

/// Осталось ли от прежних проб то, что решают до запуска программ.
pub fn unsettled() -> bool {
    volume::mounted() && stored().is_some()
}

/// Решает судьбу прежней пробы до запуска программ. Возвращается, когда
/// данные годны работающему выпуску. Данные брошенной монопольной миграции
/// сначала возвращаются к снимку: прежний код на новой схеме не работает
/// (аудит 2026-12-17, P2-M1). Не вернулись — программы ждут, а возврат
/// повторяется; удалить снимок (`volume drop`) — решение владельца оставить
/// данные как есть.
pub async fn settle_before_start() {
    let mut pause = RETRY_MIN_MS;
    while let Some(mut r) = stored() {
        if r.done {
            drop_done(&r, "it is not needed any more").await;
            break;
        }
        let fate = fate(&r);
        match fate {
            Fate::Trial => break,
            Fate::Confirmed => {
                forget("its release is confirmed").await;
                break;
            }
            _ if !r.exclusive => {
                over().await;
                break;
            }
            _ => {}
        }
        if gone(&r).await {
            log!(
                "migrate",
                "WARNING: snapshot {} is gone: /data stays as it is",
                r.snapshot
            );
            crate::audit::record(
                "migrate",
                &format!("snapshot {} is gone: /data stays as it is", r.snapshot),
            );
            if let Err(e) = save(None).await {
                log!("migrate", "WARNING: {e}");
            }
            break;
        }
        if fate == Fate::Lost && r.previous.as_deref() != Some(LOST) {
            r.previous = Some(String::from(LOST));
            if let Err(e) = save(Some(&r)).await {
                log!("migrate", "WARNING: {e}");
            }
        }
        let what = if fate == Fate::Lost {
            format!(
                "release {} with the exclusive migration was confirmed, and the release disk does not hold it any more",
                r.release
            )
        } else if fate == Fate::Abandoned {
            let why = format!(
                "release {} with the exclusive migration does not run any more (its trial was not confirmed)",
                r.release
            );
            match restore(&why).await {
                Ok(_) => break,
                Err(e) => format!("{why}, and /data is not back to its snapshot ({e})"),
            }
        } else {
            format!(
                "cannot tell whether release {} with the exclusive migration was confirmed",
                r.release
            )
        };
        hold(format!(
            "{what}; volume drop {0} keeps /data as it is and starts the programs; to return /data: volume restore {0}, then volume drop {0}",
            r.snapshot
        ));
        let until = crate::time::uptime_us() + pause * 1000;
        while crate::time::uptime_us() < until && !gone(&r).await {
            crate::timer::sleep_ms(OWNER_POLL_MS).await;
        }
        pause = (pause * 2).min(RETRY_MAX_MS);
    }
    release_hold();
}

/// Снимка записи на томе точно нет.
async fn gone(r: &Record) -> bool {
    snapshots()
        .await
        .is_ok_and(|list| !list.iter().any(|s| s.name == r.snapshot))
}

/// Вернётся ли `/data` к снимку: он читается в память рядом с нынешними
/// файлами. Не вернётся — монопольная миграция не начинается: её неудача
/// оставила бы прежний код на новой схеме.
pub fn returnable() -> Result<(), String> {
    let (now, left) = (crate::fs::kept_bytes(), crate::fs::mem_left());
    if !volume::mounted() || now <= left {
        return Ok(());
    }
    let mib = |bytes: u64| bytes.div_ceil(1 << 20);
    Err(format!(
        "/data takes {} MiB of memory, and only {} MiB is left to return it to a snapshot: use a compatible migration or a machine with more memory",
        mib(now),
        left >> 20
    ))
}

/// Снимок перед заданиями пробной загрузки. Без него монопольная миграция
/// не начинается: вернуть данные прежнему коду было бы нечем. `false` —
/// пробу отменили, программы не запускать.
pub async fn prepare_trial(m: &Manifest, sha256: &[u8; 32]) -> bool {
    let exclusive = exclusive_in(m);
    let mut pause = RETRY_MIN_MS;
    loop {
        if exclusive && let Err(e) = returnable() {
            hold(format!("the exclusive migration does not start: {e}"));
        } else {
            match prepare(m, sha256, exclusive).await {
                Ok(()) => break,
                Err(e) if !exclusive => {
                    log!("apps", "WARNING: no snapshot before the migration: {e}");
                    break;
                }
                Err(e) => hold(format!("no snapshot before the exclusive migration ({e})")),
            }
        }
        let until = crate::time::uptime_us() + pause * 1000;
        while crate::time::uptime_us() < until {
            crate::timer::sleep_ms(500).await;
            if !crate::release::trial_running() || crate::boot::leaving() {
                return false;
            }
        }
        pause = (pause * 2).min(RETRY_MAX_MS);
    }
    release_hold();
    true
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
    let previous = crate::release::in_effect();
    if let Some(mut r) = stored().filter(|r| r.continues(&name, previous.as_deref()))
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
        previous,
        created: crate::clock::now_unix_us() / 1_000_000,
        generation: volume::generation(),
        outside,
        ..Record::default()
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

/// Выпуск подтверждён: снимок миграции больше не нужен. Решение — на том
/// раньше удаления: удалить не вышло — следующая загрузка доделает, а не
/// вернёт данные к ненужному снимку.
pub async fn forget(why: &str) {
    let Some(mut r) = record() else { return };
    #[cfg(feature = "migrate-fault-test")]
    if faulty("fault-forget").await {
        log!("migrate", "WARNING: test: snapshot {} not dropped", r.snapshot);
        return;
    }
    r.done = true;
    if let Err(e) = save(Some(&r)).await {
        log!("migrate", "WARNING: {e}");
        return;
    }
    drop_done(&r, why).await;
}

/// Удаляет ненужный снимок, затем запись о нём.
async fn drop_done(r: &Record, why: &str) {
    if !gone(r).await
        && let Err(e) = volume::archive::drop_snapshot(&r.snapshot).await
    {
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

/// Загрузка подтверждена: снимок подтверждённого выпуска удаляется, в том
/// числе оставшийся с прошлого раза.
pub async fn confirmed() {
    if record().is_some_and(|r| fate(&r) == Fate::Confirmed) {
        forget("the release is confirmed").await;
    }
}

/// Проба с совместимой миграцией кончилась, дальше пишет прежний выпуск. Без
/// отметки повторная выкатка того же выпуска взяла бы этот снимок за
/// состояние до неё, и её откат стёр бы записи между ними.
pub async fn over() {
    let Some(mut r) = record().filter(|r| !r.over && !r.exclusive) else {
        return;
    };
    r.over = true;
    if let Err(e) = save(Some(&r)).await {
        log!("migrate", "WARNING: {e}");
    }
}

/// Тест отказа: действует, пока на томе есть снимок с этим именем.
#[cfg(feature = "migrate-fault-test")]
pub async fn faulty(name: &str) -> bool {
    snapshots()
        .await
        .is_ok_and(|list| list.iter().any(|s| s.name == name))
}

/// Файлы программ и `data_format` — к снимку миграции. Программы, пишущие
/// в `/data`, вызывающий уже остановил.
pub async fn restore(why: &str) -> Result<String, String> {
    let r = record().ok_or("no migration snapshot on the volume")?;
    log!(
        "migrate",
        "WARNING: returning /data to snapshot {} ({why}): {}",
        r.snapshot,
        loss_of(&r)
    );
    #[cfg(feature = "migrate-fault-test")]
    if faulty("fault-restore").await {
        return Err(String::from("test"));
    }
    // `data_format` — той же фиксацией: сбой питания между двумя оставил бы
    // прежние данные с новым номером, и прежний выпуск на них не запустился
    // бы. И отметка, что снимок не нужен: иначе следующая загрузка вернула бы
    // данные к нему ещё раз и стёрла бы записи прежнего выпуска.
    let format = r.format.unwrap_or(0);
    let done = Record {
        done: true,
        ..r.clone()
    };
    let system = alloc::vec![
        (
            String::from(crate::apps::FORMAT_FILE),
            format!("{format}\n").into_bytes()
        ),
        (String::from(RECORD), done.render()),
    ];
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
    drop_done(&done, "the data is back to it").await;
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
    let done = match crate::apps::stop_all().await {
        Ok(()) => restore(why).await.map(|_| ()),
        Err(e) => Err(e),
    };
    if let Err(e) = done {
        log!("migrate", "WARNING: data not returned to the snapshot: {e}");
    }
}

/// Ручной откат пробы с монопольной миграцией без данных: отказ и почему.
pub fn refuse_code_only() -> Option<String> {
    let r = for_trial().filter(|r| r.exclusive)?;
    Some(format!(
        "the trial release migrated /data in exclusive mode: the previous code does not run on the new schema; release rollback --data returns code and data ({})",
        loss_of(&r)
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
        loss_of(&r)
    ))
}

/// Останавливает программы и возвращает данные к снимку. Снимка нет — отказ,
/// пока программы ещё работают; не вернулось — отказ говорит, что они стоят.
async fn stop_and_restore(why: &str) -> Result<String, Refusal> {
    let r = record().ok_or_else(|| Code::NoTrial.with("no migration snapshot on the volume"))?;
    if gone(&r).await {
        return Err(Code::NotFound.with(format!(
            "snapshot {} is gone: /data cannot be returned to it; nothing is changed, the trial release keeps running",
            r.snapshot
        )));
    }
    let done = match crate::apps::stop_all().await {
        Ok(()) => restore(why).await,
        Err(e) => Err(e),
    };
    done.map_err(|e| {
        Code::Failed.with(format!(
            "{e}\n/data is not returned and the trial is not cancelled; programs are stopped until the reboot: repeat the command, or start the trial release again with ssh HOST reboot"
        ))
    })
}

/// Данные вернулись, а запись о выпуске — нет.
fn only_data(e: Refusal) -> Refusal {
    e.code.with(format!(
        "{}\n/data is back to its snapshot, but the trial is not cancelled; programs are stopped until the reboot: repeat ssh HOST release cancel before it",
        e.text
    ))
}

/// Пробная загрузка с монопольной миграцией: `release cancel` — программы
/// стоят, данные к снимку, проба отменена; дальше — перезагрузка.
pub async fn cancel_exclusive() -> Result<String, Refusal> {
    let mut text = stop_and_restore("release cancel").await?;
    text.push_str(&crate::release::cancel().await.map_err(only_data)?);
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
            loss_of(&r)
        )));
    }
    match confirm {
        None => Ok(format!(
            "release rollback --data returns the code to the release in effect and /data to snapshot {} of {} UTC: {}\nconfirm: release rollback --data {}\n",
            r.snapshot,
            hms(r.created),
            loss_of(&r),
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
            let mut text = stop_and_restore("release rollback --data").await?;
            text.push_str(&crate::release::rollback().await.map_err(only_data)?);
            text.push_str("programs are stopped until the reboot\n");
            Ok(text)
        }
    }
}
