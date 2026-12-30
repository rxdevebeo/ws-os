//! Файлы логов программ в `/data` (`log_files` манифеста): длинный
//! укорачивается, лишние удаляются (`wsos_manifest::logfiles`).
//!
//! Файл не переименовывается: программа держит его открытым и писала бы дальше
//! в прежний. Хвост копируется в `ИМЯ.1`, а сам файл обрезается до нуля — под
//! очередью записей, поэтому между копией и обрезкой ни строки не теряется.
//! Обе правки видны разом. Файл, который программа за это время переименовала,
//! заменила или держит отображённым на запись, остаётся целым до другого раза.

use crate::fs::{self, MemFile, Restart, Tree};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use wsos_manifest::{Process, logfiles};
use wsos_tmpfs::Kind;

const PERIOD_MS: u64 = 30_000;

struct Found {
    path: String,
    /// Прежняя часть (`ИМЯ.1`).
    old: bool,
    file: Arc<MemFile>,
    mode: u32,
}

/// Файлы образца `pattern` в области `area`. Ссылки пропускаются, и каталог по
/// пути не должен быть ссылкой: программа указала бы ею на чужую область.
fn find(area: &str, pattern: &str) -> Vec<Found> {
    let Some((dir, name)) = logfiles::split(pattern) else {
        return Vec::new();
    };
    let inside = dir.strip_prefix(crate::volume::MOUNT).unwrap_or("");
    let dir = alloc::format!("{}{inside}", fs::area_dir(area));
    fs::with(0, |t| {
        let real = t
            .lookup("/", &dir, false)
            .is_ok_and(|(path, node)| path == dir && matches!(node.kind, Kind::Dir));
        if !real {
            return Vec::new();
        }
        let files = t.list(&dir).into_iter().filter_map(|(n, node)| {
            let old = logfiles::role(name, &n)?;
            let mode = node.mode();
            let Kind::Mem(file) = node.kind else {
                return None;
            };
            // Не прочитан с диска: длина не о том, что в памяти, а обрезка
            // стёрла бы и то, что ещё можно спасти.
            if file.damaged() {
                return None;
            }
            Some(Found { path: alloc::format!("{dir}/{n}"), old, file, mode })
        });
        files.collect()
    })
    .unwrap_or_default()
}

/// Под этим именем всё ещё он.
fn in_place(t: &mut Tree, f: &Found) -> bool {
    t.get(&f.path)
        .is_some_and(|n| matches!(&n.kind, Kind::Mem(m) if Arc::ptr_eq(m, &f.file)))
}

/// Номер прежней части файла `f`: заменить можно её, а не то, что под этим
/// именем появится позже.
fn old_part(t: &mut Tree, f: &Found) -> Option<u64> {
    t.get(&alloc::format!("{}{}", f.path, logfiles::OLD)).map(|n| n.ino)
}

fn remove(f: &Found) -> bool {
    fs::with(0, |t| in_place(t, f) && t.remove(&f.path, false).is_ok()).unwrap_or(false)
}

const EBUSY: i64 = -16;
const ENOSPC: i64 = -28;

/// `before` — [`old_part`] до начала работы. `EBUSY` — файлом сейчас занята
/// программа, и он прежний.
async fn shorten(f: &Found, before: Option<u64>, longest: u64) -> Result<(), i64> {
    let old = alloc::format!("{}{}", f.path, logfiles::OLD);
    let place = |copy: Arc<MemFile>, restart: Restart| {
        fs::with(0, |t| {
            if !in_place(t, f) || old_part(t, f) != before || !restart.ready() {
                return Err(EBUSY);
            }
            if before.is_some() {
                t.remove(&old, false)?;
            }
            t.insert(old.clone(), Kind::Mem(copy), f.mode)?;
            if !restart.begin() {
                t.remove(&old, false)?;
                return Err(EBUSY);
            }
            Ok(())
        })?
    };
    f.file.drain_tail(longest, place).await
}

/// Места на копию нет: уходит прежняя часть, а не поможет и это — весь файл,
/// иначе он забрал бы место у данных. `Ok(false)` — строки потеряны.
async fn squeeze(f: &Found, before: Option<u64>, longest: u64) -> Result<bool, i64> {
    let old = alloc::format!("{}{}", f.path, logfiles::OLD);
    fs::with(0, |t| {
        // Программа сама перенесла файл под имя прежней части или заменила её.
        if !in_place(t, f) || old_part(t, f) != before {
            return Err(EBUSY);
        }
        before.map_or(Ok(()), |_| t.remove(&old, false).map(|_| ()))
    })??;
    if before.is_some() {
        // Место удалённого файла держит том, пока удаление не на диске.
        if let Some(owner) = f.file.data_owner() {
            crate::volume::make_room(&owner).await;
        }
        match shorten(f, None, longest).await {
            Err(ENOSPC) => {}
            done => return done.map(|()| true),
        }
    }
    let place = |_, restart: Restart| {
        let begun = fs::with(0, |t| in_place(t, f) && restart.begin())?;
        begun.then_some(()).ok_or(EBUSY)
    };
    f.file.drain_tail(0, place).await.map(|()| false)
}

/// `over` — программы, о которых уже сказано, что их логи не уместить.
async fn keep(p: &Process, over: &mut Vec<String>) {
    let longest = logfiles::longest(p.log_files_mib);
    let (mut short, mut gone, mut lost, mut failed) = (0, 0, 0, None);
    for pattern in &p.log_files {
        // Прежние части из списка — сразу: пока он их держит, удаление не
        // вернуло бы их места.
        let mut long = find(&p.area, pattern);
        long.retain(|f| !f.old && f.file.len() > longest);
        for f in long {
            let Ok(before) = fs::with(0, |t| old_part(t, &f)) else {
                continue;
            };
            let done = match shorten(&f, before, longest).await {
                Err(ENOSPC) => squeeze(&f, before, longest).await,
                done => done.map(|()| true),
            };
            match done {
                Ok(true) => short += 1,
                Ok(false) => lost += 1,
                Err(EBUSY) => {}
                Err(e) => failed = Some(e),
            }
        }
    }
    // Предел — на все образцы вместе; файл может подойти двум.
    let mut all: Vec<Found> = Vec::new();
    for pattern in &p.log_files {
        for f in find(&p.area, pattern) {
            if all.iter().all(|a| a.path != f.path) {
                all.push(f);
            }
        }
    }
    let sizes: Vec<logfiles::Log> = all
        .iter()
        .map(|f| logfiles::Log {
            len: f.file.len(),
            mtime: f.file.times().mtime,
            mapped: f.file.mapped(),
        })
        .collect();
    let excess = logfiles::excess(&sizes, p.log_files_mib);
    for i in excess.delete {
        gone += usize::from(remove(&all[i]));
    }
    let name = &p.name;
    let known = over.iter().position(|n| n == name);
    match known {
        None if excess.mapped => {
            log!("user", "WARNING: {name}: log_files: more than {} MiB of logs stay: the program keeps some of them mapped into memory", p.log_files_mib);
            over.push(name.clone());
        }
        Some(i) if !excess.mapped => drop(over.swap_remove(i)),
        _ => {}
    }
    if short + gone > 0 {
        log!("user", "{name}: log_files: {short} files moved to {}, {gone} old ones deleted", logfiles::OLD);
    }
    if lost > 0 {
        log!("user", "WARNING: {name}: log_files: no room to keep the old part of {lost} log files, it is lost");
    }
    if let Some(e) = failed {
        log!("user", "WARNING: {name}: log_files: a log file is not moved to {} (error {e})", logfiles::OLD);
    }
}

pub async fn keeper() {
    let mut over = Vec::new();
    loop {
        crate::timer::sleep_ms(PERIOD_MS).await;
        let Some(m) = crate::apps::get() else { continue };
        let programs = m.programs.iter().map(|p| &p.process);
        for p in programs.chain(m.jobs.iter().map(|j| &j.process)) {
            if !p.log_files.is_empty() {
                keep(p, &mut over).await;
            }
        }
    }
}
