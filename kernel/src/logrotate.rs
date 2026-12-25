//! Файлы логов программ в `/data` (`log_files` манифеста): длинный
//! укорачивается, лишние удаляются (`wsos_manifest::logfiles`).
//!
//! Файл не переименовывается: программа держит его открытым и писала бы дальше
//! в прежний. Хвост копируется в `ИМЯ.1`, а сам файл обрезается до нуля — под
//! очередью записей, поэтому между копией и обрезкой ни строки не теряется.

use crate::fs::{self, MemFile};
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
            let Kind::Mem(file) = node.kind else {
                return None;
            };
            // Не прочитан с диска: длина не о том, что в памяти, а обрезка
            // стёрла бы и то, что ещё можно спасти.
            if file.damaged() {
                return None;
            }
            Some(Found { path: alloc::format!("{dir}/{n}"), old, file, mode: node.mode })
        });
        files.collect()
    })
    .unwrap_or_default()
}

/// Удаляет файл, если под этим именем всё ещё он.
fn remove(f: &Found) -> bool {
    fs::with(0, |t| {
        let same = t
            .get(&f.path)
            .is_some_and(|n| matches!(&n.kind, Kind::Mem(m) if Arc::ptr_eq(m, &f.file)));
        same && t.remove(&f.path, false).is_ok()
    })
    .unwrap_or(false)
}

async fn shorten(f: &Found, longest: u64) -> Result<(), i64> {
    let old = alloc::format!("{}{}", f.path, logfiles::OLD);
    // Сначала прежняя часть: у области может не быть места на обе.
    let _ = fs::with(0, |t| t.remove(&old, false));
    let copy = f.file.drain_tail(longest).await?;
    fs::with(0, |t| t.insert(old, Kind::Mem(copy), f.mode).map(|_| ()))?
}

async fn keep(p: &Process) {
    let longest = logfiles::longest(p.log_files_mib);
    let (mut short, mut gone, mut lost) = (0, 0, None);
    for pattern in &p.log_files {
        for f in find(&p.area, pattern) {
            if !f.old && f.file.len() > longest {
                match shorten(&f, longest).await {
                    Ok(()) => short += 1,
                    Err(e) => lost = Some(e),
                }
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
    let sizes: Vec<(u64, i64)> = all.iter().map(|f| (f.file.len(), f.file.times().mtime)).collect();
    for i in logfiles::excess(&sizes, p.log_files_mib) {
        gone += usize::from(remove(&all[i]));
    }
    let name = &p.name;
    if short + gone > 0 {
        log!("user", "{name}: log_files: {short} files moved to {}, {gone} old ones deleted", logfiles::OLD);
    }
    if let Some(e) = lost {
        log!("user", "WARNING: {name}: log_files: no room to keep the old part of a log file, it is lost (error {e})");
    }
}

pub async fn keeper() {
    loop {
        crate::timer::sleep_ms(PERIOD_MS).await;
        let Some(m) = crate::apps::get() else { continue };
        let programs = m.programs.iter().map(|p| &p.process);
        for p in programs.chain(m.jobs.iter().map(|j| &j.process)) {
            if !p.log_files.is_empty() {
                keep(p).await;
            }
        }
    }
}
