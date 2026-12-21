//! Лог ядра для шлюза исходящего HTTP (`notify = true` в манифесте,
//! `/bin/wsos-out`): он шлёт предупреждения вебхуком и, если просили, весь
//! лог — сборщику. TLS и HTTP — в кольце 3; ядро только отдаёт записи.
//!
//! - Чтение `/run/wsos/log` — заголовок ([`HEADER`] байт) и записи
//!   `wsos_logrec` подряд, с места, о котором шлюз сказал «отправлено»;
//!   `/run/wsos/log.ПОЗИЦИЯ` — с другого.
//! - Запись в `/run/wsos/log` — `sent ПОЗИЦИЯ БАЙТ_ПОТЕРЯНО`.
//!
//! Источник — кольцо в памяти (`serial.rs`): если приёмник долго недоступен,
//! старое вытесняется. Ядро не ждёт никого, потеря видна в заголовке и в
//! `notify_lost_bytes`.

use crate::serial;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use wsos_logrec::{MAX_RECORD, Record};

pub const PATH: &str = "/run/wsos/log";
pub const FROM: &str = "/run/wsos/log.";
/// Позиция после последней записи, сколько байт до первой вытеснено, начало
/// загрузки (мкс Unix), адрес IPv4 машины — по 8 байт.
const HEADER: usize = 32;
/// Записей за одно чтение, байт.
const BATCH: usize = 64 * 1024;

/// Отправлено до этой позиции.
static SENT: AtomicU64 = AtomicU64::new(0);

/// Заголовок и записи с позиции `from` (`None` — с неотправленной).
/// Счётчики (`metrics`) не отдаются: для них есть `/metrics`.
pub fn read(from: Option<u64>) -> Vec<u8> {
    let mut pos = from.unwrap_or_else(|| SENT.load(Ordering::Acquire));
    let lost = serial::start().saturating_sub(pos);
    let mut out = alloc::vec![0u8; HEADER];
    let mut record = alloc::vec![0u8; MAX_RECORD];
    while out.len() < BATCH
        && let Some((n, next)) = serial::read(pos, &mut record)
    {
        pos = next;
        if Record::parse(&record[..n]).is_some_and(|(r, _)| r.subsystem != "metrics") {
            out.extend_from_slice(&record[..n]);
        }
    }
    let boot = crate::clock::now_unix_us().saturating_sub(crate::time::uptime_us());
    let address = crate::net::address().map_or(0, |a| u64::from(u32::from(a)));
    for (slot, v) in out
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip([pos, lost, boot, address])
    {
        *slot = v.to_le_bytes();
    }
    out
}

/// Сколько ждать отправки перед перезагрузкой, мс.
const DRAIN_MS: u64 = 15_000;

/// Перед перезагрузкой, о причине которой владелец должен узнать: ждёт, пока
/// шлюз (если он есть) отправит всё, что уже в логе, но не дольше
/// [`DRAIN_MS`].
pub async fn drain() {
    if !crate::apps::get().is_some_and(|m| m.programs.iter().any(|p| p.notify)) {
        return;
    }
    let end = serial::end();
    for _ in 0..DRAIN_MS / 250 {
        if SENT.load(Ordering::Acquire) >= end {
            return;
        }
        crate::timer::sleep_ms(250).await;
    }
}

/// `sent ПОЗИЦИЯ БАЙТ_ПОТЕРЯНО`.
pub fn sent(text: &str) -> Result<(), ()> {
    let rest = text.trim_end().strip_prefix("sent ").ok_or(())?;
    let (pos, lost) = rest.split_once(' ').ok_or(())?;
    let (pos, lost): (u64, u64) = (pos.parse().map_err(drop)?, lost.parse().map_err(drop)?);
    if pos > serial::end() {
        return Err(());
    }
    SENT.fetch_max(pos, Ordering::AcqRel);
    crate::metrics::NOTIFY_LOST_BYTES.add(lost);
    crate::metrics::NOTIFY_BATCHES.inc();
    Ok(())
}
