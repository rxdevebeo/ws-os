//! Лимит запросов в секунду с одного IP.
//!
//! Таблица фиксированного размера (`config::RATE_TABLE_SIZE`), выделяется при
//! старте: адрес → token bucket (`wsos_web::admission::RateTable`). Поиск —
//! по солёному хешу адреса, O(1). Адреса IPv6 считаются по сети /64
//! (`wsos_web::admission::client_key`). Новый адрес занимает пустое место или место
//! простаивающего (его ведро уже полное): вытеснение ничего не прощает. Когда
//! мест нет, новые адреса делят одно общее ведро (`rate_table_overflow`):
//! перебор множества адресов не обнуляет вёдра знакомых клиентов, а
//! суммарный поток новых адресов ограничен.

use crate::net::tcp;
use crate::sync::IrqMutex;
use crate::{config, metrics, time};
use core::net::IpAddr;
use wsos_web::admission::{Admission, RateTable, Slot, client_key};

static TABLE: IrqMutex<Option<RateTable>> = IrqMutex::new("rate table", None);
/// Таблица входной точки: свои потолки (`config::GATEWAY_REQUESTS_PER_SEC`).
static GATEWAY_TABLE: IrqMutex<Option<RateTable>> = IrqMutex::new("gateway rate table", None);

/// Соль хеша адресов: случайная, если генератор уже готов, иначе от TSC.
pub fn salt() -> u64 {
    let mut b = [0u8; 8];
    if crate::rng::fill(&mut b).is_ok() {
        return u64::from_le_bytes(b);
    }
    log!(
        "limits",
        "WARNING: no entropy source: per-address tables use a guessable salt"
    );
    // SAFETY: rdtsc без побочных эффектов.
    let tsc = unsafe { core::arch::x86_64::_rdtsc() };
    tsc ^ tsc.rotate_left(32)
}

/// Выделяет таблицы заранее, чтобы куча не росла во время работы.
pub fn init() {
    let size = config::rate_table_size();
    *TABLE.lock() = Some(RateTable::new(size, salt()));
    *GATEWAY_TABLE.lock() = Some(RateTable::new(size, salt()));
}

/// Забирает жетон для `addr`. `Err(секунды)` — повторить позже.
fn take(addr: IpAddr, now: u64) -> Result<(), u32> {
    take_in(
        &TABLE,
        addr,
        now,
        config::REQUESTS_PER_SEC,
        config::REQUEST_BURST,
    )
}

fn take_in(
    table: &IrqMutex<Option<RateTable>>,
    addr: IpAddr,
    now: u64,
    rate: u64,
    burst: u64,
) -> Result<(), u32> {
    let key = client_key(addr);
    let mut table = table.lock();
    let Some(table) = table.as_mut() else {
        return Ok(());
    };
    let (slot, r) = table.take(key, now, rate, burst);
    if slot == Slot::Overflow {
        metrics::RATE_TABLE_OVERFLOW.inc();
    }
    r
}

pub struct KernelAdmission;

impl Admission for KernelAdmission {
    fn admit(&self) -> Result<(), u32> {
        let Some(addr) = tcp::current_remote() else {
            return Ok(());
        };
        if tcp::is_trusted(addr) || tcp::is_trusted_proxy(addr) {
            return Ok(());
        }
        let result = take(addr, time::uptime_us());
        if result.is_err() {
            metrics::REQ_RATE_LIMITED.inc();
        }
        result
    }
}

/// Запрос адреса `addr` отдан программе с портом входной точки `port`.
pub fn visit(addr: IpAddr, port: u16) {
    if let Some(t) = GATEWAY_TABLE.lock().as_mut() {
        t.visit(client_key(addr), port);
    }
}

/// С адреса `addr` за последние `window_us` был запрос, и программе с портом
/// `port` входная точка его запросы отдавала: чужих клиентов программа не
/// называет.
pub fn seen_within(addr: IpAddr, port: u16, window_us: u64) -> bool {
    let key = client_key(addr);
    let now = time::uptime_us();
    GATEWAY_TABLE.lock().as_ref().is_some_and(|t| {
        t.visited(key, port)
            && t.last_seen(key)
                .is_some_and(|last| now.saturating_sub(last) < window_us)
    })
}

/// Потолок запросов входной точки для адреса `addr` (адрес клиента может
/// прийти из PROXY protocol, а не из сокета). `Err(секунды)` — 429.
pub fn admit_addr(addr: IpAddr) -> Result<(), u32> {
    if tcp::is_trusted(addr) {
        return Ok(());
    }
    let (mut rate, mut burst) = (
        crate::tuning::get(crate::tuning::P::RatePerIp),
        crate::tuning::get(crate::tuning::P::BurstPerIp),
    );
    // Мягкое решение по адресу (этап 5): десятая доля частоты и всплеска.
    if crate::net::filter::is_restricted(addr) {
        rate = (rate / 10).max(1);
        burst = (burst / 10).max(1);
        metrics::REQ_RESTRICTED.inc();
    }
    let result = take_in(&GATEWAY_TABLE, addr, time::uptime_us(), rate, burst);
    if result.is_err() {
        metrics::REQ_RATE_LIMITED.inc();
    }
    result
}
