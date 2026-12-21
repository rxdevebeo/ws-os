//! Потерянное время по программам: почему программа не работала, хотя ей было
//! что делать (как PSI в Linux). Только наблюдение — консоль (`pressure`) и
//! `lost_us_total` в метриках.
//!
//! Для процессора, квоты и диска считается время, когда хоть один поток
//! программы ждал этого ([`Gauge`]): ожидания нескольких потоков разом не
//! складываются. Ожидание клиента (`epoll_wait`, чтение сокета), сон и
//! блокировки программы в счёт не идут.
//!
//! - **cpu** — готовый поток ждёт ядра: в очереди ядер (`smp/queue.rs`), в
//!   очереди исполнителя CPU 0 (`executor.rs`) или возвращения на CPU 0;
//! - **quota** — бюджет процессора программы кончился (`cpu.rs`);
//! - **disk** — `fsync` и записи, ждущие фиксации тома;
//! - **steal** — процессор отнял гипервизор, пока поток программы шёл (сумма
//!   по ядрам, а не «хоть один»).

use super::cpu::CpuBudget;
use crate::sync::IrqMutex;
use crate::time::uptime_us;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};
use wsos_runq::pressure::Gauge;

/// `WSOS_PRESSURE=0` при сборке — без отметок ожидания ядра (замер их цены).
pub const ENABLED: bool = match option_env!("WSOS_PRESSURE") {
    Some(s) => crate::smp::parse_u64(s) != 0,
    None => true,
};

const CAUSES: [&str; 4] = ["cpu", "quota", "disk", "steal"];

/// Отметки для долей за последнее время: раз в 5 с (`usage::watch`), минута.
const MARKS: usize = 13;
/// Отметок назад для «последних 10 секунд».
const RECENT: usize = 2;

type Totals = [u64; CAUSES.len()];

pub struct Pressure {
    pub cpu: Gauge,
    pub quota: Gauge,
    pub disk: Gauge,
    steal: AtomicU64,
    marks: IrqMutex<VecDeque<(u64, Totals)>>,
}

/// Ожидание, которое заканчивается и при отмене вызова.
pub struct Wait<'a>(&'a Gauge);

impl<'a> Wait<'a> {
    pub fn new(gauge: &'a Gauge) -> Self {
        gauge.enter(uptime_us());
        Self(gauge)
    }
}

impl Drop for Wait<'_> {
    fn drop(&mut self) {
        self.0.leave(uptime_us());
    }
}

impl Pressure {
    pub fn new() -> Self {
        Self {
            cpu: Gauge::new(),
            quota: Gauge::new(),
            disk: Gauge::new(),
            steal: AtomicU64::new(0),
            marks: IrqMutex::new("pressure marks", VecDeque::new()),
        }
    }

    /// Гипервизор отнял `us` мкс у идущего потока.
    pub fn stolen(&self, us: u64) {
        if us != 0 {
            self.steal.fetch_add(us, Ordering::Relaxed);
        }
    }

    fn totals(&self, now: u64) -> Totals {
        [
            self.cpu.total(now),
            self.quota.total(now),
            self.disk.total(now),
            self.steal.load(Ordering::Relaxed),
        ]
    }

    /// Отметка для долей за последнее время.
    pub fn mark(&self) {
        let now = uptime_us();
        let totals = self.totals(now);
        let mut marks = self.marks.lock();
        if marks.len() == MARKS {
            marks.pop_front();
        }
        marks.push_back((now, totals));
    }

    /// Доли, в десятых процента: с отметки `back` назад (или самой старой).
    fn share(&self, now: u64, totals: &Totals, back: usize) -> Totals {
        let (since, before) = {
            let marks = self.marks.lock();
            let i = marks.len().saturating_sub(back);
            marks.get(i).copied().unwrap_or_default()
        };
        let span = now.saturating_sub(since).max(1);
        core::array::from_fn(|k| totals[k].saturating_sub(before[k]) * 1_000 / span)
    }
}

/// Таблица для консоли.
pub fn report(all: &[Arc<CpuBudget>], out: &mut String) {
    out.push_str(
        "share of time when a ready thread waited (cpu, quota, disk); steal: taken by the hypervisor\n",
    );
    let _ = writeln!(
        out,
        "{:<16} {:<10}{:>8}{:>8}{:>8}{:>8}",
        "program", "window", CAUSES[0], CAUSES[1], CAUSES[2], CAUSES[3]
    );
    for b in all {
        let now = uptime_us();
        let totals = b.pressure.totals(now);
        for (window, back) in [("10 s", RECENT), ("60 s", MARKS)] {
            let _ = write!(out, "{:<16} {window:<10}", b.name());
            for v in b.pressure.share(now, &totals, back) {
                let _ = write!(out, "{:>6}.{}%", v / 10, v % 10);
            }
            out.push('\n');
        }
        let _ = write!(out, "{:<16} {:<10}", b.name(), "total");
        for v in totals {
            let _ = write!(out, "{:>6}.{}s", v / 1_000_000, v / 100_000 % 10);
        }
        out.push('\n');
    }
}

/// Строки `lost_us_total{…}` для метрик.
pub fn render(all: &[Arc<CpuBudget>], out: &mut String) {
    for b in all {
        for (cause, v) in CAUSES.iter().zip(b.pressure.totals(uptime_us())) {
            let _ = writeln!(
                out,
                "lost_us_total{{program=\"{}\",cause=\"{cause}\"}} {v}",
                b.name()
            );
        }
    }
}
