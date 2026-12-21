//! Учёт кучи ядра на процесс.
//!
//! Долгоживущие объекты, которые ядро держит по запросу программы (буферы
//! сокетов и пулов `listen`, потоки, подписки epoll), записываются на её
//! процесс. [`Charge`] — запись: пока она жива, байты числятся за процессом;
//! освобождается вместе с объектом. Закрытый TCP-сокет передаёт запись
//! задаче закрытия, поэтому байты возвращаются, когда smoltcp отдал буферы,
//! а не когда программа закрыла дескриптор.
//!
//! Две границы: свой предел процесса (`PROC_HEAP_LIMIT`) и общий запас
//! ядра (`memory::heap_allows`). Первая не даёт одной программе забрать
//! всё у других, вторая — у ядра.

use super::poll::Waiters;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

/// Предел кучи ядра на процесс. Bun в тестах держит около 5 МиБ (пул
/// `listen` на 32 сокета — 3 МиБ).
pub const PROC_HEAP_LIMIT: u64 = 8 * 1024 * 1024;

pub struct HeapBudget {
    used: AtomicU64,
    peak: AtomicU64,
    limit: u64,
    /// Процесс не обслуживает входную точку (задание, программа без порта):
    /// учитывается и в общей доле таких [`background_limit`].
    background: bool,
}

/// Куча, записанная на процессы без порта, байт.
static BACKGROUND_USED: AtomicU64 = AtomicU64::new(0);

/// Доля кучи процессов без порта (FAILURES П9): половина кучи для программ
/// (без запаса ядра) остаётся экземплярам с портом — им нужна куча на
/// `accept`, иначе 502/503.
pub fn background_limit() -> u64 {
    crate::memory::heap_size().saturating_sub(crate::memory::heap_headroom()) / 2
}

impl HeapBudget {
    /// Учёт с пределом `limit` байт (из манифеста; не выше `PROC_HEAP_LIMIT` × 8).
    pub fn new(limit: u64, background: bool) -> Arc<Self> {
        Arc::new(Self {
            used: AtomicU64::new(0),
            peak: AtomicU64::new(0),
            limit: limit.min(PROC_HEAP_LIMIT * 8),
            background,
        })
    }

    /// Записывает `bytes` на процесс, если не превышен ни его предел, ни
    /// запас кучи ядра. `None` — отказ (вызов отвечает ENOBUFS/ENOMEM/EAGAIN).
    pub fn charge(self: &Arc<Self>, bytes: u64) -> Option<Charge> {
        if !crate::memory::heap_allows(bytes) {
            return None;
        }
        if self.background {
            let limit = background_limit();
            BACKGROUND_USED
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |u| {
                    u.checked_add(bytes).filter(|&n| n <= limit)
                })
                .ok()?;
        }
        if self
            .used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |u| {
                u.checked_add(bytes).filter(|&n| n <= self.limit)
            })
            .is_err()
        {
            if self.background {
                BACKGROUND_USED.fetch_sub(bytes, Ordering::Relaxed);
            }
            return None;
        }
        self.peak
            .fetch_max(self.used.load(Ordering::Relaxed), Ordering::Relaxed);
        Some(Charge {
            budget: self.clone(),
            bytes,
        })
    }

    /// Поместились бы `bytes` (без записи): так слушающий сокет решает,
    /// сообщать ли готовность к `accept`.
    pub fn fits(&self, bytes: u64) -> bool {
        crate::memory::heap_allows(bytes)
            && (!self.background
                || BACKGROUND_USED
                    .load(Ordering::Relaxed)
                    .saturating_add(bytes)
                    <= background_limit())
            && self
                .used
                .load(Ordering::Relaxed)
                .checked_add(bytes)
                .is_some_and(|n| n <= self.limit)
    }

    /// Предел, байт.
    pub fn limit(&self) -> u64 {
        self.limit
    }

    /// Занято сейчас и наибольшее занятое, байт.
    pub fn usage(&self) -> (u64, u64) {
        (
            self.used.load(Ordering::Relaxed),
            self.peak.load(Ordering::Relaxed),
        )
    }
}

/// Байты кучи, записанные на процесс; возвращаются при освобождении.
pub struct Charge {
    budget: Arc<HeapBudget>,
    bytes: u64,
}

impl Charge {
    pub fn budget(&self) -> &Arc<HeapBudget> {
        &self.budget
    }
}

/// Ждущие освобождения кучи: слушающие сокеты, которые не сообщают о
/// готовности, пока соединение не на что принять. Будятся при каждом
/// возврате записи (любого процесса: общий запас ядра тоже освобождается).
pub static RELEASED: Waiters = Waiters::new();

impl Drop for Charge {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.bytes, Ordering::Relaxed);
        if self.budget.background {
            BACKGROUND_USED.fetch_sub(self.bytes, Ordering::Relaxed);
        }
        RELEASED.wake_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, MutexGuard};

    fn setup() -> MutexGuard<'static, ()> {
        let guard = crate::testing::setup();
        crate::memory::reset();
        BACKGROUND_USED.store(0, Ordering::Relaxed);
        RELEASED.reset();
        guard
    }

    #[test]
    fn charge_accumulates_peak_and_drop_returns_bytes() {
        let _guard = setup();
        let b = HeapBudget::new(1000, false);
        assert_eq!(b.limit(), 1000);
        assert_eq!(b.usage(), (0, 0));
        assert!(b.fits(1000));
        assert!(!b.fits(1001));
        let c1 = b.charge(300).unwrap();
        let c2 = b.charge(300).unwrap();
        assert_eq!(b.usage(), (600, 600));
        assert!(b.fits(400));
        assert!(!b.fits(401));
        assert!(b.charge(401).is_none());
        assert_eq!(b.usage(), (600, 600));
        let c3 = b.charge(400).unwrap();
        assert_eq!(b.usage(), (1000, 1000));
        assert!(b.charge(1).is_none());
        drop(c1);
        assert_eq!(b.usage(), (700, 1000));
        assert_eq!(RELEASED.wakes(), 1);
        let c4 = b.charge(300).unwrap();
        assert_eq!(b.usage(), (1000, 1000));
        drop(c2);
        drop(c3);
        drop(c4);
        assert_eq!(b.usage(), (0, 1000));
        assert_eq!(RELEASED.wakes(), 4);
    }

    #[test]
    fn limit_clamped_to_eight_times_process_limit() {
        let _guard = setup();
        assert_eq!(
            HeapBudget::new(u64::MAX, false).limit(),
            PROC_HEAP_LIMIT * 8
        );
        assert_eq!(
            HeapBudget::new(PROC_HEAP_LIMIT * 8 + 1, false).limit(),
            PROC_HEAP_LIMIT * 8
        );
        assert_eq!(HeapBudget::new(123, true).limit(), 123);
    }

    #[test]
    fn heap_allows_gates_charge_and_fits() {
        let _guard = setup();
        crate::memory::set_heap(1024, 0, false);
        let b = HeapBudget::new(1024, false);
        assert!(!b.fits(1));
        assert!(b.charge(1).is_none());
        assert_eq!(b.usage(), (0, 0));
        crate::memory::set_heap(1024, 0, true);
        assert!(b.fits(1024));
        assert!(!b.fits(1025));
        assert!(b.charge(1025).is_none());
        let c = b.charge(1024).unwrap();
        assert!(!b.fits(1));
        assert!(b.charge(1).is_none());
        drop(c);
        assert!(b.fits(1024));
    }

    #[test]
    fn background_limit_is_half_of_program_heap() {
        let _guard = setup();
        crate::memory::set_heap(10_000, 2_000, true);
        assert_eq!(background_limit(), 4_000);
        crate::memory::set_heap(100, 500, true);
        assert_eq!(background_limit(), 0);
    }

    #[test]
    fn background_charges_share_limit_and_rollback() {
        let _guard = setup();
        crate::memory::set_heap(4096, 0, true);
        let b1 = HeapBudget::new(u64::MAX, true);
        let b2 = HeapBudget::new(u64::MAX, true);
        let c1 = b1.charge(1500).unwrap();
        assert_eq!(BACKGROUND_USED.load(Ordering::Relaxed), 1500);
        assert!(b2.charge(600).is_none());
        assert_eq!(BACKGROUND_USED.load(Ordering::Relaxed), 1500);
        assert!(b2.fits(548));
        assert!(!b2.fits(549));
        let c2 = b2.charge(500).unwrap();
        assert_eq!(BACKGROUND_USED.load(Ordering::Relaxed), 2000);
        assert!(b2.charge(49).is_none());
        assert_eq!(BACKGROUND_USED.load(Ordering::Relaxed), 2000);
        drop(c1);
        assert_eq!(BACKGROUND_USED.load(Ordering::Relaxed), 500);
        // Свой предел меньше общего: отказ возвращает занятое в общем счёте.
        let b3 = HeapBudget::new(100, true);
        let c3 = b3.charge(60).unwrap();
        assert_eq!(BACKGROUND_USED.load(Ordering::Relaxed), 560);
        assert!(b3.charge(50).is_none());
        assert_eq!(b3.usage(), (60, 60));
        assert_eq!(BACKGROUND_USED.load(Ordering::Relaxed), 560);
        drop(c3);
        drop(c2);
        assert_eq!(BACKGROUND_USED.load(Ordering::Relaxed), 0);
        // Обычный процесс в общий счёт фоновых не пишет.
        let b4 = HeapBudget::new(100, false);
        let c4 = b4.charge(10).unwrap();
        assert_eq!(BACKGROUND_USED.load(Ordering::Relaxed), 0);
        drop(c4);
    }

    #[test]
    fn zero_charge_and_budget_accessor() {
        let _guard = setup();
        let b: Arc<HeapBudget> = HeapBudget::new(100, false);
        let c = b.charge(0).unwrap();
        assert_eq!(b.usage(), (0, 0));
        assert!(Arc::ptr_eq(c.budget(), &b));
        drop(c);
        let c = b.charge(10).unwrap();
        assert!(Arc::ptr_eq(c.budget(), &b));
        assert_eq!(b.usage(), (10, 10));
        drop(c);
        assert_eq!(b.usage(), (0, 10));
        assert_eq!(RELEASED.wakes(), 2);
    }
}
