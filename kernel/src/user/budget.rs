//! Учёт кучи ядра на процесс.
//!
//! Долгоживущие объекты, которые ядро держит по запросу программы (буферы
//! сокетов и пулов `listen`, потоки, подписки epoll), записываются на её
//! процесс. [`Charge`] — запись: пока она жива, байты числятся за процессом;
//! освобождается вместе с объектом. Закрытый TCP-сокет передаёт запись
//! задаче закрытия, поэтому байты возвращаются, когда smoltcp отдал буферы,
//! а не когда программа закрыла дескриптор.
//!
//! Две границы: свой предел процесса (`kernel_heap_kib`) и общий запас
//! ядра (`memory::heap_allows`). Первая не даёт одной программе забрать
//! всё у других, вторая — у ядра.

use super::poll::Waiters;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};
use smoltcp::socket::tcp::RxAllowance;

/// Больше предел процесса не бывает: столько берёт ключ `kernel_heap_kib`.
const PROC_HEAP_MOST: u64 = (wsos_manifest::MAX_KERNEL_HEAP_KIB as u64) << 10;

/// Соединения не занимают последнее: отказ в соединении программа
/// переживает, а без потока или подписки epoll среда выполнения завершается
/// (`abort()` у Bun, когда пул соединений забрал весь предел). Столько — на
/// восемь потоков, но не больше восьмой части предела.
const CONN_SPARE: u64 = 256 * 1024;

pub fn spare(limit: u64) -> u64 {
    (limit / 8).min(CONN_SPARE)
}

pub struct HeapBudget {
    used: AtomicU64,
    peak: AtomicU64,
    limit: AtomicU64,
    /// Процесс не обслуживает входную точку (задание, программа без порта):
    /// учитывается и в общей доле таких [`background_limit`].
    background: bool,
    /// Служебный процесс SSH: ему — и часть запаса ядра
    /// ([`crate::memory::heap_allows_service`]).
    service: bool,
    /// Отказов `connect` из-за кучи ([`HeapBudget::connect_refused`]).
    refused: AtomicU64,
    /// Сколько просила последняя запись, которая не поместилась; 0 — нет.
    lacked: AtomicU64,
    /// Большие буферы приёма исходящих соединений (`config::OUT_RX_GROW`): ещё
    /// столько же, сколько предел, и сверх него — выросшее соединение не отнимает места у
    /// следующих, пул открывается целиком и после большой выборки. Не больше
    /// половины запаса всех программ (`net/txbuf.rs`): одна его не займёт.
    grown: Arc<RxAllowance>,
    /// Каналы туннелей ([`Charge::mark_tunnel`]) и добавки к ним
    /// ([`HeapBudget::charge_tunnel`]), байт.
    tunnels: AtomicU64,
    /// То же для буферов отправки, выросших из начального (`net/txbuf.rs`):
    /// соединение записано с начальным, большее берут только отвечающие.
    grown_tx: Arc<RxAllowance>,
    /// И для больших буферов отправки исходящих соединений
    /// (`config::OUT_TX_GROW`).
    grown_out: Arc<RxAllowance>,
}

/// Куча, записанная на процессы без порта, байт.
static BACKGROUND_USED: AtomicU64 = AtomicU64::new(0);

/// Доля кучи процессов без порта (FAILURES П9): половина кучи для программ
/// (без запаса ядра) остаётся экземплярам с портом — им нужна куча на
/// `accept`, иначе 502/503.
pub fn background_limit() -> u64 {
    crate::memory::heap_base().saturating_sub(crate::memory::heap_headroom()) / 2
}

impl HeapBudget {
    /// Учёт с пределом `limit` байт (из манифеста; не выше [`PROC_HEAP_MOST`]).
    pub fn new(limit: u64, background: bool) -> Arc<Self> {
        let limit = limit.min(PROC_HEAP_MOST);
        let most = limit.min(crate::memory::heap_limit() / 16) as usize;
        Arc::new(Self {
            used: AtomicU64::new(0),
            peak: AtomicU64::new(0),
            limit: AtomicU64::new(limit),
            background,
            service: false,
            refused: AtomicU64::new(0),
            lacked: AtomicU64::new(0),
            grown: Arc::new(RxAllowance::new(most)),
            grown_tx: Arc::new(RxAllowance::new(most)),
            grown_out: Arc::new(RxAllowance::new(most)),
            tunnels: AtomicU64::new(0),
        })
    }

    /// Куча процесса SSH: ни доля фоновых программ, ни занятая ими куча вход
    /// на машину не закрывают.
    pub fn for_service(limit: u64) -> Arc<Self> {
        let mut b = Self::new(limit, false);
        if let Some(b) = Arc::get_mut(&mut b) {
            b.service = true;
        }
        b
    }

    /// Предел больших буферов приёма на все соединения процесса.
    pub fn grown(&self) -> Arc<RxAllowance> {
        self.grown.clone()
    }

    /// Предел выросших буферов отправки на все соединения процесса.
    pub fn grown_tx(&self) -> Arc<RxAllowance> {
        self.grown_tx.clone()
    }

    /// Предел больших буферов отправки исходящих соединений процесса.
    pub fn grown_out(&self) -> Arc<RxAllowance> {
        self.grown_out.clone()
    }

    /// `connect` не получил буферов: программа видит `ENOBUFS`, неотличимый
    /// от отказа сети, поэтому причина — в лог (первые четыре раза и на
    /// степенях двойки, как у пределов соединений). `bytes` — сколько просили.
    pub fn connect_refused(&self, name: &str, bytes: u64) {
        let n = self.refused.fetch_add(1, Ordering::Relaxed);
        if n >= 4 && !n.is_power_of_two() {
            return;
        }
        let why = self.shortage(bytes);
        log!("user", "{name}: connect refused: {why} is used up");
    }

    /// Какой из пределов не пускает ещё `bytes`.
    fn shortage(&self, bytes: u64) -> &'static str {
        let within = |used: &AtomicU64, limit: u64| {
            used.load(Ordering::Relaxed).saturating_add(bytes) <= limit - spare(limit)
        };
        if !within(&self.used, self.limit()) {
            "kernel_heap_kib"
        } else if self.background && !within(&BACKGROUND_USED, background_limit()) {
            "the kernel heap share of programs without a port"
        } else {
            "the kernel heap of this machine"
        }
    }

    /// Записывает `bytes` на процесс, если не превышен ни его предел, ни
    /// запас кучи ядра. `None` — отказ (вызов отвечает ENOBUFS/ENOMEM/EAGAIN).
    pub fn charge(self: &Arc<Self>, bytes: u64) -> Option<Charge> {
        self.told(bytes, self.charge_within(bytes, |limit| limit))
    }

    /// Отказ, который увидит программа: причину назовёт [`Self::take_refused`].
    fn told(&self, bytes: u64, charge: Option<Charge>) -> Option<Charge> {
        if charge.is_none() {
            self.lacked.store(bytes, Ordering::Relaxed);
        }
        charge
    }

    /// Канал внутри программы (`pipe`, `socketpair`): место — как у соединения.
    pub fn charge_pair(self: &Arc<Self>, bytes: u64) -> Option<Charge> {
        self.told(bytes, self.charge_conn(bytes))
    }

    /// Буфер для записи на диск, до `len` байт. Его держат, пока ждут очереди
    /// к диску, а ждать могут все потоки программы сразу, поэтому он записан
    /// на неё. Когда предел близок, буфер короче, но не меньше страницы:
    /// запись идёт частями, а не отказывает.
    pub fn disk_buffer(self: &Arc<Self>, len: usize) -> Option<(alloc::vec::Vec<u8>, Charge)> {
        const LEAST: usize = 4096;
        let mut n = len;
        while n > LEAST {
            if let Some(charge) = self.charge_conn(n as u64)
                && let Some(data) = crate::memory::try_zeroed(n)
            {
                return Some((data, charge));
            }
            n = (n / 2).next_multiple_of(LEAST);
        }
        let charge = self.charge(n as u64)?;
        Some((crate::memory::try_zeroed(n)?, charge))
    }

    /// Чего не хватило последней отклонённой записи; второй раз — `None`.
    pub fn take_refused(&self) -> Option<&'static str> {
        match self.lacked.swap(0, Ordering::Relaxed) {
            0 => None,
            bytes => Some(self.shortage(bytes)),
        }
    }

    /// То же для буферов соединения: запас [`CONN_SPARE`] остаётся потокам.
    pub fn charge_conn(self: &Arc<Self>, bytes: u64) -> Option<Charge> {
        self.charge_within(bytes, |limit| limit - spare(limit))
    }

    /// Растущая очередь порта: ещё один [`spare`] остаётся соединениям, которые
    /// из неё примут. Иначе очередь заняла бы весь предел, и `accept` не
    /// хватило бы кучи, чтобы её освободить.
    pub fn charge_queue(self: &Arc<Self>, bytes: u64) -> Option<Charge> {
        self.charge_within(bytes, |limit| limit - 2 * spare(limit))
    }

    /// Канал туннеля, по которому идёт много данных, растёт на `bytes`. Вместе
    /// с самими туннелями — не больше трёх четвертей предела: четверть остаётся
    /// обычным запросам.
    fn charge_tunnel(self: &Arc<Self>, bytes: u64) -> Option<Charge> {
        self.tunnels
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                n.checked_add(bytes).filter(|&n| n <= self.limit() / 4 * 3)
            })
            .ok()?;
        let Some(mut charge) = self.charge_conn(bytes) else {
            self.tunnels.fetch_sub(bytes, Ordering::Relaxed);
            return None;
        };
        charge.tunnel = true;
        Some(charge)
    }

    /// Останется ли с ещё одним туннелем на `bytes` четверть предела обычным
    /// запросам: выросшие туннели занимают место новых.
    pub fn fits_tunnel(&self, bytes: u64) -> bool {
        self.tunnels.load(Ordering::Relaxed).saturating_add(bytes) <= self.limit() / 4 * 3
    }

    /// Канал с программой (`net::pipe`) растёт на `bytes`: туннель — в доле
    /// туннелей, запрос — пока занято не больше трёх четвертей предела.
    /// Остальное — новым соединениям: узкий канал медленнее, а без места
    /// клиент ждёт в очереди.
    pub fn charge_growth(self: &Arc<Self>, bytes: u64, tunnel: bool) -> Option<Charge> {
        if tunnel {
            return self.charge_tunnel(bytes);
        }
        self.charge_within(bytes, |limit| limit / 4 * 3)
    }

    /// Пора ли каналу, из которого всё прочитали, вернуть добавку.
    pub fn crowded(&self, tunnel: bool) -> bool {
        if tunnel {
            return self.tunnels_crowded();
        }
        self.used.load(Ordering::Relaxed) > self.limit() / 8 * 5
    }

    /// Туннели держат больше половины предела: выросшему каналу, из которого
    /// всё прочитали, пора вернуть добавку. Молчащие туннели иначе держали бы
    /// её, пока живут, а новым (им — половина предела, `tunnels::room`)
    /// пришлось бы занимать четверть обычных запросов.
    fn tunnels_crowded(&self) -> bool {
        self.tunnels.load(Ordering::Relaxed) > self.limit() / 2
    }

    fn charge_within(self: &Arc<Self>, bytes: u64, most: fn(u64) -> u64) -> Option<Charge> {
        // Свой предел — первым: вопрос к куче машины может её вырастить, а
        // запрос всё равно отклонят.
        let room = if self.service {
            crate::memory::heap_allows_service
        } else {
            crate::memory::heap_allows
        };
        if !self.fits(bytes, most) || !room(bytes) {
            return None;
        }
        if self.background {
            let limit = most(background_limit());
            BACKGROUND_USED
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |u| {
                    u.checked_add(bytes).filter(|&n| n <= limit)
                })
                .ok()?;
        }
        if self
            .used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |u| {
                u.checked_add(bytes).filter(|&n| n <= most(self.limit()))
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
            tunnel: false,
        })
    }

    /// Поместились бы соединения на `bytes` (без записи): так слушающий сокет
    /// решает, сообщать ли готовность к `accept`.
    pub fn fits_conn(&self, bytes: u64) -> bool {
        self.fits(bytes, |limit| limit - spare(limit)) && crate::memory::heap_allows(bytes)
    }

    /// Помещается ли `bytes` в пределы процесса и фоновых программ.
    fn fits(&self, bytes: u64, most: fn(u64) -> u64) -> bool {
        let within = |used: &AtomicU64, limit: u64| {
            used.load(Ordering::Relaxed)
                .checked_add(bytes)
                .is_some_and(|n| n <= most(limit))
        };
        within(&self.used, self.limit())
            && (!self.background || within(&BACKGROUND_USED, background_limit()))
    }

    /// Сколько соединений по `bytes` ещё поместится в пределы процесса.
    pub fn conns_left(&self, bytes: u64) -> usize {
        let left = |used: &AtomicU64, limit: u64| {
            (limit - spare(limit)).saturating_sub(used.load(Ordering::Relaxed)) / bytes
        };
        let own = left(&self.used, self.limit());
        let all = if self.background {
            own.min(left(&BACKGROUND_USED, background_limit()))
        } else {
            own
        };
        all as usize
    }

    /// Предел, байт.
    pub fn limit(&self) -> u64 {
        self.limit.load(Ordering::Relaxed)
    }

    /// Предел работающего процесса вырос (процесс HTTP, `user::widen_http`).
    pub fn raise_limit(&self, limit: u64) {
        self.limit.fetch_max(limit.min(PROC_HEAP_MOST), Ordering::Relaxed);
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
    /// Канал туннеля или добавка к нему (`HeapBudget::tunnels`).
    tunnel: bool,
}

impl Charge {
    pub fn budget(&self) -> &Arc<HeapBudget> {
        &self.budget
    }

    /// Запись становится каналом туннеля. Предела нет: число туннелей
    /// ограничивает входная точка.
    pub fn mark_tunnel(&mut self) {
        if !core::mem::replace(&mut self.tunnel, true) {
            self.budget.tunnels.fetch_add(self.bytes, Ordering::Relaxed);
        }
    }

    /// Забирает байты записи того же процесса и вида; сбросить пустую — вне
    /// чужих блокировок.
    pub fn absorb(&mut self, other: &mut Charge) {
        debug_assert!(Arc::ptr_eq(&self.budget, &other.budget) && self.tunnel == other.tunnel);
        self.bytes += core::mem::take(&mut other.bytes);
    }

    /// Оставляет в записи `keep` байт; остальное — в ответе, вернуть его
    /// (сбросить) можно вне чужих блокировок: сброс будит ждущих.
    pub fn split_above(&mut self, keep: u64) -> Option<Charge> {
        let rest = self.bytes.checked_sub(keep).filter(|&n| n > 0)?;
        self.bytes = keep;
        Some(Charge {
            budget: self.budget.clone(),
            bytes: rest,
            tunnel: self.tunnel,
        })
    }
}

/// Ждущие освобождения кучи: слушающие сокеты, которые не сообщают о
/// готовности, пока соединение не на что принять. Будятся при каждом
/// возврате записи (любого процесса: общий запас ядра тоже освобождается).
pub static RELEASED: Waiters = Waiters::new();

impl Drop for Charge {
    fn drop(&mut self) {
        // Всё отдано другой записи ([`Charge::absorb`]): будить некого.
        if self.bytes == 0 {
            return;
        }
        self.budget.used.fetch_sub(self.bytes, Ordering::Relaxed);
        if self.tunnel {
            self.budget.tunnels.fetch_sub(self.bytes, Ordering::Relaxed);
        }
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
        assert!(b.fits_conn(875));
        assert!(!b.fits_conn(876));
        assert_eq!((b.conns_left(100), b.conns_left(876)), (8, 0));
        let c1 = b.charge(300).unwrap();
        let c2 = b.charge(300).unwrap();
        assert_eq!(b.usage(), (600, 600));
        // Соединениям — без запаса в восьмую часть предела.
        assert!(b.fits_conn(275));
        assert!(!b.fits_conn(276));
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
    fn tunnels_give_heap_back_and_leave_a_quarter() {
        let _guard = setup();
        let b = HeapBudget::new(8000, false);
        let mut c = b.charge_conn(96).unwrap();
        assert!(c.split_above(96).is_none());
        let rest = c.split_above(24).unwrap();
        // До сброса остатка куча ещё занята.
        assert_eq!(b.usage().0, 96);
        drop(rest);
        assert_eq!((b.usage().0, RELEASED.wakes()), (24, 1));
        // Сам туннель тоже в счёте, и один раз.
        c.mark_tunnel();
        c.mark_tunnel();
        let mut more = b.charge_tunnel(976).unwrap();
        more.absorb(&mut b.charge_tunnel(1000).unwrap());
        assert_eq!(b.usage().0, 2000);
        assert!(!b.tunnels_crowded());
        let last = b.charge_tunnel(4000).unwrap();
        assert!(b.tunnels_crowded());
        assert!(b.charge_tunnel(1).is_none());
        assert!(b.fits_tunnel(0) && !b.fits_tunnel(1));
        assert_eq!(b.usage().0, 6000);
        drop((more, last, c));
        assert_eq!(b.usage().0, 0);
        assert!(!b.tunnels_crowded());
        assert!(b.charge_tunnel(6000).is_some());
        // Не поместилась в предел процесса — доля добавок не тратится.
        let all = b.charge_conn(6500).unwrap();
        assert!(b.charge_tunnel(2000).is_none());
        drop(all);
        assert!(b.charge_tunnel(2000).is_some());
    }

    #[test]
    fn limit_clamped_to_the_most() {
        let _guard = setup();
        assert_eq!(
            HeapBudget::new(u64::MAX, false).limit(),
            PROC_HEAP_MOST
        );
        assert_eq!(
            HeapBudget::new(PROC_HEAP_MOST + 1, false).limit(),
            PROC_HEAP_MOST
        );
        assert_eq!(HeapBudget::new(123, true).limit(), 123);
    }

    #[test]
    fn growing_requests_leave_a_quarter_to_new_ones() {
        let _guard = setup();
        let b = HeapBudget::new(8000, false);
        let mut held: Vec<_> = (0..5).map(|_| b.charge_growth(1000, false).unwrap()).collect();
        assert!(!b.crowded(false));
        held.push(b.charge_growth(1000, false).unwrap());
        assert!(b.crowded(false) && !b.crowded(true));
        assert!(b.charge_growth(1, false).is_none());
        assert!(b.charge_conn(1000).is_some());
        // Туннели — в своей доле: занятое запросами ей не помеха.
        assert!(b.charge_growth(1000, true).is_some());
    }

    #[test]
    fn heap_allows_gates_charge_and_fits() {
        let _guard = setup();
        crate::memory::set_heap(1024, 0, false);
        let b = HeapBudget::new(1024, false);
        assert!(!b.fits_conn(1));
        assert!(b.charge(1).is_none());
        assert_eq!(b.usage(), (0, 0));
        crate::memory::set_heap(1024, 0, true);
        assert!(b.fits_conn(896));
        assert!(!b.fits_conn(897));
        assert!(b.charge(1025).is_none());
        let c = b.charge(1024).unwrap();
        assert!(!b.fits_conn(1));
        assert!(b.charge(1).is_none());
        drop(c);
        assert!(b.fits_conn(896));
    }

    /// Пул соединений забрал всё, что мог, — поток всё равно создаётся.
    #[test]
    fn connections_leave_room_for_threads() {
        let _guard = setup();
        crate::memory::set_heap(1 << 30, 0, true);
        let (conn, thread) = (crate::user::socket::CONN_HEAP, 32 * 1024);
        for kib in [2048, 8192] {
            let b = HeapBudget::new(kib * 1024, true);
            let mut held = Vec::new();
            while let Some(c) = b.charge_conn(conn) {
                held.push(c);
            }
            assert!(!b.fits_conn(conn));
            assert_eq!(b.shortage(conn), "kernel_heap_kib");
            for _ in 0..8 {
                held.push(b.charge(thread).expect("no room for a thread"));
            }
        }
        // Соединения одной фоновой не отнимают последнего и у соседних.
        crate::memory::set_heap(1 << 22, 0, true);
        let b = HeapBudget::new(u64::MAX, true);
        let mut held = Vec::new();
        while let Some(c) = b.charge_conn(conn) {
            held.push(c);
        }
        assert!(HeapBudget::new(1 << 20, true).charge(thread).is_some());
    }

    #[test]
    fn a_refused_connect_names_the_limit() {
        let _guard = setup();
        crate::memory::set_heap(4096, 0, true);
        let own = HeapBudget::new(1000, true);
        assert_eq!(own.shortage(1001), "kernel_heap_kib");
        let one = HeapBudget::new(u64::MAX, true);
        let other = HeapBudget::new(u64::MAX, true);
        let _held = one.charge(2000).unwrap();
        assert_eq!(
            other.shortage(100),
            "the kernel heap share of programs without a port"
        );
        let served = HeapBudget::new(u64::MAX, false);
        assert_eq!(served.shortage(100), "the kernel heap of this machine");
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
        assert!(b2.fits_conn(292));
        assert!(!b2.fits_conn(293));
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

    /// Вход на машину остаётся, когда программы заняли всё, что им можно.
    #[test]
    fn ssh_does_not_depend_on_the_programs() {
        let _guard = setup();
        crate::memory::set_heap(10_000, 2_000, true);
        let hog = HeapBudget::new(u64::MAX, true);
        let _all = hog.charge(background_limit()).unwrap();
        assert!(hog.charge(1).is_none());
        let ssh = HeapBudget::for_service(u64::MAX);
        // Больше, чем дали бы программе: в ход идёт часть запаса ядра.
        assert!(HeapBudget::new(u64::MAX, false).charge(8_500).is_none());
        let login = ssh.charge(8_500).unwrap();
        assert_eq!(BACKGROUND_USED.load(Ordering::Relaxed), background_limit());
        drop(login);
        // Но не весь запас и не сверх своего предела.
        assert!(ssh.charge(9_001).is_none());
        assert!(HeapBudget::for_service(100).charge(101).is_none());
    }

    #[test]
    fn background_programs_see_room_in_the_common_share() {
        let _guard = setup();
        crate::memory::set_heap(16_000, 0, true);
        let (one, other) = (HeapBudget::new(u64::MAX, true), HeapBudget::new(4_000, true));
        assert_eq!(other.conns_left(100), 35);
        let _held = one.charge(6_000).unwrap();
        assert_eq!(other.conns_left(100), 10);
        assert_eq!(HeapBudget::new(4_000, false).conns_left(100), 35);
    }

    #[test]
    fn a_refusal_is_told_once() {
        let _guard = setup();
        let b = HeapBudget::new(1000, false);
        assert_eq!(b.take_refused(), None);
        let held = b.charge(900).unwrap();
        assert!(b.charge(200).is_none());
        assert_eq!(b.take_refused(), Some("kernel_heap_kib"));
        assert_eq!(b.take_refused(), None);
        // Место есть, но оно — потокам: программе отказали тоже.
        assert!(b.charge_conn(50).is_none());
        assert_eq!(b.take_refused(), None);
        assert!(b.charge_pair(50).is_none());
        assert_eq!(b.take_refused(), Some("kernel_heap_kib"));
        drop(held);
    }

    #[test]
    fn a_limit_only_grows_and_not_above_the_most() {
        let _guard = setup();
        let b = HeapBudget::new(1000, false);
        b.raise_limit(500);
        assert_eq!(b.limit(), 1000);
        b.raise_limit(2000);
        assert!(b.charge(2000).is_some());
        b.raise_limit(u64::MAX);
        assert_eq!(b.limit(), PROC_HEAP_MOST);
    }

    /// Отказ своего предела посреди записи (другой поток успел раньше)
    /// возвращает и долю фоновых: иначе она таяла бы до перезагрузки.
    #[test]
    fn racing_charges_do_not_leak_the_common_share() {
        let _guard = setup();
        let b = HeapBudget::new(100, true);
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    for _ in 0..20_000 {
                        let held = b.charge(60);
                        assert!(b.usage().0 <= 100);
                        drop(held);
                    }
                });
            }
        });
        assert_eq!((b.usage().0, BACKGROUND_USED.load(Ordering::Relaxed)), (0, 0));
    }

    #[test]
    fn a_growing_queue_leaves_room_to_accept() {
        let _guard = setup();
        const CONN: u64 = 32 * 1024;
        // Наименьший предел, малый и обычный.
        for limit in [256 * 1024, 1024 * 1024, 8 * 1024 * 1024] {
            let b = HeapBudget::new(limit, false);
            let queue: Vec<_> = core::iter::from_fn(|| b.charge_queue(CONN)).collect();
            assert!(!queue.is_empty());
            assert!(b.charge_conn(CONN).is_some(), "no room to accept with {limit}");
        }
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
        assert_eq!(RELEASED.wakes(), 1, "an empty charge frees nothing");
    }
}
