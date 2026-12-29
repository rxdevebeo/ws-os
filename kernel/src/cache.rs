//! Кэш блоков диска сайта в памяти.
//!
//! Стоит между файловой системой и диском AHCI (`site`). Единица кэша —
//! страница 4 КиБ (8 блоков). При промахе с диска читается целое окно
//! `config::CACHE_READ_AHEAD_KIB` (выровненное): файлы почти всегда читаются
//! последовательно, и следующая порция уже будет в памяти — это и есть
//! упреждающее чтение. Одна команда диска на окно вместо команды на порцию.
//!
//! Одновременные промахи по одному окну объединяются: окно читает первая задача,
//! остальные ждут её (`waiters`) и затем берут страницы из кэша. Без этого три
//! клиента, скачивающие один файл, читали бы одни и те же блоки по очереди.
//!
//! Вытеснение — CLOCK (второй шанс): страница, к которой обращались после
//! прошлого прохода стрелки, переживает ещё один проход. Содержимое диска во
//! время работы не меняется, поэтому инвалидации нет.
//!
//! Память кэша — отдельные физические кадры, а не куча: объём задаётся
//! `config::CACHE_SIZE_MIB` и виден сразу при старте. Когда память машины
//! кончается, кэш отдаёт их все ([`release`]) и занимает снова, когда её опять
//! хватает ([`restore`]).

use crate::sync::IrqMutex;
use crate::{config, memory, metrics};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use wsos_fat::{BLOCK_SIZE, BlockDevice};

pub const PAGE_SIZE: usize = 4096;
const BLOCKS_PER_PAGE: u64 = (PAGE_SIZE / BLOCK_SIZE) as u64;
const WINDOW_PAGES: u64 = (config::CACHE_READ_AHEAD_KIB * 1024 / PAGE_SIZE) as u64;
const EMPTY: u64 = u64::MAX;

struct Slot {
    page: u64,
    referenced: bool,
}

/// Индекс «страница → слот»: хеш-таблица с открытой адресацией фиксированного
/// размера (вдвое больше слотов), выделяется при старте, куча потом не растёт.
/// Элемент — номер слота + 1, 0 — пусто. Ключ берётся из `slots[i].page`.
struct Index {
    table: Vec<u32>,
    mask: usize,
    shift: u32,
}

impl Index {
    fn new(slots: usize) -> Self {
        let size = (slots * 2).max(2).next_power_of_two();
        Self {
            table: vec![0; size],
            mask: size - 1,
            shift: 64 - size.trailing_zeros(),
        }
    }

    fn home(&self, page: u64) -> usize {
        (page.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> self.shift) as usize & self.mask
    }

    /// Позиция страницы в таблице.
    fn find(&self, slots: &[Slot], page: u64) -> Option<usize> {
        let mut i = self.home(page);
        loop {
            match self.table[i] {
                0 => return None,
                e if slots[e as usize - 1].page == page => return Some(i),
                _ => i = (i + 1) & self.mask,
            }
        }
    }

    fn get(&self, slots: &[Slot], page: u64) -> Option<usize> {
        self.find(slots, page).map(|i| self.table[i] as usize - 1)
    }

    /// Добавляет слот, у которого уже записан `page`.
    fn insert(&mut self, page: u64, slot: usize) {
        let mut i = self.home(page);
        while self.table[i] != 0 {
            i = (i + 1) & self.mask;
        }
        self.table[i] = slot as u32 + 1;
    }

    /// Удаляет страницу; `slots[..].page` ещё содержит её номер.
    /// Удаление со сдвигом назад: цепочки проб остаются непрерывными.
    fn remove(&mut self, slots: &[Slot], page: u64) {
        let Some(mut hole) = self.find(slots, page) else {
            return;
        };
        let mut j = hole;
        loop {
            j = (j + 1) & self.mask;
            let e = self.table[j];
            if e == 0 {
                break;
            }
            let home = self.home(slots[e as usize - 1].page);
            // Элемент можно перенести в дыру, если его домашняя позиция не
            // лежит циклически в (hole, j].
            let between = if hole <= j {
                hole < home && home <= j
            } else {
                hole < home || home <= j
            };
            if !between {
                self.table[hole] = e;
                hole = j;
            }
        }
        self.table[hole] = 0;
    }
}

struct State {
    /// Физический адрес памяти кэша: слот `i` — `PAGE_SIZE` байт по смещению
    /// `i * PAGE_SIZE`.
    base: u64,
    /// Пусто — кэша нет.
    slots: Vec<Slot>,
    /// Сколько слотов отдано и когда, мкс с загрузки.
    given: Option<(u64, u64)>,
    map: Index,
    /// Занятые слоты.
    used: usize,
    hand: usize,
    /// Окна, которые сейчас читаются с диска, и задачи, ждущие их. Их не больше
    /// числа обработчиков, ёмкость выделяется при старте.
    inflight: Vec<(u64, Vec<Waker>)>,
}

impl State {
    fn empty() -> Self {
        Self {
            base: 0,
            slots: Vec::new(),
            given: None,
            map: Index::new(0),
            used: 0,
            hand: 0,
            inflight: Vec::with_capacity(config::MAX_CONNECTIONS * 2),
        }
    }

    /// Пустой кэш на `pages` страниц с адреса `base`; ответ — сколько слотов
    /// было. Чтения с диска, которые идут сейчас, остаются.
    fn fill(&mut self, base: u64, pages: usize) -> u64 {
        self.base = base;
        self.map = Index::new(pages);
        self.used = 0;
        self.hand = 0;
        if pages > 0 {
            self.given = None;
        }
        let slots = (0..pages)
            .map(|_| Slot {
                page: EMPTY,
                referenced: false,
            })
            .collect();
        core::mem::replace(&mut self.slots, slots).len() as u64
    }

    fn slot_ptr(&self, slot: usize) -> *mut u8 {
        assert!(slot < self.slots.len());
        (memory::phys_to_virt(self.base) as *mut u8).wrapping_add(slot * PAGE_SIZE)
    }
}

pub struct Cached<D> {
    inner: D,
    state: Arc<IrqMutex<State>>,
}

/// Кэш диска сайта: он один.
static SITE: IrqMutex<Option<Arc<IrqMutex<State>>>> = IrqMutex::new("site cache", None);

/// Отдаёт память кэша; дальше чтения идут прямо на диск.
pub fn release() {
    let Some(cache) = SITE.lock().clone() else {
        return;
    };
    let (base, pages) = {
        let mut state = cache.lock();
        if state.slots.is_empty() {
            return;
        }
        let pages = state.slots.len() as u64;
        state.given = Some((pages, crate::time::uptime_us()));
        (state.base, state.fill(0, 0))
    };
    // Слотов больше нет, и под локом к этой памяти уже никто не обратится.
    memory::free_frames(base, pages);
    metrics::CACHE_PAGES.set(0);
    metrics::CACHE_CAPACITY.set(0);
}

/// Столько кэш не возвращается, мкс: программа, которой не хватило памяти,
/// успевает её занять.
const RESTORE_US: u64 = 60_000_000;

/// Занимает отданную память снова, если `may` разрешает столько байт.
pub fn restore(may: impl Fn(u64) -> bool) {
    let Some(cache) = SITE.lock().clone() else {
        return;
    };
    let Some((pages, at)) = cache.lock().given else {
        return;
    };
    if crate::time::uptime_us().saturating_sub(at) < RESTORE_US || !may(pages * PAGE_SIZE as u64) {
        return;
    }
    // Слот и его места в таблице — в куче.
    if !memory::heap_allows(pages * 32) {
        return;
    }
    let Some(base) = memory::alloc_frames(pages) else {
        return;
    };
    cache.lock().fill(base, pages as usize);
    metrics::CACHE_CAPACITY.set(pages);
    log!("cache", "memory is free again: {} MiB", pages * PAGE_SIZE as u64 / (1024 * 1024));
}

/// Что делать с запрошенной страницей.
enum Step {
    Hit,
    Wait,
    Fetch,
    /// Кэша больше нет.
    Direct,
}

impl<D: BlockDevice> Cached<D> {
    /// Кэш на `pages` страниц. При `pages == 0` (или если память не нашлась)
    /// все чтения идут прямо на устройство.
    pub fn new(inner: D, pages: usize) -> Self {
        let mut pages = pages as u64;
        let mut base = 0;
        while pages > 0 {
            if let Some(phys) = memory::alloc_frames(pages) {
                base = phys;
                break;
            }
            pages /= 2;
        }
        if pages > 0 {
            log!(
                "cache",
                "{} MiB ({pages} pages of {PAGE_SIZE} bytes), read-ahead {} KiB",
                pages * PAGE_SIZE as u64 / (1024 * 1024),
                config::CACHE_READ_AHEAD_KIB
            );
        }
        metrics::CACHE_CAPACITY.set(pages);
        let mut state = State::empty();
        state.fill(base, pages as usize);
        let state = Arc::new(IrqMutex::new("block cache", state));
        if pages > 0 {
            *SITE.lock() = Some(state.clone());
        }
        Self { inner, state }
    }

    /// Читает часть страницы `page` начиная со смещения `offset` в `out`.
    async fn read_page(&self, page: u64, offset: usize, out: &mut [u8]) -> Result<(), D::Error> {
        assert!(offset <= PAGE_SIZE && out.len() <= PAGE_SIZE - offset);
        let window = page / WINDOW_PAGES;
        loop {
            let step = {
                let mut state = self.state.lock();
                if state.slots.is_empty() {
                    // Память отдана ([`release`]), пока шло это чтение.
                    Step::Direct
                } else if let Some(slot) = state.map.get(&state.slots, page) {
                    state.slots[slot].referenced = true;
                    // SAFETY: слот не вытесняется, пока держим лок кэша;
                    // участок внутри страницы проверен выше.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            state.slot_ptr(slot).add(offset),
                            out.as_mut_ptr(),
                            out.len(),
                        );
                    }
                    Step::Hit
                } else if state.inflight.iter().any(|(w, _)| *w == window) {
                    Step::Wait
                } else {
                    state.inflight.push((window, Vec::new()));
                    Step::Fetch
                }
            };
            match step {
                Step::Direct => {
                    let lba = page * BLOCKS_PER_PAGE + (offset / BLOCK_SIZE) as u64;
                    return self.inner.read_blocks(lba, out).await;
                }
                Step::Hit => {
                    metrics::CACHE_HITS.inc();
                    return Ok(());
                }
                Step::Wait => {
                    metrics::CACHE_COALESCED.inc();
                    WaitWindow {
                        cache: &self.state,
                        window,
                    }
                    .await;
                }
                Step::Fetch => {
                    metrics::CACHE_MISSES.inc();
                    // Окно снимается с `inflight` и ждущие будятся и при
                    // ошибке, и если задачу отменили посреди чтения.
                    let _guard = InflightGuard {
                        cache: &self.state,
                        window,
                    };
                    self.fetch(window).await?;
                }
            }
        }
    }

    /// Читает окно с диска и раскладывает его по слотам.
    async fn fetch(&self, window: u64) -> Result<(), D::Error> {
        let first_page = window * WINDOW_PAGES;
        let full_pages = self.inner.num_blocks() / BLOCKS_PER_PAGE;
        let pages = WINDOW_PAGES.min(full_pages - first_page);
        let mut buf = vec![0u8; pages as usize * PAGE_SIZE];
        self.inner
            .read_blocks(first_page * BLOCKS_PER_PAGE, &mut buf)
            .await?;
        metrics::CACHE_FETCHES.inc();
        let mut state = self.state.lock();
        if state.slots.is_empty() {
            return Ok(());
        }
        for (i, data) in buf.as_chunks::<PAGE_SIZE>().0.iter().enumerate() {
            let page = first_page + i as u64;
            let slot = match state.map.get(&state.slots, page) {
                Some(slot) => slot,
                None => {
                    let slot = victim(&mut state);
                    state.slots[slot].page = page;
                    state.map.insert(page, slot);
                    slot
                }
            };
            // Свежая страница ещё не получила второго шанса: если к ней не
            // обратятся, она уйдёт при следующем проходе стрелки.
            state.slots[slot].referenced = false;
            // SAFETY: слот внутри памяти кэша, лок захвачен.
            unsafe {
                core::ptr::copy_nonoverlapping(data.as_ptr(), state.slot_ptr(slot), PAGE_SIZE);
            }
        }
        metrics::CACHE_PAGES.set(state.used as u64);
        Ok(())
    }
}

/// Слот для новой страницы: пустой или вытесняемый по CLOCK.
fn victim(state: &mut State) -> usize {
    loop {
        let slot = state.hand;
        state.hand = (state.hand + 1) % state.slots.len();
        let entry = &mut state.slots[slot];
        if entry.page == EMPTY {
            state.used += 1;
            return slot;
        }
        if entry.referenced {
            entry.referenced = false;
            continue;
        }
        let old = entry.page;
        let State { map, slots, .. } = state;
        map.remove(slots, old);
        slots[slot].page = EMPTY;
        metrics::CACHE_EVICTIONS.inc();
        return slot;
    }
}

struct InflightGuard<'a> {
    cache: &'a IrqMutex<State>,
    window: u64,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        let waiters = {
            let mut state = self.cache.lock();
            let pos = state.inflight.iter().position(|(w, _)| *w == self.window);
            pos.map(|pos| state.inflight.swap_remove(pos).1)
        };
        for waker in waiters.into_iter().flatten() {
            waker.wake();
        }
    }
}

/// Ждёт, пока окно перестанет читаться (успешно или нет).
struct WaitWindow<'a> {
    cache: &'a IrqMutex<State>,
    window: u64,
}

impl Future for WaitWindow<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut state = self.cache.lock();
        let window = self.window;
        match state.inflight.iter_mut().find(|(w, _)| *w == window) {
            None => Poll::Ready(()),
            Some((_, waiters)) => {
                if !waiters.iter().any(|w| w.will_wake(cx.waker())) {
                    waiters.push(cx.waker().clone());
                }
                Poll::Pending
            }
        }
    }
}

impl<D: BlockDevice> BlockDevice for Cached<D> {
    type Error = D::Error;

    async fn read_blocks(&self, lba: u64, buf: &mut [u8]) -> Result<(), D::Error> {
        let capacity = self.state.lock().slots.len();
        if capacity == 0 {
            return self.inner.read_blocks(lba, buf).await;
        }
        // Страницы за последней целой страницей диска не кэшируются.
        let cached_end = self.inner.num_blocks() / BLOCKS_PER_PAGE * BLOCKS_PER_PAGE;
        let mut done = 0;
        while done < buf.len() {
            let block = lba + (done / BLOCK_SIZE) as u64;
            let page = block / BLOCKS_PER_PAGE;
            let offset = (block % BLOCKS_PER_PAGE) as usize * BLOCK_SIZE;
            let len = (PAGE_SIZE - offset).min(buf.len() - done);
            let out = &mut buf[done..done + len];
            if block + (len / BLOCK_SIZE) as u64 > cached_end {
                self.inner.read_blocks(block, out).await?;
            } else {
                self.read_page(page, offset, out).await?;
            }
            done += len;
        }
        Ok(())
    }

    fn num_blocks(&self) -> u64 {
        self.inner.num_blocks()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
    use std::sync::MutexGuard;

    fn setup() -> MutexGuard<'static, ()> {
        let guard = crate::testing::setup();
        crate::metrics::reset();
        crate::memory::reset();
        guard
    }

    fn block_on<F: core::future::Future>(future: F) -> F::Output {
        use core::task::{Context, Poll, Waker};
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut future = core::pin::pin!(future);
        loop {
            if let Poll::Ready(out) = future.as_mut().poll(&mut cx) {
                return out;
            }
        }
    }

    fn make_slots(pages: usize) -> Vec<Slot> {
        (0..pages)
            .map(|_| Slot {
                page: EMPTY,
                referenced: false,
            })
            .collect()
    }

    fn make_state(pages: usize) -> State {
        State {
            base: 0,
            slots: make_slots(pages),
            given: None,
            map: Index::new(pages),
            used: 0,
            hand: 0,
            inflight: Vec::new(),
        }
    }

    fn put(map: &mut Index, slots: &mut [Slot], page: u64, slot: usize) {
        slots[slot].page = page;
        map.insert(page, slot);
    }

    #[test]
    fn index_insert_find_and_remove_keeps_chains() {
        let _guard = setup();
        let pages = 8;
        let mut slots = make_slots(pages);
        let mut map = Index::new(pages);
        let page = |i: usize| 100 + i as u64 * 3;
        for i in 0..pages {
            put(&mut map, &mut slots, page(i), i);
        }
        map.remove(&slots, 999);
        for i in 0..pages {
            let at = map.find(&slots, page(i)).unwrap();
            assert_eq!(map.get(&slots, page(i)), Some(i));
            assert_eq!(map.table[at], i as u32 + 1);
        }
        let mut removed = [false; 8];
        for i in [0usize, 7, 3, 5, 1, 6, 2, 4] {
            map.remove(&slots, page(i));
            removed[i] = true;
            for (j, &gone) in removed.iter().enumerate() {
                let expected = (!gone).then_some(j);
                assert_eq!(map.get(&slots, page(j)), expected, "i={i} j={j}");
            }
        }
        assert!(map.table.iter().all(|&e| e == 0));
    }

    #[test]
    fn index_handles_collisions_and_wraparound() {
        let _guard = setup();
        let pages = 8;
        let mut slots = make_slots(pages);
        let mut map = Index::new(pages);
        // Страницы с домашней позицией в последней ячейке: пробы идут по кругу.
        let target = map.mask;
        let mut same = Vec::new();
        let mut p = 1u64;
        while same.len() < 4 {
            if map.home(p) == target {
                same.push(p);
            }
            p += 1;
        }
        for (slot, &page) in same[..3].iter().enumerate() {
            put(&mut map, &mut slots, page, slot);
        }
        for (slot, &page) in same[..3].iter().enumerate() {
            assert_eq!(map.get(&slots, page), Some(slot));
        }
        // Удаление из середины цепочки сохраняет остальных.
        map.remove(&slots, same[1]);
        assert_eq!(map.get(&slots, same[0]), Some(0));
        assert_eq!(map.get(&slots, same[1]), None);
        assert_eq!(map.get(&slots, same[2]), Some(2));
        // Новый элемент на месте удалённого и четвёртый коллизионный.
        slots[1].page = same[3];
        map.insert(same[3], 1);
        for (i, &page) in same.iter().enumerate() {
            let expected = match i {
                0 => Some(0),
                1 => None,
                2 => Some(2),
                _ => Some(1),
            };
            assert_eq!(map.get(&slots, page), expected, "i={i}");
        }
        for &page in &same {
            map.remove(&slots, page);
        }
        assert!(map.table.iter().all(|&e| e == 0));
    }

    #[test]
    fn victim_uses_empty_slots_then_evicts_unreferenced() {
        let _guard = setup();
        let mut st = make_state(4);
        for i in 0..4 {
            let slot = victim(&mut st);
            assert_eq!(slot, i);
            put(&mut st.map, &mut st.slots, 10 + i as u64, slot);
        }
        assert_eq!(st.used, 4);
        assert_eq!(st.hand, 0);
        assert_eq!(crate::metrics::CACHE_EVICTIONS.get(), 0);
        st.slots[0].referenced = true;
        st.slots[2].referenced = true;
        let slot = victim(&mut st);
        assert_eq!(slot, 1);
        assert!(!st.slots[0].referenced);
        assert!(st.slots[2].referenced);
        assert_eq!(st.used, 4);
        assert_eq!(st.slots[1].page, EMPTY);
        assert_eq!(crate::metrics::CACHE_EVICTIONS.get(), 1);
        assert_eq!(st.map.get(&st.slots, 11), None);
        assert_eq!(st.map.get(&st.slots, 10), Some(0));
        assert_eq!(st.map.get(&st.slots, 12), Some(2));
    }

    #[test]
    fn victim_gives_referenced_pages_a_second_chance() {
        let _guard = setup();
        let mut st = make_state(3);
        for i in 0..3 {
            let slot = victim(&mut st);
            put(&mut st.map, &mut st.slots, 50 + i as u64, slot);
        }
        for slot in &mut st.slots {
            slot.referenced = true;
        }
        let slot = victim(&mut st);
        assert_eq!(slot, 0);
        assert_eq!(st.slots[0].page, EMPTY);
        assert_eq!(st.map.get(&st.slots, 50), None);
        assert_eq!(st.map.get(&st.slots, 51), Some(1));
        assert_eq!(st.map.get(&st.slots, 52), Some(2));
        assert!(!st.slots[1].referenced);
        assert!(!st.slots[2].referenced);
        assert_eq!(st.used, 3);
        assert_eq!(crate::metrics::CACHE_EVICTIONS.get(), 1);
    }

    struct MemDev {
        data: Vec<u8>,
    }

    impl BlockDevice for MemDev {
        type Error = ();

        async fn read_blocks(&self, lba: u64, buf: &mut [u8]) -> Result<(), ()> {
            let start = usize::try_from(lba).map_err(|_| ())? * BLOCK_SIZE;
            let end = start.checked_add(buf.len()).ok_or(())?;
            let src = self.data.get(start..end).ok_or(())?;
            buf.copy_from_slice(src);
            Ok(())
        }

        fn num_blocks(&self) -> u64 {
            (self.data.len() / BLOCK_SIZE) as u64
        }
    }

    fn disk_bytes(pages: usize) -> Vec<u8> {
        (0..pages * PAGE_SIZE)
            .map(|i| ((i / PAGE_SIZE) as u8).wrapping_mul(17) ^ (i % 256) as u8)
            .collect()
    }

    #[test]
    fn cached_disabled_by_pages_zero_reads_device_directly() {
        let _guard = setup();
        let data = disk_bytes(4);
        let cache = Cached::new(MemDev { data: data.clone() }, 0);
        assert_eq!(crate::metrics::CACHE_CAPACITY.get(), 0);
        let mut buf = [0u8; 1024];
        block_on(cache.read_blocks(3, &mut buf)).unwrap();
        assert_eq!(&buf[..], &data[1536..2560]);
        assert_eq!(crate::metrics::CACHE_HITS.get(), 0);
        assert_eq!(crate::metrics::CACHE_MISSES.get(), 0);
        assert_eq!(crate::metrics::CACHE_FETCHES.get(), 0);
    }

    #[test]
    fn cached_reads_windows_hits_and_evicts_by_clock() {
        let _guard = setup();
        let data = disk_bytes(64);
        let cache = Cached::new(MemDev { data: data.clone() }, 32);
        assert_eq!(crate::metrics::CACHE_CAPACITY.get(), 32);

        let mut buf = [0u8; PAGE_SIZE];
        block_on(cache.read_blocks(0, &mut buf)).unwrap();
        assert_eq!(&buf[..], &data[..PAGE_SIZE]);
        assert_eq!(crate::metrics::CACHE_MISSES.get(), 1);
        assert_eq!(crate::metrics::CACHE_FETCHES.get(), 1);
        assert_eq!(crate::metrics::CACHE_HITS.get(), 1);
        assert_eq!(crate::metrics::CACHE_PAGES.get(), 16);
        assert_eq!(crate::metrics::CACHE_EVICTIONS.get(), 0);

        block_on(cache.read_blocks(0, &mut buf)).unwrap();
        assert_eq!(crate::metrics::CACHE_HITS.get(), 2);
        assert_eq!(crate::metrics::CACHE_MISSES.get(), 1);

        // Часть страницы 0 со смещения блока 3 — попадание.
        let mut part = [0u8; 1024];
        block_on(cache.read_blocks(3, &mut part)).unwrap();
        assert_eq!(&part[..], &data[1536..2560]);
        assert_eq!(crate::metrics::CACHE_HITS.get(), 3);

        // Второе окно (страницы 16..31) занимает остальные слоты.
        let mut page16 = [0u8; PAGE_SIZE];
        block_on(cache.read_blocks(16 * BLOCKS_PER_PAGE, &mut page16)).unwrap();
        assert_eq!(&page16[..], &data[16 * PAGE_SIZE..17 * PAGE_SIZE]);
        assert_eq!(crate::metrics::CACHE_MISSES.get(), 2);
        assert_eq!(crate::metrics::CACHE_FETCHES.get(), 2);
        assert_eq!(crate::metrics::CACHE_HITS.get(), 4);
        assert_eq!(crate::metrics::CACHE_PAGES.get(), 32);

        // Перед третьим окном страница 0 снова с обращением — переживает CLOCK.
        block_on(cache.read_blocks(0, &mut buf)).unwrap();
        assert_eq!(crate::metrics::CACHE_HITS.get(), 5);
        let mut page32 = [0u8; PAGE_SIZE];
        block_on(cache.read_blocks(32 * BLOCKS_PER_PAGE, &mut page32)).unwrap();
        assert_eq!(&page32[..], &data[32 * PAGE_SIZE..33 * PAGE_SIZE]);
        assert_eq!(crate::metrics::CACHE_MISSES.get(), 3);
        assert_eq!(crate::metrics::CACHE_FETCHES.get(), 3);
        assert_eq!(crate::metrics::CACHE_HITS.get(), 6);
        assert_eq!(crate::metrics::CACHE_PAGES.get(), 32);
        assert_eq!(crate::metrics::CACHE_EVICTIONS.get(), 16);
        block_on(cache.read_blocks(0, &mut buf)).unwrap();
        assert_eq!(&buf[..], &data[..PAGE_SIZE]);
        assert_eq!(crate::metrics::CACHE_HITS.get(), 7);
        assert_eq!(crate::metrics::CACHE_MISSES.get(), 3);
    }
    /// Диск, который отвечает, только пока открыт, и может отказать.
    struct GatedDev {
        disk: MemDev,
        open: AtomicBool,
        broken: AtomicBool,
        reads: AtomicUsize,
    }

    impl GatedDev {
        fn new(data: Vec<u8>) -> Self {
            Self {
                disk: MemDev { data },
                open: AtomicBool::new(true),
                broken: AtomicBool::new(false),
                reads: AtomicUsize::new(0),
            }
        }
    }

    impl BlockDevice for GatedDev {
        type Error = ();

        async fn read_blocks(&self, lba: u64, buf: &mut [u8]) -> Result<(), ()> {
            self.reads.fetch_add(1, Relaxed);
            core::future::poll_fn(|_| match self.open.load(Relaxed) {
                true => Poll::Ready(()),
                false => Poll::Pending,
            })
            .await;
            if self.broken.load(Relaxed) {
                return Err(());
            }
            self.disk.read_blocks(lba, buf).await
        }

        fn num_blocks(&self) -> u64 {
            self.disk.num_blocks()
        }
    }

    struct Flag(AtomicBool);

    impl std::task::Wake for Flag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Relaxed);
        }
    }

    fn flag() -> (Arc<Flag>, Waker) {
        let flag = Arc::new(Flag(AtomicBool::new(false)));
        (flag.clone(), Waker::from(flag))
    }

    #[test]
    fn failed_read_is_reported_and_retried() {
        let _guard = setup();
        let data = disk_bytes(16);
        let cache = Cached::new(GatedDev::new(data.clone()), 16);
        let mut buf = [0u8; PAGE_SIZE];
        cache.inner.broken.store(true, Relaxed);
        assert_eq!(block_on(cache.read_blocks(0, &mut buf)), Err(()));
        assert_eq!(crate::metrics::CACHE_FETCHES.get(), 0);
        // Окно снято с чтения: следующий запрос не ждёт вечно.
        assert!(cache.state.lock().inflight.is_empty());
        cache.inner.broken.store(false, Relaxed);
        block_on(cache.read_blocks(0, &mut buf)).unwrap();
        assert_eq!(&buf[..], &data[..PAGE_SIZE]);
        assert_eq!(crate::metrics::CACHE_FETCHES.get(), 1);
    }

    #[test]
    fn simultaneous_misses_share_one_disk_read() {
        let _guard = setup();
        let data = disk_bytes(16);
        let cache = Cached::new(GatedDev::new(data.clone()), 16);
        cache.inner.open.store(false, Relaxed);
        let (mut a, mut b) = ([0u8; PAGE_SIZE], [0u8; PAGE_SIZE]);
        let (woken, waker) = flag();
        let mut cx = Context::from_waker(&waker);
        {
            let mut first = core::pin::pin!(cache.read_blocks(0, &mut a));
            let mut second = core::pin::pin!(cache.read_blocks(BLOCKS_PER_PAGE, &mut b));
            let noop = &mut Context::from_waker(Waker::noop());
            assert!(first.as_mut().poll(noop).is_pending());
            assert!(second.as_mut().poll(&mut cx).is_pending());
            // Повторный опрос той же задачей не плодит ждущих.
            assert!(second.as_mut().poll(&mut cx).is_pending());
            assert_eq!(cache.state.lock().inflight[0].1.len(), 1);
            assert!(!woken.0.load(Relaxed));
            cache.inner.open.store(true, Relaxed);
            assert_eq!(first.as_mut().poll(noop), Poll::Ready(Ok(())));
            assert!(woken.0.load(Relaxed));
            assert_eq!(second.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
        }
        assert_eq!(&a[..], &data[..PAGE_SIZE]);
        assert_eq!(&b[..], &data[PAGE_SIZE..2 * PAGE_SIZE]);
        assert_eq!(cache.inner.reads.load(Relaxed), 1);
        assert_eq!(crate::metrics::CACHE_COALESCED.get(), 1);
        assert_eq!(crate::metrics::CACHE_MISSES.get(), 1);
    }

    #[test]
    fn cancelled_read_hands_the_window_to_a_waiter() {
        let _guard = setup();
        let data = disk_bytes(16);
        let cache = Cached::new(GatedDev::new(data.clone()), 16);
        cache.inner.open.store(false, Relaxed);
        let (mut a, mut b) = ([0u8; PAGE_SIZE], [0u8; PAGE_SIZE]);
        let (woken, waker) = flag();
        let mut cx = Context::from_waker(&waker);
        {
            let mut first = Box::pin(cache.read_blocks(0, &mut a));
            let mut second = core::pin::pin!(cache.read_blocks(0, &mut b));
            assert!(
                first
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            assert!(second.as_mut().poll(&mut cx).is_pending());
            drop(first);
            assert!(woken.0.load(Relaxed));
            cache.inner.open.store(true, Relaxed);
            assert_eq!(second.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
        }
        assert_eq!(&b[..], &data[..PAGE_SIZE]);
        assert_eq!(cache.inner.reads.load(Relaxed), 2);
        assert!(cache.state.lock().inflight.is_empty());
    }

    #[test]
    fn release_returns_frames_and_reads_go_to_the_disk() {
        let _guard = setup();
        let data = disk_bytes(16);
        let cache = Cached::new(GatedDev::new(data.clone()), 16);
        let mut buf = [0u8; PAGE_SIZE];
        // Память отдана посреди чтения окна: оно дочитывается с диска.
        cache.inner.open.store(false, Relaxed);
        {
            let mut read = core::pin::pin!(cache.read_blocks(3, &mut buf));
            let noop = &mut Context::from_waker(Waker::noop());
            assert!(read.as_mut().poll(noop).is_pending());
            release();
            cache.inner.open.store(true, Relaxed);
            assert_eq!(read.as_mut().poll(noop), Poll::Ready(Ok(())));
        }
        assert_eq!(&buf[..], &data[3 * BLOCK_SIZE..3 * BLOCK_SIZE + PAGE_SIZE]);
        assert_eq!(crate::memory::freed_frames(), 16);
        assert_eq!(crate::metrics::CACHE_CAPACITY.get(), 0);
        assert_eq!(crate::metrics::CACHE_PAGES.get(), 0);
        block_on(cache.read_blocks(0, &mut buf)).unwrap();
        assert_eq!(&buf[..], &data[..PAGE_SIZE]);
        assert_eq!(crate::metrics::CACHE_HITS.get(), 0);
        // Второй раз отдавать нечего.
        release();
        assert_eq!(crate::memory::freed_frames(), 16);
    }

    #[test]
    fn the_memory_comes_back_when_there_is_enough() {
        let _guard = setup();
        crate::time::set(5);
        let data = disk_bytes(16);
        let cache = Cached::new(GatedDev::new(data.clone()), 16);
        let mut buf = [0u8; PAGE_SIZE];
        block_on(cache.read_blocks(0, &mut buf)).unwrap();
        // Кэш на месте: занимать нечего.
        restore(|_| unreachable!());
        release();
        let capacity = || crate::metrics::CACHE_CAPACITY.get();
        crate::time::advance(RESTORE_US - 1);
        restore(|_| unreachable!());
        crate::time::advance(1);
        restore(|bytes| bytes < 16 * PAGE_SIZE as u64);
        assert_eq!(capacity(), 0);
        crate::memory::set_max_frames(15);
        restore(|_| true);
        assert_eq!(capacity(), 0);
        crate::memory::set_max_frames(16);
        restore(|bytes| bytes == 16 * PAGE_SIZE as u64);
        assert_eq!(capacity(), 16);
        // Прежнего содержимого нет, и новое ложится как в новый кэш.
        let reads = cache.inner.reads.load(Relaxed);
        for _ in 0..2 {
            block_on(cache.read_blocks(0, &mut buf)).unwrap();
            assert_eq!(&buf[..], &data[..PAGE_SIZE]);
        }
        assert_eq!(cache.inner.reads.load(Relaxed), reads + 1);
        release();
        assert_eq!(crate::memory::freed_frames(), 32);
        crate::time::set(0);
    }

    #[test]
    fn blocks_after_the_last_whole_page_bypass_the_cache() {
        let _guard = setup();
        let mut data = disk_bytes(3);
        data.truncate(2 * PAGE_SIZE + 3 * BLOCK_SIZE);
        let cache = Cached::new(GatedDev::new(data.clone()), 16);
        assert_eq!(cache.num_blocks(), 2 * BLOCKS_PER_PAGE + 3);
        // Последняя целая страница — из кэша, хвост диска — напрямую.
        let mut buf = [0u8; PAGE_SIZE + 3 * BLOCK_SIZE];
        block_on(cache.read_blocks(BLOCKS_PER_PAGE, &mut buf)).unwrap();
        assert_eq!(&buf[..], &data[PAGE_SIZE..]);
        assert_eq!(crate::metrics::CACHE_PAGES.get(), 2);
        assert_eq!(cache.inner.reads.load(Relaxed), 2);
    }

    #[test]
    fn cache_shrinks_to_the_memory_that_is_left() {
        let _guard = setup();
        crate::memory::set_max_frames(5);
        let _cache = Cached::new(
            MemDev {
                data: disk_bytes(1),
            },
            32,
        );
        assert_eq!(crate::metrics::CACHE_CAPACITY.get(), 4);
        crate::memory::set_max_frames(0);
        let _cache = Cached::new(
            MemDev {
                data: disk_bytes(1),
            },
            32,
        );
        assert_eq!(crate::metrics::CACHE_CAPACITY.get(), 0);
    }
}
