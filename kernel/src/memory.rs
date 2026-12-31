//! Физическая память: куча ядра и выделение кадров для DMA.
//!
//! Загрузчик отображает всю физическую память по смещению `phys_offset`,
//! поэтому физический адрес кадра переводится в виртуальный простым сложением.
//! Куча берётся непрерывным куском из самого большого свободного диапазона,
//! остальные свободные диапазоны раздаёт курсор ([`alloc_frames`]).
//!
//! Освобождённые кадры склеиваются в блоки до 4 МиБ (`wsos_vmarea::buddy`), и
//! непрерывная память — кольца драйверов, загрузка нового ядра — находится и
//! после долгой работы, когда курсор уже прошёл всю память.

use crate::memprof::{Op, Timer};
use crate::sync::{IrqGuard, IrqMutex};
use bootloader_api::BootInfo;
use bootloader_api::info::MemoryRegionKind;
use core::alloc::{GlobalAlloc, Layout};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use wsos_vmarea::buddy::{self, Buddy, Run};
use x86_64::registers::control::Cr3;
use x86_64::structures::paging::{
    FrameAllocator, Mapper, OffsetPageTable, Page, PageTable, PageTableFlags, PhysFrame, Size4KiB,
    Translate,
};
use x86_64::{PhysAddr, VirtAddr};

pub const PAGE_SIZE: u64 = 4096;
/// Куча ядра — доля памяти машины ([`HEAP_SHARE`]), не меньше
/// [`HEAP_MIN`] и не больше [`HEAP_MAX`]. Её берут буферы сокетов программ
/// (каждый слушающий сокет записан на 32 КиБ заранее, у экземпляра таких 4),
/// каналы входной точки к программам (от 24 КиБ, дальше по росту), потоки,
/// tmpfs. С
/// постоянными 32 МиБ шесть экземпляров Bun занимали 29 МиБ, и при 48
/// клиентах соединения к ним не создавались (502), а седьмой не слушал.
const HEAP_MIN: u64 = 32 * 1024 * 1024;
const HEAP_MAX: u64 = 1024 * 1024 * 1024;
/// 1/32 памяти: 128 МиБ на 4 ГБ, 1 ГиБ на 32 ГБ.
const HEAP_SHARE: u64 = 32;
/// До такой доли памяти куча растёт, когда начального размера не хватило
/// ([`heap_grow`]): 512 МиБ на 4 ГБ, 4 ГиБ на 32 ГБ.
const HEAP_LIMIT_SHARE: u64 = 8;
/// Столько памяти машины рост кучи оставляет свободной.
const HEAP_GROW_FLOOR: u64 = 8;
static HEAP_BASE: AtomicU64 = AtomicU64::new(HEAP_MIN);
static HEAP_BYTES: AtomicU64 = AtomicU64::new(HEAP_MIN);
static HEAP_LIMIT: AtomicU64 = AtomicU64::new(HEAP_MIN);
/// Прирост, который куча не возвращает ([`heap_keep`]).
static HEAP_KEEP: AtomicU64 = AtomicU64::new(0);

/// Размер кучи ядра сейчас, байт.
pub fn heap_size() -> u64 {
    HEAP_BYTES.load(Ordering::Relaxed)
}

/// Размер кучи при старте, байт: от него считается всё, что заводится один
/// раз (таблицы, пулы соединений) и вместе с кучей не растёт.
pub fn heap_base() -> u64 {
    HEAP_BASE.load(Ordering::Relaxed)
}

/// Больше этого куча не вырастет, байт.
pub fn heap_limit() -> u64 {
    HEAP_LIMIT.load(Ordering::Relaxed)
}

/// Кусков, которыми куча выросла, не больше.
const PARTS: usize = 256;
/// Наименьший кусок: наибольший блок свободных кадров.
const PART_MIN: u64 = PAGE_SIZE << buddy::MAX_ORDER;
const PART_MAX: u64 = 64 << 20;

/// Куски, добавленные куче после старта: физический адрес и размер.
struct Parts {
    locked: AtomicBool,
    list: core::cell::UnsafeCell<([(u64, u64); PARTS], usize)>,
}

// SAFETY: список — за `locked`.
unsafe impl Sync for Parts {}

static GROWN: Parts = Parts {
    locked: AtomicBool::new(false),
    list: core::cell::UnsafeCell::new(([(0, 0); PARTS], 0)),
};

impl Parts {
    /// Порядок замков: этот, затем кадры или куча. Как и замок кучи,
    /// обработчики прерываний его не берут.
    fn with<R>(&self, f: impl FnOnce(&mut [(u64, u64); PARTS], &mut usize) -> R) -> R {
        lock(&self.locked);
        // SAFETY: под `locked`.
        let (list, len) = unsafe { &mut *self.list.get() };
        let r = f(list, len);
        self.locked.store(false, Ordering::Release);
        r
    }
}

/// Непрерывная память под кусок кучи. Больше [`PART_MIN`] — только из ещё не
/// тронутой: поиск соседних свободных блоков идёт по всем кадрам машины с
/// закрытыми прерываниями.
fn take_part(size: u64) -> Option<(u64, u64)> {
    if let Some(at) = advance(size, PAGE_SIZE) {
        return Some((at, size));
    }
    let mut free = FREE.lock();
    let block = free.buddy.take(&mut Physical, buddy::MAX_ORDER, buddy::MAX_ORDER);
    free.publish();
    block.map(|frame| (frame * PAGE_SIZE, PART_MIN))
}

/// Растит кучу, пока в ней не станет `want` байт. `false` — столько нельзя:
/// предел ([`heap_limit`]) или память машины нужна программам. Не пишет в
/// лог: зовётся из любого выделения, в том числе самого лога.
fn heap_grow(want: u64) -> bool {
    heap_grow_to(want, heap_limit(), HEAP_GROW_FLOOR)
}

/// Место под отказанное выделение: байт в куче хватает, но не подряд.
/// Программа добивается этого, чередуя то, что держит, с тем, что отдаёт
/// (имена в `/db` и очередь их изменений), а отказ здесь — паника ядра.
/// Поэтому на такой случай куча растёт до двойного предела и берёт половину
/// памяти, которую обычно оставляет. Занять больше предела это программам не
/// даёт: их запросы считают по нему ([`heap_has`]).
fn heap_grow_split(want: u64) -> bool {
    heap_grow_to(want, 2 * heap_limit(), 2 * HEAP_GROW_FLOOR)
}

#[cold]
fn heap_grow_to(want: u64, limit: u64, floor: u64) -> bool {
    if CRASH.active.load(Ordering::Relaxed) {
        return heap_size() >= want;
    }
    if want > limit {
        return false;
    }
    GROWN.with(|list, len| {
        while heap_size() < want {
            let (total, free) = usage();
            let step = (heap_limit() / 32).clamp(PART_MIN, PART_MAX) & !(PAGE_SIZE - 1);
            let step = step.min(limit - heap_size());
            // Весь запрос должен поместиться: иначе расти незачем.
            let need = (want - heap_size()).max(step);
            if *len == PARTS || step < PART_MIN || free < need + total / floor {
                crate::metrics::HEAP_GROW_REFUSED.inc();
                return false;
            }
            let Some((at, size)) = take_part(step) else {
                crate::metrics::HEAP_GROW_REFUSED.inc();
                return false;
            };
            // SAFETY: кадры только что выделены, доступны через прямое
            // отображение и принадлежат куче, пока их не заберёт
            // `heap_shrink`.
            ALLOCATOR.heap.with(|h| unsafe { h.add(phys_to_virt(at) as *mut u8, size as usize) });
            list[*len] = (at, size);
            *len += 1;
            let now = HEAP_BYTES.fetch_add(size, Ordering::Relaxed) + size;
            crate::metrics::HEAP_SIZE.set(now);
        }
        true
    })
}

/// Растит кучу на `extra` байт сверх начального размера и больше их не
/// возвращает: на них рассчитана чья-то доля (`apps::check_memory`). Обычный
/// рост не обещан — свободные кадры к тому времени могли занять программы.
/// `false` — столько нельзя, доля остаётся прежней.
pub fn heap_keep(extra: u64) -> bool {
    let want = heap_base() + extra;
    let kept = want <= heap_limit() && (heap_size() >= want || heap_grow(want));
    if kept {
        HEAP_KEEP.store(extra, Ordering::Relaxed);
    }
    kept
}

/// Размер, меньше которого куча не станет, байт.
pub fn heap_kept() -> u64 {
    heap_base() + HEAP_KEEP.load(Ordering::Relaxed)
}

/// Растит кучу заранее, пока память ещё не разобрали программы нового
/// выпуска: сверх занятого, запаса ядра и доли соседей ([`crate::fs`]) —
/// четверть начального размера на файлы, которые выпуск создаст.
pub fn heap_ahead() {
    let used = crate::metrics::HEAP_USED.get() + crate::metrics::HEAP_CACHED.get();
    let want = used + heap_headroom() + heap_size() / 8 + heap_base() / 4;
    if want > heap_size() && !heap_grow(want.min(heap_limit())) {
        log!(
            "mem",
            "WARNING: the kernel heap may run short: {}; programs would get ENOSPC and ENOBUFS",
            heap_state()
        );
    }
}

/// Почему в куче не нашлось места: занято, размер и что мешает расти.
pub fn heap_state() -> alloc::string::String {
    let mib = |bytes: u64| bytes >> 20;
    let (size, limit) = (heap_size(), heap_limit());
    let used = crate::metrics::HEAP_USED.get() + crate::metrics::HEAP_CACHED.get();
    let (total, free) = usage();
    let floor = total / HEAP_GROW_FLOOR;
    let parts = GROWN.with(|_, len| *len);
    let why = if size >= limit {
        alloc::string::String::from("it cannot grow further")
    } else if parts == PARTS {
        alloc::format!("it does not grow: it already consists of {PARTS} parts, the memory is fragmented")
    } else if free < floor + PART_MIN {
        alloc::format!(
            "it does not grow: {} MiB of memory is free, {} must stay so",
            mib(free),
            mib(floor)
        )
    } else {
        alloc::format!("it may grow to {} MiB, {} MiB of memory is free", mib(limit), mib(free))
    };
    alloc::format!("{} of {} MiB, {why}", mib(used), mib(size))
}

/// Возвращает машине куски кучи, в которых ничего не осталось: память
/// кончается. Обещанное ([`heap_kept`]) и запас ядра сверх занятого остаются.
pub fn heap_shrink() {
    if heap_size() <= heap_kept() {
        return;
    }
    // Свободные блоки классов держали бы свои куски.
    for c in 0..CLASSES {
        while let Some(p) = ALLOCATOR.pop(c) {
            // SAFETY: блок выделен с раскладкой класса и снят со списка.
            unsafe { ALLOCATOR.heap.dealloc(p) };
        }
    }
    GROWN.with(|list, len| {
        let mut i = 0;
        while i < *len {
            let (at, size) = list[i];
            let used = crate::metrics::HEAP_USED.get() + crate::metrics::HEAP_CACHED.get();
            if heap_size() - size < (used + heap_headroom()).max(heap_kept()) {
                // Следующий кусок может быть меньше этого.
                i += 1;
                continue;
            }
            let start = phys_to_virt(at) as *mut u8;
            // SAFETY: кусок отдан куче в `heap_grow` и ещё в списке.
            if !ALLOCATOR.heap.with(|h| unsafe { h.remove_empty(start, size as usize) }) {
                i += 1;
                continue;
            }
            *len -= 1;
            list[i] = list[*len];
            let now = HEAP_BYTES.fetch_sub(size, Ordering::Relaxed) - size;
            crate::metrics::HEAP_SIZE.set(now);
            free_frames(at, size / PAGE_SIZE);
        }
    });
}
/// Сколько непрерывных свободных диапазонов учитываем. Остальные игнорируются с предупреждением.
const MAX_RANGES: usize = 64;

// На хосте (kernel-tests) у программы своя куча, а эту проверяют тесты.
#[cfg_attr(target_os = "none", global_allocator)]
static ALLOCATOR: CountingHeap = CountingHeap {
    heap: SharedHeap::new(),
    classes: [const { ClassList::new() }; CLASSES],
};

/// Сама куча: [`wsos_heap::Heap`] под блокировкой. Прерываний она не
/// запрещает, как и [`ClassList`].
struct SharedHeap {
    locked: AtomicBool,
    heap: core::cell::UnsafeCell<wsos_heap::Heap>,
}

// SAFETY: куча — за `locked`.
unsafe impl Sync for SharedHeap {}

impl SharedHeap {
    const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
            heap: core::cell::UnsafeCell::new(wsos_heap::Heap::new()),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut wsos_heap::Heap) -> R) -> R {
        lock(&self.locked);
        // SAFETY: под `locked`.
        let r = f(unsafe { &mut *self.heap.get() });
        self.locked.store(false, Ordering::Release);
        r
    }

    fn alloc(&self, layout: Layout) -> *mut u8 {
        self.with(|h| h.alloc(layout))
    }

    /// # Safety
    /// `p` выдан [`SharedHeap::alloc`] и ещё не возвращён.
    unsafe fn dealloc(&self, p: *mut u8) {
        // SAFETY: контракт вызывающего.
        self.with(|h| unsafe { h.dealloc(p) });
    }
}

/// Ждёт и занимает `locked`; ожидание попадает в счёт кучи.
fn lock(locked: &AtomicBool) {
    let take = || {
        locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    };
    if !take() {
        let timer = Timer::start(Op::HeapWait);
        while !take() {
            core::hint::spin_loop();
        }
        timer.stop();
    }
}

/// Куча с учётом занятого объёма: счётчики `heap_used` и `heap_peak` показывают,
/// возвращается ли память после соединений (этап 6).
///
/// Перед кучей (`wsos_heap`: постоянное время, одна блокировка на все ядра) —
/// списки свободных блоков по классам размера, степени двойки от 16 байт до
/// 64 КиБ: короткоживущие объекты сети и системных вызовов (заголовки,
/// буферы, `Vec`) берутся и возвращаются без общей блокировки. Класс держит свободных блоков не больше
/// [`class_cache_limit`] байт, лишнее возвращается в кучу; эти байты входят
/// в занятое для [`heap_allows`] (`heap_cached`).
struct CountingHeap {
    heap: SharedHeap,
    classes: [ClassList; CLASSES],
}

const CLASS_MIN_SHIFT: u32 = 4;
const CLASS_MAX_SHIFT: u32 = 16;
const CLASSES: usize = (CLASS_MAX_SHIFT - CLASS_MIN_SHIFT + 1) as usize;
/// Выравнивание блоков классов (больше — мимо классов).
const CLASS_ALIGN: usize = 16;

/// Свободные блоки одного класса: односвязный список внутри самих блоков.
/// Память выделяют все ядра (на других — вызовы программ, `user::fast`), но не
/// обработчики прерываний: те зависли бы на блокировке, которую держит
/// прерванный ими код (`interrupts::heap_in_irq`).
struct ClassList {
    locked: AtomicBool,
    head: core::cell::UnsafeCell<*mut u8>,
    bytes: core::cell::UnsafeCell<usize>,
}

// SAFETY: поля за `locked`.
unsafe impl Sync for ClassList {}

impl ClassList {
    const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
            head: core::cell::UnsafeCell::new(core::ptr::null_mut()),
            bytes: core::cell::UnsafeCell::new(0),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut *mut u8, &mut usize) -> R) -> R {
        lock(&self.locked);
        // SAFETY: под `locked`.
        let r = unsafe { f(&mut *self.head.get(), &mut *self.bytes.get()) };
        self.locked.store(false, Ordering::Release);
        r
    }
}

/// Класс размера для `layout` или `None` (большой или с крупным выравниванием).
fn size_class(layout: Layout) -> Option<usize> {
    if layout.align() > CLASS_ALIGN || layout.size() > 1 << CLASS_MAX_SHIFT {
        return None;
    }
    let size = layout.size().max(1 << CLASS_MIN_SHIFT).next_power_of_two();
    Some((size.trailing_zeros() - CLASS_MIN_SHIFT) as usize)
}

/// Сколько кучи на самом деле занимает выделение (FAILURES Я4): блок класса —
/// весь класс (степень двойки), а не запрошенный размер; учёт по запрошенному
/// занижал занятое, и запас ядра кончался раньше, чем видел `heap_allows`.
/// Заголовок блока кучи — тоже занятое.
fn accounted(layout: Layout) -> u64 {
    let size = size_class(layout).map_or(layout.size(), |c| class_layout(c).size());
    wsos_heap::cost(size) as u64
}

fn class_layout(class: usize) -> Layout {
    // SAFETY: степень двойки до 64 КиБ, выравнивание 16.
    unsafe { Layout::from_size_align_unchecked(1 << (class as u32 + CLASS_MIN_SHIFT), CLASS_ALIGN) }
}

/// Сколько байт свободных блоков держит один класс: 1/256 кучи, от 64 КиБ до
/// 1 МиБ (на всех классах — до 5% кучи).
fn class_cache_limit() -> usize {
    ((heap_size() / 256) as usize).clamp(64 * 1024, 1024 * 1024)
}

/// Сколько блоков [`CountingHeap::reclaim`] вернёт за раз. Классы от 512 байт
/// помещаются целиком при любом [`class_cache_limit`].
const RECLAIM_BLOCKS: usize = 4096;

impl CountingHeap {
    /// Свободный блок класса `c` из списка.
    fn pop(&self, c: usize) -> Option<*mut u8> {
        let size = accounted(class_layout(c)) as usize;
        let p = self.classes[c].with(|head, bytes| {
            let p = *head;
            if !p.is_null() {
                // SAFETY: в начале свободного блока — указатель на следующий.
                *head = unsafe { p.cast::<*mut u8>().read() };
                *bytes -= size;
            }
            p
        });
        if p.is_null() {
            return None;
        }
        crate::metrics::HEAP_CACHED.sub(size as u64);
        Some(p)
    }

    /// Все свободные блоки классов — назад в кучу.
    #[cold]
    fn trim(&self) {
        for c in 0..CLASSES {
            while let Some(p) = self.pop(c) {
                // SAFETY: блок выделен с раскладкой класса и снят со списка.
                unsafe { self.heap.dealloc(p) };
            }
        }
    }

    /// Куча отказала: свободные блоки классов — назад в кучу, от крупных к
    /// мелким, и попытка после каждого класса. Иначе ядро паниковало бы от
    /// нехватки памяти, держа её свободной в списках.
    #[cold]
    fn reclaim(&self, layout: Layout) -> *mut u8 {
        let mut left = RECLAIM_BLOCKS;
        for c in (0..CLASSES).rev() {
            let before = left;
            while left > 0
                && let Some(p) = self.pop(c)
            {
                // SAFETY: блок выделен с раскладкой класса и снят со списка.
                unsafe { self.heap.dealloc(p) };
                left -= 1;
            }
            if left == before {
                continue;
            }
            let p = self.heap.alloc(layout);
            if !p.is_null() {
                crate::metrics::HEAP_RECLAIMS.inc();
                return p;
            }
        }
        core::ptr::null_mut()
    }
}

/// Память отчёта о сбое (`crash.rs`). Его пишет CPU 0 из паники или NMI, прервав
/// что угодно: замок кучи или списка кадров может держать прерванный код, и
/// обращение к ним зависло бы навсегда. Кадры берутся заранее
/// ([`crash_reserve`]), раздаются подряд и не возвращаются: за отчётом —
/// перезагрузка.
struct CrashMemory {
    /// Начало запаса в прямом отображении памяти (0 — запаса нет).
    start: AtomicU64,
    used: AtomicU64,
    /// CPU 0 пишет отчёт.
    active: AtomicBool,
}

/// На отчёт уходит около 60 КиБ, с повторами команд SCSI — до 100.
const CRASH_PAGES: u64 = 32;
static CRASH: CrashMemory = CrashMemory {
    start: AtomicU64::new(0),
    used: AtomicU64::new(0),
    active: AtomicBool::new(false),
};

impl CrashMemory {
    /// Выделять отсюда, а не из кучи: отчёт пишется, и это делает CPU 0.
    fn serves(&self) -> bool {
        self.active.load(Ordering::Relaxed) && crate::smp::cpu_now() == 0
    }

    fn holds(&self, at: u64) -> bool {
        let start = self.start.load(Ordering::Relaxed);
        start != 0 && (start..start + CRASH_PAGES * PAGE_SIZE).contains(&at)
    }

    /// Гонок нет: выделяет один CPU 0, и второй отчёт первый не прерывает.
    fn take(&self, layout: Layout) -> *mut u8 {
        let start = self.start.load(Ordering::Relaxed);
        let at = align_up(start + self.used.load(Ordering::Relaxed), layout.align() as u64);
        let end = at + layout.size() as u64;
        if end > start + CRASH_PAGES * PAGE_SIZE {
            return core::ptr::null_mut();
        }
        self.used.store(end - start, Ordering::Relaxed);
        at as *mut u8
    }
}

/// Откладывает память для отчёта о сбое; зовётся, когда известен его диск.
pub fn crash_reserve() {
    if CRASH.start.load(Ordering::Relaxed) == 0
        && let Some(phys) = alloc_frames(CRASH_PAGES)
    {
        CRASH.start.store(phys_to_virt(phys), Ordering::Relaxed);
    }
}

/// CPU 0 пишет отчёт о сбое: с `true` до `false` он не трогает кучу и список
/// кадров.
pub fn crash_mode(on: bool) {
    let reserved = CRASH.start.load(Ordering::Relaxed) != 0;
    CRASH.active.store(on && reserved, Ordering::Relaxed);
}

/// Кадр для буфера диска: при записи отчёта о сбое — из его запаса.
pub fn alloc_disk_frame() -> Option<u64> {
    if !CRASH.serves() {
        return alloc_frame();
    }
    let page = Layout::from_size_align(PAGE_SIZE as usize, PAGE_SIZE as usize).ok()?;
    let at = CRASH.take(page) as u64;
    if at == 0 { None } else { direct_phys(at, PAGE_SIZE) }
}

/// Возвращает кадр [`alloc_disk_frame`].
pub fn free_disk_frame(frame: u64) {
    if !CRASH.serves() && !CRASH.holds(phys_to_virt(frame)) {
        free_frame(frame);
    }
}

// SAFETY: блоки классов — блоки кучи с раскладкой класса; в список попадает
// только освобождённый блок, и отдаётся он один раз. Блоки запаса отчёта о
// сбое ([`CrashMemory`]) не пересекаются и в кучу не попадают.
unsafe impl GlobalAlloc for CountingHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if CRASH.serves() {
            return CRASH.take(layout);
        }
        #[cfg(debug_assertions)]
        crate::interrupts::heap_in_irq("alloc");
        let timer = Timer::start(Op::HeapAlloc);
        let class = size_class(layout);
        let ptr = class.and_then(|c| self.pop(c)).unwrap_or_else(|| {
            let layout = class.map_or(layout, class_layout);
            let slow = Timer::start(Op::HeapSlow);
            let p = self.heap.alloc(layout);
            slow.stop();
            if !p.is_null() {
                return p;
            }
            // Непрерывного места нет: кусок побольше, затем блоки классов.
            let more = (accounted(layout) + layout.align() as u64).max(PART_MIN / 2);
            let want = heap_size() + more;
            if more < PART_MIN && (heap_grow(want) || heap_grow_split(want)) {
                let p = self.heap.alloc(layout);
                if !p.is_null() {
                    return p;
                }
            }
            self.reclaim(layout)
        });
        if !ptr.is_null() {
            let used = crate::metrics::HEAP_USED.add_get(accounted(layout));
            crate::metrics::HEAP_PEAK.max(used);
        }
        timer.stop();
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if CRASH.serves() || CRASH.holds(ptr as u64) {
            return;
        }
        #[cfg(debug_assertions)]
        crate::interrupts::heap_in_irq("dealloc");
        let timer = Timer::start(Op::HeapFree);
        crate::metrics::HEAP_USED.sub(accounted(layout));
        match size_class(layout) {
            Some(c) => {
                let size = accounted(layout) as usize;
                let limit = class_cache_limit();
                let kept = self.classes[c].with(|head, bytes| {
                    if *bytes + size > limit {
                        return false;
                    }
                    // SAFETY: блок свободен и не меньше 16 байт.
                    unsafe { ptr.cast::<*mut u8>().write(*head) };
                    *head = ptr;
                    *bytes += size;
                    true
                });
                if kept {
                    crate::metrics::HEAP_CACHED.add(size as u64);
                } else {
                    // SAFETY: блок выделен с раскладкой класса.
                    unsafe { self.heap.dealloc(ptr) };
                }
            }
            // SAFETY: см. alloc.
            None => unsafe { self.heap.dealloc(ptr) },
        }
        timer.stop();
    }
}

/// Часть кучи, которую объекты программ занять не могут: сетевой стек,
/// сервер и SSH ядра продолжают работать, когда программа упёрлась в предел.
/// Пик кучи с Bun в тестах — около 7 МиБ.
pub const HEAP_HEADROOM: u64 = 4 * 1024 * 1024;

/// Запас ядра с учётом соединений входной точки (FAILURES Я4): ~24 КиБ кучи
/// на соединение; не меньше [`HEAP_HEADROOM`], не больше 1/8 кучи. Сверх
/// того — буферы отправки служебного порта ([`service_tx_reserve`]).
pub fn heap_headroom() -> u64 {
    let conns = crate::gateway::conns() as u64 * 24 * 1024;
    conns.min(heap_base() / 8).max(HEAP_HEADROOM) + service_tx_reserve()
}

/// Буферы отправки сокетов служебного порта (`server.rs`) при всех занятых
/// сразу. Они берутся из кучи по требованию (`config::TX_LAZY`) и на
/// простое в `HEAP_USED` не видны: без резерва программы занимают это место,
/// и под нагрузкой ядро выбирает свой запас целиком (`heap_low`, 503). С
/// постоянными буферами (`WSOS_NET_TX_LAZY=0`) они выделены при старте и уже
/// посчитаны.
pub fn service_tx_reserve() -> u64 {
    use crate::config::{ACCEPT_BACKLOG, BUILTIN_HTTP, MAX_CONNECTIONS, TCP_TX_BUFFER, TX_LAZY};
    if BUILTIN_HTTP && TX_LAZY {
        ((MAX_CONNECTIONS + ACCEPT_BACKLOG) * TCP_TX_BUFFER) as u64
    } else {
        0
    }
}

/// Свободной кучи меньше половины запаса ядра (программы в запас не
/// заходят — значит, его съело само ядро): входная точка отвечает 503 на
/// новые запросы, пока соединения не вернут память.
pub fn heap_low() -> bool {
    let used = crate::metrics::HEAP_USED
        .get()
        .saturating_add(crate::metrics::HEAP_CACHED.get());
    let want = used.saturating_add(heap_headroom() / 2);
    want > heap_size() && !heap_grow(want)
}

/// Предел большим буферам сокетов на доле `1 / share` кучи, занято из него
/// `out`, просят `len`: до доли начальной кучи — как есть, а дальше, до доли
/// предельной, — только пока программам остаётся ещё половина начальной.
pub fn heap_share_allows(out: usize, len: usize, share: u64) -> bool {
    let want = (out + len) as u64;
    want <= heap_base() / share
        || want <= heap_limit() / share && heap_allows(len as u64 + heap_base() / 2)
}

const ONE_IN: u64 = number(option_env!("WSOS_ALLOC_FAULTS"), 0);
/// С этого запроса отказы случайны ([`refuse_for_test`]).
const RANDOM_FROM: u64 = number(option_env!("WSOS_ALLOC_FAULTS_RANDOM"), u64::MAX);

const fn number(text: Option<&str>, unset: u64) -> u64 {
    match text {
        Some(n) => match u64::from_str_radix(n, 10) {
            Ok(n) => n,
            Err(_) => panic!("WSOS_ALLOC_FAULTS and WSOS_ALLOC_FAULTS_RANDOM are numbers"),
        },
        None => unset,
    }
}

/// Попыток дать программе страницу по обращению. При проверке отказов их
/// больше одной: отказ здесь завершает программу, а проверяются вызовы.
pub const FAULT_TRIES: u32 = if ONE_IN == 0 { 1 } else { 8 };

/// Проверка путей отказа (`WSOS_ALLOC_FAULTS=N`, `tools/test-sysfuzz.sh`):
/// примерно каждый N-й запрос памяти для программы отклоняется, как если бы
/// память кончилась. Без переменной функция пуста.
fn refuse_for_test() -> bool {
    static ASKED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
    if ONE_IN == 0 {
        return false;
    }
    // Перемешанный номер запроса: отказы не попадают всегда в одно место, но
    // идут почти через равные промежутки — иначе программа не запустилась бы.
    let asked = ASKED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let n = asked.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let refuse = if asked < RANDOM_FROM {
        (n >> 32).is_multiple_of(ONE_IN)
    } else {
        // Случайные бывают и подряд: отказ на возврате после отказа. Это
        // перемешивание splitmix64.
        let n = (n ^ (n >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let n = (n ^ (n >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (n ^ (n >> 31)).is_multiple_of(ONE_IN)
    };
    if refuse {
        crate::metrics::ALLOC_FAULTS.inc();
    }
    refuse
}

/// Можно ли выделить для программы ещё `bytes` кучи, не трогая запас ядра.
/// Проверяется перед созданием объектов по её запросу (сокеты, потоки,
/// узлы tmpfs, буферы вызовов); отказ — `ENOMEM`/`ENOBUFS`, а не паника.
/// Запрос, который поместился бы в класс, считается целым блоком класса, как
/// его посчитает само выделение ([`accounted`]).
pub fn heap_allows(bytes: u64) -> bool {
    if refuse_for_test() {
        return false;
    }
    let bytes = if bytes <= 1 << CLASS_MAX_SHIFT {
        bytes.max(1 << CLASS_MIN_SHIFT).next_power_of_two()
    } else {
        bytes
    };
    let bytes = usize::try_from(bytes)
        .ok()
        .filter(|&b| b <= 1 << 40)
        .map_or(u64::MAX, |b| wsos_heap::cost(b) as u64);
    heap_has(bytes)
}

/// То же служебному процессу SSH: ему — и половина запаса ядра.
pub fn heap_allows_service(bytes: u64) -> bool {
    heap_allows(bytes)
        || crate::metrics::HEAP_USED
            .get()
            .saturating_add(crate::metrics::HEAP_CACHED.get())
            .saturating_add(bytes.next_power_of_two())
            .saturating_add(heap_headroom() / 2)
            <= heap_size().min(heap_limit())
}

/// То же для ответа самого ядра и входной точки: ему — три четверти запаса.
/// Последняя четверть остаётся стеку: ниже половины входная точка отвечает
/// 503 ([`heap_low`]), и этому ответу тоже нужен буфер.
pub fn zeroed_answer(len: usize) -> Option<alloc::vec::Vec<u8>> {
    let used = crate::metrics::HEAP_USED
        .get()
        .saturating_add(crate::metrics::HEAP_CACHED.get());
    let want = used
        .saturating_add(wsos_heap::cost(len) as u64)
        .saturating_add(heap_headroom() / 4);
    if !heap_allows(len as u64) && want > heap_size() {
        return None;
    }
    zeroed(len)
}

/// То же для множества мелких выделений на `bytes` вместе: как одно большое
/// их округлять не нужно.
pub fn heap_allows_many(bytes: u64) -> bool {
    if refuse_for_test() {
        return false;
    }
    // Свободные блоки классов тоже считаются занятыми: отказывать из-за них
    // рано.
    heap_has(bytes) || {
        ALLOCATOR.trim();
        heap_has(bytes)
    }
}

fn heap_has(bytes: u64) -> bool {
    let want = crate::metrics::HEAP_USED
        .get()
        .saturating_add(crate::metrics::HEAP_CACHED.get())
        .saturating_add(bytes)
        .saturating_add(heap_headroom());
    want <= heap_limit() && (want <= heap_size() || heap_grow(want))
}

/// Проверка `heap-reclaim-test`: куча занята блоками по 64 и 32 КиБ до отказа,
/// один блок в 64 КиБ освобождён — он в списке класса, а не в куче. Запрос на
/// 32 КиБ обязан его получить.
#[cfg(feature = "heap-reclaim-test")]
pub fn heap_reclaim_for_test() -> bool {
    use alloc::alloc::{alloc, dealloc};
    let big = class_layout(CLASSES - 1);
    let small = class_layout(CLASSES - 2);
    // Занятые блоки — в списке через их же первые байты.
    let fill = |layout: Layout| {
        let mut head: *mut u8 = core::ptr::null_mut();
        loop {
            // SAFETY: раскладка класса не нулевая.
            let p = unsafe { alloc(layout) };
            if p.is_null() {
                return head;
            }
            // SAFETY: блок только что выделен, места под указатель хватает.
            unsafe { p.cast::<*mut u8>().write(head) };
            head = p;
        }
    };
    let drain = |mut head: *mut u8, layout: Layout| {
        while !head.is_null() {
            // SAFETY: блок из `fill`: в начале — следующий, раскладка та же.
            unsafe {
                let next = head.cast::<*mut u8>().read();
                dealloc(head, layout);
                head = next;
            }
        }
    };
    let bigs = fill(big);
    let smalls = fill(small);
    if bigs.is_null() {
        drain(smalls, small);
        return false;
    }
    // SAFETY: как в `drain`: первый блок списка освобождается один раз.
    let rest = unsafe {
        let next = bigs.cast::<*mut u8>().read();
        dealloc(bigs, big);
        next
    };
    // SAFETY: раскладка класса не нулевая.
    let got = unsafe { alloc(small) };
    if !got.is_null() {
        // SAFETY: блок только что выделен с этой раскладкой.
        unsafe { dealloc(got, small) };
    }
    drain(smalls, small);
    drain(rest, big);
    !got.is_null()
}

/// Проверка там же: куча растёт до предела, оставляя машине свободную
/// память, а пустая отдаёт взятое до последнего кадра.
#[cfg(feature = "heap-reclaim-test")]
pub fn heap_growth_for_test() -> bool {
    use alloc::alloc::{alloc, dealloc};
    let layout = class_layout(CLASSES - 1);
    let (total, before) = usage();
    let mut head: *mut u8 = core::ptr::null_mut();
    while heap_allows(layout.size() as u64) {
        // SAFETY: раскладка класса не нулевая.
        let p = unsafe { alloc(layout) };
        if p.is_null() {
            break;
        }
        // SAFETY: блок только что выделен, места под указатель хватает.
        unsafe { p.cast::<*mut u8>().write(head) };
        head = p;
    }
    let (grown, left) = (heap_size(), usage().1);
    while !head.is_null() {
        // SAFETY: в начале блока — следующий; каждый возвращается один раз.
        unsafe {
            let next = head.cast::<*mut u8>().read();
            dealloc(head, layout);
            head = next;
        }
    }
    heap_shrink();
    log!(
        "test",
        "heap-reclaim-test: heap {} KiB grew to {} of {} KiB, {} KiB left free; after: heap {} KiB, frames {before} -> {}",
        heap_base() >> 10,
        grown >> 10,
        heap_limit() >> 10,
        left >> 10,
        heap_size() >> 10,
        usage().1
    );
    grown > heap_base()
        && grown <= heap_limit()
        && left >= total / HEAP_GROW_FLOOR
        && heap_size() == heap_base()
        && usage().1 == before
}

/// Проверка там же: отображение окна, которое вместе с защитной страницей
/// заходит во вторые 2 МиБ, возвращает все кадры, с таблицами 1-го уровня.
#[cfg(feature = "heap-reclaim-test")]
pub fn window_tables_for_test() -> bool {
    let pass = || map_stack(512).map(|top| unmap_stack(top, 512)).is_some();
    // Первый проход создаёт верхние таблицы окна: они остаются.
    let first = pass();
    let before = usage().1;
    first && pass() && usage().1 == before
}

/// Обнулённый буфер из кучи для программы: `None`, если он не помещается
/// вне запаса ядра или куча раздроблена (выделение без паники).
pub fn try_zeroed(len: usize) -> Option<alloc::vec::Vec<u8>> {
    if !heap_allows(len as u64) {
        return None;
    }
    zeroed(len)
}

fn zeroed(len: usize) -> Option<alloc::vec::Vec<u8>> {
    let mut v = alloc::vec::Vec::new();
    v.try_reserve_exact(len).ok()?;
    v.resize(len, 0);
    Some(v)
}

/// Место ещё для `extra` элементов в векторе, который растёт по запросу
/// программы (области памяти, дескрипторы, подписки epoll): `false`, если
/// рост задел бы запас ядра или куча раздроблена. Без паники.
pub fn try_grow<T>(v: &mut alloc::vec::Vec<T>, extra: usize) -> bool {
    if v.capacity() - v.len() >= extra {
        return true;
    }
    // Vec удваивает ёмкость: столько и может понадобиться.
    let want = v
        .len()
        .saturating_add(extra)
        .max(v.capacity().saturating_mul(2));
    heap_allows(want.saturating_mul(core::mem::size_of::<T>()) as u64) && v.try_reserve(extra).is_ok()
}

/// Пустой вектор ёмкостью `n` без паники (см. `try_grow`).
pub fn try_with_capacity<T>(n: usize) -> Option<alloc::vec::Vec<T>> {
    let mut v = alloc::vec::Vec::new();
    if !heap_allows(n.saturating_mul(core::mem::size_of::<T>()) as u64) {
        return None;
    }
    v.try_reserve_exact(n).ok()?;
    Some(v)
}

static PHYS_OFFSET: AtomicU64 = AtomicU64::new(0);

/// Свободные физические диапазоны `[start, end)` и курсор выделения кадров.
struct Frames {
    ranges: [(u64, u64); MAX_RANGES],
    len: usize,
    index: usize,
    next: u64,
}

/// Конец верхнего диапазона памяти: все кадры — ниже. Для драйверов
/// устройств, чей адрес DMA короче 64 бит.
pub fn top() -> u64 {
    TOP.load(Ordering::Relaxed)
}

static TOP: AtomicU64 = AtomicU64::new(0);

static FRAMES: IrqMutex<Frames> = IrqMutex::new(
    "frames",
    Frames {
        ranges: [(0, 0); MAX_RANGES],
        len: 0,
        index: 0,
        next: 0,
    },
);

/// Сброс TLB здесь; остальные ядра сбросят своё на ближайшем переходе.
fn flush_all() {
    crate::user::speculation::tables_changed();
    x86_64::instructions::tlb::flush_all();
}

fn flush(at: VirtAddr) {
    crate::user::speculation::tables_changed();
    x86_64::instructions::tlb::flush(at);
}

/// Изменения таблиц страниц ядра (отображение MMIO) идут по одному.
static PAGING: IrqMutex<()> = IrqMutex::new("paging", ());

/// Создаёт все записи верхней половины таблицы 4-го уровня (пустые таблицы
/// 3-го уровня). Адресные пространства процессов копируют эти записи, поэтому
/// всё, что ядро отображает позже, видно и в процессах. 1 МиБ на 256 таблиц.
pub fn prefill_kernel_half() {
    let paging = PAGING.lock();
    KERNEL_PML4.store(Cr3::read().0.start_address().as_u64(), Ordering::Relaxed);
    let mut table = page_table(&paging);
    choose_mmio_window(&mut table);
    choose_scatter_window(&table);
    let l4 = table.level_4_table_mut();
    // Нижняя половина — программам. Загрузчик оставил там свой код перехода:
    // исполняемый, а его кадры ядро раздаёт как обычную память.
    for i in 0..256 {
        l4[i].set_unused();
    }
    let mut created = 0;
    for i in 256..512 {
        if l4[i].is_unused() {
            let frame = alloc_frames(1).expect("no memory for kernel page tables");
            // SAFETY: кадр новый, доступен через отображение памяти.
            unsafe {
                core::ptr::write_bytes(phys_to_virt(frame) as *mut u8, 0, PAGE_SIZE as usize)
            };
            l4[i].set_addr(
                PhysAddr::new(frame),
                PageTableFlags::PRESENT | PageTableFlags::WRITABLE,
            );
            created += 1;
        }
    }
    flush_all();
    log!(
        "mem",
        "kernel half: {created} level 3 tables created for sharing with processes"
    );
}

/// Сколько страниц образа ядра защищено в отображении физической памяти и
/// сколько страниц по 2 МиБ ради этого разбито ([`protect_kernel_image`]).
pub struct Protected {
    pub pages: u64,
    pub split: u64,
}

/// Снимает право записи с кадров образа ядра, которые сам образ отображает
/// только для чтения (код, `.rodata`, `GNU_RELRO`), во втором их адресе —
/// отображении всей физической памяти. Загрузчик отображает её страницами
/// по 2 МиБ с `WRITABLE | NO_EXECUTE`, и без этого запись в код ядра шла бы
/// через второй адрес мимо `CR0.WP`. Затронутые страницы по 2 МиБ разбиваются на 4 КиБ.
///
/// Страницы образа берутся из заголовков ELF ядра (`kernel_addr`), их кадры и
/// права — из таблиц страниц: загрузчик мог скопировать сегмент в другие
/// кадры. До запуска остальных ядер: TLB сбрасывается только здесь.
pub fn protect_kernel_image(boot_info: &BootInfo) -> Result<Protected, &'static str> {
    let elf = phys_to_virt(boot_info.kernel_addr) as *const u8;
    let len = boot_info.kernel_len as usize;
    // SAFETY: файл ELF ядра загрузчик оставил в памяти (`kernel_addr`,
    // `kernel_len`), она отображена по смещению и не освобождается.
    let file = unsafe { core::slice::from_raw_parts(elf, len) };
    let u16_at = |o: usize| file.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let u32_at = |o: usize| file.get(o..o + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap_or([0; 4])));
    let u64_at = |o: usize| file.get(o..o + 8).map(|b| u64::from_le_bytes(b.try_into().unwrap_or([0; 8])));
    if file.get(..4) != Some(b"\x7fELF".as_slice()) || file.get(4) != Some(&2) {
        return Err("kernel ELF header not found");
    }
    // ET_DYN — образ сдвинут на `kernel_image_offset`, ET_EXEC — нет.
    let offset = match u16_at(16) {
        Some(3) => boot_info.kernel_image_offset,
        Some(2) => 0,
        _ => return Err("kernel ELF of an unknown type"),
    };
    let (phoff, phsize, phnum) = match (u64_at(0x20), u16_at(0x36), u16_at(0x38)) {
        (Some(o), Some(s), Some(n)) if s >= 56 => (o as usize, s as usize, n as usize),
        _ => return Err("bad kernel ELF program headers"),
    };
    let paging = PAGING.lock();
    let mut table = page_table(&paging);
    let mut frames: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    for i in 0..phnum {
        let h = phoff + i * phsize;
        // PT_LOAD и PT_GNU_RELRO.
        if !matches!(u32_at(h), Some(1 | 0x6474_e552)) {
            continue;
        }
        let (Some(vaddr), Some(memsz)) = (u64_at(h + 0x10), u64_at(h + 0x28)) else {
            return Err("bad kernel ELF program header");
        };
        let start = (offset + vaddr) & !(PAGE_SIZE - 1);
        let end = (offset + vaddr + memsz).next_multiple_of(PAGE_SIZE);
        KERNEL_IMAGE_END.fetch_max(end, Ordering::Relaxed);
        for virt in (start..end).step_by(PAGE_SIZE as usize) {
            if let x86_64::structures::paging::mapper::TranslateResult::Mapped { frame, flags, .. } =
                table.translate(VirtAddr::new(virt))
                && !flags.contains(PageTableFlags::WRITABLE)
            {
                let phys = frame.start_address().as_u64() & !(PAGE_SIZE - 1);
                if !frames.contains(&phys) {
                    frames.push(phys);
                }
            }
        }
    }
    let mut done = Protected { pages: 0, split: 0 };
    for &phys in &frames {
        protect_alias(&mut table, phys, &mut done)?;
    }
    flush_all();
    Ok(done)
}

/// Снимает право записи с кадра в отображении физической памяти.
fn protect_alias(table: &mut OffsetPageTable<'static>, phys: u64, done: &mut Protected) -> Result<(), &'static str> {
    let virt = VirtAddr::new(phys_to_virt(phys));
    let l4 = table.level_4_table_mut();
    let e4 = &l4[virt.p4_index()];
    if e4.is_unused() {
        return Err("physical mapping without a level 3 table");
    }
    // SAFETY: таблицы страниц ядра — в кадрах, отображённых по смещению;
    // меняются только под PAGING (взят выше).
    let l3 = unsafe { &mut *(phys_to_virt(e4.addr().as_u64()) as *mut PageTable) };
    let e3 = &l3[virt.p3_index()];
    if e3.is_unused() || e3.flags().contains(PageTableFlags::HUGE_PAGE) {
        return Err("physical mapping in 1 GiB pages");
    }
    // SAFETY: как выше.
    let l2 = unsafe { &mut *(phys_to_virt(e3.addr().as_u64()) as *mut PageTable) };
    let e2 = &mut l2[virt.p2_index()];
    if e2.is_unused() {
        return Err("kernel frame outside the physical mapping");
    }
    if e2.flags().contains(PageTableFlags::HUGE_PAGE) {
        let base = e2.addr().as_u64();
        // Бит PAT большой страницы (12) лёг бы в адрес: загрузчик его не ставит.
        if base & ((1 << 21) - 1) != 0 {
            return Err("physical mapping with PAT bits");
        }
        let flags = e2.flags() - PageTableFlags::HUGE_PAGE;
        let new = alloc_frames(1).ok_or("no memory for a page table")?;
        // SAFETY: кадр новый, отображён по смещению.
        let l1 = unsafe { &mut *(phys_to_virt(new) as *mut PageTable) };
        for (i, e) in l1.iter_mut().enumerate() {
            e.set_addr(PhysAddr::new(base + i as u64 * PAGE_SIZE), flags);
        }
        e2.set_addr(
            PhysAddr::new(new),
            PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE,
        );
        flush(VirtAddr::new(virt.as_u64() & !((1 << 21) - 1)));
        done.split += 1;
    }
    // SAFETY: как выше; e2 — теперь таблица 1-го уровня.
    let l1 = unsafe { &mut *(phys_to_virt(e2.addr().as_u64()) as *mut PageTable) };
    let e1 = &mut l1[virt.p1_index()];
    e1.set_flags(e1.flags() - PageTableFlags::WRITABLE);
    flush(virt);
    done.pages += 1;
    Ok(())
}

/// Закрывает от записи страницы данных образа ядра `[at, at + size)` — по
/// обоим адресам. До запуска остальных ядер: TLB сбрасывается только здесь.
pub fn seal(at: u64, size: u64) -> Result<(), &'static str> {
    let paging = PAGING.lock();
    let mut table = page_table(&paging);
    let mut done = Protected { pages: 0, split: 0 };
    for virt in (at..at + size).step_by(PAGE_SIZE as usize) {
        let entry = leaf(virt).ok_or("not mapped in 4 KiB pages")?;
        // SAFETY: запись таблицы ядра меняется под PAGING, страница — данные
        // образа, писать в неё больше некому.
        let phys = unsafe {
            *entry &= !PageTableFlags::WRITABLE.bits();
            *entry & LEAF_ADDRESS
        };
        protect_alias(&mut table, phys, &mut done)?;
    }
    flush_all();
    Ok(())
}

/// Меняет право записи страницы ядра: проверка растяжек (`tripwire.rs`).
pub fn set_writable_for_test(at: u64, on: bool) {
    if let Some(entry) = leaf(at) {
        let bit = PageTableFlags::WRITABLE.bits();
        // SAFETY: намеренная порча в сборке проверки.
        unsafe { *entry = *entry & !bit | if on { bit } else { 0 } };
        flush(VirtAddr::new(at));
    }
}

const LEAF_ADDRESS: u64 = 0x000f_ffff_ffff_f000;

/// Запись 1-го уровня для `virt` в таблицах ядра; `None` — не отображён или
/// большой страницей.
fn leaf(virt: u64) -> Option<*mut u64> {
    let mut table = KERNEL_PML4.load(Ordering::Relaxed);
    for shift in [39, 30, 21] {
        // SAFETY: таблицы ядра доступны через отображение памяти и не
        // освобождаются.
        let e = unsafe { *(phys_to_virt(table) as *const u64).add((virt >> shift & 511) as usize) };
        let flags = PageTableFlags::from_bits_truncate(e);
        if !flags.contains(PageTableFlags::PRESENT) || flags.contains(PageTableFlags::HUGE_PAGE) {
            return None;
        }
        table = e & LEAF_ADDRESS;
    }
    // SAFETY: как выше.
    Some(unsafe { (phys_to_virt(table) as *mut u64).add((virt >> 12 & 511) as usize) })
}

/// Кадр страницы ядра и её права (запись, запрет исполнения) — для сверки.
/// Без блокировок: зовётся из прерывания; нет страницы 4 КиБ — нули.
pub fn rights(virt: u64) -> (u64, u64) {
    let Some(entry) = leaf(virt) else {
        return (0, 0);
    };
    // SAFETY: запись таблицы ядра, чтение одним словом.
    let e = unsafe { entry.read_volatile() };
    let kept = PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::USER_ACCESSIBLE | PageTableFlags::NO_EXECUTE;
    (e & LEAF_ADDRESS, e & kept.bits())
}

/// Страницы образа ядра без права записи ([`protect_kernel_image`]) и ещё
/// `[extra, extra + size)`, слитые в участки.
pub fn read_only_image(extra: u64, size: u64) -> [(u64, u64); crate::tripwire::MAX_RANGES] {
    let mut out = [(0, 0); crate::tripwire::MAX_RANGES];
    let mut n = 0;
    let base = kernel_base();
    let end = KERNEL_IMAGE_END.load(Ordering::Relaxed);
    for at in (base..end).step_by(PAGE_SIZE as usize) {
        let closed = leaf(at).is_some_and(|e| {
            // SAFETY: запись таблицы ядра.
            let e = unsafe { *e };
            e & PageTableFlags::PRESENT.bits() != 0 && e & PageTableFlags::WRITABLE.bits() == 0
        });
        if !closed && !(extra..extra + size).contains(&at) {
            continue;
        }
        if n > 0 && out[n - 1].1 == at {
            out[n - 1].1 = at + PAGE_SIZE;
        } else if n < out.len() {
            out[n] = (at, at + PAGE_SIZE);
            n += 1;
        }
    }
    out
}

/// Таблица 4-го уровня ядра (записана при `prefill_kernel_half`): на неё
/// переключается процессор, когда уничтожается текущее пространство процесса.
static KERNEL_PML4: AtomicU64 = AtomicU64::new(0);

pub fn kernel_pml4() -> x86_64::structures::paging::PhysFrame {
    x86_64::structures::paging::PhysFrame::containing_address(PhysAddr::new(
        KERNEL_PML4.load(Ordering::Relaxed),
    ))
}

/// Страницы таблицы ядра, доступные на запись и на исполнение сразу (W+X):
/// число страниц 4 КиБ и первые диапазоны. Права — с учётом всех уровней
/// (запись — если разрешена на каждом, исполнение — если ни на одном нет
/// NO_EXECUTE). Таких страниц быть не должно: запись в них — готовый код.
pub fn check_wx() {
    let _paging = PAGING.lock();
    let mut found = WxFound { pages: 0, first: [(0, 0); 4], ranges: 0 };
    // SAFETY: таблицы ядра доступны через отображение физической памяти и
    // под PAGING не меняются.
    unsafe { walk_wx(Cr3::read().0.start_address().as_u64(), 4, 0, true, false, &mut found) };
    if found.pages == 0 {
        log!("mem", "no writable and executable kernel pages");
        return;
    }
    log!(
        "mem",
        "WARNING: {} writable and executable kernel pages (4 KiB) in {} ranges, first: {:x?}",
        found.pages,
        found.ranges,
        &found.first[..found.ranges.min(4)]
    );
}

struct WxFound {
    pages: u64,
    /// Начало и длина в байтах первых диапазонов.
    first: [(u64, u64); 4],
    ranges: usize,
}

impl WxFound {
    fn add(&mut self, virt: u64, size: u64) {
        self.pages += size / PAGE_SIZE;
        if self.ranges > 0 && self.ranges <= 4 {
            let last = &mut self.first[self.ranges - 1];
            if last.0 + last.1 == virt {
                last.1 += size;
                return;
            }
        }
        if self.ranges < 4 {
            self.first[self.ranges] = (virt, size);
        }
        self.ranges += 1;
    }
}

/// Обход таблицы уровня `level` по физическому адресу `table`; `base` —
/// виртуальный адрес её первой записи.
///
/// # Safety
/// `table` — таблица страниц ядра, не меняющаяся во время обхода.
unsafe fn walk_wx(table: u64, level: u8, base: u64, writable: bool, nx: bool, found: &mut WxFound) {
    // SAFETY: контракт функции.
    let entries = unsafe { &*(phys_to_virt(table) as *const PageTable) };
    let span = 1u64 << (12 + 9 * (level as u32 - 1));
    for (i, e) in entries.iter().enumerate() {
        let flags = e.flags();
        if !flags.contains(PageTableFlags::PRESENT) {
            continue;
        }
        let mut virt = base + i as u64 * span;
        if level == 4 && i >= 256 {
            virt |= 0xffff_0000_0000_0000;
        }
        let w = writable && flags.contains(PageTableFlags::WRITABLE);
        let x = !(nx || flags.contains(PageTableFlags::NO_EXECUTE));
        if !w || !x {
            continue;
        }
        if level == 1 || flags.contains(PageTableFlags::HUGE_PAGE) {
            found.add(virt, span);
        } else {
            // SAFETY: таблица следующего уровня той же таблицы ядра.
            unsafe { walk_wx(e.addr().as_u64(), level - 1, virt, w, !x, found) };
        }
    }
}

pub fn phys_to_virt(phys: u64) -> u64 {
    PHYS_OFFSET.load(Ordering::Relaxed) + phys
}

/// Конец адресов, которые ядро раздаёт своим областям: последняя запись
/// таблицы 4-го уровня остаётся пустой.
pub const KERNEL_HALF_END: u64 = 0xffff_ff80_0000_0000;

/// Адрес, по которому загружен образ ядра: у каждой загрузки свой (KASLR).
static KERNEL_BASE: AtomicU64 = AtomicU64::new(0);
/// Конец образа ([`protect_kernel_image`]).
static KERNEL_IMAGE_END: AtomicU64 = AtomicU64::new(0);

pub fn remember_base(base: u64) {
    KERNEL_BASE.store(base, Ordering::Relaxed);
    log!("mem", "kernel base {base:#x}");
    if !crate::rng::has_hardware() {
        log!(
            "mem",
            "WARNING: no RDRAND on this CPU: the kernel base is random only by the timer"
        );
    }
}

pub fn kernel_base() -> u64 {
    KERNEL_BASE.load(Ordering::Relaxed)
}

/// Случайная свободная запись верхней половины таблицы 4-го уровня, кроме
/// последней ([`KERNEL_HALF_END`]).
fn free_level_4(free: impl Fn(usize) -> bool) -> Option<usize> {
    let count = (256..511).filter(|&i| free(i)).count() as u64;
    let nth = crate::rng::layout_u64().checked_rem(count)?;
    (256..511).filter(|&i| free(i)).nth(nth as usize)
}

/// Вид страницы, которой загрузчик отмечает: Secure Boot включён, ядро и
/// ramdisk сверены с подписанными суммами (`vendor/bootloader/uefi/src/verify.rs`).
const VERIFIED_BOOT: u32 = 0x8057_5301;
static SECURE_BOOT: AtomicBool = AtomicBool::new(false);

/// Строка о Secure Boot: лог загрузки и команда `boot`. Говорит загрузчик, а
/// не прошивка: это подсказка владельцу, не доказательство.
pub fn secure_boot_text() -> &'static str {
    if SECURE_BOOT.load(Ordering::Relaxed) {
        "secure boot: on, the loader checked the kernel and the ramdisk"
    } else {
        "secure boot: off, nothing checked the kernel of the image"
    }
}

pub fn init(boot_info: &'static BootInfo) {
    let offset = boot_info
        .physical_memory_offset
        .into_option()
        .expect("bootloader did not map physical memory");
    PHYS_OFFSET.store(offset, Ordering::Relaxed);
    log!("mem", "physical memory mapped at {offset:#x}");
    #[cfg(target_os = "none")]
    init_pat();

    let (mut usable, mut bootloader, mut other) = (0u64, 0u64, 0u64);
    for region in boot_info.memory_regions.iter() {
        let size = region.end - region.start;
        if region.kind == MemoryRegionKind::UnknownUefi(VERIFIED_BOOT) {
            SECURE_BOOT.store(true, Ordering::Relaxed);
        }
        match region.kind {
            MemoryRegionKind::Usable => usable += size,
            MemoryRegionKind::Bootloader => bootloader += size,
            _ => other += size,
        }
    }
    log!(
        "mem",
        "{} regions: usable {} KiB, bootloader {} KiB, other {} KiB",
        boot_info.memory_regions.len(),
        usable / 1024,
        bootloader / 1024,
        other / 1024
    );

    log!("boot", "{}", secure_boot_text());

    let mut frames = FRAMES.lock();
    collect_usable_ranges(boot_info, &mut frames);
    for &(start, end) in &frames.ranges[..frames.len] {
        log!(
            "mem",
            "usable {start:#012x}..{end:#012x} ({} KiB)",
            (end - start) / 1024
        );
    }

    // До вычета кучи: она тоже отдаётся устройствам.
    let top = frames.ranges[..frames.len].iter().map(|r| r.1).max();
    TOP.store(top.unwrap_or(0), Ordering::Relaxed);

    let largest = (0..frames.len)
        .max_by_key(|&i| frames.ranges[i].1 - frames.ranges[i].0)
        .expect("no usable memory");
    let (start, end) = frames.ranges[largest];
    let total: u64 = frames.ranges[..frames.len]
        .iter()
        .map(|&(s, e)| e - s)
        .sum();
    // Не больше половины наибольшего диапазона (остальное — кадрам программ),
    // но не меньше HEAP_MIN; выровнено по 1 МиБ.
    let heap = ((total / HEAP_SHARE)
        .clamp(HEAP_MIN, HEAP_MAX)
        .min((end - start) / 2)
        .max(HEAP_MIN))
        & !((1 << 20) - 1);
    assert!(
        end - start >= heap,
        "largest usable range is smaller than the heap"
    );
    HEAP_BASE.store(heap, Ordering::Relaxed);
    HEAP_BYTES.store(heap, Ordering::Relaxed);
    // Больше кусков, чем помещается в список, куча не получит: недостижимый
    // предел отнял бы память у программ и ничего не дал бы ядру.
    let limit = (total / HEAP_LIMIT_SHARE)
        .min(heap + PARTS as u64 * PART_MAX)
        .max(heap)
        & !((1 << 20) - 1);
    HEAP_LIMIT.store(limit, Ordering::Relaxed);
    crate::metrics::HEAP_SIZE.set(heap);
    frames.ranges[largest].0 = start + heap;

    // SAFETY: диапазон свободен по карте памяти, исключён из выделения кадров
    // и доступен через отображение физической памяти.
    unsafe {
        let at = phys_to_virt(start) as *mut u8;
        ALLOCATOR.heap.with(|h| h.add(at, heap as usize));
    }
    log!(
        "mem",
        "heap {} KiB at phys {start:#x}, grows to {} MiB (memory {} MiB)",
        heap / 1024,
        limit >> 20,
        total >> 20
    );

    // По байту на кадр — для склейки. Память выше `top` может отстоять далеко
    // (дыры карты): не больше 1/256 памяти машины, кадры за краем раздаются
    // без склейки. За байтами — по 8 байт на 2 МиБ для блоков программ
    // ([`parked`]).
    let marks = (TOP.load(Ordering::Relaxed) / PAGE_SIZE).min(total / 256);
    let marks = marks / BLOCK_FRAMES * BLOCK_FRAMES;
    let size = align_up(marks + marks / BLOCK_FRAMES * 8, PAGE_SIZE);
    let place = (0..frames.len)
        .filter(|&i| frames.ranges[i].1 - frames.ranges[i].0 > size)
        .max_by_key(|&i| frames.ranges[i].1);
    if let Some(i) = place {
        frames.ranges[i].1 -= size;
        let at = phys_to_virt(frames.ranges[i].1);
        // SAFETY: кадры только что исключены из свободных и доступны через
        // отображение памяти; ноль — «занят, и блок здесь не начинается».
        unsafe { core::ptr::write_bytes(at as *mut u8, 0, size as usize) };
        MARKS.store(at, Ordering::Relaxed);
        MARKED.store(marks, Ordering::Relaxed);
    }

    // Страницы ниже 1 МиБ для старта остальных ядер (`smp`): код в реальном
    // режиме и временные таблицы страниц. Берутся до первого выделения.
    for i in 0..frames.len {
        let (start, end) = frames.ranges[i];
        let take = LOW_PAGES * PAGE_SIZE;
        // Больше, чем нужно: диапазон не остаётся пустым.
        if start + take < end && start + take <= 0xA_0000 {
            frames.ranges[i].0 = start + take;
            LOW_FRAMES.store(start, Ordering::Relaxed);
            break;
        }
    }

    frames.index = 0;
    frames.next = frames.ranges[0].0;
    frames.publish();
}

/// Сколько страниц ниже 1 МиБ отложено для старта ядер.
pub const LOW_PAGES: u64 = 4;
static LOW_FRAMES: AtomicU64 = AtomicU64::new(0);

/// Отложенные страницы ниже 1 МиБ (физический адрес первой), если нашлись.
pub fn low_frames() -> Option<u64> {
    Some(LOW_FRAMES.load(Ordering::Relaxed)).filter(|&a| a != 0)
}

/// Свободные диапазоны из карты памяти, выровненные по страницам.
///
/// Карте загрузчика не верим на слово: регионы сортируются, пересекающиеся
/// и соседние сливаются (пересечение — предупреждение: без слияния кадр
/// выдался бы дважды), а части, которые карта одновременно называет и
/// свободными, и занятыми (зарезервированные, ACPI, загрузчик), из
/// свободных вырезаются. Лишние диапазоны сверх `MAX_RANGES` — в лог.
/// Нулевая страница пропускается, чтобы физический адрес 0 никогда не выдавался.
fn collect_usable_ranges(boot_info: &BootInfo, frames: &mut Frames) {
    let mut dropped = 0;
    let mut overlaps = 0;
    let mut conflicts = 0;
    for region in boot_info.memory_regions.iter() {
        if region.kind != MemoryRegionKind::Usable {
            continue;
        }
        let start = align_up(region.start.max(PAGE_SIZE), PAGE_SIZE);
        let end = region.end & !(PAGE_SIZE - 1);
        if start >= end {
            continue;
        }
        // Слияние — в `insert_range`; касание соседей пересечением не считается.
        if frames.ranges[..frames.len].iter().any(|r| r.0 < end && start < r.1) {
            overlaps += 1;
        }
        if !insert_range(frames, start, end) {
            dropped += 1;
        }
    }
    // Занятое по карте не выдаётся, даже если другой регион зовёт его свободным.
    for region in boot_info.memory_regions.iter() {
        if region.kind == MemoryRegionKind::Usable || region.start >= region.end {
            continue;
        }
        let cut_start = region.start & !(PAGE_SIZE - 1);
        let cut_end = align_up(region.end, PAGE_SIZE);
        let mut i = 0;
        while i < frames.len {
            let (start, end) = frames.ranges[i];
            if cut_end <= start || end <= cut_start {
                i += 1;
                continue;
            }
            conflicts += 1;
            let left = (start, cut_start.max(start));
            let right = (cut_end.min(end), end);
            remove_range(frames, i);
            if left.0 < left.1 {
                insert_range(frames, left.0, left.1);
                i += 1;
            }
            if right.0 < right.1 && !insert_range(frames, right.0, right.1) {
                dropped += 1;
            }
        }
    }
    if overlaps > 0 {
        log!(
            "mem",
            "WARNING: {overlaps} overlapping usable regions in the memory map: merged"
        );
    }
    if conflicts > 0 {
        log!(
            "mem",
            "WARNING: {conflicts} usable ranges overlap reserved regions: the reserved parts are left out"
        );
    }
    if dropped > 0 {
        log!(
            "mem",
            "WARNING: {dropped} usable ranges ignored (limit {MAX_RANGES})"
        );
    }
}

/// Вставляет диапазон по порядку начала. `false` — нет места.
/// Вставляет диапазон по порядку, сливая с пересекающимися и соседними.
/// Таблица полна — вытесняется наименьший диапазон, если новый больше: карта
/// UEFI приходит сотней мелких кусков, и раньше большой диапазон выше 4 ГиБ
/// (почти вся память машины) не попадал в первые 64 и терялся.
fn insert_range(frames: &mut Frames, start: u64, end: u64) -> bool {
    let at = frames.ranges[..frames.len].partition_point(|r| r.0 < start);
    if at > 0 && frames.ranges[at - 1].1 >= start {
        frames.ranges[at - 1].1 = frames.ranges[at - 1].1.max(end);
        merge_following(frames, at - 1);
        return true;
    }
    if at < frames.len && frames.ranges[at].0 <= end {
        frames.ranges[at].0 = start;
        frames.ranges[at].1 = frames.ranges[at].1.max(end);
        merge_following(frames, at);
        return true;
    }
    if frames.len >= MAX_RANGES {
        let size = |r: &(u64, u64)| r.1 - r.0;
        let (smallest, small) = frames.ranges[..frames.len]
            .iter()
            .enumerate()
            .min_by_key(|(_, r)| size(r))
            .map(|(i, r)| (i, size(r)))
            .expect("full table");
        if small >= end - start {
            return false;
        }
        // Отброшен наименьший: для счёта потерь — `false`.
        remove_range(frames, smallest);
        insert_range(frames, start, end);
        return false;
    }
    frames.ranges.copy_within(at..frames.len, at + 1);
    frames.ranges[at] = (start, end);
    frames.len += 1;
    true
}

/// Сливает диапазон `i` со следующими, которые он перекрывает или касается.
fn merge_following(frames: &mut Frames, i: usize) {
    while i + 1 < frames.len && frames.ranges[i + 1].0 <= frames.ranges[i].1 {
        frames.ranges[i].1 = frames.ranges[i].1.max(frames.ranges[i + 1].1);
        remove_range(frames, i + 1);
    }
}

fn remove_range(frames: &mut Frames, i: usize) {
    frames.ranges.copy_within(i + 1..frames.len, i);
    frames.len -= 1;
}

/// Выделяет `count` физически непрерывных кадров и возвращает физический адрес первого.
/// Сначала курсором, потом из освобождённых. Не поместилось нигде — курсор не
/// двигается (раньше он уходил в конец карты, и после неудачной загрузки
/// большого выпуска кадров не оставалось). Поместилось в одном из следующих
/// диапазонов — хвосты пропущенных уходят в свободные, а не теряются.
pub fn alloc_frames(count: u64) -> Option<u64> {
    let size = count.checked_mul(PAGE_SIZE)?;
    if let Some(start) = advance(size, PAGE_SIZE) {
        return Some(start);
    }
    // Поиск по всей памяти — частями: замок держит прерывания закрытыми.
    let mut from = 0;
    loop {
        let mut free = FREE.lock();
        free.settle();
        let run = free.buddy.take_run_from(&mut Physical, count, from);
        free.publish();
        match run {
            Run::Taken(frame) => return Some(frame * PAGE_SIZE),
            Run::More(next) => from = next,
            Run::None => return None,
        }
    }
}

/// `size` байт от курсора с адреса, кратного `align`.
fn advance(size: u64, align: u64) -> Option<u64> {
    let mut skipped = [(0u64, 0u64); MAX_RANGES + 1];
    let mut nskip = 0;
    let start = {
        let mut frames = FRAMES.lock();
        let from = |f: &Frames, i: usize| if i == f.index { f.next } else { f.ranges[i].0 };
        let i = (frames.index..frames.len).find(|&i| {
            align_up(from(&frames, i), align)
                .checked_add(size)
                .is_some_and(|e| e <= frames.ranges[i].1)
        })?;
        let start = align_up(from(&frames, i), align);
        for j in frames.index..=i {
            let (s, e) = (
                from(&frames, j),
                if j == i { start } else { frames.ranges[j].1 },
            );
            if s < e {
                skipped[nskip] = (s, e);
                nskip += 1;
            }
        }
        frames.index = i;
        frames.next = start + size;
        frames.publish();
        start
    };
    for &(s, e) in &skipped[..nskip] {
        free_range(s, e);
    }
    Some(start)
}

/// Возвращает `count` кадров, выделенных `alloc_frames` (неудачная загрузка
/// выпуска). Последнее выделение курсора откатывается целиком.
pub fn free_frames(start: u64, count: u64) {
    let size = count * PAGE_SIZE;
    {
        let mut frames = FRAMES.lock();
        if frames.index < frames.len
            && frames.next == start + size
            && frames.ranges[frames.index].0 <= start
        {
            frames.next = start;
            frames.publish();
            return;
        }
    }
    free_range(start, start + size);
}

/// Кадры `[start, end)` — в свободные блоками.
fn free_range(start: u64, end: u64) {
    // Порциями по наибольшему блоку: байт отмечается у каждого кадра, а
    // прерывания всё это время закрыты.
    const PART: u64 = 1 << buddy::MAX_ORDER;
    let (mut at, end) = (start / PAGE_SIZE, end / PAGE_SIZE);
    while at < end {
        let stop = (at / PART * PART + PART).min(end);
        let mut free = FREE.lock();
        let rest = free.buddy.free_range(&mut Physical, at, stop);
        for frame in rest..stop {
            free.push(frame * PAGE_SIZE);
        }
        free.publish();
        at = stop;
    }
}

/// Проверка `frag-test`: память курсора, кроме последних `keep` байт,
/// дробится через кадр — каждый второй держится, каждый первый уходит в
/// список одиночных. Непрерывных кусков больше `keep` не остаётся, как на
/// машине после долгой работы. Возвращает (удержано, отпущено) кадров.
#[cfg(feature = "frag-test")]
pub fn fragment_for_test(keep: u64) -> (u64, u64) {
    let (mut held, mut freed) = (0, 0);
    loop {
        let left: u64 = {
            let f = FRAMES.lock();
            (f.index..f.len)
                .map(|i| f.ranges[i].1 - if i == f.index { f.next } else { f.ranges[i].0 })
                .sum()
        };
        if left <= keep + 2 * PAGE_SIZE {
            break;
        }
        let (Some(_), Some(b)) = (alloc_frames(1), alloc_frames(1)) else {
            break;
        };
        free_frame(b);
        held += 1;
        freed += 1;
    }
    (held, freed)
}

/// Адрес байтов кадров для склейки (0 — их нет) и сколько кадров с нулевого
/// они описывают.
static MARKS: AtomicU64 = AtomicU64::new(0);
static MARKED: AtomicU64 = AtomicU64::new(0);

/// Память за списками свободных блоков; обращения — под локом [`FREE`].
struct Physical;

impl buddy::Frames for Physical {
    fn links(&self, frame: u64) -> (u64, u64) {
        // SAFETY: кадр свободен, ссылки в нём пишет только `set_links` под
        // тем же локом.
        unsafe { (phys_to_virt(frame * PAGE_SIZE) as *const (u64, u64)).read() }
    }

    fn set_links(&mut self, frame: u64, links: (u64, u64)) {
        // SAFETY: кадр свободен, больше к нему никто не обращается.
        unsafe { (phys_to_virt(frame * PAGE_SIZE) as *mut (u64, u64)).write(links) }
    }

    fn mark(&self, frame: u64) -> u8 {
        debug_assert!(frame < self.known());
        // SAFETY: `frame` в пределах байтов ([`buddy::Frames::known`]),
        // выделенных при старте навсегда.
        unsafe { ((MARKS.load(Ordering::Relaxed) + frame) as *const u8).read() }
    }

    fn set_mark(&mut self, frame: u64, mark: u8) {
        debug_assert!(frame < self.known());
        // SAFETY: как в `mark`.
        unsafe { ((MARKS.load(Ordering::Relaxed) + frame) as *mut u8).write(mark) }
    }

    fn known(&self) -> u64 {
        MARKED.load(Ordering::Relaxed)
    }
}

/// Столько одиночных кадров держится без склейки: программы отдают и берут
/// страницы непрерывно, и недавний кадр ещё в кэше процессора.
const HOT: u64 = 512;
/// Столько лишних кадров склеивается за раз: короткие промежутки с
/// запрещёнными прерываниями.
const SETTLE: u64 = 64;
/// Порядок страницы 2 МиБ.
const HUGE_ORDER: u32 = 9;
/// Кадров в ней.
const BLOCK_FRAMES: u64 = 1 << HUGE_ORDER;

/// Есть ли учёт для блоков программ по 2 МиБ.
pub fn has_blocks() -> bool {
    MARKED.load(Ordering::Relaxed) > 0
}

fn parked_at(block: u64) -> *mut u64 {
    let marked = MARKED.load(Ordering::Relaxed);
    let frame = block / PAGE_SIZE;
    assert!(frame < marked && frame.is_multiple_of(BLOCK_FRAMES));
    ((MARKS.load(Ordering::Relaxed) + marked) as *mut u64)
        .wrapping_add((frame / BLOCK_FRAMES) as usize)
}

/// Таблица страниц, отложенная для блока программы с адреса `block`
/// (`wsos_vmarea::tables`). Блок принадлежит одному пространству, и
/// обращаются к его ячейке под блокировкой этого пространства.
pub fn parked(block: u64) -> u64 {
    // SAFETY: ячейка в пределах учёта, выделенного при старте навсегда.
    unsafe { parked_at(block).read() }
}

pub fn park(block: u64, table: u64) {
    // SAFETY: как в `parked`.
    unsafe { parked_at(block).write(table) }
}

/// Непрерывные 2 МиБ для программы: только из свободного сверх запаса ядра и
/// в пределах учёта. Содержимое — прежнее.
pub fn alloc_block_user() -> Option<u64> {
    let size = BLOCK_FRAMES * PAGE_SIZE;
    let (total, free) = usage();
    if free < 3 * reserve_of(total) + size {
        return None;
    }
    let block = {
        let mut free = FREE.lock();
        let block = free.buddy.take(&mut Physical, HUGE_ORDER, buddy::MAX_ORDER);
        free.publish();
        block.map(|frame| frame * PAGE_SIZE)
    }
    .or_else(|| advance(size, size))?;
    if block / PAGE_SIZE >= MARKED.load(Ordering::Relaxed) {
        free_frames(block, BLOCK_FRAMES);
        return None;
    }
    Some(block)
}

/// Освобождённые кадры: недавние одиночные — односвязным списком (указатель на
/// следующий — в первых 8 байтах самого кадра, куча не нужна), остальные —
/// блоками.
struct FreeList {
    head: u64,
    len: u64,
    buddy: Buddy,
}

impl FreeList {
    fn push(&mut self, frame: u64) {
        // Кадр не из свободных: иначе его получили бы двое.
        buddy::release(&mut Physical, frame / PAGE_SIZE, 1);
        self.put(frame);
    }

    /// Уже свободный кадр — в список недавних.
    fn put(&mut self, frame: u64) {
        // SAFETY: кадр свободен; в него пишется ссылка на следующий свободный.
        unsafe { (phys_to_virt(frame) as *mut u64).write(self.head) };
        self.head = frame;
        self.len += 1;
    }

    fn pop(&mut self) -> Option<u64> {
        let frame = self.next()?;
        buddy::claim(&mut Physical, frame / PAGE_SIZE, 1);
        Some(frame)
    }

    /// Кадр из списка недавних; он остаётся свободным.
    fn next(&mut self) -> Option<u64> {
        if self.head == 0 {
            return None;
        }
        let frame = self.head;
        // SAFETY: кадр в списке свободных, в нём записан следующий.
        self.head = unsafe { (phys_to_virt(frame) as *const u64).read() };
        self.len -= 1;
        Some(frame)
    }

    /// До `count` одиночных кадров — в блоки. Кадры без байта остаются.
    fn merge(&mut self, count: u64) {
        let (mut kept, mut n) = ([0u64; SETTLE as usize], 0);
        for _ in 0..count.min(SETTLE) {
            let Some(frame) = self.next() else { break };
            if !self.buddy.insert(&mut Physical, frame / PAGE_SIZE, 0) {
                kept[n] = frame;
                n += 1;
            }
        }
        for &frame in &kept[..n] {
            self.put(frame);
        }
    }

    /// Все одиночные кадры — в блоки: нужна непрерывная память.
    fn settle(&mut self) {
        let mut before = u64::MAX;
        while self.len < before {
            before = self.len;
            self.merge(SETTLE);
        }
    }

    fn publish(&self) {
        BACK.store((self.len + self.buddy.len()) * PAGE_SIZE, Ordering::Relaxed);
        crate::metrics::FRAMES_FREE.set(self.len + self.buddy.len());
        crate::metrics::FRAMES_FREE_2M.set(self.buddy.blocks_of(HUGE_ORDER));
    }
}

static FREE: IrqMutex<FreeList> = IrqMutex::new(
    "free frames",
    FreeList {
        head: 0,
        len: 0,
        buddy: Buddy::new(),
    },
);

/// Один кадр: сначала из освобождённых, потом курсором. Свободный блок 2 МиБ
/// дробится последним.
pub fn alloc_frame() -> Option<u64> {
    let take = |most| {
        let mut free = FREE.lock();
        let frame = free.pop().or_else(|| {
            let frame = free.buddy.take(&mut Physical, 0, most)?;
            Some(frame * PAGE_SIZE)
        })?;
        free.publish();
        Some(frame)
    };
    take(HUGE_ORDER - 1)
        .or_else(|| advance(PAGE_SIZE, PAGE_SIZE))
        .or_else(|| take(buddy::MAX_ORDER))
}

fn reserve_of(total: u64) -> u64 {
    (total / 32).clamp(8 << 20, 32 << 20)
}

/// Память, которую программы не получают никогда, байт.
pub fn user_reserve() -> u64 {
    reserve_of(usage().0)
}

/// Память кончается: свободно меньше двух резервов ядра сверх самого
/// резерва. Отсюда процессам сверх их доли страниц больше не дают
/// (`apps::fair_pages`), остаток — тем, кто своей доли не выбрал.
pub fn is_tight() -> bool {
    let (total, free) = usage();
    free < 3 * reserve_of(total)
}

/// Столько памяти машины кэши диска оставляют свободной, пока растут сверх
/// своего предела, и до стольких её возвращают, когда занимают программы.
const CACHE_FLOOR: u64 = 4;
const CACHE_GIVE: u64 = 8;

/// Сколько страниц или порций оставить кэшу диска с очередью `ring`: без спроса
/// можно `base`, запись о каждой стоит куче `heap` байт. Пока свободна
/// четверть памяти, кэш растёт; меньше — понемногу возвращается к `base`:
/// освободить много разом значило бы надолго закрыть прерывания.
pub fn cache_keep<T>(ring: &mut alloc::collections::VecDeque<T>, base: usize, heap: usize) -> usize {
    /// Столько добавит одно чтение или запись до следующего вопроса.
    const STEP: usize = 1024;
    let now = ring.len();
    let (total, free) = usage();
    if free < 3 * reserve_of(total) {
        base / 8
    } else if now <= base {
        base
    } else if free > total / CACHE_FLOOR
        && heap_allows(heap_base() / 2)
        && ((now - base) * heap) as u64 <= heap_limit() / 4
        // Очередь — один массив: непрерывного места под вдвое больший может не
        // найтись, а обычный рост при этом роняет ядро.
        && (ring.capacity() - now > STEP
            || heap_allows((4 * now * core::mem::size_of::<T>()) as u64) && ring.try_reserve(STEP).is_ok())
    {
        now
    } else {
        base.max((now - now / 64).saturating_sub(128))
    }
}

/// Можно ли кэшу диска занять ещё столько: без него останется та же четверть.
pub fn cache_may_take(bytes: u64) -> bool {
    let (total, free) = usage();
    free.saturating_sub(bytes) > total / CACHE_FLOOR
}

/// Программы заняли память, которую держат выросшие кэши: пора отдавать.
pub fn caches_must_give() -> bool {
    let (total, free) = usage();
    free < total / CACHE_GIVE
}

/// Кадр для программы или её файлов (страница, таблица страниц, tmpfs):
/// последние кадры машины остаются ядру (FAILURES Я3) — DMA virtio, кэш и
/// фиксация тома не должны паниковать оттого, что программа съела память.
/// Резерв — 1/32 памяти, от 8 до 32 МиБ.
pub fn alloc_frame_user() -> Option<u64> {
    if refuse_for_test() {
        return None;
    }
    frame_above(1)
}

/// Проверка входа без памяти (tools/test-boot-unsaved.sh): через 20 с кадры для
/// программ кончаются и больше не появляются.
#[cfg(feature = "memory-out-test")]
pub fn run_out_for_test() {
    crate::executor::spawn(async {
        crate::timer::sleep_ms(20_000).await;
        let mut said = false;
        loop {
            let mut taken = 0u64;
            while alloc_frame_user().is_some() {
                taken += 1;
                if taken.is_multiple_of(10_000) {
                    crate::timer::sleep_ms(1).await;
                }
            }
            if !core::mem::replace(&mut said, true) {
                log!("test", "memory-out-test: no frames are left for programs");
            }
            crate::timer::sleep_ms(50).await;
        }
    });
}

/// То же служебному процессу SSH: ему — и половина резерва. Когда память
/// заняли программы, владелец должен войти и остановить лишнее; остальная
/// половина — по-прежнему только ядру.
pub fn alloc_frame_service() -> Option<u64> {
    frame_above(2)
}

/// Кадр, если свободным останется резерв, делённый на `part`.
fn frame_above(part: u64) -> Option<u64> {
    let (total, free) = usage();
    if free < reserve_of(total) / part + PAGE_SIZE {
        crate::metrics::FRAMES_RESERVE_REFUSED.inc();
        return None;
    }
    alloc_frame()
}

/// Возвращает кадр, выделенный `alloc_frame`. Кадр больше нигде не отображён.
pub fn free_frame(frame: u64) {
    let mut free = FREE.lock();
    free.push(frame);
    if free.len > HOT {
        free.merge(SETTLE);
    }
    free.publish();
}

/// Освобождение многих кадров разом (снятие пространства процесса): цепочка
/// собирается в самих кадрах, а при `Drop` уходит в свободные порциями по
/// [`SETTLE`] кадров на одну блокировку `FREE`.
pub struct FrameBatch {
    head: u64,
    len: u64,
}

impl FrameBatch {
    pub const fn new() -> Self {
        Self { head: 0, len: 0 }
    }

    /// Как [`free_frame`]: кадр больше нигде не отображён.
    pub fn free(&mut self, frame: u64) {
        // SAFETY: кадр свободен; в него пишется ссылка на следующий в цепочке.
        unsafe { (phys_to_virt(frame) as *mut u64).write(self.head) };
        self.head = frame;
        self.len += 1;
    }
}

impl Drop for FrameBatch {
    fn drop(&mut self) {
        if self.len == 0 {
            return;
        }
        let timer = Timer::start(Op::FrameFree);
        while self.len > 0 {
            let mut free = FREE.lock();
            for _ in 0..self.len.min(SETTLE) {
                let frame = self.head;
                // SAFETY: кадр цепочки свободен, в нём записан следующий.
                self.head = unsafe { (phys_to_virt(frame) as *const u64).read() };
                self.len -= 1;
                if free.len < HOT || !free.buddy.free(&mut Physical, frame / PAGE_SIZE, 0) {
                    free.push(frame);
                }
            }
            free.publish();
        }
        timer.stop();
    }
}

/// Память для программ, байт: (всего, свободно). «Всего» — вся доступная
/// ядру память из карты загрузчика; «свободно» — ещё не выделенная курсором
/// и освобождённые кадры (кучу ядра и кэш курсор уже выделил).
///
/// Без замков: спрашивают на каждую страницу программы и со всех ядер сразу.
pub fn usage() -> (u64, u64) {
    let [total, ahead, back] = [&TOTAL, &AHEAD, &BACK].map(|n| n.load(Ordering::Relaxed));
    (total, ahead + back)
}

/// Слагаемые [`usage`], байт: вся память, ещё не выделенная курсором
/// ([`Frames::publish`]) и освобождённая ([`FreeList::publish`]).
static TOTAL: AtomicU64 = AtomicU64::new(0);
static AHEAD: AtomicU64 = AtomicU64::new(0);
static BACK: AtomicU64 = AtomicU64::new(0);

impl Frames {
    /// Диапазоны или курсор изменились.
    fn publish(&self) {
        let sum = |of: &[(u64, u64)]| of.iter().map(|(s, e)| e - s).sum::<u64>();
        let ranges = &self.ranges[..self.len];
        TOTAL.store(sum(ranges), Ordering::Relaxed);
        let ahead = ranges.get(self.index).map_or(0, |r| r.1 - self.next + sum(&ranges[self.index + 1..]));
        AHEAD.store(ahead, Ordering::Relaxed);
    }
}

/// Таблица страниц ядра, видимая через отображение физической памяти.
/// Только под [`PAGING`]: `&mut` на таблицу должна быть одна на все ядра.
fn page_table(_paging: &IrqGuard<'_, ()>) -> OffsetPageTable<'static> {
    let (level_4, _) = Cr3::read();
    let offset = PHYS_OFFSET.load(Ordering::Relaxed);
    let table = phys_to_virt(level_4.start_address().as_u64()) as *mut PageTable;
    // SAFETY: CR3 указывает на действующую таблицу 4-го уровня, а вся физическая
    // память отображена по offset. Верхнюю половину меняют только под PAGING,
    // а он взят вызывающим, так что другой `&mut` на таблицу сейчас нет.
    unsafe { OffsetPageTable::new(&mut *table, VirtAddr::new(offset)) }
}

/// Физический адрес буфера, который целиком в прямом отображении памяти:
/// обход таблиц под [`PAGING`] не нужен, а диапазон физически непрерывен.
/// Там куча (буферы сетевых карт) и кадры (`blk::Frame`, страницы базы и
/// файлов): адрес спрашивают несколько раз на кадр сети и блок диска.
pub fn direct_phys(virt: u64, len: u64) -> Option<u64> {
    let phys = virt.checked_sub(PHYS_OFFSET.load(Ordering::Relaxed))?;
    let end = phys.checked_add(len)?;
    (end <= TOP.load(Ordering::Relaxed)).then_some(phys)
}

/// Физический адрес для виртуального, если страница отображена.
/// Под [`PAGING`]: драйвер на другом ядре (gve-ap) может спросить, пока CPU 0
/// отображает MMIO.
pub fn virt_to_phys(virt: u64) -> Option<u64> {
    if let Some(phys) = direct_phys(virt, 1) {
        return Some(phys);
    }
    let paging = PAGING.lock();
    page_table(&paging)
        .translate_addr(VirtAddr::new(virt))
        .map(|p| p.as_u64())
}

/// Отображена ли физическая память `[phys, phys + len)` прямым отображением
/// загрузчика: адрес из прошивки может быть каким угодно.
pub fn phys_mapped(phys: u64, len: usize) -> bool {
    let offset = PHYS_OFFSET.load(Ordering::Relaxed);
    let Some(last) = phys.checked_add((len as u64).saturating_sub(1)) else {
        return false;
    };
    if offset.checked_add(last).is_none() {
        return false;
    }
    let paging = PAGING.lock();
    let table = page_table(&paging);
    (phys / 4096..=last / 4096).all(|page| {
        let at = page * 4096;
        VirtAddr::try_new(offset + at)
            .ok()
            .and_then(|virt| table.translate_addr(virt))
            .is_some_and(|p| p.as_u64() == at)
    })
}

/// Отображает кадр `phys` на его же адрес, с исполнением и без записи: код
/// перехода в ядро выпуска (`chain.rs`) не теряет почву при смене таблицы.
/// Только до первой программы: нижняя половина адресов ещё пуста.
pub fn map_identity_code(phys: u64) -> Result<(), &'static str> {
    let paging = PAGING.lock();
    let mut table = page_table(&paging);
    let page = Page::<Size4KiB>::containing_address(VirtAddr::new(phys));
    let frame = PhysFrame::containing_address(PhysAddr::new(phys));
    // SAFETY: адрес в нижней половине, где ядро ничего не держит; кадр с
    // кодом больше не меняется.
    unsafe { table.map_to(page, frame, PageTableFlags::PRESENT, &mut AnyFrames) }
        .map_err(|_| "the handover code cannot be mapped")?
        .flush();
    Ok(())
}

/// Следующий свободный адрес в окне MMIO; 0 — окно ещё не выбрано.
static MMIO_NEXT: AtomicU64 = AtomicU64::new(0);

/// Отображает регион MMIO без кеширования и возвращает его виртуальный адрес.
///
/// Отображение физической памяти от загрузчика для MMIO не годится: оно
/// кешируемое (write-back), а запись в регистр устройства через кеш может до
/// устройства не дойти. Поэтому MMIO получает отдельное окно виртуальных адресов
/// в свободной записи таблицы 4-го уровня, со страницами без кеширования (UC).
/// Выбирает окно MMIO: случайную свободную запись верхней половины (нижняя, до
/// 0x7fff_ffff_ffff, отдана программам пользователя, как в Linux). Вызывается
/// до `prefill_kernel_half`, который занимает все остальные записи.
fn choose_mmio_window(table: &mut OffsetPageTable<'static>) {
    if MMIO_NEXT.load(Ordering::Relaxed) != 0 {
        return;
    }
    let index = free_level_4(|i| table.level_4_table()[i].is_unused())
        .expect("no free level 4 entry for the MMIO window");
    // Адрес верхней половины канонический: старшие биты повторяют бит 47.
    let base = 0xffff_0000_0000_0000 | ((index as u64) << 39);
    MMIO_NEXT.store(base, Ordering::Relaxed);
    log!("mem", "MMIO window at {base:#x}");
}

/// Окно [`map_scattered`]: следующий свободный адрес и конец (0 — окна нет).
static SCATTER_NEXT: AtomicU64 = AtomicU64::new(0);
static SCATTER_END: AtomicU64 = AtomicU64::new(0);

/// Своя запись таблицы 4-го уровня (512 ГиБ адресов) под [`map_scattered`],
/// случайная свободная. До `prefill_kernel_half`: после неё
/// свободных записей верхней половины нет.
fn choose_scatter_window(table: &OffsetPageTable<'static>) {
    if SCATTER_NEXT.load(Ordering::Relaxed) != 0 {
        return;
    }
    let mmio = (MMIO_NEXT.load(Ordering::Relaxed) >> 39) & 0x1ff;
    let free = |i: usize| i as u64 != mmio && table.level_4_table()[i].is_unused();
    let Some(index) = free_level_4(free) else {
        log!("mem", "WARNING: no free level 4 entry for the release window");
        return;
    };
    let base = 0xffff_0000_0000_0000 | ((index as u64) << 39);
    SCATTER_NEXT.store(base, Ordering::Relaxed);
    SCATTER_END.store(base + (1 << 39), Ordering::Relaxed);
    log!("mem", "release window at {base:#x}");
}

/// Страница 2 МиБ: [`map_scattered`] начинает каждое отображение с неё,
/// поэтому таблицы 1-го уровня ни с кем не делятся и уходят при
/// [`unmap_scattered`].
const SCATTER_ALIGN: u64 = 2 << 20;

/// Кадры для таблиц страниц окна: из освобождённых одиночных, как и сами
/// страницы, — непрерывная память для них не нужна.
struct AnyFrames;

// SAFETY: alloc_frame выдаёт каждый кадр не больше одного раза.
unsafe impl FrameAllocator<Size4KiB> for AnyFrames {
    fn allocate_frame(&mut self) -> Option<PhysFrame> {
        let phys = alloc_frame()?;
        // SAFETY: кадр только что выделен и доступен через отображение физической памяти.
        unsafe { (phys_to_virt(phys) as *mut u8).write_bytes(0, PAGE_SIZE as usize) };
        Some(PhysFrame::containing_address(PhysAddr::new(phys)))
    }
}

/// `pages` страниц подряд по виртуальному адресу над кадрами откуда угодно
/// (как `vmalloc` в Linux): выпуск в десятки МиБ не требует непрерывной
/// физической памяти, которой на долго работающей машине может не быть.
/// Адреса окна повторно не выдаются (512 ГиБ хватает на тысячи выпусков).
/// Другие ядра при [`unmap_scattered`] не прерываются: каждое загружает CR3
/// ядра, уходя из программы (`smp::queue`), а это сбрасывает и TLB, и кэш
/// верхних таблиц (глобальных страниц нет). Поэтому снимать отображение можно,
/// только когда процессов, чьи вызовы его читали, уже нет
/// (`swap::free_later`). `None` — не хватило кадров (всё
/// выделенное возвращено) или окно кончилось.
pub fn map_scattered(pages: u64) -> Option<u64> {
    map_window(pages, 0)
}

/// Стек ядра в `pages` страниц над кадрами откуда угодно; под ним — не
/// отображённая защитная страница, над ним до конца 2 МиБ — тоже ничего.
/// Переполнение стека — отказ страницы (а дальше — double fault на своём
/// стеке IST), а не тихая порча соседней памяти. Возвращает верх стека.
pub fn map_stack(pages: u64) -> Option<u64> {
    map_window(pages, 1).map(|bottom| bottom + pages * PAGE_SIZE)
}

/// Снимает стек [`map_stack`] (`top` и `pages` — как при выделении).
pub fn unmap_stack(top: u64, pages: u64) {
    unmap_scattered(top - pages * PAGE_SIZE, pages);
}

/// `pages` страниц окна после `guard` не отображённых; адрес первой
/// отображённой.
fn map_window(pages: u64, guard: u64) -> Option<u64> {
    let size = pages.checked_mul(PAGE_SIZE)?;
    if size == 0 {
        return None;
    }
    let paging = PAGING.lock();
    let start = SCATTER_NEXT.load(Ordering::Relaxed);
    let end = SCATTER_END.load(Ordering::Relaxed);
    let span = align_up(size.checked_add(guard * PAGE_SIZE)?, SCATTER_ALIGN);
    if start == 0 || end - start < span {
        return None;
    }
    SCATTER_NEXT.store(start + span, Ordering::Relaxed);
    let next = start + guard * PAGE_SIZE;
    let mut table = page_table(&paging);
    let flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE;
    for i in 0..pages {
        let page = Page::<Size4KiB>::containing_address(VirtAddr::new(next + i * PAGE_SIZE));
        let mapped = alloc_frame().and_then(|phys| {
            let frame = PhysFrame::containing_address(PhysAddr::new(phys));
            // SAFETY: адрес окна выдан впервые, кадр только что выделен.
            match unsafe { table.map_to(page, frame, flags, &mut AnyFrames) } {
                Ok(flush) => {
                    flush.flush();
                    Some(())
                }
                Err(_) => {
                    free_frame(phys);
                    None
                }
            }
        });
        if mapped.is_none() {
            unmap_locked(&mut table, next, i);
            return None;
        }
    }
    Some(next)
}

/// Снимает отображение [`map_scattered`] (`virt` и `pages` — как при
/// выделении): кадры страниц и таблицы 1-го уровня — назад. Срезов этой
/// памяти больше быть не должно.
pub fn unmap_scattered(virt: u64, pages: u64) {
    let paging = PAGING.lock();
    let mut table = page_table(&paging);
    unmap_locked(&mut table, virt, pages);
}

fn unmap_locked(table: &mut OffsetPageTable<'static>, virt: u64, pages: u64) {
    let mut batch = FrameBatch::new();
    for i in 0..pages {
        let page = Page::<Size4KiB>::containing_address(VirtAddr::new(virt + i * PAGE_SIZE));
        if let Ok((frame, flush)) = table.unmap(page) {
            flush.flush();
            batch.free(frame.start_address().as_u64());
        }
    }
    // Таблицы 1-го уровня отображения: каждая — только его (SCATTER_ALIGN).
    let end = virt + pages * PAGE_SIZE;
    // С начала её 2 МиБ: `virt` сдвинут защитной страницей (`map_stack`).
    for chunk in (virt & !(SCATTER_ALIGN - 1)..end).step_by(SCATTER_ALIGN as usize) {
        let v = VirtAddr::new(chunk);
        let l4 = table.level_4_table_mut();
        let e4 = &l4[v.p4_index()];
        if e4.is_unused() {
            continue;
        }
        // SAFETY: таблицы ядра отображены по смещению; меняются под PAGING.
        let l3 = unsafe { &mut *(phys_to_virt(e4.addr().as_u64()) as *mut PageTable) };
        let e3 = &l3[v.p3_index()];
        if e3.is_unused() {
            continue;
        }
        // SAFETY: как выше.
        let l2 = unsafe { &mut *(phys_to_virt(e3.addr().as_u64()) as *mut PageTable) };
        let e2 = &mut l2[v.p2_index()];
        if !e2.is_unused() && !e2.flags().contains(PageTableFlags::HUGE_PAGE) {
            batch.free(e2.addr().as_u64());
            e2.set_unused();
        }
    }
    flush_all();
    drop(batch);
}

/// MSR IA32_PAT: восемь типов памяти по байту; страница 4 КиБ выбирает
/// запись битами PAT (7), PCD (4) и PWT (3).
const MSR_PAT: u32 = 0x277;
/// Запись PAT для write-combining: бит PAT, без PCD и PWT. После сброса в
/// ней WB, и ни одно отображение ядра или загрузчика бит PAT не ставит.
const PAT_WC_INDEX: u64 = 4;
const PAT_TYPE_WC: u64 = 0x01;

/// Запись 4 таблицы PAT — write-combining (для окна LLQ карты ENA:
/// записи объединяются в пачки по 64 байта вместо отдельных некешируемых).
/// До запуска других ядер: они копируют PAT загрузочного (`smp`).
fn init_pat() {
    let mut msr = x86_64::registers::model_specific::Msr::new(MSR_PAT);
    // SAFETY: IA32_PAT есть на любом x86-64; запись 4 ничем не используется.
    let old = unsafe { msr.read() };
    let shift = PAT_WC_INDEX * 8;
    let new = (old & !(0xff << shift)) | (PAT_TYPE_WC << shift);
    if new != old {
        // SAFETY: как выше; TLB сбрасывается — старые записи типа не держат.
        unsafe { msr.write(new) };
        flush_all();
    }
    log!(
        "mem",
        "PAT {new:#018x} (entry {PAT_WC_INDEX} write-combining)"
    );
}

/// Физический адрес занимает 52 бита.
pub const PHYS_END: u64 = 1 << 52;

pub fn map_mmio(phys: u64, size: u64) -> u64 {
    map_mmio_as(phys, size, false)
}

/// Отображает регион устройства с write-combining (PAT, `init_pat`): только
/// для записи потоком, без чтения; порядок относительно последующей записи в
/// регистры устройства даёт `sfence`.
pub fn map_mmio_wc(phys: u64, size: u64) -> u64 {
    map_mmio_as(phys, size, true)
}

fn map_mmio_as(phys: u64, size: u64, wc: bool) -> u64 {
    let paging = PAGING.lock();
    let mut table = page_table(&paging);
    let mut frames = KernelFrames;

    choose_mmio_window(&mut table);

    let first = phys & !(PAGE_SIZE - 1);
    let pages = (phys + size - first).div_ceil(PAGE_SIZE);
    let virt_first = MMIO_NEXT.fetch_add(pages * PAGE_SIZE, Ordering::Relaxed);
    // Регистры устройства не исполняются: без NO_EXECUTE окно MMIO было бы
    // страницей ядра с записью и исполнением сразу.
    let flags = PageTableFlags::PRESENT
        | PageTableFlags::WRITABLE
        | PageTableFlags::NO_CACHE
        | PageTableFlags::WRITE_THROUGH
        | PageTableFlags::NO_EXECUTE;
    for i in 0..pages {
        let page = Page::<Size4KiB>::containing_address(VirtAddr::new(virt_first + i * PAGE_SIZE));
        let frame = PhysFrame::containing_address(PhysAddr::new(first + i * PAGE_SIZE));
        // SAFETY: адреса окна MMIO выдаются по одному разу, кадр — регион MMIO устройства.
        unsafe {
            table
                .map_to(page, frame, flags, &mut frames)
                .expect("failed to map MMIO page")
                .flush();
        }
        if wc {
            // Бит 7 у страницы 4 КиБ — PAT (`map_to` его не принимает: у
            // больших страниц это размер); PAT=1, PCD=0, PWT=0 — запись 4.
            let wc_flags = PageTableFlags::PRESENT
                | PageTableFlags::WRITABLE
                | PageTableFlags::HUGE_PAGE
                | PageTableFlags::NO_EXECUTE;
            // SAFETY: страница только что отображена выше.
            unsafe {
                table
                    .update_flags(page, wc_flags)
                    .expect("failed to set write-combining")
                    .flush();
            }
        }
    }
    let virt = virt_first + (phys - first);
    log!(
        "mem",
        "MMIO {phys:#x} (+{size:#x}) mapped {} at {virt:#x}",
        if wc { "write-combining" } else { "uncached" }
    );
    virt
}

/// Выдаёт обнулённые кадры для таблиц страниц.
struct KernelFrames;

// SAFETY: alloc_frames выдаёт каждый кадр не больше одного раза.
unsafe impl FrameAllocator<Size4KiB> for KernelFrames {
    fn allocate_frame(&mut self) -> Option<PhysFrame> {
        let phys = alloc_frames(1)?;
        // SAFETY: кадр только что выделен и доступен через отображение физической памяти.
        unsafe { (phys_to_virt(phys) as *mut u8).write_bytes(0, PAGE_SIZE as usize) };
        Some(PhysFrame::containing_address(PhysAddr::new(phys)))
    }
}

const fn align_up(value: u64, align: u64) -> u64 {
    value.saturating_add(align - 1) & !(align - 1)
}

/// Кадры и куча на хосте: `kernel-tests/tests/frames.rs`.
#[cfg(test)]
#[path = "memory/tests.rs"]
mod tests;
