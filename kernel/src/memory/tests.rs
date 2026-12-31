//! Проверки кадров и кучи на настоящих потоках. Карта памяти — с дырами и
//! пересечениями, область за ней — обычная память процесса. Каждый кадр
//! помечает владелец: выданный дважды, вне карты или тронутый чужим виден сразу.

use super::*;
use bootloader_api::info::{MemoryRegion, Optional};
use std::sync::atomic::AtomicU32;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::vec::Vec;

const MIB: u64 = 1 << 20;
const TOTAL: u64 = 512 * MIB;
const THREADS: u32 = 8;

/// xorshift64*: повторяемая случайность.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn map(regions: &[(u64, u64, MemoryRegionKind)]) -> BootInfo {
    let regions = regions.iter().map(|&(start, end, kind)| {
        let mut r = MemoryRegion::empty();
        (r.start, r.end, r.kind) = (start, end, kind);
        r
    });
    BootInfo::new(Vec::leak(regions.collect()).into())
}

struct Machine {
    /// Владелец каждого кадра; 0 — свободен.
    owners: Vec<AtomicU32>,
    /// Диапазоны, из которых раздаёт курсор.
    ranges: Vec<(u64, u64)>,
    /// Свободно после старта, байт.
    free: u64,
}

impl Machine {
    /// Кадры выданы: они из карты, ничьи и помечены.
    fn claim(&self, start: u64, count: u64, who: u32) {
        assert!(start != 0 && start.is_multiple_of(PAGE_SIZE), "frame {start:#x}");
        let end = start + count * PAGE_SIZE;
        assert!(
            self.ranges.iter().any(|r| r.0 <= start && end <= r.1),
            "frames {start:#x}..{end:#x} are outside the usable memory"
        );
        for at in (start..end).step_by(PAGE_SIZE as usize) {
            let was = self.owners[(at / PAGE_SIZE) as usize].swap(who, Ordering::AcqRel);
            assert_eq!(was, 0, "frame {at:#x} is given to {who} while {was} holds it");
            for word in [0, 1, 511] {
                // SAFETY: кадр выдан этому потоку, область процесса.
                unsafe { (phys_to_virt(at) as *mut u64).add(word).write_volatile(at ^ who as u64) };
            }
        }
    }

    /// Перед возвратом: пометки на месте.
    fn release(&self, start: u64, count: u64, who: u32) {
        for at in (start..start + count * PAGE_SIZE).step_by(PAGE_SIZE as usize) {
            for word in [0, 1, 511] {
                // SAFETY: кадр всё ещё у этого потока.
                let v = unsafe { (phys_to_virt(at) as *const u64).add(word).read_volatile() };
                assert_eq!(v, at ^ who as u64, "frame {at:#x} of {who} was written by someone else");
            }
            let was = self.owners[(at / PAGE_SIZE) as usize].swap(0, Ordering::AcqRel);
            assert_eq!(was, who, "owner of frame {at:#x}");
        }
    }
}

/// Машина только что загрузилась. Состояние ядра — статики, поэтому тесты идут
/// по одному, и каждый начинает с нетронутого курсора и пустых списков.
fn machine() -> (MutexGuard<'static, ()>, Machine) {
    static SERIAL: Mutex<()> = Mutex::new(());
    static MEMORY: OnceLock<u64> = OnceLock::new();
    let guard = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let base = *MEMORY.get_or_init(|| {
        let layout = Layout::from_size_align(TOTAL as usize, 4 * MIB as usize).unwrap();
        // SAFETY: размер не нулевой; память живёт до конца процесса.
        let base = unsafe { std::alloc::alloc_zeroed(layout) };
        assert!(!base.is_null());
        base as u64
    });
    *FRAMES.lock() = Frames { ranges: [(0, 0); MAX_RANGES], len: 0, index: 0, next: 0 };
    *FREE.lock() = FreeList { head: 0, len: 0, buddy: Buddy::new() };
    FREE.lock().publish();
    GROWN.with(|_, len| *len = 0);
    ALLOCATOR.heap.with(|h| *h = wsos_heap::Heap::new());
    for class in &ALLOCATOR.classes {
        class.with(|head, bytes| (*head, *bytes) = (core::ptr::null_mut(), 0));
    }
    crate::metrics::HEAP_USED.set(0);
    crate::metrics::HEAP_CACHED.set(0);

    use MemoryRegionKind::{Bootloader, UnknownBios, Usable};
    let mut info = map(&[
        (0, 0x9_f000, Usable),
        (0x9_f000, MIB, UnknownBios(2)),
        (MIB, 200 * MIB, Usable),
        (64 * MIB, 66 * MIB, Bootloader),
        (150 * MIB, 260 * MIB, Usable),
        (300 * MIB, 301 * MIB + 123, UnknownBios(2)),
        (260 * MIB, TOTAL, Usable),
    ]);
    info.physical_memory_offset = Optional::Some(base);
    init(Vec::leak(std::vec![info]).first().unwrap());
    let ranges = {
        let f = FRAMES.lock();
        f.ranges[..f.len].to_vec()
    };
    let m = Machine {
        owners: (0..TOTAL / PAGE_SIZE).map(|_| AtomicU32::new(0)).collect(),
        ranges,
        free: usage().1,
    };
    (guard, m)
}

/// Случайная карта: свободен ровно тот кадр, который целиком лежит в
/// свободном регионе и не задет ни одним занятым.
#[test]
fn usable_memory_is_the_map_without_reserved_parts() {
    const PAGES: u64 = 4000;
    for seed in 1..=2000u64 {
        let mut rng = Random(seed);
        // Мелких регионов много: таблица переполняется, и диапазоны вытесняются.
        let many = seed.is_multiple_of(2);
        let count = if many { 60 + rng.below(140) } else { 1 + rng.below(40) };
        let regions: Vec<_> = (0..count)
            .map(|_| {
                let start = rng.below(PAGES * PAGE_SIZE);
                let long = if many { 30 } else { 600 };
                let mut end = (start + rng.below(long * PAGE_SIZE)).min(PAGES * PAGE_SIZE);
                let mut start = start;
                if rng.below(4) != 0 {
                    start &= !(PAGE_SIZE - 1);
                    end &= !(PAGE_SIZE - 1);
                }
                let kind = if rng.below(3) == 0 { MemoryRegionKind::Bootloader } else { MemoryRegionKind::Usable };
                (start, end, kind)
            })
            .collect();
        let mut frames = Frames { ranges: [(0, 0); MAX_RANGES], len: 0, index: 0, next: 0 };
        collect_usable_ranges(&map(&regions), &mut frames);
        let ranges = &frames.ranges[..frames.len];
        for w in ranges.windows(2) {
            assert!(w[0].1 < w[1].0, "seed {seed}: ranges {w:x?} touch or are out of order");
        }
        let mut lost = 0;
        for page in 0..PAGES {
            let (at, end) = (page * PAGE_SIZE, (page + 1) * PAGE_SIZE);
            let usable = |r: &(u64, u64, MemoryRegionKind)| r.2 == MemoryRegionKind::Usable;
            let want = page != 0
                && regions.iter().any(|r| usable(r) && r.0 <= at && end <= r.1)
                && !regions.iter().any(|r| !usable(r) && r.0 < r.1 && r.0 < end && at < r.1);
            let given = ranges.iter().any(|r| r.0 <= at && end <= r.1);
            assert!(want || !given, "seed {seed}: frame {at:#x} is given out, the map reserves it");
            lost += u64::from(want && !given);
        }
        assert!(many || lost == 0, "seed {seed}: {lost} usable frames are lost");
    }
}

/// Кадр, пачка, непрерывный кусок и блок 2 МиБ сразу с нескольких ядер.
#[test]
fn no_frame_has_two_owners_under_load() {
    let (_serial, m) = machine();
    let m = &m;
    std::thread::scope(|s| {
        for who in 1..=THREADS {
            s.spawn(move || {
                let mut rng = Random(0x9E37_79B9 * who as u64);
                let mut held: Vec<(u64, u64)> = Vec::new();
                for _ in 0..60_000 {
                    let got = match rng.below(100) {
                        0..40 => alloc_frame().map(|f| (f, 1)),
                        40..50 => alloc_frame_user().map(|f| (f, 1)),
                        50..52 => {
                            let n = 1 + rng.below(700);
                            alloc_frames(n).map(|f| (f, n))
                        }
                        52..53 => {
                            let block = alloc_block_user();
                            assert!(block.is_none_or(|b| b.is_multiple_of(2 * MIB)));
                            block.map(|f| (f, BLOCK_FRAMES))
                        }
                        53..55 if !held.is_empty() => {
                            // Процесс завершился: много кадров одной пачкой.
                            let mut batch = FrameBatch::new();
                            for _ in 0..rng.below(300) {
                                let Some((at, n)) = held.pop() else { break };
                                m.release(at, n, who);
                                (0..n).for_each(|i| batch.free(at + i * PAGE_SIZE));
                            }
                            None
                        }
                        _ if !held.is_empty() => {
                            let i = rng.below(held.len() as u64) as usize;
                            let (at, n) = held.swap_remove(i);
                            m.release(at, n, who);
                            if n == 1 && rng.below(2) == 0 { free_frame(at) } else { free_frames(at, n) }
                            None
                        }
                        _ => None,
                    };
                    if let Some((at, n)) = got {
                        m.claim(at, n, who);
                        held.push((at, n));
                    }
                }
                for (at, n) in held {
                    m.release(at, n, who);
                    free_frames(at, n);
                }
            });
        }
    });
    assert_eq!(usage().1, m.free, "frames are lost or counted twice");
}

/// Память выбрана до последнего кадра: каждый выдан один раз, программы
/// остановились на резерве, отказ — без паники, а после возврата всё
/// собирается обратно в непрерывные куски.
#[test]
fn memory_runs_out_to_the_last_frame_and_comes_back() {
    let (_serial, m) = machine();
    let mut held = Vec::new();
    while let Some(f) = alloc_frame_user() {
        m.claim(f, 1, 1);
        held.push(f);
    }
    let left = usage().1;
    assert!((user_reserve()..user_reserve() + PAGE_SIZE).contains(&left), "{left} bytes left to the kernel");
    assert!(alloc_block_user().is_none() && is_tight() && caches_must_give());
    while let Some(f) = alloc_frame_service() {
        m.claim(f, 1, 1);
        held.push(f);
    }
    assert!(usage().1 >= user_reserve() / 2);
    while let Some(f) = alloc_frame() {
        m.claim(f, 1, 1);
        held.push(f);
    }
    assert_eq!((usage().1, held.len() as u64), (0, m.free / PAGE_SIZE));
    assert!(alloc_frame().is_none() && alloc_frames(1).is_none() && alloc_frames(u64::MAX).is_none());

    // Через кадр: непрерывных двух нет.
    held.sort_unstable();
    let (mut even, mut odd) = (Vec::new(), Vec::new());
    for f in held {
        if (f / PAGE_SIZE).is_multiple_of(2) { even.push(f) } else { odd.push(f) }
    }
    for &f in &even {
        m.release(f, 1, 1);
        free_frame(f);
    }
    assert_eq!(usage().1, even.len() as u64 * PAGE_SIZE);
    assert_eq!(alloc_frames(2), None, "two free frames never lie together here");
    let one = alloc_frames(1).expect("single frames are free");
    free_frames(one, 1);
    for &f in &odd {
        m.release(f, 1, 1);
        free_frame(f);
    }
    assert_eq!(usage().1, m.free);
    // Наибольший кусок карты — снова одним куском.
    let (start, end) = *m.ranges.iter().max_by_key(|r| r.1 - r.0).unwrap();
    let count = (end - start) / PAGE_SIZE;
    let run = alloc_frames(count).expect("the memory is whole again");
    m.claim(run, count, 1);
    m.release(run, count, 1);
    free_frames(run, count);
}

/// Куча ядра с нескольких ядер: блоки не пересекаются, куча растёт сверх
/// начального размера, а опустевшие куски возвращает машине.
#[test]
fn the_heap_grows_under_load_and_gives_the_memory_back() {
    let (_serial, m) = machine();
    std::thread::scope(|s| {
        for who in 1..=THREADS as u64 {
            s.spawn(move || {
                let mut rng = Random(0xD1B5_4A32 * who);
                let mut held: Vec<(*mut u8, Layout, u8)> = Vec::new();
                let mut bytes = 0;
                for turn in 0..40_000 {
                    // Вместе — больше начальной кучи (32 МиБ), но меньше предельной (63).
                    let room = if turn < 25_000 { 4 * MIB as usize + 512 * 1024 } else { MIB as usize };
                    if bytes < room && rng.below(3) != 0 {
                        let most = 1 << (4 + rng.below(14));
                        let size = 1 + rng.below(most) as usize;
                        let layout = Layout::from_size_align(size, 1 << rng.below(13)).unwrap();
                        // SAFETY: размер не нулевой.
                        let p = unsafe { ALLOCATOR.alloc(layout) };
                        assert!(!p.is_null(), "{} of {} bytes used", crate::metrics::HEAP_USED.get(), heap_size());
                        assert_eq!(p as usize % layout.align(), 0);
                        let mark = rng.next() as u8;
                        // SAFETY: блок только что выдан.
                        unsafe { p.write_bytes(mark, size) };
                        held.push((p, layout, mark));
                        bytes += size;
                    } else if !held.is_empty() {
                        let i = rng.below(held.len() as u64) as usize;
                        bytes -= give_back(held.swap_remove(i));
                    }
                }
                held.into_iter().for_each(|b| {
                    give_back(b);
                });
            });
        }
    });
    assert_eq!(crate::metrics::HEAP_USED.get(), 0, "the count of used bytes");
    assert!(heap_size() > heap_base(), "the heap never grew");
    heap_shrink();
    assert_eq!(heap_size(), heap_base(), "empty parts stay in the heap");
    for class in &ALLOCATOR.classes {
        class.with(|head, bytes| assert!(head.is_null() && *bytes == 0, "{bytes} bytes in an empty class"));
    }
    assert_eq!(usage().1, m.free);
}

fn give_back((p, layout, mark): (*mut u8, Layout, u8)) -> usize {
    // SAFETY: блок выдан с этой раскладкой и ещё не возвращён.
    unsafe {
        let whole = core::slice::from_raw_parts(p, layout.size()).iter().all(|&b| b == mark);
        assert!(whole, "a heap block of {} bytes was written by someone else", layout.size());
        ALLOCATOR.dealloc(p, layout);
    }
    layout.size()
}

/// Из выросшей кучи уходят только пустые куски: кадры, которые она вернула,
/// переписывают другие, а оставшиеся блоки целы.
#[test]
fn a_part_with_a_live_block_stays_in_the_heap() {
    let (_serial, m) = machine();
    let layout = Layout::from_size_align(MIB as usize, 16).unwrap();
    let mut blocks = Vec::new();
    for mark in 0..50u8 {
        // SAFETY: размер не нулевой, запись — в пределах блока.
        let p = unsafe { ALLOCATOR.alloc(layout) };
        assert!(!p.is_null());
        unsafe { p.write_bytes(mark, layout.size()) };
        blocks.push((p, layout, mark));
    }
    let grown = heap_size();
    // Остаются два последних: они в разных концах выросшей части.
    let kept = [blocks.remove(49), blocks.remove(36)];
    blocks.into_iter().for_each(|b| {
        give_back(b);
    });
    heap_shrink();
    assert!((heap_base() + 1..grown).contains(&heap_size()), "{} of {grown} bytes", heap_size());
    let mut frames = Vec::new();
    while let Some(f) = alloc_frame() {
        m.claim(f, 1, 1);
        frames.push(f);
    }
    kept.into_iter().for_each(|b| {
        give_back(b);
    });
    frames.into_iter().for_each(free_frame);
    heap_shrink();
    assert_eq!((heap_size(), usage().1), (heap_base(), m.free));
}

/// Кадры заняли программы: куча отказывает нулевым указателем, а не паникой, и
/// снова растёт, когда кадры вернулись.
#[test]
fn the_heap_refuses_when_programs_hold_the_frames() {
    let (_serial, m) = machine();
    let mut held = Vec::new();
    while let Some(f) = alloc_frame_user() {
        held.push(f);
    }
    let layout = Layout::from_size_align(MIB as usize, 16).unwrap();
    let fill = |blocks: &mut Vec<*mut u8>| {
        loop {
            // SAFETY: размер не нулевой.
            let p = unsafe { ALLOCATOR.alloc(layout) };
            if p.is_null() {
                break;
            }
            blocks.push(p);
        }
    };
    let mut blocks = Vec::new();
    fill(&mut blocks);
    assert_eq!(heap_size(), heap_base(), "the heap took the last frames");
    assert!(!heap_allows(1) && heap_low());
    held.into_iter().for_each(free_frame);
    let before = blocks.len();
    fill(&mut blocks);
    assert!(blocks.len() > before && heap_size() <= 2 * heap_limit());
    for p in blocks {
        // SAFETY: выдан с этой раскладкой.
        unsafe { ALLOCATOR.dealloc(p, layout) };
    }
    heap_shrink();
    assert_eq!((heap_size(), usage().1), (heap_base(), m.free));
}

/// Программа заняла всё, что ей дают, блоками по 4 КиБ и отдала каждый второй:
/// байт много, а подряд нет ни одного места на 8 КиБ. Ядро своё получает, а
/// программам от выросшей кучи ничего не прибавляется.
#[test]
fn a_split_heap_still_serves_the_kernel() {
    let (_serial, m) = machine();
    let small = Layout::from_size_align(4096, 16).unwrap();
    let big = Layout::from_size_align(5632, 16).unwrap();
    let fill = |blocks: &mut Vec<*mut u8>| {
        while heap_allows(small.size() as u64) {
            // SAFETY: размер не нулевой.
            let p = unsafe { ALLOCATOR.alloc(small) };
            assert!(!p.is_null());
            blocks.push(p);
        }
    };
    let mut held = Vec::new();
    fill(&mut held);
    // Запас ядра занят такими же блоками: ни одного нетронутого места.
    let mut own = Vec::new();
    while crate::metrics::HEAP_USED.get() + 64 * 1024 < heap_limit() {
        // SAFETY: размер не нулевой.
        let p = unsafe { ALLOCATOR.alloc(small) };
        assert!(!p.is_null());
        own.push(p);
    }
    let free_half = |blocks: &mut Vec<*mut u8>| {
        let mut odd = false;
        blocks.retain(|&p| {
            odd = !odd;
            if !odd {
                // SAFETY: выдан с этой раскладкой, из списка уходит.
                unsafe { ALLOCATOR.dealloc(p, small) };
            }
            odd
        });
    };
    free_half(&mut held);
    free_half(&mut own);
    let mut kernel = Vec::new();
    for i in 0..heap_headroom() / 2 / 8192 {
        // SAFETY: размер не нулевой.
        let p = unsafe { ALLOCATOR.alloc(big) };
        assert!(!p.is_null(), "block {i}: {} of {} bytes used", crate::metrics::HEAP_USED.get(), heap_size());
        kernel.push(p);
    }
    assert!(heap_size() > heap_limit(), "the heap was not split");
    fill(&mut held);
    let used = crate::metrics::HEAP_USED.get() + crate::metrics::HEAP_CACHED.get();
    assert!(used + heap_headroom() <= heap_limit(), "programs took {used} bytes");
    for (blocks, layout) in [(held, small), (own, small), (kernel, big)] {
        for p in blocks {
            // SAFETY: выдан с этой раскладкой.
            unsafe { ALLOCATOR.dealloc(p, layout) };
        }
    }
    heap_shrink();
    assert_eq!((heap_size(), usage().1), (heap_base(), m.free));
}
