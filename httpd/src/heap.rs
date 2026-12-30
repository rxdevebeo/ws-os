//! Куча процесса: списки свободных мест по размерам-степеням двойки.
//!
//! Соединения берут и отдают буферы одних и тех же размеров, поэтому место,
//! отданное одному, подходит следующему, и выделение — это снятие с головы
//! списка. Большие куски — отдельные отображения: ядро получает их обратно,
//! кроме небольшого запаса ([`SPARE`]).

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr::null_mut;

/// Откуда куча берёт память: страницы, заполненные нулями.
pub trait Pages {
    /// Нулевой указатель — памяти нет.
    fn map(&self, len: usize) -> *mut u8;
    /// # Safety
    /// `at` и `len` — из [`Pages::map`], и местом больше никто не пользуется.
    unsafe fn unmap(&self, at: *mut u8, len: usize);
}

const SMALLEST: usize = 32;
/// Наибольшее место из списков — 64 КиБ.
const CLASSES: usize = 12;
const LARGEST: usize = SMALLEST << (CLASSES - 1);
/// Размеры отображений, которые возвращаются в запас: 128 и 256 КиБ. Место
/// округляется до них, но нетронутые страницы памяти не занимают.
const SPARES: usize = 2;
/// Запас — не больше. Новое отображение стоит двух вызовов и отказа страницы на
/// каждые 4 КиБ: загрузка в 64 КиБ с заголовком платила бы это каждый раз.
/// На все соединения разом: `mmap` и `munmap` ведёт CPU 0, и пока он занят,
/// процесс стоит вместе со всеми клиентами. Память кончилась — запас отдаётся.
const SPARE: usize = 4 << 20;
/// Столько берётся у ядра за раз на маленькие места.
const CHUNK: usize = 1 << 20;
const PAGE: usize = 4096;

struct State {
    /// Свободные места каждого размера; в первых байтах места — следующее.
    free: [*mut u8; CLASSES],
    /// Запас больших мест, так же.
    spare: [*mut u8; SPARES],
    /// Байт в запасе.
    spared: usize,
    /// Ещё не розданное.
    fresh: *mut u8,
    left: usize,
    /// Взято у ядра.
    mapped: usize,
    /// Роздано.
    used: usize,
}

pub struct Heap<P> {
    pages: P,
    state: UnsafeCell<State>,
}

// SAFETY: поток в процессе один (см. `local::Local`).
unsafe impl<P> Sync for Heap<P> {}

fn class(layout: Layout) -> Option<usize> {
    let size = layout.size().max(layout.align()).max(SMALLEST);
    (size <= LARGEST).then(|| (size.next_power_of_two() / SMALLEST).trailing_zeros() as usize)
}

/// Размер отдельного отображения и его список в запасе.
fn mapping(len: usize) -> (usize, Option<usize>) {
    match (0..SPARES).find(|i| len <= LARGEST << (i + 1)) {
        Some(i) => (LARGEST << (i + 1), Some(i)),
        None => (pages(len), None),
    }
}

/// Занятым место считается без округления до [`mapping`]: по занятому процесс
/// решает, хватает ли ему памяти.
fn pages(len: usize) -> usize {
    len.next_multiple_of(PAGE)
}

impl<P: Pages> Heap<P> {
    pub const fn new(pages: P) -> Self {
        Self {
            pages,
            state: UnsafeCell::new(State {
                free: [null_mut(); CLASSES],
                spare: [null_mut(); SPARES],
                spared: 0,
                fresh: null_mut(),
                left: 0,
                mapped: 0,
                used: 0,
            }),
        }
    }

    /// Отображение; памяти нет — ещё раз, отдав запас.
    fn map(&self, s: &mut State, len: usize) -> *mut u8 {
        let at = self.pages.map(len);
        if !at.is_null() || s.spared == 0 {
            return at;
        }
        for (i, head) in s.spare.iter_mut().enumerate() {
            let size = LARGEST << (i + 1);
            while !head.is_null() {
                let at = *head;
                // SAFETY: место из запаса — целое отображение, в нём указатель
                // на следующее; из списка оно вынуто до возврата.
                unsafe {
                    *head = at.cast::<*mut u8>().read();
                    self.pages.unmap(at, size);
                }
                s.mapped -= size;
            }
        }
        s.spared = 0;
        self.pages.map(len)
    }

    /// Сколько памяти роздано и сколько взято у ядра.
    pub fn usage(&self) -> (usize, usize) {
        // SAFETY: поток один, ссылок на состояние никто не держит.
        let s = unsafe { &*self.state.get() };
        (s.used, s.mapped)
    }
}

// SAFETY: места не пересекаются: каждое либо в списке, либо роздано, либо в
// `fresh`. Размер места — степень двойки не меньше выравнивания, и место
// выровнено на свой размер (до 4 КиБ: больших выравниваний не бывает).
unsafe impl<P: Pages> GlobalAlloc for Heap<P> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.align() > PAGE {
            return null_mut();
        }
        // SAFETY: поток один, ссылка живёт до конца вызова.
        let s = unsafe { &mut *self.state.get() };
        let Some(c) = class(layout) else {
            let (len, list) = mapping(layout.size());
            if let Some(i) = list.filter(|&i| !s.spare[i].is_null()) {
                let at = s.spare[i];
                // SAFETY: место из запаса: в нём указатель на следующее.
                s.spare[i] = unsafe { at.cast::<*mut u8>().read() };
                s.spared -= len;
                s.used += pages(layout.size());
                return at;
            }
            let at = self.map(s, len);
            if !at.is_null() {
                s.mapped += len;
                s.used += pages(layout.size());
            }
            return at;
        };
        let size = SMALLEST << c;
        let head = s.free[c];
        if !head.is_null() {
            // SAFETY: место из списка: в нём указатель на следующее.
            s.free[c] = unsafe { head.cast::<*mut u8>().read() };
            s.used += size;
            return head;
        }
        let align = size.min(PAGE);
        let skip = s.fresh.align_offset(align);
        if s.fresh.is_null() || s.left < skip + size {
            let chunk = self.map(s, CHUNK);
            if chunk.is_null() {
                return null_mut();
            }
            (s.fresh, s.left) = (chunk, CHUNK);
            s.mapped += CHUNK;
            return s.carve(0, size);
        }
        s.carve(skip, size)
    }

    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        // SAFETY: поток один, ссылка живёт до конца вызова.
        let s = unsafe { &mut *self.state.get() };
        match class(layout) {
            Some(c) => {
                s.used -= SMALLEST << c;
                // SAFETY: место не меньше 32 байт, выровнено и больше ничьё.
                unsafe { at.cast::<*mut u8>().write(s.free[c]) };
                s.free[c] = at;
            }
            None => {
                let (len, list) = mapping(layout.size());
                s.used -= pages(layout.size());
                if let Some(i) = list.filter(|_| s.spared + len <= SPARE) {
                    // SAFETY: место — целое отображение и больше ничьё.
                    unsafe { at.cast::<*mut u8>().write(s.spare[i]) };
                    s.spare[i] = at;
                    s.spared += len;
                    return;
                }
                s.mapped -= len;
                // SAFETY: такие места — целые отображения.
                unsafe { self.pages.unmap(at, len) };
            }
        }
    }
}

impl State {
    /// `size` байт из ещё не розданного, пропустив `skip`; они там есть.
    fn carve(&mut self, skip: usize, size: usize) -> *mut u8 {
        let at = self.fresh.wrapping_add(skip);
        self.fresh = at.wrapping_add(size);
        self.left -= skip + size;
        self.used += size;
        at
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct System;
    impl Pages for System {
        fn map(&self, len: usize) -> *mut u8 {
            // SAFETY: размер не ноль.
            unsafe { std::alloc::alloc_zeroed(Layout::from_size_align(len, PAGE).unwrap()) }
        }
        unsafe fn unmap(&self, at: *mut u8, len: usize) {
            // SAFETY: договор трейта.
            unsafe { std::alloc::dealloc(at, Layout::from_size_align(len, PAGE).unwrap()) }
        }
    }

    /// Живые места не пересекаются, выровнены и хранят записанное.
    #[test]
    fn places_do_not_overlap() {
        let heap = Heap::new(System);
        let mut live: BTreeMap<usize, (Layout, u8)> = BTreeMap::new();
        let mut state = 7u64;
        let mut below = |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % n
        };
        for step in 0..20_000u32 {
            if below(5) < 3 || live.is_empty() {
                let max = [64, 3_000, 70_000, 300_000][below(4) as usize];
                let align = 1 << below(13);
                let layout = Layout::from_size_align(1 + below(max) as usize, align).unwrap();
                // SAFETY: размер не ноль; запись — в пределах места.
                let at = unsafe {
                    let at = heap.alloc(layout);
                    assert!(!at.is_null() && at.align_offset(align) == 0);
                    at.write_bytes(step as u8, layout.size());
                    at as usize
                };
                if let Some((start, (l, _))) = live.range(..at + layout.size()).next_back() {
                    assert!(start + l.size() <= at, "overlap at step {step}");
                }
                live.insert(at, (layout, step as u8));
            } else {
                let key = *live.keys().nth(below(live.len() as u64) as usize).unwrap();
                let (layout, byte) = live.remove(&key).unwrap();
                // SAFETY: место живое и освобождается один раз.
                unsafe {
                    let data = std::slice::from_raw_parts(key as *const u8, layout.size());
                    assert!(data.iter().all(|&b| b == byte));
                    heap.dealloc(key as *mut u8, layout);
                }
            }
        }
        for (at, (layout, _)) in live {
            // SAFETY: как выше.
            unsafe { heap.dealloc(at as *mut u8, layout) };
        }
        let (used, mapped) = heap.usage();
        // SAFETY: поток один.
        let spared = unsafe { (*heap.state.get()).spared };
        assert!(spared > 0 && spared <= SPARE);
        assert_eq!((used, (mapped - spared) % CHUNK), (0, 0));
    }

    /// Большое место берётся из запаса, а запас не растёт без предела.
    #[test]
    fn big_places_are_reused() {
        let heap = Heap::new(System);
        let big = Layout::from_size_align(LARGEST + 300, 1).unwrap();
        // SAFETY: размер не ноль, каждое место освобождается один раз.
        unsafe {
            let first = heap.alloc(big);
            assert_eq!(heap.usage(), (LARGEST + PAGE, 2 * LARGEST));
            heap.dealloc(first, big);
            assert_eq!(heap.alloc(big), first);
            heap.dealloc(first, big);
            let many: Vec<_> = (0..2 * SPARE / LARGEST).map(|_| heap.alloc(big)).collect();
            for at in many {
                heap.dealloc(at, big);
            }
        }
        assert_eq!(heap.usage(), (0, SPARE));
    }

    /// Память кончилась: место находится за счёт запаса.
    #[test]
    fn the_spare_is_given_back() {
        struct Limited(std::cell::Cell<usize>);
        impl Pages for Limited {
            fn map(&self, len: usize) -> *mut u8 {
                match self.0.get().checked_sub(len) {
                    Some(left) => {
                        self.0.set(left);
                        System.map(len)
                    }
                    None => null_mut(),
                }
            }
            unsafe fn unmap(&self, at: *mut u8, len: usize) {
                self.0.set(self.0.get() + len);
                // SAFETY: договор трейта.
                unsafe { System.unmap(at, len) }
            }
        }
        let heap = Heap::new(Limited(std::cell::Cell::new(4 * LARGEST)));
        let [big, bigger] = [2, 4].map(|n| Layout::from_size_align(n * LARGEST, 1).unwrap());
        // SAFETY: размер не ноль, каждое место освобождается один раз.
        unsafe {
            let pair = [heap.alloc(big), heap.alloc(big)];
            assert!(pair.iter().all(|at| !at.is_null()));
            assert!(heap.alloc(big).is_null());
            for at in pair {
                heap.dealloc(at, big);
            }
            let at = heap.alloc(bigger);
            assert!(!at.is_null());
            heap.dealloc(at, bigger);
        }
        assert_eq!(heap.usage(), (0, 4 * LARGEST));
    }
}
