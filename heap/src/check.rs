//! Случайные выделения и возвраты против простой модели и обход всей кучи.

use super::*;
use std::collections::BTreeMap;

struct Memory {
    at: *mut u8,
    layout: Layout,
}

impl Memory {
    fn new(len: usize) -> Self {
        let layout = Layout::from_size_align(len, 4096).unwrap();
        // SAFETY: размер не нулевой.
        let at = unsafe { std::alloc::alloc(layout) };
        Self { at, layout }
    }

    /// Куча со сдвигом начала и конца: память ядра выровнена не всегда.
    fn heap(&self, cut: usize) -> Heap {
        let mut h = Heap::new();
        // SAFETY: память своя, куча одна.
        unsafe { h.add(self.at.add(cut), self.layout.size() - 2 * cut) };
        h
    }
}

impl Drop for Memory {
    fn drop(&mut self) {
        // SAFETY: выделено в `new`.
        unsafe { std::alloc::dealloc(self.at, self.layout) };
    }
}

/// Обход блоков подряд: размеры, флаги, ссылки, списки и карты согласованы.
/// Возвращает свободные байты и число свободных блоков.
fn walk(h: &Heap, start: *mut u8) -> (usize, usize) {
    let mut listed = std::collections::BTreeSet::new();
    for f in 0..FL {
        assert_eq!(h.fl >> f & 1 == 1, h.sl[f] != 0);
        for s in 0..SL {
            let mut p = h.lists[f][s];
            assert_eq!(h.sl[f] >> s & 1 == 1, !p.is_null());
            let mut prev = null_mut();
            while !p.is_null() {
                unsafe {
                    assert_eq!(bin(size(p)), (f, s));
                    assert_eq!(link(p, 1).read(), prev);
                    assert!(listed.insert(p as usize));
                    (prev, p) = (p, link(p, 0).read());
                }
            }
        }
    }
    let (mut free, mut count, mut before) = (0, 0, false);
    let first = (start as usize + HEADER).next_multiple_of(ALIGN) - start as usize;
    unsafe {
        let mut p = start.add(first);
        loop {
            let v = head(p);
            assert_eq!(v & PREV_FREE != 0, before);
            let n = v & !FLAGS;
            if n == 0 {
                break;
            }
            let is_free = v & FREE != 0;
            assert!(n >= MIN && !(is_free && before), "соседние свободные не слиты");
            if is_free {
                assert!(listed.remove(&(p as usize)));
                assert_eq!(back(p.add(n)).read(), p);
                free += n;
                count += 1;
            }
            before = is_free;
            p = p.add(n);
        }
    }
    assert!(listed.is_empty());
    (free, count)
}

#[test]
fn random_against_model() {
    for seed in 1..=24u64 {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut rnd = move |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 16) as usize % n
        };
        let cut = [0, 8, 24, 40][seed as usize % 4];
        let m = Memory::new(1 << 20);
        let mut h = m.heap(cut);
        // SAFETY: внутри памяти.
        let start = unsafe { m.at.add(cut) };
        let whole = walk(&h, start);
        assert_eq!(whole.1, 1);
        let mut live: BTreeMap<usize, (usize, u8)> = BTreeMap::new();
        for step in 0..20_000 {
            if rnd(100) < if step / 4000 % 2 == 0 { 65 } else { 35 } {
                let size = match rnd(10) {
                    0..6 => 1 + rnd(200),
                    6..9 => 1 + rnd(5000),
                    _ => 1 + rnd(100_000),
                };
                let align = [1, 8, 16, 16, 16, 32, 64, 4096][rnd(8)];
                let p = h.alloc(Layout::from_size_align(size, align).unwrap());
                if p.is_null() {
                    continue;
                }
                let at = p as usize;
                assert_eq!(at % align.max(16), 0);
                assert!(at >= start as usize && at + size <= m.at as usize + m.layout.size() - cut);
                assert!(live.range(..=at).next_back().is_none_or(|(a, v)| a + v.0 <= at));
                assert!(live.range(at..).next().is_none_or(|(a, _)| at + size <= *a));
                let mark = step as u8;
                // SAFETY: блок только что выдан.
                unsafe { p.write_bytes(mark, size) };
                live.insert(at, (size, mark));
            } else if let Some((&at, &(size, mark))) = live.iter().nth(rnd(live.len().max(1))) {
                live.remove(&at);
                let p = at as *mut u8;
                // SAFETY: блок жив, содержимое — своё.
                unsafe {
                    assert!((0..size).all(|i| p.add(i).read() == mark), "чужая запись");
                    h.dealloc(p);
                }
            }
            if step % 500 == 0 {
                walk(&h, start);
            }
        }
        for at in live.into_keys() {
            // SAFETY: блок жив.
            unsafe { h.dealloc(at as *mut u8) };
        }
        assert_eq!(walk(&h, start), whole, "после возврата всего куча цела");
    }
}

#[test]
fn full_heap_refuses_and_recovers() {
    let m = Memory::new(1 << 20);
    let mut h = m.heap(0);
    let whole = walk(&h, m.at);
    let l = Layout::from_size_align(1000, 16).unwrap();
    let mut got = Vec::new();
    loop {
        let p = h.alloc(l);
        if p.is_null() {
            break;
        }
        got.push(p);
    }
    // Учёт `cost` сходится с тем, что занято на самом деле.
    assert_eq!(walk(&h, m.at).0, whole.0 - got.len() * cost(1000));
    assert!(walk(&h, m.at).0 < 2 * cost(1000));
    let one = got.swap_remove(got.len() / 2);
    // SAFETY: блоки живы.
    unsafe { h.dealloc(one) };
    // Точно такой же помещается в единственное место, хотя его список —
    // «подходят не все».
    assert_eq!(h.alloc(l), one);
    assert!(h.alloc(l).is_null());
    got.push(one);
    for p in got {
        // SAFETY: блоки живы.
        unsafe { h.dealloc(p) };
    }
    assert_eq!(walk(&h, m.at), whole);
    assert!(h.alloc(Layout::from_size_align(usize::MAX / 4, 16).unwrap()).is_null());
}

#[test]
fn tiny_and_empty_memory() {
    let m = Memory::new(4096);
    let mut h = Heap::new();
    assert!(h.alloc(Layout::new::<u64>()).is_null());
    // SAFETY: память своя; на блок её не хватает.
    unsafe { h.add(m.at, 40) };
    assert!(h.alloc(Layout::new::<u64>()).is_null());
}

/// Десятки тысяч дыр не делают возврат дороже: прежняя куча проходила их
/// все. Порог — с запасом на чужую нагрузку.
#[test]
fn many_holes_cost_nothing() {
    let m = Memory::new(64 << 20);
    let mut h = m.heap(0);
    let l = Layout::from_size_align(64, 16).unwrap();
    let all: Vec<_> = (0..400_000).map(|_| h.alloc(l)).collect();
    assert!(!all.last().unwrap().is_null());
    let started = std::time::Instant::now();
    for part in 0..2 {
        for p in all.iter().skip(1 - part).step_by(2) {
            // SAFETY: каждый блок возвращается один раз: нечётные, затем чётные.
            unsafe { h.dealloc(*p) };
        }
    }
    assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
    assert_eq!(walk(&h, m.at).1, 1);
}

/// Несколько кусков: выделения не заходят за край своего, пустой кусок куча
/// отдаёт, занятый — нет, и после возврата всё цело.
#[test]
fn parts_come_and_go() {
    let parts: Vec<_> = (0..4).map(|_| Memory::new(1 << 16)).collect();
    let mut h = Heap::new();
    let l = Layout::from_size_align(1000, 16).unwrap();
    let mut live = Vec::new();
    for part in &parts {
        // SAFETY: память своя, каждый кусок отдаётся один раз.
        unsafe { h.add(part.at, part.layout.size()) };
        loop {
            let p = h.alloc(l);
            if p.is_null() {
                break;
            }
            let of = |m: &&Memory| (m.at as usize..m.at as usize + (1 << 16)).contains(&(p as usize));
            let home = parts.iter().find(of).expect("блок вне кусков");
            assert!(p as usize + 1000 < home.at as usize + (1 << 16));
            // SAFETY: блок только что выдан.
            unsafe { p.write_bytes(0xa5, 1000) };
            live.push(p);
        }
    }
    // Больше одного куска подряд не бывает, сколько бы ни было свободно.
    assert!(live.len() >= 4 * 60);
    let last = &parts[3];
    // SAFETY: куски отданы выше; блоки живы и возвращаются по разу.
    unsafe {
        assert!(!h.remove_empty(last.at, 1 << 16), "занятый кусок остаётся");
        live.retain(|&p| {
            let inside = (last.at as usize..last.at as usize + (1 << 16)).contains(&(p as usize));
            if inside {
                h.dealloc(p);
            }
            !inside
        });
        assert!(h.remove_empty(last.at, 1 << 16));
        last.at.write_bytes(0xff, 1 << 16);
        assert!(h.alloc(l).is_null(), "забранный кусок больше не раздаётся");
        for p in live {
            h.dealloc(p);
        }
        assert!(h.alloc(Layout::from_size_align(1 << 16, 16).unwrap()).is_null());
        for part in &parts[..3] {
            assert!(h.remove_empty(part.at, 1 << 16));
        }
    }
    assert_eq!(h.fl, 0, "куча пуста");
}
