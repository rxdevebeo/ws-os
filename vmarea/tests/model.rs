//! Модельная проверка списка областей и таблиц страниц на случайных входах (то
//! же, что цели фаззера `areas` и `tables`, но без libFuzzer).
//! `VMAREA_CASES=1000000 cargo test -p wsos-vmarea --release` — долгий прогон.

use std::panic;

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[test]
fn random_operations_match_model() {
    let cases: u64 = std::env::var("VMAREA_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3000);
    let seed0: u64 = std::env::var("VMAREA_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    for case in 0..cases {
        let mut s = seed0.wrapping_mul(1_000_003).wrapping_add(case);
        let len = (splitmix(&mut s) % 1024) as usize;
        let data: Vec<u8> = (0..len).map(|_| splitmix(&mut s) as u8).collect();
        if panic::catch_unwind(|| {
            wsos_vmarea::check::run(&data);
            wsos_vmarea::check_tables::run(&data);
            wsos_vmarea::check_buddy::run(&data);
        })
        .is_err()
        {
            panic!(
                "case {case} (VMAREA_SEED={seed0}) failed, input {} bytes: {data:?}",
                data.len()
            );
        }
    }
}

#[test]
fn edge_values() {
    // Края: переполнение, конец нижней половины, нули.
    let edges = [
        0u64,
        1,
        4095,
        4096,
        0x7fff_ffff_f000,
        0x8000_0000_0000,
        u64::MAX - 4095,
        u64::MAX,
    ];
    for &a in &edges {
        for &b in &edges {
            let mut data = vec![5u8, 5];
            data.extend_from_slice(&a.to_be_bytes());
            data.extend_from_slice(&b.to_be_bytes());
            wsos_vmarea::check::run(&data);
        }
    }
}

/// Свободный кадр второй раз не принимается, где бы он ни лежал: внутри
/// свободного блока, среди возвращаемых или в списке недавних у вызывающего.
/// Иначе одну память выдали бы дважды.
#[test]
fn a_frame_inside_a_free_block_is_not_freed_again() {
    use wsos_vmarea::buddy::{Buddy, Frames, MAX_ORDER, claim, release};
    struct Map(Vec<(u64, u64)>, Vec<u8>);
    impl Frames for Map {
        fn links(&self, frame: u64) -> (u64, u64) {
            self.0[frame as usize]
        }
        fn set_links(&mut self, frame: u64, links: (u64, u64)) {
            self.0[frame as usize] = links;
        }
        fn mark(&self, frame: u64) -> u8 {
            self.1[frame as usize]
        }
        fn set_mark(&mut self, frame: u64, mark: u8) {
            self.1[frame as usize] = mark;
        }
        fn known(&self) -> u64 {
            self.1.len() as u64
        }
    }
    let start = 1 << MAX_ORDER;
    let twice = |block: u32, frame: u64, order: u32| {
        panic::catch_unwind(|| {
            let mut m = Map(vec![(0, 0); 4096], vec![0; 4096]);
            let mut b = Buddy::new();
            assert!(b.free(&mut m, start, block));
            let _ = b.free(&mut m, frame, order);
        })
        .is_err()
    };
    for block in 1..MAX_ORDER {
        for order in 0..block {
            assert!(twice(block, start, order), "начало блока {block}");
            assert!(
                twice(block, start + (1 << block) - (1 << order), order),
                "конец блока {block}"
            );
        }
        assert!(!twice(block, start + (1 << block), 0), "сосед блока {block}");
    }
    assert!(twice(MAX_ORDER, start + 1, 0) && !twice(MAX_ORDER, 2 * start, 0));
    // Возвращаемый блок больше свободного и содержит его.
    for block in 0..MAX_ORDER {
        assert!(twice(block, start, MAX_ORDER), "свободный блок {block} внутри");
    }

    let new = || (Map(vec![(0, 0); 4096], vec![0; 4096]), Buddy::new());
    let recent = panic::catch_unwind(|| {
        let (mut m, _) = new();
        release(&mut m, start, 1);
        release(&mut m, start, 1);
    });
    assert!(recent.is_err(), "дважды в список недавних");
    let settled = panic::catch_unwind(|| {
        let (mut m, mut b) = new();
        release(&mut m, start, 1);
        assert!(b.insert(&mut m, start, 0));
        release(&mut m, start, 1);
    });
    assert!(settled.is_err(), "из списка — в блоки, и ещё раз");
    let (mut m, mut b) = new();
    for _ in 0..3 {
        release(&mut m, start, 1);
        claim(&mut m, start, 1);
        assert!(b.free(&mut m, start, 0));
        assert_eq!(b.take(&mut m, 0, MAX_ORDER), Some(start), "выданный возвращается снова");
    }
}

/// Порция останавливается на таблицах, а не на пустом месте.
#[test]
fn a_piece_counts_only_tables() {
    use wsos_vmarea::tables::{BLOCK, ENTRIES, GAPS, Memory, PRESENT, Tables};
    struct Frames(Vec<[u64; ENTRIES]>);
    impl Memory for Frames {
        fn read(&self, table: u64, index: usize) -> u64 {
            self.0[(table >> 12) as usize][index]
        }
        fn write(&mut self, table: u64, index: usize, entry: u64) {
            self.0[(table >> 12) as usize][index] = entry;
        }
        fn changed(&mut self, _: u64) {}
        fn parked(&self, _: u64) -> u64 {
            0
        }
        fn park(&mut self, _: u64, _: u64) {}
    }
    let mut m = Frames(vec![[0; ENTRIES]; 32]);
    let t = Tables::new(0x1000);
    let mut next = 0x1000;
    // Четыре тронутых места: два рядом, одно через гигабайты, одно через терабайты.
    let places = [0, BLOCK, 5 << 30, 40 << 40];
    for va in places {
        t.map(&mut m, va, 0x5000_0000 | PRESENT, || {
            next += 0x1000;
            Some(next)
        })
        .unwrap();
    }
    let end = 100 << 40;
    assert_eq!(t.reach(&m, 0, end, 16), end);
    assert_eq!(t.reach(&m, 0, 1 << 30, 2), 1 << 30);
    assert_eq!(t.reach(&m, 0, end, 1), BLOCK);
    assert_eq!(t.reach(&m, 1 << 30, end, 1), (5 << 30) + (GAPS as u64 - 3) * BLOCK);
    // Каталог без единой страницы стоит шагов, хотя таблиц в нём нет.
    assert_eq!(t.reach(&m, 2 * BLOCK, end, 1), (2 + GAPS as u64) * BLOCK);
    let mut tables = 1;
    let (found, next) = t.dense(&m, 2 * BLOCK, end, 1, &mut tables);
    assert_eq!((found, next, tables), (None, (2 + GAPS as u64) * BLOCK, 0));
    assert_eq!(t.reach(&m, 41 << 40, end, 1), end);
    assert_eq!(t.reach(&m, 0, 4096, 1), 4096);
}

/// Тысячи областей: куски делятся, пустеют и сливаются, а поиск дыры
/// отвечает то же, что полный перебор.
#[test]
fn many_areas_match_scan() {
    use wsos_vmarea::{Areas, PAGE_SIZE, Pages, Prot, check::TestFile};
    const SPAN: u64 = 9000;
    let base = 0x1000_0000u64;
    let mut areas: Areas<TestFile> = Areas::new(4096);
    let mut model = vec![0u8; SPAN as usize];
    let mut s = 7;
    let mut most = 0;
    for step in 0..60_000u64 {
        let r = splitmix(&mut s);
        let len = 1 + (r >> 8) % if r & 15 == 0 { 300 } else { 2 };
        let at = (r >> 24) % (SPAN - len);
        let p = Pages::new(base + at * PAGE_SIZE, len * PAGE_SIZE).unwrap();
        let cells = at as usize..(at + len) as usize;
        // Первая половина — рост, вторая — таяние.
        let grow = if step < 30_000 { 5 } else { 2 };
        let ok = match r % 8 {
            k if k < grow => {
                let prot = Prot::from_linux(1 + (r >> 50) % 3);
                let done = areas.insert(p, prot, None, &mut |_| true).is_ok();
                (done, 1 + ((r >> 50) % 3) as u8)
            }
            7 => {
                let prot = Prot::from_linux(3);
                let held = model[cells.clone()].iter().all(|m| *m != 0);
                (held && areas.protect(p, prot, &mut |_| true) == Ok(true), 3)
            }
            _ => (areas.remove(p, &mut |_| true).is_ok(), 0),
        };
        if ok.0 {
            model[cells].fill(ok.1);
        }
        most = most.max(areas.len());
        if step % 64 != 0 {
            continue;
        }
        areas.assert_sound();
        for (i, m) in model.iter().enumerate() {
            let got = areas
                .at(base + i as u64 * PAGE_SIZE)
                .map_or(0, |a| u8::from(a.prot.read) | u8::from(a.prot.write) << 1);
            assert_eq!(got, *m, "step {step}, page {i}");
        }
        for (n, align) in [(1u64, 1u64), (3, 1), (17, 1), (3, 8), (40, 64)] {
            let fits = |start: u64| {
                (base / PAGE_SIZE + start).is_multiple_of(align)
                    && model[start as usize..(start + n) as usize]
                        .iter()
                        .all(|m| *m == 0)
            };
            // Верхний выровненный участок каждого просвета, начиная с верхнего.
            let want = (0..=SPAN - n)
                .rev()
                .find(|&i| fits(i))
                .map(|i| base + i * PAGE_SIZE);
            let top = base + SPAN * PAGE_SIZE;
            let got = areas.find_free_aligned(n * PAGE_SIZE, align * PAGE_SIZE, base, top);
            assert_eq!(got.map(|p| p.start()), want, "step {step}: {n} by {align}");
        }
    }
    assert!(most > 1000, "only {most} areas");
}
