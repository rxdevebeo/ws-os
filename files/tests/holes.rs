//! Цена поиска места на раздробленном диске (очередь 8):
//! `cargo test --release -p wsos-files --test holes -- --ignored --nocapture`.

extern crate alloc;

#[path = "../src/space.rs"]
#[allow(dead_code)]
mod space;

pub use wsos_files::Extent;

use space::Space;
use std::time::Instant;

#[test]
#[ignore = "замер, а не проверка"]
fn search_among_100k_holes() {
    const HOLES: u64 = 100_000;
    let mut s = Space::new(0, 1 << 32);
    // Дыры по 1–8 блоков, большое место — только в самом конце.
    let mut at = 0;
    for i in 0..HOLES {
        let hole = 1 + i * 7919 % 8;
        let edge = at + hole;
        s.take(edge, 3).unwrap();
        at = edge + 3;
    }
    s.take(at, (1 << 32) - at - 4096).unwrap();
    let time = |name: &str, s: &mut Space, f: &mut dyn FnMut(&mut Space) -> (u64, u64)| {
        let mut worst = 0;
        let mut total = 0;
        const N: u64 = 200;
        for _ in 0..N {
            let since = Instant::now();
            let (at, len) = f(s);
            let us = since.elapsed().as_nanos() as u64;
            worst = worst.max(us);
            total += us;
            s.give(at, len);
        }
        println!(
            "{name}: {} us on average, {} us at most",
            total / N / 1000,
            worst / 1000
        );
    };
    time("16 blocks", &mut s, &mut |s| s.take_best(16).unwrap());
    time("1 block", &mut s, &mut |s| s.take_best(1).unwrap());
    time("too large", &mut s, &mut |s| s.take_best(1 << 20).unwrap());
    time("exactly 64", &mut s, &mut |s| {
        (s.take_exact(64).unwrap(), 64)
    });
}

/// Оба индекса сходятся с картой занятого после любых вызовов.
#[test]
fn matches_a_bitmap() {
    const N: usize = 600;
    let mut s = Space::new(0, N as u64);
    let mut free = vec![true; N];
    let mut taken: Vec<(u64, u64)> = Vec::new();
    let mut x = 1u64;
    let mut below = |n: u64| {
        x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
        (x >> 33) % n
    };
    for _ in 0..20_000 {
        // Свободные участки по карте: начало и длина.
        let mut runs: Vec<(u64, u64)> = Vec::new();
        for i in (0..N).filter(|&i| free[i]) {
            match runs.last_mut() {
                Some(r) if r.0 + r.1 == i as u64 => r.1 += 1,
                _ => runs.push((i as u64, 1)),
            }
        }
        let want = 1 + below(20);
        let fit = runs.iter().map(|r| r.1).filter(|&n| n >= want).min();
        let most = runs.iter().map(|r| r.1).max();
        let got = match below(5) {
            0 | 1 if !taken.is_empty() => {
                let (at, len) = taken.swap_remove(below(taken.len() as u64) as usize);
                s.give(at, len);
                free[at as usize..(at + len) as usize].fill(true);
                continue;
            }
            2 => {
                let got = s.take_exact(want).map(|at| (at, want));
                assert_eq!(got.is_some(), fit.is_some());
                got
            }
            _ => {
                let got = s.take_best(want);
                assert_eq!(got.map(|g| g.1), fit.map(|_| want).or(most));
                got
            }
        };
        if let Some((at, len)) = got {
            let run = &mut free[at as usize..(at + len) as usize];
            assert!(run.iter().all(|&f| f));
            run.fill(false);
            taken.push((at, len));
        }
        assert_eq!(s.free(), free.iter().filter(|&&f| f).count() as u64);
    }
}

/// Сколько занимает план каталога целиком: столько ядро держит замок.
#[test]
#[ignore = "замер, а не проверка"]
fn plan_of_131k_names() {
    use wsos_files::{BLOCK, Disk, Error, Store};
    struct Sink(u64);
    impl Disk for Sink {
        fn blocks(&self) -> u64 {
            self.0
        }
        fn read(&mut self, _: u64, buf: &mut [u8; BLOCK]) -> Result<(), Error> {
            buf.fill(0);
            Ok(())
        }
        fn write(&mut self, _: u64, _: &[u8; BLOCK]) -> Result<(), Error> {
            Ok(())
        }
        fn flush(&mut self) -> Result<(), Error> {
            Ok(())
        }
    }
    let mut disk = Sink(1 << 22);
    let mut s = Store::format(&mut disk, None).unwrap();
    for i in 0..131_072 {
        s.mkdir(&format!("directory-number-{i:08}-with-a-name-of-usual-length")).unwrap();
    }
    for _ in 0..5 {
        let since = Instant::now();
        let plan = s.prepare().unwrap().unwrap();
        let locked = since.elapsed().as_micros();
        let plan = plan.seal();
        let all = since.elapsed().as_micros();
        println!("plan of {} records: {locked} us under the lock, {all} us in all", plan.writes.len());
        s.failed(plan);
    }
}
