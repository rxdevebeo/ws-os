//! Нехватка кучи: каждое большое выделение отказывает по очереди. Отказ —
//! ошибка, хранилище прежнее, повтор доводит дело до конца.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::BTreeMap;
use wsos_store::{BLOCK, Block, Disk, Error, GROUP, Guard, Kind, Progress, ROOT, Store, Sum};

/// Куча, у которой на этом потоке отказывает заданное по счёту выделение от
/// [`LARGE`] байт. Обычный `Vec` на таком отказе обрывает весь тест, как ядро —
/// всю машину; меньшие выделения прикрывает запас кучи ядра.
struct Faulty;

const LARGE: usize = 16 * 1024;
const NEVER: u64 = u64::MAX;

thread_local! {
    /// Сколько больших выделений ещё пройдёт, прежде чем одно откажет.
    static PASS: Cell<u64> = const { Cell::new(NEVER) };
    /// Отказывать спискам чисел `u16` (занятое на страницах имён), какими бы
    /// короткими они ни были.
    static COUNTS: Cell<bool> = const { Cell::new(false) };
}

fn refused(size: usize) -> bool {
    size >= LARGE
        && PASS.with(|p| {
            let n = p.get();
            if n != NEVER {
                p.set(n.checked_sub(1).unwrap_or(NEVER));
            }
            n == 0
        })
}

// SAFETY: отказ — нулевой указатель, остальное делает системная куча.
unsafe impl GlobalAlloc for Faulty {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if refused(l.size()) || l.align() == 2 && COUNTS.with(Cell::get) {
            return std::ptr::null_mut();
        }
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, size: usize) -> *mut u8 {
        if size > l.size() && refused(size) {
            return std::ptr::null_mut();
        }
        unsafe { System.realloc(p, l, size) }
    }
}

#[global_allocator]
static HEAP: Faulty = Faulty;

/// Повторяет `f`, роняя по очереди первое, второе... большое выделение, пока
/// не удастся; сколько раз было отказано.
fn until_done<R>(mut f: impl FnMut() -> Result<R, Error>) -> (R, u64) {
    for n in 0.. {
        PASS.with(|p| p.set(n));
        let r = f();
        PASS.with(|p| p.set(NEVER));
        match r {
            Ok(r) => return (r, n),
            Err(Error::NoMemory) => {}
            Err(e) => panic!("{e:?}"),
        }
    }
    unreachable!()
}

#[derive(Default)]
struct Sparse(BTreeMap<u64, Box<Block>>);

impl Disk for Sparse {
    fn blocks(&self) -> u64 {
        GROUP * 4
    }
    fn read(&mut self, block: u64, buf: &mut Block) -> Result<(), Error> {
        *buf = self.0.get(&block).map_or([0; BLOCK], |b| **b);
        Ok(())
    }
    fn write(&mut self, block: u64, buf: &Block) -> Result<(), Error> {
        self.0.insert(block, Box::new(*buf));
        Ok(())
    }
    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

const PAGES: u32 = 12_000;

fn page(i: u32, round: u32) -> Block {
    let mut b = [0; BLOCK];
    b[..4].copy_from_slice(&(i + 1).to_le_bytes());
    b[4..8].copy_from_slice(&round.to_le_bytes());
    b
}

fn sum(id: u8, _: &[u8]) -> Option<Box<dyn Guard + Send>> {
    (id == 0).then(|| Box::new(Sum) as _)
}

#[test]
fn every_large_allocation_may_fail() {
    let mut d = Sparse::default();
    let mut s = Store::format(&mut d, Box::new(Sum)).unwrap();
    let f = s.create(ROOT, "big", Kind::File, 0).unwrap();
    for i in 0..20_000 {
        let name = format!("{i}-{}", "n".repeat(60));
        until_done(|| s.create(ROOT, &name, Kind::File, 0));
    }
    let mut refusals = 0;
    for (round, checkpoint) in [(0, true), (1, false), (2, true)] {
        s.set_len(&mut d, f, u64::from(PAGES) * BLOCK as u64)
            .unwrap();
        for i in 0..PAGES {
            until_done(|| s.write_page(&mut d, f, i, &page(i, round)));
        }
        refusals += until_done(|| s.commit(&mut d, checkpoint)).1;
        s.verify(&mut d).unwrap();
        let (m, n) = until_done(|| Store::mount(&mut d, sum));
        refusals += n;
        let mut m = m.unwrap();
        assert_eq!(m.list(ROOT).unwrap().count(), 20_001);
        let mut b = [0; BLOCK];
        for i in (0..PAGES).step_by(97) {
            m.read_page(&mut d, f, i, &mut b).unwrap();
            assert_eq!(b, page(i, round), "page {i}");
        }
    }
    assert!(refusals > 20, "large allocations: {refusals}");
    // Снимок, правки после него, обход и удаление.
    while !s.at_checkpoint() {
        until_done(|| s.commit(&mut d, true));
    }
    s.snapshot("s", 0).unwrap();
    for i in (0..PAGES).step_by(3) {
        until_done(|| s.write_page(&mut d, f, i, &page(i, 3)));
    }
    until_done(|| s.commit(&mut d, true));
    refusals = until_done(|| s.open_view(&mut d, "s")).1;
    refusals += until_done(|| {
        let mut w = s.scrub()?;
        loop {
            match s.walk_next(&mut w, 1000)? {
                Progress::Done => return s.scrub_end(&w),
                Progress::Blocks(_) => {}
                Progress::Read(list) => {
                    for p in list {
                        let mut b = Box::new([0; BLOCK]);
                        d.read(p.block(), &mut b)?;
                        s.walk_feed(&mut w, p, Some(b))?;
                    }
                }
            }
        }
    })
    .1;
    refusals += until_done(|| s.drop_snapshot(&mut d, "s")).1;
    assert!(
        refusals > 5,
        "large allocations with a snapshot: {refusals}"
    );
    s.verify(&mut d).unwrap();
    while !s.at_checkpoint() {
        s.commit(&mut d, true).unwrap();
    }
    s.pin().unwrap();
    until_done(|| s.set_len(&mut d, f, u64::from(PAGES / 2) * BLOCK as u64));
    until_done(|| s.commit(&mut d, true));
    until_done(|| s.remove(ROOT, "big"));
    while s.dirty() || s.reclaimable() {
        until_done(|| s.commit(&mut d, true));
    }
    s.unpin();
    s.verify(&mut d).unwrap();
}

/// Отказ в куче посреди замены файла переименованием не оставляет цель без
/// файла (аудит 24 декабря 2026, ST-5).
#[test]
fn a_refused_rename_keeps_the_target() {
    let mut d = Sparse::default();
    let mut s = Store::format(&mut d, Box::new(Sum)).unwrap();
    for i in 0..500 {
        s.create(ROOT, &format!("{i}-{}", "n".repeat(60)), Kind::File, 0)
            .unwrap();
    }
    let new = s.create(ROOT, "new", Kind::File, 0).unwrap();
    let old = s.create(ROOT, "old", Kind::File, 0).unwrap();
    s.commit(&mut d, true).unwrap();
    // После монтирования занятое на страницах имён ещё не посчитано.
    let mut s = Store::mount(&mut d, sum).unwrap().unwrap();
    COUNTS.with(|c| c.set(true));
    let refused = s.rename(ROOT, "new", ROOT, "old");
    COUNTS.with(|c| c.set(false));
    assert_eq!(refused, Err(Error::NoMemory));
    assert_eq!(s.lookup(ROOT, "new"), Ok(new));
    assert_eq!(s.lookup(ROOT, "old"), Ok(old));
    s.rename(ROOT, "new", ROOT, "old").unwrap();
    assert_eq!(s.lookup(ROOT, "old"), Ok(new));
    assert_eq!(s.lookup(ROOT, "new"), Err(Error::NotFound));
    s.commit(&mut d, true).unwrap();
    s.verify(&mut d).unwrap();
}

/// Отказ в куче посреди удаления: убранное до него вызывающий узнаёт сразу —
/// номер уже свободен, — а повтор убирает остальное.
#[test]
fn a_refused_erase_names_what_is_gone() {
    let mut d = Sparse::default();
    let mut s = Store::format(&mut d, Box::new(Sum)).unwrap();
    let mut files = Vec::new();
    for (name, pages) in [("a", 1), ("b", 3000), ("c", 1)] {
        let f = s.create(ROOT, name, Kind::File, 0).unwrap();
        s.set_len(&mut d, f, u64::from(pages) * BLOCK as u64).unwrap();
        for i in 0..pages {
            s.write_page(&mut d, f, i, &page(i, 0)).unwrap();
        }
        files.push(f);
    }
    for name in ["a", "b", "c"] {
        s.unname(ROOT, name).unwrap();
    }
    let mut gone = Vec::new();
    PASS.with(|p| p.set(0));
    let refused = s.erase(&mut gone);
    PASS.with(|p| p.set(NEVER));
    assert_eq!(refused, Err(Error::NoMemory));
    assert_eq!(gone, files[..1]);
    assert_eq!(s.row(files[0]).err(), Some(Error::NotFound));
    s.erase(&mut gone).unwrap();
    assert_eq!(gone, files);
    s.commit(&mut d, true).unwrap();
    s.verify(&mut d).unwrap();
}
