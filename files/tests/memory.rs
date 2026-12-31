//! Нехватка кучи в `/files`: каждое большое выделение отказывает по очереди.
//! Отказ — ошибка, каталог прежний, повтор доводит дело до конца.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use wsos_files::{BLOCK, Disk, Error, MIN_BLOCKS, Refused, Store};

/// Куча, у которой на этом потоке отказывает заданное по счёту выделение от
/// [`LARGE`] байт. Обычный `Vec` на таком отказе обрывает весь тест, как ядро —
/// всю машину; меньшие выделения прикрывает запас кучи ядра.
struct Faulty;

const MOST: u64 = 8192;
const LARGE: usize = 16 * 1024;
const NEVER: u64 = u64::MAX;

thread_local! {
    /// Сколько больших выделений ещё пройдёт и сколько подряд откажет за ними.
    static PLAN: Cell<(u64, u64)> = const { Cell::new((NEVER, 0)) };
}

fn refused(size: usize) -> bool {
    size >= LARGE
        && PLAN.with(|p| match p.get() {
            (NEVER, _) | (0, 0) => false,
            (0, fail) => {
                p.set((0, fail - 1));
                true
            }
            (pass, fail) => {
                p.set((pass - 1, fail));
                false
            }
        })
}

// SAFETY: отказ — нулевой указатель, остальное делает системная куча.
unsafe impl GlobalAlloc for Faulty {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if refused(l.size()) {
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

/// Выполняет `f`, пока отказывают `fail` больших выделений после `pass`.
fn starve<R>(pass: u64, fail: u64, f: impl FnOnce() -> R) -> R {
    PLAN.with(|p| p.set((pass, fail)));
    let r = f();
    PLAN.with(|p| p.set((NEVER, 0)));
    r
}

/// Повторяет `f`, роняя по очереди первое, второе... большое выделение, пока
/// не удастся; сколько раз было отказано.
fn until_done<R>(mut f: impl FnMut() -> Option<R>) -> (R, u64) {
    for n in 0.. {
        if let Some(r) = starve(n, 1, &mut f) {
            return (r, n);
        }
    }
    unreachable!()
}

struct Mem(Vec<[u8; BLOCK]>);

impl Disk for Mem {
    fn blocks(&self) -> u64 {
        self.0.len() as u64
    }
    fn read(&mut self, block: u64, buf: &mut [u8; BLOCK]) -> Result<(), Error> {
        *buf = self.0[block as usize];
        Ok(())
    }
    fn write(&mut self, block: u64, buf: &[u8; BLOCK]) -> Result<(), Error> {
        self.0[block as usize] = *buf;
        Ok(())
    }
    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

/// `None` — не хватило памяти; прочие ошибки здесь — провал.
fn done<R>(r: Result<R, Error>) -> Option<R> {
    match r {
        Ok(r) => Some(r),
        Err(Error::NoMemory) => None,
        Err(e) => panic!("{e:?}"),
    }
}

fn kept<R>(r: Result<R, Refused>) -> Option<R> {
    match r {
        Ok(r) => Some(r),
        Err(Refused::Memory) => None,
        Err(e) => panic!("{e:?}"),
    }
}

fn names(s: &Store) -> Vec<String> {
    s.iter().map(|(p, _)| p).collect()
}

fn check(d: &mut Mem, s: &Store) {
    let again = until_done(|| done(Store::mount(d, |_, _| None))).0.unwrap();
    assert_eq!(names(&again), names(s));
}

const DIRS: usize = 3000;

fn filled(d: &mut Mem) -> Store {
    let mut s = Store::format(d, None).unwrap();
    s.mkdir("top").unwrap();
    for i in 0..DIRS {
        let path = format!("top/{i}-{}", "n".repeat(200));
        until_done(|| kept(s.mkdir(&path)));
    }
    s
}

#[test]
fn every_large_allocation_may_fail() {
    let mut d = Mem(vec![[0; BLOCK]; MIN_BLOCKS as usize]);
    let mut s = filled(&mut d);
    let (_, failed) = until_done(|| done(s.commit(&mut d)));
    assert!(failed > 1, "a commit has large allocations: {failed}");
    check(&mut d, &s);
    let before = names(&s);
    let (_, failed) = until_done(|| {
        let r = kept(s.rename("top", "new", false, MOST));
        if r.is_none() {
            assert_eq!(names(&s), before);
        }
        r
    });
    // Перенос имён не копирует.
    assert_eq!(failed, 0);
    until_done(|| done(s.commit(&mut d)));
    check(&mut d, &s);
}

/// Каталог целиком не помещается в память: журнал растёт дальше, а
/// переписывается, когда память есть.
#[test]
fn journal_goes_on_without_memory_for_the_catalogue() {
    let mut d = Mem(vec![[0; BLOCK]; MIN_BLOCKS as usize]);
    let mut s = filled(&mut d);
    s.commit(&mut d).unwrap();
    for i in 0..500 {
        s.mkdir("x").unwrap();
        s.remove("x", true).unwrap();
        starve(0, NEVER, || s.commit(&mut d)).unwrap_or_else(|e| panic!("commit {i}: {e:?}"));
    }
    check(&mut d, &s);
    let free = s.free();
    s.mkdir("y").unwrap();
    s.commit(&mut d).unwrap();
    // Прежний журнал свободен после следующей фиксации: на него ещё можно
    // откатиться.
    while s.commit(&mut d).unwrap() {}
    assert!(s.free() > free + 400, "the journal was not rewritten");
    check(&mut d, &s);
}

/// Диск с большой машины на маленькой: куча кончилась на середине каталога.
/// Ответ — отказ, а не порча и не прежнее состояние; диск цел.
#[test]
fn a_catalogue_larger_than_the_heap_is_refused() {
    let mut d = Mem(vec![[0; BLOCK]; MIN_BLOCKS as usize]);
    let mut s = filled(&mut d);
    until_done(|| done(s.commit(&mut d)));
    let mount = |d: &mut Mem, heap: u64| {
        let used = Cell::new(0);
        let r = Store::mount_within(d, |_, _| None, |n| {
            used.set(used.get() + n);
            used.get() <= heap
        });
        (r.map(|s| s.map(|s| names(&s).len())), used.get())
    };
    let (all, need) = mount(&mut d, u64::MAX);
    assert_eq!(all, Ok(Some(DIRS + 1)));
    assert!(need > DIRS as u64 * 700, "{need}");
    for heap in [0, need / 2, need - 1] {
        assert_eq!(mount(&mut d, heap).0, Err(Error::NoMemory), "{heap}");
    }
    assert_eq!(mount(&mut d, need).0, Ok(Some(DIRS + 1)));
}
