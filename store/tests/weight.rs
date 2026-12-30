//! Сколько кучи берёт фиксация десятков тысяч мелких файлов: ядро проверяет
//! место до неё (`LEAF_HEAP`, `PAGE_HEAP` в `kernel/src/volume/commit.rs`), и
//! заниженная оценка — паника посреди фиксации, а не отказ.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::BTreeMap;
use wsos_store::{BLOCK, Block, Disk, Error, GROUP, Kind, ROOT, Store, Sum};

/// Считает выделения потока, как куча ядра: до 64 КиБ — степенями двойки.
/// Блоки по 4 КиБ не в счёт: в ядре это страницы памяти или таблица файлов.
struct Counting;

thread_local! {
    static USED: Cell<i64> = const { Cell::new(0) };
    static PEAK: Cell<i64> = const { Cell::new(0) };
}

fn count(size: usize, sign: i64) {
    if size == BLOCK {
        return;
    }
    let size = match size {
        0..=65536 => size.max(16).next_power_of_two(),
        _ => size,
    };
    let _ = USED.try_with(|u| {
        u.set(u.get() + sign * size as i64);
        let _ = PEAK.try_with(|p| p.set(p.get().max(u.get())));
    });
}

// SAFETY: выделяет системная куча.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        count(l.size(), 1);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        count(l.size(), -1);
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static HEAP: Counting = Counting;

#[derive(Default)]
struct Sparse(BTreeMap<u64, Box<Block>>);

impl Disk for Sparse {
    fn blocks(&self) -> u64 {
        GROUP * 32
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

const FILES: u32 = 40_000;

/// Возврат тома к снимку: прежние файлы уходят, новые приходят одной
/// фиксацией.
#[test]
fn a_commit_of_small_files_fits_its_estimate() {
    for pages in [1u32, 4] {
        let mut d = Sparse::default();
        let mut s = Store::format(&mut d, Box::new(Sum)).unwrap();
        for round in 0..2 {
            // Диск теста тоже в куче: сначала только хранилище.
            let start = USED.with(Cell::get);
            PEAK.with(|p| p.set(start));
            if round > 0 {
                // Прежние держит снимок, как при возврате.
                while !s.at_checkpoint() {
                    s.commit(&mut d, true).unwrap();
                }
                s.snapshot("before", 0).unwrap();
                s.commit(&mut d, false).unwrap();
                PEAK.with(|p| p.set(start));
                for i in 0..FILES {
                    s.unname(ROOT, &format!("{i:020}")).unwrap();
                }
            }
            let data = [7; BLOCK];
            for i in 0..FILES {
                let f = s.create(ROOT, &format!("{i:020}"), Kind::File, 0).unwrap();
                s.set_len(&mut d, f, u64::from(pages) * BLOCK as u64).unwrap();
                for p in 0..pages {
                    s.write_page(&mut d, f, p, &data).unwrap();
                }
            }
            s.erase(&mut Vec::new()).unwrap();
            s.commit(&mut d, true).unwrap();
            let peak = PEAK.with(Cell::get) - start;
            let each = peak / i64::from(FILES);
            println!("{pages} pages, round {round}: {each} bytes a file");
            let most = 896 + 160 * i64::from(pages);
            assert!(each < most, "{each} bytes a file of {pages} pages");
        }
    }
}
