//! Память хранилища под ровной нагрузкой: сколько бы фиксаций ни прошло,
//! занятое не растёт — журнал и всё, что при нём, сбрасывает контрольная точка.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use wsos_store::{BLOCK, Block, Disk, Error, GROUP, Kind, ROOT, Store, Sum};

/// Считает занятое этим потоком.
struct Counting;

thread_local! {
    static LIVE: Cell<isize> = const { Cell::new(0) };
}

fn add(n: isize) {
    LIVE.with(|l| l.set(l.get() + n));
}

// SAFETY: выделяет системная куча, здесь только счёт.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        add(l.size() as isize);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        add(-(l.size() as isize));
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static HEAP: Counting = Counting;

/// Диск, который сам память во время опыта не берёт.
struct Flat(Vec<u8>);

impl Disk for Flat {
    fn blocks(&self) -> u64 {
        GROUP
    }
    fn read(&mut self, block: u64, buf: &mut Block) -> Result<(), Error> {
        buf.copy_from_slice(&self.0[block as usize * BLOCK..][..BLOCK]);
        Ok(())
    }
    fn write(&mut self, block: u64, buf: &Block) -> Result<(), Error> {
        self.0[block as usize * BLOCK..][..BLOCK].copy_from_slice(buf);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

#[test]
fn a_steady_writer_does_not_grow_the_store() {
    /// Фиксаций в одном окне: больше, чем между двумя контрольными точками.
    const WINDOW: u32 = 2_000;
    let mut d = Flat(vec![0; GROUP as usize * BLOCK]);
    let mut s = Store::format(&mut d, Box::new(Sum)).unwrap();
    let db = s.create(ROOT, "db", Kind::File, 0).unwrap();
    let wal = s.create(ROOT, "db-wal", Kind::File, 0).unwrap();
    s.set_len(&mut d, db, 64 * BLOCK as u64).unwrap();
    let before = LIVE.with(Cell::get);
    let mut peaks = Vec::new();
    for window in 0..8 {
        let mut peak = 0;
        for i in window * WINDOW..(window + 1) * WINDOW {
            // Как SQLite в WAL: журнал растёт, а каждые 25 транзакций
            // переносится в базу и начинается заново.
            let mut b = [0; BLOCK];
            b[..4].copy_from_slice(&i.to_le_bytes());
            let at = i % 25;
            if at == 0 {
                s.write_page(&mut d, db, i / 25 % 64, &b).unwrap();
            }
            s.set_len(&mut d, wal, u64::from(at + 1) * BLOCK as u64)
                .unwrap();
            s.write_page(&mut d, wal, at, &b).unwrap();
            let checkpoint = s.due();
            s.commit(&mut d, checkpoint).unwrap();
            peak = peak.max(LIVE.with(Cell::get) - before);
        }
        peaks.push(peak);
    }
    println!("peaks of the windows: {peaks:?}");
    let (first, last) = (peaks[1], peaks[peaks.len() - 1]);
    assert!(
        last <= first + first / 20,
        "the store keeps growing: {peaks:?}"
    );
}
