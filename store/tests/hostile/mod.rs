//! Общее для фаззера и теста: образец хранилища, байты которого меняет
//! `data`, и всё, что с ним делает ядро.

use std::collections::BTreeMap;
use std::sync::OnceLock;
use wsos_store::{
    At, BLOCK, Block, Disk, Error, Guard, Kind, MIN_BLOCKS, Need, Progress, ROOT, Seal, Store,
};

/// Печать сходится всегда: иначе изменённые байты дальше неё не ушли бы.
struct Any;

impl Guard for Any {
    fn id(&self) -> u8 {
        1
    }
    fn wide(&self) -> bool {
        false
    }
    fn seal(&mut self, _: &At, _: &mut Block) -> Seal {
        [0; 32]
    }
    fn open(&self, _: &At, _: &Seal, _: &mut Block) -> bool {
        true
    }
}

#[derive(Clone, Default)]
struct Mem(BTreeMap<u64, Box<Block>>);

impl Disk for Mem {
    fn blocks(&self) -> u64 {
        MIN_BLOCKS
    }
    fn read(&mut self, block: u64, buf: &mut Block) -> Result<(), Error> {
        assert!(block < MIN_BLOCKS, "read past the disk");
        *buf = self.0.get(&block).map_or([0; BLOCK], |b| **b);
        Ok(())
    }
    fn write(&mut self, block: u64, buf: &Block) -> Result<(), Error> {
        assert!(block < MIN_BLOCKS, "write past the disk");
        self.0.insert(block, Box::new(*buf));
        Ok(())
    }
    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

/// Хранилище со всеми видами записей: деревья, усечение, удалённое, журнал.
/// Второе поле — блоки метаданных.
fn sample() -> &'static (Mem, Vec<u64>) {
    static SAMPLE: OnceLock<(Mem, Vec<u64>)> = OnceLock::new();
    SAMPLE.get_or_init(|| {
        let mut d = Mem::default();
        let mut s = Store::format(&mut d, Box::new(Any)).unwrap();
        let dir = s.create(ROOT, "dir", Kind::Dir, 0).unwrap();
        for (i, at) in [(0, ROOT), (1, dir), (2, dir), (3, dir)] {
            let f = s.create(at, &format!("f{i}"), Kind::File, 0).unwrap();
            s.set_len(&mut d, f, 400 * BLOCK as u64).unwrap();
            for p in (0..400).step_by(57) {
                s.write_page(&mut d, f, p, &[0xee; BLOCK]).unwrap();
            }
        }
        s.commit(&mut d, true).unwrap();
        s.snapshot("one", 0).unwrap();
        let f = s.resolve("dir/f3").unwrap();
        s.write_page(&mut d, f, 5, &[0xee; BLOCK]).unwrap();
        s.commit(&mut d, true).unwrap();
        s.snapshot("two", 0).unwrap();
        let f = s.resolve("dir/f1").unwrap();
        s.set_len(&mut d, f, 100 * BLOCK as u64).unwrap();
        s.remove(dir, "f2").unwrap();
        s.commit(&mut d, false).unwrap();
        let g = s.create(dir, "g", Kind::File, 0).unwrap();
        s.set_len(&mut d, g, 5000).unwrap();
        s.write_page(&mut d, g, 0, &[0xee; BLOCK]).unwrap();
        s.commit(&mut d, false).unwrap();
        let data = |b: &&u64| d.0[*b][0] != 0xee;
        let blocks = d.0.keys().filter(data).copied().collect();
        (d, blocks)
    })
}

/// Четвёрками байтов: блок, место (два байта), значение.
pub fn run(data: &[u8]) {
    let (disk, blocks) = sample();
    let mut d = disk.clone();
    for w in data.as_chunks::<4>().0.iter().take(64) {
        let b = blocks[usize::from(w[0]) % blocks.len()];
        let at = usize::from(u16::from_le_bytes([w[1], w[2]])) % BLOCK;
        if let Some(b) = d.0.get_mut(&b) {
            b[at] = w[3];
        }
    }
    let any = |_: u8, _: &[u8]| Some(Box::new(Any) as Box<dyn Guard + Send>);
    let Ok(Some(mut s)) = Store::mount(&mut d, any) else {
        return;
    };
    let _ = s.verify(&mut d);
    snapshots(&mut s, &mut d, data.len());
    let mut files = Vec::new();
    for dir in ["", "dir"] {
        let Ok(id) = s.resolve(dir) else { continue };
        let Ok(list) = s.list(id) else { continue };
        files.extend(list.map(|(n, f)| (id, n.to_string(), f)));
    }
    let mut b = [0; BLOCK];
    for (i, (dir, name, f)) in files.iter().enumerate() {
        for p in [0, 57, 399, u32::MAX] {
            let _ = s.read_page(&mut d, *f, p, &mut b);
        }
        let _ = match i % 4 {
            0 => s.write_page(&mut d, *f, 57, &[1; BLOCK]),
            1 => s.set_len(&mut d, *f, 57 * BLOCK as u64 + 5),
            2 => s.remove(*dir, name),
            _ => s.rename(*dir, name, ROOT, "moved"),
        };
        let _ = s.commit(&mut d, false);
    }
    let _ = s.create(ROOT, "new", Kind::File, 0);
    let _ = s.missing(&Need::Checkpoint, 64);
    for _ in 0..3 {
        let _ = s.commit(&mut d, true);
    }
    let _ = s.verify(&mut d);
}

/// Чтение снимка, сравнение, проверка, возврат к нему и удаление.
fn snapshots(s: &mut Store, d: &mut Mem, n: usize) {
    let read = |d: &mut Mem, b: u64| {
        let mut buf = Box::new([0; BLOCK]);
        d.read(b, &mut buf).is_ok().then_some(buf)
    };
    if let Ok(v) = s.open_view(d, "two")
        && let Ok(f) = v.resolve("dir/f1")
    {
        let _ = s.locate_view(d, &v, f, 57);
    }
    for changes in [true, false] {
        let w = if changes {
            s.changes("one", "two")
        } else {
            s.scrub()
        };
        let Ok(mut w) = w else { continue };
        loop {
            match s.walk_next(&mut w, 40) {
                Ok(Progress::Read(list)) => {
                    let fed = list.into_iter().try_for_each(|p| {
                        let b = read(d, p.block());
                        s.walk_feed(&mut w, p, b)
                    });
                    if fed.is_err() {
                        break;
                    }
                }
                Ok(Progress::Blocks(_)) => {}
                Ok(Progress::Done) | Err(_) => break,
            }
        }
        let _ = s.scrub_end(&w);
    }
    if n % 8 == 0
        && let Ok(v) = s.open_view(d, "one")
    {
        for _ in 0..3 {
            if !s.at_checkpoint() {
                let _ = s.commit(d, true);
            }
        }
        let _ = s.rewind(v, "left", 0);
        let _ = s.commit(d, false);
        let _ = s.verify(d);
    }
    if n % 2 == 1 || n % 3 == 0 {
        let name = ["one", "two"][n / 4 % 2];
        let _ = s.drop_snapshot(d, name);
    }
    let _ = Store::probe(d);
}
