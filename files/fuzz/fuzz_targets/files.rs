//! Хранилище файлов с произвольной записью журнала: монтирование не паникует и
//! не выделяет память по чужим числам; то, что смонтировалось, принимает
//! изменения, и новое состояние монтируется тем же.
#![no_main]

use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;
use wsos_files::{BLOCK, Disk, Draft, Error, File, MIN_BLOCKS, Node, ROLE, Store, hash, sum_table};
use wsos_store::head::{FIRST, Head, PLACES};

/// Только записанные блоки: наименьший диск — 128 МиБ.
struct Mem(BTreeMap<u64, [u8; BLOCK]>);

impl Disk for Mem {
    fn blocks(&self) -> u64 {
        MIN_BLOCKS
    }
    fn read(&mut self, block: u64, buf: &mut [u8; BLOCK]) -> Result<(), Error> {
        assert!(block < MIN_BLOCKS);
        *buf = self.0.get(&block).copied().unwrap_or([0; BLOCK]);
        Ok(())
    }
    fn write(&mut self, block: u64, buf: &[u8; BLOCK]) -> Result<(), Error> {
        assert!(block < MIN_BLOCKS);
        self.0.insert(block, *buf);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

fn names(s: &Store) -> Vec<(String, Option<(u64, u64)>)> {
    s.iter()
        .map(|(p, n)| match n {
            Node::Dir => (p, None),
            Node::File(f) => (p, Some((f.id, f.size))),
        })
        .collect()
}

fuzz_target!(|data: &[u8]| {
    // Запись журнала — вход фаззера с первого блока данных; суперблок и
    // хеши верные.
    let data = &data[..data.len().min(8 * BLOCK)];
    let mut disk = Mem(BTreeMap::new());
    for (i, chunk) in data.chunks(BLOCK).enumerate() {
        let mut b = [0; BLOCK];
        b[..chunk.len()].copy_from_slice(chunk);
        disk.0.insert(FIRST + i as u64, b);
    }
    let mut seal = [0; 32];
    seal[..8].copy_from_slice(&hash(data).to_le_bytes());
    seal[8..12].copy_from_slice(&(data.len() as u32).to_le_bytes());
    let head = Head {
        role: ROLE,
        generation: 5,
        blocks: MIN_BLOCKS,
        block: FIRST,
        birth: 5,
        seal,
        ..Head::default()
    };
    disk.0.insert(PLACES[1][0], *head.encode());

    let Ok(Some(mut s)) = Store::mount(&mut disk, |_, _| None) else {
        return;
    };
    let first = s.iter().next().map(|(p, n)| (p, *n == Node::Dir));
    if let Some((p, dir)) = first {
        let _ = s.rename(&p, "moved", true, 8192);
        let _ = s.remove("moved", dir);
    }
    let mut draft = Draft::default();
    if s.extend(&mut draft, 3).is_ok() {
        let (_, sums) = sum_table(0, &[1], None);
        let file = File {
            id: s.new_id(),
            size: 10,
            mtime: 0,
            sums,
            wide: false,
            extents: Vec::new(),
        };
        if s.finish(&mut draft, "fuzz", file, true).is_err() {
            s.abandon(draft);
        }
    }
    // Пока фиксации освобождают место, которое держал откат.
    let mut done = false;
    for _ in 0..4 {
        match s.commit(&mut disk) {
            Ok(true) => done = true,
            Ok(false) => break,
            Err(_) => return,
        }
    }
    if done {
        let again = Store::mount(&mut disk, |_, _| None).unwrap().unwrap();
        assert_eq!(names(&again), names(&s));
        assert_eq!(again.free(), s.free());
    }
});
