//! Ключ диска, эпохи и хранилище под шифром.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use wsos_cipher::{Cipher, Cpu, ID, Random, Secret, unwrap, wrap};
use wsos_store::{At, BLOCK, Block, Disk, Error, Guard, Kind, MIN_BLOCKS, NO_KEY, ROOT, Store, hash};

fn cpu() -> Cpu {
    // SAFETY: в процессе xmm при вызове функции ничьи.
    unsafe { Cpu::detect(|| {}) }
}

fn fill(out: &mut [u8]) -> Result<(), ()> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    for part in out.chunks_mut(8) {
        let n = hash(9, &NEXT.fetch_add(1, Relaxed).to_le_bytes()).to_le_bytes();
        part.copy_from_slice(&n[..part.len()]);
    }
    Ok(())
}

fn random() -> Random {
    Random { fill, copy_of: || 0 }
}

fn at(block: u64) -> At {
    At { block, birth: 3, file: 4, page: 5, level: 0 }
}

#[derive(Clone)]
struct Mem(BTreeMap<u64, Box<Block>>);

impl Disk for Mem {
    fn blocks(&self) -> u64 {
        MIN_BLOCKS
    }
    fn read(&mut self, b: u64, buf: &mut Block) -> Result<(), Error> {
        *buf = self.0.get(&b).map_or([0; BLOCK], |d| **d);
        Ok(())
    }
    fn write(&mut self, b: u64, buf: &Block) -> Result<(), Error> {
        self.0.insert(b, Box::new(*buf));
        Ok(())
    }
    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

fn guard(machine: [u8; 32]) -> impl Fn(u8, &[u8]) -> Option<Box<dyn Guard + Send>> {
    move |id, keys| {
        let disk = unwrap(cpu(), &machine, 1, keys).filter(|_| id == ID)?;
        Some(Box::new(Cipher::new(cpu(), random(), disk, keys)?))
    }
}

const NAME: &str = "customers-of-the-shop";
const TEXT: &[u8] = b"card holder: a very secret line";

fn filled() -> (Mem, Store, u32) {
    let mut d = Mem(BTreeMap::new());
    let mut disk = Secret::default();
    fill(&mut disk[..]).unwrap();
    let keys = wrap(cpu(), &[1; 32], 1, &disk, [2; 12]);
    let c = Cipher::new(cpu(), random(), disk, &keys).unwrap();
    let mut s = Store::format_as(&mut d, Box::new(c), 1).unwrap();
    let f = s.create(ROOT, NAME, Kind::File, 0o600).unwrap();
    for page in 0..20 {
        let mut b = [0; BLOCK];
        b[..TEXT.len()].copy_from_slice(TEXT);
        b[100] = page as u8;
        s.set_len(&mut d, f, u64::from(page + 1) * BLOCK as u64).unwrap();
        let block = s.stage(f, page, &mut b).unwrap().unwrap();
        d.write(block, &b).unwrap();
    }
    s.commit(&mut d, true).unwrap();
    (d, s, f)
}

fn holds(d: &Mem, what: &[u8]) -> bool {
    d.0.values().any(|b| b.windows(what.len()).any(|w| w == what))
}

#[test]
fn a_taken_disk_shows_neither_names_nor_data() {
    let (mut d, s, _) = filled();
    drop(s);
    assert!(!holds(&d, TEXT) && !holds(&d, NAME.as_bytes()));
    let mut s = Store::mount_as(&mut d, 1, guard([1; 32])).unwrap().unwrap();
    let f = s.resolve(NAME).unwrap();
    let mut b = [0; BLOCK];
    s.read_page(&mut d, f, 7, &mut b).unwrap();
    assert!(b.starts_with(TEXT) && b[100] == 7);
    // Чужой ключ — отказ, и диск при этом не пуст и не испорчен.
    assert_eq!(Store::mount_as(&mut d, 1, guard([3; 32])).err(), Some(NO_KEY));
}

#[test]
fn a_moved_or_changed_block_is_an_error() {
    let (d, _, f) = filled();
    let used: Vec<u64> = d.0.keys().copied().collect();
    let supers: BTreeSet<u64> = Store::super_places().into();
    let pages = |d: &mut Mem| -> Result<Vec<u8>, Error> {
        let mut s = Store::mount_as(d, 1, guard([1; 32]))?.ok_or(NO_KEY)?;
        (0..20)
            .map(|p| {
                let mut b = [0; BLOCK];
                s.read_page(d, f, p, &mut b).map(|_| b[100])
            })
            .collect()
    };
    let right: Vec<u8> = (0..20).collect();
    assert_eq!(pages(&mut d.clone()), Ok(right.clone()));
    let mut refused = 0;
    for w in used.windows(2).filter(|w| !supers.contains(&w[0]) && !supers.contains(&w[1])) {
        let mut c = d.clone();
        let (a, b) = (c.0[&w[0]].clone(), c.0[&w[1]].clone());
        c.0.insert(w[0], b);
        c.0.insert(w[1], a);
        // Блоки прежних состояний не читаются; прочитанное чужим не бывает.
        match pages(&mut c) {
            Ok(got) => assert_eq!(got, right),
            Err(_) => refused += 1,
        }
    }
    assert!(refused >= 10, "{refused}");
}

#[test]
fn a_superblock_without_the_key_is_not_accepted() {
    let (mut d, ..) = filled();
    for b in Store::super_places() {
        let Some(s) = d.0.get_mut(&b) else { continue };
        // Назначение прежнее, поколение — другое, обычный хеш верен.
        s[16] ^= 0x40;
        let h = hash(0, &s[..BLOCK - 8]);
        s[BLOCK - 8..].copy_from_slice(&h.to_le_bytes());
    }
    let e = Store::mount_as(&mut d, 1, guard([1; 32])).err();
    assert_eq!(e, Some(Error::Corrupt("superblock stamp")));
}

#[test]
fn the_wrapped_key_opens_only_with_its_machine_and_role() {
    let mut disk = Secret::default();
    disk.copy_from_slice(&[8; 32]);
    for n in 0..=255 {
        let mut w = wrap(cpu(), &[1; 32], 1, &disk, [n; 12]);
        assert_eq!(unwrap(cpu(), &[1; 32], 1, &w).as_deref(), Some(&[8; 32]));
        assert_eq!(unwrap(Cpu::SOFT, &[1; 32], 1, &w).as_deref(), Some(&[8; 32]));
        assert!(unwrap(cpu(), &[1; 32], 2, &w).is_none());
        assert!(unwrap(cpu(), &[2; 32], 1, &w).is_none());
        w[usize::from(n) % 156] ^= 1;
        assert!(unwrap(cpu(), &[1; 32], 1, &w).is_none());
    }
    assert!(unwrap(cpu(), &[1; 32], 1, &[]).is_none());
}

#[test]
fn no_number_is_used_twice() {
    static COPY: AtomicU64 = AtomicU64::new(0);
    static BROKEN: AtomicBool = AtomicBool::new(false);
    let random = Random {
        fill: |out| if BROKEN.load(Relaxed) { Err(()) } else { fill(out) },
        copy_of: || COPY.load(Relaxed),
    };
    let mut c = Cipher::new(cpu(), random, Secret::default(), &[]).unwrap();
    let mut seen = BTreeSet::new();
    let mut sealed = Vec::new();
    // Машину продолжают из снимка памяти снова и снова, и случайных чисел нет.
    for i in 0..100 {
        if i % 10 == 0 {
            COPY.fetch_add(1, Relaxed);
            BROKEN.store(i > 50, Relaxed);
        }
        let mut b = [i as u8; BLOCK];
        let s = c.seal(&at(i), &mut b);
        assert!(seen.insert(s[16..].to_vec()), "{i}");
        sealed.push((i, s, b));
    }
    for (i, s, mut b) in sealed {
        assert!(!c.open(&at(i + 1), &s, &mut b.clone()), "another place");
        assert!(c.open(&at(i), &s, &mut b) && b == [i as u8; BLOCK]);
    }
}
