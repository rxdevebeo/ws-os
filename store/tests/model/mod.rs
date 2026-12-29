//! Общее для проверок: диск и образец содержимого в памяти, пробный шифр,
//! случайные вызовы.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use wsos_store::{At, BLOCK, Block, Disk, Error, Guard, Kind, ROOT, Seal, Store, Sum, View, hash};

/// Пробный шифр: поток от одноразового числа и метка. Не защищает ничего, но
/// замечает всё, что заметил бы настоящий: чужое место, чужой ключ, повтор
/// числа ([`Toy::seal`] — счётчик), чтение без расшифровки.
pub struct Toy {
    pub epoch: u64,
    pub counter: u64,
}

impl Toy {
    fn stream(epoch: u64, counter: u64, data: &mut Block) {
        for (i, w) in data.chunks_mut(8).enumerate() {
            let k = hash(epoch ^ counter.rotate_left(32), &(i as u64).to_le_bytes());
            w.iter_mut().zip(k.to_le_bytes()).for_each(|(b, k)| *b ^= k);
        }
    }

    fn tag(at: &At, epoch: u64, counter: u64, data: &Block) -> [u8; 16] {
        let seed = hash(7, format!("{at:?} {epoch} {counter}").as_bytes());
        let mut t = [0; 16];
        t[..8].copy_from_slice(&hash(seed, data).to_le_bytes());
        t[8..].copy_from_slice(&hash(!seed, data).to_le_bytes());
        t
    }
}

impl Guard for Toy {
    fn id(&self) -> u8 {
        200
    }
    fn wide(&self) -> bool {
        true
    }
    fn seal(&mut self, at: &At, data: &mut Block) -> Seal {
        self.counter += 1;
        Toy::stream(self.epoch, self.counter, data);
        let mut s = [0; 32];
        s[..16].copy_from_slice(&Toy::tag(at, self.epoch, self.counter, data));
        s[16..24].copy_from_slice(&self.epoch.to_le_bytes());
        s[24..].copy_from_slice(&self.counter.to_le_bytes());
        s
    }
    fn open(&self, at: &At, seal: &Seal, data: &mut Block) -> bool {
        let n = |i: usize| u64::from_le_bytes(seal[i..i + 8].try_into().unwrap());
        if Toy::tag(at, n(16), n(24), data) != seal[..16] {
            return false;
        }
        Toy::stream(n(16), n(24), data);
        true
    }
}

pub fn guard(id: u8) -> Option<Box<dyn Guard + Send>> {
    static EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    match id {
        0 => Some(Box::new(Sum)),
        200 => Some(Box::new(Toy {
            epoch: EPOCH.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            counter: 0,
        })),
        _ => None,
    }
}

pub const GUARDS: [u8; 2] = [0, 200];

/// Блок и содержимое; `None` — сброс.
pub type Write = Option<(u64, Box<Block>)>;

/// Диск в памяти: только записанные блоки. Помнит записи после сброса.
#[derive(Clone, Default)]
pub struct Mem {
    pub blocks: u64,
    pub data: BTreeMap<u64, Box<Block>>,
    /// Всё записанное, по порядку.
    pub log: Option<Vec<Write>>,
    /// Через столько записей диск откажет.
    pub fail_after: Option<usize>,
    /// Блоки, которые диск не читает.
    pub unread: BTreeSet<u64>,
    pub reads: usize,
    pub writes: usize,
}

impl Mem {
    pub fn new(blocks: u64) -> Mem {
        Mem {
            blocks,
            ..Mem::default()
        }
    }
}

impl Disk for Mem {
    fn blocks(&self) -> u64 {
        self.blocks
    }
    fn read(&mut self, block: u64, buf: &mut Block) -> Result<(), Error> {
        assert!(block < self.blocks, "read past the disk");
        self.reads += 1;
        if self.unread.contains(&block) {
            return Err(Error::Io);
        }
        match self.data.get(&block) {
            Some(b) => buf.copy_from_slice(&**b),
            None => buf.fill(0),
        }
        Ok(())
    }
    fn write(&mut self, block: u64, buf: &Block) -> Result<(), Error> {
        assert!(block < self.blocks, "write past the disk");
        if let Some(n) = &mut self.fail_after {
            if *n == 0 {
                return Err(Error::Io);
            }
            *n -= 1;
        }
        self.writes += 1;
        self.data.insert(block, Box::new(*buf));
        if let Some(l) = &mut self.log {
            l.push(Some((block, Box::new(*buf))));
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<(), Error> {
        if let Some(l) = &mut self.log {
            l.push(None);
        }
        Ok(())
    }
}

pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
        hash(1, &self.0.to_le_bytes())
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Содержимое: путь → `None` (каталог) или длина и непустые страницы.
pub type Content = BTreeMap<String, Option<(u64, BTreeMap<u32, u64>)>>;

/// Страница по метке: у каждой записи своя.
pub fn page(mark: u64, len: usize) -> Block {
    let mut b = [0u8; BLOCK];
    for (i, w) in b.chunks_mut(8).enumerate() {
        w.copy_from_slice(&(mark | 1).wrapping_mul(i as u64 * 2 + 1).to_le_bytes());
    }
    b[len..].fill(0);
    b
}

pub fn tail(len: u64, p: u32) -> usize {
    (len - u64::from(p) * BLOCK as u64).min(BLOCK as u64) as usize
}

/// Рабочее состояние сходится с образцом.
pub fn check(s: &mut Store, d: &mut Mem, want: &Content) {
    compare(s, d, None, want);
}

pub fn check_view(s: &mut Store, d: &mut Mem, v: &View, want: &Content) {
    compare(s, d, Some(v), want);
}

fn compare(s: &mut Store, d: &mut Mem, v: Option<&View>, want: &Content) {
    let mut seen = BTreeSet::new();
    let mut walk = vec![(ROOT, String::new())];
    while let Some((dir, path)) = walk.pop() {
        let name = |(n, id): (&str, u32)| (format!("{path}{n}"), id);
        let list: Vec<(String, u32)> = match v {
            Some(v) => v.list(dir).unwrap().map(name).collect(),
            None => s.list(dir).unwrap().map(name).collect(),
        };
        for (path, id) in list {
            let w = want.get(&path).unwrap_or_else(|| panic!("extra {path}"));
            let row = v.map_or_else(|| s.row(id), |v| v.row(id)).unwrap();
            match w {
                None => {
                    assert_eq!(row.kind, Kind::Dir);
                    walk.push((id, format!("{path}/")));
                }
                Some((len, pages)) => {
                    assert_eq!(row.len, *len, "{path}");
                    let mut near: BTreeSet<u32> = pages.keys().copied().collect();
                    near.extend([0, 169, 170, 84, 85, (len / BLOCK as u64) as u32]);
                    for p in near {
                        let mut b = [0u8; BLOCK];
                        match v {
                            None => s.read_page(d, id, p, &mut b).unwrap(),
                            Some(v) => {
                                if let Some(at) = s.locate_view(d, v, id, p).unwrap() {
                                    d.read(at.block(), &mut b).unwrap();
                                    assert!(s.open(&at, &mut b));
                                }
                            }
                        }
                        let w = pages.get(&p).map(|&m| page(m, tail(*len, p)));
                        assert!(b == w.unwrap_or([0; BLOCK]), "{path} page {p}");
                    }
                }
            }
            seen.insert(path);
        }
    }
    assert_eq!(seen.len(), want.len(), "missing names");
}

pub fn mount(d: &mut Mem) -> Store {
    Store::mount(d, guard).unwrap().expect("a store")
}

/// Одно случайное изменение хранилища и образца.
pub fn step(s: &mut Store, d: &mut Mem, want: &mut Content, r: &mut Rng, wide: u64) {
    let dirs = ["", "a/", "b/"];
    let path = format!(
        "{}{}",
        dirs[r.below(3) as usize],
        ["x", "y", "long-name", "z"][r.below(4) as usize]
    );
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", &path));
    let dir_id = s.resolve(dir);
    let here = want.get(&path).cloned();
    match r.below(20) {
        0 => {
            let name = ["a", "b"][r.below(2) as usize];
            let new = s.create(ROOT, name, Kind::Dir, 0o700);
            assert_eq!(new.is_ok(), !want.contains_key(name));
            want.entry(name.into()).or_insert(None);
        }
        1 => {
            let Ok(dir) = dir_id else { return };
            let gone = s.remove(dir, name);
            assert_eq!(gone.is_ok(), want.remove(&path).is_some(), "{path}");
        }
        2 => {
            let to = format!("{}moved", dirs[r.below(3) as usize]);
            let (to_dir, new) = to.rsplit_once('/').unwrap_or(("", &to));
            let (Ok(dir), Ok(to_dir), Some(f)) = (dir_id, s.resolve(to_dir), here) else {
                return;
            };
            s.rename(dir, name, to_dir, new).unwrap();
            want.remove(&path);
            want.insert(to, f);
        }
        3 => {
            let name = ["a", "b"][r.below(2) as usize];
            let empty = !want.keys().any(|k| k.starts_with(&format!("{name}/")));
            let gone = s.remove(ROOT, name);
            if empty {
                assert_eq!(gone.is_ok(), want.remove(name).is_some());
            } else {
                assert_eq!(gone, Err(Error::NotEmpty));
            }
        }
        4 | 5 => {
            let Some(Some((len, pages))) = want.get_mut(&path) else {
                return;
            };
            let id = s.resolve(&path).unwrap();
            let new = if r.below(3) == 0 {
                0
            } else {
                r.below(wide * BLOCK as u64)
            };
            s.set_len(d, id, new).unwrap();
            // Образец помнит страницы по метке: усечённая посередине
            // переписывается целиком.
            let end = new.div_ceil(BLOCK as u64) as u32;
            pages.retain(|&p, _| p < end);
            let last = (new / BLOCK as u64) as u32;
            let cut = new < *len && !new.is_multiple_of(BLOCK as u64);
            let short = pages.contains_key(&last) && (cut || new > *len);
            *len = new;
            if short {
                let m = r.next();
                s.write_page(d, id, last, &page(m, BLOCK)).unwrap();
                pages.insert(last, m);
            }
            // Прежняя неполная последняя страница при росте хранит нули.
            for (&p, &mut m) in pages.iter_mut() {
                let b = page(m, tail(new, p));
                s.write_page(d, id, p, &b).unwrap();
            }
        }
        _ => {
            let Ok(dir) = dir_id else { return };
            if here.is_none() {
                s.create(dir, name, Kind::File, 0o600).unwrap();
                want.insert(path.clone(), Some((0, BTreeMap::new())));
            }
            let id = s.resolve(&path).unwrap();
            let Some(Some((len, pages))) = want.get_mut(&path) else {
                return;
            };
            let p = r.below(wide) as u32;
            let end = (u64::from(p) + 1) * BLOCK as u64;
            if *len < end {
                s.set_len(d, id, end).unwrap();
                for (&p, &m) in pages.iter() {
                    s.write_page(d, id, p, &page(m, tail(end, p))).unwrap();
                }
                *len = end;
            }
            if r.below(8) == 0 {
                s.write_page(d, id, p, &[0; BLOCK]).unwrap();
                pages.remove(&p);
            } else {
                let m = r.next();
                s.write_page(d, id, p, &page(m, BLOCK)).unwrap();
                pages.insert(p, m);
            }
        }
    }
}
