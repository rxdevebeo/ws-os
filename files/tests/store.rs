//! Хранилище файлов на диске в памяти: сбой на каждой записи и сбросе, любая
//! часть несброшенных записей потеряна; повторное использование места,
//! открытые удалённые файлы, порча.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use wsos_cipher::{Cpu, Random, Secret};
use wsos_store::Guard;
use wsos_store::head::PLACES;
use wsos_files::{
    At, BLOCK, Bulk, CHUNK, Cipher, Disk, Draft, Error, File, MAX_PATH, MIN_BLOCKS, NO_KEY, Node, ROLE, Refused, Seal,
    Size, Store, chunk_at, chunks, data_blocks, from_words, hash, sum_table, to_words, words,
};

/// Сколько имён обходит перенос.
const MOST: u64 = 8192;

/// Диск с кэшем: запись до `flush` может пропасть. После `fail_after` операций
/// записи и сброса всё — ошибка. Хранит только записанные блоки: наименьший
/// диск — 128 МиБ.
#[derive(Clone)]
struct Mem {
    size: u64,
    stable: BTreeMap<u64, [u8; BLOCK]>,
    cached: Vec<(u64, [u8; BLOCK])>,
    ops: usize,
    fail_after: usize,
    /// Блоки, которые диск не читает.
    unread: BTreeSet<u64>,
}

impl Mem {
    fn new(blocks: u64) -> Self {
        Self {
            size: blocks,
            stable: BTreeMap::new(),
            cached: Vec::new(),
            ops: 0,
            fail_after: usize::MAX,
            unread: BTreeSet::new(),
        }
    }

    fn step(&mut self) -> Result<(), Error> {
        self.ops += 1;
        if self.ops > self.fail_after {
            return Err(Error::Io);
        }
        Ok(())
    }

    /// Питание пропало: из несброшенных записей остались отмеченные в `keep`.
    fn crash(&self, keep: u64) -> Self {
        let mut d = Self {
            cached: Vec::new(),
            ops: 0,
            fail_after: usize::MAX,
            size: self.size,
            stable: self.stable.clone(),
            unread: self.unread.clone(),
        };
        for (i, (b, data)) in self.cached.iter().enumerate() {
            if keep >> (i % 64) & 1 == 1 {
                d.stable.insert(*b, *data);
            }
        }
        d
    }
}

impl Disk for Mem {
    fn blocks(&self) -> u64 {
        self.size
    }
    fn read(&mut self, block: u64, buf: &mut [u8; BLOCK]) -> Result<(), Error> {
        if self.unread.contains(&block) {
            return Err(Error::Io);
        }
        let cached = self.cached.iter().rev().find(|(b, _)| *b == block);
        assert!(block < self.size, "read beyond the disk");
        let stable = self.stable.get(&block).copied().unwrap_or([0; BLOCK]);
        *buf = cached.map_or(stable, |(_, d)| *d);
        Ok(())
    }
    fn write(&mut self, block: u64, buf: &[u8; BLOCK]) -> Result<(), Error> {
        assert!(block < self.size, "write beyond the disk");
        self.step()?;
        self.cached.push((block, *buf));
        Ok(())
    }
    fn flush(&mut self) -> Result<(), Error> {
        self.step()?;
        for (b, d) in std::mem::take(&mut self.cached) {
            self.stable.insert(b, d);
        }
        Ok(())
    }
}

/// Те же проверки под шифром — набор `encrypted`, который включает этот файл.
fn encrypted() -> bool {
    module_path!().starts_with("encrypted")
}

struct Locked(Mutex<wsos_cipher::Cipher>);

impl Bulk for Locked {
    fn id(&self) -> u8 {
        wsos_cipher::ID
    }
    fn keys(&self) -> Vec<u8> {
        self.0.lock().unwrap().keys().to_vec()
    }
    fn stamp(&self, superblock: &[u8; BLOCK]) -> [u8; 16] {
        self.0.lock().unwrap().stamp(superblock)
    }
    fn seal(&self, at: &At, data: &mut [&mut [u8]]) -> Seal {
        self.0.lock().unwrap().seal_parts(at, data)
    }
    fn open(&self, at: &At, seal: &Seal, data: &mut [&mut [u8]]) -> bool {
        self.0.lock().unwrap().open_parts(at, seal, data)
    }
    fn mac(&self, at: &At, data: &[u8]) -> u64 {
        self.0.lock().unwrap().mac(at, data)
    }
}

fn fill(out: &mut [u8]) -> Result<(), ()> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    for part in out.chunks_mut(8) {
        part.copy_from_slice(&NEXT.fetch_add(1, Relaxed).to_le_bytes()[..part.len()]);
    }
    Ok(())
}

fn cpu() -> Cpu {
    // SAFETY: в процессе xmm при вызове функции ничьи.
    unsafe { Cpu::detect(|| {}) }
}

fn cipher(disk: Secret, keys: &[u8]) -> Option<Cipher> {
    let random = Random { fill, copy_of: || 0 };
    Some(Arc::new(Locked(Mutex::new(wsos_cipher::Cipher::new(cpu(), random, disk, keys)?))))
}

fn format_with(d: &mut Mem, encrypted: bool) -> Result<Store, Error> {
    let disk = Secret::new([7; 32]);
    let keys = wsos_cipher::wrap(cpu(), &MACHINE, ROLE, &disk, [1; 12]);
    Store::format(d, encrypted.then(|| cipher(disk, &keys).unwrap()))
}

const MACHINE: [u8; 32] = [5; 32];

fn format_disk(d: &mut Mem) -> Result<Store, Error> {
    format_with(d, encrypted())
}

fn open_with(d: &mut Mem, machine: [u8; 32]) -> Result<Option<Store>, Error> {
    Store::mount(d, |id, keys| {
        assert_eq!(id, wsos_cipher::ID);
        cipher(wsos_cipher::unwrap(cpu(), &machine, ROLE, keys)?, keys)
    })
}

fn open_disk(d: &mut Mem) -> Result<Option<Store>, Error> {
    open_with(d, MACHINE)
}

fn pattern(seed: u64, size: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..size)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// Пишет файл так, как это делает ядро: порциями, место — по ходу.
fn store_file(s: &mut Store, d: &mut Mem, path: &str, data: &[u8]) -> Result<Arc<File>, String> {
    let mut draft = Draft::default();
    let (id, by) = (s.new_id(), s.cipher().cloned());
    let mut body = data.to_vec();
    body.resize(data_blocks(data.len() as u64) as usize * BLOCK, 0);
    let sums: Vec<u64> = match &by {
        None => data.chunks(CHUNK).map(hash).collect(),
        Some(c) => {
            let seal = |(i, part): (usize, &mut [u8])| {
                let mut pages: Vec<&mut [u8]> = part.chunks_mut(BLOCK).collect();
                to_words(&c.seal(&chunk_at(id, i as u64), &mut pages))
            };
            body.chunks_mut(CHUNK).enumerate().flat_map(seal).collect()
        }
    };
    let (table, sums_hash) = sum_table(id, &sums, by.as_ref());
    body.extend_from_slice(&table);
    for (i, b) in body.chunks(BLOCK).enumerate() {
        if draft.blocks() <= i as u64
            && let Err(e) = s.extend(&mut draft, 5)
        {
            s.abandon(draft);
            return Err(format!("{e:?}"));
        }
        let (at, _) = wsos_files::locate(draft.extents(), i as u64).unwrap();
        if let Err(e) = d.write(at, b.try_into().unwrap()) {
            s.abandon(draft);
            return Err(format!("{e:?}"));
        }
    }
    let file = File {
        id,
        size: data.len() as u64,
        mtime: 7,
        sums: sums_hash,
        wide: by.is_some(),
        extents: Vec::new(),
    };
    s.finish(&mut draft, path, file, true).map_err(|e| {
        s.abandon(draft);
        format!("{e:?}")
    })
}

fn read_file(d: &mut Mem, f: &File, by: Option<&Cipher>) -> Result<Vec<u8>, Error> {
    let mut all = Vec::new();
    let mut buf = [0u8; BLOCK];
    for i in 0..f.blocks() {
        d.read(f.locate(i).unwrap().0, &mut buf)?;
        all.extend_from_slice(&buf);
    }
    let sums = f.parse_sums(&all[f.sums_at() as usize * BLOCK..], by)?;
    assert_eq!(sums.len(), chunks(f.size) as usize * words(f.wide));
    if let Some(c) = by {
        all.truncate(f.sums_at() as usize * BLOCK);
        for (i, (part, seal)) in all.chunks_mut(CHUNK).zip(sums.chunks(4)).enumerate() {
            let mut pages: Vec<&mut [u8]> = part.chunks_mut(BLOCK).collect();
            if !c.open(&chunk_at(f.id, i as u64), &from_words(seal).unwrap(), &mut pages) {
                return Err(Error::Corrupt("data"));
            }
        }
        assert!(all[f.size as usize..].iter().all(|b| *b == 0));
        all.truncate(f.size as usize);
        return Ok(all);
    }
    all.truncate(f.size as usize);
    for (c, want) in all.chunks(CHUNK).zip(&sums) {
        if hash(c) != *want {
            return Err(Error::Corrupt("data"));
        }
    }
    Ok(all)
}

type Model = BTreeMap<String, Option<Vec<u8>>>;

fn contents(s: &Store, d: &mut Mem) -> Model {
    s.iter()
        .map(|(p, n)| {
            let v = match n {
                Node::Dir => None,
                Node::File(f) => Some(read_file(d, f, s.cipher()).unwrap()),
            };
            (p.to_string(), v)
        })
        .collect()
}

fn mount(d: &mut Mem) -> Store {
    open_disk(d).unwrap().expect("no store")
}

#[test]
fn files_survive_a_remount() {
    let mut d = Mem::new(MIN_BLOCKS + 4096);
    let mut s = format_disk(&mut d).unwrap();
    assert!(open_disk(&mut Mem::new(MIN_BLOCKS)).unwrap().is_none());
    s.mkdir("up").unwrap();
    s.mkdir("up/2026").unwrap();
    let sizes = [0, 1, BLOCK - 1, BLOCK, BLOCK + 1, CHUNK, CHUNK + 1, 5 * CHUNK + 17];
    for (i, &n) in sizes.iter().enumerate() {
        store_file(&mut s, &mut d, &format!("up/f{i}"), &pattern(i as u64, n)).unwrap();
    }
    s.rename("up/f0", "empty", false, MOST).unwrap();
    assert!(s.commit(&mut d).unwrap());
    assert!(!s.commit(&mut d).unwrap(), "nothing to commit");
    let want = contents(&s, &mut d);
    let mut again = mount(&mut d);
    assert_eq!(contents(&again, &mut d), want);
    assert_eq!(again.free(), s.free());
    assert_eq!(want["up/f7"].as_deref(), Some(&pattern(7, sizes[7])[..]));
    assert_eq!(want["empty"].as_deref(), Some(&[][..]));
    // Новый номер не повторяет прежние.
    let ids: Vec<u64> = again
        .iter()
        .filter_map(|(_, n)| match n {
            Node::File(f) => Some(f.id),
            Node::Dir => None,
        })
        .collect();
    let id = again.new_id();
    assert!(ids.iter().all(|&i| i < id));
}

#[test]
fn names_follow_the_rules() {
    let mut d = Mem::new(MIN_BLOCKS + 1024);
    let mut s = format_disk(&mut d).unwrap();
    for bad in ["", "/a", "a/", "a//b", ".", "a/..", "a\0b"] {
        assert_eq!(s.mkdir(bad), Err(Refused::Path), "{bad:?}");
    }
    assert_eq!(s.mkdir(&"n".repeat(256)), Err(Refused::Path));
    assert_eq!(s.mkdir("no/dir"), Err(Refused::Missing));
    s.mkdir("a").unwrap();
    s.mkdir("a-b").unwrap();
    store_file(&mut s, &mut d, "a/f", b"1").unwrap();
    store_file(&mut s, &mut d, "a/g", b"2").unwrap();
    assert_eq!(s.mkdir("a/f/x"), Err(Refused::NotDir));
    assert_eq!(s.mkdir("a"), Err(Refused::Exists));
    assert_eq!(s.remove("a", true), Err(Refused::NotEmpty));
    assert_eq!(s.remove("a", false), Err(Refused::IsDir));
    assert_eq!(s.remove("a/f", true), Err(Refused::NotDir));
    assert_eq!(s.remove("zz", false), Err(Refused::Missing));
    // Занятое имя не заменяется, каталог не переезжает в самого себя.
    assert_eq!(s.rename("a/f", "a/g", false, MOST), Err(Refused::Exists));
    assert_eq!(s.rename("a", "a/c", false, MOST), Err(Refused::Path));
    // Соседи с общим началом имени не затронуты.
    s.rename("a", "b", false, MOST).unwrap();
    let names: Vec<String> = s.iter().map(|(p, _)| p).collect();
    assert_eq!(names, ["a-b", "b", "b/f", "b/g"]);
    // Перенос, после которого путь внутри длиннее предела.
    let mut deep = String::from("b");
    while deep.len() + 201 < MAX_PATH {
        deep.push('/');
        deep.push_str(&"d".repeat(200));
        s.mkdir(&deep).unwrap();
    }
    assert_eq!(s.rename("b", &"c".repeat(250), false, MOST), Err(Refused::Path));
    s.commit(&mut d).unwrap();
    assert_eq!(contents(&mount(&mut d), &mut d), contents(&s, &mut d));
}

/// Очередь имён считается, пока её не взял план: по ней ядро отказывает
/// программе, которая только переименовывает.
#[test]
fn queued_names_are_counted_until_planned() {
    let mut d = Mem::new(MIN_BLOCKS);
    let mut s = format_disk(&mut d).unwrap();
    s.mkdir("app").unwrap();
    s.mkdir("app/dir").unwrap();
    s.mkdir("app/dir/one").unwrap();
    assert_eq!(s.size("app/dir"), Size { names: 2, bytes: 7 + 11 });
    let before = s.queued();
    assert!(before >= 3 + 7 + 11);
    for _ in 0..1000 {
        s.rename("app/dir", "app/other", false, MOST).unwrap();
        s.rename("app/other", "app/dir", false, MOST).unwrap();
    }
    assert!(s.queued() >= before + 2000 * 16);
    s.prepare().unwrap().unwrap();
    assert_eq!(s.queued(), 0);
}

/// Каталог переносится целиком, сколько бы имён в нём ни было, и так же — при
/// монтировании; занятое место после него то же.
#[test]
fn a_large_directory_moves_at_once() {
    let mut d = Mem::new(MIN_BLOCKS);
    let mut s = format_disk(&mut d).unwrap();
    for p in ["app", "app/old", "app/in", "app/old/sub"] {
        s.mkdir(p).unwrap();
    }
    for i in 0..20_000 {
        s.mkdir(&format!("app/old/sub/name-{i:05}")).unwrap();
    }
    s.commit(&mut d).unwrap();
    let before = s.size("app");
    // Обход каждого переноса занял бы минуты.
    for _ in 0..5000 {
        s.rename("app/old", "app/in/new", false, 0).unwrap();
        s.rename("app/in/new", "app/old", false, 0).unwrap();
    }
    assert_eq!(s.size("app"), before);
    s.rename("app/old", "app/in/new", false, 0).unwrap();
    s.commit(&mut d).unwrap();
    assert!(s.get("app/in/new/sub/name-19999").is_some() && s.get("app/old").is_none());
    let again = mount(&mut d);
    assert!(again.iter().eq(s.iter()));
    assert_eq!(again.size("app"), s.size("app"));
    assert_eq!(again.free(), s.free());
    // Путь внутри вышел бы за предел: обойти столько имён сразу нельзя.
    let long = format!("app/{}", ["l".repeat(250), "l".repeat(250), "l".repeat(250), "l".repeat(250)].join("/"));
    let mut at = String::from("app");
    for part in long.split('/').skip(1).take(3) {
        at = format!("{at}/{part}");
        s.mkdir(&at).unwrap();
    }
    assert_eq!(s.rename("app/in", &long, false, MOST), Err(Refused::Large));
    assert_eq!(s.rename("app/in", &long, false, u64::MAX), Err(Refused::Path));
}

#[test]
fn replaced_name_keeps_the_rules() {
    let mut d = Mem::new(MIN_BLOCKS + 1024);
    let mut s = format_disk(&mut d).unwrap();
    for dir in ["a", "b", "b/in"] {
        s.mkdir(dir).unwrap();
    }
    for (f, data) in [("a/f", b"1"), ("a/g", b"2")] {
        store_file(&mut s, &mut d, f, data).unwrap();
    }
    let free = s.free();
    s.rename("a/f", "a/g", true, MOST).unwrap();
    s.rename("a/g", "a/g", true, MOST).unwrap();
    assert_eq!(contents(&s, &mut d)["a/g"].as_deref(), Some(&b"1"[..]));
    assert_eq!(s.rename("a/g", "b", true, MOST), Err(Refused::IsDir));
    assert_eq!(s.rename("b", "a/g", true, MOST), Err(Refused::NotDir));
    assert_eq!(s.rename("a", "b", true, MOST), Err(Refused::NotEmpty));
    assert_eq!(s.rename("b", "b/in", true, MOST), Err(Refused::Path));
    assert_eq!(s.rename("a/none", "a/g", true, MOST), Err(Refused::Missing));
    s.rename("a", "b/in", true, MOST).unwrap();
    store_file(&mut s, &mut d, "b/in/g", b"3").unwrap();
    s.commit(&mut d).unwrap();
    assert!(s.free() >= free);
    assert_eq!(contents(&s, &mut d)["b/in/g"].as_deref(), Some(&b"3"[..]));
    assert_eq!(contents(&mount(&mut d), &mut d), contents(&s, &mut d));
}

#[test]
fn listing_skips_what_is_deeper() {
    let mut d = Mem::new(MIN_BLOCKS + 1024);
    let mut s = format_disk(&mut d).unwrap();
    for dir in ["r", "r/a", "r/a/x", "r/a/x/y", "r/a-b", "r/a.txt", "r/a0", "r-2", "r/z"] {
        s.mkdir(dir).unwrap();
    }
    let r = s.dir_id("r").unwrap();
    let mut got = Vec::new();
    let mut last: Option<String> = None;
    while let Some((name, ..)) = s.children(r, last.as_deref()).next() {
        got.push(name.to_string());
        last = Some(name.to_string());
    }
    assert_eq!(got, ["a", "a-b", "a.txt", "a0", "z"]);
    let empty = s.dir_id("r/z").unwrap();
    assert!(s.children(empty, None).next().is_none() && s.dir_id("none").is_none());
    // Имя, которое удалили между вызовами, списка не сбивает.
    s.remove("r/a-b", true).unwrap();
    assert_eq!(s.children(r, Some("a-b")).next().unwrap().0, "a.txt");
}

#[test]
fn removed_file_keeps_its_blocks_until_closed_and_committed() {
    let mut d = Mem::new(MIN_BLOCKS);
    let mut s = format_disk(&mut d).unwrap();
    // Двум таким файлам места не хватит.
    let data = pattern(1, (s.free() as usize * 3 / 5) * BLOCK);
    let empty = s.free();
    let open = store_file(&mut s, &mut d, "f", &data).unwrap();
    s.commit(&mut d).unwrap();
    s.remove("f", false).unwrap();
    // Удаление не зафиксировано: второй такой же файл не помещается.
    assert!(store_file(&mut s, &mut d, "g", &data).is_err());
    s.commit(&mut d).unwrap();
    // Зафиксировано, но файл ещё читают.
    assert!(store_file(&mut s, &mut d, "g", &data).is_err());
    assert_eq!(read_file(&mut d, &open, s.cipher()).unwrap(), data);
    drop(open);
    s.reap();
    // Не читают, но на состояние до удаления можно откатиться: место
    // свободно после ещё одной фиксации, она нужна и без изменений.
    assert!(store_file(&mut s, &mut d, "g", &data).is_err());
    assert!(s.commit(&mut d).unwrap());
    store_file(&mut s, &mut d, "g", &data).unwrap();
    s.commit(&mut d).unwrap();
    s.remove("g", false).unwrap();
    s.commit(&mut d).unwrap();
    assert!(s.commit(&mut d).unwrap());
    assert!(!s.commit(&mut d).unwrap(), "nothing is held any more");
    // Остался только журнал.
    assert!(empty - s.free() < 16, "{} {}", empty, s.free());
    // Файл, созданный и удалённый до фиксации, места не держит.
    let before = s.free();
    store_file(&mut s, &mut d, "h", &data).unwrap();
    s.remove("h", false).unwrap();
    s.commit(&mut d).unwrap();
    assert!(before - s.free() <= 1);
}

#[test]
fn full_disk_refuses_and_still_deletes() {
    let mut d = Mem::new(MIN_BLOCKS);
    let mut s = format_disk(&mut d).unwrap();
    let mut n = 0;
    while store_file(&mut s, &mut d, &format!("f{n}"), &pattern(n, 9 * BLOCK)).is_ok() {
        n += 1;
        s.commit(&mut d).unwrap();
    }
    assert!(n > 10);
    for i in 0..n {
        s.remove(&format!("f{i}"), false).unwrap();
        s.commit(&mut d).unwrap_or_else(|e| panic!("{n} free {} {e:?}", s.free()));
    }
    assert_eq!(s.count(), 0);
    assert_eq!(mount(&mut d).count(), 0);
}

/// Диск отказывает до суперблока: место записей свободно сразу, и сколько бы
/// раз фиксация ни повторялась, после починки каталог записывается.
#[test]
fn plans_that_were_not_sent_take_no_space() {
    let mut d = Mem::new(MIN_BLOCKS);
    let mut s = format_disk(&mut d).unwrap();
    store_file(&mut s, &mut d, "kept", &pattern(1, 5000)).unwrap();
    s.commit(&mut d).unwrap();
    s.mkdir("new").unwrap();
    let free = s.free();
    for _ in 0..10_000 {
        let plan = s.prepare().unwrap().expect("a plan").seal();
        s.unsent(plan);
        assert_eq!(s.free(), free);
    }
    assert!(s.commit(&mut d).unwrap());
    let back = mount(&mut d);
    assert!(back.get("new").is_some() && back.get("kept").is_some());
}

/// Удалённый, но ещё открытый файл отличим от файла с именем.
#[test]
fn an_open_file_without_a_name_is_told_apart() {
    let mut d = Mem::new(MIN_BLOCKS);
    let mut s = format_disk(&mut d).unwrap();
    let a = store_file(&mut s, &mut d, "a", b"1").unwrap();
    let b = store_file(&mut s, &mut d, "b", b"2").unwrap();
    s.rename("a", "c", false, MOST).unwrap();
    assert!(!s.unnamed(&a) && !s.unnamed(&b));
    s.rename("c", "b", true, MOST).unwrap();
    assert!(!s.unnamed(&a) && s.unnamed(&b));
    s.commit(&mut d).unwrap();
    s.remove("b", false).unwrap();
    assert!(s.unnamed(&a) && s.unnamed(&b));
}

/// Фиксации на полном диске не съедают запас, которым записывается удаление.
#[test]
fn full_disk_survives_any_number_of_commits() {
    let mut d = Mem::new(MIN_BLOCKS + 2048);
    let mut s = format_disk(&mut d).unwrap();
    s.mkdir("a").unwrap();
    store_file(&mut s, &mut d, "last", &pattern(1, 100)).unwrap();
    s.commit(&mut d).unwrap();
    let mut n = 0;
    while s.free() > 0 {
        let size = (s.free() * BLOCK as u64 / 2).max(1) as usize;
        if store_file(&mut s, &mut d, &format!("f{n}"), &pattern(n, size.min(CHUNK))).is_err() {
            break;
        }
        n += 1;
        s.commit(&mut d).unwrap();
    }
    for i in 0..3000 {
        let (from, to) = if i % 2 == 0 { ("a", "b") } else { ("b", "a") };
        s.rename(from, to, false, MOST).unwrap();
        s.commit(&mut d).unwrap_or_else(|e| panic!("commit {i}: {e:?}"));
        // Место у переписанного журнала не для новых имён.
        if s.mkdir(&format!("d{i}")).is_ok() {
            s.commit(&mut d).unwrap_or_else(|e| panic!("mkdir {i}: {e:?}"));
        }
    }
    for i in 0..n {
        s.remove(&format!("f{i}"), false).unwrap();
        s.commit(&mut d).unwrap();
    }
    assert!(mount(&mut d).get("last").is_some());
    store_file(&mut s, &mut d, "again", &pattern(2, CHUNK)).unwrap();
    s.commit(&mut d).unwrap();
}

#[test]
fn journal_is_rewritten_and_does_not_grow() {
    let mut d = Mem::new(MIN_BLOCKS + 2048);
    let mut s = format_disk(&mut d).unwrap();
    s.mkdir("keep").unwrap();
    store_file(&mut s, &mut d, "keep/me", &pattern(3, 2 * CHUNK)).unwrap();
    s.commit(&mut d).unwrap();
    let free = s.free();
    for i in 0..2000u64 {
        let name = format!("t{}", i % 7);
        if s.get(&name).is_some() {
            s.remove(&name, false).unwrap();
        }
        store_file(&mut s, &mut d, &name, &pattern(i, 100)).unwrap();
        s.commit(&mut d).unwrap();
        assert!(free - s.free() < 600, "{i}: {} of {free}", s.free());
    }
    let mut m = d.crash(0);
    assert_eq!(contents(&mount(&mut m), &mut m), contents(&s, &mut d));
}

#[test]
fn large_catalogue_takes_several_records() {
    let mut d = Mem::new(MIN_BLOCKS + 8192);
    let mut s = format_disk(&mut d).unwrap();
    for i in 0..6000 {
        s.mkdir(&format!("{i}-{}", "x".repeat(100))).unwrap();
    }
    s.commit(&mut d).unwrap();
    assert_eq!(mount(&mut d).count(), 6000);
}

#[test]
fn disk_growth() {
    let mut d = Mem::new(MIN_BLOCKS);
    let mut s = format_disk(&mut d).unwrap();
    let size = s.free() as usize * 3 / 5;
    store_file(&mut s, &mut d, "a", &pattern(1, size * BLOCK)).unwrap();
    s.commit(&mut d).unwrap();
    // Без роста не помещается.
    let b = pattern(2, (s.free() as usize + 2000) * BLOCK);
    assert!(store_file(&mut s, &mut d, "b", &b).is_err());
    let grown = MIN_BLOCKS + 4096;
    d.size = grown;
    assert!(s.grow(grown) && !s.grow(grown));
    store_file(&mut s, &mut d, "b", &b).unwrap();
    // Рост переписал каталог целиком: прежний журнал свободен через одну.
    while s.commit(&mut d).unwrap() {}
    let m = mount(&mut d);
    assert_eq!((m.blocks(), m.free()), (grown, s.free()));
    assert_eq!(contents(&m, &mut d), contents(&s, &mut d));
}

/// Один шаг сценария: изменения и фиксация.
fn script(s: &mut Store, d: &mut Mem, step: u64) -> Result<(), String> {
    let done = |r: Result<(), Refused>| r.map_err(|e| format!("{e:?}"));
    match step {
        0 => done(s.mkdir("d"))?,
        1..=3 => drop(store_file(s, d, &format!("d/{step}"), &pattern(step, 30_000 * step as usize))?),
        4 => {
            done(s.remove("d/1", false))?;
            done(s.rename("d/2", "two", false, MOST))?;
        }
        // Новый файл ложится на место удалённого.
        5 => drop(store_file(s, d, "d/new", &pattern(5, 30_000))?),
        6 => done(s.rename("d", "e", false, MOST))?,
        7 => {
            done(s.remove("two", false))?;
            drop(store_file(s, d, "e/last", &pattern(7, CHUNK + 5))?);
        }
        // Замена: переносом и записью поверх имени.
        _ => {
            done(s.rename("e/last", "e/new", true, MOST))?;
            drop(store_file(s, d, "e/3", &pattern(8, 1000))?);
        }
    }
    s.commit(d).map(|_| ()).map_err(|e| format!("{e:?}"))
}

const STEPS: u64 = 9;

/// Сбой на каждой операции диска каждого шага: после монтирования — состояние
/// до шага или после него, все файлы сходятся по суммам, и работа идёт дальше.
#[test]
fn crash_at_every_write() {
    let mut d = Mem::new(MIN_BLOCKS);
    let mut s = format_disk(&mut d).unwrap();
    let mut before = contents(&s, &mut d);
    let mut checked = 0;
    for step in 0..STEPS {
        let mut full = d.clone();
        let mut fs = mount(&mut full);
        full.ops = 0;
        script(&mut fs, &mut full, step).unwrap();
        let after = contents(&fs, &mut full);
        for fail in 0..full.ops {
            let mut broken = d.clone();
            let mut bs = mount(&mut broken);
            (broken.ops, broken.fail_after) = (0, fail);
            assert!(script(&mut bs, &mut broken, step).is_err());
            for keep in [0, u64::MAX, 0x5555_5555_5555_5555, 0xaaaa_aaaa_aaaa_aaaa, 0xff00_f0f0_cc33_0f1e] {
                let mut m = broken.crash(keep);
                let mut ms = mount(&mut m);
                let got = contents(&ms, &mut m);
                assert!(got == before || got == after, "step {step}, op {fail}, keep {keep:x}");
                store_file(&mut ms, &mut m, "more", b"x").unwrap();
                ms.commit(&mut m).unwrap();
                assert_eq!(contents(&mount(&mut m), &mut m), contents(&ms, &mut m));
                checked += 1;
            }
            // Диск ожил без перезагрузки: повтор фиксации сохраняет всё.
            broken.fail_after = usize::MAX;
            bs.commit(&mut broken).unwrap();
            let mut m = broken.crash(0);
            assert_eq!(contents(&mount(&mut m), &mut m), contents(&bs, &mut broken));
        }
        script(&mut s, &mut d, step).unwrap();
        before = contents(&s, &mut d);
        assert_eq!(before, after);
    }
    assert!(checked > 500, "{checked}");
}

/// Каталог меняется, пока пишется план: изменения — в следующей фиксации, место
/// удалённого во время записи файла не занимается раньше времени.
#[test]
fn changes_while_a_plan_is_written() {
    let mut d = Mem::new(MIN_BLOCKS);
    let mut s = format_disk(&mut d).unwrap();
    let size = s.free() as usize / 2 * BLOCK;
    store_file(&mut s, &mut d, "a", &pattern(1, size)).unwrap();
    s.commit(&mut d).unwrap();
    s.mkdir("x").unwrap();
    let plan = s.prepare().unwrap().unwrap().seal();
    assert!(s.prepare().unwrap().is_none(), "one plan at a time");
    s.remove("a", false).unwrap();
    s.applied(plan);
    assert!(store_file(&mut s, &mut d, "b", &pattern(2, size)).is_err());
    s.mkdir("y").unwrap();
    let plan = s.prepare().unwrap().unwrap().seal();
    s.applied(plan);
    // Удаление зафиксировано, но на состояние до него ещё можно откатиться.
    assert!(store_file(&mut s, &mut d, "b", &pattern(2, size)).is_err());
    s.mkdir("z").unwrap();
    let plan = s.prepare().unwrap().unwrap().seal();
    s.applied(plan);
    store_file(&mut s, &mut d, "b", &pattern(2, size)).unwrap();
}

/// Порча любого блока: ошибка монтирования, прежнее состояние или ошибка
/// чтения файла — но не чужие данные.
#[test]
fn corruption_is_noticed() {
    let mut d = Mem::new(MIN_BLOCKS);
    let mut s = format_disk(&mut d).unwrap();
    let mut before = Model::new();
    for step in 0..STEPS {
        before = contents(&s, &mut d);
        script(&mut s, &mut d, step).unwrap();
    }
    let now = contents(&s, &mut d);
    let (mut refused, mut unread, mut back) = (0, 0, 0);
    let written: Vec<u64> = d.stable.keys().copied().collect();
    for &block in &written {
        let mut bad = d.clone();
        bad.stable.get_mut(&block).unwrap()[33] ^= 0x40;
        let Ok(Some(m)) = open_disk(&mut bad) else {
            refused += 1;
            continue;
        };
        // Журнал новейшего состояния испорчен — прежнее, целиком.
        let want = if m.rolled_back() { &before } else { &now };
        back += usize::from(m.rolled_back());
        assert_eq!(
            m.iter().map(|(p, _)| p).collect::<BTreeSet<_>>(),
            want.keys().cloned().collect::<BTreeSet<_>>()
        );
        for (p, n) in m.iter() {
            if let Node::File(f) = n {
                match read_file(&mut bad, f, m.cipher()) {
                    Ok(data) => assert_eq!(Some(&data), want[&p].as_ref(), "{p}"),
                    Err(_) => unread += 1,
                }
            }
        }
    }
    assert!(refused > 0 && unread > 10 && back > 0, "{refused} {unread} {back}");
}

/// Номер удалённого файла не выдаётся снова и после того, как каталог
/// переписан без него: по номерам выбирает выгрузка новых файлов.
#[test]
fn file_numbers_are_never_repeated() {
    let mut d = Mem::new(MIN_BLOCKS);
    let mut s = format_disk(&mut d).unwrap();
    store_file(&mut s, &mut d, "old", &pattern(1, 100)).unwrap();
    let last = store_file(&mut s, &mut d, "last", &pattern(2, 100)).unwrap().id;
    s.commit(&mut d).unwrap();
    s.remove("last", false).unwrap();
    d.size *= 2;
    assert!(s.grow(d.size));
    while s.dirty() {
        s.commit(&mut d).unwrap();
    }
    let mut m = mount(&mut d);
    assert!(m.new_id() > last);
}

/// Нечитаемое место суперблока: хватает второго места того же слота.
#[test]
fn an_unread_superblock_has_a_copy() {
    let mut d = Mem::new(MIN_BLOCKS);
    let mut s = format_disk(&mut d).unwrap();
    s.mkdir("a").unwrap();
    s.commit(&mut d).unwrap();
    for at in PLACES.into_iter().flatten() {
        d.unread = [at].into();
        assert_eq!(mount(&mut d).generation(), s.generation());
    }
    let mut found = Vec::new();
    for slot in PLACES {
        d.unread = slot.into();
        assert_eq!(open_disk(&mut d).err(), Some(Error::Unread(slot)));
        // Копия диска с нулями на их месте монтируется.
        let mut copy = Mem::new(MIN_BLOCKS);
        copy.stable.clone_from(&d.stable);
        for at in slot {
            copy.stable.remove(&at);
        }
        let m = mount(&mut copy);
        assert!(m.generation() == s.generation() || m.generation() + 1 == s.generation());
        found.push(m.generation() == s.generation());
    }
    found.sort_unstable();
    assert_eq!(found, [false, true]);
}

/// Метка хранилища без целого суперблока — порча, о которой говорят, а не
/// «хранилища нет»; чужой диск — не порча.
#[test]
fn damaged_superblocks_are_not_a_foreign_disk() {
    let mut d = Mem::new(MIN_BLOCKS);
    let mut s = format_disk(&mut d).unwrap();
    s.mkdir("a").unwrap();
    s.commit(&mut d).unwrap();
    for at in PLACES.into_iter().flatten() {
        d.stable.get_mut(&at).unwrap()[20] ^= 1;
    }
    let r = open_disk(&mut d).map(|s| s.is_some());
    assert_eq!(r, Err(Error::Corrupt("no valid superblock")));
    for at in PLACES.into_iter().flatten() {
        d.stable.insert(at, [7; BLOCK]);
    }
    assert!(open_disk(&mut d).unwrap().is_none());
}

/// Журнал новейшего состояния испорчен: монтируется прежнее, его файлы целы,
/// следующая фиксация новее испорченной.
#[test]
fn damaged_newest_state_rolls_back() {
    let mut d = Mem::new(MIN_BLOCKS);
    let mut s = format_disk(&mut d).unwrap();
    s.mkdir("a").unwrap();
    store_file(&mut s, &mut d, "a/old", &pattern(1, 3 * CHUNK)).unwrap();
    s.commit(&mut d).unwrap();
    let old = contents(&s, &mut d);
    // Новейшее состояние удаляет файл и пишет новый: место удалённого не
    // должно пойти под него.
    s.remove("a/old", false).unwrap();
    store_file(&mut s, &mut d, "a/new", &pattern(2, 3 * CHUNK)).unwrap();
    s.commit(&mut d).unwrap();
    let newest = s.generation();
    let (heads, _) = wsos_store::head::read(&mut d).unwrap();
    let last = heads[0].1.block;
    d.stable.get_mut(&last).unwrap()[40] ^= 1;
    let mut m = mount(&mut d);
    assert!(m.rolled_back());
    assert_eq!(contents(&m, &mut d), old);
    m.mkdir("b").unwrap();
    store_file(&mut m, &mut d, "b/f", &pattern(3, 5 * CHUNK)).unwrap();
    m.commit(&mut d).unwrap();
    assert!(m.generation() > newest);
    let again = mount(&mut d);
    assert!(!again.rolled_back());
    assert_eq!(contents(&again, &mut d), contents(&m, &mut d));
    assert_eq!(contents(&again, &mut d)["a/old"], old["a/old"]);
}

/// Перезагрузка не отнимает откат: журнал прежнего состояния и удалённые
/// последней фиксацией файлы лежат нетронутыми до следующей.
#[test]
fn a_remount_keeps_the_previous_state() {
    for whole in [false, true] {
        let mut d = Mem::new(MIN_BLOCKS);
        let mut s = format_disk(&mut d).unwrap();
        s.mkdir("a").unwrap();
        store_file(&mut s, &mut d, "a/old", &pattern(1, 3 * CHUNK)).unwrap();
        store_file(&mut s, &mut d, "a/more", &pattern(2, 100)).unwrap();
        s.commit(&mut d).unwrap();
        s.commit(&mut d).unwrap();
        let old = contents(&s, &mut d);
        // Рост диска переписывает каталог целиком.
        if whole {
            d.size += 64;
            assert!(s.grow(d.size));
        } else {
            s.remove("a/old", false).unwrap();
        }
        s.mkdir("b").unwrap();
        s.commit(&mut d).unwrap();
        let now = contents(&s, &mut d);
        let last = wsos_store::head::read(&mut d).unwrap().0[0].1.block;

        let mut m = mount(&mut d);
        assert_eq!(contents(&m, &mut d), now);
        assert_eq!(m.free(), s.free(), "{whole}");
        m.mkdir("c").unwrap();
        // Место раздаётся всё, а фиксации ещё нет.
        let mut draft = Draft::default();
        while m.extend(&mut draft, 1).is_ok() {
            let (at, _) = wsos_files::locate(draft.extents(), draft.blocks() - 1).unwrap();
            d.write(at, &[0xEE; BLOCK]).unwrap();
        }
        let plan = m.prepare().unwrap().unwrap().seal();
        for (at, data) in &plan.writes {
            for (i, b) in data.chunks(BLOCK).enumerate() {
                d.write(at + i as u64, b.try_into().unwrap()).unwrap();
            }
        }
        d.flush().unwrap();
        // Питание пропало до суперблока, а новейший журнал испорчен.
        d.stable.get_mut(&last).unwrap()[2] ^= 1;
        let back = mount(&mut d);
        assert!(back.rolled_back());
        assert_eq!(contents(&back, &mut d), old, "{whole}");
    }
}

/// На шифрованном диске нет ни имён, ни содержимого, чужой ключ его не
/// открывает, а подмена любого блока видна.
#[test]
fn a_taken_disk_says_nothing() {
    let mut d = Mem::new(MIN_BLOCKS);
    let mut s = format_with(&mut d, true).unwrap();
    s.mkdir("customers-of-the-shop").unwrap();
    let data = b"card holder: a very secret line ".repeat(5000);
    store_file(&mut s, &mut d, "customers-of-the-shop/list", &data).unwrap();
    s.commit(&mut d).unwrap();
    let old = d.clone();
    store_file(&mut s, &mut d, "customers-of-the-shop/list", &pattern(3, 100)).unwrap();
    s.commit(&mut d).unwrap();
    for text in [&b"customers-of"[..], b"secret line"] {
        assert!(!d.stable.values().any(|b| b.windows(text.len()).any(|w| w == text)));
    }
    assert_eq!(open_with(&mut d, [6; 32]).err(), Some(NO_KEY));
    let want = contents(&s, &mut d);
    for (&at, block) in &d.stable {
        let mut changed = vec![*block; 2];
        changed[0][200] ^= 1;
        // Прежнее содержимое того же места.
        changed[1] = old.stable.get(&at).copied().unwrap_or([0; BLOCK]);
        for b in changed.into_iter().filter(|b| b != block) {
            let mut bad = d.clone();
            bad.stable.insert(at, b);
            let Ok(Some(m)) = open_disk(&mut bad) else { continue };
            // Свежее состояние или честный откат; чтение — правда или ошибка.
            for (path, node) in m.iter() {
                let Node::File(f) = node else { continue };
                if let Ok(got) = read_file(&mut bad, f, m.cipher()) {
                    let same = want[&path].as_ref() == Some(&got);
                    assert!(same && !m.rolled_back() || got == data && m.rolled_back(), "block {at}");
                }
            }
        }
    }
}
