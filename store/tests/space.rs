//! Сообщения диску о свободных блоках, имена без содержимого и назначение
//! диска.

#[path = "model/mod.rs"]
mod model;

use model::{Content, GUARDS, Mem, Rng, check, guard, mount, page, step};
use wsos_store::{BLOCK, Disk, Error, GROUP, Kind, MIN_BLOCKS, Probe, ROOT, SPARE, Store};

/// Отданный блок диск может забыть сразу: портим его.
fn discard(d: &mut Mem, ranges: &[(u64, u64)]) {
    for b in ranges.iter().flat_map(|&(b, n)| b..b + n) {
        assert!(b < d.blocks);
        d.data.insert(b, Box::new([0xdb; BLOCK]));
    }
}

/// Ни новейшее состояние, ни прежнее не теряют блоков, что бы диск ни сделал
/// с отданными; после ошибки их никто не занимает.
#[test]
fn trim_never_touches_a_state_in_use() {
    for id in GUARDS {
        let (mut told, mut failed) = (0, 0);
        for seed in 0..3 {
            let mut d = Mem::new(MIN_BLOCKS);
            let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
            let (mut r, mut want) = (Rng(300 + seed), Content::new());
            let mut lost: Vec<u64> = Vec::new();
            s.trim_begin().unwrap();
            for round in 0..150 {
                let before = want.clone();
                for _ in 0..3 {
                    d.log = Some(Vec::new());
                    step(&mut s, &mut d, &mut want, &mut r, 300);
                    let log = d.log.take().unwrap();
                    let mut written = log.iter().flatten();
                    assert!(written.all(|(b, _)| !lost.contains(b)));
                }
                if r.below(8) == 0 && round > 0 {
                    while !s.at_checkpoint() {
                        s.commit(&mut d, true).unwrap();
                    }
                    let name = format!("n{round}");
                    if s.snapshots().len() > 2 {
                        let old = s.snapshots()[0].name.clone();
                        s.drop_snapshot(&mut d, &old).unwrap();
                    } else {
                        s.snapshot(&name, 0).unwrap();
                    }
                    s.commit(&mut d, false).unwrap();
                    continue;
                }
                s.commit(&mut d, r.below(5) == 0).unwrap();
                if r.below(10) == 0 {
                    s.trim_begin().unwrap();
                }
                let max = 1 + r.below(2000);
                let part = s.trim_next(1 + r.below(4) as usize, max).unwrap();
                assert!(part.iter().map(|p| p.1).sum::<u64>() <= max);
                let ok = r.below(8) != 0;
                if ok {
                    discard(&mut d, &part);
                    told += part.len();
                } else {
                    lost.extend(part.iter().flat_map(|&(b, n)| b..b + n));
                    failed += 1;
                }
                s.trim_done(&part, ok);
                s.verify(&mut d).unwrap();
                check(&mut s, &mut d, &want);
                // Прежнее состояние: новейший суперблок испорчен.
                let mut c = d.clone();
                for b in s.superblock().1 {
                    c.data.get_mut(&b).unwrap()[40] ^= 1;
                }
                let mut m = mount(&mut c);
                assert_eq!(m.generation() + 1, s.generation());
                m.verify(&mut c).unwrap();
                check(&mut m, &mut c, &before);
            }
        }
        assert!(told > 150 && failed > 15, "{told} {failed}");
    }
}

/// Второй раз диск слышит только о том, что освободилось после первого;
/// после монтирования — обо всём.
#[test]
fn trim_is_incremental() {
    let mut d = Mem::new(GROUP + 4000);
    let mut s = Store::format(&mut d, guard(0, &[]).unwrap()).unwrap();
    assert!(s.trim_next(8, 64).unwrap().is_empty(), "не начато");
    let all = |s: &mut Store| {
        s.trim_begin().unwrap();
        let mut n = 0;
        loop {
            let part = s.trim_next(16, 5000).unwrap();
            if part.is_empty() {
                return n;
            }
            n += part.iter().map(|p| p.1).sum::<u64>();
            s.trim_done(&part, true);
        }
    };
    assert_eq!(all(&mut s), s.free());
    assert_eq!(all(&mut s), 0);
    let f = s.create(ROOT, "f", Kind::File, 0).unwrap();
    s.set_len(&mut d, f, 100 * BLOCK as u64).unwrap();
    for p in 0..100 {
        s.write_page(&mut d, f, p, &page(p.into(), BLOCK)).unwrap();
    }
    s.commit(&mut d, true).unwrap();
    s.remove(ROOT, "f").unwrap();
    while s.reclaimable() || s.dirty() {
        s.commit(&mut d, true).unwrap();
    }
    s.commit(&mut d, true).unwrap();
    let n = all(&mut s);
    assert!((100..140).contains(&n), "{n}");
    // Диск вырос: новое место ему тоже назовут.
    d.blocks += 3000;
    assert!(s.grow(d.blocks).unwrap());
    assert_eq!(all(&mut s), 3000);
    s.commit(&mut d, true).unwrap();
    let mut s = mount(&mut d);
    s.commit(&mut d, true).unwrap();
    assert_eq!(all(&mut s), s.free());
}

/// Сразу после монтирования диску не отдают блоки прежнего состояния: если
/// новейшее окажется испорчено, том вернётся к нему.
#[test]
fn trim_after_a_mount_keeps_the_previous_state() {
    let mut d = Mem::new(MIN_BLOCKS);
    let mut s = Store::format(&mut d, guard(0, &[]).unwrap()).unwrap();
    let f = s.create(ROOT, "f", Kind::File, 0).unwrap();
    s.set_len(&mut d, f, 50 * BLOCK as u64).unwrap();
    for round in 0..3u64 {
        for p in 0..50 {
            s.write_page(&mut d, f, p, &page(round * 100 + u64::from(p), BLOCK)).unwrap();
        }
        s.commit(&mut d, true).unwrap();
    }
    let mut s = mount(&mut d);
    assert!(s.fresh());
    assert!(matches!(s.trim_begin(), Err(Error::Busy)));
    assert!(s.trim_next(1000, 1 << 20).unwrap().is_empty());
    s.commit(&mut d, true).unwrap();
    s.trim_begin().unwrap();
    let part = s.trim_next(1000, 1 << 20).unwrap();
    assert!(!part.is_empty());
    discard(&mut d, &part);
    s.trim_done(&part, true);
    for b in s.superblock().1 {
        d.data.get_mut(&b).unwrap()[40] ^= 1;
    }
    let mut m = mount(&mut d);
    assert_eq!(m.generation() + 1, s.generation());
    m.verify(&mut d).unwrap();
}

/// Имена меняются местами одной фиксацией, содержимое остаётся у своего
/// файла; без имени файл не фиксируется.
#[test]
fn names_change_places() {
    for id in GUARDS {
        let mut d = Mem::new(MIN_BLOCKS);
        let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
        let mut put = |s: &mut Store, name: &str, mark: u64| {
            let f = s.create(ROOT, name, Kind::File, 0).unwrap();
            s.set_len(&mut d, f, BLOCK as u64).unwrap();
            s.write_page(&mut d, f, 0, &page(mark, BLOCK)).unwrap();
            f
        };
        let (a, b) = (put(&mut s, "a", 1), put(&mut s, "b", 2));
        s.link(b, ROOT, "c").unwrap();
        s.commit(&mut d, true).unwrap();
        assert_eq!(s.unname(ROOT, "a"), Ok(a));
        assert_eq!(s.unname(ROOT, "b"), Ok(b));
        assert_eq!(s.row(b).unwrap().links, 1);
        let refused = s.commit(&mut d, false);
        assert_eq!(refused, Err(Error::Invalid("file without a name")));
        s.link(a, ROOT, "b").unwrap();
        s.link(b, ROOT, "a").unwrap();
        let mut gone = Vec::new();
        s.erase(&mut gone).unwrap();
        assert_eq!(gone, []);
        s.commit(&mut d, false).unwrap();
        s.verify(&mut d).unwrap();
        let mut s = mount(&mut d);
        assert_eq!((s.resolve("a"), s.resolve("b")), (Ok(b), Ok(a)));
        let mut buf = [0; BLOCK];
        s.read_page(&mut d, a, 0, &mut buf).unwrap();
        assert_eq!(buf, page(1, BLOCK));
        // Последнее имя снято, новых нет: место возвращается.
        s.unname(ROOT, "a").unwrap();
        s.unname(ROOT, "b").unwrap();
        s.erase(&mut gone).unwrap();
        assert_eq!(gone, [a]);
        assert_eq!(s.resolve("c"), Ok(b));
        while s.dirty() || s.reclaimable() {
            s.commit(&mut d, true).unwrap();
        }
        s.verify(&mut d).unwrap();
        mount(&mut d).verify(&mut d).unwrap();
        s.create(ROOT, "dir", Kind::Dir, 0).unwrap();
        assert_eq!(s.unname(ROOT, "dir"), Err(Error::Kind));
    }
}

/// Назначение видно без монтирования, а свободный первый мегабайт хранилище
/// не трогает.
#[test]
fn role_and_spare_blocks() {
    let mut d = Mem::new(MIN_BLOCKS);
    let mark = [0x77; BLOCK];
    d.write(SPARE.start, &mark).unwrap();
    d.write(SPARE.end - 1, &mark).unwrap();
    let mut s = Store::format_as(&mut d, guard(0, &[]).unwrap(), 2).unwrap();
    let (mut r, mut want) = (Rng(9), Content::new());
    for _ in 0..200 {
        step(&mut s, &mut d, &mut want, &mut r, 300);
        s.commit(&mut d, r.below(4) == 0).unwrap();
        let found = Store::probe(&mut d).unwrap();
        assert!(matches!(found, Probe::Store { role: 2, .. }));
    }
    let inside = d.data.range(SPARE).map(|(&b, data)| (b, **data));
    let kept = [(SPARE.start, mark), (SPARE.end - 1, mark)];
    assert_eq!(inside.collect::<Vec<_>>(), kept);
}
