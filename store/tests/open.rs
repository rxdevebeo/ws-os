//! Открытая область: обрыв на любой записи, порча любого места, замена вместе с
//! данными.

mod model;

use model::{GUARDS, Mem, Write, guard};
use wsos_store::open::{Area, File, MOST, PLACES, SLOT};
use wsos_store::{BLOCK, Disk, Error, Kind, MIN_BLOCKS, Probe, ROOT, Store};

fn files(mark: u8) -> Vec<File> {
    vec![
        ("vault-key".into(), vec![mark; 100]),
        ("empty".into(), Vec::new()),
        ("configs".into(), vec![mark ^ 0x55; 3 * BLOCK + usize::from(mark)]),
    ]
}

fn refs(f: &[File]) -> impl Iterator<Item = (&str, &[u8])> {
    f.iter().map(|(n, d)| (n.as_str(), d.as_slice()))
}

fn read(d: &mut Mem, generation: u64) -> Vec<File> {
    Area::read(d, generation).unwrap().unwrap().1
}

/// Диск после первых `n` записей журнала.
fn cut(base: &Mem, log: &[Write], n: usize) -> Mem {
    let mut d = base.clone();
    for (at, b) in log[..n].iter().flatten() {
        d.data.insert(*at, b.clone());
    }
    d
}

#[test]
fn a_cut_leaves_the_old_files_or_the_new_ones() {
    let mut d = Mem::new(MIN_BLOCKS);
    assert!(Area::read(&mut d, 0).unwrap().is_none());
    let mut area = Area::default();
    area.write(&mut d, refs(&files(1))).unwrap();
    for mark in 2..6 {
        let base = d.clone();
        d.log = Some(Vec::new());
        area.write(&mut d, refs(&files(mark))).unwrap();
        let log = d.log.take().unwrap();
        for n in 0..log.len() {
            let mut torn = cut(&base, &log, n);
            let (mut again, found) = Area::read(&mut torn, 0).unwrap().unwrap();
            assert!(found == files(mark - 1) || found == files(mark), "cut at {n}");
            // И с этого места запись продолжается.
            again.write(&mut torn, refs(&files(99))).unwrap();
            assert_eq!(read(&mut torn, 0), files(99));
        }
        assert_eq!(read(&mut d, 0), files(mark));
    }
}

#[test]
fn one_bad_place_costs_nothing() {
    let mut d = Mem::new(MIN_BLOCKS);
    let mut area = Area::default();
    for mark in 1..4 {
        area.write(&mut d, refs(&files(mark))).unwrap();
    }
    for places in PLACES {
        for at in places {
            for block in at..at + 5 {
                let mut bad = d.clone();
                bad.unread.insert(block);
                assert_eq!(read(&mut bad, 0), files(3));
                let mut bad = d.clone();
                bad.data.get_mut(&block).unwrap()[17] ^= 1;
                assert_eq!(read(&mut bad, 0), files(3));
            }
        }
    }
    // Всё испорчено — это не пустой диск.
    for places in PLACES {
        for at in places {
            d.data.get_mut(&at).unwrap()[17] ^= 1;
        }
    }
    assert!(matches!(Area::read(&mut d, 0), Err(Error::Corrupt(_))));
    assert_eq!(Store::probe(&mut d).unwrap(), Probe::Started);
    assert!(!Store::blank(&mut d).unwrap());
}

/// Замена, записанная вместе с данными, действует с их фиксации. Не вышла она —
/// слот стёрт раньше любой другой фиксации, иначе вступил бы в силу с чужой.
#[test]
fn a_replacement_waits_for_its_commit() {
    let mut d = Mem::new(MIN_BLOCKS);
    let mut area = Area::default();
    area.write(&mut d, refs(&files(1))).unwrap();
    let swap = files(2);
    let plan = area.plan(refs(&swap), 8).unwrap();
    for (at, b) in &plan.writes {
        d.write(*at, b).unwrap();
    }
    assert_eq!(read(&mut d, 7), files(1));
    assert_eq!(read(&mut d, 8), files(2));

    let (mut found, _) = Area::read(&mut d, 7).unwrap().unwrap();
    assert!(found.stray());
    for (at, b) in found.erase() {
        d.write(at, &b).unwrap();
    }
    found.erased();
    assert_eq!(read(&mut d, 8), files(1));
    found.write(&mut d, refs(&files(3))).unwrap();
    assert_eq!(read(&mut d, 8), files(3));
    // Зафиксирована: следующая запись — поверх прежних, а не поверх неё.
    let mut d2 = Mem::new(MIN_BLOCKS);
    area = Area::default();
    area.write(&mut d2, refs(&files(1))).unwrap();
    let plan = area.plan(refs(&swap), 8).unwrap();
    for (at, b) in &plan.writes {
        d2.write(*at, b).unwrap();
    }
    area.written(&plan);
    let base = d2.clone();
    d2.log = Some(Vec::new());
    area.write(&mut d2, refs(&files(4))).unwrap();
    let log = d2.log.take().unwrap();
    for n in 0..log.len() {
        let found = read(&mut cut(&base, &log, n), 9);
        assert!(found == files(2) || found == files(4));
    }
}

#[test]
fn too_much_is_refused_before_the_disk() {
    let big = vec![("a".to_string(), vec![7; MOST - 7])];
    let mut d = Mem::new(MIN_BLOCKS);
    let mut area = Area::default();
    area.write(&mut d, refs(&big)).unwrap();
    assert_eq!(read(&mut d, 0), big);
    let more = vec![("a".to_string(), vec![7; MOST - 6])];
    assert!(matches!(area.write(&mut d, refs(&more)), Err(Error::NoSpace)));
    assert_eq!(read(&mut d, 0), big);
}

/// Хранилище с шифром области не касается, даже заполненное до отказа.
#[test]
fn an_encrypted_store_leaves_the_area_alone() {
    let mut d = Mem::new(MIN_BLOCKS);
    Area::default().write(&mut d, refs(&files(1))).unwrap();
    assert_eq!(Store::probe(&mut d).unwrap(), Probe::Started);
    let mut s = Store::format_as(&mut d, guard(GUARDS[1], &[]).unwrap(), 1).unwrap();
    let id = s.create(ROOT, "big", Kind::File, 0o600).unwrap();
    s.set_len(&mut d, id, 1 << 30).unwrap();
    d.log = Some(Vec::new());
    let mut page = 0;
    'full: loop {
        for _ in 0..512 {
            match s.write_page(&mut d, id, page, &[page as u8 | 1; BLOCK]) {
                Ok(()) => page += 1,
                Err(Error::NoSpace) => break 'full,
                Err(e) => panic!("{e:?}"),
            }
        }
        if s.commit(&mut d, false).is_err() {
            break;
        }
    }
    assert!(u64::from(page) > MIN_BLOCKS * 3 / 4);
    let area: Vec<_> = PLACES.into_iter().flatten().map(|at| at..at + SLOT).collect();
    let log = d.log.take().unwrap();
    assert!(!log.iter().flatten().any(|(at, _)| area.iter().any(|r| r.contains(at))));
    assert_eq!(read(&mut d, 0), files(1));
}
