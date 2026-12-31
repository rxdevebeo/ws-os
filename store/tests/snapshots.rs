//! Снимки, проверка и зеркало против образца в памяти: снимок читается
//! таким, каким снят, удаление возвращает ровно его место, отставшая половина
//! догоняет, пока хранилище меняется.

#[path = "model/mod.rs"]
mod model;

use model::{Content, GUARDS, Mem, Rng, check, check_view, guard, mount, page, step};
use std::collections::BTreeMap;
use wsos_store::{
    BLOCK, Block, Disk, Error, Kind, MAX_SNAPSHOTS, MIN_BLOCKS, Need, Place, Plan, Probe, Progress,
    ROOT, Store, Walk,
};

/// Доводит до контрольной точки и фиксирует снимок.
fn take(s: &mut Store, d: &mut Mem, name: &str) {
    while !s.at_checkpoint() {
        s.commit(d, true).unwrap();
    }
    s.snapshot(name, 7).unwrap();
    s.commit(d, false).unwrap();
}

fn read(d: &mut Mem, p: &Place) -> Option<Box<Block>> {
    let mut b = Box::new([0; BLOCK]);
    d.read(p.block(), &mut b).is_ok().then_some(b)
}

/// Возвращает состояние к снимку `name`; оставленное — снимок `before`.
fn rewind(s: &mut Store, d: &mut Mem, name: &str, before: &str) {
    while !s.at_checkpoint() {
        s.commit(d, true).unwrap();
    }
    let v = s.open_view(d, name).unwrap();
    s.rewind(v, before, 7).unwrap();
}

/// Снимок цел: каталог, страницы и то, что сказано о нём самом.
fn same(s: &mut Store, d: &mut Mem, snaps: &BTreeMap<String, Content>) {
    let names: Vec<String> = s.snapshots().iter().map(|x| x.name.clone()).collect();
    assert_eq!(names.len(), snaps.len());
    for name in names {
        let v = s.open_view(d, &name).unwrap();
        assert_eq!(v.snapshot().created, 7);
        check_view(s, d, &v, &snaps[&name]);
    }
}

/// Удаляет снимок; `false` — от него идут два состояния, и он остался.
fn removes(s: &mut Store, d: &mut Mem, name: &str) -> bool {
    match s.drop_snapshot(d, name) {
        Ok(()) => true,
        Err(Error::Shared) => false,
        Err(e) => panic!("{e:?}"),
    }
}

/// Удаляет всё и проверяет, что место вернулось.
fn empties(s: &mut Store, d: &mut Mem) {
    while !s.snapshots().is_empty() {
        let names: Vec<String> = s.snapshots().iter().map(|x| x.name.clone()).collect();
        let n = names.iter().filter(|n| removes(s, d, n)).count();
        assert!(n > 0, "nothing can be removed");
    }
    for dir in ["a", "b", ""] {
        let Ok(id) = s.resolve(dir) else { continue };
        let names: Vec<String> = s.list(id).unwrap().map(|(n, _)| n.into()).collect();
        for n in names {
            s.remove(id, &n).unwrap();
        }
    }
    while !s.at_checkpoint() {
        s.commit(d, true).unwrap();
    }
    s.commit(d, true).unwrap();
    s.verify(d).unwrap();
    assert!(s.capacity().1 < 280 + model::reserved_on(d), "leaked: {:?}", s.capacity());
    let (all, used) = s.capacity();
    // Остывает только журнал последней контрольной точки.
    assert!(
        all - used - s.free() < 16,
        "busy: {}",
        all - used - s.free()
    );
}

#[test]
fn snapshots_match_the_state_they_were_taken_from() {
    for id in GUARDS {
        for seed in 0..9 {
            let mut d = Mem::new(MIN_BLOCKS);
            let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
            let (mut r, mut want) = (Rng(seed), Content::new());
            let mut snaps: BTreeMap<String, Content> = BTreeMap::new();
            let wide = [4, 300, 40_000][seed as usize % 3];
            for i in 0..400 {
                step(&mut s, &mut d, &mut want, &mut r, wide);
                if r.below(6) == 0 {
                    s.commit(&mut d, r.below(5) == 0).unwrap();
                }
                if r.below(20) == 0 && snaps.len() < 5 {
                    let name = format!("s{i}");
                    take(&mut s, &mut d, &name);
                    snaps.insert(name, want.clone());
                    s.verify(&mut d).unwrap();
                }
                if r.below(25) == 0 && !snaps.is_empty() {
                    let n = r.below(snaps.len() as u64) as usize;
                    let name = snaps.keys().nth(n).unwrap().clone();
                    snaps.remove(&name);
                    // Изменения, ещё не зафиксированные, удалению не помеха.
                    s.drop_snapshot(&mut d, &name).unwrap();
                    s.verify(&mut d).unwrap();
                    same(&mut s, &mut d, &snaps);
                }
                if i % 60 == 59 {
                    s.commit(&mut d, false).unwrap();
                    s = mount(&mut d);
                    s.verify(&mut d).unwrap();
                    check(&mut s, &mut d, &want);
                    same(&mut s, &mut d, &snaps);
                }
            }
            empties(&mut s, &mut d);
        }
    }
}

/// Возвраты к любым снимкам: состояния расходятся веткой, и удаление снимка
/// отдаёт только то, чего нет ни у одного другого.
#[test]
fn returning_to_a_snapshot() {
    for id in GUARDS {
        let (mut branched, mut kept) = (0, 0);
        for seed in 0..24 {
            let mut d = Mem::new(MIN_BLOCKS);
            let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
            let (mut r, mut want) = (Rng(3000 + seed), Content::new());
            let mut snaps: BTreeMap<String, Content> = BTreeMap::new();
            let wide = [4, 300, 40_000][seed as usize % 3];
            for i in 0..300 {
                step(&mut s, &mut d, &mut want, &mut r, wide);
                if r.below(6) == 0 {
                    s.commit(&mut d, r.below(5) == 0).unwrap();
                }
                if r.below(20) == 0 && snaps.len() < 7 {
                    let name = format!("s{i}");
                    take(&mut s, &mut d, &name);
                    snaps.insert(name, want.clone());
                }
                if r.below(15) == 0 && !snaps.is_empty() && snaps.len() < 8 {
                    let n = r.below(snaps.len() as u64) as usize;
                    let name = snaps.keys().nth(n).unwrap().clone();
                    let before = format!("b{i}");
                    rewind(&mut s, &mut d, &name, &before);
                    let left = std::mem::replace(&mut want, snaps[&name].clone());
                    snaps.insert(before, left);
                    // Менять можно сразу, ещё до фиксации.
                    if r.below(2) == 0 {
                        step(&mut s, &mut d, &mut want, &mut r, wide);
                    }
                    s.commit(&mut d, r.below(2) == 0).unwrap();
                    // Возврат на диске уже с первой фиксацией, какой бы она ни была.
                    if r.below(2) == 0 {
                        s = mount(&mut d);
                    }
                    s.verify(&mut d).unwrap();
                    check(&mut s, &mut d, &want);
                    same(&mut s, &mut d, &snaps);
                }
                if r.below(18) == 0 && !snaps.is_empty() {
                    let n = r.below(snaps.len() as u64) as usize;
                    let name = snaps.keys().nth(n).unwrap().clone();
                    if removes(&mut s, &mut d, &name) {
                        snaps.remove(&name);
                    } else {
                        kept += 1;
                        s.commit(&mut d, false).unwrap();
                    }
                    s.verify(&mut d).unwrap();
                    same(&mut s, &mut d, &snaps);
                }
                branched += usize::from(s.branched());
                if i % 50 == 49 {
                    // Каждый блок встречается один раз, и лишних нет.
                    while !s.at_checkpoint() {
                        s.commit(&mut d, true).unwrap();
                    }
                    let mut w = s.scrub().unwrap();
                    let mut met = std::collections::BTreeSet::new();
                    walk(&mut s, &mut d, &mut w, 40, |_, _, p| {
                        assert!(met.insert(p.block()), "met twice");
                    });
                    assert_eq!(s.scrub_end(&w), Ok(Some(0)));
                    s = mount(&mut d);
                    s.verify(&mut d).unwrap();
                    check(&mut s, &mut d, &want);
                    same(&mut s, &mut d, &snaps);
                }
            }
            empties(&mut s, &mut d);
        }
        assert!(branched > 500 && kept > 5, "{branched} {kept}");
    }
}

/// Диск с веткой снимков прежнее ядро не открывает, а с цепочкой — открывает.
#[test]
fn a_branch_changes_the_mark_until_it_is_gone() {
    let mut d = Mem::new(MIN_BLOCKS);
    let mut s = Store::format(&mut d, guard(0, &[]).unwrap()).unwrap();
    let mark = |s: &Store| s.superblock().0[..8].to_vec();
    for (name, len) in [("a", 1), ("b", 2)] {
        s.create(ROOT, &"f".repeat(len), Kind::File, 0).unwrap();
        take(&mut s, &mut d, name);
    }
    assert_eq!(mark(&s), b"WSOSST01");
    while !s.at_checkpoint() {
        s.commit(&mut d, true).unwrap();
    }
    let v = s.view("a").unwrap();
    assert!(matches!(s.rewind(v, "c", 7), Err(Error::Invalid(_))));
    let v = s.open_view(&mut d, "a").unwrap();
    assert_eq!(s.rewind(v, "b", 7), Err(Error::Exists));
    assert!(s.resolve("ff").is_ok() && !s.branched());
    rewind(&mut s, &mut d, "a", "c");
    s.commit(&mut d, false).unwrap();
    assert!(s.branched() && s.resolve("ff").is_err());
    assert_eq!(mark(&s), b"WSOSST02");
    let mut s = mount(&mut d);
    assert!(s.branched() && s.resolve("f").is_ok());
    // От `a` идут `b` и нынешнее состояние, от `b` — `c`.
    assert_eq!(s.drop_begin("a"), Err(Error::Shared));
    s.drop_snapshot(&mut d, "b").unwrap();
    assert_eq!(s.drop_begin("a"), Err(Error::Shared));
    assert!(s.branched());
    s.drop_snapshot(&mut d, "c").unwrap();
    assert_eq!(mark(&s), b"WSOSST01");
    s.verify(&mut d).unwrap();
}

/// Удаление по шагу, между шагами — правки, фиксации и удаление файлов.
#[test]
fn a_snapshot_goes_while_the_store_changes() {
    for id in GUARDS {
        for seed in 0..40 {
            let mut d = Mem::new(MIN_BLOCKS);
            let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
            let (mut r, mut want) = (Rng(500 + seed), Content::new());
            let mut snaps = BTreeMap::new();
            for i in 0..3 {
                for _ in 0..60 {
                    step(&mut s, &mut d, &mut want, &mut r, 600);
                }
                let name = format!("s{i}");
                take(&mut s, &mut d, &name);
                snaps.insert(name, want.clone());
                // У половины прогонов снимок продолжают несколько состояний.
                if seed % 2 == 1 {
                    let to = format!("s{}", r.below(i + 1));
                    let before = format!("b{i}");
                    rewind(&mut s, &mut d, &to, &before);
                    let left = std::mem::replace(&mut want, snaps[&to].clone());
                    snaps.insert(before, left);
                    s.commit(&mut d, false).unwrap();
                }
            }
            let mut names = snaps.keys().filter(|n| s.drop_begin(n) != Err(Error::Shared));
            let name = names.next().expect("nothing can be removed").clone();
            assert_eq!(s.drop_begin(&name), Err(Error::Busy));
            assert_eq!(s.pin(), Err(Error::Busy));
            // Новый читатель остался бы без блоков посреди чтения.
            assert_eq!(s.view(&name).err(), Some(Error::NotFound));
            loop {
                match s.drop_next(1 + r.below(40) as usize).unwrap() {
                    Progress::Done => break,
                    Progress::Blocks(_) => {}
                    Progress::Read(list) => {
                        for p in list {
                            let b = read(&mut d, &p);
                            s.drop_feed(p, b).unwrap();
                        }
                    }
                }
                if r.below(3) == 0 {
                    step(&mut s, &mut d, &mut want, &mut r, 600);
                }
                if r.below(5) == 0 {
                    s.commit(&mut d, r.below(2) == 0).unwrap();
                    s.verify(&mut d).unwrap();
                    // Сбой посреди удаления: снимок на месте.
                    let mut c = d.clone();
                    let mut m = mount(&mut c);
                    m.verify(&mut c).unwrap();
                    same(&mut m, &mut c, &snaps);
                }
            }
            while s.dropping() {
                step(&mut s, &mut d, &mut want, &mut r, 600);
                s.commit(&mut d, false).unwrap();
            }
            snaps.remove(&name);
            s.verify(&mut d).unwrap();
            s = mount(&mut d);
            s.verify(&mut d).unwrap();
            check(&mut s, &mut d, &want);
            same(&mut s, &mut d, &snaps);
            empties(&mut s, &mut d);
        }
    }
}

/// Сбой после любой записи, в том числе при создании и удалении снимка.
#[test]
fn a_crash_keeps_or_drops_a_snapshot_whole() {
    for id in GUARDS {
        for seed in 0..4 {
            let mut d = Mem::new(MIN_BLOCKS);
            let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
            let (mut r, mut want) = (Rng(800 + seed), Content::new());
            let mut snaps: BTreeMap<String, Content> = BTreeMap::new();
            // Что могло быть смонтировано: поколение и состояние.
            let mut states = vec![(s.generation(), want.clone(), snaps.clone())];
            for round in 0..24 {
                let disk = d.clone();
                d.log = Some(Vec::new());
                for _ in 0..r.below(5) {
                    step(&mut s, &mut d, &mut want, &mut r, 400);
                }
                s.commit(&mut d, round % 4 == 3).unwrap();
                states.push((s.generation(), want.clone(), snaps.clone()));
                if round % 3 == 0 {
                    while !s.at_checkpoint() {
                        s.commit(&mut d, true).unwrap();
                        states.push((s.generation(), want.clone(), snaps.clone()));
                    }
                    let name = format!("s{round}");
                    s.snapshot(&name, 7).unwrap();
                    snaps.insert(name, want.clone());
                    s.commit(&mut d, false).unwrap();
                    states.push((s.generation(), want.clone(), snaps.clone()));
                } else if round % 4 == 1 && !snaps.is_empty() {
                    while !s.at_checkpoint() {
                        s.commit(&mut d, true).unwrap();
                        states.push((s.generation(), want.clone(), snaps.clone()));
                    }
                    let n = r.below(snaps.len() as u64) as usize;
                    let name = snaps.keys().nth(n).unwrap().clone();
                    rewind(&mut s, &mut d, &name, &format!("b{round}"));
                    let left = std::mem::replace(&mut want, snaps[&name].clone());
                    snaps.insert(format!("b{round}"), left);
                    s.commit(&mut d, false).unwrap();
                    states.push((s.generation(), want.clone(), snaps.clone()));
                } else if round % 7 == 5 && !snaps.is_empty() {
                    let before = snaps.clone();
                    let mut names = snaps.keys().filter(|n| removes(&mut s, &mut d, n));
                    let name = names.next().expect("nothing can be removed").clone();
                    snaps.remove(&name);
                    let from = states.last().unwrap().0;
                    for g in from + 1..s.generation() {
                        states.push((g, want.clone(), before.clone()));
                    }
                    states.push((s.generation(), want.clone(), snaps.clone()));
                }
                let log = d.log.take().unwrap();
                for cut in 0..=log.len() {
                    let flushed = log[..cut].iter().rposition(Option::is_none).unwrap_or(0);
                    let mut c = disk.clone();
                    for (i, w) in log[..cut].iter().enumerate() {
                        if let Some((b, buf)) = w
                            && (i < flushed || r.below(2) == 0)
                        {
                            c.data.insert(*b, buf.clone());
                        }
                    }
                    let mut m = mount(&mut c);
                    assert!(!m.rolled_back());
                    m.verify(&mut c).unwrap();
                    let state = states.iter().find(|x| x.0 == m.generation());
                    let (_, want, snaps) = state.expect("an unknown generation");
                    check(&mut m, &mut c, want);
                    same(&mut m, &mut c, snaps);
                }
                let last = states.pop().unwrap();
                states = vec![last];
            }
        }
    }
}

/// Место снимка остывает одну фиксацию: пока следующая не записана, прежнее
/// состояние — ещё со снимком — цело.
#[test]
fn the_state_before_a_removal_survives() {
    for id in GUARDS {
        for seed in 0..3 {
            let mut d = Mem::new(MIN_BLOCKS);
            let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
            let (mut r, mut want) = (Rng(1500 + seed), Content::new());
            for _ in 0..80 {
                step(&mut s, &mut d, &mut want, &mut r, 300);
            }
            take(&mut s, &mut d, "s");
            let snaps = BTreeMap::from([("s".to_string(), want.clone())]);
            for _ in 0..80 {
                step(&mut s, &mut d, &mut want, &mut r, 300);
            }
            // Место выделяется по кругу: следующее — снова с начала диска.
            let f = s.create(ROOT, "pad", Kind::File, 0).unwrap();
            s.set_len(&mut d, f, 1 << 30).unwrap();
            for p in 0..29_000 - model::reserved(id) as u32 {
                s.write_page(&mut d, f, p, &page(1, BLOCK)).unwrap();
            }
            s.remove(ROOT, "pad").unwrap();
            while !s.at_checkpoint() {
                s.commit(&mut d, true).unwrap();
            }
            let before = want.clone();
            d.log = Some(Vec::new());
            s.drop_snapshot(&mut d, "s").unwrap();
            let log = d.log.take().unwrap();
            // Диск почти полон: свободное место пойдёт в дело сразу.
            let f = s.create(ROOT, "filler", Kind::File, 0).unwrap();
            s.set_len(&mut d, f, 1 << 30).unwrap();
            for p in 0.. {
                match s.write_page(&mut d, f, p, &page(p.into(), BLOCK)) {
                    Ok(()) => {}
                    Err(Error::NoSpace) => break,
                    Err(e) => panic!("{e:?}"),
                }
            }
            for at in Store::super_places() {
                let last = log.iter().flatten().rfind(|(b, _)| *b == at);
                if last.is_some() {
                    d.data.get_mut(&at).unwrap()[50] ^= 1;
                }
            }
            let mut m = mount(&mut d);
            m.verify(&mut d).unwrap();
            check(&mut m, &mut d, &before);
            same(&mut m, &mut d, &snaps);
        }
    }
}

/// Удаление бросили, пока суперблок обычной фиксации ждал диска: снимок цел,
/// и удалить его можно снова.
#[test]
fn a_removal_is_abandoned_while_a_commit_waits() {
    for id in GUARDS {
        for seed in 0..10 {
            let mut d = Mem::new(MIN_BLOCKS);
            let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
            let (mut r, mut want) = (Rng(700 + seed), Content::new());
            let mut snaps = BTreeMap::new();
            for name in ["a", "b"] {
                for _ in 0..40 {
                    step(&mut s, &mut d, &mut want, &mut r, 600);
                }
                take(&mut s, &mut d, name);
                snaps.insert(name.to_string(), want.clone());
            }
            for _ in 0..40 {
                step(&mut s, &mut d, &mut want, &mut r, 600);
            }
            s.drop_begin("a").unwrap();
            let plan: Plan = s.prepare(&mut d, r.below(2) == 0).unwrap();
            plan.writes.iter().for_each(|(b, buf)| d.write(*b, buf).unwrap());
            assert_eq!(s.drop_next(8), Err(Error::Busy));
            s.drop_cancel();
            assert!(!s.dropping());
            for b in plan.supers {
                d.write(b, &plan.superblock).unwrap();
            }
            s.apply(plan.next);
            for _ in 0..4 {
                step(&mut s, &mut d, &mut want, &mut r, 600);
                s.commit(&mut d, true).unwrap();
            }
            s.verify(&mut d).unwrap();
            same(&mut s, &mut d, &snaps);
            s = mount(&mut d);
            s.verify(&mut d).unwrap();
            check(&mut s, &mut d, &want);
            s.drop_snapshot(&mut d, "a").unwrap();
            snaps.remove("a");
            same(&mut s, &mut d, &snaps);
            empties(&mut s, &mut d);
        }
    }
}

#[test]
fn snapshot_refusals() {
    let mut d = Mem::new(MIN_BLOCKS);
    let mut s = Store::format(&mut d, guard(0, &[]).unwrap()).unwrap();
    let f = s.create(ROOT, "f", Kind::File, 0).unwrap();
    assert_eq!(s.snapshot("a", 0), Err(Error::Busy));
    s.set_len(&mut d, f, 5000).unwrap();
    for bad in ["", "A", "-a", ".a", "a/b", &"x".repeat(33)] {
        assert_eq!(s.snapshot(bad, 0), Err(Error::Invalid("snapshot name")));
    }
    for i in 0..MAX_SNAPSHOTS {
        s.write_page(&mut d, f, 0, &page(i as u64, BLOCK)).unwrap();
        take(&mut s, &mut d, &format!("s{i:031}"));
    }
    s.commit(&mut d, true).unwrap();
    assert_eq!(
        s.snapshot("one-more", 0),
        Err(Error::Invalid("too many snapshots"))
    );
    let name = format!("s{:031}", 3);
    assert_eq!(s.snapshot(&name, 0), Err(Error::Exists));
    let mut s = mount(&mut d);
    assert_eq!(s.snapshots().len(), MAX_SNAPSHOTS);
    let v = s.open_view(&mut d, &name).unwrap();
    assert_eq!(v.resolve("f"), Ok(f));
    let at = s.locate_view(&mut d, &v, f, 0).unwrap().unwrap();
    assert!(s.missing(&Need::View(&v, f, &[0]), 8).is_empty());
    let mut b = read(&mut d, &at).unwrap();
    assert!(s.open(&at, &mut b) && *b == page(3, BLOCK));
    s.drop_snapshot(&mut d, &name).unwrap();
    assert_eq!(s.locate_view(&mut d, &v, f, 0), Err(Error::NotFound));
    assert_eq!(s.drop_begin(&name), Err(Error::NotFound));
}

/// Правки между снимками: записанное и ставшее дырой вместе переводят
/// прежнее содержимое в новое.
#[test]
fn changes_between_snapshots_rebuild_the_newer_one() {
    for id in GUARDS {
        for seed in 0..20 {
            let mut d = Mem::new(MIN_BLOCKS);
            let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
            let (mut r, mut want) = (Rng(900 + seed), Content::new());
            let wide = [300, 40_000][seed as usize % 2];
            for name in ["old", "new"] {
                for _ in 0..80 {
                    step(&mut s, &mut d, &mut want, &mut r, wide);
                }
                take(&mut s, &mut d, name);
            }
            step(&mut s, &mut d, &mut want, &mut r, wide);
            s.set_node_cache(16);
            let (old, new) = (
                s.open_view(&mut d, "old").unwrap(),
                s.open_view(&mut d, "new").unwrap(),
            );
            let mut map = pages_of(&mut s, &mut d, &old, "old");
            let written = data(&mut s, &mut d, "old", "new");
            let gone = data(&mut s, &mut d, "new", "old");
            for (at, block) in gone {
                assert_eq!(map.remove(&at), Some(block));
            }
            for (at, block) in &written {
                assert_eq!(
                    map.insert(*at, *block),
                    None,
                    "{at:?} was not reported gone"
                );
            }
            assert_eq!(map, pages_of(&mut s, &mut d, &new, "new"));
        }
    }
}

type Pages = BTreeMap<(u32, u32), u64>;

/// Блоки `new`, которых нет в `old`.
fn data(s: &mut Store, d: &mut Mem, old: &str, new: &str) -> Pages {
    let mut w = s.changes(old, new).unwrap();
    let mut out = Pages::new();
    walk(s, d, &mut w, 50, |_, _, p| {
        out.extend(p.data().map(|at| (at, p.block())));
    });
    out
}

fn pages_of(s: &mut Store, d: &mut Mem, v: &wsos_store::View, name: &str) -> Pages {
    let mut out = Pages::new();
    // Всё, чего нет в пустом: тем же обходом, но со страницами по одной.
    for id in 0..200 {
        let Ok(row) = v.row(id) else { continue };
        for p in 0..row.len.div_ceil(BLOCK as u64) as u32 {
            if let Some(at) = s.locate_view(d, v, id, p).unwrap() {
                out.insert((id, p), at.block());
            }
        }
    }
    assert!(!out.is_empty(), "{name} is empty");
    out
}

/// Обход до конца; `each` — на каждый блок.
fn walk(
    s: &mut Store,
    d: &mut Mem,
    w: &mut Walk,
    max: usize,
    mut each: impl FnMut(&mut Store, &mut Mem, Place),
) {
    loop {
        match s.walk_next(w, max).unwrap() {
            Progress::Done => return,
            Progress::Read(list) => {
                for p in list {
                    let b = read(d, &p);
                    s.walk_feed(w, p, b).unwrap();
                }
            }
            Progress::Blocks(list) => list.into_iter().for_each(|p| each(s, d, p)),
        }
    }
}

/// Проверка на ходу: всё читается, ложных потерь нет, порча в снимке видна,
/// его место возвращает следующая проверка.
#[test]
fn a_scrub_finds_damage_and_lost_space() {
    for id in GUARDS {
        let mut found = 0;
        for seed in 0..16 {
            let mut d = Mem::new(MIN_BLOCKS);
            let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
            let (mut r, mut want) = (Rng(1000 + seed), Content::new());
            for i in 0..3 {
                for _ in 0..50 {
                    step(&mut s, &mut d, &mut want, &mut r, 600);
                }
                take(&mut s, &mut d, &format!("s{i}"));
            }
            let mut w = s.scrub().unwrap();
            loop {
                match s.walk_next(&mut w, 1 + r.below(30) as usize).unwrap() {
                    Progress::Done => break,
                    Progress::Read(list) => {
                        for p in list {
                            let b = read(&mut d, &p);
                            s.walk_feed(&mut w, p, b).unwrap();
                        }
                    }
                    Progress::Blocks(list) => {
                        for p in list {
                            let mut b = read(&mut d, &p).unwrap();
                            assert!(s.open(&p, &mut b), "{p:?}");
                        }
                    }
                }
                for p in s.spine(0).unwrap() {
                    let mut b = read(&mut d, &p).unwrap();
                    assert!(s.open(&p, &mut b), "{p:?}");
                }
                step(&mut s, &mut d, &mut want, &mut r, 600);
                if r.below(3) == 0 {
                    s.commit(&mut d, r.below(3) == 0).unwrap();
                }
            }
            s.commit(&mut d, false).unwrap();
            while !s.settled() {
                s.commit(&mut d, true).unwrap();
            }
            assert_eq!(s.scrub_end(&w), Ok(Some(0)), "seed {seed}");

            // Узел, который есть только в среднем снимке.
            let v = s.open_view(&mut d, "s1").unwrap();
            let mut only = None;
            for old in ["s0", "s2"] {
                let mut w = s.changes(old, "s1").unwrap();
                let mut here = std::collections::BTreeSet::new();
                walk(&mut s, &mut d, &mut w, 50, |_, _, p| {
                    if p.data().is_none() {
                        here.insert(p.block());
                    }
                });
                only = Some(match only {
                    None => here,
                    Some(o) => &o & &here,
                });
            }
            drop(v);
            let only = only.unwrap();
            let Some(&bad) = only.iter().nth(r.below(only.len() as u64) as usize) else {
                panic!("nothing belongs to the snapshot alone");
            };
            d.data.get_mut(&bad).unwrap()[9] ^= 4;
            let mut s = mount(&mut d);
            s.drop_snapshot(&mut d, "s1").unwrap();
            check(&mut s, &mut d, &want);
            let mut w = s.scrub().unwrap();
            walk(&mut s, &mut d, &mut w, 64, |_, _, _| {});
            while s.dirty() || !s.settled() {
                s.commit(&mut d, true).unwrap();
            }
            let lost = s.scrub_end(&w).unwrap().unwrap();
            // Под испорченным узлом могло не быть ничего своего.
            found += lost;
            s.commit(&mut d, false).unwrap();
            s.verify(&mut d).unwrap();
            check(&mut s, &mut d, &want);
            empties(&mut s, &mut d);
        }
        assert!(found > 0);
    }
}

/// Удалять по испорченному соседу нельзя: снимок остаётся.
#[test]
fn a_damaged_neighbour_stops_the_removal() {
    let mut d = Mem::new(MIN_BLOCKS);
    let mut s = Store::format(&mut d, guard(0, &[]).unwrap()).unwrap();
    let f = s.create(ROOT, "f", Kind::File, 0).unwrap();
    s.set_len(&mut d, f, 400 * BLOCK as u64).unwrap();
    for (i, name) in ["one", "two"].into_iter().enumerate() {
        for p in 0..400 {
            let data = page((u64::from(p) << 8) | (i as u64 + 1), BLOCK);
            s.write_page(&mut d, f, p, &data).unwrap();
        }
        take(&mut s, &mut d, name);
    }
    let mut w = s.changes("one", "two").unwrap();
    let mut nodes = Vec::new();
    walk(&mut s, &mut d, &mut w, 50, |_, _, p| {
        if p.data().is_none() {
            nodes.push(p.block());
        }
    });
    for bad in nodes {
        let mut c = d.clone();
        c.data.get_mut(&bad).unwrap()[9] ^= 4;
        let Ok(Some(mut m)) = Store::mount(&mut c, guard) else {
            continue;
        };
        let gone = m.drop_snapshot(&mut c, "one");
        assert!(matches!(gone, Err(Error::Corrupt(_))), "{gone:?}");
        assert!(!m.dropping());
        assert_eq!(m.snapshots().len(), 2);
    }
}

const ID: [u8; 16] = [9; 16];

/// Пара дисков, как её ведёт ядро: запись на оба, отказавший выпадает, и
/// оставшийся отмечает это до ответа.
struct Pair {
    disks: [Mem; 2],
    live: [bool; 2],
    /// Отставшая половина догоняет: получает записи фиксаций, но не
    /// суперблоки.
    joining: Option<usize>,
}

impl Pair {
    /// Куда идут данные.
    fn targets(&self) -> Vec<usize> {
        let all = (0..2).filter(|&i| self.live[i] || self.joining == Some(i));
        all.collect()
    }

    fn lose(&mut self, i: usize) {
        self.live[i] = false;
        if self.joining == Some(i) {
            self.joining = None;
        }
        assert_ne!(self.live, [false; 2]);
    }

    /// Фиксация; `true` — все, кто начал, в строю.
    fn commit(&mut self, s: &mut Store, from: usize, checkpoint: bool) {
        let before = self.live;
        let mut plan: Plan = s.prepare(&mut self.disks[from], checkpoint).unwrap();
        for i in self.targets() {
            let d = &mut self.disks[i];
            let mut w = plan.writes.iter();
            let done = w.try_for_each(|(b, buf)| d.write(*b, buf));
            if done.and_then(|()| d.flush()).is_err() {
                self.lose(i);
            }
        }
        if self.live != [true; 2] {
            plan.go_alone(s);
        }
        for i in (0..2).filter(|&i| before[i]) {
            let d = &mut self.disks[i];
            let mut p = plan.supers.iter();
            let done = p.try_for_each(|&b| d.write(b, &plan.superblock));
            if self.live[i] && done.and_then(|()| d.flush()).is_err() {
                self.lose(i);
            }
        }
        s.apply(plan.next);
        // Выпала на суперблоке: отметка — ещё одной фиксацией.
        if self.live != [true; 2] && s.mirror().unwrap().alone == 0 {
            s.set_alone(true).unwrap();
            self.commit(s, (0..2).find(|&i| self.live[i]).unwrap(), false);
        }
        // До ответа о фиксации одинокая половина говорит, что она одна.
        let from = self.source();
        let Probe::Store { mirror, .. } = Store::probe(&mut self.disks[from]).unwrap() else {
            panic!("no superblock");
        };
        assert_eq!(mirror.unwrap().alone != 0, self.live != [true; 2]);
    }

    fn source(&self) -> usize {
        usize::from(!self.live[0])
    }
}

impl Disk for Pair {
    fn blocks(&self) -> u64 {
        MIN_BLOCKS
    }
    fn read(&mut self, block: u64, buf: &mut Block) -> Result<(), Error> {
        let i = self.source();
        self.disks[i].read(block, buf)
    }
    fn write(&mut self, block: u64, buf: &Block) -> Result<(), Error> {
        for i in self.targets() {
            if self.disks[i].write(block, buf).is_err() {
                self.lose(i);
            }
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

/// Копирует на отставшую половину; `work` — что делает хранилище между
/// шагами. `false` — копирование оборвано.
fn catch_up(
    s: &mut Store,
    pair: &mut Pair,
    floor: u64,
    max: usize,
    mut work: impl FnMut(&mut Store, &mut Pair) -> bool,
) -> bool {
    let (from, to) = (pair.source(), 1 - pair.source());
    let mark = s.unfinished(floor).unwrap();
    for b in Store::super_places() {
        pair.disks[to].write(b, &mark).unwrap();
    }
    pair.disks[to].flush().unwrap();
    pair.joining = Some(to);
    let copy = |pair: &mut Pair, s: &Store, p: &Place| {
        let b = read(&mut pair.disks[from], p).unwrap();
        assert!(s.open(p, &mut b.clone()));
        pair.disks[to].write(p.block(), &b).unwrap();
    };
    let mut w = s.walk(floor);
    loop {
        match s.walk_next(&mut w, max).unwrap() {
            Progress::Done => break,
            Progress::Read(list) => {
                for p in list {
                    let b = read(&mut pair.disks[from], &p);
                    s.walk_feed(&mut w, p, b).unwrap();
                }
            }
            Progress::Blocks(list) => list.iter().for_each(|p| copy(pair, s, p)),
        }
        if !work(s, pair) {
            pair.joining = None;
            return false;
        }
    }
    s.set_alone(false).unwrap();
    loop {
        // Пара ещё не собрана: отметка снимается раньше, чем вторая
        // половина станет пригодной.
        let plan: Plan = s.prepare(&mut pair.disks[from], !s.settled()).unwrap();
        for d in &mut pair.disks {
            for (b, buf) in &plan.writes {
                d.write(*b, buf).unwrap();
            }
            d.flush().unwrap();
        }
        for b in plan.supers {
            pair.disks[from].write(b, &plan.superblock).unwrap();
        }
        pair.disks[from].flush().unwrap();
        s.apply(plan.next);
        if s.settled() && !s.dirty() {
            break;
        }
    }
    for p in s.spine(floor).unwrap() {
        copy(pair, s, &p);
    }
    pair.disks[to].flush().unwrap();
    let (b, places) = s.superblock();
    for at in places {
        pair.disks[to].write(at, &b).unwrap();
    }
    pair.disks[to].flush().unwrap();
    (pair.live, pair.joining) = ([true; 2], None);
    true
}

/// Половины выпадают и догоняют, не останавливая работу; каждая собранная
/// половина монтируется одна и содержит всё.
#[test]
fn a_mirror_member_drops_out_and_catches_up() {
    for id in GUARDS {
        for seed in 0..16 {
            let mut a = Mem::new(MIN_BLOCKS);
            let mut s = Store::format(&mut a, guard(id, &[]).unwrap()).unwrap();
            s.set_mirror(ID).unwrap();
            s.commit(&mut a, false).unwrap();
            let mut pair = Pair {
                disks: [a, Mem::new(MIN_BLOCKS)],
                live: [true, false],
                joining: None,
            };
            let (mut r, mut want) = (Rng(1200 + seed), Content::new());
            let mut floor = 0;
            for round in 0..6 {
                // Иногда копирование рвётся и начинается снова.
                let mut tries = 0;
                loop {
                    let stop = if tries < 2 { r.below(40) } else { u64::MAX };
                    let mut n = 0;
                    let max = 1 + r.below(60) as usize;
                    let done = catch_up(&mut s, &mut pair, floor, max, |s, pair| {
                        step_pair(s, pair, &mut want, &mut r);
                        if r.below(3) == 0 {
                            let from = pair.source();
                            pair.commit(s, from, r.below(3) == 0);
                        }
                        n += 1;
                        n < stop
                    });
                    if done {
                        break;
                    }
                    tries += 1;
                    let to = 1 - pair.source();
                    let found = Store::probe(&mut pair.disks[to]).unwrap();
                    assert_eq!(found, Probe::Unfinished { id: ID, floor });
                    assert!(Store::mount(&mut pair.disks[to], guard).is_err());
                }
                for _ in 0..r.below(30) {
                    step_pair(&mut s, &mut pair, &mut want, &mut r);
                }
                pair.commit(&mut s, 0, false);
                if round % 2 == 0 {
                    while !s.at_checkpoint() {
                        pair.commit(&mut s, 0, true);
                    }
                    s.snapshot(&format!("s{round}"), 7).unwrap();
                    pair.commit(&mut s, 0, false);
                }
                let mut members = Vec::new();
                for d in &pair.disks {
                    let mut d = d.clone();
                    let mut m = mount(&mut d);
                    m.verify(&mut d)
                        .unwrap_or_else(|e| panic!("{e:?}, seed {seed}"));
                    check(&mut m, &mut d, &want);
                    assert_eq!(m.mirror().unwrap().alone, 0);
                    members.push(m);
                }
                assert_eq!(Store::choose(&members[0], &members[1]), Ok((0, None)));
                // Одна половина отказывает посреди работы.
                let bad = r.below(2) as usize;
                pair.disks[bad].fail_after = Some(r.below(60) as usize);
                while pair.live[bad] {
                    step_pair(&mut s, &mut pair, &mut want, &mut r);
                    let from = 1 - bad;
                    pair.commit(&mut s, from, r.below(4) == 0);
                }
                pair.disks[bad].fail_after = None;
                for _ in 0..r.below(20) {
                    step_pair(&mut s, &mut pair, &mut want, &mut r);
                    let from = pair.source();
                    pair.commit(&mut s, from, r.below(4) == 0);
                }
                // Перезагрузка: кто новее, видно по дискам.
                let [a, b] = &mut pair.disks;
                let (a, b) = (mount(a), mount(b));
                let (from, behind) = Store::choose(&a, &b).unwrap();
                assert_eq!(from, 1 - bad);
                floor = behind.unwrap();
                s = if from == 0 { a } else { b };
                pair.live = [from == 0, from == 1];
                s.verify(&mut pair.disks[from]).unwrap();
                check(&mut s, &mut pair.disks[from], &want);
            }
        }
    }
}

/// [`step`] пишет на один диск: записанное им уходит и на второй.
fn step_pair(s: &mut Store, pair: &mut Pair, want: &mut Content, r: &mut Rng) {
    let from = pair.source();
    // Источник отказывает сам по себе, а не посреди вызова образца.
    let limit = pair.disks[from].fail_after.take();
    pair.disks[from].log = Some(Vec::new());
    step(s, &mut pair.disks[from], want, r, 300);
    let log = pair.disks[from].log.take().unwrap();
    for i in pair.targets().into_iter().filter(|&i| i != from) {
        let d = &mut pair.disks[i];
        let mut w = log.iter().flatten();
        if w.try_for_each(|(b, buf)| d.write(*b, buf)).is_err() {
            pair.lose(i);
        }
    }
    let n = log.iter().flatten().count();
    pair.disks[from].fail_after = limit.map(|l| l.saturating_sub(n));
}

#[test]
fn a_fork_is_not_resolved_silently() {
    let mut a = Mem::new(MIN_BLOCKS);
    let mut s = Store::format(&mut a, guard(0, &[]).unwrap()).unwrap();
    s.set_mirror(ID).unwrap();
    s.commit(&mut a, false).unwrap();
    s.set_alone(false).unwrap();
    s.commit(&mut a, false).unwrap();
    let base = s.generation();
    let mut b = a.clone();
    let alone = |d: &mut Mem, name: &str| {
        let mut s = mount(d);
        s.set_alone(true).unwrap();
        s.create(ROOT, name, Kind::File, 0).unwrap();
        s.commit(d, false).unwrap();
        s
    };
    let x = alone(&mut a, "x");
    // Вторая осталась без отметки и тоже успела записать: не подтверждено.
    let mut y = mount(&mut b);
    y.create(ROOT, "y", Kind::File, 0).unwrap();
    y.commit(&mut b, false).unwrap();
    assert_eq!(x.generation(), y.generation());
    assert_eq!(Store::choose(&x, &y), Ok((0, Some(base))));
    assert_eq!(Store::choose(&y, &x), Ok((1, Some(base))));
    let y = alone(&mut b, "z");
    assert!(matches!(Store::choose(&x, &y), Err(Error::Corrupt(_))));
}

/// Не пара, чужая половина и две записи без отметки: копировать одну поверх
/// другой нельзя, решает человек.
#[test]
fn strangers_are_not_a_mirror() {
    let half = |id: Option<[u8; 16]>, files: &[&str]| {
        let mut d = Mem::new(MIN_BLOCKS);
        let mut s = Store::format(&mut d, guard(0, &[]).unwrap()).unwrap();
        if let Some(id) = id {
            s.set_mirror(id).unwrap();
            s.commit(&mut d, false).unwrap();
            s.set_alone(false).unwrap();
        }
        for name in files {
            s.create(ROOT, name, Kind::File, 0).unwrap();
        }
        s.commit(&mut d, false).unwrap();
        (d, s)
    };
    let (_, single) = half(None, &[]);
    let (_, ours) = half(Some(ID), &[]);
    let (_, foreign) = half(Some([8; 16]), &[]);
    for (a, b) in [(&single, &ours), (&ours, &single), (&ours, &foreign)] {
        assert!(matches!(Store::choose(a, b), Err(Error::Invalid(_))));
    }
    // Одна фиксация вперёд — отстала вторая; одинаковый номер у разного — спор.
    let (mut d, mut newer) = half(Some(ID), &[]);
    newer.create(ROOT, "x", Kind::File, 0).unwrap();
    newer.commit(&mut d, false).unwrap();
    assert_eq!(Store::choose(&newer, &ours), Ok((0, Some(ours.generation()))));
    assert_eq!(Store::choose(&ours, &newer), Ok((1, Some(ours.generation()))));
    let (_, other) = half(Some(ID), &["y"]);
    assert_eq!(other.generation(), ours.generation());
    assert!(matches!(Store::choose(&ours, &other), Err(Error::Corrupt(_))));
}

/// Пара снова вместе, но последнее состояние той, что была одна, испорчено:
/// прежнее помнит отметку, а новее всё равно вторая.
#[test]
fn a_member_rolled_back_to_its_lonely_state_is_behind() {
    let mut a = Mem::new(MIN_BLOCKS);
    let mut s = Store::format(&mut a, guard(0, &[]).unwrap()).unwrap();
    s.set_mirror(ID).unwrap();
    s.commit(&mut a, false).unwrap();
    s.set_alone(true).unwrap();
    s.create(ROOT, "x", Kind::File, 0).unwrap();
    s.commit(&mut a, false).unwrap();
    let mut b = a.clone();
    let lonely = s.generation();
    s.set_alone(false).unwrap();
    s.commit(&mut a, false).unwrap();
    let (new, old) = (mount(&mut a), mount(&mut b));
    assert!(new.generation() > lonely && old.mirror().unwrap().alone != 0);
    assert_eq!(Store::choose(&new, &old), Ok((0, Some(lonely))));
    assert_eq!(Store::choose(&old, &new), Ok((1, Some(lonely))));
}
