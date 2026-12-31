//! Хранилище против образца в памяти: случайные вызовы, сбой после любой
//! записи, порча любого блока, полный диск. Всё — с суммами и с пробным
//! шифром, у которого указатель вдвое шире.

#[path = "model/mod.rs"]
mod model;

use model::{Content, GUARDS, Mem, Rng, check, guard, mount, page, step};
use wsos_store::{BLOCK, Block, Disk, Error, GROUP, Kind, MIN_BLOCKS, Need, Plan, ROOT, Store, Sum};

#[test]
fn random_calls_match_a_model() {
    for id in GUARDS {
        for seed in 0..12 {
            let mut d = Mem::new(MIN_BLOCKS);
            let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
            let (mut r, mut want) = (Rng(seed), Content::new());
            // Узкие и широкие файлы: от одного узла до трёх уровней.
            let wide = [4, 300, 40_000][seed as usize % 3];
            for i in 0..400 {
                step(&mut s, &mut d, &mut want, &mut r, wide);
                if r.below(6) == 0 {
                    s.commit(&mut d, r.below(5) == 0).unwrap();
                    s.verify(&mut d).unwrap();
                }
                if i % 50 == 49 {
                    s.commit(&mut d, false).unwrap();
                    check(&mut s, &mut d, &want);
                    s = mount(&mut d);
                    assert!(!s.rolled_back());
                    s.verify(&mut d).unwrap();
                    check(&mut s, &mut d, &want);
                }
            }
            // Всё удалено — занято столько же, сколько у пустого.
            for name in ["x", "y", "z", "long-name", "moved"] {
                for dir in ["", "a", "b"] {
                    let Ok(dir) = s.resolve(dir) else { continue };
                    let _ = s.remove(dir, name);
                }
            }
            while s.dirty() || s.reclaimable() {
                s.commit(&mut d, true).unwrap();
            }
            s.verify(&mut d).unwrap();
            assert!(s.capacity().1 < 280 + model::reserved(id), "leaked: {:?}", s.capacity());
        }
    }
}

/// Сбой после любой записи, причём записи между сбросами доходят до диска в
/// любом составе: после монтирования — ровно последнее подтверждённое
/// состояние или следующее за ним.
#[test]
fn a_crash_after_any_write_keeps_a_committed_state() {
    for id in GUARDS {
        for seed in 0..4 {
            let mut d = Mem::new(MIN_BLOCKS);
            let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
            let (mut r, mut want) = (Rng(100 + seed), Content::new());
            let mut disk = d.clone();
            let mut before = want.clone();
            for round in 0..40 {
                d.log = Some(Vec::new());
                for _ in 0..r.below(6) {
                    step(&mut s, &mut d, &mut want, &mut r, 400);
                }
                s.commit(&mut d, round % 4 == 3).unwrap();
                let log = d.log.take().unwrap();
                for cut in 0..=log.len() {
                    let flushed = log[..cut].iter().rposition(Option::is_none).unwrap_or(0);
                    for torn in 0..2 {
                        let mut c = disk.clone();
                        for (i, (b, buf)) in log[..cut]
                            .iter()
                            .enumerate()
                            .filter_map(|(i, w)| Some((i, w.as_ref()?)))
                        {
                            if i < flushed || torn == 0 || r.below(2) == 0 {
                                c.data.insert(*b, buf.clone());
                            }
                        }
                        let mut m = mount(&mut c);
                        assert!(!m.rolled_back());
                        m.verify(&mut c).unwrap();
                        let new = m.generation() == s.generation();
                        assert!(new || m.generation() + 1 == s.generation());
                        assert!(new || cut < log.len());
                        check(&mut m, &mut c, if new { &want } else { &before });
                    }
                }
                disk.data.clone_from(&d.data);
                before.clone_from(&want);
            }
        }
    }
}

/// Прежнее состояние цело, пока не записан следующий суперблок: новейший
/// испорчен — монтируется прежнее, целиком, и об этом известно.
#[test]
fn the_previous_state_survives_until_the_next_commit() {
    for id in GUARDS {
        for seed in 0..6 {
            let mut d = Mem::new(MIN_BLOCKS);
            let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
            let (mut r, mut want) = (Rng(200 + seed), Content::new());
            for round in 0..60 {
                let before = want.clone();
                for _ in 0..4 {
                    step(&mut s, &mut d, &mut want, &mut r, 400);
                }
                d.log = Some(Vec::new());
                s.commit(&mut d, r.below(3) == 0).unwrap();
                let log = d.log.take().unwrap();
                // Последняя запись до суперблоков — новейший блок журнала.
                let at = log.iter().position(Option::is_none).unwrap() - 1;
                let (head, _) = log[at].as_ref().unwrap();
                let mut c = d.clone();
                c.data.get_mut(head).unwrap()[100] ^= 1;
                let mut m = mount(&mut c);
                assert!(m.rolled_back());
                m.verify(&mut c)
                    .unwrap_or_else(|e| panic!("round {round}: {e:?}"));
                check(&mut m, &mut c, &before);
            }
        }
    }
}

/// То же после перезапуска: первая фиксация оборвалась, не дойдя до
/// суперблока, а новейшее состояние не читается.
#[test]
fn a_mount_keeps_the_previous_state() {
    for id in GUARDS {
        for seed in 0..6 {
            let mut d = Mem::new(MIN_BLOCKS);
            let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
            let (mut r, mut want) = (Rng(900 + seed), Content::new());
            for round in 0..60 {
                let before = want.clone();
                for _ in 0..4 {
                    step(&mut s, &mut d, &mut want, &mut r, 400);
                }
                d.log = Some(Vec::new());
                s.commit(&mut d, r.below(2) == 0).unwrap();
                let log = d.log.take().unwrap();
                let at = log.iter().position(Option::is_none).unwrap() - 1;
                let head = log[at].as_ref().unwrap().0;
                s = mount(&mut d);
                // Следующая фиксация: всё, кроме суперблока.
                let (mut c, mut m, mut next) = (d.clone(), mount(&mut d), want.clone());
                for _ in 0..4 {
                    step(&mut m, &mut c, &mut next, &mut r, 400);
                }
                let plan: Plan = m.prepare(&mut c, r.below(2) == 0).unwrap();
                plan.writes.iter().for_each(|(b, buf)| c.write(*b, buf).unwrap());
                c.data.get_mut(&head).unwrap()[100] ^= 1;
                let mut m = mount(&mut c);
                assert!(m.rolled_back());
                m.verify(&mut c)
                    .unwrap_or_else(|e| panic!("round {round}: {e:?}"));
                check(&mut m, &mut c, &before);
            }
            // Удержанное возвращается следующей фиксацией.
            let free = s.free();
            s.commit(&mut d, true).unwrap();
            s.commit(&mut d, true).unwrap();
            assert!(s.free() + 8 > free);
            s.verify(&mut d).unwrap();
        }
    }
}

/// Файл заменяет другой, а тот остаётся под скрытым именем: оба имени
/// меняются вместе.
#[test]
fn a_displaced_file_keeps_its_content() {
    let mut d = Mem::new(MIN_BLOCKS);
    let mut s = Store::format(&mut d, guard(0, &[]).unwrap()).unwrap();
    let aside = s.create(ROOT, "aside", Kind::Dir, 0).unwrap();
    let new = s.create(ROOT, "new", Kind::File, 0).unwrap();
    let old = s.create(ROOT, "old", Kind::File, 0).unwrap();
    s.commit(&mut d, false).unwrap();
    let refused = [
        s.displace((ROOT, "none"), (ROOT, "old"), (aside, "1")),
        s.displace((ROOT, "new"), (ROOT, "none"), (aside, "1")),
        s.displace((aside, "none"), (ROOT, "old"), (aside, "1")),
    ];
    assert_eq!(refused, [Err(Error::NotFound); 3]);
    s.displace((ROOT, "new"), (ROOT, "old"), (aside, "1")).unwrap();
    assert_eq!((s.resolve("old"), s.resolve("aside/1")), (Ok(new), Ok(old)));
    // Второй шаг невозможен, каталог не перенести в него самого: возвращается
    // и первый.
    let r = s.displace((ROOT, "aside"), (aside, "1"), (ROOT, "x"));
    assert!(matches!(r, Err(Error::Invalid(_))));
    assert_eq!((s.resolve("aside/1"), s.resolve("x")), (Ok(old), Err(Error::NotFound)));
    s.displace((ROOT, "old"), (aside, "1"), (aside, "2")).unwrap();
    s.commit(&mut d, false).unwrap();
    let s = mount(&mut d);
    assert_eq!((s.resolve("aside/1"), s.resolve("aside/2")), (Ok(new), Ok(old)));
    assert_eq!(s.resolve("old"), Err(Error::NotFound));
}

#[test]
fn damage_of_any_block_is_noticed() {
    for id in GUARDS {
        let mut d = Mem::new(MIN_BLOCKS);
        let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
        let (mut r, mut want) = (Rng(5), Content::new());
        for round in 0..30 {
            for _ in 0..5 {
                step(&mut s, &mut d, &mut want, &mut r, 400);
            }
            s.commit(&mut d, round == 20).unwrap();
        }
        let blocks: Vec<u64> = d.data.keys().copied().collect();
        for b in blocks {
            let mut c = d.clone();
            let at = r.below(BLOCK as u64) as usize;
            c.data.get_mut(&b).unwrap()[at] ^= 1 << r.below(8);
            // Либо блок уже не нужен, либо порча видна; неверных данных и
            // паники не бывает.
            match Store::mount(&mut c, guard) {
                Err(Error::Corrupt(_)) => {}
                Ok(Some(m)) if m.rolled_back() => {}
                Ok(Some(mut m)) => {
                    if m.verify(&mut c).is_ok() {
                        check(&mut m, &mut c, &want);
                    }
                }
                Ok(None) => panic!("a damaged store looks blank"),
                Err(e) => panic!("{e:?}"),
            }
        }
    }
}

/// Зеркало: порча есть на одной половине, а целая копия — на другой.
struct Halves {
    source: Mem,
    other: Mem,
    asked: usize,
}

impl Disk for Halves {
    fn blocks(&self) -> u64 {
        self.source.blocks()
    }
    fn read(&mut self, block: u64, buf: &mut Block) -> Result<(), Error> {
        self.source.read(block, buf)
    }
    fn read_other(&mut self, block: u64, buf: &mut Block) -> Result<(), Error> {
        self.asked += 1;
        self.other.read(block, buf)
    }
    fn write(&mut self, _: u64, _: &Block) -> Result<(), Error> {
        Err(Error::Io)
    }
    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

/// Испорченный узел дерева и страница данных читаются с другой копии, а нет
/// её — ошибка, как прежде.
#[test]
fn a_bad_seal_is_read_from_the_other_half() {
    for id in GUARDS {
        let mut d = Mem::new(MIN_BLOCKS);
        let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
        let f = s.create(ROOT, "f", Kind::File, 0).unwrap();
        s.set_len(&mut d, f, 400 * BLOCK as u64).unwrap();
        for p in 0..400 {
            s.write_page(&mut d, f, p, &page(p.into(), BLOCK)).unwrap();
        }
        s.commit(&mut d, true).unwrap();
        // Само монтирование — с целого диска: половину выбирают целиком.
        let read = |disk: &mut dyn Disk| {
            let mut s = mount(&mut d.clone());
            let mut b = [0u8; BLOCK];
            (0..400).try_for_each(|p| {
                s.read_page(disk, f, p, &mut b)?;
                assert!(b == page(p.into(), BLOCK), "page {p}");
                Ok::<(), Error>(())
            })
        };
        let mut source = d.clone();
        source.data.values_mut().for_each(|b| b[77] ^= 1);
        assert!(matches!(read(&mut source), Err(Error::Corrupt(_))));
        let mut both = Halves { source, other: d.clone(), asked: 0 };
        read(&mut both).unwrap();
        assert!(both.asked > 400, "tree nodes too: {}", both.asked);
    }
}

#[test]
fn damaged_superblocks_are_neither_blank_nor_foreign() {
    let mut d = Mem::new(MIN_BLOCKS);
    assert!(Store::blank(&mut d).unwrap());
    assert!(Store::mount(&mut d, guard).unwrap().is_none());
    Store::format(&mut d, Box::new(Sum)).unwrap();
    // Разметку затёрло начало диска: вторая пара цела.
    for b in 0..256 {
        d.data.insert(b, Box::new([0x55; BLOCK]));
    }
    mount(&mut d).verify(&mut d).unwrap();
    for b in [16384, 16385] {
        if let Some(b) = d.data.get_mut(&b) {
            b[77] ^= 1;
        }
    }
    let e = Store::mount(&mut d, guard).err();
    assert_eq!(e, Some(Error::Corrupt("all superblocks are damaged")));
    assert!(!Store::blank(&mut d).unwrap());
    // Незнакомый шифр — не порча.
    let mut d = Mem::new(MIN_BLOCKS);
    Store::format(&mut d, guard(wsos_cipher::ID, &[]).unwrap()).unwrap();
    let sums = |id: u8, keys: &[u8]| guard(id, keys).filter(|_| id == 0);
    let e = Store::mount(&mut d, sums).err();
    assert_eq!(e, Some(wsos_store::NO_KEY));
}

/// Одно нечитаемое место суперблока монтированию не мешает: что в нём было,
/// говорит второе место того же слота. Оба — отказ: там могло лежать
/// состояние новее, а пустым такой диск не бывает никогда.
#[test]
fn one_unread_superblock_does_not_stop_the_mount() {
    let mut d = Mem::new(MIN_BLOCKS);
    let mut s = Store::format(&mut d, Box::new(Sum)).unwrap();
    for i in 0..3 {
        s.create(ROOT, &format!("f{i}"), Kind::File, 0).unwrap();
        s.commit(&mut d, false).unwrap();
    }
    let [a0, a1, b0, b1] = Store::super_places();
    for at in [a0, a1, b0, b1] {
        d.unread = [at].into();
        let m = Store::mount(&mut d, guard).unwrap().unwrap();
        assert_eq!((m.generation(), m.rolled_back()), (s.generation(), false));
        assert_ne!(Store::blank(&mut d), Ok(true));
    }
    d.unread = [a0, b1].into();
    assert_eq!(mount(&mut d).generation(), s.generation());
    let mut copied = Vec::new();
    for pair in [[a0, a1], [b0, b1]] {
        d.unread = pair.into();
        assert_eq!(Store::mount(&mut d, guard).err(), Some(Error::Unread(pair)));
        assert_eq!(Store::probe(&mut d), Err(Error::Unread(pair)));
        // Копия диска с нулями на их месте монтируется: новейшее состояние
        // или, если пропало оно, прежнее.
        let mut copy = Mem::new(MIN_BLOCKS);
        copy.data.clone_from(&d.data);
        for at in pair {
            copy.data.remove(&at);
        }
        let m = mount(&mut copy);
        let newest = m.generation() == s.generation();
        assert!(newest || m.generation() + 1 == s.generation());
        assert_eq!(m.resolve("/f2").is_ok(), newest);
        assert!(m.resolve("/f1").is_ok());
        copied.push(newest);
    }
    copied.sort_unstable();
    assert_eq!(copied, [false, true]);
    // Второе место испорчено или пусто — что было в нечитаемом, неизвестно.
    d.unread = [a0].into();
    d.data.get_mut(&a1).unwrap()[77] ^= 1;
    assert_eq!(Store::mount(&mut d, guard).err(), Some(Error::Unread([a0, a1])));
    let mut d = Mem::new(MIN_BLOCKS);
    d.unread = [b1].into();
    assert!(Store::blank(&mut d).is_err());
}

/// Назначение проверяет само монтирование, а не опрос до него.
#[test]
fn a_store_of_another_role_is_refused() {
    let mut d = Mem::new(MIN_BLOCKS);
    assert!(Store::mount_as(&mut d, 2, guard).unwrap().is_none());
    Store::format_as(&mut d, Box::new(Sum), 1).unwrap();
    assert_eq!(Store::mount_as(&mut d, 2, guard).err(), Some(wsos_store::FOREIGN_ROLE));
    assert!(Store::mount_as(&mut d, 1, guard).unwrap().is_some());
}

/// Группа страниц ложится вместе с длиной или не ложится вовсе: после отказа
/// чужая фиксация не записывает ни половины, ни нулей на месте данных.
#[test]
fn a_refused_group_leaves_the_file_alone() {
    let mut d = Mem::new(MIN_BLOCKS);
    let mut s = Store::format(&mut d, Box::new(Sum)).unwrap();
    let f = s.create(ROOT, "f", Kind::File, 0).unwrap();
    let end = |n: u32| u64::from(n) * BLOCK as u64;
    let group = |mark: u64, n: u32| -> Vec<(u32, Box<Block>)> {
        (0..n).map(|p| (p, Box::new(page(mark + u64::from(p), BLOCK)))).collect()
    };
    let put = |s: &mut Store, d: &mut Mem, mut pages: Vec<(u32, Box<Block>)>, len| {
        let placed = s.stage_all(f, len, &mut pages)?;
        for (at, (_, b)) in placed.into_iter().zip(&pages) {
            d.write(at.unwrap(), b)?;
        }
        Ok::<_, Error>(())
    };
    put(&mut s, &mut d, group(100, 4), end(4)).unwrap();
    s.commit(&mut d, true).unwrap();
    // Ошибка в последней странице, когда первые уже годны.
    let mut bad = group(200, 4);
    bad.push((9, Box::new(page(1, BLOCK))));
    let e = put(&mut s, &mut d, bad, end(6));
    assert_eq!(e, Err(Error::Invalid("page beyond the end of the file")));
    assert!(!s.dirty());
    // Места меньше, чем на всю группу: занимаем диск другим файлом.
    let big = s.create(ROOT, "big", Kind::File, 0).unwrap();
    s.set_len(&mut d, big, end(1 << 20)).unwrap();
    let mut p = 0;
    while s.write_page(&mut d, big, p, &page(7, BLOCK)).is_ok() {
        p += 1;
    }
    for n in (1..300).rev() {
        let free = s.free();
        match put(&mut s, &mut d, group(300, n), end(n)) {
            Ok(()) => break,
            Err(e) => assert_eq!((e, s.free()), (Error::NoSpace, free)),
        }
        assert_eq!(s.row(f).unwrap().len, end(4));
    }
    s.commit(&mut d, false).unwrap();
    let mut m = mount(&mut d);
    let mut b = [0; BLOCK];
    assert_eq!(m.row(f).unwrap().len, end(4));
    for i in 0..4 {
        m.read_page(&mut d, f, i, &mut b).unwrap();
        assert_eq!(b, page(100 + u64::from(i), BLOCK), "page {i}");
    }
}

/// Отказ записи на любом шаге фиксации: рабочее состояние не теряется.
#[test]
fn a_failed_write_is_retried() {
    for id in GUARDS {
        let mut d = Mem::new(MIN_BLOCKS);
        let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
        let (mut r, mut want) = (Rng(9), Content::new());
        for round in 0..120 {
            for _ in 0..3 {
                step(&mut s, &mut d, &mut want, &mut r, 400);
            }
            d.fail_after = Some(r.below(12) as usize);
            while s.commit(&mut d, round % 3 == 0).is_err() {
                d.fail_after = d.fail_after.and(Some(r.below(40) as usize));
            }
            d.fail_after = None;
            s.verify(&mut d).unwrap();
            let mut m = mount(&mut d);
            m.verify(&mut d).unwrap();
            check(&mut m, &mut d, &want);
        }
    }
}

/// Полный диск: `NoSpace`, удаление проходит, место возвращается.
#[test]
fn a_full_disk_recovers() {
    for id in GUARDS {
        let mut d = Mem::new(MIN_BLOCKS);
        let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
        for round in 0..3 {
            let f = s.create(ROOT, "big", Kind::File, 0).unwrap();
            s.set_len(&mut d, f, 1 << 30).unwrap();
            let mut n = 0u32;
            loop {
                match s.write_page(&mut d, f, n * 3, &page(n.into(), BLOCK)) {
                    Ok(()) => n += 1,
                    Err(Error::NoSpace) => {
                        s.commit(&mut d, true).unwrap();
                        if s.free() < 400 {
                            break;
                        }
                    }
                    Err(e) => panic!("{e:?}"),
                }
                if n.is_multiple_of(3000) {
                    s.commit(&mut d, false).unwrap();
                }
            }
            assert!(u64::from(n) > 30_000 - model::reserved(id), "round {round}: only {n} pages");
            s.verify(&mut d).unwrap();
            if round == 1 {
                s = mount(&mut d);
                s.set_len(&mut d, f, 0).unwrap();
                s.commit(&mut d, false).unwrap();
            }
            s.remove(ROOT, "big").unwrap();
            while s.dirty() || s.reclaimable() {
                s.commit(&mut d, false).unwrap();
                if !s.dirty() {
                    s.commit(&mut d, true).unwrap();
                }
            }
            // Остывающие блоки — ещё через одну фиксацию.
            s.commit(&mut d, true).unwrap();
            assert!(s.free() > 32_400 - model::reserved(id), "round {round}: {}", s.free());
            s.verify(&mut d).unwrap();
        }
    }
}

/// Считает обращения к диску: на сетевом каждое — миллисекунды. Блок `bad` не
/// читается.
struct Slow<'a> {
    disk: &'a mut Mem,
    calls: u32,
    bad: u64,
}

impl Disk for Slow<'_> {
    fn blocks(&self) -> u64 {
        self.disk.blocks()
    }
    fn read(&mut self, block: u64, buf: &mut Block) -> Result<(), Error> {
        self.calls += 1;
        if block == self.bad {
            return Err(Error::Io);
        }
        self.disk.read(block, buf)
    }
    fn write(&mut self, _: u64, _: &Block) -> Result<(), Error> {
        Err(Error::Io)
    }
    fn flush(&mut self) -> Result<(), Error> {
        Err(Error::Io)
    }
    fn read_many(&mut self, items: &mut [(u64, Box<Block>)]) -> Result<(), Error> {
        self.calls += 1;
        if items.iter().any(|(b, _)| *b == self.bad) {
            return Err(Error::Io);
        }
        self.disk.read_many(items)
    }
}

#[test]
fn a_long_journal_mounts_in_few_reads() {
    for id in GUARDS {
        let mut d = Mem::new(MIN_BLOCKS);
        let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
        let f = s.create(ROOT, "f", Kind::File, 0).unwrap();
        s.set_len(&mut d, f, 1 << 30).unwrap();
        let near = d.data.keys().max().unwrap() + 200;
        for i in 0..400u32 {
            s.write_page(&mut d, f, i, &page(u64::from(i) + 1, BLOCK))
                .unwrap();
            s.commit(&mut d, false).unwrap();
        }
        let mut mounted = |bad| {
            let mut slow = Slow {
                disk: &mut d,
                calls: 0,
                bad,
            };
            let s = Store::mount(&mut slow, guard).unwrap().unwrap();
            assert!(!s.rolled_back());
            slow.calls
        };
        let calls = mounted(u64::MAX);
        assert!(calls < 40, "{calls} reads");
        // Сосед блоков журнала не читается: монтированию он не нужен.
        let calls = mounted(near);
        assert!(calls < 400, "{calls} reads");
    }
}

/// Много файлов — одной пачкой: содержимое то же, что по странице, обращений
/// к диску — единицы, а порча и отказ диска видны только у своих файлов.
#[test]
fn many_files_are_read_in_one_batch() {
    for id in GUARDS {
        let mut d = Mem::new(MIN_BLOCKS);
        let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
        let mut ids = Vec::new();
        for i in 0..200u32 {
            let f = s.create(ROOT, &format!("f{i}"), Kind::File, 0).unwrap();
            let n = [0, 1, 1, 3, 9][i as usize % 5];
            s.set_len(&mut d, f, n * BLOCK as u64).unwrap();
            // У файлов из девяти страниц — дыра.
            for p in (0..n as u32).filter(|&p| p != 4) {
                s.write_page(&mut d, f, p, &page(u64::from(i * 16 + p) + 1, BLOCK)).unwrap();
            }
            ids.push(f);
        }
        s.commit(&mut d, true).unwrap();
        // Часть — новее контрольной точки: её страницы ещё в журнале.
        for (i, &f) in ids.iter().enumerate().filter(|(i, _)| i % 7 == 1) {
            s.set_len(&mut d, f, BLOCK as u64).unwrap();
            s.write_page(&mut d, f, 0, &page(9_000 + i as u64, BLOCK)).unwrap();
        }
        s.commit(&mut d, false).unwrap();

        let read = |disk: &mut Mem, bad: u64| {
            let mut s = Store::mount(disk, guard).unwrap().unwrap();
            let mut slow = Slow { disk, calls: 0, bad };
            let got = s.read_files(&mut slow, &ids);
            (got, slow.calls)
        };
        let (got, calls) = read(&mut d, u64::MAX);
        assert_eq!(got.len(), ids.len());
        assert!(calls <= 4, "{calls} reads");
        let mut s = mount(&mut d);
        for (f, own) in &got {
            let n = s.row(*f).unwrap().len.div_ceil(BLOCK as u64) as u32;
            let mut own = own.iter().peekable();
            for p in 0..n {
                let mut want = [0; BLOCK];
                s.read_page(&mut d, *f, p, &mut want).unwrap();
                match own.next_if(|(at, _)| *at == p) {
                    Some((_, b)) => assert!(**b == want),
                    None => assert!(want == [0; BLOCK]),
                }
            }
            assert!(own.next().is_none());
        }

        // Испорчен блок данных, затем узел над ними: нет только этого файла.
        let victim = ids[13];
        let data = s.locate(&mut d, victim, 1).unwrap().unwrap().block();
        let cold = mount(&mut d);
        let node = cold.missing(&Need::Pages(victim, &[1]), 1)[0].block();
        for block in [data, node] {
            let mut hurt = d.clone();
            hurt.data.get_mut(&block).unwrap()[77] ^= 1;
            let (got, _) = read(&mut hurt, u64::MAX);
            assert_eq!(got.len(), ids.len() - 1);
            assert!(got.iter().all(|(f, _)| *f != victim));
            // Блок не читается: пачка не отдаёт ничего, и читают по одному.
            assert!(read(&mut d, block).0.is_empty());
        }
    }
}

/// `fits` обещал место — ни один вызов пачки не откажет, и фиксация пройдёт.
/// Место переписанного возвращают контрольные точки, пока есть `waste`.
#[test]
fn a_promised_batch_never_fails() {
    for id in GUARDS {
        let mut d = Mem::new(MIN_BLOCKS);
        let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
        let mut r = Rng(7);
        let (mut files, mut refused, mut full) = (0u64, 0, 0);
        while full < 20 {
            let n = 1 + r.next() % 300;
            let names = r.next() % 40;
            // Худший случай: у каждой страницы свой лист.
            if !s.fits(n, s.fold_cost(None, 1 << 36, n), names + 1, names) {
                refused += 1;
                let before = s.free();
                while s.waste() {
                    s.commit(&mut d, true).unwrap();
                }
                s.commit(&mut d, false).unwrap();
                full = if s.free() <= before { full + 1 } else { 0 };
                continue;
            }
            for i in 0..names {
                let name = format!("{files}-{i}");
                s.create(ROOT, &name, Kind::File, 0).unwrap();
            }
            let f = s.create(ROOT, &format!("f{files}"), Kind::File, 0);
            let f = f.unwrap();
            files += 1;
            s.set_len(&mut d, f, 1 << 36).unwrap();
            let numbers: Vec<u32> = (0..n as u32).collect();
            for part in numbers.chunks(if n % 2 == 0 { 1 } else { 128 }) {
                let data = |&k: &u32| (k * 1000, Box::new(page(u64::from(k) + 1, BLOCK)));
                let mut pages: Vec<_> = part.iter().map(data).collect();
                let placed = s.stage_all(f, 0, &mut pages).unwrap();
                for (at, (_, b)) in placed.into_iter().zip(&pages) {
                    d.write(at.unwrap(), b).unwrap();
                }
            }
            s.commit(&mut d, false).unwrap();
            // Место иногда возвращается, и пачки снова проходят.
            if refused < 60 && files.is_multiple_of(5) {
                s.remove(ROOT, &format!("f{}", files - 1)).unwrap();
            }
        }
        assert!(refused >= 20 && files > 30, "{refused} {files}");
        s.verify(&mut d).unwrap();
    }
}

/// То же для мелких файлов: том заполняют они, обещание сдержано до
/// последнего, а место, которое `fits` требует сверх нужного, невелико.
#[test]
fn small_files_fill_the_store_without_a_refusal() {
    for id in GUARDS {
        for (seed, long) in [(1, false), (2, true)] {
            let mut d = Mem::new(MIN_BLOCKS);
            let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
            let mut r = Rng(seed);
            let (mut files, mut idle) = (Vec::new(), 0);
            while idle < 3 {
                let new = 1 + r.next() % 400;
                let old = (r.next() % 60).min(files.len() as u64);
                let n = new + old;
                if !s.fits(n, 2 * n, n, new) {
                    let before = s.free();
                    while s.waste() {
                        s.commit(&mut d, true).unwrap();
                    }
                    s.commit(&mut d, false).unwrap();
                    idle = if s.free() <= before { idle + 1 } else { 0 };
                    continue;
                }
                for _ in 0..new {
                    let tail = if long { "n".repeat(240) } else { String::new() };
                    let name = format!("{}{tail}", files.len());
                    let f = s.create(ROOT, &name, Kind::File, 0).unwrap();
                    assert_eq!(s.fold_cost(Some(f), BLOCK as u64, 1), 2);
                    s.set_len(&mut d, f, BLOCK as u64).unwrap();
                    s.write_page(&mut d, f, 0, &page(1, BLOCK)).unwrap();
                    files.push(f);
                }
                for _ in 0..old {
                    let f = files[r.below(files.len() as u64) as usize];
                    s.write_page(&mut d, f, 0, &page(r.next(), BLOCK)).unwrap();
                }
                s.commit(&mut d, r.below(4) == 0).unwrap();
            }
            s.verify(&mut d).unwrap();
            // Файл — страница и узел; прочее — таблица, имена и запасы.
            let (all, _) = s.capacity();
            let least = if long { all / 4 } else { all / 3 };
            assert!(files.len() as u64 > least, "{} of {all}", files.len());
        }
    }
}

#[test]
fn a_pinned_state_reads_the_same_until_released() {
    for id in GUARDS {
        let mut d = Mem::new(MIN_BLOCKS);
        let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
        let f = s.create(ROOT, "f", Kind::File, 0).unwrap();
        s.set_len(&mut d, f, 500 * BLOCK as u64).unwrap();
        for p in 0..500 {
            s.write_page(&mut d, f, p, &page(p.into(), BLOCK)).unwrap();
        }
        s.commit(&mut d, false).unwrap();
        assert_eq!(s.pin(), Err(Error::Busy));
        s.commit(&mut d, true).unwrap();
        s.pin().unwrap();
        let z = s.freeze(f).unwrap();
        let used = s.capacity().1;
        for round in 0..20u64 {
            for p in (0..500).step_by(7) {
                s.write_page(&mut d, f, p, &page(round << 32 | 1, BLOCK))
                    .unwrap();
            }
            s.commit(&mut d, round % 2 == 0).unwrap();
        }
        s.remove(ROOT, "f").unwrap();
        while s.dirty() || s.reclaimable() {
            s.commit(&mut d, true).unwrap();
        }
        s.verify(&mut d).unwrap();
        for p in 0..500 {
            let at = s.locate_frozen(&mut d, &z, p).unwrap().unwrap();
            let mut b = [0u8; BLOCK];
            d.read(at.block(), &mut b).unwrap();
            assert!(s.open(&at, &mut b));
            assert!(b == page(p.into(), BLOCK), "page {p}");
        }
        let free = s.free();
        s.unpin();
        // Освобождённое последней фиксацией держит откат: до следующей.
        s.commit(&mut d, true).unwrap();
        assert!(s.free() >= free + 500);
        assert!(s.capacity().1 < used);
        assert_eq!(s.locate_frozen(&mut d, &z, 0), Err(Error::NotFound));
    }
}

/// Отпущенное закреплённое состояние не отдаёт блоков, которые ещё нужны для
/// отката на прежний суперблок.
#[test]
fn a_released_pin_keeps_the_previous_state() {
    for id in GUARDS {
        for between in [0, 1, 3] {
            let mut d = Mem::new(MIN_BLOCKS);
            let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
            let f = s.create(ROOT, "f", Kind::File, 0).unwrap();
            // Последняя фиксация переписывает весь файл — треть диска: это больше
            // запаса, который запись не трогает.
            let n = (s.free() / 3 - 100) as u32;
            s.set_len(&mut d, f, u64::from(n) * BLOCK as u64).unwrap();
            for p in 0..n {
                s.write_page(&mut d, f, p, &page(p.into(), BLOCK)).unwrap();
            }
            s.commit(&mut d, true).unwrap();
            s.commit(&mut d, true).unwrap();
            s.pin().unwrap();
            for round in 0..between {
                s.write_page(&mut d, f, round, &page(1 << 32, BLOCK)).unwrap();
                s.commit(&mut d, false).unwrap();
            }
            for p in 0..n {
                s.write_page(&mut d, f, p, &page(2 << 32, BLOCK)).unwrap();
            }
            s.commit(&mut d, true).unwrap();
            s.unpin();
            let g = s.create(ROOT, "g", Kind::File, 0).unwrap();
            // Длиннее свободного: запись кончается вместе с местом.
            s.set_len(&mut d, g, u64::from(n) * 4 * BLOCK as u64).unwrap();
            let mut p = 0;
            while s.write_page(&mut d, g, p, &page(3 << 32, BLOCK)).is_ok() {
                p += 1;
            }
            // Новейший суперблок испорчен: том возвращается к прежнему.
            for b in s.superblock().1 {
                d.data.get_mut(&b).unwrap()[40] ^= 1;
            }
            let mut m = mount(&mut d);
            assert_eq!(m.generation() + 1, s.generation());
            m.verify(&mut d).unwrap();
            let mut b = [0; BLOCK];
            m.read_page(&mut d, f, 150, &mut b).unwrap();
            assert!(b == page(150, BLOCK));
        }
    }
}

/// Повтор того же набора страниц после отказа записи не занимает нового места.
#[test]
fn a_repeated_commit_takes_no_new_space() {
    for id in GUARDS {
        let mut d = Mem::new(MIN_BLOCKS);
        let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
        let f = s.create(ROOT, "f", Kind::File, 0).unwrap();
        s.set_len(&mut d, f, 1000 * BLOCK as u64).unwrap();
        s.commit(&mut d, true).unwrap();
        let mut left = Vec::new();
        for round in 0..50u64 {
            for p in 0..1000 {
                let mut b = page(round << 32 | u64::from(p), BLOCK);
                let at = s.stage_again(f, p, &mut b).unwrap().unwrap();
                d.write(at, &b).unwrap();
            }
            d.fail_after = Some(0);
            s.commit(&mut d, round % 2 == 0).unwrap_err();
            d.fail_after = None;
            left.push(s.free());
        }
        assert!(left.iter().all(|f| *f == left[0]), "{left:?}");
        s.commit(&mut d, false).unwrap();
        s.verify(&mut d).unwrap();
        // Зафиксированное на месте не переписывается.
        assert_eq!(s.staged_at(f, 7), None);
        let mut m = mount(&mut d);
        let mut b = [0; BLOCK];
        m.read_page(&mut d, f, 7, &mut b).unwrap();
        assert!(b == page(49 << 32 | 7, BLOCK));
    }
}

#[test]
fn a_grown_disk_gives_its_space() {
    let mut d = Mem::new(GROUP + 2);
    let mut s = Store::format(&mut d, Box::new(Sum)).unwrap();
    assert_eq!(s.capacity().0, GROUP);
    assert_eq!(s.grow(d.blocks), Ok(false));
    for blocks in [GROUP + 100, GROUP * 3 + 7] {
        d.blocks = blocks;
        assert_eq!(s.grow(blocks), Ok(true));
        s.commit(&mut d, false).unwrap();
        s.verify(&mut d).unwrap();
        s = mount(&mut d);
        s.verify(&mut d).unwrap();
        assert_eq!(s.capacity().0, blocks);
    }
}

/// Узлы можно прочитать заранее: после [`Store::missing`] операция диск не
/// трогает.
#[test]
fn nodes_can_be_read_ahead() {
    for id in GUARDS {
        let mut d = Mem::new(MIN_BLOCKS);
        let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
        let mut dirs = Vec::new();
        for i in 0..300 {
            let f = s.create(ROOT, &format!("file-{i}"), Kind::File, 0).unwrap();
            s.set_len(&mut d, f, 3000 * BLOCK as u64).unwrap();
            for p in (0..3000).step_by(271) {
                s.write_page(&mut d, f, p, &page(3, BLOCK)).unwrap();
            }
            dirs.push(f);
        }
        s.commit(&mut d, true).unwrap();
        let mut s = mount(&mut d);
        s.set_node_cache(1 << 16);
        let feed = |s: &mut Store, d: &mut Mem, need: &Need| {
            loop {
                let list = s.missing(need, 64);
                if list.is_empty() {
                    break;
                }
                for p in list {
                    let mut b = Box::new([0u8; BLOCK]);
                    d.read(p.block(), &mut b).unwrap();
                    assert!(s.offer(p, b));
                }
            }
            d.reads = 0;
        };
        feed(&mut s, &mut d, &Need::Pages(dirs[7], &[0, 271, 2000]));
        for p in [0, 271, 2000] {
            s.locate(&mut d, dirs[7], p).unwrap();
        }
        assert_eq!(d.reads, 0);
        for (i, &f) in dirs.iter().enumerate() {
            match i % 3 {
                0 => s.remove(ROOT, &format!("file-{i}")).unwrap(),
                1 => s.set_len(&mut d, f, 700 * BLOCK as u64).unwrap(),
                _ => s.write_page(&mut d, f, 1500, &page(4, BLOCK)).unwrap(),
            }
        }
        feed(&mut s, &mut d, &Need::Checkpoint);
        s.commit(&mut d, true).unwrap();
        assert_eq!(d.reads, 0, "the checkpoint read the disk");
        s.verify(&mut d).unwrap();
    }
}

#[test]
fn links_and_refusals() {
    let mut d = Mem::new(MIN_BLOCKS);
    let mut s = Store::format(&mut d, Box::new(Sum)).unwrap();
    let a = s.create(ROOT, "a", Kind::Dir, 0).unwrap();
    let b = s.create(a, "b", Kind::Dir, 0).unwrap();
    let f = s.create(b, "f", Kind::File, 0).unwrap();
    s.link(f, ROOT, "g").unwrap();
    assert_eq!(s.link(a, b, "loop"), Err(Error::Kind));
    assert_eq!(
        s.rename(ROOT, "a", b, "x"),
        Err(Error::Invalid("rename into itself"))
    );
    assert_eq!(s.rename(ROOT, "g", ROOT, "a"), Err(Error::Kind));
    // Два имени одного файла: POSIX — ничего не делать.
    s.rename(b, "f", ROOT, "g").unwrap();
    assert_eq!(s.row(f).unwrap().links, 2);
    for bad in ["", ".", "..", "a/b", "a\0", &"x".repeat(256)] {
        let e = s.create(ROOT, bad, Kind::File, 0);
        assert_eq!(e, Err(Error::Invalid("name")));
    }
    s.remove(b, "f").unwrap();
    s.commit(&mut d, false).unwrap();
    let s = mount(&mut d);
    assert_eq!(s.resolve("g"), Ok(f));
    assert_eq!(s.resolve("a/b/f"), Err(Error::NotFound));
    assert_eq!(s.row(f).unwrap().links, 1);
}

/// Цена фиксации одной страницы не зависит от числа имён и размера файла.
/// Место удалённых имён занимают новые — и сразу, и после монтирования: сколько
/// занято на страницах имён, хранилище помнит отдельно от них.
#[test]
fn room_of_removed_names_is_used_again() {
    let mut d = Mem::new(4 * MIN_BLOCKS);
    let mut s = Store::format(&mut d, guard(GUARDS[0], &[]).unwrap()).unwrap();
    let name = |i: u32, len: usize| format!("{i:0len$}");
    for i in 0..2000 {
        s.create(ROOT, &name(i, 200), Kind::File, 0o600).unwrap();
    }
    s.commit(&mut d, true).unwrap();
    let full = s.capacity().1;
    for round in 0..6 {
        // Короткие и длинные вперемежку: дыры не впору.
        let (old, new) = [(200, 90), (90, 200)][round % 2];
        for i in (0..2000).filter(|i| i % 3 == 0) {
            s.remove(ROOT, &name(i, old)).unwrap();
        }
        if round % 3 == 1 {
            s.commit(&mut d, false).unwrap();
            s = mount(&mut d);
        }
        for i in (0..2000).filter(|i| i % 3 == 0) {
            s.create(ROOT, &name(i, new), Kind::File, 0o600).unwrap();
        }
        s.commit(&mut d, true).unwrap();
        s.verify(&mut d).unwrap();
        assert_eq!(s.list(ROOT).unwrap().count(), 2000);
    }
    while s.reclaimable() {
        s.commit(&mut d, true).unwrap();
    }
    s = mount(&mut d);
    s.verify(&mut d).unwrap();
    assert_eq!(s.list(ROOT).unwrap().count(), 2000);
    let now = s.capacity().1;
    assert!(now < full + full / 4, "names spread: {full} -> {now}");
}

#[test]
fn a_one_page_commit_is_small() {
    for id in GUARDS {
        let mut d = Mem::new(GROUP * 4);
        let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
        for i in 0..40_000 {
            s.create(ROOT, &format!("some-file-name-{i}"), Kind::File, 0)
                .unwrap();
        }
        let f = s.resolve("some-file-name-20000").unwrap();
        s.set_len(&mut d, f, 1 << 30).unwrap();
        s.commit(&mut d, true).unwrap();
        let before = d.writes;
        for i in 0..300u32 {
            s.set_meta(f, 0, i.into(), 0).unwrap();
            s.write_page(&mut d, f, i * 811 % 262_144, &page(i.into(), BLOCK))
                .unwrap();
            s.commit(&mut d, false).unwrap();
        }
        // Страница, запись файла, журнал, два суперблока.
        assert_eq!(d.writes - before, 300 * 5);
        s.verify(&mut d).unwrap();
        let mut m = mount(&mut d);
        m.verify(&mut d).unwrap();
    }
}

/// Чтений узлов на обращение вразброс к файлу, чьи листья в кэш не входят:
/// верхние узлы держатся в нём, как бы ни теснили листья, и контрольная точка
/// его не опустошает.
#[test]
fn upper_nodes_stay_cached() {
    const LEAVES: u64 = 4000;
    const CACHE: u64 = 200;
    for id in GUARDS {
        let mut d = Mem::new(4 * MIN_BLOCKS);
        let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
        let fan = s.fan();
        let f = s.create(ROOT, "base", Kind::File, 0).unwrap();
        s.set_len(&mut d, f, LEAVES * fan * BLOCK as u64).unwrap();
        for i in 0..LEAVES {
            let p = (i * fan + i % fan) as u32;
            s.write_page(&mut d, f, p, &page(i, BLOCK)).unwrap();
        }
        s.commit(&mut d, true).unwrap();
        let mut s = mount(&mut d);
        s.set_node_cache(CACHE as usize);
        let mut r = Rng(5);
        let mut look = |s: &mut Store, d: &mut Mem, n: u64| {
            for _ in 0..n {
                s.locate(d, f, r.below(LEAVES * fan) as u32).unwrap();
            }
        };
        look(&mut s, &mut d, 2000);
        d.reads = 0;
        look(&mut s, &mut d, 5000);
        let random = d.reads;
        // Правки: столько же листьев, сколько вмещает половина кэша.
        let mut r = Rng(6);
        d.reads = 0;
        for _ in 0..50 {
            for _ in 0..CACHE / 4 {
                let p = r.below(LEAVES * fan) as u32;
                s.write_page(&mut d, f, p, &page(1, BLOCK)).unwrap();
            }
            s.commit(&mut d, true).unwrap();
        }
        let edits = d.reads;
        println!(
            "guard {id}: {random} reads of 5000, {edits} of {}",
            50 * CACHE / 4
        );
        // Читается только лист, и то не всякий раз.
        assert!(random < 5000, "{random}");
        assert!(edits < 50 * CACHE as usize / 4, "{edits}");
    }
}

/// Тысячи пустых каталогов с диска, полного до запаса, удаляются за несколько
/// фиксаций: каждая берёт столько имён, сколько обещал `fits_erasing`.
#[test]
fn empty_directories_leave_a_full_disk_in_parts() {
    const DIRS: usize = 3000;
    for id in GUARDS {
        let mut d = Mem::new(MIN_BLOCKS);
        let mut s = Store::format(&mut d, guard(id, &[]).unwrap()).unwrap();
        let settle = |s: &mut Store, d: &mut Mem| {
            while s.waste() {
                s.commit(d, true).unwrap();
            }
            s.commit(d, true).unwrap();
            s.commit(d, false).unwrap();
        };
        // `f` удаляется раньше `f/in`: порядок — с конца.
        let mut paths = Vec::new();
        for i in 0..DIRS / 2 {
            let dir = s.create(ROOT, &format!("{i}"), Kind::Dir, 0).unwrap();
            s.create(dir, "in", Kind::Dir, 0).unwrap();
            paths.push(format!("{i}"));
            paths.push(format!("{i}/in"));
        }
        paths.sort();
        settle(&mut s, &mut d);
        let big = s.create(ROOT, "big", Kind::File, 0).unwrap();
        let mut at = 0;
        while s.fits(256, s.fold_cost(Some(big), at + (1 << 20), 4), 1, 0) {
            s.set_len(&mut d, big, at + (1 << 20)).unwrap();
            for p in 0..256 {
                let p = (at / BLOCK as u64) as u32 + p;
                s.write_page(&mut d, big, p, &page(1, BLOCK)).unwrap();
            }
            at += 1 << 20;
            settle(&mut s, &mut d);
        }
        let (mut commits, mut worst) = (0, 0);
        while !paths.is_empty() {
            let mut n = paths.len();
            let promised = |s: &Store, n: usize| {
                let gone = s.erased(paths[paths.len() - n..].iter().map(String::as_str));
                assert_eq!(gone.names, n as u64);
                s.fits_erasing(0, 0, 0, 0, gone)
            };
            while !promised(&s, n) {
                n /= 2;
                assert!(n > 0, "guard {id}: {} directories stay", paths.len());
            }
            let mut old = paths.len();
            while old > 0 && !s.fits(0, 0, 0, 2 * old as u64) {
                old /= 2;
            }
            worst = worst.max(n / old.max(1));
            for path in paths.drain(paths.len() - n..).rev() {
                let (dir, name) = path.rsplit_once('/').unwrap_or(("", &path));
                let dir = s.resolve(dir).unwrap();
                s.remove(dir, name).unwrap();
            }
            s.commit(&mut d, false).unwrap();
            settle(&mut s, &mut d);
            commits += 1;
        }
        println!("guard {id}: {commits} commits, up to {worst} times the names");
        assert!(commits <= 16, "guard {id}: {commits} commits");
        assert_eq!(s.list(ROOT).unwrap().count(), 1);
    }
}
