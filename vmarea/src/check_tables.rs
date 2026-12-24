//! Модельная проверка [`Tables`] для фаззера и тестов.
//!
//! [`run`] выполняет операции над настоящим деревом таблиц в учебной памяти и
//! над моделью «адрес страницы → запись» и после каждой сверяет всё: страницы,
//! учёт кадров, пустые таблицы. Память следит за обращениями: чтение или
//! запись не в живую таблицу, кадр не из выделенных или возвращённый дважды —
//! паника. Кадры иногда не выдаются — так проверяется и отказ посреди `map`.

use crate::tables::{BLOCK, ENTRIES, FRAME, HUGE, MapError, Memory, PRESENT, Tables, index};
use crate::{PAGE_SIZE, Pages, USER_END};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

const ROOT: u64 = 0x1000;

struct Frames {
    live: BTreeMap<u64, Box<[u64; ENTRIES]>>,
    free: Vec<u64>,
    next: u64,
    /// Что процессор увидел бы сразу после сброса: адрес и запись.
    flushed: Vec<(u64, Option<u64>)>,
    /// Блок → отложенная таблица.
    parked: BTreeMap<u64, u64>,
}

impl Frames {
    fn take(&mut self) -> u64 {
        let frame = self.free.pop().unwrap_or_else(|| {
            self.next += PAGE_SIZE;
            self.next
        });
        assert!(self.live.insert(frame, Box::new([0; ENTRIES])).is_none());
        frame
    }

    fn give(&mut self, frame: u64) {
        assert!(frame != ROOT, "the root is returned");
        assert!(
            self.live.remove(&frame).is_some(),
            "{frame:#x} is returned twice"
        );
        self.free.push(frame);
    }
}

impl Memory for Frames {
    fn read(&self, table: u64, index: usize) -> u64 {
        self.live.get(&table).expect("read outside of tables")[index]
    }

    fn write(&mut self, table: u64, index: usize, entry: u64) {
        assert!(
            table != ROOT || index < ENTRIES / 2,
            "write to the kernel half"
        );
        self.live.get_mut(&table).expect("write outside of tables")[index] = entry;
    }

    fn changed(&mut self, va: u64) {
        let now = Tables::new(ROOT).entry(self, va);
        self.flushed.push((va, now));
    }

    fn parked(&self, block: u64) -> u64 {
        self.parked[&block]
    }

    fn park(&mut self, block: u64, table: u64) {
        if table == 0 {
            assert!(self.parked.remove(&block).is_some(), "no such block");
        } else {
            assert!(
                self.parked.insert(block, table).is_none(),
                "the block is taken"
            );
        }
    }
}

/// Адреса по краям таблиц всех уровней: соседние страницы в разных таблицах.
fn page(a: u8, b: u8) -> u64 {
    let base = [
        0,
        PAGE_SIZE * 512,
        1 << 30,
        1 << 39,
        3 << 39,
        0x7ff0_0000_0000,
        USER_END,
        USER_END,
    ][usize::from(a & 7)];
    let near = u64::from(b) * PAGE_SIZE;
    // Либо от края вверх, либо под ним.
    let va = if a & 8 == 0 {
        base + near
    } else {
        base.saturating_sub(near + PAGE_SIZE)
    };
    // Либо дальше на целые таблицы.
    va.saturating_add(u64::from(a >> 4) * PAGE_SIZE * 512)
}

/// Байты входа — операции по четыре байта.
pub fn run(data: &[u8]) {
    let tables = Tables::new(ROOT);
    let mut m = Frames {
        live: BTreeMap::from([(ROOT, Box::new([0; ENTRIES]))]),
        free: Vec::new(),
        next: ROOT,
        flushed: Vec::new(),
        parked: BTreeMap::new(),
    };
    // Половина ядра: её не читают и не трогают.
    m.live.get_mut(&ROOT).unwrap()[ENTRIES / 2..].fill(u64::MAX);
    let mut model: BTreeMap<u64, u64> = BTreeMap::new();
    let mut stamp = 0u64;
    for op in data.as_chunks::<4>().0.iter().take(256) {
        let (kind, a, b, n) = (op[0], op[1], op[2], op[3]);
        let va = page(a, b);
        let len = u64::from(n & 63) + 1;
        // Изредка — очень длинный диапазон.
        let len = if n >= 250 { 1 << 22 } else { len } * PAGE_SIZE;
        let end = va.saturating_add(len);
        stamp += 1;
        // Кадры страниц — вне кадров таблиц: спутать их нельзя.
        let entry = (0x0008_0000_0000_0000 + stamp * PAGE_SIZE) | PRESENT;
        match kind % 7 {
            0 | 1 => {
                let mut left = if n & 64 == 0 { 3 } else { n & 3 };
                let before = m.live.len();
                let mut new = Vec::new();
                // Кадры — заранее: память занята деревом, пока идёт `map`.
                for _ in 0..left {
                    new.push(m.take());
                }
                let got = tables.map(&mut m, va, entry, || {
                    left = left.checked_sub(1)?;
                    Some(new.remove(0))
                });
                for frame in new {
                    m.give(frame);
                }
                match got {
                    Ok(()) => {
                        assert!(va < USER_END);
                        assert!(model.insert(va, entry).is_none(), "{va:#x} was mapped");
                    }
                    Err(MapError::Occupied) => {
                        assert!(va >= USER_END || model.contains_key(&va));
                        assert_eq!(m.live.len(), before);
                    }
                    Err(MapError::NoMemory) => {
                        assert!(left == 0 && !model.contains_key(&va));
                    }
                }
            }
            2 | 3 => {
                let mut seen = Vec::new();
                tables.walk(&mut m, va, end, |at, e| {
                    seen.push((at, e));
                    match at / PAGE_SIZE % 3 {
                        0 if kind & 64 == 0 => e,
                        1 => e ^ 0x800,
                        _ => 0,
                    }
                });
                let want: Vec<(u64, u64)> = if va < end {
                    model.range(va..end).map(|(&a, &e)| (a, e)).collect()
                } else {
                    Vec::new()
                };
                assert_eq!(seen, want, "walk {va:#x}..{end:#x}");
                let mut changed = Vec::new();
                for (at, e) in want {
                    match at / PAGE_SIZE % 3 {
                        0 if kind & 64 == 0 => continue,
                        1 => drop(model.insert(at, e ^ 0x800)),
                        _ => drop(model.remove(&at)),
                    }
                    changed.push((at, model.get(&at).copied()));
                }
                // Сброс — для каждой правки и после неё.
                assert_eq!(core::mem::take(&mut m.flushed), changed);
                // Порции [`Tables::reach`] проходят диапазон целиком, и в каждой
                // не больше таблиц, чем просили.
                let (most, mut at) = (usize::from(n & 3) + 1, va);
                while at < end {
                    let next = tables.reach(&m, at, end, most);
                    assert!(next > at && next <= end, "reach {at:#x}..{end:#x}");
                    let mut inside: Vec<u64> = model
                        .range(at..next)
                        .map(|(&a, _)| a / BLOCK)
                        .collect();
                    inside.dedup();
                    assert!(inside.len() <= most);
                    at = next;
                }
            }
            4 => {
                let end = end.min(va.saturating_add(64 * PAGE_SIZE));
                let mut put = Vec::new();
                let filled = tables.fill(&mut m, va, end, |at| {
                    let e = (at / PAGE_SIZE % 3 != 0).then_some(entry)?;
                    put.push(at);
                    Some(e)
                });
                assert_eq!(filled, put.len() as u64);
                for at in put {
                    assert!((va..end).contains(&at) && at < USER_END);
                    assert!(model.insert(at, entry).is_none(), "{at:#x} was mapped");
                }
            }
            5 => {
                let va = va & !(BLOCK - 1);
                let block = 0x0004_0000_0000_0000 + stamp * BLOCK;
                let held = model.range(va..va.saturating_add(BLOCK)).count();
                let fits = va.checked_add(BLOCK).is_some_and(|end| end <= USER_END);
                let (found, _) =
                    tables.dense(&m, va, va.saturating_add(BLOCK), usize::from(n) + 1, &mut 1);
                let mut had = Vec::new();
                let done = tables.collapse(&mut m, va, block, PRESENT, |i, e| {
                    if e != 0 {
                        had.push((va + i as u64 * PAGE_SIZE, e));
                    }
                });
                if done {
                    assert!(fits, "a block past the end");
                    assert_eq!(found.is_some(), held > usize::from(n), "dense {va:#x}");
                    let want: Vec<_> = model.range(va..va + BLOCK).map(|(&a, &e)| (a, e)).collect();
                    assert_eq!(had, want, "collapse {va:#x}");
                    for i in 0..ENTRIES as u64 {
                        model.insert(va + i * PAGE_SIZE, (block + i * PAGE_SIZE) | PRESENT);
                    }
                    assert_eq!(leaf(&m, va), Some(block | PRESENT | HUGE));
                } else {
                    assert!(had.is_empty() && found.is_none());
                }
            }
            _ => {
                if let Some(p) = Pages::between(va, end.min(USER_END)) {
                    let mut freed = Vec::new();
                    let count = tables.prune(&mut m, p, |frame| freed.push(frame));
                    assert_eq!(count, freed.len() as u64);
                    for frame in freed {
                        assert!(m.live[&frame].iter().all(|&e| e == 0));
                        m.give(frame);
                    }
                    // Пустых таблиц на пути к диапазону не осталось.
                    for at in [p.start(), p.end() - PAGE_SIZE] {
                        assert!(!dangling(&m, at), "an empty table for {at:#x}");
                    }
                }
            }
        }
        compare(&tables, &m, &model, va);
        for at in [va, end.min(USER_END) - 1] {
            sound_block(&m, &model, at & !(BLOCK - 1));
        }
    }
    dense_everywhere(&tables, &m, &model, 1);
    dense_everywhere(&tables, &m, &model, 40);
    // Разборка отдаёт каждую страницу и каждую таблицу один раз.
    let (mut pages, mut frames) = (Vec::new(), Vec::new());
    tables.dismantle(&m, |e| pages.push(e), |t| frames.push(t));
    assert!(pages.iter().eq(model.values()), "dismantle: pages differ");
    for frame in frames {
        m.give(frame);
    }
    assert_eq!(m.live.len(), 1, "tables are left");
}

/// Запись 2-го уровня для `va` — то, что видит процессор.
fn leaf(m: &Frames, va: u64) -> Option<u64> {
    if va >= USER_END {
        return None;
    }
    let mut table = ROOT;
    for level in [4, 3] {
        table = match m.read(table, index(va, level)) {
            0 => return None,
            entry => entry & FRAME,
        };
    }
    Some(m.read(table, index(va, 2)))
}

/// Обход [`Tables::dense`] порциями кончается и находит ровно те участки, где
/// страниц хватает.
fn dense_everywhere(tables: &Tables, m: &Frames, model: &BTreeMap<u64, u64>, min: usize) {
    let mut held: BTreeMap<u64, usize> = BTreeMap::new();
    for va in model.keys() {
        *held.entry(va & !(BLOCK - 1)).or_default() += 1;
    }
    // Неполный блок в конце памяти программы не собирается.
    let want: Vec<u64> = held
        .into_iter()
        .filter(|&(va, n)| {
            n >= min && va + BLOCK <= USER_END && leaf(m, va).is_some_and(|e| e & HUGE == 0)
        })
        .map(|(va, _)| va)
        .collect();
    let (mut at, mut found, mut steps) = (0, Vec::new(), 0);
    while at < USER_END {
        let (hit, next) = tables.dense(m, at, USER_END, min, &mut 3);
        found.extend(hit);
        assert!(next > at || next >= USER_END, "no progress at {at:#x}");
        at = next;
        steps += 1;
        assert!(steps < 100_000);
    }
    assert_eq!(found, want, "dense");
}

/// Блок по адресу `va`, если он есть, показывает процессору ровно те же
/// страницы, что и модель.
fn sound_block(m: &Frames, model: &BTreeMap<u64, u64>, va: u64) {
    let Some(entry) = leaf(m, va).filter(|e| e & HUGE != 0) else {
        return;
    };
    for i in 0..ENTRIES as u64 {
        let want = (entry & !HUGE) + i * PAGE_SIZE;
        assert_eq!(
            model.get(&(va + i * PAGE_SIZE)),
            Some(&want),
            "block {va:#x}+{i}"
        );
    }
}

/// Есть ли на пути к `va` таблица без единой записи.
fn dangling(m: &Frames, va: u64) -> bool {
    let mut table = ROOT;
    for level in [4, 3, 2] {
        let entry = m.read(table, index(va, level));
        if entry == 0 {
            return false;
        }
        if entry & HUGE != 0 {
            return false;
        }
        table = entry & FRAME;
        if m.live[&table].iter().all(|&e| e == 0) {
            return true;
        }
    }
    false
}

/// Всё, что видно через таблицы, — ровно модель.
fn compare(tables: &Tables, m: &Frames, model: &BTreeMap<u64, u64>, va: u64) {
    let mut seen = Vec::new();
    let mut count = 0;
    tables.dismantle(m, |e| seen.push(e), |_| count += 1);
    assert!(
        seen.iter().eq(model.values()),
        "pages differ from the model"
    );
    assert_eq!(count + 1, m.live.len(), "a table is lost");
    for at in [va, va.wrapping_sub(PAGE_SIZE), va.wrapping_add(PAGE_SIZE)] {
        assert_eq!(tables.entry(m, at), model.get(&at).copied(), "{at:#x}");
    }
}
