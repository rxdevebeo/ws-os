//! Модельная проверка [`Areas`] для фаззера и тестов.
//!
//! [`run`] разбирает байты в последовательность операций над окном из
//! `WINDOW` страниц, выполняет каждую над `Areas` и над эталонной моделью
//! «страница → права, файл, смещение» и сравнивает результат. Предел
//! областей маленький (из первого байта), отказы кучи задаются байтами
//! входа: так проверяются и пути `NoMemory` (список не должен меняться).
//! Расхождение — паника с описанием.

use crate::{Area, AreaError, Areas, PAGE_SIZE, Pages, Prot, Source, UserAddr, round_up};
use alloc::vec::Vec;

/// Окно, в котором фаззер создаёт области.
const BASE: u64 = 0x1000_0000;
const WINDOW: u64 = 64;

/// Файл для проверки: номер и можно ли писать (MAP_SHARED только на чтение).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TestFile {
    id: u8,
    writable: bool,
}

impl Source for TestFile {
    fn may_write(&self) -> bool {
        self.writable
    }
}

/// Состояние страницы в модели: права, файл и смещение этой страницы в нём.
type Page = Option<(Prot, Option<(TestFile, u64)>)>;

struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }

    fn u64(&mut self) -> Option<u64> {
        let mut v = 0u64;
        for _ in 0..8 {
            v = v << 8 | u64::from(self.byte()?);
        }
        Some(v)
    }

    /// Диапазон страниц в окне (иногда — с краем за окном).
    fn range(&mut self) -> Option<Pages> {
        let a = u64::from(self.byte()?) % (WINDOW + 2);
        let n = u64::from(self.byte()?) % 16 + 1;
        Pages::new(BASE + a * PAGE_SIZE, n * PAGE_SIZE)
    }

    fn prot(&mut self) -> Option<Prot> {
        Some(Prot::from_linux(u64::from(self.byte()?) & 7))
    }
}

fn page_of(addr: u64) -> Option<usize> {
    let i = addr.checked_sub(BASE)? / PAGE_SIZE;
    (i < WINDOW + 20).then_some(i as usize)
}

/// Выполняет операции из `data`; паника при любом расхождении с моделью.
pub fn run(data: &[u8]) {
    let mut input = Input(data);
    let Some(first) = input.byte() else { return };
    let limit = usize::from(first % 40) + 1;
    let mut areas: Areas<TestFile> = Areas::new(limit);
    // Окно и запас за ним: диапазоны могут выходить за окно.
    let mut model: Vec<Page> = alloc::vec![None; WINDOW as usize + 20];
    while let Some(op) = input.byte() {
        // Старшие биты кода: отказать ли куче в этой операции.
        let heap_fails = op & 0xE0 == 0xE0;
        let mut refused = false;
        let mut heap = |_bytes: usize| {
            refused |= heap_fails;
            !heap_fails
        };
        match op % 6 {
            0 => {
                let (Some(p), Some(prot), Some(f)) = (input.range(), input.prot(), input.byte())
                else {
                    return;
                };
                let file = (f & 1 != 0).then(|| {
                    (
                        TestFile {
                            id: f >> 2,
                            writable: f & 2 != 0,
                        },
                        u64::from(f) * PAGE_SIZE,
                    )
                });
                let expect = predict(&areas, |a, h| a.insert(p, prot, file, h));
                let before = snapshot(&areas);
                let r = areas.insert(p, prot, file, &mut heap);
                if !settle(r.map(|_| ()), expect.map(|_| ()), refused, &areas, &before) {
                    continue;
                }
                for (k, page) in pages(p).enumerate() {
                    model[page] =
                        Some((prot, file.map(|(b, off)| (b, off + k as u64 * PAGE_SIZE))));
                }
            }
            1 => {
                let Some(p) = input.range() else { return };
                let expect = predict(&areas, |a, h| a.remove(p, h));
                let before = snapshot(&areas);
                let r = areas.remove(p, &mut heap);
                let touched = pages(p).any(|i| model[i].is_some());
                if let Ok(t) = r {
                    assert_eq!(
                        t, touched,
                        "remove {p:?}: reported change {t}, model {touched}"
                    );
                }
                if !settle(r.map(|_| ()), expect.map(|_| ()), refused, &areas, &before) {
                    continue;
                }
                for page in pages(p) {
                    model[page] = None;
                }
            }
            2 => {
                let (Some(p), Some(prot)) = (input.range(), input.prot()) else {
                    return;
                };
                // До первого пропуска, как в Linux.
                let start = |i: &usize| model[*i].is_some();
                let held: Vec<usize> = pages(p).take_while(start).collect();
                let denied = prot.write
                    && held
                        .iter()
                        .any(|&i| matches!(model[i], Some((_, Some((f, _)))) if !f.writable));
                let expect = predict(&areas, |a, h| a.protect(p, prot, h));
                assert_eq!(
                    expect == Err(AreaError::Access),
                    denied,
                    "protect {p:?} {prot:?}: Access"
                );
                let before = snapshot(&areas);
                let r = areas.protect(p, prot, &mut heap);
                let covered = pages(p).all(|i| model[i].is_some());
                if let Ok(c) = r {
                    assert_eq!(c, covered, "protect {p:?}: covered");
                }
                if !settle(r.map(|_| ()), expect.map(|_| ()), refused, &areas, &before) {
                    continue;
                }
                for page in held {
                    if let Some((pr, _)) = &mut model[page] {
                        *pr = prot;
                    }
                }
            }
            3 => {
                let Some(n) = input.byte() else { return };
                let len = u64::from(n % 20) * PAGE_SIZE + u64::from(n & 1) * 100;
                let got = areas.find_free(len, BASE, BASE + WINDOW * PAGE_SIZE);
                let want = model_find_free(&model, len);
                assert_eq!(got, want, "find_free({len})");
            }
            4 => {
                let Some(p) = input.range() else { return };
                assert_eq!(
                    areas.is_free(p),
                    pages(p).all(|i| model[i].is_none()),
                    "is_free {p:?}"
                );
                assert_eq!(
                    areas.is_covered(p),
                    pages(p).all(|i| model[i].is_some()),
                    "is_covered {p:?}"
                );
            }
            _ => {
                // Произвольные числа в конструкторах диапазонов: инварианты
                // без паники и переполнений.
                let (Some(a), Some(b)) = (input.u64(), input.u64()) else {
                    return;
                };
                check_pages(a, b);
            }
        }
        compare(&areas, &model);
    }
}

/// Результат операции на копии без пределов кучи (только предел областей).
fn predict<R>(
    areas: &Areas<TestFile>,
    op: impl FnOnce(&mut Areas<TestFile>, &mut dyn FnMut(usize) -> bool) -> R,
) -> R {
    let mut copy = Areas::new(areas.limit());
    let mut yes = |_| true;
    for a in areas.iter() {
        copy.insert(
            Pages::between(a.start, a.end).unwrap(),
            a.prot,
            a.file,
            &mut yes,
        )
        .unwrap();
    }
    op(&mut copy, &mut yes)
}

/// Сверяет исход с предсказанием. `false` — операция отказала (модель не
/// меняется); отказ возможен, только если его предсказал предел или куча
/// отказала, и список при этом не изменился.
fn settle(
    got: Result<(), AreaError>,
    want: Result<(), AreaError>,
    refused: bool,
    areas: &Areas<TestFile>,
    before: &[Area<TestFile>],
) -> bool {
    match (got, want) {
        (Ok(()), Ok(())) => true,
        (Err(e), Err(w)) if e == w => {
            assert_unchanged(areas, before);
            false
        }
        (Err(AreaError::NoMemory), Ok(())) if refused => {
            assert_unchanged(areas, before);
            false
        }
        _ => panic!("result {got:?}, expected {want:?} (heap refused: {refused})"),
    }
}

fn snapshot(areas: &Areas<TestFile>) -> Vec<Area<TestFile>> {
    areas.iter().cloned().collect()
}

fn assert_unchanged(areas: &Areas<TestFile>, before: &[Area<TestFile>]) {
    let same = areas.len() == before.len()
        && areas.iter().zip(before).all(|(a, b)| {
            a.start == b.start && a.end == b.end && a.prot == b.prot && a.file == b.file
        });
    assert!(same, "failed operation changed the list");
}

fn pages(p: Pages) -> impl Iterator<Item = usize> {
    (p.start()..p.end())
        .step_by(PAGE_SIZE as usize)
        .map(|a| page_of(a).unwrap())
}

/// Инварианты списка и совпадение с моделью постранично.
fn compare(areas: &Areas<TestFile>, model: &[Page]) {
    areas.assert_sound();
    let list: Vec<_> = areas.iter().collect();
    assert!(
        list.len() <= areas.limit(),
        "{} areas over limit {}",
        list.len(),
        areas.limit()
    );
    for (i, a) in list.iter().enumerate() {
        assert!(
            a.start < a.end && a.start % PAGE_SIZE == 0 && a.end % PAGE_SIZE == 0,
            "bad area {a:?}"
        );
        if i > 0 {
            assert!(
                list[i - 1].end <= a.start,
                "areas overlap or unordered: {:?} {a:?}",
                list[i - 1]
            );
            assert!(
                list[i - 1].end < a.start || !a.like(list[i - 1]),
                "areas are not joined: {:?} {a:?}",
                list[i - 1]
            );
        }
    }
    for (i, want) in model.iter().enumerate() {
        let addr = BASE + i as u64 * PAGE_SIZE;
        let got = areas
            .at(addr)
            .map(|a| (a.prot, a.file.map(|(f, off)| (f, off + (addr - a.start)))));
        assert_eq!(&got, want, "page {i} at {addr:#x}");
    }
}

/// Самый верхний свободный участок в окне, прижатый к верху.
fn model_find_free(model: &[Page], len: u64) -> Option<Pages> {
    let n = round_up(len)? / PAGE_SIZE;
    let n = usize::try_from(n).ok()?;
    if n == 0 {
        return None;
    }
    (n..=WINDOW as usize)
        .rev()
        .find(|&end| model[end - n..end].iter().all(Option::is_none))
        .and_then(|end| {
            Pages::between(
                BASE + (end - n) as u64 * PAGE_SIZE,
                BASE + end as u64 * PAGE_SIZE,
            )
        })
}

fn check_pages(a: u64, b: u64) {
    for p in [
        Pages::new(a, b),
        Pages::covering(a, b),
        Pages::between(a, b),
    ]
    .into_iter()
    .flatten()
    {
        assert!(p.start() < p.end() && p.end() <= crate::USER_END, "{p:?}");
        assert!(
            p.start() % PAGE_SIZE == 0 && p.end() % PAGE_SIZE == 0,
            "{p:?}"
        );
        assert!(p.start() <= a, "{p:?} from {a:#x}");
        if let Some(s) = p.sub(b, a) {
            assert!(
                s.start() >= p.start() && s.end() <= p.end(),
                "{s:?} in {p:?}"
            );
        }
    }
    if let Some(p) = Pages::covering(a, b) {
        assert!(p.end() >= a + b, "{p:?} covers {a:#x}+{b:#x}");
    }
    assert_eq!(UserAddr::new(a).is_some(), a < crate::USER_END);
}
