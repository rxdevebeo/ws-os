//! Какие страницы файла в памяти изменены с прошлой фиксации тома.
//!
//! Карта занимает место только под листами файла (512 страниц), которые есть
//! и сами, а не до дальней страницы: файл из одних дыр длиной в предел стоил
//! бы мегабайты кучи, и тысячи таких файлов забирали бы её мимо всех квот.
//! Усечение — два числа: изменено всё между новым концом и прежним.

use alloc::collections::BTreeMap;

/// Страниц в куске карты.
const CHUNK: u64 = 512;
type Bits = [u64; (CHUNK / 64) as usize];

pub struct Dirty {
    chunks: BTreeMap<u32, Bits>,
    /// Снятое усечением: все страницы `[cut.0, cut.1)`.
    cut: (u64, u64),
}

impl Default for Dirty {
    fn default() -> Self {
        Self::new()
    }
}

fn place(index: u64) -> (u32, usize, u64) {
    let i = index % CHUNK;
    ((index / CHUNK) as u32, (i / 64) as usize, 1 << (i % 64))
}

impl Dirty {
    pub const fn new() -> Self {
        Self {
            chunks: BTreeMap::new(),
            cut: (0, 0),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.chunks.is_empty() && self.cut.0 == self.cut.1
    }

    pub fn get(&self, index: u64) -> bool {
        let (chunk, word, bit) = place(index);
        (self.cut.0..self.cut.1).contains(&index) || self.chunks.get(&chunk).is_some_and(|c| c[word] & bit != 0)
    }

    /// Страница изменена. `Ok(true)` — впервые; `Err` — нет памяти под карту.
    pub fn set(&mut self, index: u64) -> Result<bool, ()> {
        let (chunk, word, bit) = place(index);
        if let Some(c) = self.chunks.get_mut(&chunk) {
            let first = c[word] & bit == 0;
            c[word] |= bit;
            return Ok(first);
        }
        // Узел дерева — сотни байт, а при делении их несколько.
        if !crate::memory::heap_allows(2048) {
            return Err(());
        }
        let mut c = Bits::default();
        c[word] = bit;
        self.chunks.insert(chunk, c);
        Ok(true)
    }

    /// Изменены все страницы `[from, to)`: файл усечён. Между двумя
    /// усечениями — тоже: лишнее фиксация лишь проверит.
    pub fn set_range(&mut self, from: u64, to: u64) {
        if from >= to {
            return;
        }
        self.cut = match self.cut {
            (a, b) if a == b => (from, to),
            (a, b) => (a.min(from), b.max(to)),
        };
    }

    /// Первая изменённая страница не раньше `from`.
    pub fn next(&self, from: u64) -> Option<u64> {
        let first = (from / CHUNK) as u32;
        let found = self.chunks.range(first..).find_map(|(&n, c)| {
            let start = u64::from(n) * CHUNK;
            let skip = from.saturating_sub(start);
            (0..c.len() as u64).find_map(|w| {
                let mask = match skip.saturating_sub(w * 64) {
                    0 => u64::MAX,
                    s if s < 64 => u64::MAX << s,
                    _ => 0,
                };
                let bits = c[w as usize] & mask;
                (bits != 0).then(|| start + w * 64 + u64::from(bits.trailing_zeros()))
            })
        });
        let cut = Some(self.cut.0.max(from)).filter(|&i| i < self.cut.1);
        match (found, cut) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Сколько изменённых среди первых `pages` страниц.
    pub fn count(&self, pages: u64) -> u64 {
        // Биты слова с первой страницей `base`, которые раньше страницы `end`.
        let below = |base: u64, end: u64| match end.saturating_sub(base) {
            n if n >= 64 => u64::MAX,
            n => (1 << n) - 1,
        };
        let mut n = self.cut.1.min(pages).saturating_sub(self.cut.0);
        for (&chunk, words) in &self.chunks {
            for (i, w) in (0u64..).zip(words) {
                let base = u64::from(chunk) * CHUNK + i * 64;
                // Снятое усечением уже сосчитано.
                let cut = below(base, self.cut.1) & !below(base, self.cut.0);
                n += u64::from((w & below(base, pages) & !cut).count_ones());
            }
        }
        n
    }

    /// Добавляет изменённое в `other`. Ответ — сколько страниц записаны и там,
    /// и тут; `Err` — то же, но памяти под всю карту не хватило.
    pub fn merge(&mut self, other: Self) -> Result<u64, u64> {
        self.set_range(other.cut.0, other.cut.1);
        if self.chunks.is_empty() {
            self.chunks = other.chunks;
            return Ok(0);
        }
        let mut both = 0;
        let mut whole = true;
        for (n, bits) in other.chunks {
            if let Some(c) = self.chunks.get_mut(&n) {
                for (a, b) in c.iter_mut().zip(bits) {
                    both += u64::from((*a & b).count_ones());
                    *a |= b;
                }
            } else if crate::memory::heap_allows(2048) {
                self.chunks.insert(n, bits);
            } else {
                whole = false;
            }
        }
        if whole { Ok(both) } else { Err(both) }
    }

    /// Кусков карты: сколько памяти она занимает.
    #[cfg(test)]
    fn chunks(&self) -> usize {
        self.chunks.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn all(d: &Dirty, pages: u64) -> Vec<u64> {
        let mut out = Vec::new();
        let mut from = 0;
        while let Some(i) = d.next(from).filter(|&i| i < pages) {
            out.push(i);
            from = i + 1;
        }
        out
    }

    #[test]
    fn follows_a_plain_set() {
        let _guard = crate::testing::setup();
        crate::memory::reset();
        let (mut d, mut want) = (Dirty::new(), BTreeSet::new());
        assert!(d.is_empty());
        let mut x = 7u64;
        for step in 0..4000u64 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let i = (x >> 33) % 5000;
            assert_eq!(d.set(i), Ok(want.insert(i)));
            if step % 500 == 0 {
                assert_eq!(all(&d, 5000), want.iter().copied().collect::<Vec<_>>());
                assert_eq!(d.count(5000), want.len() as u64);
            }
        }
        assert!(!d.is_empty());
        for i in 0..5000 {
            assert_eq!(d.get(i), want.contains(&i), "{i}");
            assert_eq!(d.next(i), want.range(i..).next().copied(), "{i}");
        }
        assert_eq!(d.next(5000), None);
    }

    #[test]
    fn a_cut_marks_everything_it_took() {
        let _guard = crate::testing::setup();
        crate::memory::reset();
        let mut d = Dirty::new();
        d.set(3).unwrap();
        d.set_range(1000, 1500);
        d.set_range(1400, 3000);
        d.set_range(7, 7);
        assert!(d.get(3) && !d.get(999) && d.get(1000) && d.get(2999) && !d.get(3000));
        assert_eq!(d.next(3000), None);
        assert_eq!(d.next(0), Some(3));
        assert_eq!(d.next(4), Some(1000));
        assert_eq!(d.next(1500), Some(1500));
        assert_eq!(d.count(1010), 11);
        assert_eq!(d.count(500), 1);
    }

    /// Записанное за новым концом в файл не входит, а записанное и снятое
    /// усечением — одна страница, а не две.
    #[test]
    fn counts_only_pages_inside() {
        let _guard = crate::testing::setup();
        crate::memory::reset();
        let mut d = Dirty::new();
        for i in 8192..16384 {
            d.set(i).unwrap();
        }
        d.set_range(8192, 16384);
        assert_eq!((d.count(8192), d.next(0)), (0, Some(8192)));
        assert_eq!(d.count(8193), 1);
        assert_eq!(d.count(8260), 68);
        assert_eq!(d.count(u64::MAX), 8192);
        d.set(8190).unwrap();
        d.set(16384).unwrap();
        for pages in [0, 1, 63, 64, 8190, 8191, 8192, 8200, 16383, 16384, 16385, 20000] {
            assert_eq!(d.count(pages), all(&d, pages).len() as u64, "{pages}");
        }
    }

    /// Память — по кускам, где есть изменения, а не по длине файла.
    #[test]
    fn a_far_page_costs_one_chunk() {
        let _guard = crate::testing::setup();
        crate::memory::reset();
        let mut d = Dirty::new();
        d.set(u64::from(u32::MAX) * 100).unwrap();
        d.set_range(0, u64::from(u32::MAX) * 100);
        assert_eq!(d.chunks(), 1);
    }

    #[test]
    fn merge_keeps_both() {
        let _guard = crate::testing::setup();
        crate::memory::reset();
        let (mut a, mut b) = (Dirty::new(), Dirty::new());
        a.set(1).unwrap();
        a.set(600).unwrap();
        b.set(2).unwrap();
        b.set(5000).unwrap();
        b.set_range(9000, 9002);
        assert_eq!(a.merge(b), Ok(0));
        assert_eq!(all(&a, u64::MAX), [1, 2, 600, 5000, 9000, 9001]);
        // Общие страницы считаются один раз.
        let mut again = Dirty::new();
        for i in [2, 3, 600, 7000] {
            again.set(i).unwrap();
        }
        assert_eq!(a.merge(again), Ok(2));
        assert_eq!(a.merge(Dirty::new()), Ok(0));
    }

    #[test]
    fn no_memory_is_an_error() {
        let _guard = crate::testing::setup();
        crate::memory::reset();
        let (mut d, mut other) = (Dirty::new(), Dirty::new());
        d.set(1).unwrap();
        other.set(5000).unwrap();
        other.set(1).unwrap();
        crate::memory::set_heap(1024, 0, false);
        assert_eq!(d.set(2), Ok(true));
        assert_eq!(d.set(1000), Err(()));
        assert_eq!(d.merge(other), Err(1));
        crate::memory::reset();
    }
}
