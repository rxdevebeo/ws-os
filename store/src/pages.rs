//! Страницы поверх дерева и номера изменённых страниц — плотными группами.
//!
//! Дерево с узлом на десяток страниц отдавало бы после большой фиксации
//! десятки тысяч мелких кусков кучи разом: у кучи ядра (список дыр) это
//! сотни миллисекунд подряд. Группа — одно выделение на [`SPAN`] страниц.

use crate::Ptr;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

const SPAN: u32 = 128;

/// Группы по номеру. Одна — у файла до [`SPAN`] страниц, а таких в фиксации
/// бывают десятки тысяч: узел дерева на 11 групп ей не нужен.
#[derive(Clone, Default)]
enum Few<V> {
    #[default]
    None,
    One(u32, V),
    Many(BTreeMap<u32, V>),
}

impl<V: Default> Few<V> {
    fn get(&self, k: u32) -> Option<&V> {
        match self {
            Few::None => None,
            Few::One(i, v) => (*i == k).then_some(v),
            Few::Many(m) => m.get(&k),
        }
    }

    fn get_mut(&mut self, k: u32) -> Option<&mut V> {
        match self {
            Few::None => None,
            Few::One(i, v) => (*i == k).then_some(v),
            Few::Many(m) => m.get_mut(&k),
        }
    }

    /// Группа `k`; нет — пустая новая.
    fn entry(&mut self, k: u32) -> &mut V {
        *self = match core::mem::take(self) {
            Few::None => Few::One(k, V::default()),
            Few::One(i, v) if i != k => Few::Many(BTreeMap::from([(i, v)])),
            same => same,
        };
        match self {
            Few::One(_, v) => v,
            Few::Many(m) => m.entry(k).or_default(),
            Few::None => unreachable!(),
        }
    }

    /// Группы с номера `from`, по возрастанию.
    fn from(&self, from: u32) -> impl DoubleEndedIterator<Item = (u32, &V)> {
        let one = match self {
            Few::One(i, v) if *i >= from => Some((*i, v)),
            _ => None,
        };
        let many = match self {
            Few::Many(m) => Some(m.range(from..).map(|(&i, v)| (i, v))),
            _ => None,
        };
        one.into_iter().chain(many.into_iter().flatten())
    }

    /// Убирает группы с номера `from`.
    fn cut(&mut self, from: u32) {
        match self {
            Few::One(i, _) if *i >= from => *self = Few::None,
            Few::Many(m) => _ = m.split_off(&from),
            _ => {}
        }
    }
}

/// Страницы и указатели на их блоки, по возрастанию номера.
#[derive(Clone, Default)]
pub(crate) struct Pages {
    /// Пустых групп нет; внутри — по возрастанию.
    groups: Few<Vec<(u32, Ptr)>>,
    len: usize,
}

impl Pages {
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn get(&self, page: &u32) -> Option<&Ptr> {
        let g = self.groups.get(page / SPAN)?;
        let i = g.binary_search_by_key(page, |e| e.0).ok()?;
        Some(&g[i].1)
    }

    pub fn insert(&mut self, page: u32, p: Ptr) -> Option<Ptr> {
        let g = self.groups.entry(page / SPAN);
        if g.capacity() == 0 {
            // Файл в одну страницу — самый частый; дальше растёт вдвое.
            g.reserve_exact(1);
        }
        match g.binary_search_by_key(&page, |e| e.0) {
            Ok(i) => Some(core::mem::replace(&mut g[i].1, p)),
            Err(i) => {
                g.insert(i, (page, p));
                self.len += 1;
                None
            }
        }
    }

    pub fn extend(&mut self, new: impl IntoIterator<Item = (u32, Ptr)>) {
        for (page, p) in new {
            self.insert(page, p);
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = (u32, Ptr)> {
        self.groups.from(0).flat_map(|(_, g)| g).copied()
    }

    /// Страницы начиная с `from`.
    pub fn since(&self, from: u32) -> impl Iterator<Item = (u32, Ptr)> {
        let groups = self.groups.from(from / SPAN);
        let all = groups.flat_map(|(_, g)| g).copied();
        all.skip_while(move |e| e.0 < from)
    }

    pub fn keys(&self) -> impl Iterator<Item = u32> {
        self.iter().map(|e| e.0)
    }

    pub fn values(&self) -> impl Iterator<Item = Ptr> {
        self.iter().map(|e| e.1)
    }

    pub fn last(&self) -> Option<u32> {
        Some(self.groups.from(0).next_back()?.1.last()?.0)
    }

    /// Убирает страницы начиная с `from`.
    pub fn cut(&mut self, from: u32) {
        self.groups.cut(from.div_ceil(SPAN));
        if let Some(g) = self.groups.get_mut(from / SPAN) {
            g.truncate(g.partition_point(|e| e.0 < from));
            if g.is_empty() {
                self.groups.cut(from / SPAN);
            }
        }
        self.len = self.groups.from(0).map(|(_, g)| g.len()).sum();
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

/// Множество номеров страниц.
#[derive(Default)]
pub(crate) struct Marks(Few<u128>);

impl Marks {
    pub fn len(&self) -> usize {
        self.0.from(0).map(|(_, w)| w.count_ones() as usize).sum()
    }

    pub fn insert(&mut self, page: u32) {
        *self.0.entry(page / SPAN) |= 1 << (page % SPAN);
    }

    pub fn iter(&self) -> impl Iterator<Item = u32> {
        self.0.from(0).flat_map(|(g, &w)| {
            let mut left = w;
            core::iter::from_fn(move || {
                let bit = (left != 0).then(|| left.trailing_zeros())?;
                left &= left - 1;
                Some(g * SPAN + bit)
            })
        })
    }

    /// Убирает номера начиная с `from`.
    pub fn cut(&mut self, from: u32) {
        self.0.cut(from.div_ceil(SPAN));
        if let Some(w) = self.0.get_mut(from / SPAN) {
            *w &= (1 << (from % SPAN)) - 1;
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::collections::BTreeSet;
    use std::vec;

    fn ptr(block: u64) -> Ptr {
        Ptr { block, ..Ptr::HOLE }
    }

    /// Против обычного дерева; усечения — на границах групп и внутри.
    #[test]
    fn like_a_map() {
        let (mut a, mut b) = (Pages::default(), BTreeMap::new());
        let (mut m, mut s) = (Marks::default(), BTreeSet::new());
        let mut x = 1u32;
        for step in 0..20_000u32 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let page = match x >> 30 {
                0 => u32::MAX - (x >> 8) % 300,
                _ => (x >> 8) % 2000,
            };
            if step % 97 == 0 {
                let from = [page, page / SPAN * SPAN][(step / 97 % 2) as usize];
                a.cut(from);
                b.split_off(&from);
                m.cut(from);
                s.split_off(&from);
            } else {
                let p = ptr(step.into());
                assert_eq!(a.insert(page, p), b.insert(page, p));
                m.insert(page);
                s.insert(page);
            }
            assert_eq!((a.len(), m.len()), (b.len(), s.len()));
            assert_eq!(a.get(&page), b.get(&page));
            assert_eq!(a.last(), b.keys().next_back().copied());
            if step % 50 == 0 {
                let flat = |(&p, &q): (&u32, &Ptr)| (p, q);
                assert!(a.iter().eq(b.iter().map(flat)));
                assert!(a.since(page).eq(b.range(page..).map(flat)));
                assert!(m.iter().eq(s.iter().copied()));
            }
        }
        a.clear();
        assert_eq!((a.len(), a.iter().collect::<Vec<_>>()), (0, vec![]));
    }
}
