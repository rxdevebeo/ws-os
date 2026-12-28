//! Свободное место: участки по началу и по размеру. Память — по числу дыр, а
//! не по размеру диска. Поиск идёт под замком хранилища, поэтому перебирать
//! дыры нельзя: на раздробленном диске их сотни тысяч.

use crate::Extent;
use alloc::collections::{BTreeMap, BTreeSet};

pub struct Space {
    /// Начало → длина; соседние участки слиты.
    holes: BTreeMap<u64, u64>,
    /// Те же: длина и начало.
    sizes: BTreeSet<(u64, u64)>,
    free: u64,
}

impl Space {
    pub fn new(from: u64, to: u64) -> Self {
        Self {
            holes: BTreeMap::from([(from, to - from)]),
            sizes: BTreeSet::from([(to - from, from)]),
            free: to - from,
        }
    }

    pub fn free(&self) -> u64 {
        self.free
    }

    /// Самая большая дыра.
    pub fn largest(&self) -> u64 {
        self.sizes.last().map_or(0, |&(size, _)| size)
    }

    fn insert(&mut self, at: u64, size: u64) {
        self.holes.insert(at, size);
        self.sizes.insert((size, at));
    }

    fn remove(&mut self, at: u64) -> Option<u64> {
        let size = self.holes.remove(&at)?;
        self.sizes.remove(&(size, at));
        Some(size)
    }

    /// Наименьшая дыра, куда входит `want`.
    fn fit(&self, want: u64) -> Option<(u64, u64)> {
        self.sizes.range((want, 0)..).next().copied()
    }

    /// Занимает ровно этот участок; ошибка — он (или часть) занят.
    pub fn take(&mut self, start: u64, len: u64) -> Result<(), ()> {
        let end = start.checked_add(len).ok_or(())?;
        let (&at, &size) = self.holes.range(..=start).next_back().ok_or(())?;
        if len == 0 || end > at + size {
            return Err(());
        }
        self.remove(at);
        if start > at {
            self.insert(at, start - at);
        }
        if at + size > end {
            self.insert(end, at + size - end);
        }
        self.free -= len;
        Ok(())
    }

    /// Занимает до `want` блоков с места `start`: продолжение файла.
    pub fn take_at(&mut self, start: u64, want: u64) -> Option<u64> {
        let len = (*self.holes.get(&start)?).min(want);
        self.take(start, len).ok()?;
        Some(len)
    }

    /// Занимает `want` блоков: наименьшая дыра, куда они входят, иначе самая
    /// большая целиком.
    pub fn take_best(&mut self, want: u64) -> Option<(u64, u64)> {
        let (size, at) = self.fit(want).or_else(|| self.sizes.last().copied())?;
        let len = size.min(want);
        self.take(at, len).ok()?;
        Some((at, len))
    }

    /// Занимает ровно `want` блоков подряд.
    pub fn take_exact(&mut self, want: u64) -> Option<u64> {
        let (_, at) = self.fit(want)?;
        self.take(at, want).ok()?;
        Some(at)
    }

    /// Возвращает участок.
    pub fn give(&mut self, start: u64, len: u64) {
        if len == 0 {
            return;
        }
        self.free += len;
        let (mut at, mut size) = (start, len);
        if let Some((&p, &n)) = self.holes.range(..start).next_back()
            && p + n == start
        {
            self.remove(p);
            (at, size) = (p, n + size);
        }
        if let Some(n) = self.remove(start + len) {
            size += n;
        }
        self.insert(at, size);
    }

    pub fn give_all(&mut self, extents: &[Extent]) {
        for e in extents {
            self.give(e.start, u64::from(e.len));
        }
    }
}
