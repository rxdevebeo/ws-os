//! Очередь изменений имён `/db` до фиксации. Размер её выбирает программа
//! (переименование стоит ей одного вызова), поэтому у очереди есть предел, а
//! место спрашивается до изменения: нехватка кучи под именами — паника ядра.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use core::mem::size_of;

/// Изменения имён по порядку: повторяются в хранилище перед фиксацией.
#[derive(Debug, PartialEq)]
pub enum Change {
    Create(u64, String),
    Mkdir(String),
    Rename(String, String),
    /// Перенос поверх файла — с номером, под которым прежний ждёт очистки, —
    /// или пустого каталога. Одна запись: между двумя могла бы пройти
    /// фиксация, и после сбоя не было бы ни прежнего файла, ни нового.
    Replace(String, String, Option<u64>),
    Rmdir(String),
}

impl Change {
    /// Кучи на запись.
    fn cost(&self) -> usize {
        let names = match self {
            Self::Create(_, a) | Self::Mkdir(a) | Self::Rmdir(a) => a.capacity(),
            Self::Rename(a, b) | Self::Replace(a, b, _) => a.capacity() + b.capacity(),
        };
        size_of::<Self>() + names
    }

    /// Область программы, чьё это изменение.
    fn area(&self) -> &str {
        let (Self::Create(_, path)
        | Self::Mkdir(path)
        | Self::Rmdir(path)
        | Self::Rename(path, _)
        | Self::Replace(path, _, _)) = self;
        path.split_once('/').map_or(path, |(area, _)| area)
    }

    /// Сколько действий с именами это в хранилище.
    fn acts(&self) -> usize {
        1 + usize::from(matches!(self, Self::Replace(..)))
    }
}

/// Больше неписанных имён очередь не держит: до фиксации — отказ.
const MOST: usize = 32 << 20;

#[derive(Default)]
pub struct Changes {
    list: VecDeque<Change>,
    bytes: usize,
    /// Из них — у каждой области.
    of: BTreeMap<String, usize>,
}

impl Changes {
    pub const fn new() -> Self {
        Self {
            list: VecDeque::new(),
            bytes: 0,
            of: BTreeMap::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    pub fn len(&self) -> usize {
        self.list.len()
    }

    fn most() -> usize {
        MOST.min((crate::memory::heap_limit() / 16) as usize)
    }

    /// Доля одной из `areas` областей: чужие переименования её не займут.
    fn share(areas: usize) -> usize {
        Self::most() / areas.max(1)
    }

    /// Фиксацию пора начинать, не дожидаясь срока.
    pub fn is_long(&self, areas: usize) -> bool {
        let share = Self::share(areas);
        self.of.values().any(|&bytes| bytes > share / 2)
    }

    /// Поместится ли у области `area`, одной из `areas`, ещё одна запись с
    /// именами на `names` байт, если сверх неё изменению нужно `more` байт
    /// кучи.
    pub fn has_room(&mut self, area: &str, areas: usize, names: usize, more: usize) -> bool {
        // Две записи: переименование поверх файла ещё и удаляет его.
        let own = 2 * size_of::<Change>() + names;
        self.of.get(area).copied().unwrap_or(0) + own <= Self::share(areas)
            && crate::memory::heap_allows_many((own + more) as u64)
            && self.grow(crate::memory::heap_allows)
    }

    /// Хватит ли очереди на записи удаления: имя для них берётся у самого
    /// удаляемого, а новой кучи почти не нужно, и отказать в удалении из-за
    /// её нехватки значило бы не дать её освободить.
    pub fn takes_removal(&mut self) -> bool {
        self.grow(|_| true)
    }

    /// Место под две записи без паники.
    fn grow(&mut self, allows: impl Fn(u64) -> bool) -> bool {
        let (len, room) = (self.list.len(), self.list.capacity());
        room - len >= 2
            || allows(((len + 2).max(2 * room) * size_of::<Change>()) as u64)
                && self.list.try_reserve(2).is_ok()
    }

    pub fn push(&mut self, c: Change) {
        let cost = c.cost();
        self.bytes += cost;
        match self.of.get_mut(c.area()) {
            Some(bytes) => *bytes += cost,
            None => {
                self.of.insert(c.area().into(), cost);
            }
        }
        self.list.push_back(c);
    }

    /// Действий с именами в первых `n` записях.
    pub fn acts(&self, n: usize) -> usize {
        self.list.iter().take(n).map(Change::acts).sum()
    }

    pub fn first(&self) -> Option<&Change> {
        self.list.front()
    }

    pub fn drop_first(&mut self) {
        if let Some(c) = self.list.pop_front() {
            let cost = c.cost();
            self.bytes -= cost;
            if let Some(bytes) = self.of.get_mut(c.area()) {
                *bytes -= cost;
                if *bytes == 0 {
                    self.of.remove(c.area());
                }
            }
        }
    }

    /// Возвращает взятое фиксацией `earlier` в начало очереди.
    pub fn put_back(&mut self, mut earlier: Self) {
        earlier.bytes += self.bytes;
        for (area, bytes) in core::mem::take(&mut self.of) {
            *earlier.of.entry(area).or_default() += bytes;
        }
        earlier.list.append(&mut self.list);
        *self = earlier;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rename(n: usize) -> Change {
        Change::Rename(["a/", &"a".repeat(n)].concat(), ["a/", &"b".repeat(n)].concat())
    }

    #[test]
    fn the_queue_is_bounded_by_bytes() {
        let _guard = crate::testing::setup();
        crate::memory::reset();
        let mut q = Changes::new();
        let mut n = 0;
        while q.has_room("a", 1, 8192, 0) {
            q.push(rename(4096));
            n += 1;
            assert!(n < 100_000, "no limit");
        }
        // 1/16 кучи заглушки (32 МиБ).
        assert!((200..=256).contains(&n), "{n}");
        assert!(q.is_long(1));
        while !q.is_empty() {
            q.drop_first();
        }
        assert_eq!(q.bytes, 0);
        assert!(!q.is_long(1) && q.has_room("a", 1, 8192, 0));
    }

    /// Перенос поверх файла — одна запись, а места просит на две.
    #[test]
    fn a_replacement_is_counted_whole() {
        let _guard = crate::testing::setup();
        crate::memory::reset();
        let mut q = Changes::new();
        q.push(Change::Replace("a/new".into(), "a/old".into(), Some(7)));
        q.push(rename(1));
        assert_eq!((q.len(), q.acts(1), q.acts(usize::MAX)), (2, 2, 3));
        q.drop_first();
        q.drop_first();
        assert_eq!((q.bytes, q.of.len()), (0, 0));
    }

    /// Удаление проходит и без свободной кучи.
    #[test]
    fn removal_needs_no_spare_heap() {
        let _guard = crate::testing::setup();
        crate::memory::set_heap(1 << 30, 0, false);
        let mut q = Changes::new();
        assert!(!q.has_room("a", 1, 1, 0));
        assert!(q.takes_removal());
        crate::memory::reset();
    }

    /// Каталог с длинными именами спрашивает кучу на все свои имена сразу.
    #[test]
    fn a_large_directory_asks_for_all_its_names() {
        let _guard = crate::testing::setup();
        crate::memory::reset();
        let mut q = Changes::new();
        assert!(q.has_room("a", 1, 100, 1 << 20));
        assert!(!q.has_room("a", 1, 100, 64 << 20));
        crate::memory::set_heap(1 << 30, 0, false);
        assert!(!q.has_room("a", 1, 1, 0));
        crate::memory::reset();
    }

    #[test]
    fn a_failed_commit_returns_its_part_in_order() {
        let _guard = crate::testing::setup();
        crate::memory::reset();
        let mut q = Changes::new();
        q.push(rename(1));
        q.push(rename(2));
        let mut taken = core::mem::take(&mut q);
        taken.drop_first();
        q.push(rename(3));
        q.put_back(taken);
        assert_eq!(q.len(), 2);
        assert_eq!(q.first(), Some(&rename(2)));
        q.drop_first();
        assert_eq!(q.first(), Some(&rename(3)));
        q.drop_first();
        assert_eq!(q.bytes, 0);
    }

    /// Одна область наполняет только свою долю.
    #[test]
    fn areas_do_not_take_each_others_room() {
        let _guard = crate::testing::setup();
        crate::memory::reset();
        let mut q = Changes::new();
        while q.has_room("a", 2, 100, 0) {
            q.push(Change::Rename("a/x".repeat(10), "a/y".repeat(10)));
        }
        assert!(q.is_long(2));
        assert!(q.has_room("b", 2, 8192, 0));
        q.push(Change::Mkdir("b/dir".into()));
        let mut taken = core::mem::take(&mut q);
        assert!(!q.is_long(2) && q.has_room("a", 2, 100, 0));
        taken.drop_first();
        q.push(Change::Mkdir("b/two".into()));
        q.put_back(taken);
        while !q.is_empty() {
            q.drop_first();
        }
        assert_eq!((q.bytes, q.of.len()), (0, 0));
    }
}
