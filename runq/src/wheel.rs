//! Колесо сроков: постановка и отмена за постоянное время.
//!
//! Почти каждый срок входной точки отменяется, не наступив: запрос ставит их
//! по нескольку и снимает через доли миллисекунды. В дереве каждая такая пара —
//! поиск и сдвиг записей; на коротких ответах это занимало седьмую часть CPU 0
//! вместе с остальной работой таймеров. Здесь запись встаёт в список своей
//! миллисекунды и уходит из него, не трогая остальных.
//!
//! Оборот — [`SLOTS`] делений по 1 024 мкс, около 4 с. Срок дальше оборота
//! лежит в своём делении и просматривается раз в оборот.

use alloc::vec::Vec;

const SLOTS: usize = 4096;
/// Деление — 2^10 мкс.
const SHIFT: u32 = 10;
const NONE: u32 = u32::MAX;

/// Запись колеса. Снятая или сработавшая больше ни на что не укажет: место
/// займёт другая, но с другим номером.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Id {
    at: u32,
    serial: u64,
}

struct Entry<T> {
    deadline: u64,
    serial: u64,
    slot: u32,
    prev: u32,
    /// Следующая в делении, а у свободного места — следующее свободное.
    next: u32,
    value: Option<T>,
}

pub struct Wheel<T> {
    heads: [u32; SLOTS],
    entries: Vec<Entry<T>>,
    free: u32,
    len: usize,
    serial: u64,
    /// Деление (от начала времени), до которого сроки уже просмотрены; оно
    /// само могло ещё не кончиться.
    seen: u64,
}

impl<T> Default for Wheel<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Wheel<T> {
    pub const fn new() -> Self {
        Self {
            heads: [NONE; SLOTS],
            entries: Vec::new(),
            free: NONE,
            len: 0,
            serial: 0,
            seen: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Ставит срок `deadline`, мкс. Прошедший сработает при ближайшем
    /// [`Wheel::expire`].
    pub fn insert(&mut self, deadline: u64, value: T) -> Id {
        let tick = (deadline >> SHIFT).max(self.seen);
        let slot = (tick % SLOTS as u64) as u32;
        let next = self.heads[slot as usize];
        self.serial += 1;
        let entry = Entry {
            deadline,
            serial: self.serial,
            slot,
            prev: NONE,
            next,
            value: Some(value),
        };
        let at = match self.entries.get_mut(self.free as usize) {
            Some(place) => {
                let at = self.free;
                self.free = place.next;
                *place = entry;
                at
            }
            None => {
                self.entries.push(entry);
                (self.entries.len() - 1) as u32
            }
        };
        if let Some(next) = self.entries.get_mut(next as usize) {
            next.prev = at;
        }
        self.heads[slot as usize] = at;
        self.len += 1;
        Id {
            at,
            serial: self.serial,
        }
    }

    /// Значение ещё не сработавшей записи.
    pub fn get_mut(&mut self, id: Id) -> Option<&mut T> {
        let e = self.entries.get_mut(id.at as usize)?;
        if e.serial != id.serial {
            return None;
        }
        e.value.as_mut()
    }

    /// Снимает запись; `None` — она уже сработала или снята.
    pub fn remove(&mut self, id: Id) -> Option<T> {
        self.get_mut(id)?;
        self.unlink(id.at)
    }

    fn unlink(&mut self, at: u32) -> Option<T> {
        let free = self.free;
        let e = self.entries.get_mut(at as usize)?;
        let value = e.value.take()?;
        let (prev, next, slot) = (e.prev, e.next, e.slot);
        e.next = free;
        self.free = at;
        match self.entries.get_mut(prev as usize) {
            Some(p) => p.next = next,
            None => self.heads[slot as usize] = next,
        }
        if let Some(n) = self.entries.get_mut(next as usize) {
            n.prev = prev;
        }
        self.len -= 1;
        Some(value)
    }

    /// Не позже какого момента сработает ближайшая запись; сама она может
    /// стоять и позже (её срок — в другом обороте). `None` — записей нет.
    pub fn next(&self) -> Option<u64> {
        if self.len == 0 {
            return None;
        }
        let busy = |tick: &u64| self.heads[(tick % SLOTS as u64) as usize] != NONE;
        let last = self.seen + SLOTS as u64;
        let tick = (self.seen..last).find(busy).unwrap_or(last);
        // Конец деления: к нему сработают все записи этого оборота в нём.
        Some((tick + 1) << SHIFT)
    }

    /// Как [`Self::next`], но не дальше `until`: просматривает только деления
    /// до него, поэтому годится перед каждым сном процессора.
    pub fn next_before(&self, until: u64) -> u64 {
        if self.len == 0 {
            return until;
        }
        let last = (until >> SHIFT).min(self.seen + SLOTS as u64);
        let busy = |tick: &u64| self.heads[(tick % SLOTS as u64) as usize] != NONE;
        let tick = (self.seen..=last).find(busy);
        tick.map_or(until, |t| ((t + 1) << SHIFT).min(until))
    }

    /// Снимает записи со сроком не позже `now` и отдаёт их `out`.
    pub fn expire(&mut self, now: u64, mut out: impl FnMut(T)) {
        // Часы другого ядра могли отстать: назад колесо не идёт.
        let last = (now >> SHIFT).max(self.seen);
        let count = (last - self.seen + 1).min(SLOTS as u64);
        if self.len > 0 {
            for tick in last + 1 - count..=last {
                let mut at = self.heads[(tick % SLOTS as u64) as usize];
                while let Some(e) = self.entries.get(at as usize) {
                    let next = e.next;
                    if e.deadline <= now
                        && let Some(value) = self.unlink(at)
                    {
                        out(value);
                    }
                    at = next;
                }
            }
        }
        self.seen = last;
    }
}
