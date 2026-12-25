//! Таблицы страниц x86-64 процесса: нижняя половина, страницы по 4 КиБ и
//! блоки по 2 МиБ.
//!
//! Блок ([`Tables::collapse`]) — 512 страниц подряд в непрерывной памяти под
//! одной записью 2-го уровня. Его таблица 1-го уровня остаётся и описывает те
//! же страницы: обходы читают её, а правка любой страницы сначала возвращает
//! на место ссылку на неё. Поэтому разобрать блок можно всегда — памяти на
//! это не нужно, и отказать `munmap` или `mprotect` нечему.
//!
//! Здесь вся логика — какая таблица и какая запись отвечают за адрес, когда
//! таблица нужна и когда пуста. Память, в которой таблицы лежат, даёт
//! [`Memory`]: ядро читает и пишет кадры через отображение физической памяти,
//! тесты и доказательства — обычный список. Поэтому `unsafe` здесь нет, а
//! проверить можно всё, кроме двух обращений к памяти в ядре.
//!
//! Что держится всегда (`check_tables`, `proofs`):
//! - [`Tables::map`] делает видимой ровно одну страницу, остальные — прежние;
//! - обход видит каждую отображённую страницу диапазона один раз и по
//!   возрастанию, чужих не видит;
//! - [`Tables::prune`] возвращает только пустые таблицы и только один раз;
//!   ни одна страница при этом не пропадает.

use crate::{PAGE_SIZE, Pages, USER_END};

pub const ENTRIES: usize = 512;
/// Биты записи, которые понимает крейт; остальные хранит как есть.
pub const PRESENT: u64 = 1;
pub const WRITABLE: u64 = 1 << 1;
pub const USER: u64 = 1 << 2;
/// Адрес кадра в записи.
pub const FRAME: u64 = 0x000f_ffff_ffff_f000;
/// Запись, ведущая на таблицу: права решает запись страницы.
const TABLE: u64 = PRESENT | WRITABLE | USER;
/// Запись 2-го уровня — сам блок, а не таблица.
pub const HUGE: u64 = 1 << 7;
/// Размер блока.
pub const BLOCK: u64 = PAGE_SIZE * ENTRIES as u64;
/// Пустых мест, которые обход порцией пропускает на каждую таблицу страниц:
/// шаг через пустое место дешевле таблицы, но не даром, а каталоги без страниц
/// программа заводит тысячами.
pub const GAPS: usize = 256;

/// Кадры таблиц. `table` — адрес кадра, который крейт получил корнем, от
/// выделения в [`Tables::map`] или из записи, прочитанной здесь же;
/// `index < ENTRIES`.
pub trait Memory {
    fn read(&self, table: u64, index: usize) -> u64;
    fn write(&mut self, table: u64, index: usize, entry: u64);
    /// Запись страницы `va` только что изменилась: процессор должен забыть
    /// прежнюю. Вызывается после `write`: до неё он мог бы прочитать старую
    /// снова. Новой странице не нужно: об отсутствии процессор не помнит.
    fn changed(&mut self, va: u64);
    /// Таблица 1-го уровня, отложенная для блока с кадра `block`.
    fn parked(&self, block: u64) -> u64;
    /// Откладывает её; 0 — блока больше нет.
    fn park(&mut self, block: u64, table: u64);
}

/// Таблица под записью уровня 2 и выше.
fn table_of(m: &impl Memory, entry: u64) -> u64 {
    if entry & HUGE != 0 {
        m.parked(entry & FRAME)
    } else {
        entry & FRAME
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapError {
    /// Нет кадра для таблицы. Уже взятые таблицы остались в дереве (пустые:
    /// их вернёт [`Tables::prune`] или разборка).
    NoMemory,
    /// По адресу уже есть запись, или адрес не в памяти программы.
    Occupied,
}

/// Сдвиг адреса до номера записи: уровень 1 — страницы, 4 — корень.
const fn shift(level: u32) -> u32 {
    12 + 9 * (level - 1)
}

/// Номер записи уровня `level` для адреса.
pub const fn index(va: u64, level: u32) -> usize {
    (va >> shift(level)) as usize & (ENTRIES - 1)
}

/// Первый адрес после участка, за который отвечает запись уровня `level`.
pub const fn after(va: u64, level: u32) -> u64 {
    (va | ((1 << shift(level)) - 1)) + 1
}

/// Дерево таблиц одного процесса.
#[derive(Debug, Clone, Copy)]
pub struct Tables {
    root: u64,
}

impl Tables {
    /// `root` — кадр таблицы 4-го уровня; её нижняя половина — этого процесса.
    pub const fn new(root: u64) -> Self {
        Self { root }
    }

    /// Таблица уровня `level`, в которой запись для `va`. `Err(l)` — нет
    /// записи уровня `l`, дальше дерева нет.
    fn descend(&self, m: &impl Memory, va: u64, level: u32) -> Result<u64, u32> {
        let mut table = self.root;
        let mut at = 4;
        while at > level {
            let entry = m.read(table, index(va, at));
            if entry == 0 {
                return Err(at);
            }
            table = table_of(m, entry);
            at -= 1;
        }
        Ok(table)
    }

    /// Запись страницы `va`; `None` — не отображена.
    pub fn entry(&self, m: &impl Memory, va: u64) -> Option<u64> {
        if va >= USER_END {
            return None;
        }
        let table = self.descend(m, va, 1).ok()?;
        let entry = m.read(table, index(va, 1));
        (entry != 0).then_some(entry)
    }

    /// Отображает страницу `va`: `entry` — кадр и флаги, не ноль. Недостающие
    /// таблицы — обнулённые кадры от `take`.
    pub fn map(
        &self,
        m: &mut impl Memory,
        va: u64,
        entry: u64,
        mut take: impl FnMut() -> Option<u64>,
    ) -> Result<(), MapError> {
        if va >= USER_END || entry == 0 {
            return Err(MapError::Occupied);
        }
        let mut table = self.root;
        let mut level = 4;
        while level > 1 {
            let i = index(va, level);
            let next = m.read(table, i);
            table = if next == 0 {
                let new = take().ok_or(MapError::NoMemory)?;
                m.write(table, i, new | TABLE);
                new
            } else {
                table_of(m, next)
            };
            level -= 1;
        }
        if m.read(table, index(va, 1)) != 0 {
            return Err(MapError::Occupied);
        }
        m.write(table, index(va, 1), entry);
        Ok(())
    }

    /// Вызывает `f(адрес, запись)` для каждой отображённой страницы
    /// `[start, end)` по возрастанию; ответ `f` становится записью (0 —
    /// снять). Отсутствующие таблицы перескакиваются: обход гигабайтов, где
    /// тронуты единицы страниц, стоит единицы шагов.
    pub fn walk(
        &self,
        m: &mut impl Memory,
        start: u64,
        end: u64,
        mut f: impl FnMut(u64, u64) -> u64,
    ) {
        self.scan(m, start, end, |m, table, va| {
            let i = index(va, 1);
            let entry = m.read(table, i);
            if entry != 0 {
                let new = f(va, entry);
                if new != entry {
                    self.split(m, va);
                    m.write(table, i, new);
                    m.changed(va);
                }
            }
        });
    }

    /// Адрес, до которого в `[start, end)` не больше `most` таблиц страниц:
    /// обход до него стоит не дороже `most * ENTRIES` записей и `most * GAPS`
    /// шагов через пустое место. Ответ больше `start`, если тот меньше `end`.
    pub fn reach(&self, m: &impl Memory, start: u64, end: u64, most: usize) -> u64 {
        let mut va = start;
        let mut left = most.max(1);
        let mut gaps = left * GAPS;
        while va < end.min(USER_END) {
            match self.descend(m, va, 1) {
                Ok(_) if left == 0 => return va,
                Ok(_) => {
                    left -= 1;
                    va = after(va, 2);
                }
                Err(_) if gaps == 0 => return va,
                Err(level) => {
                    gaps -= 1;
                    va = after(va, level);
                }
            }
        }
        end
    }

    /// Блок вокруг `va` — снова отдельные страницы. Вызывающий меняет запись
    /// `va` и сбрасывает её ([`Memory::changed`]): это снимает из TLB и блок.
    fn split(&self, m: &mut impl Memory, va: u64) {
        let Ok(holder) = self.descend(m, va, 2) else {
            return;
        };
        let entry = m.read(holder, index(va, 2));
        if entry & HUGE != 0 {
            let table = m.parked(entry & FRAME);
            m.write(holder, index(va, 2), table | TABLE);
            m.park(entry & FRAME, 0);
        }
    }

    /// Собирает 2 МиБ с адреса `va` в блок с кадра `block`: `old(номер,
    /// запись)` переносит содержимое каждой прежней страницы (0 — её не было)
    /// и забирает её кадр, `flags` — флаги всех страниц блока. `false` —
    /// таблицы здесь нет или это уже блок; ничего не изменено. TLB целиком
    /// сбрасывает вызывающий, и до сброса страницы никто не читает.
    pub fn collapse(
        &self,
        m: &mut impl Memory,
        va: u64,
        block: u64,
        flags: u64,
        mut old: impl FnMut(usize, u64),
    ) -> bool {
        debug_assert!(va.is_multiple_of(BLOCK) && block.is_multiple_of(BLOCK));
        debug_assert!(flags & (FRAME | HUGE) == 0 && flags & PRESENT != 0);
        if va >= USER_END - (BLOCK - PAGE_SIZE) {
            return false;
        }
        let Ok(holder) = self.descend(m, va, 2) else {
            return false;
        };
        let entry = m.read(holder, index(va, 2));
        if entry == 0 || entry & HUGE != 0 {
            return false;
        }
        let table = entry & FRAME;
        for i in 0..ENTRIES {
            old(i, m.read(table, i));
            m.write(table, i, (block + i as u64 * PAGE_SIZE) | flags);
        }
        m.park(block, table);
        m.write(holder, index(va, 2), block | flags | HUGE);
        true
    }

    /// Ищет в `[start, end)` 2 МиБ отдельных страниц, где занято хотя бы `min`
    /// мест; просматривает не больше `tables` таблиц, [`GAPS`] пустых мест — за
    /// одну. Ответ — находка и адрес,
    /// с которого продолжать: не меньше `end` — дальше искать нечего, в том
    /// числе когда до конца не хватает целого блока.
    pub fn dense(
        &self,
        m: &impl Memory,
        start: u64,
        end: u64,
        min: usize,
        tables: &mut usize,
    ) -> (Option<u64>, u64) {
        let mut va = start.next_multiple_of(BLOCK);
        let end = end.min(USER_END);
        let mut gaps = GAPS;
        while va < end && end - va >= BLOCK && *tables > 0 {
            if gaps == 0 {
                gaps = GAPS;
                *tables -= 1;
                continue;
            }
            let holder = match self.descend(m, va, 2) {
                Ok(holder) => holder,
                Err(level) => {
                    gaps -= 1;
                    va = after(va, level);
                    continue;
                }
            };
            let entry = m.read(holder, index(va, 2));
            let at = va;
            va += BLOCK;
            if entry == 0 || entry & HUGE != 0 {
                gaps -= 1;
                continue;
            }
            *tables -= 1;
            let used = (0..ENTRIES)
                .filter(|&i| m.read(entry & FRAME, i) != 0)
                .count();
            if used >= min {
                return (Some(at), va);
            }
        }
        if *tables > 0 {
            va = va.max(end);
        }
        (None, va)
    }

    /// Ставит записи на пустые места `[start, end)` в уже имеющихся таблицах:
    /// `f(адрес)` — новая запись или `None`. Память не берёт. Отвечает,
    /// сколько поставлено.
    pub fn fill(
        &self,
        m: &mut impl Memory,
        start: u64,
        end: u64,
        mut f: impl FnMut(u64) -> Option<u64>,
    ) -> u64 {
        let mut filled = 0;
        self.scan(m, start, end, |m, table, va| {
            let i = index(va, 1);
            if m.read(table, i) == 0
                && let Some(entry) = f(va)
            {
                m.write(table, i, entry);
                filled += 1;
            }
        });
        filled
    }

    /// `f(память, таблица 1-го уровня, адрес)` для каждой страницы диапазона,
    /// у которой таблица есть.
    fn scan<M: Memory>(
        &self,
        m: &mut M,
        start: u64,
        end: u64,
        mut f: impl FnMut(&mut M, u64, u64),
    ) {
        let mut va = start & !(PAGE_SIZE - 1);
        let end = end.min(USER_END);
        while va < end {
            let table = match self.descend(m, va, 1) {
                Ok(table) => table,
                Err(level) => {
                    va = after(va, level);
                    continue;
                }
            };
            let stop = after(va, 2).min(end);
            while va < stop {
                f(m, table, va);
                va += PAGE_SIZE;
            }
        }
    }

    /// Снимает таблицы, пустые целиком, на пути к страницам диапазона;
    /// `freed` получает их кадры. Отвечает, сколько снято. Сначала нижние:
    /// верхняя пустеет, когда сняты они.
    pub fn prune(&self, m: &mut impl Memory, p: Pages, mut freed: impl FnMut(u64)) -> u64 {
        let mut count = 0;
        for level in 2..=4 {
            let mut va = p.start();
            while va < p.end() {
                let holder = match self.descend(m, va, level) {
                    Ok(table) => table,
                    Err(missing) => {
                        va = after(va, missing);
                        continue;
                    }
                };
                let i = index(va, level);
                let entry = m.read(holder, i);
                // Блок занят целиком.
                if entry != 0
                    && entry & HUGE == 0
                    && (0..ENTRIES).all(|i| m.read(entry & FRAME, i) == 0)
                {
                    m.write(holder, i, 0);
                    freed(entry & FRAME);
                    count += 1;
                }
                va = after(va, level);
            }
        }
        count
    }

    /// Разборка: `page(запись)` — каждая страница нижней половины,
    /// `table(кадр)` — каждая таблица, кроме корня, после всего, что под ней.
    /// Блок — его страницы по одной. Записей не меняет: дерево больше не
    /// используется.
    pub fn dismantle(
        &self,
        m: &impl Memory,
        mut page: impl FnMut(u64),
        mut table: impl FnMut(u64),
    ) {
        for i4 in 0..ENTRIES / 2 {
            let e4 = m.read(self.root, i4);
            if e4 == 0 {
                continue;
            }
            for i3 in 0..ENTRIES {
                let e3 = m.read(e4 & FRAME, i3);
                if e3 == 0 {
                    continue;
                }
                for i2 in 0..ENTRIES {
                    let e2 = m.read(e3 & FRAME, i2);
                    if e2 == 0 {
                        continue;
                    }
                    let t1 = table_of(m, e2);
                    for i1 in 0..ENTRIES {
                        let e1 = m.read(t1, i1);
                        if e1 != 0 {
                            page(e1);
                        }
                    }
                    table(t1);
                }
                table(e3 & FRAME);
            }
            table(e4 & FRAME);
        }
    }
}
