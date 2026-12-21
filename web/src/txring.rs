//! Учёт памяти под кадры отправки: ряд одинаковых ячеек, кадр занимает одну
//! или несколько соседних. Обычному кадру хватает одной, кадру, который
//! разрежет карта, нужно до 64 КиБ подряд; держать столько под каждый кадр —
//! вчетверо больше памяти.
//!
//! Карта возвращает кадры почти в том порядке, в каком взяла, поэтому место
//! ищется по кругу за последним занятым: обычно оно там и есть.

use alloc::vec;
use alloc::vec::Vec;

#[derive(Debug)]
pub struct TxRing {
    /// У первой ячейки кадра — его длина в ячейках, у остальных [`TAIL`], у
    /// свободных 0.
    cells: Vec<u8>,
    free: usize,
    next: usize,
}

/// Продолжение кадра.
const TAIL: u8 = u8::MAX;

impl TxRing {
    pub fn new(cells: usize) -> Self {
        Self {
            cells: vec![0; cells],
            free: cells,
            next: 0,
        }
    }

    /// Где поместятся `n` ячеек подряд.
    fn find(&self, n: usize) -> Option<usize> {
        if n == 0 || n > self.free || n >= usize::from(TAIL) {
            return None;
        }
        let len = self.cells.len();
        let (mut at, mut passed) = (self.next, 0);
        // Полный круг и начало второго: отрезок мог начаться до `next`.
        while passed < len + n {
            if at + n > len {
                passed += len - at;
                at = 0;
                continue;
            }
            match self.cells[at..at + n].iter().rposition(|&c| c != 0) {
                None => return Some(at),
                Some(busy) => {
                    at += busy + 1;
                    passed += busy + 1;
                }
            }
        }
        None
    }

    /// Поместится ли кадр в `n` ячеек.
    pub fn fits(&self, n: usize) -> bool {
        self.find(n).is_some()
    }

    /// Занимает `n` соседних ячеек; номер первой — номер кадра.
    pub fn take(&mut self, n: usize) -> Option<usize> {
        let at = self.find(n)?;
        self.cells[at] = n as u8;
        self.cells[at + 1..at + n].fill(TAIL);
        self.free -= n;
        self.next = if at + n == self.cells.len() { 0 } else { at + n };
        Some(at)
    }

    /// Освобождает кадр `at`. Номер, с которого кадр не начинается (карта
    /// ошиблась), ничего не меняет: `false`.
    pub fn give(&mut self, at: usize) -> bool {
        let n = match self.cells.get(at) {
            None | Some(&(0 | TAIL)) => return false,
            Some(&n) => usize::from(n),
        };
        self.cells[at..at + n].fill(0);
        self.free += n;
        true
    }
}
