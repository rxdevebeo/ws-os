//! Кольцо записей в памяти: новая запись вытесняет самые старые целиком.
//! Читатели держат позицию — сквозной счётчик байт — и не мешают друг другу.

use crate::{MAX_RECORD, record_len};

pub struct Ring<const N: usize> {
    data: [u8; N],
    /// Позиции самой старой записи и конца последней.
    start: u64,
    end: u64,
}

impl<const N: usize> Ring<N> {
    pub const fn new() -> Self {
        assert!(N >= MAX_RECORD);
        Self {
            data: [0; N],
            start: 0,
            end: 0,
        }
    }

    pub fn start(&self) -> u64 {
        self.start
    }

    pub fn end(&self) -> u64 {
        self.end
    }

    fn copy(&self, from: u64, out: &mut [u8]) {
        let at = (from % N as u64) as usize;
        let first = out.len().min(N - at);
        let (a, b) = out.split_at_mut(first);
        a.copy_from_slice(&self.data[at..at + first]);
        b.copy_from_slice(&self.data[..b.len()]);
    }

    fn len_at(&self, pos: u64) -> usize {
        let mut head = [0; 2];
        self.copy(pos, &mut head);
        // Записи кладёт только `push`, проверив длину.
        record_len(&head).unwrap_or(N)
    }

    /// Кладёт запись ([`crate::encode`]); её позиция. `None` — не запись.
    pub fn push(&mut self, record: &[u8]) -> Option<u64> {
        if record_len(record) != Some(record.len()) {
            return None;
        }
        while self.end - self.start + record.len() as u64 > N as u64 {
            self.start += self.len_at(self.start) as u64;
        }
        let pos = self.end;
        let at = (pos % N as u64) as usize;
        let first = record.len().min(N - at);
        self.data[at..at + first].copy_from_slice(&record[..first]);
        self.data[..record.len() - first].copy_from_slice(&record[first..]);
        self.end += record.len() as u64;
        Some(pos)
    }

    /// Копирует в `out` (не короче [`MAX_RECORD`]) запись с позиции `pos`;
    /// вытесненную заменяет самой старой. (Длина, позиция следующей) или
    /// `None` — записей больше нет.
    pub fn read(&self, pos: u64, out: &mut [u8]) -> Option<(usize, u64)> {
        let pos = pos.max(self.start);
        if pos >= self.end {
            return None;
        }
        let len = self.len_at(pos);
        // Позиция не на границе записи (её передал читатель) может дать
        // длину за концом записанного: там старые байты (проход 3, L1).
        if pos + len as u64 > self.end {
            return None;
        }
        self.copy(pos, out.get_mut(..len)?);
        Some((len, pos + len as u64))
    }

    /// Позиция, с которой до конца не больше `count` записей, и сколько их.
    pub fn tail(&self, count: usize) -> (u64, usize) {
        let mut total = 0;
        let mut pos = self.start;
        while pos < self.end {
            pos += self.len_at(pos) as u64;
            total += 1;
        }
        let mut pos = self.start;
        for _ in count..total {
            pos += self.len_at(pos) as u64;
        }
        (pos, total.min(count))
    }
}

impl<const N: usize> Default for Ring<N> {
    fn default() -> Self {
        Self::new()
    }
}
