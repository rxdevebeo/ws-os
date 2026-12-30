//! Очередь байтов канала ([`super::pipe`]): кольцо, место которого всегда
//! размечено. В `VecDeque` свободное место отдать пишущему нельзя, и запись
//! программы шла двумя копиями: в порцию на стеке, из неё в очередь. Здесь
//! память обнуляется один раз, при росте, и данные ложатся сразу на место.

use alloc::collections::TryReserveError;
use alloc::vec::Vec;

#[derive(Default)]
pub struct Ring {
    /// Вся память кольца: длина и есть ёмкость.
    buf: Vec<u8>,
    head: usize,
    len: usize,
}

impl Ring {
    pub const fn new() -> Self {
        Self {
            buf: Vec::new(),
            head: 0,
            len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    /// Байты очереди по порядку: вторая часть — продолжение первой.
    pub fn as_slices(&self) -> (&[u8], &[u8]) {
        let first = self.len.min(self.buf.len() - self.head);
        (
            &self.buf[self.head..self.head + first],
            &self.buf[..self.len - first],
        )
    }

    /// Свободное место по порядку. Что в нём лежит, значения не имеет;
    /// записанное становится очередью после [`Ring::commit`].
    pub fn space(&mut self) -> (&mut [u8], &mut [u8]) {
        let (cap, end) = (self.buf.len(), self.head + self.len);
        if end >= cap {
            (&mut self.buf[end - cap..self.head], &mut [])
        } else {
            let (front, back) = self.buf.split_at_mut(end);
            (back, &mut front[..self.head])
        }
    }

    /// Первые `n` байт свободного места — теперь данные.
    pub fn commit(&mut self, n: usize) {
        assert!(n <= self.buf.len() - self.len);
        self.len += n;
    }

    /// Дописывает `data`; места должно хватать.
    pub fn extend(&mut self, data: &[u8]) {
        let (a, b) = self.space();
        let k = data.len().min(a.len());
        a[..k].copy_from_slice(&data[..k]);
        b[..data.len() - k].copy_from_slice(&data[k..]);
        self.commit(data.len());
    }

    /// Убирает первые `n` байт.
    pub fn consume(&mut self, n: usize) {
        assert!(n <= self.len);
        self.len -= n;
        self.head += n;
        if self.head >= self.buf.len() {
            self.head -= self.buf.len();
        }
        if self.len == 0 {
            // Следующая запись ляжет одним куском.
            self.head = 0;
        }
    }

    /// Ёмкость — не меньше `total` байт.
    pub fn reserve(&mut self, total: usize) -> Result<(), TryReserveError> {
        if total > self.buf.len() {
            self.resize(total)?;
        }
        Ok(())
    }

    /// Ёмкость — `total`, но не меньше очереди. Нет памяти — остаётся прежняя.
    pub fn shrink_to(&mut self, total: usize) {
        let to = total.max(self.len);
        if to < self.buf.len() {
            let _ = self.resize(to);
        }
    }

    fn resize(&mut self, to: usize) -> Result<(), TryReserveError> {
        let mut buf = Vec::new();
        buf.try_reserve_exact(to)?;
        let (a, b) = self.as_slices();
        buf.extend_from_slice(a);
        buf.extend_from_slice(b);
        buf.resize(to, 0);
        self.buf = buf;
        self.head = 0;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    fn all(r: &Ring) -> Vec<u8> {
        let (a, b) = r.as_slices();
        [a, b].concat()
    }

    #[test]
    fn an_empty_ring_has_no_room() {
        let mut r = Ring::new();
        assert_eq!((r.len(), r.capacity()), (0, 0));
        assert_eq!(r.space(), (&mut [][..], &mut [][..]));
        r.extend(&[]);
        r.consume(0);
        r.shrink_to(0);
        assert!(r.is_empty());
    }

    /// Случайные действия дают то же, что `VecDeque`.
    #[test]
    fn it_behaves_like_a_queue() {
        let mut seed = 1u64;
        let mut next = |n: usize| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) as usize % n
        };
        for _ in 0..200 {
            let (mut r, mut q) = (Ring::new(), VecDeque::new());
            for step in 0..300 {
                match next(8) {
                    0 => {
                        let total = next(100);
                        r.reserve(total).unwrap();
                        assert!(r.capacity() >= total);
                    }
                    1 => {
                        let total = next(100);
                        r.shrink_to(total);
                        assert!(r.capacity() >= r.len());
                    }
                    2..=4 => {
                        let n = next(r.capacity() - r.len() + 1);
                        let data: Vec<u8> = (0..n).map(|i| (step * 31 + i) as u8).collect();
                        if next(2) == 0 {
                            r.extend(&data);
                        } else {
                            let (a, b) = r.space();
                            assert_eq!(a.len() + b.len(), r.capacity() - r.len());
                            let (a, b) = r.space();
                            for (to, from) in a.iter_mut().chain(b).zip(&data) {
                                *to = *from;
                            }
                            r.commit(n);
                        }
                        q.extend(data);
                    }
                    _ => {
                        let n = next(r.len() + 1);
                        r.consume(n);
                        q.drain(..n);
                    }
                }
                assert_eq!(all(&r), q.iter().copied().collect::<Vec<_>>());
            }
        }
    }
}
