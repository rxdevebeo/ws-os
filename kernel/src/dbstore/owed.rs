//! Записи `/db`, которые ещё не на носителе. Выполненная запись — ещё не
//! сохранённая: до удачного сброса кэша диск вправе её потерять, а после
//! неудачного — и подтвердить следующий сброс без неё. Поэтому записи
//! забываются только после сброса, а при его ошибке уходят на диск снова.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

/// `O` — страница в буфере для диска, `P` — она же в кэше, `B` — прочий блок.
pub struct Owed<O, P, B> {
    /// Ещё не записаны.
    pub pages: Vec<(u64, O)>,
    pub blocks: Vec<(u64, B)>,
    /// Записаны после последнего удачного сброса. Страницы — без буферов:
    /// содержимое держит кэш.
    sent: VecDeque<(u64, P)>,
    sent_blocks: Vec<(u64, B)>,
    /// Сколько первых из `sent` писать заново.
    lost: usize,
}

impl<O, P, B> Owed<O, P, B> {
    pub const fn new() -> Self {
        Self {
            pages: Vec::new(),
            blocks: Vec::new(),
            sent: VecDeque::new(),
            sent_blocks: Vec::new(),
            lost: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        !self.unwritten() && self.sent.is_empty() && self.sent_blocks.is_empty()
    }

    /// Есть ли что писать до сброса.
    pub fn unwritten(&self) -> bool {
        !self.pages.is_empty() || !self.blocks.is_empty() || self.lost > 0
    }

    /// `pages` записаны.
    pub fn pages_sent(&mut self, cached: impl Fn(O) -> P) {
        let pages = self.pages.drain(..);
        self.sent.extend(pages.map(|(b, o)| (b, cached(o))));
    }

    /// `blocks` записаны.
    pub fn blocks_sent(&mut self) {
        self.sent_blocks.append(&mut self.blocks);
    }

    /// Возвращает в `pages` до `most` страниц, которые диск мог потерять;
    /// `false` — таких нет. Ошибка `copy` ничего не теряет.
    pub fn again<E>(
        &mut self,
        most: usize,
        copy: impl Fn(&P) -> Result<O, E>,
    ) -> Result<bool, E> {
        let n = self.lost.min(most);
        for _ in 0..n {
            let Some((block, page)) = self.sent.front() else {
                break;
            };
            self.pages.push((*block, copy(page)?));
            self.sent.pop_front();
            self.lost -= 1;
        }
        Ok(n > 0)
    }

    /// Итог записи. После ошибки диск мог забыть и записанное раньше (сброс
    /// контроллера): удачный сброс кэша за него уже не ручается.
    pub fn written<E>(&mut self, r: Result<(), E>) -> Result<(), E> {
        if r.is_err() {
            self.flushed(false);
        }
        r
    }

    /// Диск ответил на сброс.
    pub fn flushed(&mut self, ok: bool) {
        if ok {
            self.sent.clear();
            self.sent_blocks.clear();
            self.lost = 0;
        } else {
            self.blocks.append(&mut self.sent_blocks);
            self.lost = self.sent.len();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Test = Owed<u32, u32, u32>;

    /// Пишет всё, что ждёт, порциями по две страницы.
    fn write(o: &mut Test) -> Vec<u64> {
        let mut seen = Vec::new();
        loop {
            seen.extend(o.pages.iter().chain(&o.blocks).map(|(b, _)| *b));
            o.pages_sent(|p| p);
            o.blocks_sent();
            if !o.again(2, |p| Ok::<_, ()>(*p)).unwrap() {
                break;
            }
        }
        seen.sort();
        seen
    }

    #[test]
    fn a_failed_flush_brings_everything_back() {
        let mut o = Test::new();
        o.pages.extend([(1, 10), (2, 20), (3, 30)]);
        o.blocks.push((9, 90));
        assert_eq!(write(&mut o), [1, 2, 3, 9]);
        assert!(!o.unwritten() && !o.is_empty());
        o.pages.push((4, 40));
        assert_eq!(write(&mut o), [4]);
        o.flushed(false);
        assert!(o.unwritten());
        assert_eq!(write(&mut o), [1, 2, 3, 4, 9]);
        // И ещё раз: повторённое тоже могло потеряться.
        o.flushed(false);
        assert_eq!(write(&mut o), [1, 2, 3, 4, 9]);
        o.flushed(true);
        assert!(o.is_empty());
        assert_eq!(write(&mut o), [0u64; 0]);
    }

    #[test]
    fn a_failed_write_brings_back_what_was_written_before_it() {
        let mut o = Test::new();
        o.pages.extend([(1, 10), (2, 20)]);
        o.blocks.push((9, 90));
        write(&mut o);
        // Третья страница не записалась; следующий сброс — уже удачный.
        o.pages.push((3, 30));
        o.written(Err(())).unwrap_err();
        assert!(o.unwritten());
        assert_eq!(write(&mut o), [1, 2, 3, 9]);
        o.written(Ok::<_, ()>(())).unwrap();
        assert!(!o.unwritten());
        o.flushed(true);
        assert!(o.is_empty());
    }

    #[test]
    fn no_memory_for_a_copy_loses_nothing() {
        let mut o = Test::new();
        o.pages.extend([(1, 10), (2, 20)]);
        write(&mut o);
        o.flushed(false);
        let refuse_second = |p: &u32| if *p == 20 { Err(()) } else { Ok(*p) };
        assert_eq!(o.again(8, refuse_second), Err(()));
        assert!(o.unwritten());
        assert_eq!(write(&mut o), [1, 2]);
        o.flushed(true);
        assert!(o.is_empty());
    }
}
