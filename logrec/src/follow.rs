//! Медленный читатель кольца — последовательный порт. Отстал — пропускает
//! старые записи сам: у остальных читателей (файл на томе, консоль) они есть.

use crate::Record;
use crate::ring::Ring;

/// Что вывести следующим.
#[derive(Debug, PartialEq, Eq)]
pub enum Next {
    /// Запись в буфере, её длина.
    Record(usize),
    /// Перед следующей записью пропущено столько.
    Dropped(u64),
}

pub struct Follower {
    pos: u64,
    skipping: bool,
    /// Пропущено и ещё не сообщено.
    dropped: u64,
    /// Положено в кольцо и не прочитано: всего и тех, что не пропускаются.
    waiting: u64,
    waiting_kept: u64,
    lost_kept: u64,
}

impl Follower {
    #[expect(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self {
            pos: 0,
            skipping: false,
            dropped: 0,
            waiting: 0,
            waiting_kept: 0,
            lost_kept: 0,
        }
    }

    /// В кольцо положена запись; `keep` — её не пропускать.
    pub fn pushed(&mut self, keep: bool) {
        self.waiting += 1;
        self.waiting_kept += u64::from(keep);
    }

    pub fn pending<const N: usize>(&self, ring: &Ring<N>) -> bool {
        self.dropped > 0 || self.pos < ring.end()
    }

    /// Сколько байт кольца ждёт вывода.
    pub fn backlog<const N: usize>(&self, ring: &Ring<N>) -> u64 {
        ring.end().saturating_sub(self.pos.max(ring.start()))
    }

    /// Сколько записей из тех, что не пропускаются, вытеснило само кольцо, с
    /// прошлого вызова.
    pub fn take_lost(&mut self) -> u64 {
        core::mem::take(&mut self.lost_kept)
    }

    /// Следующая запись — в `out` (не короче [`crate::MAX_RECORD`]). Ждёт больше
    /// `limit` байт — пропускаются старые, пока не останется половина, кроме
    /// тех, о которых `keep` говорит «да».
    pub fn next<const N: usize>(
        &mut self,
        ring: &Ring<N>,
        out: &mut [u8],
        limit: u64,
        keep: impl Fn(&Record) -> bool,
    ) -> Option<Next> {
        if self.pos < ring.start() {
            self.overrun(ring, out, &keep);
        }
        loop {
            let Some((n, next)) = ring.read(self.pos, out) else {
                let dropped = core::mem::take(&mut self.dropped);
                return (dropped > 0).then_some(Next::Dropped(dropped));
            };
            let kept = Record::parse(&out[..n]).is_some_and(|(r, _)| keep(&r));
            let backlog = ring.end() - self.pos;
            if backlog > limit {
                self.skipping = true;
            } else if backlog <= limit / 2 {
                self.skipping = false;
            }
            let skip = self.skipping && !kept;
            if !skip && self.dropped > 0 {
                return Some(Next::Dropped(core::mem::take(&mut self.dropped)));
            }
            self.pos = next;
            self.waiting = self.waiting.saturating_sub(1);
            self.waiting_kept = self.waiting_kept.saturating_sub(u64::from(kept));
            if !skip {
                return Some(Next::Record(n));
            }
            self.dropped += 1;
        }
    }

    /// Кольцо вытеснило непрочитанное: сосчитать, сколько.
    fn overrun<const N: usize>(
        &mut self,
        ring: &Ring<N>,
        out: &mut [u8],
        keep: &impl Fn(&Record) -> bool,
    ) {
        let (mut left, mut kept) = (0, 0);
        self.pos = ring.start();
        let mut pos = self.pos;
        while let Some((n, next)) = ring.read(pos, out) {
            left += 1;
            kept += u64::from(Record::parse(&out[..n]).is_some_and(|(r, _)| keep(&r)));
            pos = next;
        }
        self.dropped += self.waiting.saturating_sub(left);
        self.lost_kept += self.waiting_kept.saturating_sub(kept);
        (self.waiting, self.waiting_kept) = (left, kept);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::{MAX_RECORD, Meta, encode};
    use std::vec::Vec;

    const LIMIT: u64 = 8 * 1024;

    struct Log(std::boxed::Box<Ring<{ 32 * 1024 }>>, Follower);

    impl Log {
        fn new() -> Self {
            Self(std::boxed::Box::new(Ring::new()), Follower::new())
        }

        fn push(&mut self, subsystem: &str, k: usize) {
            let mut record = [0; MAX_RECORD];
            let meta = Meta {
                level: None,
                uptime_us: k as u64,
                unix_us: 0,
                subsystem,
            };
            let n = encode(&mut record, &meta, format_args!("{k} {:100}", ""), &[]);
            self.0.push(&record[..n]).unwrap();
            self.1.pushed(subsystem == "audit");
        }

        /// Номера выведенного; пропуски — в `gaps`.
        fn drain(&mut self, gaps: &mut Vec<u64>) -> Vec<u64> {
            let mut buf = [0; MAX_RECORD];
            let mut seen = Vec::new();
            while let Some(next) = self.1.next(&self.0, &mut buf, LIMIT, |r| r.subsystem == "audit") {
                match next {
                    Next::Record(n) => seen.push(Record::parse(&buf[..n]).unwrap().0.uptime_us),
                    Next::Dropped(n) => gaps.push(n),
                }
            }
            assert!(!self.1.pending(&self.0));
            seen
        }
    }

    #[test]
    fn a_reader_that_keeps_up_sees_everything() {
        let (mut log, mut gaps) = (Log::new(), Vec::new());
        for k in 0..1000 {
            log.push("user", k);
            assert_eq!(log.drain(&mut gaps), [k as u64]);
        }
        assert!(gaps.is_empty());
    }

    #[test]
    fn a_late_reader_skips_the_old_but_not_the_audit() {
        let (mut log, mut gaps) = (Log::new(), Vec::new());
        for k in 0..150 {
            log.push(if k == 20 { "audit" } else { "user" }, k);
        }
        let seen = log.drain(&mut gaps);
        assert_eq!(seen[0], 20);
        assert_eq!(*seen.last().unwrap(), 149);
        // Всё либо выведено, либо сосчитано; пропуски — до и после аудита.
        assert_eq!(gaps.len(), 2);
        assert_eq!(gaps[0], 20);
        assert_eq!(gaps.iter().sum::<u64>() + seen.len() as u64, 150);
        assert!(seen[1..].windows(2).all(|w| w[1] == w[0] + 1));
        assert_eq!(log.1.take_lost(), 0);
    }

    #[test]
    fn what_the_ring_displaced_is_counted() {
        let (mut log, mut gaps) = (Log::new(), Vec::new());
        for k in 0..2000 {
            log.push(if k % 1000 == 5 { "audit" } else { "user" }, k);
        }
        let seen = log.drain(&mut gaps);
        assert_eq!(gaps.iter().sum::<u64>() + seen.len() as u64, 2000);
        assert_eq!(*seen.last().unwrap(), 1999);
        // Обе записи аудита вытеснены.
        assert_eq!((log.1.take_lost(), log.1.take_lost()), (2, 0));
        log.push("user", 2000);
        gaps.clear();
        assert_eq!(log.drain(&mut gaps), [2000]);
        assert!(gaps.is_empty());
    }
}
