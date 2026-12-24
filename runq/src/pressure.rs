//! Время, когда хоть один поток программы чего-то ждал («some» в PSI Linux).
//!
//! Счётчик ждущих и начало непрерывного ожидания лежат в одном атомарном
//! слове, поэтому отметки ставит любое ядро без блокировки, а ожидания
//! нескольких потоков, идущие одновременно, считаются один раз.

use core::sync::atomic::{AtomicU64, Ordering};

/// Ожидание короче этого, мкс, — цена пробуждения и передачи между ядрами, а
/// не нехватка: в счёт не идёт.
pub const MIN_SPAN_US: u64 = 50;

/// Младшие биты слова — число ждущих, остальные — начало ожидания, мкс, а
/// когда не ждёт никто — конец прошлого.
const COUNT_BITS: u32 = 16;
const COUNT: u64 = (1 << COUNT_BITS) - 1;

#[derive(Debug, Default)]
pub struct Gauge {
    state: AtomicU64,
    total: AtomicU64,
}

impl Gauge {
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
            total: AtomicU64::new(0),
        }
    }

    /// Ещё один поток начал ждать. `now` прочитано до отметки, и другие могли
    /// за это время подождать и закончить: новое ожидание начинается не раньше
    /// конца прошлого, иначе то же время посчиталось бы дважды.
    pub fn enter(&self, now: u64) {
        let _ = self
            .state
            .try_update(Ordering::AcqRel, Ordering::Acquire, |s| {
                debug_assert!(s & COUNT != COUNT);
                Some(if s & COUNT == 0 {
                    now.max(s >> COUNT_BITS) << COUNT_BITS | 1
                } else {
                    s + 1
                })
            });
    }

    /// Поток дождался. Без парного [`Self::enter`] — ничего.
    pub fn leave(&self, now: u64) {
        let before = self
            .state
            .try_update(Ordering::AcqRel, Ordering::Acquire, |s| match s & COUNT {
                0 => None,
                1 => Some(now.max(s >> COUNT_BITS) << COUNT_BITS),
                _ => Some(s - 1),
            });
        if let Ok(s) = before
            && s & COUNT == 1
        {
            self.total.fetch_add(span(s, now), Ordering::Release);
        }
    }

    /// Всего с начала, мкс, вместе с ожиданием, которое ещё идёт.
    pub fn total(&self, now: u64) -> u64 {
        loop {
            let s = self.state.load(Ordering::Acquire);
            let total = self.total.load(Ordering::Acquire);
            // Ожидание, которое закончилось между чтениями, посчиталось бы
            // дважды.
            if self.state.load(Ordering::Acquire) != s {
                continue;
            }
            return total + if s & COUNT == 0 { 0 } else { span(s, now) };
        }
    }
}

fn span(state: u64, now: u64) -> u64 {
    let us = now.saturating_sub(state >> COUNT_BITS);
    if us < MIN_SPAN_US { 0 } else { us }
}
