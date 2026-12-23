//! Interrupt flags of several cards that share one vector.
//!
//! The vector does not say which card raised it, so every armed card gets the
//! flag and takes down only its own: a flag shared by the cards would be
//! cleared by the first one, and the others would never re-arm notifications.

use core::sync::atomic::{AtomicU64, Ordering};

pub const CARDS: usize = u32::BITS as usize;

/// Armed cards are the upper half, raised flags the lower one: a card disarmed
/// between two separate words would keep a flag nobody takes down.
pub struct Pending(AtomicU64);

const fn raised(card: usize) -> u64 {
    1 << card
}

const fn armed(card: usize) -> u64 {
    1 << (card + CARDS)
}

impl Pending {
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// The card expects interrupts from now on.
    pub fn arm(&self, card: usize) {
        self.0.fetch_or(armed(card), Ordering::AcqRel);
    }

    /// The card expects none: polling, or a reset is under way.
    pub fn disarm(&self, card: usize) {
        self.0
            .fetch_and(!(armed(card) | raised(card)), Ordering::AcqRel);
    }

    /// An interrupt arrived: it may belong to any armed card.
    pub fn interrupt(&self) {
        let mut now = self.0.load(Ordering::Acquire);
        while let Err(changed) = self.0.compare_exchange_weak(
            now,
            now | now >> CARDS,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            now = changed;
        }
    }

    pub fn any(&self) -> bool {
        self.0.load(Ordering::Acquire) as u32 != 0
    }

    pub fn raised(&self, card: usize) -> bool {
        self.0.load(Ordering::Acquire) & raised(card) != 0
    }

    /// Takes the flag of one card down; `true` if it was up.
    pub fn take(&self, card: usize) -> bool {
        self.0.fetch_and(!raised(card), Ordering::AcqRel) & raised(card) != 0
    }

    /// Puts the flag of one card back up.
    pub fn put(&self, card: usize) {
        self.0.fetch_or(raised(card), Ordering::AcqRel);
    }
}
