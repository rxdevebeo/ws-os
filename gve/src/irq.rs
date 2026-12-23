//! Interrupt flags of several cards that share one vector.
//!
//! The vector does not say which card raised it, so every armed card gets the
//! flag and takes down only its own: a flag shared by the cards would be
//! cleared by the first one, and the others would never re-arm notifications.

use core::sync::atomic::{AtomicU32, Ordering};

pub const CARDS: usize = u32::BITS as usize;

pub struct Pending {
    armed: AtomicU32,
    raised: AtomicU32,
}

impl Pending {
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self {
            armed: AtomicU32::new(0),
            raised: AtomicU32::new(0),
        }
    }

    /// The card expects interrupts from now on.
    pub fn arm(&self, card: usize) {
        self.armed.fetch_or(1 << card, Ordering::AcqRel);
    }

    /// The card expects none: polling, or a reset is under way.
    pub fn disarm(&self, card: usize) {
        self.armed.fetch_and(!(1 << card), Ordering::AcqRel);
        self.raised.fetch_and(!(1 << card), Ordering::AcqRel);
    }

    /// An interrupt arrived: it may belong to any armed card.
    pub fn interrupt(&self) {
        self.raised
            .fetch_or(self.armed.load(Ordering::Acquire), Ordering::AcqRel);
    }

    pub fn any(&self) -> bool {
        self.raised.load(Ordering::Acquire) != 0
    }

    pub fn raised(&self, card: usize) -> bool {
        self.raised.load(Ordering::Acquire) & 1 << card != 0
    }

    /// Takes the flag of one card down; `true` if it was up.
    pub fn take(&self, card: usize) -> bool {
        self.raised.fetch_and(!(1 << card), Ordering::AcqRel) & 1 << card != 0
    }

    /// Puts the flag of one card back up.
    pub fn put(&self, card: usize) {
        self.raised.fetch_or(1 << card, Ordering::AcqRel);
    }
}
