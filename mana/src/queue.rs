//! Queues of the card. Each lies in memory whose size is a power of two.
//!
//! [`Work`] goes to the card: entries of 32-byte pieces that name memory. What
//! comes back is [`Entries`]: completions (64 bytes) and events (16 bytes).
//! There is no shared counter: the last three bits of an entry say on which
//! round it was written.

use crate::{Memory, PAGE};
use core::sync::atomic::{Ordering, fence};

/// Value for a doorbell and its place in the page of doorbells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bell {
    pub at: u64,
    pub value: u64,
}

const SEND_BELL: u64 = 0;
const RECEIVE_BELL: u64 = 0x400;
const COMPLETION_BELL: u64 = 0x800;
const EVENT_BELL: u64 = 0xff8;

/// Numbers of queues have so many bits.
pub const MAX_NUMBER: u32 = 0xff_ffff;

/// The card has gone round the queue before it was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Overrun;

pub type Completion = [u64; 8];
pub type Event = [u64; 2];

/// Queue of `N`-word entries from the card.
#[derive(Debug)]
pub struct Entries<const N: usize> {
    pub number: u32,
    /// Entries read since the start, plus one round.
    next: u32,
    /// Entries in the queue.
    count: u32,
    bell: u64,
}

impl Entries<8> {
    pub fn completions(number: u32, size: usize) -> Self {
        Self::new(number, size, COMPLETION_BELL)
    }
}

impl Entries<2> {
    pub fn events(number: u32, size: usize) -> Self {
        Self::new(number, size, EVENT_BELL)
    }
}

impl<const N: usize> Entries<N> {
    fn new(number: u32, size: usize, bell: u64) -> Self {
        assert!(size.is_power_of_two() && size >= PAGE);
        let count = (size / (8 * N)) as u32;
        Self { number, next: count, count, bell }
    }

    fn at(&self) -> usize {
        (self.next & (self.count - 1)) as usize * N
    }

    /// The next entry is here, or the queue is broken: [`Self::take`] tells.
    pub fn ready(&self, memory: &impl Memory) -> bool {
        let round = memory.load(self.at() + N - 1) >> 61;
        round != u64::from((self.next / self.count).wrapping_sub(1) & 7)
    }

    pub fn take(&mut self, memory: &impl Memory) -> Result<Option<[u64; N]>, Overrun> {
        let at = self.at();
        let last = memory.load(at + N - 1);
        let ours = (self.next / self.count) & 7;
        let round = (last >> 61) as u32;
        if round == ours.wrapping_sub(1) & 7 {
            return Ok(None);
        }
        if round != ours {
            return Err(Overrun);
        }
        // The rest of the entry was written before the round.
        fence(Ordering::Acquire);
        let entry = core::array::from_fn(|i| if i == N - 1 { last } else { memory.load(at + i) });
        // The counter goes round together with the bits of the round.
        self.next = self.next.wrapping_add(1) % (self.count * 8);
        Ok(Some(entry))
    }

    /// Tells the card how far the queue is read. With `arm` the next entry
    /// raises an event (of completions) or an interrupt (of events), also when
    /// it is here already.
    pub fn bell(&self, arm: bool) -> Bell {
        let value = u64::from(self.number) | u64::from(self.next) << 32 | u64::from(arm) << 63;
        Bell { at: self.bell, value }
    }
}

/// A piece of memory for the card.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Piece {
    pub phys: u64,
    pub len: u32,
}

/// Bytes the card counts work in.
pub const UNIT: u32 = 32;
/// Words of the longest entry: 24 bytes of parameters and four pieces.
const ENTRY: usize = 12;

/// The card cuts a frame: the first piece is its headers, `len` bytes of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cut {
    pub headers: u8,
    /// Bytes of data in a segment, below 16 KiB.
    pub segment: u16,
}

/// Queue of work for the card. Its counters are in bytes and do not go round
/// with the queue.
#[derive(Debug)]
pub struct Work {
    pub number: u32,
    head: u32,
    tail: u32,
    size: u32,
    bell: u64,
    /// Entries the card has not been told about.
    fresh: u8,
}

impl Work {
    pub fn sending(number: u32, size: usize) -> Self {
        Self::new(number, size, SEND_BELL)
    }

    pub fn receiving(number: u32, size: usize) -> Self {
        Self::new(number, size, RECEIVE_BELL)
    }

    fn new(number: u32, size: usize, bell: u64) -> Self {
        assert!(size.is_power_of_two() && size >= PAGE);
        Self { number, head: 0, tail: size as u32, size: size as u32, bell, fresh: 0 }
    }

    /// Free bytes.
    pub fn room(&self) -> u32 {
        self.tail.wrapping_sub(self.head)
    }

    /// Adds an entry: parameters of 0, 1 or 3 words and up to four pieces of
    /// memory under `key`. The length of the entry; `None` — no room.
    pub fn push(
        &mut self,
        memory: &impl Memory,
        parameters: &[u64],
        pieces: &[Piece],
        key: u32,
        cut: Option<Cut>,
    ) -> Option<u32> {
        assert!(pieces.len() <= 4);
        let (kind, first) = match parameters.len() {
            0 | 1 => (2u64, 2),
            3 => (6, 4),
            _ => panic!("the card has no such parameters"),
        };
        let mut entry = [0u64; ENTRY];
        entry[0] = (pieces.len() as u64 | kind << 8) << 32;
        if let Some(cut) = cut {
            const HEADERS_FIRST: u64 = 1 << 11;
            entry[0] |= u64::from(cut.headers) << 24;
            entry[0] |= (HEADERS_FIRST | u64::from(cut.segment & 0x3fff) << 16) << 32;
        }
        entry[1..=parameters.len()].copy_from_slice(parameters);
        for (i, piece) in pieces.iter().enumerate() {
            entry[first + 2 * i] = piece.phys;
            entry[first + 2 * i + 1] = u64::from(key) | u64::from(piece.len) << 32;
        }
        let words = (first + 2 * pieces.len()).next_multiple_of(UNIT as usize / 8);
        let len = words as u32 * 8;
        if len > self.room() {
            return None;
        }
        for (i, word) in entry[..words].iter().enumerate() {
            let at = self.head.wrapping_add(8 * i as u32) & (self.size - 1);
            memory.store(at as usize / 8, *word);
        }
        self.head = self.head.wrapping_add(len);
        self.fresh = self.fresh.wrapping_add(1);
        Some(len)
    }

    /// The card is done with the oldest `len` bytes.
    pub fn free(&mut self, len: u32) {
        self.tail = self.tail.wrapping_add(len);
        debug_assert!(self.room() <= self.size);
    }

    /// Shows the new entries to the card.
    pub fn bell(&mut self) -> Bell {
        // Only the queue of answers needs the number of entries.
        let fresh = core::mem::take(&mut self.fresh);
        let fresh = if self.bell == RECEIVE_BELL { u64::from(fresh) << 24 } else { 0 };
        let value = u64::from(self.number) | fresh | u64::from(self.head) << 32;
        Bell { at: self.bell, value }
    }
}
