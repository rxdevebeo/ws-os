//! Ring buffer of a channel: one direction, a control page and data pages.
//!
//! A packet is a multiple of 8 bytes: a 16-byte descriptor, for some types a
//! list of ranges, the payload, and 8 bytes with the offset of its start. The
//! writer moves `in`, the reader moves `out`; equal offsets mean an empty
//! ring, so 8 bytes always stay free.
//!
//! The pages are shared with the host, which can write anything at any time:
//! they are read as atomics, our own offset lives in private memory, and a
//! packet is copied out before it is parsed.

use crate::{PAGE, u32_at};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::*};

/// Control page.
pub type Control = [AtomicU32; PAGE / 4];

const IN: usize = 0;
const OUT: usize = 1;
const INTERRUPT_MASK: usize = 2;
const PENDING_SEND: usize = 3;
const FEATURES: usize = 16;
/// The writer may ask the reader for a signal about free space.
const FEATURE_PENDING_SEND: u32 = 1;

const DESCRIPTOR: usize = 16;
const TRAILER: usize = 8;
const COMPLETION_REQUESTED: u16 = 1;

const IN_BAND: u16 = 6;
const TRANSFER_PAGES: u16 = 7;
const GPA_DIRECT: u16 = 9;
const COMPLETION: u16 = 11;

/// The host broke the ring: the channel is to be closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Corrupt {
    /// Offset outside the ring or not a multiple of 8.
    Offset(u32),
    /// Packet lengths contradict each other or the data in the ring.
    Length,
    /// Flags or a type that are not sent to a guest.
    Kind(u16),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// No space now: the packet needs so many bytes, see [`Sender::want`].
    Full(usize),
    /// Will not fit even in an empty ring.
    TooLong,
    Corrupt(Corrupt),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiveError {
    /// The buffer is smaller than the packet, which stays in the ring.
    Buffer(usize),
    Corrupt(Corrupt),
}

impl From<Corrupt> for SendError {
    fn from(e: Corrupt) -> Self {
        Self::Corrupt(e)
    }
}

impl From<Corrupt> for ReceiveError {
    fn from(e: Corrupt) -> Self {
        Self::Corrupt(e)
    }
}

#[derive(Clone, Copy)]
struct Ring<'a> {
    control: &'a Control,
    data: &'a [AtomicU64],
}

impl<'a> Ring<'a> {
    /// Whole pages and lengths that 32-bit offsets can hold.
    fn new(control: &'a Control, data: &'a [AtomicU64]) -> Option<Self> {
        let size = data.len() * 8;
        (size != 0 && size.is_multiple_of(PAGE) && size <= 1 << 30)
            .then_some(Self { control, data })
    }

    fn size(&self) -> usize {
        self.data.len() * 8
    }

    /// Offset written by the host.
    fn offset(&self, word: usize) -> Result<usize, Corrupt> {
        let value = self.control[word].load(SeqCst);
        let at = value as usize;
        if at < self.size() && at.is_multiple_of(8) {
            Ok(at)
        } else {
            Err(Corrupt::Offset(value))
        }
    }

    fn used(&self, write: usize, read: usize) -> usize {
        if write >= read {
            write - read
        } else {
            write + self.size() - read
        }
    }

    fn free(&self, write: usize, read: usize) -> usize {
        self.size() - 8 - self.used(write, read)
    }

    fn after(&self, at: usize, len: usize) -> usize {
        let next = at + len;
        if next >= self.size() {
            next - self.size()
        } else {
            next
        }
    }
}

/// Memory outside the ring for a packet of [`Kind::Direct`].
#[derive(Clone, Copy)]
pub struct Range<'a> {
    pub bytes: u32,
    /// Offset in the first frame.
    pub offset: u32,
    /// Frame numbers.
    pub frames: &'a [u64],
}

/// Outgoing packet.
#[derive(Clone, Copy)]
pub enum Kind<'a> {
    InBand,
    /// The host answers with a completion that carries the same transaction.
    Request,
    /// Answer to a request of the host.
    Completion,
    /// A request with data in guest memory.
    Direct(&'a [Range<'a>]),
}

/// Our end of the outgoing ring.
pub struct Sender<'a> {
    ring: Ring<'a>,
    /// Published `in`.
    committed: usize,
    next: usize,
}

impl<'a> Sender<'a> {
    /// Takes the pages of a channel that is not open yet, filled with zeros.
    /// `None` — `data` is not whole pages.
    pub fn new(control: &'a Control, data: &'a [AtomicU64]) -> Option<Self> {
        let ring = Ring::new(control, data)?;
        control[FEATURES].store(FEATURE_PENDING_SEND, SeqCst);
        Some(Self {
            ring,
            committed: 0,
            next: 0,
        })
    }

    /// Puts a packet into the ring; the host sees it after [`commit`].
    ///
    /// [`commit`]: Self::commit
    pub fn send(&mut self, kind: Kind, transaction: u64, payload: &[u8]) -> Result<(), SendError> {
        let (code, flags, ranges) = match kind {
            Kind::InBand => (IN_BAND, 0, None),
            Kind::Request => (IN_BAND, COMPLETION_REQUESTED, None),
            Kind::Completion => (COMPLETION, 0, None),
            Kind::Direct(ranges) => (GPA_DIRECT, COMPLETION_REQUESTED, Some(ranges)),
        };
        let mut header = DESCRIPTOR;
        if let Some(ranges) = ranges {
            header += 8 + ranges.iter().map(|r| 8 + r.frames.len() * 8).sum::<usize>();
        }
        let len = header + payload.len().next_multiple_of(8);
        let (Ok(header8), Ok(len8)) = (u16::try_from(header / 8), u16::try_from(len / 8)) else {
            return Err(SendError::TooLong);
        };
        let total = len + TRAILER;
        if total > self.ring.size() - 8 {
            return Err(SendError::TooLong);
        }
        if self.ring.free(self.next, self.ring.offset(OUT)?) < total {
            return Err(SendError::Full(total));
        }

        let start = self.next;
        self.word(
            u64::from(code)
                | u64::from(header8) << 16
                | u64::from(len8) << 32
                | u64::from(flags) << 48,
        );
        self.word(transaction);
        if let Some(ranges) = ranges {
            self.word((ranges.len() as u64) << 32);
            for range in ranges {
                self.word(u64::from(range.bytes) | u64::from(range.offset) << 32);
                for frame in range.frames {
                    self.word(*frame);
                }
            }
        }
        for chunk in payload.chunks(8) {
            let mut word = [0; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            self.word(u64::from_le_bytes(word));
        }
        self.word((start as u64) << 32);
        Ok(())
    }

    fn word(&mut self, word: u64) {
        self.ring.data[self.next / 8].store(word.to_le(), Relaxed);
        self.next = self.ring.after(self.next, 8);
    }

    /// Shows the packets to the host. `true` — the host is to be signalled: it
    /// had read everything and waits.
    #[must_use]
    pub fn commit(&mut self) -> bool {
        if self.next == self.committed {
            return false;
        }
        let before = core::mem::replace(&mut self.committed, self.next);
        let control = self.ring.control;
        control[IN].store(self.next as u32, SeqCst);
        control[INTERRUPT_MASK].load(SeqCst) == 0 && control[OUT].load(SeqCst) as usize == before
    }

    /// Bytes free for packets; see [`SendError::Full`] for what one takes.
    pub fn room(&self) -> Result<usize, Corrupt> {
        Ok(self.ring.free(self.next, self.ring.offset(OUT)?))
    }

    /// Asks the host for a signal when `bytes` (from [`SendError::Full`]) are
    /// free. `true` — they already are: send, do not wait.
    pub fn want(&self, bytes: usize) -> Result<bool, Corrupt> {
        self.ring.control[PENDING_SEND].store(bytes as u32, SeqCst);
        let ready = self.ring.free(self.next, self.ring.offset(OUT)?) >= bytes;
        if ready {
            self.unwant();
        }
        Ok(ready)
    }

    /// Takes the request of [`want`](Self::want) back.
    pub fn unwant(&self) {
        self.ring.control[PENDING_SEND].store(0, SeqCst);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Received<'b> {
    /// `transaction` — the host waits for a completion with this number.
    InBand { transaction: Option<u64> },
    /// Answer to our request. The number comes from the host: check that such
    /// a request is in flight.
    Completion { transaction: u64 },
    /// Network data: it lies in `ranges` of the buffer shared with the device.
    TransferPages {
        transaction: Option<u64>,
        set: u16,
        ranges: Ranges<'b>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet<'b> {
    pub kind: Received<'b>,
    /// Padded to a multiple of 8 bytes.
    pub payload: &'b [u8],
}

/// Pairs of length and offset in the shared buffer, not checked against its
/// size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ranges<'b>(&'b [u8]);

impl Iterator for Ranges<'_> {
    type Item = (u32, u32);

    fn next(&mut self) -> Option<(u32, u32)> {
        let range = (u32_at(self.0, 0)?, u32_at(self.0, 4)?);
        self.0 = &self.0[8..];
        Some(range)
    }
}

/// Our end of the incoming ring.
pub struct Receiver<'a> {
    ring: Ring<'a>,
    /// Published `out`.
    committed: usize,
    next: usize,
}

impl<'a> Receiver<'a> {
    /// Takes the pages of a channel that is not open yet, filled with zeros.
    /// `None` — `data` is not whole pages.
    pub fn new(control: &'a Control, data: &'a [AtomicU64]) -> Option<Self> {
        Some(Self {
            ring: Ring::new(control, data)?,
            committed: 0,
            next: 0,
        })
    }

    /// Copies the next packet to `buffer` and parses the copy. `None` — the
    /// ring is empty. The host may reuse the space after [`commit`].
    ///
    /// [`commit`]: Self::commit
    pub fn receive<'b>(
        &mut self,
        buffer: &'b mut [u8],
    ) -> Result<Option<Packet<'b>>, ReceiveError> {
        let used = self.ring.used(self.ring.offset(IN)?, self.next);
        if used == 0 {
            return Ok(None);
        }
        if used < DESCRIPTOR + TRAILER {
            return Err(Corrupt::Length.into());
        }
        // Read once: the lengths checked here are the ones used below.
        let descriptor = self.word(0);
        let part = |i: u32| (descriptor >> (16 * i)) as u16;
        let (code, flags) = (part(0), part(3));
        let (header, len) = (usize::from(part(1)) * 8, usize::from(part(2)) * 8);
        if header < DESCRIPTOR || len < header || used < len + TRAILER {
            return Err(Corrupt::Length.into());
        }
        if flags & !COMPLETION_REQUESTED != 0 {
            return Err(Corrupt::Kind(flags).into());
        }
        let buffer = buffer.get_mut(..len).ok_or(ReceiveError::Buffer(len))?;
        for (i, chunk) in buffer.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            *chunk = self.word(i).to_le_bytes();
        }
        let (head, payload) = buffer.split_at(header);
        let number = crate::array(head, 8)
            .map(u64::from_le_bytes)
            .ok_or(Corrupt::Length)?;
        let transaction = (flags & COMPLETION_REQUESTED != 0).then_some(number);
        let kind = match code {
            IN_BAND => Received::InBand { transaction },
            COMPLETION => Received::Completion {
                transaction: number,
            },
            TRANSFER_PAGES => {
                let set = crate::u16_at(head, 16).ok_or(Corrupt::Length)?;
                let count = u32_at(head, 20).ok_or(Corrupt::Length)? as usize;
                let list = count
                    .checked_mul(8)
                    .and_then(|bytes| head[24..].get(..bytes))
                    .ok_or(Corrupt::Length)?;
                Received::TransferPages {
                    transaction,
                    set,
                    ranges: Ranges(list),
                }
            }
            _ => return Err(Corrupt::Kind(code).into()),
        };
        self.next = self.ring.after(self.next, len + TRAILER);
        Ok(Some(Packet { kind, payload }))
    }

    /// Something is to be received: a packet or a broken offset.
    pub fn ready(&self) -> bool {
        self.ring.control[IN].load(SeqCst) as usize != self.next
    }

    fn word(&self, i: usize) -> u64 {
        u64::from_le(self.ring.data[self.ring.after(self.next, i * 8) / 8].load(Relaxed))
    }

    /// Gives the space of received packets back. `true` — the host is to be
    /// signalled: it waits for as much space as there is now.
    #[must_use]
    pub fn commit(&mut self) -> bool {
        if self.next == self.committed {
            return false;
        }
        let before = core::mem::replace(&mut self.committed, self.next);
        let control = self.ring.control;
        control[OUT].store(self.next as u32, SeqCst);
        // Some hosts ask for one byte less than the ring: not a multiple of 8.
        let wanted = control[PENDING_SEND].load(SeqCst) as usize & !7;
        if wanted == 0 {
            return false;
        }
        match self.ring.offset(IN) {
            Ok(write) => {
                self.ring.free(write, before) < wanted && self.ring.free(write, self.next) >= wanted
            }
            // The next `receive` reports it.
            Err(_) => false,
        }
    }

    /// No signals from the host while we read by polling.
    pub fn mask(&self) {
        self.ring.control[INTERRUPT_MASK].store(1, SeqCst);
    }

    /// Asks for signals again. `true` — there is something to read already,
    /// and no signal may come about it.
    #[must_use]
    pub fn unmask(&self) -> bool {
        self.ring.control[INTERRUPT_MASK].store(0, SeqCst);
        self.ready()
    }
}
