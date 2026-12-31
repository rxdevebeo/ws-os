//! Microsoft Azure Network Adapter (MANA): the network card that newer Azure
//! machines get on their own PCI bus.
//!
//! The card has one mechanism for everything: work queues that name memory,
//! completion queues, and event queues that raise interrupts ([`queue`]). The
//! first set of queues carries commands ([`control`]); the commands create the
//! queues for frames ([`port`]).
//!
//! The crate does not touch the hardware: the kernel gives it registers and
//! memory through [`Card`] and [`Memory`]. Numbers from the card are checked
//! before use.
#![no_std]

extern crate alloc;

pub mod command;
pub mod control;
pub mod port;
pub mod queue;
pub mod registers;

pub const VENDOR: u16 = 0x1414;
pub const DEVICE: u16 = 0x00ba;
pub const PAGE: usize = 4096;

pub type Failure = &'static str;

/// Memory shared with the card: whole pages in a row, zeroed at first. The card
/// writes to it at any time.
pub trait Memory {
    /// Address for the card.
    fn phys(&self) -> u64;
    /// Size in bytes.
    fn size(&self) -> usize;
    /// The 8-byte word at `8 * index`.
    fn load(&self, index: usize) -> u64;
    fn store(&self, index: usize, value: u64);
}

/// Registers of the card, memory for it and time.
pub trait Card {
    type Memory: Memory;
    fn memory(&self, pages: usize) -> Option<Self::Memory>;
    /// Bytes behind the first register of PCI.
    fn size(&self) -> u64;
    fn read(&self, at: u64) -> u32;
    fn write(&self, at: u64, value: u32);
    /// Rings a doorbell. Everything stored to memory before is visible to the
    /// card first.
    fn ring(&self, at: u64, value: u64);
    fn now_ms(&self) -> u64;
    /// Lets others work before the next look at the card.
    fn pause(&self) -> impl Future<Output = ()> + Send;
}
