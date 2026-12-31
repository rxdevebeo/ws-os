//! Registers behind the first register of PCI and the messages in the small
//! memory of the card. They only bring up the command queues.

use crate::{Card, Failure, PAGE};

/// Bytes of the shared memory; its last word is the header of a message.
const SHARED: u64 = 32;
const HEADER: u64 = SHARED - 4;

const ESTABLISH: u32 = 1;
const DESTROY: u32 = 2;
const RESPONSE: u32 = 1 << 7;
/// The other side has not taken or answered the message yet.
const CARD_OWNS: u32 = 1 << 31;
/// What a removed device answers to every read.
const GONE: u32 = u32::MAX;

/// Where things are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Map {
    pub version: u32,
    doorbells: u64,
    doorbell_page: u64,
    shared: u64,
    size: u64,
}

impl Map {
    pub fn read(card: &impl Card) -> Result<Self, Failure> {
        let size = card.size();
        if size < 40 {
            return Err("the card has too few registers");
        }
        let wide = |at| u64::from(card.read(at)) | u64::from(card.read(at + 4)) << 32;
        let version = card.read(0);
        if version == GONE {
            return Err("the card does not answer");
        }
        let map = Self {
            version,
            doorbells: wide(8),
            doorbell_page: (card.read(16) & 0xffff).into(),
            shared: wide(24),
            size,
        };
        let fits =
            |at: u64, len| at.is_multiple_of(8) && at.checked_add(len).is_some_and(|e| e <= size);
        if card.read(32) & 0xffff != SHARED as u32 || !fits(map.shared, SHARED) {
            return Err("the shared memory of the card is not where it should be");
        }
        if map.doorbell_page < PAGE as u64
            || !map.doorbell_page.is_power_of_two()
            || !fits(map.doorbells, map.doorbell_page)
        {
            return Err("the doorbells of the card are not where they should be");
        }
        Ok(map)
    }

    /// Place of doorbell page `number`.
    pub fn doorbell(&self, number: u32) -> Result<u64, Failure> {
        let at = u64::from(number) * self.doorbell_page + self.doorbells;
        if at + self.doorbell_page > self.size {
            return Err("the card named a doorbell it does not have");
        }
        Ok(at)
    }

    /// Waits until the card gives the shared memory back; the header in it.
    async fn owned(&self, card: &impl Card, timeout_ms: u64) -> Result<u32, Failure> {
        let until = card.now_ms() + timeout_ms;
        loop {
            let header = card.read(self.shared + HEADER);
            if header == GONE {
                return Err("the card does not answer");
            }
            if header & CARD_OWNS == 0 {
                return Ok(header);
            }
            if card.now_ms() > until {
                return Err("no answer in the shared memory of the card");
            }
            card.pause().await;
        }
    }

    async fn message(&self, card: &impl Card, kind: u32, timeout_ms: u64) -> Result<(), Failure> {
        card.write(self.shared + HEADER, kind);
        // The card takes the memory at the write, so an answer is a new one.
        let header = self.owned(card, timeout_ms).await?;
        if header & 7 != kind || header & RESPONSE == 0 {
            return Err("strange answer in the shared memory of the card");
        }
        if header >> 8 & 0xff != 0 {
            return Err("the card refused the command queues");
        }
        Ok(())
    }

    /// Gives the card four pages: events, completions, receiving, sending. The
    /// first interrupt is theirs.
    pub async fn establish(
        &self,
        card: &impl Card,
        pages: [u64; 4],
        timeout_ms: u64,
    ) -> Result<(), Failure> {
        self.owned(card, timeout_ms).await?;
        let mut bytes = [0; SHARED as usize];
        let mut high = 0u16;
        for (i, page) in pages.into_iter().enumerate() {
            let number = page / PAGE as u64;
            bytes[6 * i..6 * i + 6].copy_from_slice(&number.to_le_bytes()[..6]);
            high |= ((number >> 48) as u16 & 0xf) << (4 * i);
        }
        bytes[24..26].copy_from_slice(&high.to_le_bytes());
        for (i, word) in bytes[..HEADER as usize].as_chunks().0.iter().enumerate() {
            card.write(self.shared + 4 * i as u64, u32::from_le_bytes(*word));
        }
        self.message(card, ESTABLISH, timeout_ms).await
    }

    /// Takes the pages back: the card does not touch them any more.
    pub async fn destroy(&self, card: &impl Card, timeout_ms: u64) -> Result<(), Failure> {
        self.owned(card, timeout_ms).await?;
        self.message(card, DESTROY, timeout_ms).await
    }
}
