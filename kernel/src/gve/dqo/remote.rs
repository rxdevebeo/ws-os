//! Completion staging for the second queue pair, shared with the BSP.
//!
//! Only the completion rings are mapped here. The BSP retains ownership of
//! the packet buffers, submissions and network stack.

use super::{IRQ_PENDING, Pair, cq_ready, read_completion, wire};
use crate::sync::IrqMutex;
use alloc::collections::VecDeque;

const CAPACITY: usize = 64;
const IRQ_BUDGET: usize = 32;

type Tx = [u8; wire::TX_COMPLETION];
type Rx = [u8; wire::RX_COMPLETION];

struct CompletionQueue<const N: usize> {
    base: usize,
    mask: usize,
    generation_byte: usize,
    generation_bit: u8,
    head: usize,
    staged: VecDeque<[u8; N]>,
}

impl<const N: usize> CompletionQueue<N> {
    fn new(base: usize, mask: usize, generation_byte: usize, generation_bit: u8) -> Self {
        Self {
            base,
            mask,
            generation_byte,
            generation_bit,
            head: 0,
            staged: VecDeque::with_capacity(CAPACITY),
        }
    }

    fn ready(&self) -> bool {
        // SAFETY: Pair retains the allocated DMA region until this queue is detached.
        unsafe {
            cq_ready::<N>(
                self.base,
                self.mask,
                self.head,
                self.generation_byte,
                self.generation_bit,
            )
        }
    }

    fn read(&mut self) -> Option<[u8; N]> {
        if !self.ready() {
            return None;
        }
        // SAFETY: ready() observed publication of this descriptor.
        Some(unsafe { read_completion(self.base, self.mask, &mut self.head) })
    }

    fn take(&mut self) -> Option<[u8; N]> {
        self.staged.pop_front().or_else(|| self.read())
    }

    fn fetch(&mut self) -> usize {
        let mut fetched = 0;
        while fetched < IRQ_BUDGET && self.staged.len() < CAPACITY {
            let Some(descriptor) = self.read() else { break };
            self.staged.push_back(descriptor);
            fetched += 1;
        }
        fetched
    }
}

struct Remote {
    tx: CompletionQueue<{ wire::TX_COMPLETION }>,
    rx: CompletionQueue<{ wire::RX_COMPLETION }>,
}

static REMOTE: IrqMutex<Option<Remote>> = IrqMutex::new("gve-ap", None);

/// `false`: another card already uses the AP, and the BSP serves this pair itself.
pub(super) fn attach(pair: &Pair) -> bool {
    REMOTE.with(|remote| {
        if remote.is_some() {
            return false;
        }
        *remote = Some(Remote {
            tx: CompletionQueue::new(pair.tx_cq.ptr(0) as usize, pair.tx_mask, 1, 0x80),
            rx: CompletionQueue::new(pair.rx_cq.ptr(0) as usize, pair.rx_mask, 5, 0x40),
        });
        true
    })
}

/// Only the owner's rings: a second reset of a card that has already let the
/// AP go must not take it from another card.
pub(super) fn detach(pair: &Pair) {
    // Wait for any bounded AP fetch to finish before resetting or freeing the rings.
    REMOTE.with(|remote| {
        if remote
            .as_ref()
            .is_some_and(|remote| remote.rx.base == pair.rx_cq.ptr(0) as usize)
        {
            *remote = None;
        }
    });
}

pub(super) fn rx_ready() -> bool {
    REMOTE.with(|remote| {
        remote
            .as_ref()
            .is_some_and(|remote| !remote.rx.staged.is_empty() || remote.rx.ready())
    })
}

pub(super) fn rx() -> Option<Rx> {
    REMOTE.with(|remote| remote.as_mut()?.rx.take())
}

pub(super) fn tx() -> Option<Tx> {
    REMOTE.with(|remote| remote.as_mut()?.tx.take())
}

pub fn interrupt() {
    crate::metrics::GVE_IRQS.inc();
    // The AP must acknowledge even if the BSP already owns the completion lock.
    // The BSP can consume the DMA queue directly and re-arms notifications.
    if let Some(mut guard) = REMOTE.try_lock()
        && let Some(remote) = guard.as_mut()
    {
        crate::metrics::GVE_AP_RX_COMPLETIONS.add(remote.rx.fetch() as u64);
        crate::metrics::GVE_AP_TX_COMPLETIONS.add(remote.tx.fetch() as u64);
    }
    IRQ_PENDING.interrupt();
    crate::smp::notify_bsp();
}
