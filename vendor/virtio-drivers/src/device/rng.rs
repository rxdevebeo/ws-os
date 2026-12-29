//! Driver for VirtIO random number generator devices.
use super::common::Feature;
use crate::{
    Error, Hal, Result,
    queue::VirtQueue,
    transport::{InterruptStatus, Transport},
};

// VirtioRNG only uses one queue
const QUEUE_IDX: u16 = 0;
const QUEUE_SIZE: usize = 8;
const SUPPORTED_FEATURES: Feature = Feature::RING_INDIRECT_DESC
    .union(Feature::RING_EVENT_IDX)
    .union(Feature::VERSION_1);

/// Driver for a VirtIO random number generator device.
pub struct VirtIORng<H: Hal, T: Transport> {
    transport: T,
    queue: VirtQueue<H, QUEUE_SIZE>,
}

impl<H: Hal, T: Transport> VirtIORng<H, T> {
    /// Create a new driver with the given transport.
    pub fn new(mut transport: T) -> Result<Self> {
        let feat = transport.begin_init(SUPPORTED_FEATURES)?;
        let queue = VirtQueue::new(
            &mut transport,
            QUEUE_IDX,
            feat.contains(Feature::RING_INDIRECT_DESC),
            feat.contains(Feature::RING_EVENT_IDX),
        )?;
        transport.finish_init();
        Ok(Self { transport, queue })
    }

    /// Request random bytes from the device to be stored into `dst`.
    ///
    /// WSOS: the caller decides how to wait. `wait` runs while there is no answer, `false` ends
    /// the wait for a device that does not answer. The error `NotReady` then means that the
    /// device may still write to `dst`: the buffer must never be used or freed again, which is
    /// why it is `'static`. The same holds for a future dropped before its end.
    pub async fn request_entropy(
        &mut self,
        dst: &'static mut [u8],
        mut wait: impl AsyncFnMut() -> bool,
    ) -> Result<(usize, &'static mut [u8])> {
        // SAFETY: `dst` is valid for good, and is not touched before the token is popped.
        let token = unsafe { self.queue.add(&[], &mut [&mut *dst]) }?;
        if self.queue.should_notify() {
            self.transport.notify(QUEUE_IDX);
        }
        while !self.queue.can_pop() {
            if !wait().await {
                return Err(Error::NotReady);
            }
        }
        // SAFETY: the same buffer as in `add` above.
        let num = unsafe { self.queue.pop_used(token, &[], &mut [&mut *dst]) }?;
        Ok((num as usize, dst))
    }

    /// Enable interrupts.
    pub fn enable_interrupts(&mut self) {
        self.queue.set_dev_notify(true);
    }

    /// Disable interrupts.
    pub fn disable_interrupts(&mut self) {
        self.queue.set_dev_notify(false);
    }

    /// Acknowledge interrupt.
    pub fn ack_interrupt(&mut self) -> InterruptStatus {
        self.transport.ack_interrupt()
    }
}

impl<H: Hal, T: Transport> Drop for VirtIORng<H, T> {
    fn drop(&mut self) {
        self.transport.queue_unset(QUEUE_IDX);
    }
}
