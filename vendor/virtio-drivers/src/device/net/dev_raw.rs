use super::{Config, EthernetAddress, Features, VirtioNetHdr, VirtioNetHdrLegacy};
use super::{MIN_BUFFER_LEN, MTU_RANGE, QUEUE_RECEIVE, QUEUE_TRANSMIT, SUPPORTED_FEATURES};
use crate::config::read_config;
use crate::hal::Hal;
use crate::queue::VirtQueue;
use crate::transport::{DeviceStatus, InterruptStatus, Transport};
use crate::{Error, Result};
use core::mem::size_of;
use log::{debug, info, warn};
use zerocopy::IntoBytes;

/// Raw driver for a VirtIO network device.
///
/// This is a raw version of the VirtIONet driver. It provides non-blocking
/// methods for transmitting and receiving raw slices, without the buffer
/// management. For more higher-level functions such as receive buffer backing,
/// see [`VirtIONet`].
///
/// [`VirtIONet`]: super::VirtIONet
pub struct VirtIONetRaw<H: Hal, T: Transport, const QUEUE_SIZE: usize> {
    transport: T,
    mac: EthernetAddress,
    recv_queue: VirtQueue<H, QUEUE_SIZE>,
    send_queue: VirtQueue<H, QUEUE_SIZE>,
    /// Whether `num_buffers` is missing in the `virtio_net_hdr` struct.
    pub(crate) legacy_header: bool,
    /// WSOS: the header of a sent frame needs a descriptor of its own: a legacy device without
    /// `ANY_LAYOUT` (virtio 1.2, 5.1.6.6.1). Received frames need not: Linux gives such devices
    /// one buffer, too.
    split_header: bool,
    /// WSOS: the device takes partial checksums (`CSUM`) and TCPv4
    /// segmentation offload (`HOST_TSO4`), as negotiated.
    offload: (bool, bool),
    /// WSOS: TCPv6 segmentation offload (`HOST_TSO6`), as negotiated.
    segments_v6: bool,
    /// WSOS: the device may pass its checksum verdict on (`GUEST_CSUM`).
    guest_checksum: bool,
    /// WSOS: the MTU the device advises (`MTU`), whether negotiated or not.
    mtu: Option<u16>,
    /// WSOS: features offered and negotiated, for [`Self::reinit`].
    wanted: Features,
    negotiated: Features,
}

impl<H: Hal, T: Transport, const QUEUE_SIZE: usize> VirtIONetRaw<H, T, QUEUE_SIZE> {
    /// Create a new VirtIO-Net driver.
    pub fn new(transport: T) -> Result<Self> {
        Self::new_with_offload(transport, false, false)
    }

    /// WSOS: as [`Self::new`], and with `offload` also offers to take the
    /// device's `CSUM`, `HOST_TSO4` (see [`Self::offload`]) and `GUEST_CSUM`
    /// (see [`Self::guest_checksum`]). With `merge`, too, the device may pass
    /// on TCP segments it has joined, see [`Self::receive_merged`].
    pub fn new_with_offload(mut transport: T, offload: bool, merge: bool) -> Result<Self> {
        let mut wanted = if offload {
            SUPPORTED_FEATURES
                .union(Features::CSUM)
                .union(Features::HOST_TSO4)
                .union(Features::HOST_TSO6)
                .union(Features::GUEST_CSUM)
        } else {
            SUPPORTED_FEATURES
        };
        // Without merged buffers a joined frame needs a 64 KiB buffer in every
        // slot, and without `GUEST_CSUM` the device may not offer it at all.
        let merging = Features::GUEST_CSUM | Features::MRG_RXBUF;
        if merge && offload && transport.read_device_features() & merging.bits() == merging.bits() {
            wanted = wanted | merging | Features::GUEST_TSO4 | Features::GUEST_TSO6;
        }
        // The bit is reserved for devices with virtio 1.0.
        if transport.requires_legacy_layout() {
            wanted = wanted | Features::ANY_LAYOUT;
        }
        // The field may be read before the negotiation (virtio 1.2, 3.1.1), and it decides
        // whether to accept the feature: with it the driver has to receive packets of that size
        // and must not send larger ones (5.1.4.2).
        let mut mtu = None;
        if transport.read_device_features() & Features::MTU.bits() != 0 {
            let advised = transport.read_consistent(|| read_config!(transport, Config, mtu))?;
            if MTU_RANGE.contains(&advised) {
                wanted = wanted | Features::MTU;
            }
            mtu = Some(advised);
        }
        let negotiated_features = transport.begin_init(wanted)?;
        info!("negotiated_features {:?}", negotiated_features);

        // Read configuration space.
        let mac = transport.read_consistent(|| read_config!(transport, Config, mac))?;
        let status = read_config!(transport, Config, status)?;
        debug!("Got MAC={:02x?}, status={:?}", mac, status);

        let send_queue = VirtQueue::new(
            &mut transport,
            QUEUE_TRANSMIT,
            negotiated_features.contains(Features::RING_INDIRECT_DESC),
            negotiated_features.contains(Features::RING_EVENT_IDX),
        )?;
        let recv_queue = VirtQueue::new(
            &mut transport,
            QUEUE_RECEIVE,
            negotiated_features.contains(Features::RING_INDIRECT_DESC),
            negotiated_features.contains(Features::RING_EVENT_IDX),
        )?;

        transport.finish_init();

        Ok(VirtIONetRaw {
            transport,
            mac,
            recv_queue,
            send_queue,
            legacy_header: !negotiated_features.contains(Features::VERSION_1)
                && !negotiated_features.contains(Features::MRG_RXBUF),
            split_header: !negotiated_features.contains(Features::VERSION_1)
                && !negotiated_features.contains(Features::ANY_LAYOUT),
            offload: (
                negotiated_features.contains(Features::CSUM),
                negotiated_features.contains(Features::CSUM | Features::HOST_TSO4),
            ),
            segments_v6: negotiated_features.contains(Features::CSUM | Features::HOST_TSO6),
            guest_checksum: negotiated_features.contains(Features::GUEST_CSUM),
            mtu,
            wanted,
            negotiated: negotiated_features,
        })
    }

    /// WSOS: asks the device to reset. It is done, and no longer accesses any
    /// buffer, once [`Self::is_reset`] returns `true`.
    pub fn reset(&mut self) {
        self.transport.set_status(DeviceStatus::empty());
    }

    /// WSOS: see [`Self::reset`].
    pub fn is_reset(&self) -> bool {
        self.transport.get_status().is_empty()
    }

    /// WSOS: initialises the device again after a reset, with both queues
    /// empty. On an error the device has to be reset again.
    ///
    /// # Safety
    ///
    /// [`Self::is_reset`] must have returned `true` since [`Self::reset`].
    pub unsafe fn reinit(&mut self) -> Result {
        if self.transport.begin_init(self.wanted)? != self.negotiated {
            return Err(Error::Unsupported);
        }
        // SAFETY: The caller promises that the device has been reset.
        unsafe {
            self.send_queue.reinit(&mut self.transport)?;
            self.recv_queue.reinit(&mut self.transport)?;
        }
        self.transport.finish_init();
        Ok(())
    }

    /// WSOS: link state from the configuration space; `true` when the device
    /// does not report it (`STATUS`) or the read fails.
    /// All ones is what a PCI read returns once the device is unplugged.
    pub fn link_up(&self) -> bool {
        !self.negotiated.contains(Features::STATUS)
            || read_config!(self.transport, Config, status)
                .map_or(true, |s| s.contains(super::Status::LINK_UP) && s.bits() != 0xffff)
    }

    /// WSOS: the MTU the device advises, if it does. Outside [`MTU_RANGE`] the feature is not
    /// negotiated, and the value is only for the log.
    pub fn mtu(&self) -> Option<u16> {
        self.mtu
    }

    /// WSOS: negotiated offloads — partial checksums, TCPv4 segmentation.
    pub fn offload(&self) -> (bool, bool) {
        self.offload
    }

    /// WSOS: negotiated TCPv6 segmentation offload.
    pub fn segments_v6(&self) -> bool {
        self.segments_v6
    }

    /// WSOS: received headers may carry `NEEDS_CSUM` (the checksum is not
    /// complete) or `DATA_VALID` (the device has verified it).
    pub fn guest_checksum(&self) -> bool {
        self.guest_checksum
    }

    /// WSOS: a received frame may take several buffers: the header (in the
    /// first one only) has their number in `num_buffers`, the rest complete
    /// right after it, see [`Self::receive_complete_part`].
    pub fn receive_merged(&self) -> bool {
        self.negotiated.contains(Features::MRG_RXBUF)
    }

    /// Acknowledge interrupt.
    pub fn ack_interrupt(&mut self) -> InterruptStatus {
        self.transport.ack_interrupt()
    }

    /// Disable interrupts.
    pub fn disable_interrupts(&mut self) {
        self.send_queue.set_dev_notify(false);
        self.recv_queue.set_dev_notify(false);
    }

    /// Enable interrupts.
    pub fn enable_interrupts(&mut self) {
        self.send_queue.set_dev_notify(true);
        self.recv_queue.set_dev_notify(true);
    }

    /// WSOS: interrupts about received frames and, separately, about transmitted ones. The queue
    /// may already hold used buffers: check it after a `SeqCst` fence before sleeping.
    pub fn set_interrupts(&mut self, receive: bool, transmit: bool) {
        self.recv_queue.set_dev_notify(receive);
        self.send_queue.set_dev_notify(transmit);
    }

    /// Get MAC address.
    pub fn mac_address(&self) -> EthernetAddress {
        self.mac
    }

    /// Whether can send packet.
    pub fn can_send(&self) -> bool {
        self.send_queue.available_desc() >= 2
    }

    /// Whether the length of the receive buffer is valid.
    fn check_rx_buf_len(rx_buf: &[u8]) -> Result<()> {
        if rx_buf.len() < MIN_BUFFER_LEN {
            warn!("Receive buffer len {} is too small", rx_buf.len());
            Err(Error::InvalidParam)
        } else {
            Ok(())
        }
    }

    fn header_len(&self) -> usize {
        if self.legacy_header {
            size_of::<VirtioNetHdrLegacy>()
        } else {
            size_of::<VirtioNetHdr>()
        }
    }

    /// Whether the length of the transmit buffer is valid.
    fn check_tx_buf_len(&self, tx_buf: &[u8]) -> Result<()> {
        // WSOS: a descriptor may not be empty.
        if tx_buf.len() < self.header_len() + usize::from(self.split_header) {
            warn!("Transmit buffer len {} is too small", tx_buf.len());
            Err(Error::InvalidParam)
        } else {
            Ok(())
        }
    }

    /// Fill the header of the `buffer` with [`VirtioNetHdr`].
    ///
    /// If the `buffer` is not large enough, it returns [`Error::InvalidParam`].
    pub fn fill_buffer_header(&self, buffer: &mut [u8]) -> Result<usize> {
        macro_rules! fill {
            ($hdr:ty) => {{
                if buffer.len() < size_of::<$hdr>() {
                    return Err(Error::InvalidParam);
                }
                let header = <$hdr>::default();
                buffer[..size_of::<$hdr>()].copy_from_slice(header.as_bytes());
                Ok(size_of::<$hdr>())
            }};
        }
        if self.legacy_header {
            fill!(VirtioNetHdrLegacy)
        } else {
            fill!(VirtioNetHdr)
        }
    }

    /// Submits a request to transmit a buffer immediately without waiting for
    /// the transmission to complete.
    ///
    /// It will submit request to the VirtIO net device and return a token
    /// identifying the position of the first descriptor in the chain. If there
    /// are not enough descriptors to allocate, then it returns
    /// [`Error::QueueFull`].
    ///
    /// The caller needs to fill the `tx_buf` with a header by calling
    /// [`fill_buffer_header`] before transmission. Then it calls [`poll_transmit`]
    /// with the returned token to check whether the device has finished handling
    /// the request. Once it has, the caller must call [`transmit_complete`] with
    /// the same buffer before reading the result (transmitted length).
    ///
    /// # Safety
    ///
    /// `tx_buf` is still borrowed by the underlying VirtIO net device even after
    /// this method returns. Thus, it is the caller's responsibility to guarantee
    /// that they are not accessed before the request is completed in order to
    /// avoid data races.
    ///
    /// [`fill_buffer_header`]: Self::fill_buffer_header
    /// [`poll_transmit`]: Self::poll_transmit
    /// [`transmit_complete`]: Self::transmit_complete
    pub unsafe fn transmit_begin(&mut self, tx_buf: &[u8]) -> Result<u16> {
        self.check_tx_buf_len(tx_buf)?;
        let token = if self.split_header {
            let (header, frame) = tx_buf.split_at(self.header_len());
            // SAFETY: As below.
            unsafe { self.send_queue.add(&[header, frame], &mut [])? }
        } else {
            // SAFETY: The caller promises that `tx_buf` is not accessed before the request
            // completes.
            unsafe { self.send_queue.add(&[tx_buf], &mut [])? }
        };
        if self.send_queue.should_notify() {
            self.transport.notify(QUEUE_TRANSMIT);
        }
        Ok(token)
    }

    /// Fetches the token of the next completed transmission request from the
    /// used ring and returns it, without removing it from the used ring. If
    /// there are no pending completed requests it returns [`None`].
    pub fn poll_transmit(&mut self) -> Option<u16> {
        self.send_queue.peek_used()
    }

    /// Completes a transmission operation which was started by [`transmit_begin`].
    /// Returns number of bytes transmitted.
    ///
    /// # Safety
    ///
    /// The same buffer must be passed in again as was passed to
    /// [`transmit_begin`] when it returned the token.
    ///
    /// [`transmit_begin`]: Self::transmit_begin
    pub unsafe fn transmit_complete(&mut self, token: u16, tx_buf: &[u8]) -> Result<usize> {
        let len = if self.split_header {
            let (header, frame) = tx_buf
                .split_at_checked(self.header_len())
                .ok_or(Error::InvalidParam)?;
            // SAFETY: As below.
            unsafe { self.send_queue.pop_used(token, &[header, frame], &mut [])? }
        } else {
            // SAFETY: The caller promises that `tx_buf` is the same one passed to the
            // corresponding call to `transmit_begin`.
            unsafe { self.send_queue.pop_used(token, &[tx_buf], &mut [])? }
        };
        Ok(len as usize)
    }

    /// Submits a request to receive a buffer immediately without waiting for
    /// the reception to complete.
    ///
    /// It will submit request to the VirtIO net device and return a token
    /// identifying the position of the first descriptor in the chain. If there
    /// are not enough descriptors to allocate, then it returns
    /// [`Error::QueueFull`].
    ///
    /// The caller can then call [`poll_receive`] with the returned token to
    /// check whether the device has finished handling the request. Once it has,
    /// the caller must call [`receive_complete`] with the same buffer before
    /// reading the response.
    ///
    /// # Safety
    ///
    /// `rx_buf` is still borrowed by the underlying VirtIO net device even after
    /// this method returns. Thus, it is the caller's responsibility to guarantee
    /// that they are not accessed before the request is completed in order to
    /// avoid data races.
    ///
    /// [`poll_receive`]: Self::poll_receive
    /// [`receive_complete`]: Self::receive_complete
    pub unsafe fn receive_begin(&mut self, rx_buf: &mut [u8]) -> Result<u16> {
        Self::check_rx_buf_len(rx_buf)?;
        // SAFETY: The caller promises that `rx_buf` is not accessed before the request completes.
        let token = unsafe { self.recv_queue.add(&[], &mut [rx_buf])? };
        if self.recv_queue.should_notify() {
            self.transport.notify(QUEUE_RECEIVE);
        }
        Ok(token)
    }

    /// Fetches the token of the next completed reception request from the
    /// used ring and returns it, without removing it from the used ring. If
    /// there are no pending completed requests it returns [`None`].
    pub fn poll_receive(&self) -> Option<u16> {
        self.recv_queue.peek_used()
    }

    /// Completes a transmission operation which was started by [`receive_begin`].
    ///
    /// After completion, the `rx_buf` will contain a header followed by the
    /// received packet. It returns the length of the header and the length of
    /// the packet.
    ///
    /// # Safety
    ///
    /// The same buffer must be passed in again as was passed to
    /// [`receive_begin`] when it returned the token.
    ///
    /// [`receive_begin`]: Self::receive_begin
    pub unsafe fn receive_complete(
        &mut self,
        token: u16,
        rx_buf: &mut [u8],
    ) -> Result<(usize, usize)> {
        let room = rx_buf.len();
        // SAFETY: The caller promises that `rx_buf` is the same one passed to the corresponding
        // call to `receive_begin`.
        let len = unsafe { self.recv_queue.pop_used(token, &[], &mut [rx_buf])? } as usize;
        let hdr_size = self.header_len();
        // WSOS: the length comes from the device: not beyond the buffer either.
        let packet_len = len
            .checked_sub(hdr_size)
            .filter(|_| len <= room)
            .ok_or(Error::IoError)?;
        Ok((hdr_size, packet_len))
    }

    /// WSOS: as [`Self::receive_complete`], for a buffer of a merged frame
    /// after the first: it has no header. Returns the number of bytes in it.
    ///
    /// # Safety
    ///
    /// See [`Self::receive_complete`].
    pub unsafe fn receive_complete_part(&mut self, token: u16, rx_buf: &mut [u8]) -> Result<usize> {
        let room = rx_buf.len();
        // SAFETY: The caller promises that `rx_buf` is the one passed to `receive_begin`.
        let len = unsafe { self.recv_queue.pop_used(token, &[], &mut [rx_buf])? } as usize;
        // WSOS: the device names the length; past the buffer there is nothing.
        if len > room { Err(Error::IoError) } else { Ok(len) }
    }

    /// Sends a packet to the network, and blocks until the request completed.
    pub fn send(&mut self, tx_buf: &[u8]) -> Result {
        macro_rules! send {
            ($header:expr) => {{
                let header = $header;
                if tx_buf.is_empty() {
                    // Special case sending an empty packet, to avoid adding an empty buffer to the
                    // virtqueue.
                    self.send_queue.add_notify_wait_pop(
                        &[header.as_bytes()],
                        &mut [],
                        &mut self.transport,
                    )?;
                } else {
                    self.send_queue.add_notify_wait_pop(
                        &[header.as_bytes(), tx_buf],
                        &mut [],
                        &mut self.transport,
                    )?;
                }
            }};
        }
        if self.legacy_header {
            send!(VirtioNetHdrLegacy::default())
        } else {
            send!(VirtioNetHdr::default())
        };
        Ok(())
    }

    /// Blocks and waits for a packet to be received.
    ///
    /// After completion, the `rx_buf` will contain a header followed by the
    /// received packet. It returns the length of the header and the length of
    /// the packet.
    pub fn receive_wait(&mut self, rx_buf: &mut [u8]) -> Result<(usize, usize)> {
        // SAFETY: After calling `receive_begin`, `rx_buf` is not accessed
        // until calling `receive_complete` when the request is complete.
        let token = unsafe { self.receive_begin(rx_buf)? };
        while self.poll_receive().is_none() {
            core::hint::spin_loop();
        }
        // SAFETY: This `rx_buf` is the same one passed to `receive_begin`.
        unsafe { self.receive_complete(token, rx_buf) }
    }
}

impl<H: Hal, T: Transport, const QUEUE_SIZE: usize> Drop for VirtIONetRaw<H, T, QUEUE_SIZE> {
    fn drop(&mut self) {
        // Clear any pointers pointing to DMA regions, so the device doesn't try to access them
        // after they have been freed.
        self.transport.queue_unset(QUEUE_RECEIVE);
        self.transport.queue_unset(QUEUE_TRANSMIT);
    }
}
