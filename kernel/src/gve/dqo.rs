//! DQO/RDA Ethernet driver. Receive buffers are DMA-owned by this driver;
//! frames to send are read by the device from the adapter's buffers.

use super::{AdminQueue, DmaPage, PAGE, Registers, open_pci};
use crate::net::device::TSO;
use crate::net::nic::{RxChecksum, TxOffload};
use crate::{memory, pci, time};
use alloc::{collections::VecDeque, vec, vec::Vec};
use core::mem::ManuallyDrop;
use core::sync::atomic::{Ordering, fence};
use core::task::Poll;
use virtio_drivers::transport::pci::bus::{Command, ConfigurationAccess, DeviceFunction, PciRoot};
use wsos_gve::{self as gve, dqo as wire};

#[cfg(feature = "gve-ap")]
mod remote;
#[cfg(feature = "gve-ap")]
pub use remote::interrupt as interrupt_on_ap;

const BUFFERS: usize = crate::net::QUEUE_SIZE;
/// Receive buffers at least. Several far clients that upload at once send their
/// whole windows in one burst, and the device drops what has no buffer: there
/// are more of them where memory allows ([`rx_buffers`]). `WSOS_GVE_RX=N` at
/// build time sets the number (A/B runs).
const RX_BUFFERS: usize = match option_env!("WSOS_GVE_RX") {
    Some(s) => crate::smp::parse_u64(s) as usize,
    None => 960,
};
const _: () = assert!(RX_BUFFERS >= BUFFERS);

/// How many receive buffers the longest ring of `entries` gets: 1/256 of the
/// memory goes to them.
fn rx_buffers(entries: usize) -> usize {
    let batch = RSS_PAIRS * RX_REFILL_BATCH;
    let wanted = if option_env!("WSOS_GVE_RX").is_some() {
        RX_BUFFERS
    } else {
        let share = memory::usage().0 / 256 / wire::BUFFER as u64;
        RX_BUFFERS.max(share as usize)
    };
    wanted.min(entries - 1) / batch * batch
}

/// `gve-reset-test` built with `WSOS_GVE_FAULT_TEST=dead`: after the first
/// forced reset the card never comes back, and the machine has to reboot.
const STAYS_DEAD: bool = cfg!(feature = "gve-reset-test") && option_env!("WSOS_GVE_FAULT_TEST").is_some();
const GAP: usize = 4;
const TIMEOUT: u64 = 2_000_000;
/// So many frames of a queue may stay without a completion while the card
/// completes later ones; more of them reset it.
const MAX_LOST: usize = 8;
/// Pause between recovery steps; a register read costs microseconds.
const RECOVERY_POLL_US: u64 = 1_000;
/// A longer gap between two checks counts as this much waiting: the machine
/// itself stood still (a pause, a live migration), and the card with it.
const MAX_GAP_US: u64 = TIMEOUT / 5;
const STATUS_RESET: u32 = 1 << 1;
const RSS_PAIRS: usize = 2;
const RX_REFILL_BATCH: usize = 32;
const RSS_TABLE_OFFSET: usize = 64;

use core::sync::atomic::AtomicBool;
static IRQ_PENDING: gve::irq::Pending = gve::irq::Pending::new();
static RUNTIME_IRQS: AtomicBool = AtomicBool::new(false);

pub fn enable_runtime_irqs() {
    RUNTIME_IRQS.store(true, Ordering::Release);
}

pub fn interrupt() {
    crate::metrics::GVE_IRQS.inc();
    IRQ_PENDING.interrupt();
}

pub fn irq_pending() -> bool {
    IRQ_PENDING.any()
}

struct Region {
    phys: u64,
    frames: u64,
}

impl Region {
    fn alloc(bytes: usize) -> Result<Self, &'static str> {
        let frames = bytes.div_ceil(PAGE) as u64;
        let phys = memory::alloc_frames(frames).ok_or("no contiguous gVNIC DMA region")?;
        let region = Self { phys, frames };
        region.clear();
        Ok(region)
    }

    fn ptr(&self, offset: usize) -> *mut u8 {
        assert!(offset < self.frames as usize * PAGE);
        (memory::phys_to_virt(self.phys) as *mut u8).wrapping_add(offset)
    }

    fn clear(&self) {
        // SAFETY: allocated region, before device start or after reset acknowledgement.
        unsafe { self.ptr(0).write_bytes(0, self.frames as usize * PAGE) }
    }

    fn read_be32(&self, offset: usize) -> u32 {
        debug_assert_eq!(offset % 4, 0);
        // SAFETY: the caller has observed the completed AQ write into this region.
        u32::from_be(unsafe { self.ptr(offset).cast::<u32>().read_volatile() })
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        memory::free_frames(self.phys, self.frames);
    }
}

struct Dma {
    counters: Region,
    interrupts: Region,
    rx_buffers: Region,
}

impl Dma {
    fn alloc(counters: usize, notifications: usize, rx_count: usize) -> Result<Self, &'static str> {
        Ok(Self {
            counters: Region::alloc(counters * 4)?,
            interrupts: Region::alloc(notifications * wire::IRQ_STRIDE)?,
            rx_buffers: Region::alloc(rx_count * wire::BUFFER)?,
        })
    }
}

struct Rss {
    region: Region,
    entries: u16,
}

impl Rss {
    fn new(desc: &gve::Descriptor<'_>, dqo_features: u32) -> Option<Self> {
        let entries = if dqo_features & (1 << 7) != 0 {
            let option = desc.options().find(|opt| {
                opt.id == 0xe && opt.required_features == 0 && opt.payload.len() >= 8
            })?;
            let key_size = u16::from_be_bytes([option.payload[4], option.payload[5]]);
            if usize::from(key_size) != wire::RSS_KEY_SIZE {
                return None;
            }
            u16::from_be_bytes([option.payload[6], option.payload[7]])
        } else {
            wire::RSS_DEFAULT_TABLE
        };
        if usize::from(entries) < RSS_PAIRS || usize::from(entries) > (PAGE - RSS_TABLE_OFFSET) / 4
        {
            return None;
        }
        let mut key = [0; wire::RSS_KEY_SIZE];
        crate::rng::fill(&mut key).ok()?;
        let region = Region::alloc(PAGE).ok()?;
        // SAFETY: fresh private page containing the fixed-length key and checked table.
        unsafe {
            region.ptr(0).cast::<[u8; wire::RSS_KEY_SIZE]>().write(key);
            for index in 0..usize::from(entries) {
                region
                    .ptr(RSS_TABLE_OFFSET + 4 * index)
                    .cast::<u32>()
                    .write(((index % RSS_PAIRS) as u32).to_be());
            }
        }
        Some(Self { region, entries })
    }
}

struct InFlight {
    seq: usize,
    /// Zero after the frame was given up (`Pair::overdue`): its descriptors are
    /// free, but the buffer is not, the card may still read it.
    descriptors: usize,
    at: u64,
}

struct Pair {
    tx: Region,
    tx_cq: Region,
    rx: Region,
    rx_cq: Region,
    resources: Region,
    tx_db: usize,
    rx_db: usize,
    irq_doorbells: [usize; 2],
    tx_mask: usize,
    rx_mask: usize,
    tx_tail: usize,
    tx_retired: usize,
    /// The card has read the ring up to here: a frame that ends here completed.
    tx_read: usize,
    tx_cq_head: usize,
    tx_announced: usize,
    tx_slots: Vec<bool>,
    tx_flight: Vec<Option<InFlight>>,
    rx_tail: usize,
    rx_cq_head: usize,
    rx_announced: usize,
    rx_fragments: bool,
}

impl Pair {
    fn alloc(tx: usize, rx: usize) -> Result<Self, &'static str> {
        Ok(Self {
            tx: Region::alloc(tx * wire::TX)?,
            tx_cq: Region::alloc(tx * wire::TX_COMPLETION)?,
            rx: Region::alloc(rx * wire::RX)?,
            rx_cq: Region::alloc(rx * wire::RX_COMPLETION)?,
            resources: Region::alloc(PAGE)?,
            tx_db: 0,
            rx_db: 0,
            irq_doorbells: [0; 2],
            tx_mask: tx - 1,
            rx_mask: rx - 1,
            tx_tail: 0,
            tx_retired: 0,
            tx_read: 0,
            tx_cq_head: 0,
            tx_announced: 0,
            tx_slots: vec![false; tx],
            tx_flight: (0..BUFFERS).map(|_| None).collect(),
            rx_tail: 0,
            rx_cq_head: 0,
            rx_announced: 0,
            rx_fragments: false,
        })
    }

    fn reset(&mut self, tx_done: &mut VecDeque<usize>) {
        for (index, request) in self.tx_flight.iter_mut().enumerate() {
            if request.take().is_some() {
                tx_done.push_back(index);
            }
        }
        for region in [
            &self.tx,
            &self.tx_cq,
            &self.rx,
            &self.rx_cq,
            &self.resources,
        ] {
            region.clear();
        }
        self.tx_slots.fill(false);
        self.tx_tail = 0;
        self.tx_retired = 0;
        self.tx_read = 0;
        self.tx_cq_head = 0;
        self.tx_announced = 0;
        self.rx_tail = 0;
        self.rx_cq_head = 0;
        self.rx_announced = 0;
        self.rx_fragments = false;
    }

    fn rx_ready(&self) -> bool {
        // SAFETY: local queue, so the BSP owns its completion head.
        unsafe {
            cq_ready::<{ wire::RX_COMPLETION }>(
                self.rx_cq.ptr(0) as usize,
                self.rx_mask,
                self.rx_cq_head,
                5,
                0x40,
            )
        }
    }

    /// The card has filled every buffer it was given: it drops what comes next.
    fn rx_dry(&self) -> bool {
        let last = self.rx_announced.wrapping_sub(1);
        // SAFETY: a whole completion ring of this pair.
        self.rx_announced != 0
            && unsafe {
                cq_ready::<{ wire::RX_COMPLETION }>(
                    self.rx_cq.ptr(0) as usize,
                    self.rx_mask,
                    last,
                    5,
                    0x40,
                )
            }
    }

    /// Frees the ring from the descriptors of a frame.
    fn retire(&mut self, first: usize, descriptors: usize) {
        for offset in 0..descriptors {
            self.tx_slots[first.wrapping_add(offset) & self.tx_mask] = true;
        }
        while self.tx_tail != self.tx_retired && self.tx_slots[self.tx_retired & self.tx_mask] {
            self.tx_slots[self.tx_retired & self.tx_mask] = false;
            self.tx_retired = self.tx_retired.wrapping_add(1);
        }
    }

    /// Looks for frames without a completion for `TIMEOUT`; `true` means the
    /// card is stuck. A lost completion alone is not that: the card reads the
    /// ring in order, so a later frame that completed shows it at work. Such a
    /// frame only keeps its buffer, until its completion or a reset.
    fn overdue(&mut self, now: u64) -> bool {
        let mut lost = 0;
        for index in 0..self.tx_flight.len() {
            let Some(request) = &mut self.tx_flight[index] else {
                continue;
            };
            if request.descriptors > 0 {
                if now.saturating_sub(request.at) < TIMEOUT {
                    continue;
                }
                if request.seq >= self.tx_read {
                    return true;
                }
                let (first, count) = (request.seq, core::mem::take(&mut request.descriptors));
                self.retire(first, count);
                log!("gve", "WARNING: no completion for a sent frame, its buffer is set aside");
            }
            lost += 1;
        }
        lost > MAX_LOST
    }

    fn can_send(&self) -> bool {
        self.tx_tail.wrapping_sub(self.tx_retired) + wire::TX_MAX_DESCRIPTORS <= self.tx_mask - GAP
    }
}

pub struct GveNic {
    /// Its flag in `IRQ_PENDING`.
    card: usize,
    df: DeviceFunction,
    command: Command,
    regs: Registers,
    // Device-visible memory: released only by `Drop for GveNic`, after the
    // device acknowledged a reset (otherwise leaked, like a failed `open`).
    admin: ManuallyDrop<DmaPage>,
    info: ManuallyDrop<DmaPage>,
    dma: ManuallyDrop<Dma>,
    rss: Option<Rss>,
    mac: [u8; 6],
    mtu: usize,
    counters: u32,
    notifications: u32,
    doorbell_base: usize,
    doorbell_words: usize,
    msix: Option<crate::pci_msix::Msix>,
    /// MSI-X works and the device named valid doorbells for it.
    irqs: bool,
    irq_armed: bool,
    #[cfg(feature = "gve-ap")]
    remote_active: bool,
    pairs: Vec<Pair>,
    next_rx: usize,
    tx_done: VecDeque<usize>,
    rx_owned: Vec<bool>,
    rx_frame: Option<(usize, usize)>,
    /// The device verified the checksums of the last received frame.
    rx_csum_ok: bool,
    failed: bool,
    /// Когда очереди остановлены.
    failed_at: u64,
    retry_at: u64,
    recovery: Recovery,
    check_at: u64,
}

/// A command of the startup sequence; `usize` is the queue pair.
#[derive(Clone, Copy)]
enum Step {
    Verify,
    Resources,
    Rss,
    Tx(usize),
    Rx(usize),
}

/// Where the recovery of a failed device stands.
#[derive(Clone, Copy)]
enum Recovery {
    Idle,
    Resetting {
        deadline: u64,
    },
    Commands {
        step: Step,
        producer: u32,
        deadline: u64,
    },
}

impl Drop for GveNic {
    fn drop(&mut self) {
        // The frames go back to `alloc_frame` (page tables, user pages): the
        // device must stop writing to them first.
        if self.stop() {
            // SAFETY: dropped once, here; the device acknowledged the reset.
            unsafe {
                ManuallyDrop::drop(&mut self.dma);
                ManuallyDrop::drop(&mut self.info);
                ManuallyDrop::drop(&mut self.admin);
            }
        } else {
            log!("gve", "reset unconfirmed on drop; DMA memory leaked");
            core::mem::forget(core::mem::take(&mut self.pairs));
            // Таблица RSS — тоже память устройства (аудит 2026-12-16, L10).
            core::mem::forget(self.rss.take());
        }
    }
}

fn admin_ok(queue: &mut AdminQueue<'_>, command: gve::Command) -> Result<(), &'static str> {
    let status = queue.execute(command)?;
    accepted(&command, status)
}

fn accepted(command: &gve::Command, status: u32) -> Result<(), &'static str> {
    if status == gve::PASSED {
        Ok(())
    } else {
        log!(
            "gve",
            "AQ opcode {} rejected with {status:#010x}",
            command[3]
        );
        Err("gVNIC Admin Queue command rejected")
    }
}

/// The caller keeps the ring mapped and owns completion consumption.
unsafe fn cq_ready<const N: usize>(
    base: usize,
    mask: usize,
    head: usize,
    generation_byte: usize,
    generation_bit: u8,
) -> bool {
    let address = (base + (head & mask) * N + generation_byte) as *const u8;
    let generation = unsafe { address.read_volatile() } & generation_bit != 0;
    generation == (head & (mask + 1) == 0)
}

/// The caller observed the generation bit and owns the logical head.
unsafe fn read_completion<const N: usize>(base: usize, mask: usize, head: &mut usize) -> [u8; N] {
    fence(Ordering::Acquire);
    let address = (base + (*head & mask) * N) as *const [u8; N];
    let bytes = unsafe { address.read_volatile() };
    *head = head.wrapping_add(1);
    bytes
}

fn identify(queue: &mut AdminQueue<'_>, page: &DmaPage) -> Result<[u8; PAGE], &'static str> {
    page.clear();
    admin_ok(queue, gve::describe_device(page.0))?;
    // SAFETY: the Admin CQ confirms the DMA write completed.
    Ok(unsafe { page.ptr().cast::<[u8; PAGE]>().read_volatile() })
}

fn compatible(queue: &mut AdminQueue<'_>, page: &DmaPage) -> Result<(), &'static str> {
    write_driver_info(page);
    driver_accepted(queue.execute(gve::verify_driver(page.0))?)
}

/// The caller has no command using this page in flight.
fn write_driver_info(page: &DmaPage) {
    let mut info = gve::probe_driver_info();
    info[16..24].copy_from_slice(&wire::CAPABILITY.to_be_bytes());
    info[176..185].copy_from_slice(b"gve-dqo  ");
    // SAFETY: no DMA is in flight for this page.
    unsafe { page.ptr().cast::<[u8; gve::DRIVER_INFO_SIZE]>().write(info) };
}

fn driver_accepted(status: u32) -> Result<(), &'static str> {
    if status == gve::PASSED || status == gve::UNIMPLEMENTED {
        Ok(())
    } else {
        log!(
            "gve",
            "DQO driver compatibility check failed: {status:#010x}"
        );
        Err("gVNIC driver compatibility rejected")
    }
}

impl GveNic {
    /// `card` is the number of the card among the open ones.
    pub fn open(df: DeviceFunction, revision: u8, card: usize) -> Result<Self, &'static str> {
        if card >= gve::irq::CARDS {
            return Err("too many gVNIC cards");
        }
        let (regs, command) = open_pci(df, revision)?;
        let mut root = PciRoot::new(pci::PortCam);
        let (phys, size) = root
            .bar_info(df, 2)
            .ok()
            .flatten()
            .and_then(|bar| bar.memory_address_size())
            .ok_or("gVNIC BAR2 is not memory")?;
        if phys == 0 || !(4..=16 * 1024 * 1024).contains(&size) || phys.checked_add(size).is_none()
        {
            return Err("invalid gVNIC doorbell BAR");
        }
        let cap = root
            .capabilities(df)
            .take(48)
            .find(|cap| cap.id == 0x11)
            .ok_or("no gVNIC MSI-X capability for notification blocks")?;
        let vectors = ((pci::PortCam.read_word(df, cap.offset) >> 16) & 0x7ff) + 1;
        let notifications = (vectors.saturating_sub(1)) & !1;
        if notifications < 2 {
            return Err("too few gVNIC notification blocks");
        }
        let desired_pairs = if cfg!(feature = "gve-rss")
            && notifications / 2 >= RSS_PAIRS as u32
            && regs.read(super::MAX_TX_QUEUES) >= RSS_PAIRS as u32
            && regs.read(super::MAX_RX_QUEUES) >= RSS_PAIRS as u32
            && RX_BUFFERS.is_multiple_of(RSS_PAIRS * RX_REFILL_BATCH)
        {
            RSS_PAIRS
        } else {
            1
        };
        let doorbell_base = memory::map_mmio(phys, size) as usize;
        let admin = DmaPage::alloc()?;
        let info = DmaPage::alloc()?;
        let msix = Self::configure_msix(&mut root, df, &regs, notifications, desired_pairs);
        root.set_command(df, command | Command::BUS_MASTER);
        let result = regs.start(admin.0).and_then(|()| {
            let mut queue = AdminQueue {
                regs: &regs,
                page: &admin,
                producer: 0,
            };
            compatible(&mut queue, &info)?;
            identify(&mut queue, &info).map(|bytes| (bytes, queue.producer))
        });
        let (bytes, producer) = match result {
            Ok(result) => result,
            Err(error) => {
                let released = regs.reset();
                root.set_command(df, command);
                if let Some(msix) = msix {
                    msix.disable();
                }
                if !released {
                    core::mem::forget((admin, info));
                }
                return Err(error);
            }
        };
        // Keep dereferencing device memory behind the reset invariant even if validation fails.
        let dimensions = (|| {
            let desc = gve::Descriptor::parse(&bytes).map_err(|_| "invalid gVNIC descriptor")?;
            let Some(dqo) = desc.options().find(|option| {
                option.required_features == 0
                    && option.queue_format() == Some(gve::QueueFormat::DqoRda)
            }) else {
                return Err("gVNIC did not advertise supported DQO/RDA");
            };
            let features = u32::from_be_bytes(dqo.payload[..4].try_into().unwrap());
            let tx = usize::from(desc.tx_entries);
            let longest = usize::from(desc.rx_entries_max(features));
            if !longest.is_power_of_two() || !(2 * BUFFERS..=4096).contains(&longest) {
                return Err("unsupported gVNIC receive ring");
            }
            // Both queues of a pair refill in whole batches; the ring keeps a gap.
            let rx_count = rx_buffers(longest);
            // Only a device that said so takes another length than its own.
            let rx = (rx_count + 1)
                .next_power_of_two()
                .max(usize::from(desc.rx_entries));
            // A receive buffer holds one frame. In a VPC with MTU 8896 a C3
            // declares 1894 here and drops longer frames itself; a device that
            // declares more still works, with a smaller MTU: TCP peers learn it
            // from the MSS, and `rx_next` drops frames in several buffers.
            let mtu = usize::from(desc.mtu).min(wire::BUFFER - 14);
            if mtu < usize::from(desc.mtu) {
                log!("gve", "network MTU {}, using {mtu}", desc.mtu);
            }
            if !tx.is_power_of_two()
                || !(BUFFERS * 2 + GAP + 1..=4096).contains(&tx)
                || mtu < 576
                || desc.counters == 0
            {
                return Err("unsupported gVNIC queue geometry or MTU");
            }
            let dma = Dma::alloc(usize::from(desc.counters), notifications as usize, rx_count)?;
            let mut pairs = vec![Pair::alloc(tx, rx)?];
            let mut rss = None;
            if desired_pairs == RSS_PAIRS
                && let (Some(config), Ok(pair)) = (Rss::new(&desc, features), Pair::alloc(tx, rx))
            {
                pairs.push(pair);
                rss = Some(config);
            }
            Ok((
                tx,
                rx,
                rx_count,
                mtu,
                desc.mac,
                u32::from(desc.counters),
                dma,
                pairs,
                rss,
            ))
        })();
        let (tx, rx, rx_count, mtu, mac, counters, dma, pairs, rss) = match dimensions {
            Ok(value) => value,
            Err(error) => {
                let released = regs.reset();
                root.set_command(df, command);
                if let Some(msix) = msix {
                    msix.disable();
                }
                if !released {
                    core::mem::forget((admin, info));
                }
                return Err(error);
            }
        };
        let mut nic = Self {
            card,
            df,
            command,
            regs,
            admin: ManuallyDrop::new(admin),
            info: ManuallyDrop::new(info),
            dma: ManuallyDrop::new(dma),
            rss,
            mac,
            mtu,
            counters,
            notifications,
            doorbell_base,
            doorbell_words: size as usize / 4,
            msix,
            irqs: false,
            irq_armed: false,
            #[cfg(feature = "gve-ap")]
            remote_active: false,
            pairs,
            next_rx: 0,
            tx_done: VecDeque::with_capacity(BUFFERS),
            rx_owned: vec![false; rx_count],
            rx_frame: None,
            rx_csum_ok: false,
            failed: false,
            failed_at: 0,
            retry_at: 0,
            recovery: Recovery::Idle,
            check_at: 0,
        };
        if let Err(error) = nic.configure(producer) {
            if !nic.stop() {
                core::mem::forget(nic);
            } else {
                if let Some(msix) = nic.msix.take() {
                    msix.disable();
                }
            }
            return Err(error);
        }
        nic.prepare_irq_doorbells();
        let mode = nic.completion_mode();
        let pairs = nic.pairs.len();
        log!(
            "gve",
            "DQO/RDA, {mode}, MTU {mtu}, {pairs} TX/RX pairs, ring entries {tx}/{rx}"
        );
        Ok(nic)
    }

    /// Commands that bring the queues up, in order: compatibility, device
    /// resources, RSS, then TX and RX of each pair.
    fn startup_command(&self, step: Step) -> gve::Command {
        let dma = &self.dma;
        match step {
            Step::Verify => gve::verify_driver(self.info.0),
            Step::Resources => wire::configure(
                dma.counters.phys,
                dma.interrupts.phys,
                self.counters,
                self.notifications,
            ),
            Step::Rss => {
                let rss = self.rss.as_ref().expect("RSS step without RSS");
                wire::configure_rss(
                    rss.region.phys,
                    rss.region.phys + RSS_TABLE_OFFSET as u64,
                    rss.entries,
                )
            }
            Step::Tx(index) => {
                let (pair, id) = (&self.pairs[index], index as u32);
                wire::create_tx(
                    pair.resources.phys,
                    pair.tx.phys,
                    pair.tx_cq.phys,
                    (pair.tx_mask + 1) as u16,
                    id,
                    id,
                )
            }
            Step::Rx(index) => {
                let (pair, id) = (&self.pairs[index], index as u32);
                wire::create_rx(
                    pair.resources.phys + 64,
                    pair.rx.phys,
                    pair.rx_cq.phys,
                    (pair.rx_mask + 1) as u16,
                    id,
                    self.notifications / 2 + id,
                )
            }
        }
    }

    /// Applies the answer to `step`; returns the next one, `None` at the end.
    fn startup_answer(&mut self, step: Step, status: u32) -> Result<Option<Step>, &'static str> {
        match step {
            Step::Verify => {
                driver_accepted(status)?;
                Ok(Some(Step::Resources))
            }
            Step::Resources => {
                accepted(&self.startup_command(step), status)?;
                Ok(Some(if self.rss.is_some() {
                    Step::Rss
                } else {
                    Step::Tx(0)
                }))
            }
            Step::Rss => {
                if status != gve::PASSED {
                    log!("gve", "RSS rejected ({status:#010x}); using one pair");
                    // No queues have been created yet. A completed RSS request no longer
                    // owns the source DMA page.
                    self.rss = None;
                    self.pairs.truncate(1);
                }
                Ok(Some(Step::Tx(0)))
            }
            Step::Tx(index) => {
                accepted(&self.startup_command(step), status)?;
                Ok(Some(Step::Rx(index)))
            }
            Step::Rx(index) => {
                accepted(&self.startup_command(step), status)?;
                let (earlier, current) = self.pairs.split_at_mut(index);
                let pair = &mut current[0];
                pair.tx_db = pair.resources.read_be32(0) as usize;
                pair.rx_db = pair.resources.read_be32(64) as usize;
                if pair.tx_db == pair.rx_db
                    || [pair.tx_db, pair.rx_db].iter().any(|&db| {
                        db >= self.doorbell_words
                            || earlier.iter().any(|p| db == p.tx_db || db == p.rx_db)
                    })
                {
                    return Err("invalid gVNIC queue doorbell index");
                }
                Ok((index + 1 < self.pairs.len()).then_some(Step::Tx(index + 1)))
            }
        }
    }

    /// Sends `step` and returns the producer counter to wait for.
    fn submit(&self, step: Step, producer: u32) -> Result<u32, &'static str> {
        let mut queue = AdminQueue {
            regs: &self.regs,
            page: &self.admin,
            producer,
        };
        queue.submit(self.startup_command(step))?;
        Ok(queue.producer)
    }

    fn answer(&self, producer: u32) -> Option<u32> {
        AdminQueue {
            regs: &self.regs,
            page: &self.admin,
            producer,
        }
        .poll()
    }

    /// Startup while opening the device: waits in place.
    fn configure(&mut self, mut producer: u32) -> Result<(), &'static str> {
        let mut next = Some(Step::Resources);
        while let Some(step) = next {
            producer = self.submit(step, producer)?;
            let mut status = None;
            super::wait_until(|| {
                status = self.answer(producer);
                status.is_some()
            });
            next = self.startup_answer(step, status.ok_or("Admin Queue command timed out")?)?;
        }
        Ok(())
    }

    fn stop(&self) -> bool {
        self.mask_msix();
        #[cfg(feature = "gve-ap")]
        if self.remote_active {
            remote::detach(&self.pairs[1]);
        }
        let released = self.regs.reset();
        PciRoot::new(pci::PortCam).set_command(self.df, self.command);
        released
    }

    fn fault(&mut self, why: &str) {
        if !self.failed {
            self.mask_msix();
            log!("gve", "{why}; queues paused");
            self.failed = true;
            self.failed_at = time::uptime_us();
            self.retry_at = self.failed_at + 1_000_000;
        }
    }

    /// One step of the recovery; `Ready` when the queues run again. The caller
    /// holds the network lock with interrupts off, so the waits for the device
    /// (seconds when it is in trouble) are spread over many calls. One stall
    /// stays: the hypervisor runs `CONFIGURE_DEVICE_RESOURCES` inside the
    /// doorbell write and stops this CPU for 120-270 ms (measured on GCE C3).
    fn recover(&mut self) -> Poll<Result<(), &'static str>> {
        let now = time::uptime_us();
        match self.recovery {
            Recovery::Idle => {
                self.mask_msix();
                #[cfg(feature = "gve-ap")]
                if core::mem::take(&mut self.remote_active) {
                    remote::detach(&self.pairs[1]);
                }
                self.regs.request_reset();
                self.recovery = Recovery::Resetting {
                    deadline: now + super::TIMEOUT_US,
                };
                Poll::Pending
            }
            Recovery::Resetting { deadline } => {
                if !self.regs.is_reset() || STAYS_DEAD {
                    if now < deadline {
                        return Poll::Pending;
                    }
                    PciRoot::new(pci::PortCam).set_command(self.df, self.command);
                    return Poll::Ready(Err("gVNIC reset unconfirmed"));
                }
                self.restart()?;
                self.command_step(Step::Verify, 0)
            }
            Recovery::Commands {
                step,
                producer,
                deadline,
            } => {
                let Some(status) = self.answer(producer) else {
                    return if now < deadline {
                        Poll::Pending
                    } else {
                        Poll::Ready(Err("Admin Queue command timed out"))
                    };
                };
                if let Some(next) = self.startup_answer(step, status)? {
                    return self.command_step(next, producer);
                }
                self.prepare_irq_doorbells();
                for index in 0..self.rx_owned.len() {
                    if self.rx_owned[index] {
                        self.post_rx(index);
                    }
                }
                Poll::Ready(Ok(()))
            }
        }
    }

    fn command_step(&mut self, step: Step, producer: u32) -> Poll<Result<(), &'static str>> {
        self.recovery = Recovery::Commands {
            step,
            producer: self.submit(step, producer)?,
            deadline: time::uptime_us() + super::TIMEOUT_US,
        };
        Poll::Pending
    }

    /// The device confirmed the reset: clean memory and a new Admin Queue.
    fn restart(&mut self) -> Result<(), &'static str> {
        let mut root = PciRoot::new(pci::PortCam);
        root.set_command(self.df, self.command);
        self.admin.clear();
        self.dma.counters.clear();
        self.dma.interrupts.clear();
        for pair in &mut self.pairs {
            pair.reset(&mut self.tx_done);
        }
        self.next_rx = 0;
        // The table stays mapped: a card that keeps resetting takes no more addresses.
        if let Some(msix) = &self.msix {
            let entries = Self::msix_entries(self.notifications);
            msix.program(&entries[..2 * self.pairs.len()], crate::apic::GVE_VECTOR);
        }
        root.set_command(self.df, self.command | Command::BUS_MASTER);
        self.regs.start(self.admin.0)?;
        write_driver_info(&self.info);
        Ok(())
    }

    fn completion_mode(&self) -> &'static str {
        if self.irqs { "MSI-X" } else { "polling" }
    }

    fn mask_msix(&self) {
        if let Some(msix) = &self.msix {
            msix.mask(true);
        }
        IRQ_PENDING.disarm(self.card);
    }

    fn configure_msix(
        root: &mut PciRoot<pci::PortCam>,
        df: DeviceFunction,
        regs: &Registers,
        notifications: u32,
        pairs: usize,
    ) -> Option<crate::pci_msix::Msix> {
        // PCI BAR sizing may interrupt DMA. Configure MSI-X before starting AQ.
        crate::pci_msix::Msix::configure(
            root,
            df,
            regs.bar,
            super::BAR0_REGISTERS,
            &Self::msix_entries(notifications)[..2 * pairs],
            crate::apic::GVE_VECTOR,
        )
    }

    /// Notification block and MSI address: TX and RX of the first pair, then of the second.
    fn msix_entries(notifications: u32) -> [(u16, u32); 2 * RSS_PAIRS] {
        let bsp = crate::apic::msi_address();
        #[cfg(feature = "gve-ap")]
        let second = crate::smp::first_ap_msi_address().unwrap_or(bsp);
        #[cfg(not(feature = "gve-ap"))]
        let second = bsp;
        [
            (0, bsp),
            ((notifications / 2) as u16, bsp),
            (1, second),
            ((notifications / 2 + 1) as u16, second),
        ]
    }

    fn prepare_irq_doorbells(&mut self) {
        self.irq_armed = false;
        self.irqs = false;
        #[cfg(feature = "gve-ap")]
        {
            self.remote_active = false;
        }
        let Some(msix) = &self.msix else {
            return;
        };
        // CONFIGURE_DEVICE_RESOURCES returns a BE doorbell index per notification block.
        let mut seen = [usize::MAX; RSS_PAIRS * 2];
        let mut valid = true;
        for (id, pair) in self.pairs.iter_mut().enumerate() {
            let entries = [id, self.notifications as usize / 2 + id];
            for (direction, entry) in entries.into_iter().enumerate() {
                let index = self.dma.interrupts.read_be32(entry * wire::IRQ_STRIDE) as usize;
                valid &= index < self.doorbell_words && !seen.contains(&index);
                seen[2 * id + direction] = index;
                pair.irq_doorbells[direction] = index;
            }
        }
        if !valid
            || self
                .pairs
                .iter()
                .any(|pair| seen.contains(&pair.tx_db) || seen.contains(&pair.rx_db))
        {
            msix.disable();
            log!("gve", "WARNING: invalid DQO interrupt doorbells; polling, an idle machine answers late");
            return;
        }
        self.irqs = true;
        #[cfg(feature = "gve-ap")]
        if self.pairs.len() == RSS_PAIRS
            && crate::smp::first_ap_msi_address().is_some()
            && remote::attach(&self.pairs[1])
        {
            self.remote_active = true;
            log!(
                "gve",
                "queue pair 1 delivers MSI-X and stages completions on an AP"
            );
        }
    }

    /// An interrupt ends the sleep of the BSP: every queue has its
    /// notifications on, and one that has already come is in `IRQ_PENDING`.
    /// With a pair on an AP it is the AP that gets the interrupt, and the BSP
    /// waits for its word.
    pub fn wakes(&self) -> bool {
        #[cfg(feature = "gve-ap")]
        if self.remote_active {
            return false;
        }
        self.irq_armed && !self.failed
    }

    fn rearm_msix(&mut self) {
        if !self.irqs {
            return;
        }
        if !self.irq_armed {
            // The executor enables IRQs after DHCP. The network lock masks IRQs
            // locally, including during normal executor polls.
            if RUNTIME_IRQS.load(Ordering::Acquire) {
                IRQ_PENDING.arm(self.card);
                // Intervals are in 2 us units, beginning at bit 5.
                for pair in &self.pairs {
                    Self::ring(self.doorbell_base, pair.irq_doorbells[0], 1 | (25 << 5));
                    Self::ring(self.doorbell_base, pair.irq_doorbells[1], 1 | (10 << 5));
                }
                self.irq_armed = true;
            }
            return;
        }
        if !IRQ_PENDING.raised(self.card) {
            return;
        }
        self.drain_tx();
        if self.failed {
            return;
        }
        // The flag goes down before the rings are checked: a frame that an interrupt on another CPU
        // stages after the check raises it again.
        if IRQ_PENDING.take(self.card) {
            if self.rx_ready() {
                IRQ_PENDING.put(self.card);
                return;
            }
            // Preserve the programmed interval and let the device deliver any
            // notification that arrived while the interrupt was masked.
            for pair in &self.pairs {
                for doorbell in pair.irq_doorbells {
                    Self::ring(self.doorbell_base, doorbell, 1 | (3 << 3));
                }
            }
        }
    }

    fn ring(base: usize, index: usize, tail: usize) {
        fence(Ordering::Release);
        // SAFETY: indices were checked against BAR2 size; DQO doorbells are LE.
        unsafe { ((base + index * 4) as *mut u32).write_volatile((tail as u32).to_le()) }
    }

    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }
    pub fn mtu(&self) -> usize {
        self.mtu
    }
    /// DQO has no feature bits for these: every device of the format computes
    /// TCP checksums (IPv6 too) and cuts frames.
    pub fn offload(&self) -> (bool, bool) {
        (TSO, TSO)
    }
    pub fn rx_checksum(&self) -> RxChecksum {
        if self.rx_csum_ok {
            RxChecksum::TcpOk
        } else {
            RxChecksum::Unknown
        }
    }
    pub fn tx_headroom(&self) -> usize {
        0
    }

    fn post_rx(&mut self, index: usize) {
        let offset = index * wire::BUFFER;
        let desc = wire::rx(self.dma.rx_buffers.phys + offset as u64, index as u16);
        let id = index & (self.pairs.len() - 1);
        let pair = &mut self.pairs[id];
        let slot = (pair.rx_tail & pair.rx_mask) * wire::RX;
        // SAFETY: the adapter posts at most rx_count IDs, fewer than ring entries.
        unsafe { pair.rx.ptr(slot).cast::<[u8; wire::RX]>().write(desc) };
        pair.rx_tail = pair.rx_tail.wrapping_add(1);
    }

    /// How many buffers the adapter gives the device.
    pub fn rx_count(&self) -> usize {
        self.rx_owned.len()
    }

    pub unsafe fn rx_post(&mut self, index: usize, _buf: &mut [u8]) {
        debug_assert!(!self.rx_owned[index]);
        self.rx_owned[index] = true;
        if !self.failed {
            self.post_rx(index);
        }
    }

    pub fn rx_ready(&self) -> bool {
        !self.failed && (0..self.pairs.len()).any(|id| self.pair_rx_ready(id))
    }

    fn pair_rx_ready(&self, id: usize) -> bool {
        #[cfg(feature = "gve-ap")]
        if self.remote_active && id == 1 {
            return remote::rx_ready();
        }
        self.pairs[id].rx_ready()
    }

    pub fn rx_next(&mut self) -> Option<usize> {
        if self.failed {
            return None;
        }
        let mask = self.pairs.len() - 1;
        for _ in 0..64 {
            let id = (0..self.pairs.len())
                .map(|offset| (self.next_rx + offset) & mask)
                .find(|&id| self.pair_rx_ready(id))?;
            self.next_rx = (id + 1) & mask;
            let pair = &mut self.pairs[id];
            #[cfg(feature = "gve-ap")]
            let staged = self.remote_active && id == 1;
            #[cfg(not(feature = "gve-ap"))]
            let staged = false;
            let bytes = if staged {
                #[cfg(feature = "gve-ap")]
                {
                    let bytes = remote::rx()?;
                    pair.rx_cq_head = pair.rx_cq_head.wrapping_add(1);
                    bytes
                }
                #[cfg(not(feature = "gve-ap"))]
                unreachable!()
            } else {
                // SAFETY: pair_rx_ready saw this generation and the BSP owns the queue.
                unsafe {
                    read_completion(
                        pair.rx_cq.ptr(0) as usize,
                        pair.rx_mask,
                        &mut pair.rx_cq_head,
                    )
                }
            };
            let completion = wire::rx_completion(bytes);
            #[cfg(feature = "gve-reset-test")]
            if pair.rx_cq_head <= 4 {
                log!("gve", "RX queue {id} completion {bytes:02x?}");
            }
            let index = completion.index;
            if index & mask != id || self.rx_owned.get(index) != Some(&true) {
                self.fault("unexpected RX buffer ID");
                return None;
            }
            let was_fragmented = pair.rx_fragments;
            pair.rx_fragments = bytes[8] & 2 == 0;
            if completion.valid
                && !was_fragmented
                && (14..=self.mtu + 14).contains(&completion.length)
            {
                self.rx_owned[index] = false;
                self.rx_frame = Some((index, completion.length));
                self.rx_csum_ok = completion.checksums_ok && TSO;
                #[cfg(feature = "gve-rss")]
                crate::metrics::GVE_RX_QUEUE[id].inc();
                return Some(index);
            }
            self.post_rx(index);
        }
        None
    }

    pub unsafe fn rx_finish(&mut self, index: usize, buf: &mut [u8]) -> (usize, usize) {
        let (completed, length) = self.rx_frame.take().expect("RX completion already taken");
        debug_assert_eq!(index, completed);
        // The length is bounded by the MTU (at most wire::BUFFER), not by the
        // caller's buffer: copy no more than fits. A longer frame keeps its
        // real length, and the caller drops it (`RX_BAD_LENGTH`).
        let copied = length.min(buf.len());
        // SAFETY: validated length, this buffer completed and has not been
        // re-posted; `copied` fits both the DMA slot and `buf`.
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.dma.rx_buffers.ptr(index * wire::BUFFER),
                buf.as_mut_ptr(),
                copied,
            )
        };
        (0, length)
    }

    pub fn can_send(&self) -> bool {
        // The adapter does not know the flow when it asks for a TX token.
        !self.failed && self.pairs.iter().all(Pair::can_send)
    }

    pub unsafe fn tx_post(
        &mut self,
        index: usize,
        buf: &mut [u8],
        offload: Option<TxOffload>,
    ) -> bool {
        if self.failed || buf.is_empty() || buf.len() > wire::TX_MAX_FRAME {
            return false;
        }
        let Some(phys) = memory::direct_phys(buf.as_ptr() as u64, buf.len() as u64) else {
            return false;
        };
        let context = match offload.and_then(|o| Some((o, o.mss?))) {
            // A frame of one segment needs no cutting.
            Some((o, mss)) if buf.len() > o.payload + usize::from(mss.max(wire::TSO_MIN_MSS)) => {
                let Some(cut) = wire::Segmentation::new(buf.len(), o.payload, mss) else {
                    return false;
                };
                let Some(field) = buf.get_mut(o.l4 + 16..o.l4 + 18) else {
                    return false;
                };
                let sum = u16::from_be_bytes([field[0], field[1]]);
                let length = (buf.len() - o.l4) as u32;
                buf[o.l4 + 16..o.l4 + 18]
                    .copy_from_slice(&wire::without_length(sum, length).to_be_bytes());
                Some(wire::tx_segmentation(cut))
            }
            _ if buf.len() > self.mtu + 14 => return false,
            // A context descriptor carries only the cut: other frames go without it.
            _ => None,
        };
        let id = if self.pairs.len() == 1 {
            0
        } else {
            wire::tx_flow_hash(buf) as usize & (self.pairs.len() - 1)
        };
        let pair = &mut self.pairs[id];
        if !pair.can_send() || pair.tx_flight[index].is_some() {
            return false;
        }
        let parts = buf.len().div_ceil(wire::TX_MAX_BUFFER);
        let first = pair.tx_tail;
        let put = |at: usize, descriptor: [u8; wire::TX]| {
            let slot = first.wrapping_add(at) & pair.tx_mask;
            // SAFETY: `can_send` left room for TX_MAX_DESCRIPTORS, and the
            // device does not read past the doorbell.
            unsafe {
                pair.tx
                    .ptr(slot * wire::TX)
                    .cast::<[u8; wire::TX]>()
                    .write(descriptor)
            };
        };
        let head = usize::from(context.is_some());
        if let Some(context) = context {
            put(0, context);
        }
        for part in 0..parts {
            let offset = part * wire::TX_MAX_BUFFER;
            let length = (buf.len() - offset).min(wire::TX_MAX_BUFFER);
            put(
                head + part,
                wire::tx(
                    phys + offset as u64,
                    length as u16,
                    index as u16,
                    offload.is_some(),
                    part + 1 == parts,
                ),
            );
        }
        pair.tx_flight[index] = Some(InFlight {
            seq: first,
            descriptors: head + parts,
            at: time::uptime_us(),
        });
        pair.tx_tail = first.wrapping_add(head + parts);
        true
    }

    fn drain_tx(&mut self) {
        if self.failed {
            return;
        }
        for (id, pair) in self.pairs.iter_mut().enumerate() {
            #[cfg(feature = "gve-ap")]
            let staged = self.remote_active && id == 1;
            #[cfg(not(feature = "gve-ap"))]
            let staged = false;
            if let Err(error) = Self::drain_pair_tx(pair, id, &mut self.tx_done, staged) {
                self.fault(error);
                return;
            }
        }
    }

    fn drain_pair_tx(
        pair: &mut Pair,
        id: usize,
        done: &mut VecDeque<usize>,
        staged: bool,
    ) -> Result<(), &'static str> {
        // One turn of the ring at most: the rest waits for the next poll, and a device that never
        // stops completing does not hold the CPU.
        for _ in 0..=pair.tx_mask {
            let bytes = if staged {
                #[cfg(feature = "gve-ap")]
                {
                    let Some(bytes) = remote::tx() else {
                        return Ok(());
                    };
                    pair.tx_cq_head = pair.tx_cq_head.wrapping_add(1);
                    bytes
                }
                #[cfg(not(feature = "gve-ap"))]
                unreachable!()
            } else {
                let base = pair.tx_cq.ptr(0) as usize;
                // SAFETY: the BSP owns the local ring and generation byte 1.
                unsafe {
                    if !cq_ready::<{ wire::TX_COMPLETION }>(
                        base,
                        pair.tx_mask,
                        pair.tx_cq_head,
                        1,
                        0x80,
                    ) {
                        return Ok(());
                    }
                    read_completion(base, pair.tx_mask, &mut pair.tx_cq_head)
                }
            };
            let (queue, kind, tag) = wire::tx_completion(bytes);
            if usize::from(queue) != id {
                return Err("unexpected TX completion queue ID");
            }
            // A miss keeps ownership until a reinjection completion or a reset; a descriptor
            // completion (4) only tells how far the device has read the ring.
            if matches!(kind, 1 | 4) {
                continue;
            }
            if !matches!(kind, 2 | 3) {
                return Err("unexpected TX completion kind");
            }
            let Some(request) = pair
                .tx_flight
                .get_mut(usize::from(tag))
                .and_then(Option::take)
            else {
                return Err("unexpected TX completion");
            };
            done.push_back(usize::from(tag));
            #[cfg(feature = "gve-rss")]
            crate::metrics::GVE_TX_QUEUE[id].inc();
            if pair.tx_cq_head == 1 {
                log!("gve", "first DQO TX completion on queue {id}");
            }
            pair.tx_read = pair.tx_read.max(request.seq + request.descriptors);
            pair.retire(request.seq, request.descriptors);
        }
        Ok(())
    }

    pub fn tx_done_ready(&mut self) -> bool {
        self.drain_tx();
        !self.tx_done.is_empty()
    }

    pub fn tx_next(&mut self) -> Option<usize> {
        self.drain_tx();
        self.tx_done.pop_front()
    }

    pub unsafe fn tx_finish(&mut self, _index: usize, _buf: &[u8]) -> bool {
        true
    }

    /// Since when the queues have been down.
    pub fn down_since(&self) -> Option<u64> {
        self.failed.then_some(self.failed_at)
    }

    pub fn flush(&mut self) {
        let now = time::uptime_us();
        #[cfg(feature = "gve-reset-test")]
        {
            use core::sync::atomic::AtomicU64;

            const PERIOD: u64 = 30_000_000;
            static NEXT: AtomicU64 = AtomicU64::new(PERIOD);
            if !self.failed && now >= NEXT.load(Ordering::Relaxed) {
                NEXT.store(now + PERIOD, Ordering::Relaxed);
                self.fault("reset requested by the recovery test");
            }
        }
        if self.failed {
            if now < self.retry_at {
                return;
            }
            let Poll::Ready(result) = self.recover() else {
                self.retry_at = now + RECOVERY_POLL_US;
                return;
            };
            self.recovery = Recovery::Idle;
            if let Err(error) = result {
                log!("gve", "reset retry failed: {error}");
                self.retry_at = time::uptime_us() + TIMEOUT;
                return;
            }
            log!("gve", "queues recovered ({})", self.completion_mode());
            self.failed = false;
        }
        if now >= self.check_at {
            let paused = (now - self.check_at).saturating_sub(MAX_GAP_US);
            if paused > 0 {
                let flights = self.pairs.iter_mut().flat_map(|pair| &mut pair.tx_flight);
                for request in flights.flatten() {
                    request.at = now.min(request.at + paused);
                }
            }
            self.check_at = now + 10_000;
            let status = self.regs.read(super::DEVICE_STATUS);
            self.drain_tx();
            // A bad completion has stopped the queues already.
            if self.failed {
                return;
            }
            if status & STATUS_RESET != 0 || self.pairs.iter_mut().any(|pair| pair.overdue(now)) {
                if status & STATUS_RESET != 0 {
                    self.fault("device reset requested");
                } else {
                    self.fault("TX completion timed out");
                }
                return;
            }
        }
        if self.failed {
            return;
        }
        for pair in &mut self.pairs {
            if pair.tx_tail != pair.tx_announced {
                Self::ring(self.doorbell_base, pair.tx_db, pair.tx_tail & pair.tx_mask);
                pair.tx_announced = pair.tx_tail;
            }
            // DQO RX doorbells publish aligned groups of at least eight.
            let aligned_rx = pair.rx_tail & !(RX_REFILL_BATCH - 1);
            if aligned_rx != pair.rx_announced {
                if pair.rx_dry() {
                    crate::metrics::GVE_RX_DRY.inc();
                }
                Self::ring(self.doorbell_base, pair.rx_db, aligned_rx & pair.rx_mask);
                pair.rx_announced = aligned_rx;
            }
        }
        self.rearm_msix();
    }
}
