//! PCI devices passed through to the guest ([`crate::class::PCI`]): packets of
//! their channel.
//!
//! One channel is one bus. The guest agrees on a version ([`version`]), names
//! a window of [`WINDOW`] bytes of free address space ([`enter`]), and the
//! host lists the devices ([`Event::Devices`]). Then per device: the sizes of
//! its registers ([`requirements`], [`bar_size`]), its start ([`start`]) and
//! an interrupt for each queue ([`interrupt`]).
//!
//! The window is how the guest reaches the configuration space: the slot goes
//! into the first page, the registers of that slot are in the second one
//! ([`CONFIG`]).

use crate::{array, u16_at, u32_at};

/// Address space of the bus: the page for the slot and the page of registers.
pub const WINDOW: u64 = 0x2000;
/// Registers of the chosen slot inside the window.
pub const CONFIG: u64 = 0x1000;

/// Protocol versions, newest first. All have the device list and the
/// interrupts used here.
pub const VERSIONS: [u32; 3] = [0x1_0004, 0x1_0003, 0x1_0002];

/// Devices on one bus the guest looks at; Azure gives each its own bus.
pub const MAX_DEVICES: usize = 8;
/// Processors that may take one interrupt.
pub const MAX_TARGETS: usize = 32;

const RELATIONS: u32 = 0x4249_0000;
const POWER: u32 = 0x4249_0004;
const REQUIREMENTS: u32 = 0x4249_0005;
const ENTER: u32 = 0x4249_0007;
const EXIT: u32 = 0x4249_0008;
const EJECT: u32 = 0x4249_000b;
const EJECTED: u32 = 0x4249_000f;
const RESOURCES: u32 = 0x4249_0010;
const RELEASE: u32 = 0x4249_0011;
const VERSION: u32 = 0x4249_0013;
const DELETE_INTERRUPT: u32 = 0x4249_0015;
const INTERRUPT: u32 = 0x4249_0017;
const RELATIONS2: u32 = 0x4249_0019;

/// Device at the slot; the host counts slots up to 255.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot(u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Device {
    pub vendor: u16,
    pub device: u16,
    /// Base class, subclass, programming interface.
    pub class: [u8; 3],
    pub slot: Slot,
    /// Pairs the card with its synthetic one.
    pub serial: u32,
}

impl Slot {
    fn new(number: u32) -> Option<Self> {
        (number <= u32::from(u8::MAX)).then_some(Self(number))
    }

    /// What goes into the first page of the window.
    pub fn number(self) -> u32 {
        self.0
    }
}

/// Packet of `N` bytes that starts with these words, the rest is zero.
fn packet<const N: usize>(words: &[u32]) -> [u8; N] {
    let mut bytes = [0; N];
    for (to, word) in bytes.as_chunks_mut().0.iter_mut().zip(words) {
        *to = word.to_le_bytes();
    }
    bytes
}

/// Asks for a version; the answer is [`accepted`] or the next one is tried.
pub fn version(version: u32) -> [u8; 8] {
    packet(&[VERSION, version])
}

/// Powers the bus on, its window at `address` (a whole page).
pub fn enter(address: u64) -> [u8; 16] {
    packet(&[ENTER, 0, address as u32, (address >> 32) as u32])
}

/// Powers the bus off: the host forgets the window.
pub fn exit() -> [u8; 4] {
    packet(&[EXIT])
}

/// Asks what registers the device has; the answer is for [`bars`].
pub fn requirements(slot: Slot) -> [u8; 8] {
    packet(&[REQUIREMENTS, slot.0])
}

/// Starts the device. The addresses of its registers are already in its
/// configuration space, so the lists stay empty; the host still wants room for
/// one interrupt after them.
pub fn start(slot: Slot) -> [u8; 216] {
    packet(&[RESOURCES, slot.0])
}

/// Power of the device: on, or off.
pub fn power(slot: Slot, on: bool) -> [u8; 12] {
    packet(&[POWER, slot.0, if on { 1 } else { 4 }])
}

/// Takes the device back from the guest.
pub fn release(slot: Slot) -> [u8; 8] {
    packet(&[RELEASE, slot.0])
}

/// Answer to [`Event::Eject`]: the guest does not use the device any more. The
/// host does not answer.
pub fn ejected(slot: Slot) -> [u8; 12] {
    packet(&[EJECTED, slot.0, 0])
}

/// Asks for an interrupt with this vector on one of the processors (their
/// numbers at the hypervisor). `None` — no processors or too many.
pub fn interrupt(slot: Slot, vector: u8, processors: &[u16]) -> Option<[u8; 80]> {
    if processors.is_empty() || processors.len() > MAX_TARGETS {
        return None;
    }
    // Fixed delivery, one vector.
    let mut bytes = packet(&[INTERRUPT, slot.0, u32::from(vector) | 1 << 16]);
    bytes[12..14].copy_from_slice(&(processors.len() as u16).to_le_bytes());
    let places = bytes[14..].as_chunks_mut().0;
    for (to, processor) in places.iter_mut().zip(processors) {
        *to = processor.to_le_bytes();
    }
    Some(bytes)
}

/// What the device writes to raise an interrupt: an entry of its MSI-X table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message {
    pub address: u64,
    pub data: u32,
}

impl Message {
    /// From the answer to [`interrupt`].
    pub fn parse(answer: &[u8]) -> Option<Self> {
        accepted(answer).then_some(())?;
        let address = array(answer, 16).map(u64::from_le_bytes)?;
        let data = u32_at(answer, 12)?;
        Some(Self { address, data })
    }

    /// Gives the interrupt back.
    pub fn delete(self, slot: Slot) -> [u8; 24] {
        let address = [self.address as u32, (self.address >> 32) as u32];
        packet(&[
            DELETE_INTERRUPT,
            slot.0,
            0,
            self.data,
            address[0],
            address[1],
        ])
    }
}

/// The host agrees; every answer starts with its status.
pub fn accepted(answer: &[u8]) -> bool {
    u32_at(answer, 0) == Some(0)
}

/// Registers of the device as if ones were written to them, from the answer to
/// [`requirements`].
pub fn bars(answer: &[u8]) -> Option<[u32; 6]> {
    accepted(answer).then_some(())?;
    let mut bars = [0; 6];
    for (i, bar) in bars.iter_mut().enumerate() {
        *bar = u32_at(answer, 4 + 4 * i)?;
    }
    Some(bars)
}

/// Size of the memory behind register `index`, and whether the register takes
/// the next one too (64 bits). `None` — there is no memory: no register, ports,
/// or a size that is not a power of two.
pub fn bar_size(bars: &[u32; 6], index: usize) -> Option<(u64, bool)> {
    let low = *bars.get(index)?;
    if low == 0 || low & 1 != 0 {
        return None;
    }
    let (wide, high) = match low >> 1 & 3 {
        0 => (false, u32::MAX),
        2 => (true, *bars.get(index + 1)?),
        _ => return None,
    };
    let mask = u64::from(high) << 32 | u64::from(low & !0xf);
    let size = mask.wrapping_neg();
    (size.is_power_of_two() && size >= 16).then_some((size, wide))
}

/// What the host says by itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// Everything on the bus now: a device that is not here is gone.
    Devices([Option<Device>; MAX_DEVICES]),
    /// The host takes the device away and waits for [`ejected`].
    Eject(Slot),
}

impl Event {
    /// `None` — a message of another kind or a broken one.
    pub fn parse(message: &[u8]) -> Option<Self> {
        let size = match u32_at(message, 0)? {
            RELATIONS => 20,
            RELATIONS2 => 28,
            EJECT => return Slot::new(u32_at(message, 4)?).map(Self::Eject),
            _ => return None,
        };
        let count = u32_at(message, 4)? as usize;
        if count > MAX_DEVICES {
            return None;
        }
        let mut devices = [None; MAX_DEVICES];
        for (i, to) in devices.iter_mut().take(count).enumerate() {
            let entry = message.get(8 + i * size..8 + (i + 1) * size)?;
            *to = Some(Device::parse(entry)?);
        }
        Some(Self::Devices(devices))
    }
}

impl Device {
    fn parse(entry: &[u8]) -> Option<Self> {
        Some(Self {
            vendor: u16_at(entry, 0)?,
            device: u16_at(entry, 2)?,
            class: [*entry.get(7)?, *entry.get(6)?, *entry.get(5)?],
            slot: Slot::new(u32_at(entry, 12)?)?,
            serial: u32_at(entry, 16)?,
        })
    }
}
