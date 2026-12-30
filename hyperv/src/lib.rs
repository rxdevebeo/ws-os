//! VMBus of Hyper-V and Azure: control messages ([`message`]), the ring
//! buffer of a channel ([`ring`]), the SCSI controller ([`scsi`]), the
//! network card ([`net`]), devices passed through ([`pci`]), the integration services ([`ic`]) and the report
//! of readiness to Azure ([`azure`]), which goes over the network.
//!
//! No hardware access here: hypercalls, the message and event pages of the
//! synthetic interrupt controller, and shared pages belong to the kernel.
//!
//! The host is not trusted. Everything it writes is copied once and checked
//! before use; a value it may change later is never read twice for one
//! decision.
//!
//! Layouts follow the Hypervisor Top Level Functional Specification and the
//! protocol definitions of Microsoft's OpenVMM (MIT); no code is taken.
#![no_std]
#![forbid(unsafe_code)]

pub mod azure;
pub mod ic;
pub mod message;
pub mod net;
pub mod pci;
pub mod ring;
pub mod scsi;
pub mod slot;

pub const PAGE: usize = 4096;

/// GUID in the order of bytes it has in memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Guid(pub [u8; 16]);

impl Guid {
    /// `f8615163-df3e-46c5-913f-f2d2f965ed0e` is
    /// `new(0xf8615163, 0xdf3e, 0x46c5, 0x913f, 0xf2d2f965ed0e)`.
    pub const fn new(a: u32, b: u16, c: u16, d: u16, e: u64) -> Self {
        let (a, b, c) = (a.to_le_bytes(), b.to_le_bytes(), c.to_le_bytes());
        let (d, e) = (d.to_be_bytes(), e.to_be_bytes());
        Self([
            a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], e[2], e[3], e[4], e[5],
            e[6], e[7],
        ])
    }
}

/// Device classes: the `interface` of an offer.
pub mod class {
    use super::Guid;

    /// Synthetic network card (netvsc).
    pub const NET: Guid = Guid::new(0xf8615163, 0xdf3e, 0x46c5, 0x913f, 0xf2d2f965ed0e);
    /// Synthetic SCSI controller (storvsc).
    pub const SCSI: Guid = Guid::new(0xba6163d9, 0x04a1, 0x4d29, 0xb605, 0x72e2ffb1dc7f);
    /// PCI devices passed through: NVMe disks, MANA and Mellanox functions.
    pub const PCI: Guid = Guid::new(0x44c4f61d, 0x4444, 0x4400, 0x9d52, 0x802e27ede19f);
    /// Shutdown requested by the host.
    pub const SHUTDOWN: Guid = Guid::new(0x0e0b6031, 0x5213, 0x4934, 0x818b, 0x38d90ced39db);
    pub const HEARTBEAT: Guid = Guid::new(0x57164f39, 0x9115, 0x4e78, 0xab55, 0x382f3bd5422d);
    pub const TIME_SYNC: Guid = Guid::new(0x9527e630, 0xd0ae, 0x497b, 0xadce, 0xe80ab0175caf);
}

pub(crate) fn array<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..)?.first_chunk().copied()
}

pub(crate) fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    array(bytes, at).map(u32::from_le_bytes)
}

pub(crate) fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    array(bytes, at).map(u16::from_le_bytes)
}
