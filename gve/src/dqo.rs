//! DQO/RDA queue setup and descriptors. AQ fields use BE, data rings use LE.

use crate::{COMMAND_SIZE, Command};

pub const TX: usize = 16;
pub const TX_COMPLETION: usize = 8;
pub const RX: usize = 32;
pub const RX_COMPLETION: usize = 32;
pub const BUFFER: usize = 2048;
pub const IRQ_STRIDE: usize = 64;
pub const CAPABILITY: u64 = 1 << 3;
/// A packet descriptor holds a 14-bit length.
pub const TX_MAX_BUFFER: usize = 16 * 1024 - 1;
/// Longest frame handed to the device for segmentation.
pub const TX_MAX_FRAME: usize = 64 * 1024;
/// A context descriptor and the buffers of the longest frame.
pub const TX_MAX_DESCRIPTORS: usize = 1 + TX_MAX_FRAME.div_ceil(TX_MAX_BUFFER);
/// Device limits for segmentation: smallest MSS, longest headers.
pub const TSO_MIN_MSS: u16 = 88;
pub const TSO_MAX_HEADER: usize = 255;
pub const RSS_KEY_SIZE: usize = 40;
pub const RSS_DEFAULT_TABLE: u16 = 128;

fn admin(opcode: u32) -> Command {
    let mut bytes = [0; COMMAND_SIZE];
    bytes[..4].copy_from_slice(&opcode.to_be_bytes());
    bytes
}

pub fn configure(counters: u64, irq: u64, count: u32, notifications: u32) -> Command {
    let mut bytes = admin(2);
    bytes[8..16].copy_from_slice(&counters.to_be_bytes());
    bytes[16..24].copy_from_slice(&irq.to_be_bytes());
    bytes[24..28].copy_from_slice(&count.to_be_bytes());
    bytes[28..32].copy_from_slice(&notifications.to_be_bytes());
    bytes[32..36].copy_from_slice(&(IRQ_STRIDE as u32).to_be_bytes());
    bytes[40] = 3; // DQO/RDA
    bytes
}

pub fn create_tx(
    resources: u64,
    ring: u64,
    completion: u64,
    entries: u16,
    queue: u32,
    notify: u32,
) -> Command {
    let mut bytes = admin(5);
    bytes[8..12].copy_from_slice(&queue.to_be_bytes());
    bytes[16..24].copy_from_slice(&resources.to_be_bytes());
    bytes[24..32].copy_from_slice(&ring.to_be_bytes());
    bytes[32..36].copy_from_slice(&u32::MAX.to_be_bytes()); // RDA instead of a page list
    bytes[36..40].copy_from_slice(&notify.to_be_bytes());
    bytes[40..48].copy_from_slice(&completion.to_be_bytes());
    bytes[48..50].copy_from_slice(&entries.to_be_bytes());
    bytes[50..52].copy_from_slice(&entries.to_be_bytes());
    bytes
}

pub fn create_rx(
    resources: u64,
    ring: u64,
    completion: u64,
    entries: u16,
    queue: u32,
    notify: u32,
) -> Command {
    let mut bytes = admin(6);
    bytes[8..12].copy_from_slice(&queue.to_be_bytes());
    bytes[20..24].copy_from_slice(&notify.to_be_bytes());
    bytes[24..32].copy_from_slice(&resources.to_be_bytes());
    bytes[32..40].copy_from_slice(&completion.to_be_bytes());
    bytes[40..48].copy_from_slice(&ring.to_be_bytes());
    bytes[48..52].copy_from_slice(&u32::MAX.to_be_bytes());
    bytes[52..54].copy_from_slice(&entries.to_be_bytes());
    bytes[54..56].copy_from_slice(&(BUFFER as u16).to_be_bytes());
    bytes[56..58].copy_from_slice(&entries.to_be_bytes());
    bytes
}

pub fn configure_rss(key: u64, table: u64, entries: u16) -> Command {
    let mut bytes = admin(0xa);
    // DQO Toeplitz with TCP/UDP tuples, including ports.
    bytes[8..10].copy_from_slice(&0x00d2u16.to_be_bytes());
    bytes[10] = 1;
    bytes[12..14].copy_from_slice(&(RSS_KEY_SIZE as u16).to_be_bytes());
    bytes[14..16].copy_from_slice(&entries.to_be_bytes());
    bytes[16..24].copy_from_slice(&key.to_be_bytes());
    bytes[24..32].copy_from_slice(&table.to_be_bytes());
    bytes
}

/// Keep every packet of an unfragmented IPv4 or IPv6 flow on the same TX ring.
pub fn tx_flow_hash(frame: &[u8]) -> u32 {
    let Some(ip) = frame.get(14..) else { return 0 };
    if frame[0] & 1 != 0 {
        return 0;
    }
    let (addresses, protocol, header) = match (&frame[12..14], ip.first()) {
        ([8, 0], Some(first)) if first >> 4 == 4 && ip.len() >= 20 => {
            let header = usize::from(first & 15) * 4;
            if header < 20 || ip[6] & 0x3f != 0 || ip[7] != 0 {
                return 0;
            }
            (&ip[12..20], ip[9], header)
        }
        // Extension headers (fragments among them) share ring 0.
        ([0x86, 0xdd], Some(first)) if first >> 4 == 6 && ip.len() >= 40 => (&ip[8..40], ip[6], 40),
        _ => return 0,
    };
    if !matches!(protocol, 6 | 17) {
        return 0;
    }
    let Some(ports) = ip.get(header..header + 4) else {
        return 0;
    };
    let mut hash = 0x811c_9dc5u32;
    for byte in addresses.iter().chain(ports).copied().chain([protocol]) {
        hash = (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193);
    }
    hash ^ (hash >> 16)
}

/// Packet descriptor. With `checksum` the device completes the TCP checksum:
/// the field holds the pseudo-header sum. `last` ends the packet.
pub fn tx(address: u64, length: u16, tag: u16, checksum: bool, last: bool) -> [u8; TX] {
    debug_assert!(usize::from(length) <= TX_MAX_BUFFER);
    let mut bytes = [0; TX];
    bytes[..8].copy_from_slice(&address.to_le_bytes());
    bytes[8] = 0x0c | (u8::from(last) << 5) | (u8::from(checksum) << 6);
    bytes[12..14].copy_from_slice(&tag.to_le_bytes());
    bytes[14..16].copy_from_slice(&length.to_le_bytes());
    bytes
}

/// Cut of one TCP frame into segments by the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segmentation {
    payload: u32,
    mss: u16,
    header: u8,
}

impl Segmentation {
    /// `header` is the length of all headers of a frame of `frame` bytes.
    /// `None`: the device does not accept these sizes. An MSS below
    /// [`TSO_MIN_MSS`] is raised to it: TCP repeats a refused frame as it was,
    /// and every host takes datagrams of 576 bytes.
    pub fn new(frame: usize, header: usize, mss: u16) -> Option<Self> {
        if mss >= 1 << 14 || header > TSO_MAX_HEADER || frame > TX_MAX_FRAME {
            return None;
        }
        Some(Self {
            payload: frame.checked_sub(header)? as u32,
            mss: mss.max(TSO_MIN_MSS),
            header: header as u8,
        })
    }
}

/// Context descriptor of a frame the device cuts; a frame sent whole has none.
pub fn tx_segmentation(cut: Segmentation) -> [u8; TX] {
    let mut bytes = [0; TX];
    bytes[..3].copy_from_slice(&cut.payload.to_le_bytes()[..3]);
    bytes[4..6].copy_from_slice(&cut.mss.to_le_bytes());
    bytes[6] = cut.header;
    bytes[8] = 0x05 | (1 << 5); // TSO context, segmentation on
    bytes
}

/// Removes the TCP length from a pseudo-header sum: when the device cuts the
/// frame, it adds the length of each segment itself.
pub fn without_length(sum: u16, length: u32) -> u16 {
    let length = (length >> 16) + (length & 0xffff);
    let length = ((length >> 16) + (length & 0xffff)) as u16;
    let (sum, carry) = sum.overflowing_add(!length);
    sum + u16::from(carry)
}

pub fn rx(address: u64, id: u16) -> [u8; RX] {
    let mut bytes = [0; RX];
    bytes[..2].copy_from_slice(&id.to_le_bytes());
    bytes[8..16].copy_from_slice(&address.to_le_bytes());
    bytes
}

/// Queue, kind and tag. A packet completion (2) with the top bit of the tag set is another form
/// of a miss (1), as in the Linux driver (`GVE_ALT_MISS_COMPL_BIT`).
pub fn tx_completion(bytes: [u8; TX_COMPLETION]) -> (u16, u8, u16) {
    const ALT_MISS: u16 = 1 << 15;
    let flags = u16::from_le_bytes([bytes[0], bytes[1]]);
    let (queue, kind) = (flags & 0x7ff, ((flags >> 11) & 7) as u8);
    match u16::from_le_bytes([bytes[2], bytes[3]]) {
        tag if kind == 2 && tag & ALT_MISS != 0 => (queue, 1, tag & !ALT_MISS),
        tag => (queue, kind, tag),
    }
}

pub struct Received {
    pub index: usize,
    pub length: usize,
    pub valid: bool,
    /// The device parsed the headers and found their checksums correct.
    pub checksums_ok: bool,
}

pub fn rx_completion(bytes: [u8; RX_COMPLETION]) -> Received {
    let length = u16::from_le_bytes([bytes[4], bytes[5]]);
    let header = u16::from_le_bytes([bytes[6], bytes[7]]);
    Received {
        index: u16::from_le_bytes([bytes[12], bytes[13]]) as usize,
        length: usize::from(length & 0x3fff),
        // C3 emits base-format completions with descriptor ID 2.
        valid: matches!(bytes[0] & 0xf, 1 | 2)
            && bytes[1] & 4 == 0
            && length & 0x8000 == 0
            && header & 0xc00 == 0
            && bytes[8] & 0x6 == 0x2,
        // Bit 3: headers parsed; 4-7: checksum errors. Byte 1, bit 1: IPv6
        // extension headers, where the sums are not checked.
        checksums_ok: bytes[8] & 0xf8 == 0x08 && bytes[1] & 2 == 0,
    }
}
