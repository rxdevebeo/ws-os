//! Synthetic network card (netvsc): packets of its channel (NVSP) and the
//! messages inside them (RNDIS).
//!
//! The guest sends [`Setup`] packets in their order, then RNDIS messages: a
//! [`Request`] or a frame behind a [`header`]. They lie in guest memory named
//! by the packet ([`crate::ring::Kind::Direct`]); the RNDIS header is whole in
//! the first range. The host puts its messages into the receive buffer and
//! names the place ([`crate::ring::Received::TransferPages`]); the guest
//! returns the place with [`TAKEN`].

use crate::{array, u16_at, u32_at};

/// Payload of every packet to the host.
pub const PACKET: usize = 32;
/// Number the guest gives to the receive buffer.
pub const RECEIVE_BUFFER: u16 = 0xcafe;

/// Protocol versions, newest first: Windows 10 and 8.1. Older hosts have no
/// machines of the second generation.
pub const VERSIONS: [u32; 2] = [0x6_0000, 0x5_0000];

const INIT: u32 = 1;
const INIT_COMPLETE: u32 = 2;
const NDIS_VERSION: u32 = 100;
const RECEIVE: u32 = 101;
const RECEIVE_COMPLETE: u32 = 102;
const SEND: u32 = 104;
const SEND_COMPLETE: u32 = 105;
const RNDIS: u32 = 107;
const RNDIS_COMPLETE: u32 = 108;
const CONFIG: u32 = 125;
const CARD: u32 = 128;
const PATH: u32 = 129;
const SUCCESS: u32 = 1;

fn words<const N: usize>(words: &[u32]) -> [u8; N] {
    let mut bytes = [0; N];
    for (to, word) in bytes.as_chunks_mut().0.iter_mut().zip(words) {
        *to = word.to_le_bytes();
    }
    bytes
}

/// Start of the conversation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Setup {
    Version(u32),
    /// Largest frame with its Ethernet header. With `card` the guest can drive
    /// the card behind this one: only then the host offers it on a PCI bus
    /// ([`crate::pci`]). Not answered.
    Config {
        frame: u32,
        card: bool,
    },
    /// Not answered.
    Ndis,
    /// Shared memory for what the host sends.
    Receive {
        gpadl: u32,
    },
    /// Shared memory for what the guest sends.
    Send {
        gpadl: u32,
    },
}

impl Setup {
    pub fn packet(self) -> [u8; PACKET] {
        match self {
            Self::Version(version) => words(&[INIT, version, version]),
            Self::Config { frame, card } => words(&[CONFIG, frame, 0, u32::from(card) << 2]),
            // NDIS 6.30.
            Self::Ndis => words(&[NDIS_VERSION, 6, 30]),
            Self::Receive { gpadl } => words(&[RECEIVE, gpadl, RECEIVE_BUFFER.into()]),
            Self::Send { gpadl } => words(&[SEND, gpadl, 0]),
        }
    }

    /// The answer says the host agrees.
    pub fn accepted(self, answer: &[u8]) -> bool {
        let (kind, status) = match self {
            Self::Version(_) => (INIT_COMPLETE, 12),
            Self::Receive { .. } => (RECEIVE_COMPLETE, 4),
            Self::Send { .. } => (SEND_COMPLETE, 4),
            Self::Config { .. } | Self::Ndis => return true,
        };
        u32_at(answer, 0) == Some(kind) && u32_at(answer, status) == Some(SUCCESS)
    }
}

/// The host says which PCI device is the same card: its serial number
/// ([`crate::pci::Device::serial`]). `Some(None)` — the device goes away; `None`
/// — another message.
pub fn card(message: &[u8]) -> Option<Option<u32>> {
    (u32_at(message, 0)? == CARD).then_some(())?;
    let (present, serial) = (u32_at(message, 4)?, u32_at(message, 8)?);
    Some((present != 0).then_some(serial))
}

/// Frames of the network go to the PCI device, or back to this card. The host
/// answers when it is so.
pub fn path(card: bool) -> [u8; PACKET] {
    words(&[PATH, card.into()])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Content {
    Frame,
    Control,
}

/// Packet that carries an RNDIS message in its ranges.
pub fn rndis(content: Content) -> [u8; PACKET] {
    // The message is not in the shared send buffer.
    const NO_SECTION: u32 = u32::MAX;
    words(&[RNDIS, (content == Content::Control).into(), NO_SECTION, 0])
}

/// Answer to a packet of the host: its place in the buffer is free again.
pub const TAKEN: [u8; 8] = [RNDIS_COMPLETE as u8, 0, 0, 0, SUCCESS as u8, 0, 0, 0];

/// The host has sent the message of a packet of [`rndis`].
pub fn sent(answer: &[u8]) -> bool {
    u32_at(answer, 0) == Some(RNDIS_COMPLETE) && u32_at(answer, 4) == Some(SUCCESS)
}

/// RNDIS messages: type, length, then the body. Offsets inside a message count
/// from the body.
const BODY: usize = 8;
const FRAME: u32 = 1;
const INITIALIZE: u32 = 2;
const QUERY: u32 = 4;
const SET: u32 = 5;
const STATUS: u32 = 7;
const COMPLETION: u32 = 0x8000_0000;

const FRAME_BODY: usize = 36;
const INFO: usize = 12;
const INFO_CHECKSUM: u32 = 0;
const INFO_LSO: u32 = 2;
const INFO_VLAN: u32 = 6;

/// Work on a TCP frame left to the host. The checksum field of TCP holds the
/// sum of the pseudo header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Offload {
    /// Offset of the TCP header, below 1024.
    pub tcp: usize,
    pub v6: bool,
    /// Cut the frame into segments of so many bytes; only IPv4.
    pub mss: Option<u16>,
}

/// Longest [`header`].
pub const HEADER: usize = BODY + FRAME_BODY + INFO + 4;

/// Header of a message with `frame`, which follows it in the next range:
/// the bytes and their number. Cutting into segments changes the IPv4 and TCP
/// headers of the frame the way the host wants them.
pub fn header(frame: &mut [u8], offload: Option<Offload>) -> ([u8; HEADER], usize) {
    let info = offload.map(|o| {
        let tcp = o.tcp as u32 & 0x3ff;
        match o.mss {
            Some(mss) if !o.v6 && for_segments(frame, o.tcp).is_some() => {
                const VERSION_2: u32 = 1 << 30;
                (INFO_LSO, u32::from(mss) | tcp << 20 | VERSION_2)
            }
            _ => {
                const TCP: u32 = 1 << 2;
                let ip = if o.v6 { 1 << 1 } else { 1 };
                (INFO_CHECKSUM, ip | TCP | tcp << 16)
            }
        }
    });
    let len = if info.is_some() {
        HEADER
    } else {
        BODY + FRAME_BODY
    };
    let (kind, value) = info.unwrap_or_default();
    let info_len = (len - BODY - FRAME_BODY) as u32;
    let mut bytes = words(&[
        FRAME,
        (len + frame.len()) as u32,
        (len - BODY) as u32,
        frame.len() as u32,
        0,
        0,
        0,
        if info_len == 0 { 0 } else { FRAME_BODY as u32 },
        info_len,
        0,
        0,
        info_len,
        kind,
        INFO as u32,
        value,
    ]);
    bytes[len..].fill(0);
    (bytes, len)
}

/// For cutting the length and the checksum of IPv4 are zero, and the pseudo
/// header is summed without the length of the segment.
pub fn for_segments(frame: &mut [u8], tcp: usize) -> Option<()> {
    const IP: usize = 14;
    let len = u16::try_from(frame.len().checked_sub(tcp)?).ok()?;
    let sum: &mut [u8; 2] = frame.get_mut(tcp + 16..)?.first_chunk_mut()?;
    let without = u32::from(u16::from_be_bytes(*sum)) + u32::from(!len);
    *sum = ((without + (without >> 16)) as u16).to_be_bytes();
    frame.get_mut(IP + 2..IP + 4)?.fill(0);
    frame.get_mut(IP + 10..IP + 12)?.fill(0);
    Some(())
}

/// Frame in a message of the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame {
    /// Where it starts in the message.
    pub start: usize,
    pub len: usize,
    /// The host has checked the sum of TCP, or the frame has not left it.
    pub tcp_ok: bool,
    /// 0 — no tag.
    pub vlan: u16,
}

/// The message is a frame and not a control message.
pub fn is_frame(message: &[u8]) -> bool {
    u32_at(message, 0) == Some(FRAME)
}

/// Parses `head`, a copy of the start of a message of `len` bytes. The frame
/// lies inside the message. `None` — not a frame or a broken one.
pub fn frame(head: &[u8], len: usize) -> Option<Frame> {
    is_frame(head).then_some(())?;
    let offset = |at| Some((u32_at(head, at)? as usize).saturating_add(BODY));
    let mut frame = Frame {
        start: offset(8)?,
        len: u32_at(head, 12)? as usize,
        tcp_ok: false,
        vlan: 0,
    };
    let end = frame.start.checked_add(frame.len)?;
    if frame.start < BODY + FRAME_BODY || end > len || frame.len == 0 {
        return None;
    }
    let (at, bytes) = (offset(28)?, u32_at(head, 32)? as usize);
    if bytes == 0 {
        return Some(frame);
    }
    // All of it must be in the copy: a tag is never missed.
    let mut infos = head.get(at..at.checked_add(bytes)?)?;
    while !infos.is_empty() {
        let size = u32_at(infos, 0)? as usize;
        if size < INFO {
            return None;
        }
        let (info, rest) = infos.split_at_checked(size)?;
        let value = u32_at(info, 8).and_then(|at| u32_at(info, at as usize));
        match u32_at(info, 4)? {
            INFO_CHECKSUM => {
                const FAILED: u32 = 1;
                const SUCCEEDED: u32 = 1 << 3;
                frame.tcp_ok = value? & (FAILED | SUCCEEDED) == SUCCEEDED;
            }
            INFO_VLAN => frame.vlan = (value? >> 4) as u16 & 0xfff,
            _ => {}
        }
        infos = rest;
    }
    Some(frame)
}

/// Parameters of the card.
pub mod oid {
    /// Which frames to receive: [`FILTER`](super::FILTER).
    pub const PACKET_FILTER: u32 = 0x0001_010e;
    /// Largest packet without the Ethernet header.
    pub const MAX_FRAME: u32 = 0x0001_0106;
    /// 0 — connected.
    pub const LINK: u32 = 0x0001_0114;
    pub const MAC: u32 = 0x0101_0102;
    /// What the host can do: [`Capabilities`](super::Capabilities).
    pub const CAPABILITIES: u32 = 0xfc01_020d;
    pub const OFFLOAD: u32 = 0xfc01_020c;
}

/// Frames to our address, broadcast and all multicast.
pub const FILTER: [u8; 4] = [1 | 4 | 8, 0, 0, 0];

/// Control message of the guest. The host answers with a [`Reply`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request<'a> {
    /// The first one.
    Initialize,
    /// The question may carry data of its own.
    Query(u32, &'a [u8]),
    Set(u32, &'a [u8]),
}

/// Longest [`Request`].
pub const REQUEST: usize = 256;

impl Request<'_> {
    /// The message and its length. `None` — too much data.
    pub fn message(self, id: u32) -> Option<([u8; REQUEST], usize)> {
        const FIELDS: usize = 20;
        let (kind, oid, data) = match self {
            Self::Initialize => {
                const MAX_TRANSFER: u32 = 0x4000;
                const LEN: usize = 24;
                let message = words(&[INITIALIZE, LEN as u32, id, 1, 0, MAX_TRANSFER]);
                return Some((message, LEN));
            }
            Self::Query(oid, data) => (QUERY, oid, data),
            Self::Set(oid, data) => (SET, oid, data),
        };
        let len = BODY + FIELDS + data.len();
        let mut message = words(&[
            kind,
            len as u32,
            id,
            oid,
            data.len() as u32,
            FIELDS as u32,
            0,
        ]);
        message.get_mut(BODY + FIELDS..len)?.copy_from_slice(data);
        Some((message, len))
    }
}

/// Answer to a [`Request`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply<'a> {
    pub id: u32,
    /// 0 — success.
    pub status: u32,
    /// Only for a query.
    pub data: &'a [u8],
}

impl<'a> Reply<'a> {
    pub fn parse(message: &'a [u8]) -> Option<Self> {
        let kind = u32_at(message, 0)?;
        let reply = Self {
            id: u32_at(message, 8)?,
            status: u32_at(message, 12)?,
            data: &[],
        };
        match kind.checked_sub(COMPLETION)? {
            INITIALIZE | SET => Some(reply),
            QUERY if reply.status != 0 => Some(reply),
            QUERY => {
                let (len, at) = (u32_at(message, 16)? as usize, u32_at(message, 20)? as usize);
                let data = message.get(BODY..)?.get(at..)?.get(..len)?;
                Some(Self { data, ..reply })
            }
            _ => None,
        }
    }
}

/// The cable is in or out. `None` — another message.
pub fn link_change(message: &[u8]) -> Option<bool> {
    (u32_at(message, 0)? == STATUS).then_some(())?;
    match u32_at(message, 8)? {
        0x4001_000b => Some(true),
        0x4001_000c => Some(false),
        _ => None,
    }
}

const OBJECT_OFFLOAD: u8 = 0xa7;
const OBJECT_DEFAULT: u8 = 0x80;

/// What the host can do for TCP, in both directions of the traffic.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Capabilities {
    pub tcp4: bool,
    pub tcp6: bool,
    /// Largest IPv4 packet the host cuts into segments; 0 — none.
    pub segment4: u32,
}

impl Capabilities {
    /// Data for the query of [`oid::CAPABILITIES`].
    pub const QUESTION: [u8; 156] = {
        let mut question = [0; 156];
        question[0] = OBJECT_OFFLOAD;
        question[1] = 3;
        question[2] = 156;
        question
    };

    pub fn parse(data: &[u8]) -> Option<Self> {
        // Two bits a feature: options of TCP and its checksum.
        const TCP: u32 = 1 << 2 | 1 << 4;
        const ETHERNET: u32 = 2;
        let [object, revision] = array(data, 0)?;
        if object != OBJECT_OFFLOAD || revision == 0 || u16_at(data, 2)? < 112 {
            return None;
        }
        let word = |at| u32_at(data, at);
        let able = |encapsulation, flags| -> Option<bool> {
            Some(word(encapsulation)? & ETHERNET != 0 && word(flags)? & TCP == TCP)
        };
        let segments = word(80)? & ETHERNET != 0 && word(88)? <= 2;
        Some(Self {
            tcp4: able(4, 8)? && able(12, 16)?,
            tcp6: able(20, 24)? && able(28, 32)?,
            segment4: if segments { word(84)? } else { 0 },
        })
    }

    /// Data to set [`oid::OFFLOAD`]: turns on what is here and turns the rest
    /// off, so the host itself completes what we do not expect of it.
    pub fn parameters(&self) -> [u8; 28] {
        const OFF: u8 = 1;
        let both = |on| if on { 4 } else { OFF };
        let mut data = [0; 28];
        data[..4].copy_from_slice(&[OBJECT_DEFAULT, 3, 28, 0]);
        let checksums = [false, self.tcp4, false, self.tcp6, false].map(both);
        data[4..9].copy_from_slice(&checksums);
        data[11] = if self.segment4 != 0 { 2 } else { OFF };
        data[12] = OFF;
        data
    }
}
