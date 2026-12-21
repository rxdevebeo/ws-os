//! Control messages of VMBus: connection, offers, shared memory (GPADL),
//! opening and closing of channels.
//!
//! The guest sends a message with the hypercall [`POST_MESSAGE`]; the host
//! answers through a slot of the message page ([`slot`]).

use crate::{Guid, PAGE, array, u16_at, u32_at};

/// Largest payload of one hypervisor message.
pub const PAYLOAD: usize = 240;
/// A slot of the message page and the input of [`POST_MESSAGE`].
pub const SLOT: usize = 256;
pub const POST_MESSAGE: u16 = 0x5c;
pub const SIGNAL_EVENT: u16 = 0x5d;
/// Hypervisor message type of everything in this module.
const CHANNEL_MESSAGE: u32 = 1;
/// Connection for [`Negotiation::message`]; later messages go to the
/// connection named in the answer.
pub const CONTACT_CONNECTION: u32 = 4;
/// Event flags of a synthetic interrupt source: channel numbers are below.
pub const CHANNELS: u32 = 2048;
/// `target_vp` of a channel that needs no interrupts.
pub const NO_INTERRUPT: u32 = u32::MAX;

const HEADER: usize = 8;

/// A message to the host.
#[derive(Clone, Copy)]
pub struct Message {
    bytes: [u8; PAYLOAD],
    len: usize,
}

impl Message {
    fn new(kind: u32) -> Self {
        let mut message = Self {
            bytes: [0; PAYLOAD],
            len: 0,
        };
        message.u32(kind).u32(0);
        message
    }

    fn put(&mut self, bytes: &[u8]) -> &mut Self {
        self.bytes[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        self
    }

    fn u16(&mut self, value: u16) -> &mut Self {
        self.put(&value.to_le_bytes())
    }

    fn u32(&mut self, value: u32) -> &mut Self {
        self.put(&value.to_le_bytes())
    }

    fn u64(&mut self, value: u64) -> &mut Self {
        self.put(&value.to_le_bytes())
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Input page of the hypercall [`POST_MESSAGE`].
    pub fn post(&self, connection: u32) -> [u8; SLOT] {
        let mut input = [0; SLOT];
        input[..4].copy_from_slice(&connection.to_le_bytes());
        input[8..12].copy_from_slice(&CHANNEL_MESSAGE.to_le_bytes());
        input[12..16].copy_from_slice(&(self.len as u32).to_le_bytes());
        input[16..].copy_from_slice(&self.bytes);
        input
    }
}

/// Where the host sends its messages and the monitor pages it is given.
#[derive(Clone, Copy)]
pub struct Contact {
    pub target_vp: u32,
    pub interrupt_source: u8,
    /// Physical addresses: host to guest, guest to host.
    pub monitor_pages: [u64; 2],
}

/// Protocol versions, newest first. Before 5.0 the contact carries an
/// interrupt page instead of the interrupt source.
pub const VERSIONS: [u32; 4] = [0x5_0003, 0x5_0002, 0x5_0001, 0x5_0000];

/// Choice of the protocol version.
#[derive(Default)]
pub struct Negotiation {
    attempt: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Negotiated {
    /// Further messages go to `connection`.
    Connected { version: u32, connection: u32 },
    /// Send [`Negotiation::message`] again: it has the next version.
    Retry,
    /// No common version, or the host failed with a version it supports.
    Refused,
}

impl Negotiation {
    pub fn message(&self, contact: &Contact) -> Option<Message> {
        let version = *VERSIONS.get(self.attempt)?;
        let mut message = Message::new(14);
        message
            .u32(version)
            .u32(contact.target_vp)
            // Interrupt source, trust level 0, no feature flags.
            .u64(u64::from(contact.interrupt_source))
            .u64(contact.monitor_pages[0])
            .u64(contact.monitor_pages[1]);
        Some(message)
    }

    pub fn answer(&mut self, answer: VersionResponse) -> Negotiated {
        let Some(&version) = VERSIONS.get(self.attempt) else {
            return Negotiated::Refused;
        };
        if answer.supported {
            return match answer.state {
                0 => Negotiated::Connected {
                    version,
                    connection: answer.connection,
                },
                _ => Negotiated::Refused,
            };
        }
        self.attempt += 1;
        if self.attempt < VERSIONS.len() {
            Negotiated::Retry
        } else {
            Negotiated::Refused
        }
    }
}

pub fn request_offers() -> Message {
    Message::new(3)
}

/// Ends the connection; the host answers [`Incoming::Unloaded`].
pub fn unload() -> Message {
    Message::new(16)
}

/// Request to open an offered channel. Its GPADL holds the rings of both
/// directions, the outgoing one first.
#[derive(Clone, Copy)]
pub struct Open<'a> {
    pub channel: u32,
    /// Returned in the answer.
    pub request: u32,
    pub gpadl: u32,
    pub target_vp: u32,
    /// Frames of the outgoing ring, control page included: the incoming ring
    /// starts right after them.
    pub outgoing_frames: u32,
    /// Device data, at most [`USER_DATA`] bytes.
    pub user: &'a [u8],
}

pub const USER_DATA: usize = 120;

/// `None` — the device data is too long.
pub fn open(request: &Open) -> Option<Message> {
    let mut user = [0; USER_DATA];
    user.get_mut(..request.user.len())?
        .copy_from_slice(request.user);
    let mut message = Message::new(5);
    message
        .u32(request.channel)
        .u32(request.request)
        .u32(request.gpadl)
        .u32(request.target_vp)
        .u32(request.outgoing_frames)
        .put(&user);
    Some(message)
}

/// The host does not answer; the GPADL is torn down after it.
pub fn close(channel: u32) -> Message {
    let mut message = Message::new(7);
    message.u32(channel);
    message
}

/// Frees the number of a channel the host has rescinded.
pub fn release(channel: u32) -> Message {
    let mut message = Message::new(13);
    message.u32(channel);
    message
}

/// The frames stay shared until [`Incoming::GpadlTornDown`].
pub fn gpadl_teardown(channel: u32, gpadl: u32) -> Message {
    let mut message = Message::new(11);
    message.u32(channel).u32(gpadl);
    message
}

const HEADER_FRAMES: usize = (PAYLOAD - 20) / 8 - 1;
const BODY_FRAMES: usize = (PAYLOAD - 16) / 8;
/// Frames in one GPADL: the length of its list is a 16-bit number of bytes.
pub const GPADL_FRAMES: usize = (u16::MAX as usize - 8) / 8;

/// Messages that share whole frames with the host: a header and as many
/// bodies as the list needs. The answer is [`Incoming::GpadlCreated`].
pub struct Gpadl<'a> {
    channel: u32,
    gpadl: u32,
    frames: &'a [u64],
    sent: usize,
}

/// `frames` are frame numbers, not addresses. `None` — there are none or more
/// than [`GPADL_FRAMES`].
pub fn gpadl_create(channel: u32, gpadl: u32, frames: &[u64]) -> Option<Gpadl<'_>> {
    (1..=GPADL_FRAMES).contains(&frames.len()).then_some(Gpadl {
        channel,
        gpadl,
        frames,
        sent: 0,
    })
}

impl Iterator for Gpadl<'_> {
    type Item = Message;

    fn next(&mut self) -> Option<Message> {
        let left = &self.frames[self.sent..];
        if left.is_empty() {
            return None;
        }
        let (mut message, room) = if self.sent == 0 {
            let mut message = Message::new(8);
            message
                .u32(self.channel)
                .u32(self.gpadl)
                .u16((8 + self.frames.len() * 8) as u16)
                .u16(1)
                // One range: its bytes and the offset in the first frame.
                .u32((self.frames.len() * PAGE) as u32)
                .u32(0);
            (message, HEADER_FRAMES)
        } else {
            let mut message = Message::new(9);
            message.u32(0).u32(self.gpadl);
            (message, BODY_FRAMES)
        };
        let count = left.len().min(room);
        for frame in &left[..count] {
            message.u64(*frame);
        }
        self.sent += count;
        Some(message)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionResponse {
    pub supported: bool,
    /// 0 — connected, otherwise the host has failed.
    pub state: u8,
    pub connection: u32,
}

/// A device offered by the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Offer {
    /// Device class, see [`crate::class`].
    pub interface: Guid,
    pub instance: Guid,
    /// Below [`CHANNELS`], not zero.
    pub channel: u32,
    /// 0 — the device itself, otherwise one more channel of it.
    pub subchannel: u16,
    /// Connection for [`SIGNAL_EVENT`].
    pub connection: u32,
    pub user: [u8; USER_DATA],
}

/// A message from the host. Status 0 is success.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // one at a time, on the stack
pub enum Incoming {
    Version(VersionResponse),
    Offer(Offer),
    OffersDelivered,
    Rescind {
        channel: u32,
    },
    Opened {
        channel: u32,
        request: u32,
        status: u32,
    },
    GpadlCreated {
        channel: u32,
        gpadl: u32,
        status: u32,
    },
    GpadlTornDown {
        gpadl: u32,
    },
    Unloaded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Shorter than its type requires.
    Short,
    /// Not a message to the guest, or one never asked for.
    Kind(u32),
    /// Channel number 0 or above the event flags.
    Channel(u32),
}

impl Incoming {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let word = |at| u32_at(bytes, at).ok_or(Error::Short);
        let channel = |at| match word(at)? {
            number @ 1..CHANNELS => Ok(number),
            number => Err(Error::Channel(number)),
        };
        if bytes.len() < HEADER {
            return Err(Error::Short);
        }
        Ok(match word(0)? {
            1 => Self::Offer(Offer {
                interface: Guid(array(bytes, 8).ok_or(Error::Short)?),
                instance: Guid(array(bytes, 24).ok_or(Error::Short)?),
                user: array(bytes, 60).ok_or(Error::Short)?,
                subchannel: u16_at(bytes, 180).ok_or(Error::Short)?,
                channel: channel(184)?,
                connection: word(192)?,
            }),
            2 => Self::Rescind {
                channel: channel(8)?,
            },
            4 => Self::OffersDelivered,
            6 => Self::Opened {
                channel: channel(8)?,
                request: word(12)?,
                status: word(16)?,
            },
            10 => Self::GpadlCreated {
                channel: channel(8)?,
                gpadl: word(12)?,
                status: word(16)?,
            },
            12 => Self::GpadlTornDown { gpadl: word(8)? },
            15 => {
                let [supported, state] = array(bytes, 8).ok_or(Error::Short)?;
                Self::Version(VersionResponse {
                    supported: supported != 0,
                    state,
                    connection: word(12)?,
                })
            }
            17 => Self::Unloaded,
            kind => return Err(Error::Kind(kind)),
        })
    }
}

/// What lies in a slot of the message page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot<'a> {
    Empty,
    /// Payload for [`Incoming::parse`].
    Channel(&'a [u8]),
    /// Another hypervisor message, a timer for example.
    Other(u32),
    /// The length does not fit the slot.
    Broken,
}

/// Parses a copy of a slot. After it the kernel frees the slot (type 0) and,
/// if [`more`] says so, writes the end-of-message register.
pub fn slot(copy: &[u8; SLOT]) -> Slot<'_> {
    match u32::from_le_bytes([copy[0], copy[1], copy[2], copy[3]]) {
        0 => Slot::Empty,
        CHANNEL_MESSAGE => match copy[16..].get(..usize::from(copy[4])) {
            Some(payload) => Slot::Channel(payload),
            None => Slot::Broken,
        },
        kind => Slot::Other(kind),
    }
}

/// The hypervisor holds another message for this slot. `flags` is byte 5 of
/// the slot itself, read again after the slot is freed.
pub fn more(flags: u8) -> bool {
    flags & 1 != 0
}
