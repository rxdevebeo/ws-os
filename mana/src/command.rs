//! Commands: a header, then the body; answers likewise. All numbers are
//! little-endian.

use alloc::vec::Vec;

/// Bytes of the header of a command and of an answer.
pub const HEADER: usize = 40;
pub const ANSWER_HEADER: usize = 32;

/// Who a command is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unit(pub u32);

/// The command queues themselves.
pub const CONTROL: Unit = Unit(1);
/// Kind of the network unit, in the lower half of its number.
const NETWORK: u32 = 2;

pub mod kind {
    pub const VERSION: u32 = 1;
    pub const LIMITS: u32 = 2;
    pub const UNITS: u32 = 3;
    pub const REGISTER: u32 = 4;
    pub const DEREGISTER: u32 = 5;
    pub const CREATE_QUEUE: u32 = 12;
    pub const DISABLE_QUEUE: u32 = 13;
    pub const CREATE_REGION: u32 = 25;
    pub const NETWORK: u32 = 0x2_0001;
    pub const PORT_SEND: u32 = 0x2_0003;
    pub const CREATE_WORK: u32 = 0x2_0004;
    pub const DESTROY_WORK: u32 = 0x2_0005;
    pub const PORT_RECEIVE: u32 = 0x2_0007;
    pub const PORT: u32 = 0x2_0008;
}

const SENDING: u32 = 1;
const RECEIVING: u32 = 2;
const EVENTS: u32 = 4;

/// Command and the length of the answer without its header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Command {
    pub kind: u32,
    pub unit: Unit,
    body: Vec<u8>,
    pub answer: usize,
}

impl Command {
    fn new(kind: u32, unit: Unit, answer: usize) -> Self {
        Self { kind, unit, body: Vec::new(), answer }
    }

    fn half(mut self, value: u16) -> Self {
        self.body.extend(value.to_le_bytes());
        self
    }

    fn word(mut self, value: u32) -> Self {
        self.body.extend(value.to_le_bytes());
        self
    }

    fn wide(mut self, value: u64) -> Self {
        self.body.extend(value.to_le_bytes());
        self
    }

    /// Whole message with the number that the answer repeats.
    pub fn message(&self, number: u32) -> Vec<u8> {
        // Only the settings of the network unit have a newer answer: it has the
        // largest frame.
        let answer_version = if self.kind == kind::NETWORK { 4u16 } else { 1 };
        let mut bytes = Vec::with_capacity(HEADER + self.body.len());
        let lengths = [HEADER + self.body.len(), ANSWER_HEADER + self.answer];
        for (version, len) in [1, answer_version].into_iter().zip(lengths) {
            bytes.extend(0u32.to_le_bytes());
            bytes.extend(self.kind.to_le_bytes());
            bytes.extend(version.to_le_bytes());
            bytes.extend(0u16.to_le_bytes());
            bytes.extend((len as u32).to_le_bytes());
        }
        bytes.extend(self.unit.0.to_le_bytes());
        bytes.extend(number.to_le_bytes());
        bytes.extend(&self.body);
        bytes
    }
}

/// Why an answer is not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bad {
    /// Too short, or an answer to another command.
    Strange,
    /// The card refused, with this status.
    Refused(u32),
}

pub fn word(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*bytes.get(at..)?.first_chunk()?))
}

pub fn wide(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(*bytes.get(at..)?.first_chunk()?))
}

/// Body of the answer to `command` sent under `number`. An older card answers
/// shorter; the caller has zeroed `bytes` before.
pub fn answer<'a>(command: &Command, number: u32, bytes: &'a [u8]) -> Result<&'a [u8], Bad> {
    let is = |at, value| word(bytes, at) == Some(value);
    if !is(4, command.kind) || !is(16, command.unit.0) || !is(20, number) {
        return Err(Bad::Strange);
    }
    match word(bytes, 24).ok_or(Bad::Strange)? {
        0 => bytes.get(ANSWER_HEADER..ANSWER_HEADER + command.answer).ok_or(Bad::Strange),
        status => Err(Bad::Refused(status)),
    }
}

/// Agrees on the first version of the protocol. The driver promises nothing
/// more; the name is for the logs of the host.
pub fn version(name: &str) -> Command {
    // Neither Linux nor Windows. Without a kind the host refuses.
    const OTHER: u32 = 0x30;
    let mut command = Command::new(kind::VERSION, CONTROL, 40).wide(1).wide(1);
    // Abilities, the version of the driver, the kind and version of the system.
    command.body.resize(16 + 32 + 8 + 8 + 16 + 8 + 4 * 128, 0);
    command.body[56..60].copy_from_slice(&OTHER.to_le_bytes());
    let name = &name.as_bytes()[..name.len().min(127)];
    command.body[88..88 + name.len()].copy_from_slice(name);
    command
}

pub fn agreed(answer: &[u8]) -> bool {
    wide(answer, 0) == Some(1)
}

pub fn units() -> Command {
    Command::new(kind::UNITS, CONTROL, 8 + 64 * 4)
}

/// The network unit from the answer to [`units`].
pub fn network(answer: &[u8]) -> Option<Unit> {
    let count = word(answer, 0)?.min(64) as usize;
    (0..count).filter_map(|i| word(answer, 8 + 4 * i)).find(|id| id & 0xffff == NETWORK).map(Unit)
}

/// What the network unit works with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rights {
    /// Owner of queues.
    pub domain: u32,
    /// Key of the whole memory of the machine.
    pub key: u32,
    /// Page of doorbells.
    pub doorbell: u32,
}

pub fn register(unit: Unit) -> Command {
    Command::new(kind::REGISTER, unit, 12)
}

pub fn rights(answer: &[u8]) -> Option<Rights> {
    Some(Rights { domain: word(answer, 0)?, key: word(answer, 4)?, doorbell: word(answer, 8)? })
}

pub fn deregister(unit: Unit) -> Command {
    Command::new(kind::DEREGISTER, unit, 0)
}

/// Asks for the settings of the network unit.
pub fn settings(unit: Unit) -> Command {
    let command = Command::new(kind::NETWORK, unit, 48);
    command.wide(0).wide(0).wide(0).wide(0).word(1).word(0).word(0).word(0)
}

/// Ports and the largest frame with its Ethernet header; 0 — not told.
pub fn limits(answer: &[u8]) -> Option<(u16, u16)> {
    Some((word(answer, 32)? as u16, word(answer, 40)? as u16))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Port {
    pub mac: [u8; 6],
    pub handle: u64,
    /// Places in the table that spreads frames over queues.
    pub table: u32,
}

pub fn port(unit: Unit, index: u32) -> Command {
    Command::new(kind::PORT, unit, 32).word(index)
}

impl Port {
    pub fn parse(answer: &[u8]) -> Option<Self> {
        let mac = *answer.get(16..)?.first_chunk()?;
        Some(Self { mac, handle: wide(answer, 24)?, table: word(answer, 8)? })
    }
}

/// Tells the card where a queue lies; its number is in the answer.
pub fn region(unit: Unit, phys: u64, size: usize) -> Command {
    let pages = size.div_ceil(crate::PAGE);
    let command = Command::new(kind::CREATE_REGION, unit, 8).wide(size as u64).word(0).word(0);
    let command = command.word(pages as u32).word(pages as u32);
    (0..pages).fold(command, |c, i| c.wide(phys + (i * crate::PAGE) as u64))
}

/// Event queue that raises interrupt `interrupt`; its number is in the answer.
pub fn events(unit: Unit, rights: &Rights, region: u64, size: usize, interrupt: u32) -> Command {
    let command = Command::new(kind::CREATE_QUEUE, unit, 4).word(EVENTS).word(0);
    let command = command.word(rights.domain).word(rights.doorbell).wide(region);
    let command = command.word(0).word(size as u32).word(0).word(interrupt);
    command.word(0).word(0).word(0).word(0)
}

pub fn disable_events(unit: Unit, number: u32) -> Command {
    Command::new(kind::DISABLE_QUEUE, unit, 0).word(EVENTS).word(number).word(1)
}

/// Lets the owner send through the port; the answer is [`offset`].
pub fn allow_sending(unit: Unit, port: u64, rights: &Rights) -> Command {
    let command = Command::new(kind::PORT_SEND, unit, 4).wide(port);
    command.word(rights.domain).word(rights.doorbell)
}

/// Number of the port that every frame carries.
pub fn offset(answer: &[u8]) -> Option<u16> {
    Some(word(answer, 0)? as u16)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Send,
    Receive,
}

impl Direction {
    fn code(self) -> u32 {
        match self {
            Self::Send => SENDING,
            Self::Receive => RECEIVING,
        }
    }
}

/// Region and size of a queue.
pub type Place = (u64, usize);

/// Work queue of a port with its completions, which go to event queue `events`.
pub fn work(
    unit: Unit,
    port: u64,
    direction: Direction,
    work: Place,
    completions: Place,
    events: u32,
) -> Command {
    let command = Command::new(kind::CREATE_WORK, unit, 16).wide(port).word(direction.code());
    let command = command.word(0).wide(work.0).wide(completions.0);
    command.word(work.1 as u32).word(completions.1 as u32).word(0).word(events)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Created {
    pub work: u32,
    pub completions: u32,
    pub handle: u64,
}

impl Created {
    pub fn parse(answer: &[u8]) -> Option<Self> {
        let (work, completions) = (word(answer, 0)?, word(answer, 4)?);
        let handle = wide(answer, 8)?;
        let good = work.max(completions) <= crate::queue::MAX_NUMBER && handle != u64::MAX;
        good.then_some(Self { work, completions, handle })
    }
}

pub fn destroy_work(unit: Unit, direction: Direction, handle: u64) -> Command {
    let command = Command::new(kind::DESTROY_WORK, unit, 0);
    command.word(direction.code()).word(0).wide(handle)
}

/// All frames of the port go to one queue.
pub fn receive_to(unit: Unit, port: &Port, queue: u64) -> Command {
    const FIXED: usize = 72;
    let places = port.table.min(128) as usize;
    let mut command = Command::new(kind::PORT_RECEIVE, unit, 0).wide(port.handle);
    command = command.half(places as u16).half((HEADER + FIXED) as u16);
    // Receiving on, spreading off; new queue, old key, new table.
    command = command.word(1).word(0);
    command.body.extend([1, 0, u8::from(places > 0), 0]);
    command = command.wide(queue);
    command.body.resize(FIXED, 0);
    (0..places).fold(command, |c, _| c.wide(queue))
}

pub fn stop_receiving(unit: Unit, port: &Port) -> Command {
    let mut command = Command::new(kind::PORT_RECEIVE, unit, 0).wide(port.handle);
    // The table and the rest stay as they are.
    command = command.word(0).word(0).word(0);
    command.body.resize(72, 0);
    command
}
