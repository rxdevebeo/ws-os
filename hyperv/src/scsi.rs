//! Synthetic SCSI controller (storvsc): packets of its channel and the few
//! SCSI commands a disk needs.
//!
//! After the channel opens the guest sends [`Control`] packets in their order,
//! then any number of [`Command`]s at once. Data lies in guest memory named by
//! the packet ([`crate::ring::Kind::Direct`]), exactly one range.

use crate::{array, u16_at, u32_at};

/// Payload of every packet to the host.
pub const PACKET: usize = 64;
const REQUEST: usize = 12;
const REQUEST_LEN: u16 = 52;
const CDB: usize = REQUEST + 16;
const SENSE: usize = 20;

const COMPLETE_IO: u32 = 1;
const EXECUTE_SRB: u32 = 3;
const REQUEST_COMPLETION: u32 = 1;

/// Protocol versions with one layout of packets, newest first: Windows 10,
/// 8.1 and 8.
pub const VERSIONS: [u16; 3] = [0x0602, 0x0600, 0x0501];
/// Status of a [`Control::Version`] the host does not know.
pub const REVISION_MISMATCH: u32 = 0xc000_0059;

/// Start of the conversation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Control {
    Begin,
    Version(u16),
    /// Answered with [`max_transfer`].
    Properties,
    End,
}

impl Control {
    pub fn packet(self) -> [u8; PACKET] {
        let (operation, argument) = match self {
            Self::Begin => (7, 0),
            Self::End => (8, 0),
            Self::Version(version) => (9, version),
            Self::Properties => (10, 0),
        };
        let mut packet = header(operation);
        packet[REQUEST..][..2].copy_from_slice(&argument.to_le_bytes());
        packet
    }
}

fn header(operation: u32) -> [u8; PACKET] {
    let mut packet = [0; PACKET];
    packet[..4].copy_from_slice(&operation.to_le_bytes());
    packet[4..8].copy_from_slice(&REQUEST_COMPLETION.to_le_bytes());
    packet
}

/// Status of a completion and its payload. `None` — not a completion.
pub fn completion(payload: &[u8]) -> Option<(u32, &[u8])> {
    (u32_at(payload, 0)? == COMPLETE_IO).then_some(())?;
    Some((u32_at(payload, 8)?, payload.get(REQUEST..)?))
}

/// Most bytes in one command, from the payload of the answer to
/// [`Control::Properties`].
pub fn max_transfer(payload: &[u8]) -> Option<u32> {
    u32_at(payload, 12)
}

/// The host adds or removes disks, or one has changed its size.
pub fn is_rescan(payload: &[u8]) -> bool {
    const ENUMERATE_BUS: u32 = 11;
    u32_at(payload, 0) == Some(ENUMERATE_BUS)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Address {
    pub target: u8,
    pub lun: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    None,
    /// Data goes to the guest.
    In,
    Out,
}

/// A SCSI command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Command {
    cdb: [u8; 16],
    cdb_len: u8,
    pub direction: Direction,
    /// Bytes of data.
    pub bytes: u32,
}

impl Command {
    fn new(cdb: &[u8], direction: Direction, bytes: u32) -> Self {
        let mut command = Self {
            cdb: [0; 16],
            cdb_len: cdb.len() as u8,
            direction,
            bytes,
        };
        command.cdb[..cdb.len()].copy_from_slice(cdb);
        command
    }

    /// The answer is for [`disk_name`].
    pub fn inquiry() -> Self {
        const LEN: u8 = INQUIRY as u8;
        Self::new(&[0x12, 0, 0, 0, LEN, 0], Direction::In, LEN.into())
    }

    /// The answer is for [`luns`].
    pub fn report_luns(bytes: u32) -> Self {
        let [a, b, c, d] = bytes.to_be_bytes();
        let cdb = [0xa0, 0, 0, 0, 0, 0, a, b, c, d, 0, 0];
        Self::new(&cdb, Direction::In, bytes)
    }

    /// READ CAPACITY (16); the answer is for [`Capacity::parse`].
    pub fn capacity() -> Self {
        const LEN: u8 = CAPACITY as u8;
        let cdb = [0x9e, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, LEN, 0, 0];
        Self::new(&cdb, Direction::In, LEN.into())
    }

    pub fn read(lba: u64, sectors: u32, bytes: u32) -> Self {
        Self::io(0x88, Direction::In, lba, sectors, bytes)
    }

    pub fn write(lba: u64, sectors: u32, bytes: u32) -> Self {
        Self::io(0x8a, Direction::Out, lba, sectors, bytes)
    }

    fn io(code: u8, direction: Direction, lba: u64, sectors: u32, bytes: u32) -> Self {
        let mut cdb = [0; 16];
        cdb[0] = code;
        cdb[2..10].copy_from_slice(&lba.to_be_bytes());
        cdb[10..14].copy_from_slice(&sectors.to_be_bytes());
        Self::new(&cdb, direction, bytes)
    }

    /// SYNCHRONIZE CACHE (10) for the whole disk.
    pub fn flush() -> Self {
        Self::new(&[0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0], Direction::None, 0)
    }

    /// `timeout_s` is what the host may spend on the command.
    pub fn packet(&self, to: Address, timeout_s: u32) -> [u8; PACKET] {
        const QUEUE_ACTION_ENABLE: u32 = 0x02;
        const DISABLE_SYNCH_TRANSFER: u32 = 0x08;
        const NO_QUEUE_FREEZE: u32 = 0x100;
        // Commands run in parallel: the host picks the tag of each itself. A tag
        // of our own must be unique, or the disk aborts overlapped commands.
        const UNTAGGED: u8 = 0xff;
        const SIMPLE_TAG: u8 = 0x20;
        let (data_in, flag) = match self.direction {
            Direction::Out => (0, 0x80),
            Direction::In => (1, 0x40),
            Direction::None => (2, 0),
        };
        let flags: u32 = QUEUE_ACTION_ENABLE | NO_QUEUE_FREEZE | DISABLE_SYNCH_TRANSFER | flag;
        let mut packet = header(EXECUTE_SRB);
        let request = &mut packet[REQUEST..];
        request[..2].copy_from_slice(&REQUEST_LEN.to_le_bytes());
        request[6] = to.target;
        request[7] = to.lun;
        request[8] = self.cdb_len;
        request[9] = SENSE as u8;
        request[10] = data_in;
        request[12..16].copy_from_slice(&self.bytes.to_le_bytes());
        request[38] = UNTAGGED;
        request[39] = SIMPLE_TAG;
        request[40..44].copy_from_slice(&flags.to_le_bytes());
        request[44..48].copy_from_slice(&timeout_s.to_le_bytes());
        packet[CDB..][..16].copy_from_slice(&self.cdb);
        packet
    }
}

/// What became of a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// So many bytes were moved, never more than asked.
    Done(u32),
    /// The disk reports an event (its size has changed, the bus was reset) and
    /// has not run the command: send it again.
    Attention,
    /// The same, but later.
    Busy,
    /// The disk does not know the command.
    Unsupported,
    Failed {
        srb: u8,
        scsi: u8,
        /// Sense key, additional code and its qualifier.
        sense: [u8; 3],
    },
}

/// Result of `command`, from the payload of [`completion`]. `None` — too
/// short, or the host claims more data than there is room for.
pub fn outcome(command: &Command, payload: &[u8]) -> Option<Outcome> {
    const GOOD: u8 = 0;
    const CHECK_CONDITION: u8 = 2;
    const BUSY: u8 = 8;
    const TASK_SET_FULL: u8 = 0x28;
    const SRB_SUCCESS: u8 = 1;
    const SRB_BUSY: u8 = 5;
    /// Also when there is less data than asked.
    const SRB_OVERRUN: u8 = 0x12;
    const SENSE_VALID: u8 = 0x80;

    let [srb, scsi] = u16_at(payload, 2)?.to_le_bytes();
    let moved = u32_at(payload, 12)?;
    let sense: [u8; SENSE] = array(payload, 16)?;
    let sense = match sense[0] & 0x7f {
        _ if srb & SENSE_VALID == 0 => [0; 3],
        0x70 | 0x71 => [sense[2] & 0xf, sense[12], sense[13]],
        0x72 | 0x73 => [sense[1] & 0xf, sense[2], sense[3]],
        _ => [0; 3],
    };
    let code = srb & 0x3f;
    Some(match (scsi, code) {
        (GOOD, SRB_SUCCESS | SRB_OVERRUN) if moved <= command.bytes => Outcome::Done(moved),
        (GOOD, SRB_SUCCESS | SRB_OVERRUN) => return None,
        (BUSY | TASK_SET_FULL, _) | (GOOD, SRB_BUSY) => Outcome::Busy,
        (CHECK_CONDITION, _) if sense[0] == 6 => Outcome::Attention,
        // ILLEGAL REQUEST, INVALID COMMAND OPERATION CODE.
        (CHECK_CONDITION, _) if sense[..2] == [5, 0x20] => Outcome::Unsupported,
        _ => Outcome::Failed { srb, scsi, sense },
    })
}

/// Bytes of the answer to [`Command::inquiry`].
pub const INQUIRY: usize = 36;

/// Vendor and product of a disk. `None` — nothing there or not a disk.
pub fn disk_name(inquiry: &[u8; INQUIRY]) -> Option<&str> {
    if inquiry[0] != 0 {
        return None;
    }
    let name = core::str::from_utf8(&inquiry[8..32]).unwrap_or("");
    let printable = name.bytes().all(|b| (b' '..=b'~').contains(&b));
    Some(if printable { name.trim() } else { "?" })
}

/// Numbers from the answer to [`Command::report_luns`], those that fit an
/// [`Address`].
pub fn luns(answer: &[u8]) -> impl Iterator<Item = u8> + '_ {
    let bytes = array(answer, 0).map_or(0, u32::from_be_bytes) as usize;
    let list = answer.get(8..).unwrap_or_default();
    let entries = list[..bytes.min(list.len())].as_chunks::<8>().0;
    entries.iter().filter_map(|entry| match entry[0] {
        // Peripheral addressing on bus 0 or flat addressing.
        0 | 0x40 => Some(entry[1]),
        _ => None,
    })
}

/// Bytes of the answer to [`Command::capacity`].
pub const CAPACITY: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capacity {
    /// Bytes in a sector: a power of two from 512 to 4096.
    pub sector: u32,
    /// Whole blocks of 4096 bytes; their bytes fit 64 bits.
    pub blocks: u64,
}

impl Capacity {
    pub fn parse(answer: &[u8; CAPACITY]) -> Option<Self> {
        let last = u64::from_be_bytes(array(answer, 0)?);
        let sector = u32::from_be_bytes(array(answer, 8)?);
        if !sector.is_power_of_two() || !(512..=4096).contains(&sector) {
            return None;
        }
        let bytes = last.checked_add(1)?.checked_mul(sector.into())?;
        Some(Self {
            sector,
            blocks: bytes / 4096,
        })
    }
}
