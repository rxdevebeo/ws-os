//! Wire format for the Google Virtual NIC Admin Queue.
#![no_std]

pub mod dqo;
pub mod irq;

#[cfg(kani)]
mod proofs;

pub const VENDOR: u16 = 0x1ae0;
pub const DEVICE: u16 = 0x0042;
pub const PAGE: usize = 4096;
pub const COMMAND_SIZE: usize = 64;
pub const COMMANDS: usize = PAGE / COMMAND_SIZE;
pub const PASSED: u32 = 1;
pub const UNIMPLEMENTED: u32 = 0xffff_fffe;
pub const DRIVER_INFO_SIZE: usize = 304;

pub type Command = [u8; COMMAND_SIZE];

pub fn describe_device(address: u64) -> Command {
    let mut bytes = [0; COMMAND_SIZE];
    bytes[..4].copy_from_slice(&1u32.to_be_bytes());
    bytes[8..16].copy_from_slice(&address.to_be_bytes());
    bytes[16..20].copy_from_slice(&1u32.to_be_bytes());
    bytes[20..24].copy_from_slice(&(PAGE as u32).to_be_bytes());
    bytes
}

pub fn verify_driver(address: u64) -> Command {
    let mut bytes = [0; COMMAND_SIZE];
    bytes[..4].copy_from_slice(&15u32.to_be_bytes());
    bytes[8..16].copy_from_slice(&(DRIVER_INFO_SIZE as u64).to_be_bytes());
    bytes[16..24].copy_from_slice(&address.to_be_bytes());
    bytes
}

/// Diagnostic builds claim no data-path capabilities.
pub fn probe_driver_info() -> [u8; DRIVER_INFO_SIZE] {
    let mut bytes = [0; DRIVER_INFO_SIZE];
    bytes[48..52].copy_from_slice(b"WSOS");
    bytes[176..185].copy_from_slice(b"gve-probe");
    bytes
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DescriptorError {
    Header,
    TotalLength,
    OptionLength,
}

pub struct Descriptor<'a> {
    pub mac: [u8; 6],
    pub mtu: u16,
    pub tx_entries: u16,
    pub rx_entries: u16,
    pub default_queues: u16,
    pub counters: u16,
    pub max_registered_pages: u64,
    pub tx_pages_per_qpl: u16,
    pub rx_pages_per_qpl: u16,
    options: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
pub enum QueueFormat {
    GqiRawAddressing,
    GqiRda,
    GqiQpl,
    DqoRda,
    DqoQpl,
}

pub struct DeviceOption<'a> {
    pub id: u16,
    pub required_features: u32,
    pub payload: &'a [u8],
}

impl DeviceOption<'_> {
    pub fn queue_format(&self) -> Option<QueueFormat> {
        use QueueFormat::*;
        Some(match (self.id, self.payload.len()) {
            (1, 0) => GqiRawAddressing,
            (2, 4..) => GqiRda,
            (3, 4..) => GqiQpl,
            (4, 8..) => DqoRda,
            (7, 8..) => DqoQpl,
            _ => return None,
        })
    }
}

impl<'a> Descriptor<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, DescriptorError> {
        const HEADER: usize = 40;
        let head = bytes.get(..HEADER).ok_or(DescriptorError::Header)?;
        let total = usize::from(u16_at(head, 32));
        if !(HEADER..=PAGE).contains(&total) || total > bytes.len() {
            return Err(DescriptorError::TotalLength);
        }
        let options = &bytes[HEADER..total];
        let mut remaining = options;
        for _ in 0..u16_at(head, 30) {
            let (_, rest) = split_option(remaining).ok_or(DescriptorError::OptionLength)?;
            remaining = rest;
        }
        let used = options.len() - remaining.len();
        Ok(Self {
            mac: head[24..30].try_into().unwrap(),
            mtu: u16_at(head, 16),
            tx_entries: u16_at(head, 10),
            rx_entries: u16_at(head, 12),
            default_queues: u16_at(head, 14),
            counters: u16_at(head, 18),
            max_registered_pages: u64::from_be_bytes(head[..8].try_into().unwrap()),
            tx_pages_per_qpl: u16_at(head, 20),
            rx_pages_per_qpl: u16_at(head, 22),
            options: &options[..used],
        })
    }

    /// The longest receive ring: a device that lets the driver choose says so
    /// in an option (id 6: features, most RX entries, most TX entries).
    pub fn rx_entries_max(&self, features: u32) -> u16 {
        self.options()
            .find(|opt| opt.id == 6 && opt.required_features == 0 && opt.payload.len() >= 8)
            .filter(|_| features & 1 != 0)
            .map(|opt| u16_at(opt.payload, 4))
            .filter(|most| most.is_power_of_two() && (self.rx_entries..=4096).contains(most))
            .unwrap_or(self.rx_entries)
    }

    pub fn options(&self) -> impl Iterator<Item = DeviceOption<'a>> {
        let mut bytes = self.options;
        core::iter::from_fn(move || {
            let (option, rest) = split_option(bytes)?;
            bytes = rest;
            Some(option)
        })
    }
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

fn split_option(bytes: &[u8]) -> Option<(DeviceOption<'_>, &[u8])> {
    let (head, body) = bytes.split_at_checked(8)?;
    let (payload, rest) = body.split_at_checked(usize::from(u16_at(head, 2)))?;
    Some((
        DeviceOption {
            id: u16_at(head, 0),
            required_features: u32::from_be_bytes(head[4..8].try_into().unwrap()),
            payload,
        },
        rest,
    ))
}
