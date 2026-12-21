//! Integration services of Hyper-V: shutdown requested by the host
//! ([`crate::class::SHUTDOWN`]) and the heartbeat ([`crate::class::HEARTBEAT`]).
//!
//! The host speaks first: version negotiation, then requests. Each packet
//! payload is a pipe header (`type`, `len`), a message header and the
//! message. The guest answers every request with the same header turned into
//! a response ([`answer`]).

use crate::{array, u16_at, u32_at};

/// Longest message the host sends (the shutdown message with its text).
pub const MAX_MESSAGE: usize = PIPE + HEADER + 12 + 2048;

const PIPE: usize = 8;
const PIPE_DATA: u32 = 1;
const HEADER: usize = 20;

const NEGOTIATE: u16 = 0;
const HEARTBEAT: u16 = 1;
const SHUTDOWN: u16 = 3;

const TRANSACTION: u8 = 1;
const RESPONSE: u8 = 4;

const SUCCESS: u32 = 0;
const FAIL: u32 = 0x8000_4005;

/// Framework versions, newest first.
const FRAMEWORK: [u32; 2] = [ver(3, 0), ver(1, 0)];
const SHUTDOWN_VERSIONS: [u32; 4] = [ver(3, 2), ver(3, 1), ver(3, 0), ver(1, 0)];
const HEARTBEAT_VERSIONS: [u32; 2] = [ver(3, 0), ver(1, 0)];

const FORCE: u32 = 1;
const RESTART: u32 = 2;
const HIBERNATE: u32 = 4;

/// The heartbeat says the guest is healthy.
const HEALTHY: u32 = 1;

/// `major` in the low half: the order of the two `u16` in memory.
const fn ver(major: u16, minor: u16) -> u32 {
    major as u32 | (minor as u32) << 16
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    Shutdown,
    Heartbeat,
}

/// What a message of the host asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// Versions agreed on (`major`, `minor` of the framework and the
    /// service); `None` — none in common, the host is told so.
    Negotiated(Option<[(u16, u16); 2]>),
    /// Stop the machine: restart it or power it off. `force` — the host does
    /// not wait for programs.
    Shutdown {
        restart: bool,
        force: bool,
    },
    /// Hibernation: refused.
    Hibernate,
    Heartbeat,
    /// A message of another kind, or a response: not answered.
    Other(u16),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The pipe header is not a data packet, or the lengths do not fit.
    Pipe,
    /// The message is shorter than its header says.
    Short,
    /// `out` cannot hold the answer.
    Room,
}

/// Reads one packet payload of the host and writes the answer into `out`:
/// its length (0 — none is owed) and what the host asked for. The answer
/// carries the transaction of the request; it is sent as an in-band packet.
pub fn answer(service: Service, payload: &[u8], out: &mut [u8]) -> Result<(usize, Event), Error> {
    if u32_at(payload, 0) != Some(PIPE_DATA) {
        return Err(Error::Pipe);
    }
    let len = u32_at(payload, 4).ok_or(Error::Pipe)? as usize;
    let message = payload
        .get(PIPE..PIPE.saturating_add(len))
        .ok_or(Error::Pipe)?;
    let header: [u8; HEADER] = array(message, 0).ok_or(Error::Short)?;
    let kind = u16_at(&header, 4).ok_or(Error::Short)?;
    let size = usize::from(u16_at(&header, 10).ok_or(Error::Short)?);
    let flags = header[17];
    let body = message.get(HEADER..HEADER + size).ok_or(Error::Short)?;
    if flags & RESPONSE != 0 {
        return Ok((0, Event::Other(kind)));
    }
    let (status, reply, event): (u32, &[u8], Event) = match (kind, service) {
        (NEGOTIATE, _) => {
            let known: &[u32] = match service {
                Service::Shutdown => &SHUTDOWN_VERSIONS,
                Service::Heartbeat => &HEARTBEAT_VERSIONS,
            };
            let picked = negotiate(body, known)?;
            let mut reply = [0; 16];
            if let Some([framework, version]) = picked {
                reply[..4].copy_from_slice(&[1, 0, 1, 0]);
                reply[8..12].copy_from_slice(&framework.to_le_bytes());
                reply[12..].copy_from_slice(&version.to_le_bytes());
            }
            let event = Event::Negotiated(picked.map(|v| v.map(|v| (v as u16, (v >> 16) as u16))));
            let len = if picked.is_some() { 16 } else { 8 };
            return respond(&header, SUCCESS, &reply[..len], event, out);
        }
        (SHUTDOWN, Service::Shutdown) => {
            let flags = u32_at(body, 8).ok_or(Error::Short)?;
            if flags & HIBERNATE != 0 {
                (FAIL, &[], Event::Hibernate)
            } else {
                let event = Event::Shutdown {
                    restart: flags & RESTART != 0,
                    force: flags & FORCE != 0,
                };
                (SUCCESS, &[], event)
            }
        }
        (HEARTBEAT, Service::Heartbeat) => {
            let sequence = array::<8>(body, 0)
                .map(u64::from_le_bytes)
                .ok_or(Error::Short)?;
            let mut reply = [0; 16];
            reply[..8].copy_from_slice(&sequence.wrapping_add(1).to_le_bytes());
            reply[8..12].copy_from_slice(&HEALTHY.to_le_bytes());
            return respond(&header, SUCCESS, &reply, Event::Heartbeat, out);
        }
        (other, _) => return Ok((0, Event::Other(other))),
    };
    respond(&header, status, reply, event, out)
}

/// The newest of `known` the host offers, for the framework and the service.
fn negotiate(body: &[u8], known: &[u32]) -> Result<Option<[u32; 2]>, Error> {
    let frameworks = usize::from(u16_at(body, 0).ok_or(Error::Short)?);
    let versions = usize::from(u16_at(body, 2).ok_or(Error::Short)?);
    let list = |from: usize, count: usize| -> Result<_, Error> {
        let bytes = body.get(from..from + count * 4).ok_or(Error::Short)?;
        Ok(bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|v| u32::from_le_bytes(*v)))
    };
    let newest = |offered: &mut dyn Iterator<Item = u32>, known: &[u32]| {
        offered
            .filter(|v| known.contains(v))
            .max_by_key(|&v| (v as u16, (v >> 16) as u16))
    };
    let framework = newest(&mut list(8, frameworks)?, &FRAMEWORK);
    let version = newest(&mut list(8 + frameworks * 4, versions)?, known);
    Ok(framework.zip(version).map(|(f, v)| [f, v]))
}

fn respond(
    request: &[u8; HEADER],
    status: u32,
    body: &[u8],
    event: Event,
    out: &mut [u8],
) -> Result<(usize, Event), Error> {
    let len = HEADER + body.len();
    let out = out.get_mut(..PIPE + len).ok_or(Error::Room)?;
    out[..4].copy_from_slice(&PIPE_DATA.to_le_bytes());
    out[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    let header = &mut out[PIPE..PIPE + HEADER];
    header.copy_from_slice(request);
    header[10..12].copy_from_slice(&(body.len() as u16).to_le_bytes());
    header[12..16].copy_from_slice(&status.to_le_bytes());
    header[17] = TRANSACTION | RESPONSE;
    header[18..20].fill(0);
    out[PIPE + HEADER..].copy_from_slice(body);
    Ok((PIPE + len, event))
}
