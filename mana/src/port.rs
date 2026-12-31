//! Port of the card with one queue in each direction: frames.

use crate::command::{self, Direction, Port, Rights, Unit};
use crate::control::Control;
use crate::queue::{Cut, Entries, Piece, UNIT, Work};
use crate::{Card, Failure, Memory, PAGE};
use alloc::collections::VecDeque;

/// Longest entry of a frame to send: long parameters and two pieces.
const LONGEST: u32 = 64;

/// Sizes of the queues, bytes.
const EVENTS: usize = PAGE;
const WORK: usize = 8 * PAGE;
const COMPLETIONS: usize = 8 * PAGE;
/// Frames on their way in one direction, not more: both queues of a direction
/// have room for so many.
pub const FRAMES: usize = COMPLETIONS / 64 - 1;

const _: () = assert!(FRAMES * LONGEST as usize <= WORK);
/// The card learns how far completions are read after so many: without it their
/// queue counts as full.
const READ: usize = FRAMES / 4;

/// Kind of a completion.
mod done {
    pub const RECEIVED: u8 = 1;
    pub const TRUNCATED: u8 = 4;
    pub const FENCE: u8 = 3;
    pub const SENT: u8 = 32;
    /// The card has switched the queue off.
    pub const DEAD: u8 = 42;
}

/// What the card does with a frame to send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Offload {
    /// Where the TCP header is, below 1024. Its checksum field holds the sum of
    /// the pseudo header.
    pub tcp: u16,
    pub v6: bool,
    /// Cut into segments: the pseudo header is summed without the length, and
    /// the length and the checksum of IPv4 are zero.
    pub cut: Option<Cut>,
}

/// A received frame, at the start of its buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arrived {
    /// Bytes; 0 — the frame is no good, the buffer is free.
    pub len: usize,
    /// The card has checked the sum of TCP.
    pub tcp_ok: bool,
}

struct Side<M> {
    work: Work,
    memory: M,
    completions: Entries<8>,
    completed: M,
    handle: u64,
    /// The next completion raises an event.
    armed: bool,
    /// Entries of the queue in order: their length, and the room for a frame.
    entries: VecDeque<(u32, u32)>,
    /// There are entries the card has not been told about.
    fresh: bool,
    /// Completions read since the card was told how far.
    read: usize,
}

pub struct Queue<C: Card> {
    unit: Unit,
    rights: Rights,
    pub port: Port,
    doorbell: u64,
    /// Number of the port for every frame.
    offset: u16,
    events: Entries<2>,
    /// The next event raises the interrupt.
    events_armed: bool,
    event_memory: C::Memory,
    receive: Side<C::Memory>,
    send: Side<C::Memory>,
}

async fn region<C: Card>(
    control: &mut Control<C>,
    unit: Unit,
    size: usize,
) -> Result<(C::Memory, u64), Failure> {
    let memory = control.card.memory(size / PAGE).ok_or("no memory for the queues of the card")?;
    let answer = control.ask(&command::region(unit, memory.phys(), size)).await?;
    Ok((memory, command::wide(&answer, 0).ok_or("bad region")?))
}

impl<M: Memory> Side<M> {
    async fn open<C: Card<Memory = M>>(
        control: &mut Control<C>,
        unit: Unit,
        port: &Port,
        direction: Direction,
        events: u32,
    ) -> Result<Self, Failure> {
        let (memory, work) = region(control, unit, WORK).await?;
        let (completed, completions) = region(control, unit, COMPLETIONS).await?;
        let places = ((work, WORK), (completions, COMPLETIONS));
        let command = command::work(unit, port.handle, direction, places.0, places.1, events);
        let created = command::Created::parse(&control.ask(&command).await?);
        let created = created.ok_or("bad numbers of a queue")?;
        Ok(Self {
            work: match direction {
                Direction::Send => Work::sending(created.work, WORK),
                Direction::Receive => Work::receiving(created.work, WORK),
            },
            memory,
            completions: Entries::completions(created.completions, COMPLETIONS),
            completed,
            handle: created.handle,
            armed: false,
            entries: VecDeque::with_capacity(FRAMES),
            fresh: false,
            read: 0,
        })
    }

    /// The next completion with the room of the frame it is about.
    fn take(&mut self) -> Result<Option<([u64; 8], u32)>, Failure> {
        const BROKEN: Failure = "broken queue of completions";
        let Some(completion) = self.completions.take(&self.completed).map_err(|_| BROKEN)? else {
            return Ok(None);
        };
        self.read += 1;
        if completion[0] as u8 & 0x3f == done::FENCE {
            return Ok(Some((completion, 0)));
        }
        let (len, room) = self.entries.pop_front().ok_or("completion of nothing")?;
        self.work.free(len);
        Ok(Some((completion, room)))
    }
}

impl<C: Card> Queue<C> {
    /// Port with address `mac`, its queues and receiving. `interrupt` — number of
    /// the interrupt for completions.
    pub async fn open(
        control: &mut Control<C>,
        name: &str,
        mac: [u8; 6],
        interrupt: u32,
    ) -> Result<Self, Failure> {
        let (unit, rights) = control.register(name).await?;
        let doorbell = control.map.doorbell(rights.doorbell)?;
        let settings = control.ask(&command::settings(unit)).await?;
        let (ports, _) = command::limits(&settings).ok_or("bad settings")?;
        let mut port = None;
        for index in 0..u32::from(ports).min(16) {
            let answer = control.ask(&command::port(unit, index)).await?;
            port = Port::parse(&answer).filter(|p| p.mac == mac);
            if port.is_some() {
                break;
            }
        }
        let port = port.ok_or("the card has no port with our address")?;

        let answer = control.ask(&command::allow_sending(unit, port.handle, &rights)).await?;
        let offset = command::offset(&answer).ok_or("bad number of the port")?;
        let (event_memory, events) = region(control, unit, EVENTS).await?;
        let command = command::events(unit, &rights, events, EVENTS, interrupt);
        let number = command::word(&control.ask(&command).await?, 0);
        let number = number.filter(|n| *n <= crate::queue::MAX_NUMBER);
        let number = number.ok_or("bad number of a queue")?;
        let send = Side::open(control, unit, &port, Direction::Send, number).await?;
        let receive = Side::open(control, unit, &port, Direction::Receive, number).await?;
        control.ask(&command::receive_to(unit, &port, receive.handle)).await?;
        let events = Entries::events(number, EVENTS);
        Ok(Self {
            unit,
            rights,
            port,
            doorbell,
            offset,
            events,
            events_armed: false,
            event_memory,
            receive,
            send,
        })
    }

    /// Stops receiving and gives the queues back; the first error of the card.
    /// Then [`Control::stop`].
    pub async fn close(&self, control: &mut Control<C>) -> Result<(), Failure> {
        control.hurry();
        let mut result = Ok(());
        for command in [
            command::stop_receiving(self.unit, &self.port),
            command::destroy_work(self.unit, Direction::Receive, self.receive.handle),
            command::destroy_work(self.unit, Direction::Send, self.send.handle),
            command::disable_events(self.unit, self.events.number),
            command::deregister(self.unit),
        ] {
            result = result.and(control.ask(&command).await.map(drop));
        }
        result
    }

    /// Gives the card a buffer for a frame. `false` — the queue is full.
    pub fn post(&mut self, buffer: Piece) -> bool {
        let side = &mut self.receive;
        if side.entries.len() == FRAMES {
            return false;
        }
        let Some(len) = side.work.push(&side.memory, &[], &[buffer], self.rights.key, None) else {
            return false;
        };
        side.entries.push_back((len, buffer.len));
        side.fresh = true;
        true
    }

    /// There is a completion of receiving.
    pub fn has_input(&self) -> bool {
        self.receive.completions.ready(&self.receive.completed)
    }

    /// There is a completion of sending.
    pub fn has_sent(&self) -> bool {
        self.send.completions.ready(&self.send.completed)
    }

    /// The next used buffer, in the order of [`Self::post`].
    pub fn receive(&mut self) -> Result<Option<Arrived>, Failure> {
        loop {
            let Some((completion, room)) = self.receive.take()? else {
                return Ok(None);
            };
            let tcp_ok = completion[0] >> (32 + 27) & 1 != 0;
            let tagged = completion[0] >> (32 + 12) & 1 != 0;
            let len = completion[1] as u16;
            return match completion[0] as u8 & 0x3f {
                done::FENCE => continue,
                // A tagged frame is not for this machine.
                done::RECEIVED if u32::from(len) <= room && !tagged => {
                    Ok(Some(Arrived { len: len.into(), tcp_ok }))
                }
                done::RECEIVED | done::TRUNCATED => Ok(Some(Arrived { len: 0, tcp_ok: false })),
                _ => Err("the card has stopped receiving"),
            };
        }
    }

    pub fn can_send(&self) -> bool {
        self.send.entries.len() < FRAMES && self.send.work.room() >= LONGEST
    }

    /// Puts a frame, one stretch of memory, into the queue. `false` — no room.
    pub fn send(&mut self, frame: Piece, offload: Option<Offload>) -> bool {
        if !self.can_send() {
            return false;
        }
        let side = &mut self.send;
        let mut short = u64::from(side.completions.number) << 8;
        short |= u64::from((side.work.number >> 10) & 0x3fff) << 42;
        if let Some(offload) = offload {
            const V4: u64 = 1 << 2;
            const V6: u64 = 1 << 3;
            const SUM_IP: u64 = 1 << 4;
            const SUM_TCP: u64 = 1 << 5;
            short |= if offload.v6 { V6 } else { V4 };
            short |= SUM_TCP | u64::from(offload.tcp & 0x3ff) << 32;
            if offload.cut.is_some() && !offload.v6 {
                short |= SUM_IP;
            }
        }
        let long = [short | 1, u64::from(self.offset & 0xfff) << 48, 0];
        let parameters = match u8::try_from(self.offset) {
            Ok(offset) => &[short | u64::from(offset) << 56][..],
            Err(_) => &long,
        };
        let cut = offload.and_then(|o| o.cut);
        let headers = cut.map_or(0, |c| u32::from(c.headers));
        debug_assert!(headers < frame.len);
        let pieces = [
            Piece { phys: frame.phys, len: headers },
            Piece { phys: frame.phys + u64::from(headers), len: frame.len - headers },
        ];
        let pieces = if cut.is_some() { &pieces[..] } else { &pieces[1..] };
        let Some(len) = side.work.push(&side.memory, parameters, pieces, self.rights.key, cut)
        else {
            return false;
        };
        side.entries.push_back((len, 0));
        side.fresh = true;
        true
    }

    /// The oldest frame has left, in the order of [`Self::send`]; `false` — the
    /// card has dropped it.
    pub fn sent(&mut self) -> Result<Option<bool>, Failure> {
        let Some((completion, _)) = self.send.take()? else {
            return Ok(None);
        };
        match completion[0] as u8 & 0x3f {
            done::SENT => Ok(Some(true)),
            done::DEAD => Err("the card has stopped sending"),
            _ => Ok(Some(false)),
        }
    }

    /// Frames given to the card for sending.
    pub fn sending(&self) -> usize {
        self.send.entries.len()
    }

    /// Tells the card about everything put into the queues.
    pub fn flush(&mut self, card: &C) {
        for side in [&mut self.receive, &mut self.send] {
            if core::mem::take(&mut side.fresh) {
                let bell = side.work.bell();
                card.ring(self.doorbell + bell.at, bell.value);
            }
            if side.read >= READ {
                (side.read, side.armed) = (0, false);
                let bell = side.completions.bell(false);
                card.ring(self.doorbell + bell.at, bell.value);
            }
        }
    }

    /// The next frame raises the interrupt, with `sent` also the next completion
    /// of sending. What came before is seen in the queues.
    pub fn arm(&mut self, card: &C, sent: bool) -> Result<(), Failure> {
        while let Some(event) =
            self.events.take(&self.event_memory).map_err(|_| "broken queue of events")?
        {
            let number = event[0] as u32 & crate::queue::MAX_NUMBER;
            for side in [&mut self.receive, &mut self.send] {
                side.armed &= side.completions.number != number;
            }
            self.events_armed = false;
        }
        for (side, wanted) in [(&mut self.receive, true), (&mut self.send, sent)] {
            if wanted && !side.armed {
                (side.read, side.armed) = (0, true);
                let bell = side.completions.bell(true);
                card.ring(self.doorbell + bell.at, bell.value);
            }
        }
        if !self.events_armed {
            self.events_armed = true;
            let bell = self.events.bell(true);
            card.ring(self.doorbell + bell.at, bell.value);
        }
        Ok(())
    }
}

const _: () = assert!(LONGEST.is_multiple_of(UNIT));
