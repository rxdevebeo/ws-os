//! Command queues of the card: how they come up, a command and its answer, and
//! what the card says by itself.
//!
//! Commands go one at a time. The queues are looked at, not waited for with an
//! interrupt.

use crate::command::{self, Bad, Command, Rights, Unit};
use crate::queue::{Entries, MAX_NUMBER, Piece, Work};
use crate::registers::Map;
use crate::{Card, Failure, Memory, PAGE};
use alloc::vec::Vec;

/// The card answers in milliseconds; a host that serves its hardware takes
/// longer.
const TIMEOUT_MS: u64 = 10_000;
/// The same when the card is being given back.
const GOODBYE_MS: u64 = 500;

mod event {
    pub const COMPLETION: u8 = 3;
    pub const DOORBELL: u8 = 129;
    pub const NUMBER: u8 = 130;
    pub const READY: u8 = 131;
    pub const NEWS: u8 = 133;
    pub const RESET: u8 = 135;
}

/// What the card says by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum News {
    /// The card wants the driver to let it go and to come back.
    Reset,
    /// Link of a port.
    Link { port: u32, up: bool },
}

pub struct Control<C: Card> {
    pub card: C,
    pub map: Map,
    events: (Entries<2>, C::Memory),
    completions: (Entries<8>, C::Memory),
    receive: (Work, C::Memory),
    send: (Work, C::Memory),
    question: C::Memory,
    answer: C::Memory,
    /// Place of the doorbells of these queues.
    doorbell: u64,
    key: u32,
    number: u32,
    timeout_ms: u64,
    /// Kind and status of the last command that the card refused.
    pub refused: Option<(u32, u32)>,
    /// A command is lost: the queues are of no use any more.
    broken: bool,
}

/// Numbers the card gives the command queues.
#[derive(Default)]
struct Numbers {
    events: Option<u32>,
    doorbell: Option<u32>,
    /// By the code of the event: completions, receiving, sending; key.
    completions: Option<u32>,
    receive: Option<u32>,
    send: Option<u32>,
    key: Option<u32>,
}

impl Numbers {
    /// `true` — the card has told everything.
    fn add(&mut self, event: [u64; 2]) -> Result<bool, Failure> {
        let data = event[0] as u32;
        match kind(event) {
            event::DOORBELL => {
                (self.events, self.doorbell) = (Some(data & 0xffff), Some(data >> 16));
            }
            event::NUMBER => {
                let value = Some(data & MAX_NUMBER);
                match data >> 24 {
                    1 => self.completions = value,
                    2 => self.receive = value,
                    3 => self.send = value,
                    9 => self.key = value,
                    _ => {}
                }
            }
            event::READY => return Ok(true),
            _ => return Err("strange event while the command queues come up"),
        }
        Ok(false)
    }
}

fn kind(event: [u64; 2]) -> u8 {
    (event[1] >> 32) as u8
}

impl<C: Card> Control<C> {
    /// Brings the command queues up. After an error the card may still have the
    /// memory: only [`Map::destroy`] or switching the card off takes it back.
    pub async fn start(card: C) -> Result<Self, Failure> {
        let map = Map::read(&card)?;
        let memory = || card.memory(1).ok_or("no memory for the command queues");
        let (events, completions, receive, send) = (memory()?, memory()?, memory()?, memory()?);
        let (question, answer) = (memory()?, memory()?);
        let pages = [events.phys(), completions.phys(), receive.phys(), send.phys()];
        map.establish(&card, pages, TIMEOUT_MS).await?;

        let mut queue = Entries::events(0, PAGE);
        let mut numbers = Numbers::default();
        let until = card.now_ms() + TIMEOUT_MS;
        loop {
            match queue.take(&events).map_err(|_| "broken queue of events")? {
                Some(event) if numbers.add(event)? => break,
                Some(_) => {}
                None if card.now_ms() > until => return Err("the command queues did not come up"),
                None => card.pause().await,
            }
        }
        const SILENT: Failure = "the card has not told the numbers of the command queues";
        let doorbell = map.doorbell(numbers.doorbell.ok_or(SILENT)?)?;
        queue.number = numbers.events.ok_or(SILENT)?;
        let completion = Entries::completions(numbers.completions.ok_or(SILENT)?, PAGE);
        let receiving = Work::receiving(numbers.receive.ok_or(SILENT)?, PAGE);
        let sending = Work::sending(numbers.send.ok_or(SILENT)?, PAGE);
        let mut control = Self {
            key: numbers.key.ok_or(SILENT)?,
            card,
            map,
            events: (queue, events),
            completions: (completion, completions),
            receive: (receiving, receive),
            send: (sending, send),
            question,
            answer,
            doorbell,
            number: 0,
            timeout_ms: TIMEOUT_MS,
            refused: None,
            broken: false,
        };
        control.ring(|c| c.events.0.bell(false));
        control.expect_answer()?;
        Ok(control)
    }

    fn ring(&mut self, bell: impl FnOnce(&mut Self) -> crate::queue::Bell) {
        let bell = bell(self);
        self.card.ring(self.doorbell + bell.at, bell.value);
    }

    /// Gives the card the page for the next answer.
    fn expect_answer(&mut self) -> Result<(), Failure> {
        let page = [Piece { phys: self.answer.phys(), len: PAGE as u32 }];
        let (work, memory) = &mut self.receive;
        work.push(memory, &[], &page, self.key, None).ok_or("the queue of answers is full")?;
        self.ring(|c| c.receive.0.bell());
        Ok(())
    }

    /// Sends a command and waits for the answer: its body.
    pub async fn ask(&mut self, command: &Command) -> Result<Vec<u8>, Failure> {
        if self.broken {
            return Err("the command queues are broken");
        }
        // Stays so if the wait is dropped halfway.
        self.broken = true;
        let answer = self.exchange(command).await?;
        self.broken = false;
        match command::answer(command, self.number, &answer) {
            Ok(body) => Ok(body.to_vec()),
            Err(Bad::Refused(status)) => {
                self.refused = Some((command.kind, status));
                Err("the card refused a command")
            }
            Err(Bad::Strange) => {
                self.broken = true;
                Err("strange answer to a command")
            }
        }
    }

    async fn exchange(&mut self, command: &Command) -> Result<Vec<u8>, Failure> {
        self.number = self.number.wrapping_add(1);
        let message = command.message(self.number);
        assert!(message.len() <= PAGE && command::ANSWER_HEADER + command.answer <= PAGE);
        let words = (command::ANSWER_HEADER + command.answer).div_ceil(8);
        for i in 0..words {
            self.answer.store(i, 0);
        }
        for (i, chunk) in message.chunks(8).enumerate() {
            let mut word = [0; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            self.question.store(i, u64::from_le_bytes(word));
        }
        let parameters = [
            0,
            0,
            // Whose completions and whose queue it is.
            u64::from(self.completions.0.number) | u64::from(self.send.0.number) << 32,
        ];
        let page = [Piece { phys: self.question.phys(), len: message.len() as u32 }];
        let (work, memory) = &mut self.send;
        let sent = work.push(memory, &parameters, &page, self.key, None);
        let sent = sent.ok_or("the queue of commands is full")?;
        self.ring(|c| c.send.0.bell());

        let until = self.card.now_ms() + self.timeout_ms;
        let (mut taken, mut answered) = (false, false);
        while !(taken && answered) {
            let (queue, memory) = &mut self.completions;
            let found = queue.take(memory).map_err(|_| "broken queue of command completions")?;
            let Some(completion) = found else {
                if self.card.now_ms() > until {
                    return Err("no answer to a command");
                }
                self.card.pause().await;
                continue;
            };
            let end = (completion[7] >> 32) as u32;
            let sending = end >> 24 & 1 != 0;
            let (done, work) = match sending {
                true => (&mut taken, &mut self.send.0),
                false => (&mut answered, &mut self.receive.0),
            };
            if core::mem::replace(done, true) || end & MAX_NUMBER != work.number {
                return Err("strange completion of a command");
            }
            work.free(if sending { sent } else { crate::queue::UNIT });
        }
        self.ring(|c| c.completions.0.bell(false));
        let words = (0..words).flat_map(|i| self.answer.load(i).to_le_bytes()).collect();
        self.expect_answer()?;
        Ok(words)
    }

    /// The next word of the card, if there is one.
    pub fn news(&mut self) -> Result<Option<News>, Failure> {
        let mut seen = false;
        let news = loop {
            let (queue, memory) = &mut self.events;
            let found = queue.take(memory).map_err(|_| "broken queue of events")?;
            let Some(event) = found else { break None };
            seen = true;
            let data = event[0] as u32;
            match (kind(event), data >> 24) {
                (event::RESET, _) => break Some(News::Reset),
                (event::NEWS, code @ (2 | 3)) => {
                    break Some(News::Link { port: data & MAX_NUMBER, up: code == 2 });
                }
                // Completions of commands are looked for in their own queue.
                (event::COMPLETION | event::NEWS, _) => {}
                // New kinds may come.
                _ => {}
            }
        };
        if seen {
            self.ring(|c| c.events.0.bell(false));
        }
        Ok(news)
    }

    /// Finds the network unit and takes it.
    pub async fn register(&mut self, name: &str) -> Result<(Unit, Rights), Failure> {
        if !command::agreed(&self.ask(&command::version(name)).await?) {
            return Err("the card speaks another version of the protocol");
        }
        let units = self.ask(&command::units()).await?;
        let unit = command::network(&units).ok_or("the card has no network unit")?;
        let rights = self.ask(&command::register(unit)).await?;
        let rights = command::rights(&rights).ok_or("bad rights")?;
        Ok((unit, rights))
    }

    /// Hurries: the card is being given back.
    pub fn hurry(&mut self) {
        self.timeout_ms = GOODBYE_MS;
    }

    /// Takes the command queues back. After success the card does not touch any
    /// memory it was given.
    pub async fn stop(&mut self) -> Result<(), Failure> {
        self.broken = true;
        self.map.destroy(&self.card, GOODBYE_MS).await
    }
}
