//! WSOS: the end of the first slow start by the growing delay (HyStart++,
//! RFC 9406). Doubling until a loss drops hundreds of segments at once: the
//! queue on the way overflows a round trip before the sender learns of it.

use super::TcpSeqNumber;
use crate::time::Instant;

/// Samples of a round trip enough to judge it, the first ones: later ones
/// include the queue of this very burst.
const SAMPLES: usize = 8;
/// The delay that counts as a queue is 1/8 of the round trip within these, us.
const MIN_THRESH: u32 = 4_000;
const MAX_THRESH: u32 = 16_000;
/// Rounds of slower growth after which slow start ends, unless the delay goes.
const SLOW_ROUNDS: u8 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(super) enum Growth {
    Double,
    /// The delay grows: a quarter of the usual growth.
    Slow,
    /// The delay stayed: congestion avoidance.
    Stop,
}

#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(super) struct HyStart {
    /// When the first frames of this round went out, and the ACK that each
    /// waits for: they come back in the next round.
    marks: [(Instant, TcpSeqNumber); SAMPLES],
    sent: u8,
    /// The same of the previous round, and how many have come back.
    flying: [(Instant, TcpSeqNumber); SAMPLES],
    awaited: u8,
    taken: u8,
    /// The round ends when this is ACKed.
    end: Option<TcpSeqNumber>,
    /// The shortest round trips of the previous round and of this one, us.
    last: u32,
    current: u32,
    /// Growing slowly: the round trip that started it and the rounds since.
    slow: Option<(u32, u8)>,
    stop: bool,
}

impl HyStart {
    pub(super) const fn new() -> Self {
        HyStart {
            marks: [(Instant::ZERO, TcpSeqNumber(0)); SAMPLES],
            sent: 0,
            flying: [(Instant::ZERO, TcpSeqNumber(0)); SAMPLES],
            awaited: 0,
            taken: 0,
            end: None,
            last: u32::MAX,
            current: u32::MAX,
            slow: None,
            stop: false,
        }
    }

    /// A frame of new data went out; the ACK of `seq` measures it.
    pub(super) fn on_send(&mut self, now: Instant, seq: TcpSeqNumber) {
        if let Some(mark) = self.marks.get_mut(self.sent as usize) {
            *mark = (now, seq);
            self.sent += 1;
        }
    }

    /// `sent` is the highest number sent so far.
    pub(super) fn on_ack(&mut self, now: Instant, ack: TcpSeqNumber, sent: TcpSeqNumber) {
        if self.stop {
            return;
        }
        if self.end.is_none_or(|end| ack >= end) {
            self.next_round(sent);
        }
        while let Some(&(at, seq)) = self.flying[..self.awaited as usize].get(self.taken as usize)
            && ack >= seq
        {
            let rtt = (now - at.min(now)).total_micros().min(u32::MAX as u64) as u32;
            self.current = self.current.min(rtt);
            self.taken += 1;
            if self.taken as usize == SAMPLES {
                self.judge();
            }
        }
    }

    fn next_round(&mut self, sent: TcpSeqNumber) {
        self.judge();
        if let Some((_, rounds)) = self.slow.as_mut() {
            *rounds += 1;
            self.stop = *rounds >= SLOW_ROUNDS;
        }
        if self.current != u32::MAX {
            self.last = self.current;
        }
        self.current = u32::MAX;
        (self.flying, self.awaited, self.taken) = (self.marks, self.sent, 0);
        self.sent = 0;
        self.end = Some(sent);
    }

    fn judge(&mut self) {
        if self.last == u32::MAX || self.current == u32::MAX {
            return;
        }
        match self.slow {
            None => {
                let queue = (self.last / 8).clamp(MIN_THRESH, MAX_THRESH);
                if self.current >= self.last.saturating_add(queue) {
                    self.slow = Some((self.current, 0));
                }
            }
            // A passing delay, not a queue.
            Some((from, _)) if self.current < from => self.slow = None,
            Some(_) => {}
        }
    }

    /// What was sent twice measures nothing (Karn's algorithm).
    pub(super) fn on_retransmit(&mut self) {
        (self.awaited, self.sent) = (0, 0);
    }

    pub(super) fn growth(&self) -> Growth {
        match self.slow {
            _ if self.stop => Growth::Stop,
            Some(_) => Growth::Slow,
            None => Growth::Double,
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    /// Round trips of `delays` ms: ten frames go out on the ACKs of the
    /// previous ten. The end of a round moves a frame back each time, so a
    /// change is seen within two. `at` is the time and the number of the first in flight.
    fn rounds(h: &mut HyStart, at: &mut (i64, TcpSeqNumber), delays: &[i64]) -> Growth {
        for &delay in delays {
            for n in 1..=10 {
                let now = Instant::from_millis(at.0 + delay + n);
                let ack = at.1 + n as usize * 1000;
                h.on_ack(now, ack, at.1 + 9_000 + n as usize * 1000);
                h.on_send(now, ack + 10_000);
            }
            *at = (at.0 + delay, at.1 + 10_000);
        }
        h.growth()
    }

    fn start(seq: i32) -> (HyStart, (i64, TcpSeqNumber)) {
        let mut h = HyStart::new();
        for n in 1..=10 {
            h.on_send(Instant::from_millis(n), TcpSeqNumber(seq) + n as usize * 1000);
        }
        (h, (0, TcpSeqNumber(seq)))
    }

    #[test]
    fn stops_when_the_delay_stays() {
        let (mut h, mut at) = start(0);
        assert_eq!(rounds(&mut h, &mut at, &[40, 40, 41, 42, 44, 46]), Growth::Double);
        assert_eq!(rounds(&mut h, &mut at, &[55, 55]), Growth::Slow);
        assert_eq!(rounds(&mut h, &mut at, &[56, 60, 58, 60, 60, 60]), Growth::Stop);
        // Nothing brings the slow start back.
        assert_eq!(rounds(&mut h, &mut at, &[40, 40]), Growth::Stop);
    }

    #[test]
    fn a_passing_delay_is_forgotten() {
        let (mut h, mut at) = start(0);
        assert_eq!(rounds(&mut h, &mut at, &[40, 40, 60, 60]), Growth::Slow);
        assert_eq!(rounds(&mut h, &mut at, &[41, 41, 41, 41, 41, 41]), Growth::Double);
    }

    #[test]
    fn a_retransmission_measures_nothing() {
        let mut h = HyStart::new();
        let ms = |n| Instant::from_millis(n);
        h.on_send(ms(0), TcpSeqNumber(1000));
        h.on_retransmit();
        h.on_ack(ms(500), TcpSeqNumber(1000), TcpSeqNumber(1000));
        assert_eq!(h.current, u32::MAX);
        // Numbers wrap around.
        let (mut h, mut at) = start(i32::MAX - 15_000);
        assert_eq!(rounds(&mut h, &mut at, &[40, 40, 60, 60]), Growth::Slow);
    }
}
