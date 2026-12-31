//! WSOS: what the peer reported with selective acknowledgments (RFC 2018)
//! and what that says about the data in flight (RFC 6675).
//!
//! Without it the sender learned of one lost segment per round trip
//! (NewReno): a window of a megabyte with twenty holes took twenty round
//! trips, and a timeout resent everything that had arrived.

use crate::wire::TcpSeqNumber;

/// Ranges kept; more holes than that are rare, and the highest ranges are
/// forgotten first: their data is at worst sent twice.
const RANGES: usize = 32;

/// Resent pieces remembered; the loss of an older one shows by the timer.
const AGAIN: usize = 16;

/// A piece that went out again in this recovery.
#[derive(Debug, Clone, Copy, Default)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
struct Again {
    start: TcpSeqNumber,
    end: TcpSeqNumber,
    /// When, ms.
    at: u32,
    /// It got lost once more.
    lost: bool,
}

#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(super) struct Scoreboard {
    /// Received ranges above the cumulative ACK: in order, apart, not empty.
    ranges: [(TcpSeqNumber, TcpSeqNumber); RANGES],
    len: usize,
    /// Holes below it were already resent in this recovery.
    resent: Option<TcpSeqNumber>,
    /// The last pieces resent, in the order of sending.
    again: [Again; AGAIN],
    again_len: usize,
    /// After a timeout everything not received below it is lost.
    lost: Option<TcpSeqNumber>,
    /// The cumulative ACK at the last timeout.
    timeout_at: Option<TcpSeqNumber>,
    /// Bytes received above a hole that do not yet make it a loss: the path
    /// reorders. Kept when the reports are forgotten.
    tolerance: usize,
}

impl Scoreboard {
    pub(super) fn new() -> Self {
        Scoreboard {
            ranges: [Default::default(); RANGES],
            len: 0,
            resent: None,
            again: [Again::default(); AGAIN],
            again_len: 0,
            lost: None,
            timeout_at: None,
            tolerance: 0,
        }
    }

    fn ranges(&self) -> &[(TcpSeqNumber, TcpSeqNumber)] {
        &self.ranges[..self.len]
    }

    /// Nothing is known beyond the cumulative ACK.
    pub(super) fn is_clear(&self) -> bool {
        self.len == 0 && self.lost.is_none()
    }

    /// Everything below `una` is received.
    pub(super) fn ack(&mut self, una: TcpSeqNumber) {
        let gone = self.ranges().iter().take_while(|r| r.1 <= una).count();
        self.ranges.copy_within(gone..self.len, 0);
        self.len -= gone;
        // An ACK inside a range: the rest of it is still above the ACK.
        if let Some(first) = self.ranges[..self.len].first_mut() {
            first.0 = first.0.max(una);
        }
        self.keep_again(|a| a.end > una);
        self.lost = self.lost.filter(|&to| to > una);
        self.timeout_at = self.timeout_at.filter(|&at| at == una);
    }

    /// The peer received `start..end`; the data in flight is `una..next`.
    pub(super) fn insert(&mut self, start: TcpSeqNumber, end: TcpSeqNumber, una: TcpSeqNumber, next: TcpSeqNumber) {
        // A range below the ACK reports a duplicate (RFC 2883); one above
        // what was sent is not about this data. The edges are what the peer
        // wrote, and `<` on sequence numbers is no order for them: numbers
        // half the space apart compare both ways, and a range that wide
        // stopped the kernel in `received` (audit of 21 December 2026, С-1).
        // Distances from the ACK are ordered.
        let distance = |n: TcpSeqNumber| n.0.wrapping_sub(una.0) as u32;
        let (from, to, sent) = (distance(start), distance(end), distance(next));
        if sent > i32::MAX as u32 || from == 0 || from >= to || to > sent {
            return;
        }
        // Ranges `from..to` overlap or touch the new one.
        let from = self.ranges().iter().take_while(|r| r.1 < start).count();
        let to = self.ranges().iter().take_while(|r| r.0 <= end).count();
        let (mut start, mut end) = (start, end);
        if from < to {
            start = start.min(self.ranges[from].0);
            end = end.max(self.ranges[to - 1].1);
            self.ranges.copy_within(to..self.len, from + 1);
            self.len -= to - from - 1;
        } else {
            if from == RANGES {
                return;
            }
            let kept = self.len.min(RANGES - 1);
            self.ranges.copy_within(from..kept, from + 1);
            self.len = kept + 1;
        }
        self.ranges[from] = (start, end);
    }

    /// The peer has the segment that ends at `end`.
    pub(super) fn has_end(&self, end: TcpSeqNumber) -> bool {
        self.ranges().iter().any(|r| r.0 < end && end <= r.1)
    }

    /// The peer has the segment that ends at `end`, sent last of all: what it
    /// lacks below is lost. `false` — it does not have it.
    pub(super) fn lost_below(&mut self, end: TcpSeqNumber) -> bool {
        let Some(range) = self.ranges().iter().find(|r| r.0 < end && end <= r.1).copied() else {
            return false;
        };
        self.lost = Some(self.lost.map_or(range.0, |to| to.max(range.0)));
        true
    }

    /// Bytes received out of order.
    pub(super) fn received(&self) -> usize {
        self.ranges().iter().map(|r| r.1 - r.0).sum()
    }

    /// Where the lost data ends: above it the holes may still be on the way.
    /// A byte is lost when more than two segments above it were received, or
    /// more than the path was seen to reorder.
    fn lost_end(&self, mss: usize) -> Option<TcpSeqNumber> {
        let mut above = 0;
        let mut end = None;
        for r in self.ranges().iter().rev() {
            above += r.1 - r.0;
            if above > self.tolerance.max(2 * mss) {
                end = Some(r.0);
                break;
            }
        }
        match (end, self.lost) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        }
    }

    pub(super) fn set_tolerance(&mut self, bytes: usize) {
        self.tolerance = bytes;
    }

    /// The first byte not acknowledged is lost.
    pub(super) fn is_lost(&self, una: TcpSeqNumber, mss: usize) -> bool {
        self.lost_end(mss).is_some_and(|end| end > una)
    }

    /// Calls `f` for every hole in `from..to`.
    fn holes(&self, from: TcpSeqNumber, to: TcpSeqNumber, mut f: impl FnMut(TcpSeqNumber, TcpSeqNumber) -> bool) {
        let mut at = from;
        for r in self.ranges() {
            if r.0 >= to {
                break;
            }
            if r.0 > at && !f(at, r.0) {
                return;
            }
            at = at.max(r.1);
        }
        if at < to {
            f(at, to);
        }
    }

    fn keep_again(&mut self, keep: impl Fn(&Again) -> bool) {
        let mut len = 0;
        for i in 0..self.again_len {
            if keep(&self.again[i]) {
                self.again[len] = self.again[i];
                len += 1;
            }
        }
        self.again_len = len;
    }

    /// Something arrived at `now`: a piece resent `wait` ms ago or earlier
    /// and still missing was lost once more, for what arrives now was sent
    /// after it (RACK, RFC 8985 section 6.2). Without this only the timer
    /// told of it, and on a path that loses every tenth packet each download
    /// waited for it, some with the window down to one segment.
    pub(super) fn arrived(&mut self, now: u32, wait: u32) {
        for i in 0..self.again_len {
            if now.wrapping_sub(self.again[i].at) >= wait {
                self.again[i].lost = true;
            }
        }
    }

    /// The holes of the pieces lost once more.
    fn holes_again(&self, una: TcpSeqNumber, mut f: impl FnMut(TcpSeqNumber, TcpSeqNumber)) {
        for a in self.again[..self.again_len].iter().filter(|a| a.lost && a.end > una) {
            self.holes(a.start.max(una), a.end, |from, to| {
                f(from, to);
                true
            });
        }
    }

    /// Lost data to resend next.
    pub(super) fn hole(&self, una: TcpSeqNumber, mss: usize) -> Option<(TcpSeqNumber, TcpSeqNumber)> {
        let mut first: Option<(TcpSeqNumber, TcpSeqNumber)> = None;
        self.holes_again(una, |a, b| {
            if first.is_none_or(|f| a < f.0) {
                first = Some((a, b));
            }
        });
        if first.is_some() {
            return first;
        }
        self.holes(self.resent_to(una), self.lost_end(mss)?, |a, b| {
            first = Some((a, b));
            false
        });
        first
    }

    /// Bytes of `una..next` that are still in the network: neither received
    /// nor lost, or lost and resent.
    pub(super) fn in_network(&self, una: TcpSeqNumber, next: TcpSeqNumber, mss: usize) -> usize {
        let mut gone = self.received();
        self.holes_again(una, |a, b| gone += b - a);
        if let Some(end) = self.lost_end(mss) {
            self.holes(self.resent_to(una), end, |a, b| {
                gone += b - a;
                true
            });
        }
        (next - una).saturating_sub(gone)
    }

    /// Recovery begins: no hole was resent yet.
    pub(super) fn start(&mut self, una: TcpSeqNumber) {
        self.resent = Some(una);
        self.again_len = 0;
    }

    /// `from..to` went out again at `now`, ms; the holes below it, before.
    pub(super) fn resent(&mut self, from: TcpSeqNumber, to: TcpSeqNumber, now: u32) {
        self.resent = Some(self.resent_to(to));
        for a in self.again[..self.again_len].iter_mut() {
            // Holes are resent from the first one on.
            if a.lost && a.start < to && a.end > from {
                a.start = to;
            }
        }
        self.keep_again(|a| a.start < a.end);
        if self.again_len == AGAIN {
            self.again.copy_within(1.., 0);
            self.again_len -= 1;
        }
        self.again[self.again_len] = Again {
            start: from,
            end: to,
            at: now,
            lost: false,
        };
        self.again_len += 1;
    }

    /// Recovery is over.
    pub(super) fn finish(&mut self) {
        self.resent = None;
        self.again_len = 0;
        self.lost = None;
    }

    /// Everything below it was resent or acknowledged.
    pub(super) fn resent_to(&self, una: TcpSeqNumber) -> TcpSeqNumber {
        self.resent.map_or(una, |to| to.max(una))
    }

    /// No answer for a whole timeout: everything not received is lost.
    /// `false` — the peer's reports cannot be relied on (it dropped what it
    /// had reported, RFC 2018 section 8, or the last timeout changed
    /// nothing): they are forgotten, and everything is to be sent again.
    pub(super) fn timeout(&mut self, una: TcpSeqNumber, next: TcpSeqNumber) -> bool {
        let reneged = self.ranges().first().is_some_and(|r| r.0 <= una);
        if self.is_clear() || reneged || self.timeout_at == Some(una) {
            self.clear();
            return false;
        }
        self.start(una);
        self.lost = Some(next);
        self.timeout_at = Some(una);
        true
    }

    pub(super) fn clear(&mut self) {
        *self = Scoreboard {
            tolerance: self.tolerance,
            ..Self::new()
        };
    }
}

/// Proportional rate reduction (RFC 6937): during recovery as much goes out
/// as arrives. The congestion window alone would let hundreds of lost
/// segments out at once, into the queue that has just overflowed, and lose
/// them again.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(super) struct Reduction {
    /// Bytes in flight when the loss was noticed.
    flight: usize,
    /// Bytes that arrived since then, and bytes sent.
    arrived: usize,
    sent: usize,
    /// Bytes that may go out until the next ACK.
    pub(super) budget: usize,
}

impl Reduction {
    /// `budget` goes out at once.
    pub(super) fn new(flight: usize, budget: usize) -> Self {
        Reduction {
            flight: flight.max(1),
            arrived: 0,
            sent: 0,
            budget,
        }
    }

    /// An ACK reports `arrived` more bytes; `target` is the window after the
    /// reduction, `in_network` what is in the network now.
    pub(super) fn on_ack(&mut self, arrived: usize, target: usize, in_network: usize, mss: usize) {
        if arrived == 0 {
            return;
        }
        self.arrived += arrived;
        self.budget = if in_network > target {
            let share = self.arrived as u64 * target as u64 / self.flight as u64;
            (share as usize).saturating_sub(self.sent)
        } else {
            // Below the target: one segment more than arrived, as slow start.
            self.arrived.saturating_sub(self.sent).max(arrived) + mss
        };
    }

    pub(super) fn on_send(&mut self, len: usize) {
        self.sent += len;
        self.budget = self.budget.saturating_sub(len);
    }
}

#[cfg(test)]
mod test {
    use super::*;

    const MSS: usize = 4;
    const SPAN: usize = 160;

    fn random(state: &mut u64) -> usize {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        (*state >> 20) as usize
    }

    /// A resent piece is lost once more when something arrives long after it.
    #[test]
    fn a_resent_piece_is_lost_again() {
        let at = |n: usize| TcpSeqNumber(-6) + n;
        let mut board = Scoreboard::new();
        // Lost: 0..4 and 8..12 of 40.
        board.insert(at(4), at(8), at(0), at(40));
        board.insert(at(12), at(40), at(0), at(40));
        board.start(at(0));
        assert_eq!(board.hole(at(0), MSS), Some((at(0), at(4))));
        board.resent(at(0), at(4), 100);
        assert_eq!(board.hole(at(0), MSS), Some((at(8), at(12))));
        board.resent(at(8), at(12), 110);
        assert_eq!(board.hole(at(0), MSS), None);
        assert_eq!(board.in_network(at(0), at(40), MSS), 8);
        board.arrived(124, 25);
        assert_eq!(board.hole(at(0), MSS), None);
        // The first is late, the second may still be on its way.
        board.arrived(125, 25);
        assert_eq!(board.hole(at(0), MSS), Some((at(0), at(4))));
        assert_eq!(board.in_network(at(0), at(40), MSS), 4);
        // Part of it goes out, then the rest.
        board.resent(at(0), at(2), 126);
        assert_eq!(board.hole(at(0), MSS), Some((at(2), at(4))));
        board.resent(at(2), at(4), 126);
        assert_eq!(board.hole(at(0), MSS), None);
        assert_eq!(board.in_network(at(0), at(40), MSS), 8);
        // The second arrived: it is no hole, however old.
        board.insert(at(8), at(12), at(0), at(40));
        board.arrived(151, 25);
        assert_eq!(board.hole(at(0), MSS), Some((at(0), at(2))));
        board.ack(at(2));
        assert_eq!(board.hole(at(2), MSS), Some((at(2), at(4))));
        // Many pieces: the oldest are forgotten.
        for i in 0..3 * AGAIN as u32 {
            board.resent(at(2), at(4), 200 + i);
        }
        assert_eq!(board.again_len, AGAIN);
    }

    /// Against an array of bytes, across the wrap of the sequence numbers.
    #[test]
    fn matches_bytes() {
        let mut state = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..3000 {
            let base = TcpSeqNumber(-(SPAN as i32) / 2 + i32::MAX);
            let mut board = Scoreboard::new();
            board.start(base);
            let mut got = [false; SPAN];
            let (mut una, mut resent, mut lost_to) = (0, 0, 0);
            for _ in 0..40 {
                match random(&mut state) % 10 {
                    0 => {
                        una = (una + random(&mut state) % 12).min(SPAN);
                        while una < SPAN && got[una] {
                            una += 1;
                        }
                        board.ack(base + una);
                        resent = resent.max(una);
                    }
                    1 => {
                        // Resend the next hole, or part of it.
                        if let Some((a, b)) = board.hole(base + una, MSS) {
                            let to = (a - base) + 1 + random(&mut state) % (b - a);
                            board.resent(a, base + to, 0);
                            resent = to;
                        }
                    }
                    2 if random(&mut state) % 4 == 0 => {
                        if board.timeout(base + una, base + SPAN) {
                            (resent, lost_to) = (una, SPAN);
                        } else {
                            got[una..].fill(false);
                            (resent, lost_to) = (una, 0);
                        }
                    }
                    _ => {
                        let a = una + 1 + random(&mut state) % 40;
                        let b = a + random(&mut state) % 12;
                        board.insert(base + a, base + b, base + una, base + SPAN);
                        if a < b && b <= SPAN {
                            got[a..b].fill(true);
                        }
                    }
                }
                if lost_to <= una {
                    lost_to = 0;
                }
                let above = |i: usize| got[i.max(una)..].iter().filter(|&&g| g).count();
                let lost = |i: usize| !got[i] && (i < lost_to || above(i) > 2 * MSS);
                assert_eq!(board.received(), above(una));
                assert_eq!(board.is_lost(base + una, MSS), una < SPAN && lost(una));
                let hole = (una.max(resent)..SPAN).find(|&i| lost(i));
                assert_eq!(board.hole(base + una, MSS).map(|h| h.0 - base), hole);
                if let Some((a, b)) = board.hole(base + una, MSS) {
                    assert!((a - base..b - base).all(lost));
                }
                let network = (una..SPAN).filter(|&i| !got[i] && (!lost(i) || i < resent)).count();
                assert_eq!(board.in_network(base + una, base + SPAN, MSS), network);
                let r = board.ranges();
                assert!(r.iter().all(|r| r.0 < r.1) && r.windows(2).all(|w| w[0].1 < w[1].0));
            }
        }
    }

    /// The window shrinks in proportion to what arrives, and a burst of losses
    /// is not resent as a burst.
    #[test]
    fn reduction_follows_arrivals() {
        // 100 segments, one lost, the window goes to 70. Above it the budget
        // alone decides.
        let mut r = Reduction::new(100 * MSS, 0);
        let mut sent = 0;
        for n in 1..=99 {
            let in_network = (100 - n) * MSS + sent;
            r.on_ack(MSS, 70 * MSS, in_network, MSS);
            let room = if in_network > 70 * MSS {
                usize::MAX
            } else {
                70 * MSS - in_network
            };
            let now = r.budget.min(room) / MSS * MSS;
            r.on_send(now);
            sent += now;
            assert!(sent <= (n + 1) * MSS);
        }
        assert!((68 * MSS..=71 * MSS).contains(&sent), "{}", sent / MSS);
        // 100 segments, 60 lost: twice what arrives, at most.
        let mut r = Reduction::new(100 * MSS, MSS);
        r.on_send(MSS);
        let mut sent = MSS;
        for n in 1..=40 {
            let in_network = (40 - n) * MSS + sent;
            r.on_ack(MSS, 70 * MSS, in_network, MSS);
            let now = r.budget.min((70 * MSS).saturating_sub(in_network)) / MSS * MSS;
            r.on_send(now);
            sent += now;
            assert!(sent <= 2 * n * MSS + MSS);
        }
        assert!(sent >= 40 * MSS);
    }

    /// Too many holes: the lowest ranges stay.
    #[test]
    fn keeps_the_lowest() {
        let at = |n: usize| TcpSeqNumber(1000) + n;
        let mut board = Scoreboard::new();
        for i in (0..RANGES + 8).rev() {
            board.insert(at(10 * i + 5), at(10 * i + 10), at(0), at(10_000));
        }
        assert_eq!(board.len, RANGES);
        assert_eq!(board.ranges()[0], (at(5), at(10)));
        assert_eq!(board.ranges()[RANGES - 1].1, at(10 * RANGES));
        board.insert(at(9_000), at(9_010), at(0), at(10_000));
        assert_eq!(board.len, RANGES);
        assert_eq!(board.ranges()[RANGES - 1].1, at(10 * RANGES));
    }

    /// The peer dropped data it had reported, or a timeout did not help:
    /// everything is sent again.
    #[test]
    fn gives_up_on_wrong_reports() {
        let at = |n: usize| TcpSeqNumber(1000) + n;
        let mut board = Scoreboard::new();
        assert!(!board.timeout(at(0), at(100)));
        board.insert(at(10), at(20), at(0), at(100));
        assert!(board.timeout(at(0), at(100)));
        assert_eq!(board.hole(at(0), MSS), Some((at(0), at(10))));
        assert!(!board.timeout(at(0), at(100)));
        assert!(board.is_clear());
        board.insert(at(10), at(20), at(0), at(100));
        board.ack(at(12));
        assert!(!board.timeout(at(12), at(100)));
        assert!(board.is_clear());
    }
}
