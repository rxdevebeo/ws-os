//! WSOS: pacing for a far client. A window of a megabyte goes out of the card
//! at once, and a queue on the way that is shorter than it drops hundreds of
//! segments. So the sending goes slightly faster than what the path has been
//! seen to deliver: the queue stays short, and a path that takes the burst
//! loses no time, unlike with a window spread over the whole round trip.

use crate::time::{Duration, Instant};

/// A measurement of the rate: not shorter than this in time and segments.
const SAMPLE_US: u64 = 1_000;
const SAMPLE_SEGMENTS: usize = 16;
/// The highest rate is remembered for this many round trips.
const ROUNDS: usize = 8;
/// A paced burst: this long, but not fewer segments than the initial window.
const BURST_US: u64 = 500;
const BURST_SEGMENTS: usize = 10;
/// Faster than measured, or the rate would never be seen to grow.
const GAIN: (u64, u64) = (9, 8);

#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(super) struct Pace {
    /// The highest rates of the last round trips, bytes per millisecond.
    best: [u64; ROUNDS],
    round: usize,
    round_end: Instant,
    /// The measurement in progress: since when, and how much came then.
    since: Option<Instant>,
    bytes: usize,
    /// When the link will have passed on all that was sent.
    clear_at: Instant,
    /// The sending rate, bytes per millisecond; 0 — not paced.
    rate: u64,
    burst: Duration,
}

impl Pace {
    pub(super) const fn new() -> Self {
        Pace {
            best: [0; ROUNDS],
            round: 0,
            round_end: Instant::ZERO,
            since: None,
            bytes: 0,
            clear_at: Instant::ZERO,
            rate: 0,
            burst: Duration::ZERO,
        }
    }

    /// The peer reported `len` more bytes. `srtt` is in ms, 0 — unknown;
    /// `window` is what a round trip takes anyway.
    pub(super) fn on_ack(&mut self, now: Instant, len: usize, mss: usize, srtt: u32, window: usize) {
        if len == 0 {
            return;
        }
        let Some(since) = self.since else {
            self.since = Some(now);
            return;
        };
        self.bytes += len;
        let took = (now - since.min(now)).total_micros();
        // A pause in the sending, not the rate of the path.
        if took > u64::from(srtt) * 500 {
            (self.since, self.bytes) = (Some(now), 0);
            return;
        }
        if took >= SAMPLE_US && self.bytes >= SAMPLE_SEGMENTS * mss {
            let rate = self.bytes as u64 * 1000 / took;
            self.best[self.round] = self.best[self.round].max(rate);
            (self.since, self.bytes) = (Some(now), 0);
        }
        let best = self.best.iter().copied().max().unwrap_or(0);
        if now >= self.round_end {
            self.round = (self.round + 1) % ROUNDS;
            self.best[self.round] = 0;
            self.round_end = now + Duration::from_millis(u64::from(srtt.max(1)));
        }
        if best == 0 || srtt == 0 {
            self.rate = 0;
            return;
        }
        // Without congestion control the window is unlimited.
        let least = (window as u64).saturating_mul(5) / 4 / u64::from(srtt);
        self.rate = (best * GAIN.0 / GAIN.1).max(least).max(1);
        let segments = (BURST_SEGMENTS * mss) as u64 * 1000 / self.rate;
        self.burst = Duration::from_micros(BURST_US.max(segments));
    }

    pub(super) fn on_send(&mut self, now: Instant, len: usize) {
        if self.rate > 0 {
            let takes = Duration::from_micros(len as u64 * 1000 / self.rate);
            self.clear_at = self.clear_at.max(now) + takes;
        }
    }

    /// Too much has gone out: until when to wait.
    pub(super) fn wait(&self, now: Instant) -> Option<Instant> {
        if self.rate == 0 || self.clear_at <= now + self.burst {
            return None;
        }
        // Until a half of the burst is clear, not a segment at a time.
        Some(self.clear_at - self.burst / 2)
    }
}
