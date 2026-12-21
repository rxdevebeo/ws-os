//! WSOS: CUBIC (RFC 9438) in integers: the kernel has no floating point.
//! Rewritten from the version of smoltcp, with the initial window, byte
//! counting and use of the window as in `reno.rs`.

use crate::{socket::tcp::RttEstimator, time::Instant};

use super::{Controller, Usage, initial_window, slow_start};

const DEFAULT_MSS: usize = 1024;

/// After a loss 7/10 of the window is left (beta).
const BETA: (usize, usize) = (7, 10);
/// The window farther than this from the loss grows without bound anyway, ms.
const FAR_MS: i64 = 1_000_000;

#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Cubic {
    cwnd: usize,
    mss: usize,
    ssthresh: usize,
    rwnd: usize,
    usage: Usage,
    /// Nothing was ACKed or lost yet: `cwnd` is the initial window.
    fresh: bool,
    in_fast_recovery: bool,
    /// Set on RTO, cleared when new data is ACKed: further RTOs are for the
    /// same loss (RFC 5681 section 3.1).
    in_rto_recovery: bool,

    /// The window at which the last loss happened, the plateau of the curve.
    w_max: usize,
    /// The window right before the last loss.
    prior: usize,
    /// When congestion avoidance began, without the time the window was idle.
    epoch: Option<Instant>,
    last_ack: Instant,
    /// Milliseconds from `epoch` to the plateau.
    k: i64,
    /// What Reno would have now, in 1/1000 of a byte: CUBIC never lags it.
    reno: u64,
}

impl Cubic {
    pub fn new() -> Cubic {
        Cubic {
            cwnd: DEFAULT_MSS * 2,
            mss: DEFAULT_MSS,
            ssthresh: usize::MAX,
            rwnd: 64 * DEFAULT_MSS,
            usage: Usage::default(),
            fresh: true,
            in_fast_recovery: false,
            in_rto_recovery: false,
            w_max: 0,
            prior: 0,
            epoch: None,
            last_ack: Instant::ZERO,
            k: 0,
            reno: 0,
        }
    }

    /// The curve `t` milliseconds after the epoch:
    /// `0.4 * mss * (t - K)^3 + w_max`, in seconds.
    fn curve(&self, t: i64) -> usize {
        let d = (t - self.k).clamp(-FAR_MS, FAR_MS);
        // Milliseconds cubed to units of 1/1000 s^3: no overflow either way.
        let cubed = d * d * d / 1_000_000;
        let grown = cubed * self.mss as i64 * 4 / 10 / 1000;
        (self.w_max as i64 + grown).max(0) as usize
    }

    fn reduce(&mut self) {
        self.fresh = false;
        self.prior = self.cwnd;
        // Fast convergence: the window shrinks from one loss to the next, so
        // others want the place.
        self.w_max = if self.cwnd < self.w_max {
            self.cwnd / 20 * 17
        } else {
            self.cwnd
        };
        // Of the window, not of the part in use, as in Linux: the window is at
        // most twice that part, and responses that take one round trip still
        // do after a loss.
        self.ssthresh = (self.cwnd / BETA.1 * BETA.0).max(2 * self.mss);
        self.epoch = None;
    }
}

/// The integer cube root.
fn cube_root(n: u64) -> u64 {
    let mut root = 0u64;
    for bit in (0..21).rev() {
        let next = root | 1 << bit;
        if next * next * next <= n {
            root = next;
        }
    }
    root
}

impl Controller for Cubic {
    fn window(&self) -> usize {
        self.cwnd
    }

    fn on_ack(&mut self, now: Instant, len: usize, in_flight: usize, rtt: &RttEstimator) {
        // Only ACKs of new data count: window updates and data of the peer
        // neither end the recovery nor grow the window.
        if len == 0 {
            return;
        }
        self.fresh = false;
        self.in_rto_recovery = false;
        let idle = now - self.last_ack.min(now);
        self.last_ack = now;
        self.usage.on_ack(len, in_flight);

        if self.in_fast_recovery {
            self.in_fast_recovery = false;
            self.cwnd = self.ssthresh;
            return;
        }
        let starting = self.cwnd < self.ssthresh;
        if !self.usage.fills(self.cwnd, starting, self.mss) {
            // The time without use is not on the curve (RFC 9438 section 5.8).
            self.epoch = self.epoch.map(|e| (e + idle).min(now));
            return;
        }
        if starting {
            let first = self.ssthresh == usize::MAX;
            match slow_start(rtt, first, self.cwnd, len, self.mss) {
                Some(grow) => self.cwnd = (self.cwnd + grow).min(self.rwnd).max(self.mss),
                None => self.ssthresh = self.cwnd,
            }
            return;
        }

        let epoch = *self.epoch.get_or_insert_with(|| {
            let below = self.w_max.saturating_sub(self.cwnd) as u64;
            if below == 0 {
                self.w_max = self.cwnd;
            }
            // K = cbrt(below / (0.4 * mss)) seconds.
            self.k = cube_root(below * 1000 * 10 / 4 / self.mss as u64 * 1_000_000) as i64;
            self.reno = self.cwnd as u64 * 1000;
            now
        });

        // Reno with the same share of the link: 0.53 of a segment per round
        // trip, a whole one above the window of the last loss.
        let alpha = if self.reno / 1000 < self.prior as u64 { 529 } else { 1000 };
        self.reno += alpha * self.mss as u64 * len as u64 / self.cwnd as u64;
        let reno = (self.reno / 1000) as usize;

        let t = (now - epoch).total_millis() as i64;
        let next = if self.curve(t) < reno {
            reno
        } else {
            // Towards the point of the curve one round trip ahead.
            let target = self
                .curve(t + i64::from(rtt.smoothed_rtt()))
                .clamp(self.cwnd, self.cwnd / 2 * 3);
            self.cwnd + ((target - self.cwnd) as u64 * len as u64 / self.cwnd as u64) as usize
        };
        self.cwnd = next.max(self.cwnd).min(self.rwnd).max(self.mss);
    }

    fn on_dup_ack(&mut self, _now: Instant, len: usize, _in_flight: usize) {
        if self.in_fast_recovery {
            self.cwnd = self.cwnd.saturating_add(len).min(self.rwnd).max(self.mss);
        }
    }

    fn on_loss(&mut self, _now: Instant, _in_flight: usize) {
        // The window is cut once per loss episode.
        if !self.in_fast_recovery {
            self.reduce();
            self.cwnd = self.ssthresh.min(self.rwnd).saturating_add(3 * self.mss);
            self.in_fast_recovery = true;
        }
    }

    fn on_rto(&mut self, _now: Instant, _in_flight: usize) {
        if !self.in_rto_recovery {
            self.reduce();
            self.in_rto_recovery = true;
        }
        // The loss window is one segment, then slow start.
        self.cwnd = self.mss;
        self.in_fast_recovery = false;
    }

    fn set_mss(&mut self, mss: usize) {
        self.mss = mss;
        if self.fresh {
            self.cwnd = initial_window(mss);
        }
    }

    fn set_remote_window(&mut self, remote_window: usize) {
        if self.rwnd < remote_window {
            self.rwnd = remote_window;
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    const MSS: usize = 1460;

    /// A window at 70 of 100 segments right after a loss.
    fn after_loss() -> Cubic {
        let mut c = Cubic::new();
        c.set_mss(MSS);
        c.set_remote_window(1 << 24);
        c.cwnd = 100 * MSS;
        c.on_loss(Instant::ZERO, 100 * MSS);
        assert_eq!(c.window(), 73 * MSS);
        // A second report of the same loss changes nothing.
        c.on_loss(Instant::ZERO, 100 * MSS);
        assert_eq!(c.window(), 73 * MSS);
        c
    }

    /// Round trips of `rtt` ms with the window full until `to` ms.
    fn grow(c: &mut Cubic, rtt: u64, from: u64, to: u64) {
        let rtte = RttEstimator::default();
        for t in (from..to).step_by(rtt as usize) {
            let window = c.window();
            for part in 1..=10 {
                let now = Instant::from_millis(t as i64);
                c.on_ack(now, window / 10, window - window / 10 * part, &rtte);
            }
        }
    }

    #[test]
    fn returns_to_the_window_of_the_loss_and_goes_on() {
        let mut c = after_loss();
        // K = cbrt(30 / 0.4) = 4.2 s.
        grow(&mut c, 100, 0, 1000);
        assert_eq!(c.k / 100, 42);
        let early = c.window();
        assert!(early > 82 * MSS && early < 90 * MSS, "{}", early / MSS);
        grow(&mut c, 100, 1000, 4200);
        let plateau = c.window();
        assert!(plateau > 97 * MSS && plateau < 103 * MSS, "{}", plateau / MSS);
        grow(&mut c, 100, 4200, 10_000);
        assert!(c.window() > 150 * MSS, "{}", c.window() / MSS);
    }

    #[test]
    fn not_slower_than_reno_on_a_short_path() {
        let mut c = after_loss();
        grow(&mut c, 1, 0, 200);
        // 200 round trips: 0.53 of a segment each up to 100 segments, then 1.
        assert!(c.window() > 190 * MSS, "{}", c.window() / MSS);
    }

    #[test]
    fn time_without_use_does_not_count() {
        let mut c = after_loss();
        grow(&mut c, 100, 0, 1000);
        let before = c.window();
        // A minute of small responses, then a full round trip.
        for s in 1..60 {
            c.on_ack(Instant::from_secs(s), MSS, 0, &RttEstimator::default());
        }
        grow(&mut c, 100, 59_000, 59_200);
        assert!(c.window() < before + 10 * MSS, "{}", c.window() / MSS);
    }

    #[test]
    fn extreme_values() {
        for mss in [64, 536, 1460, 8961, 65495] {
            let mut c = Cubic::new();
            c.set_mss(mss);
            assert_eq!(c.window(), initial_window(mss));
            c.set_remote_window(1 << 30);
            c.cwnd = 1 << 30;
            c.on_loss(Instant::ZERO, 1 << 30);
            grow(&mut c, 1 << 30, 0, 1 << 34);
            assert_eq!(c.window(), 1 << 30);
            c.on_rto(Instant::ZERO, 0);
            assert_eq!(c.window(), mss);
            assert!(c.ssthresh >= 2 * mss);
        }
        for n in [0, 1, 7, 8, 26, 27, 1 << 60, u64::MAX] {
            let r = cube_root(n) as u128;
            assert!(r.pow(3) <= n as u128 && (r + 1).pow(3) > n.min((1 << 63) - 1) as u128);
        }
    }
}
