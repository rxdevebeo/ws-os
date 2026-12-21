use crate::time::Instant;

use super::RttEstimator;
#[cfg(any(feature = "socket-tcp-reno", feature = "socket-tcp-cubic"))]
use super::hystart::Growth;

pub(super) mod no_control;

#[cfg(feature = "socket-tcp-cubic")]
pub(super) mod cubic;

#[cfg(feature = "socket-tcp-reno")]
pub(super) mod reno;

#[allow(unused_variables)]
pub(super) trait Controller {
    /// Returns the number of bytes that can be sent.
    fn window(&self) -> usize;

    /// Set the remote window size.
    fn set_remote_window(&mut self, remote_window: usize) {}

    fn on_ack(&mut self, now: Instant, len: usize, in_flight: usize, rtt: &RttEstimator) {}

    /// Fired on each duplicate ack received, after `on_loss` has been called.
    fn on_dup_ack(&mut self, now: Instant, len: usize, in_flight: usize) {}

    /// Fired on a retransmission timeout.
    fn on_rto(&mut self, now: Instant, in_flight: usize) {}

    /// Fired after an inferred loss via three duplicate acks.
    fn on_loss(&mut self, now: Instant, in_flight: usize) {}

    fn pre_transmit(&mut self, now: Instant) {}

    fn post_transmit(&mut self, now: Instant, len: usize) {}

    /// Set the maximum segment size.
    fn set_mss(&mut self, mss: usize) {}
}

/// WSOS: the initial window of RFC 6928: ten segments, at most 14600 bytes
/// (two segments when these are larger), as in Linux. It was 2048 bytes for
/// any MSS, and every new connection spent several round trips more.
#[cfg(any(feature = "socket-tcp-reno", feature = "socket-tcp-cubic"))]
fn initial_window(mss: usize) -> usize {
    (10 * mss).min(14600.max(2 * mss))
}

/// WSOS: how much the window grows in slow start for `len` ACKed bytes; `None`
/// when the growing delay ends it. Short windows make no queue to look for.
#[cfg(any(feature = "socket-tcp-reno", feature = "socket-tcp-cubic"))]
fn slow_start(rtt: &RttEstimator, first: bool, cwnd: usize, len: usize, mss: usize) -> Option<usize> {
    if !first {
        // After a loss an ACK may cover data received before it.
        return Some(len.min(mss));
    }
    match rtt.hystart.growth() {
        _ if cwnd < 16 * mss => Some(len),
        Growth::Double => Some(len),
        Growth::Slow => Some(len / 4),
        Growth::Stop => None,
    }
}

/// WSOS: how much of the window is used (RFC 7661): the most bytes in flight
/// in this round trip and the bytes ACKed since it began. Small responses
/// leave most of the window unused, and growing on their ACKs would let a
/// large one go out as a burst that the network never took before.
#[cfg(any(feature = "socket-tcp-reno", feature = "socket-tcp-cubic"))]
#[derive(Debug, Clone, Copy, Default)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
struct Usage {
    flight: usize,
    round: usize,
}

#[cfg(any(feature = "socket-tcp-reno", feature = "socket-tcp-cubic"))]
impl Usage {
    fn on_ack(&mut self, len: usize, in_flight: usize) {
        let sent = in_flight + len;
        if self.round >= self.flight {
            (self.flight, self.round) = (sent, 0);
        }
        self.flight = self.flight.max(sent);
        self.round += len;
    }

    /// The window is used enough to grow: in slow start up to twice the bytes
    /// in flight, as in Linux, later when it is nearly full.
    fn fills(&self, cwnd: usize, slow_start: bool, mss: usize) -> bool {
        if slow_start {
            cwnd < 2 * self.flight
        } else {
            cwnd <= self.flight + (cwnd / 4).max(3 * mss)
        }
    }
}

#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(super) enum AnyController {
    None(no_control::NoControl),

    #[cfg(feature = "socket-tcp-reno")]
    Reno(reno::Reno),

    #[cfg(feature = "socket-tcp-cubic")]
    Cubic(cubic::Cubic),
}

impl AnyController {
    /// Create a new congestion controller.
    /// `AnyController::new()` selects the best congestion controller based on the features.
    ///
    /// - If `socket-tcp-cubic` feature is enabled, it will use `Cubic`.
    /// - If `socket-tcp-reno` feature is enabled, it will use `Reno`.
    /// - If both `socket-tcp-cubic` and `socket-tcp-reno` features are enabled, it will use `Cubic`.
    ///    - `Cubic` is more efficient regarding throughput.
    ///    - `Reno` is more conservative and is suitable for low-power devices.
    /// - If no congestion controller is available, it will use `NoControl`.
    ///
    /// Users can also select a congestion controller manually by [`super::Socket::set_congestion_control()`]
    /// method at run-time.
    #[allow(unreachable_code)]
    #[inline]
    pub fn new() -> Self {
        // WSOS: `WSOS_TCP_CC=none|reno|cubic` at build time picks the
        // controller among the compiled ones (A/B on the EC2 stand).
        match option_env!("WSOS_TCP_CC") {
            Some("none") => return AnyController::None(no_control::NoControl),
            #[cfg(feature = "socket-tcp-reno")]
            Some("reno") => return AnyController::Reno(reno::Reno::new()),
            #[cfg(feature = "socket-tcp-cubic")]
            Some("cubic") => return AnyController::Cubic(cubic::Cubic::new()),
            _ => {}
        }

        #[cfg(feature = "socket-tcp-cubic")]
        {
            return AnyController::Cubic(cubic::Cubic::new());
        }

        #[cfg(feature = "socket-tcp-reno")]
        {
            return AnyController::Reno(reno::Reno::new());
        }

        AnyController::None(no_control::NoControl)
    }

    /// WSOS: the same kind of controller in its initial state, for a new
    /// connection on a reused socket (no `cwnd`/`ssthresh` carried over).
    pub fn renew(&mut self) {
        *self = match self {
            AnyController::None(_) => AnyController::None(no_control::NoControl),
            #[cfg(feature = "socket-tcp-reno")]
            AnyController::Reno(_) => AnyController::Reno(reno::Reno::new()),
            #[cfg(feature = "socket-tcp-cubic")]
            AnyController::Cubic(_) => AnyController::Cubic(cubic::Cubic::new()),
        };
    }

    #[inline]
    pub fn inner_mut(&mut self) -> &mut dyn Controller {
        match self {
            AnyController::None(n) => n,

            #[cfg(feature = "socket-tcp-reno")]
            AnyController::Reno(r) => r,

            #[cfg(feature = "socket-tcp-cubic")]
            AnyController::Cubic(c) => c,
        }
    }

    #[inline]
    pub fn inner(&self) -> &dyn Controller {
        match self {
            AnyController::None(n) => n,

            #[cfg(feature = "socket-tcp-reno")]
            AnyController::Reno(r) => r,

            #[cfg(feature = "socket-tcp-cubic")]
            AnyController::Cubic(c) => c,
        }
    }
}
