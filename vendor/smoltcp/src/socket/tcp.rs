// Heads up! Before working on this file you should read, at least, RFC 793 and
// the parts of RFC 1122 that discuss TCP, as well as RFC 7323 for some of the TCP options.
// Consult RFC 7414 when implementing a new feature.

use core::fmt::Display;
#[cfg(feature = "async")]
use core::task::Waker;
use core::{fmt, mem};

use crate::phy::PacketMeta;
#[cfg(feature = "async")]
use crate::socket::WakerRegistration;
use crate::socket::{Context, PollAt};
use crate::storage::{Assembler, RingBuffer};
use crate::time::{Duration, Instant};
use crate::wire::{
    IpAddress, IpEndpoint, IpListenEndpoint, IpProtocol, IpRepr, TCP_HEADER_LEN, TcpControl,
    TcpRepr, TcpSeqNumber, TcpTimestampGenerator, TcpTimestampRepr,
};

mod congestion;
mod hystart;
mod pace;
mod sack;

macro_rules! tcp_trace {
    ($($arg:expr),*) => (net_log!(trace, $($arg),*));
}

/// Error returned by [`Socket::listen`]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ListenError {
    InvalidState,
    Unaddressable,
}

impl Display for ListenError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            ListenError::InvalidState => write!(f, "invalid state"),
            ListenError::Unaddressable => write!(f, "unaddressable destination"),
        }
    }
}

impl core::error::Error for ListenError {}

/// Error returned by [`Socket::connect`]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ConnectError {
    InvalidState,
    Unaddressable,
}

impl Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            ConnectError::InvalidState => write!(f, "invalid state"),
            ConnectError::Unaddressable => write!(f, "unaddressable destination"),
        }
    }
}

impl core::error::Error for ConnectError {}

/// Error returned by [`Socket::send`]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum SendError {
    InvalidState,
}

impl Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            SendError::InvalidState => write!(f, "invalid state"),
        }
    }
}

impl core::error::Error for SendError {}

/// Error returned by [`Socket::recv`]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum RecvError {
    InvalidState,
    Finished,
}

impl Display for RecvError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            RecvError::InvalidState => write!(f, "invalid state"),
            RecvError::Finished => write!(f, "operation finished"),
        }
    }
}

impl core::error::Error for RecvError {}

/// A TCP socket ring buffer.
pub type SocketBuffer<'a> = RingBuffer<'a, u8>;

/// The state of a TCP socket, according to [RFC 793].
///
/// [RFC 793]: https://tools.ietf.org/html/rfc793
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum State {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            State::Closed => write!(f, "CLOSED"),
            State::Listen => write!(f, "LISTEN"),
            State::SynSent => write!(f, "SYN-SENT"),
            State::SynReceived => write!(f, "SYN-RECEIVED"),
            State::Established => write!(f, "ESTABLISHED"),
            State::FinWait1 => write!(f, "FIN-WAIT-1"),
            State::FinWait2 => write!(f, "FIN-WAIT-2"),
            State::CloseWait => write!(f, "CLOSE-WAIT"),
            State::Closing => write!(f, "CLOSING"),
            State::LastAck => write!(f, "LAST-ACK"),
            State::TimeWait => write!(f, "TIME-WAIT"),
        }
    }
}

/// RFC 6298: (2.1) Until a round-trip time (RTT) measurement has been made for a
/// segment sent between the sender and receiver, the sender SHOULD
/// set RTO <- 1 second,
const RTTE_INITIAL_RTO: u32 = 1000;

// Minimum "safety margin" for the RTO that kicks in when the
// variance gets very low.
const RTTE_MIN_MARGIN: u32 = 5;

/// K, according to RFC 6298
const RTTE_K: u32 = 4;

/// WSOS: retransmissions by the RTO timer and fast retransmits, all sockets
/// (kernel metrics `tcp_rto_retransmits`, `tcp_fast_retransmits`).
pub static WSOS_RTO_RETRANSMITS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
pub static WSOS_FAST_RETRANSMITS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// WSOS: retransmissions on a partial ACK in NewReno recovery
/// (kernel metric `tcp_partial_ack_retransmits`).
pub static WSOS_PARTIAL_ACK_RETRANSMITS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// WSOS: frames of lost data resent by the SACK reports of the peer
/// (kernel metric `tcp_sack_retransmits`).
pub static WSOS_SACK_RETRANSMITS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// WSOS: RTOs by situation (kernel metrics `tcp_rto_in_recovery`,
/// `tcp_rto_few_dup_acks`): in NewReno recovery — a retransmission was lost
/// too; outside it with fewer than three duplicate ACKs — the tail of the
/// window was lost and nothing after it could signal the loss.
pub static WSOS_RTO_IN_RECOVERY: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
pub static WSOS_RTO_FEW_DUP_ACKS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// WSOS: loss probes (kernel metric `tcp_loss_probes`), see `Socket::arm_retransmit`.
pub static WSOS_LOSS_PROBES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// WSOS: path MTU search without ICMP (kernel metrics `tcp_mtu_lowered`,
/// `tcp_mtu_probes`, `tcp_mtu_raised`), see `Socket::lower_mss` and
/// `Socket::raise_size`.
pub static WSOS_MTU_LOWERED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
pub static WSOS_MTU_PROBES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
pub static WSOS_MTU_RAISED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// WSOS: RTOs in a row, with no ACK of new data, of a segment that a smaller
/// MSS would shorten, before the path is taken for an MTU black hole (as
/// `tcp_retries1` in Linux).
const MTU_BLACKHOLE_RTOS: u8 = 3;
/// WSOS: IP packet sizes tried one by one in a black hole, IPv4 and IPv6:
/// Ethernet (from jumbo frames), the IPv6 minimum (passes nearly every
/// tunnel), the floor of `Socket::path_mtu`.
const MTU_STEPS_V4: [usize; 3] = [1500, 1280, 552];
const MTU_STEPS_V6: [usize; 2] = [1500, 1280];
/// WSOS: pause before the full MSS is tried again: after a guess from
/// timeouts (doubles with every try up to the maximum: an outage looks the
/// same and must not shrink the segments for good) and after ICMP (RFC 1191:
/// not sooner than 10 minutes).
const MTU_RAISE_MIN: Duration = Duration::from_secs(10);
const MTU_RAISE_MAX: Duration = Duration::from_secs(600);
/// WSOS: segments that have to follow the probe, so that its loss brings
/// duplicate ACKs and is repaired without a timeout.
const MTU_RAISE_TAIL: usize = 4;

/// WSOS: a segment of the full size sent to find out whether it passes.
#[derive(Debug, Clone, Copy)]
struct MssProbe {
    start: TcpSeqNumber,
    end: TcpSeqNumber,
    /// The MSS to take if it is ACKed.
    mss: usize,
}

/// WSOS: the loss probe that went out (RFC 8985 section 7.4).
#[derive(Debug, Clone, Copy)]
struct TailProbe {
    end: TcpSeqNumber,
    /// The data went out before; otherwise nothing was left to learn from it.
    again: bool,
    /// Nothing else was in flight: the peer may just hold its ACK back.
    alone: bool,
}

/// WSOS: floor of the loss probe timeout, ms (`WSOS_TCP_PTO_MIN_MS=N` at
/// build time; 0 turns probes off).
const PTO_MIN_MS: u32 = match option_env!("WSOS_TCP_PTO_MIN_MS") {
    Some(s) => parse_ms_any(s),
    None => 10,
};

/// WSOS: how long a peer may hold back the ACK of a lone segment, ms: 40 in
/// Linux and Windows. A connection whose peer takes longer learns it.
const PEER_ACK_DELAY_MS: u32 = 50;

/// WSOS: a path that reorders more than this many segments looks lossy.
const MAX_REORDERING: u8 = 64;

/// WSOS: no more than this is waited for (`waits_for_frame`).
#[cfg(feature = "segmentation-offload")]
const MAX_FRAME_WAIT: usize = 32768;

const fn parse_ms_any(s: &str) -> u32 {
    let b = s.as_bytes();
    let mut i = 0;
    let mut v: u32 = 0;
    while i < b.len() {
        assert!(b[i].is_ascii_digit(), "WSOS_TCP_PTO_MIN_MS: digits only");
        v = v * 10 + (b[i] - b'0') as u32;
        i += 1;
    }
    v
}

// RFC 6298 (2.4): Whenever RTO is computed, if it is less than 1 second, then the
// RTO SHOULD be rounded up to 1 second.
// WSOS: 200 ms, as Linux (stage 11a bench, 64 KiB static: p99 800 ms with
// 1 s, 16 ms with 200 ms, same throughput). `WSOS_TCP_MIN_RTO_MS=N` at
// build time sets N ms (A/B).
const RTTE_MIN_RTO: u32 = match option_env!("WSOS_TCP_MIN_RTO_MS") {
    Some(s) => parse_ms(s),
    None => 200,
};

const fn parse_ms(s: &str) -> u32 {
    let b = s.as_bytes();
    let mut i = 0;
    let mut v: u32 = 0;
    while i < b.len() {
        assert!(b[i].is_ascii_digit(), "WSOS_TCP_MIN_RTO_MS: digits only");
        v = v * 10 + (b[i] - b'0') as u32;
        i += 1;
    }
    assert!(v >= 10, "WSOS_TCP_MIN_RTO_MS: at least 10");
    v
}

/// WSOS: a repeated SYN is answered at most this often.
const SYN_ACK_AGAIN: Duration = Duration::from_millis(500);

// RFC 6298 (2.5) A maximum value MAY be placed on RTO provided it is at least 60
// seconds
const RTTE_MAX_RTO: u32 = 60_000;
/// WSOS: how far the retry of a SYN on a lossless path backs off, in ms, see
/// [`Socket::set_syn_retry`].
const SYN_RETRY_MAX: Duration = Duration::from_secs(1);

/// WSOS: с такого времени пути (мс) буферы растут до широких
/// ([`Socket::set_tx_wide`], [`Socket::set_rx_wide`]): ближе 256 КиБ за круг хватает на гигабиты, а
/// мегабайт на соединение только вытесняет из кэша процессора всё остальное.
/// По наименьшему времени: под нагрузкой и у соседа очереди дают миллисекунды.
#[cfg(feature = "alloc")]
const WIDE_RTT_MS: u32 = 4;

/// WSOS: дольше пишущего не держат ([`Socket::set_tx_low`]).
const TX_LOW_MS: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
struct RttEstimator {
    /// true if we have made at least one rtt measurement.
    have_measurement: bool,
    // Using u32 instead of Duration to save space (Duration is i64)
    /// Smoothed RTT
    srtt: u32,
    /// RTT variance.
    rttvar: u32,
    /// Retransmission Time-Out
    rto: u32,
    timestamp: Option<(Instant, TcpSeqNumber)>,
    max_seq_sent: Option<TcpSeqNumber>,
    rto_count: u8,
    /// WSOS: the timeout while only data sent before is left, see
    /// [`Self::on_tail_progress`].
    tail_rto: Option<u32>,
    /// WSOS: the timeout before [`Self::on_progress`] started it anew.
    backed_off: Option<u32>,
    /// WSOS: the timeout turned out to be shorter than the round trip.
    was_early: bool,
    /// WSOS: the shortest sample: the path itself, without the queues that
    /// the connections build under load.
    min_rtt: u32,
    /// WSOS: the end of slow start by the delay.
    hystart: hystart::HyStart,
    /// WSOS: the rate that the path takes.
    pace: pace::Pace,
}

impl Default for RttEstimator {
    fn default() -> Self {
        Self {
            have_measurement: false,
            srtt: 0,   // ignored, will be overwritten on first measurement.
            rttvar: 0, // ignored, will be overwritten on first measurement.
            rto: RTTE_INITIAL_RTO,
            timestamp: None,
            max_seq_sent: None,
            rto_count: 0,
            tail_rto: None,
            backed_off: None,
            was_early: false,
            min_rtt: u32::MAX,
            hystart: hystart::HyStart::new(),
            pace: pace::Pace::new(),
        }
    }
}

impl RttEstimator {
    fn retransmission_timeout(&self) -> Duration {
        Duration::from_millis(self.tail_rto.unwrap_or(self.rto) as _)
    }

    /// The timeout by the measurements, with no backoff.
    fn estimated_rto(&self) -> u32 {
        if !self.have_measurement {
            return RTTE_INITIAL_RTO;
        }
        let margin = RTTE_MIN_MARGIN.max(self.rttvar * RTTE_K);
        (self.srtt + margin).clamp(RTTE_MIN_RTO, RTTE_MAX_RTO)
    }

    /// WSOS: the peer acknowledged some data, and what is left was all sent
    /// before. Only new data is measured, and there will be none, so the
    /// timeout would stay backed off and double with every further loss: a
    /// tail with a few of them waited for ten seconds and more, though the
    /// peer answered each time. For the tail, back off from here anew. `rto`
    /// itself stays: an estimate too low for the path must not return for
    /// new data (Karn's algorithm).
    fn on_tail_progress(&mut self) {
        self.tail_rto = Some(self.estimated_rto());
    }

    /// WSOS: loss probe timeout (RFC 8985 7.2): 2·SRTT, at least
    /// `PTO_MIN_MS`. `None` before the first RTT sample or with probes off.
    fn probe_timeout(&self) -> Option<Duration> {
        if !self.have_measurement || PTO_MIN_MS == 0 {
            return None;
        }
        Some(Duration::from_millis(self.srtt.saturating_mul(2).max(PTO_MIN_MS) as _))
    }

    /// WSOS: no answer in so many ms, while there are answers to what was sent
    /// later: it was lost. A round trip and a quarter (RFC 8985 section
    /// 6.2), or more when the round trips differ.
    fn late_after(&self) -> u32 {
        self.srtt + RTTE_MIN_MARGIN.max(self.srtt / 4).max(self.rttvar * 2)
    }

    #[cfg(any(feature = "socket-tcp-cubic", feature = "segmentation-offload"))]
    fn smoothed_rtt(&self) -> u32 {
        if self.have_measurement { self.srtt } else { 0 }
    }

    fn sample(&mut self, new_rtt: u32) {
        self.min_rtt = self.min_rtt.min(new_rtt);
        if self.have_measurement {
            // RFC 6298 (2.3) When a subsequent RTT measurement R' is made, a host MUST set (...)
            let diff = (self.srtt as i32 - new_rtt as i32).unsigned_abs();
            self.rttvar = (self.rttvar * 3 + diff).div_ceil(4);
            self.srtt = (self.srtt * 7 + new_rtt).div_ceil(8);
        } else {
            // RFC 6298 (2.2) When the first RTT measurement R is made, the host MUST set (...)
            self.have_measurement = true;
            self.srtt = new_rtt;
            self.rttvar = new_rtt / 2;
        }

        // RFC 6298 (2.2), (2.3)
        self.rto = self.estimated_rto();

        self.rto_count = 0;
        self.backed_off = None;
        self.was_early = false;

        tcp_trace!(
            "rtte: sample={:?} srtt={:?} rttvar={:?} rto={:?}",
            new_rtt,
            self.srtt,
            self.rttvar,
            self.rto
        );
    }

    /// `first` is the end of what the peer ACKs at once in this frame.
    fn on_send(&mut self, timestamp: Instant, seq: TcpSeqNumber, first: TcpSeqNumber) {
        if self
            .max_seq_sent
            .map(|max_seq_sent| seq > max_seq_sent)
            .unwrap_or(true)
        {
            self.max_seq_sent = Some(seq);
            self.tail_rto = None;
            self.hystart.on_send(timestamp, first);
            if self.timestamp.is_none() {
                self.timestamp = Some((timestamp, seq));
                tcp_trace!("rtte: sampling at seq={:?}", seq);
            }
        }
    }

    fn on_ack(&mut self, timestamp: Instant, seq: TcpSeqNumber) {
        if let Some((sent_timestamp, sent_seq)) = self.timestamp
            && seq >= sent_seq
        {
            self.sample((timestamp - sent_timestamp).total_millis() as u32);
            self.timestamp = None;
        }
        if let Some(sent) = self.max_seq_sent {
            self.hystart.on_ack(timestamp, seq, sent);
        }
    }

    /// WSOS: the peer has the segment being measured, though something below
    /// it is missing (`has` tells by the end of a segment). It went out once,
    /// or the measurement would be off, so the time is no less than the round
    /// trip (Karn's algorithm holds). Without this only a cumulative ACK
    /// counted, and on a path that loses every fifth packet each of them came
    /// after a retransmission: the timeout stayed at the minute it had backed
    /// off to, with a round trip of 100 ms. `true` — there is a sample.
    fn on_sack(&mut self, timestamp: Instant, has: impl Fn(TcpSeqNumber) -> bool) -> bool {
        let Some((sent_timestamp, _)) = self.timestamp.filter(|&(_, seq)| has(seq)) else {
            return false;
        };
        self.sample((timestamp - sent_timestamp).total_millis() as u32);
        self.timestamp = None;
        true
    }

    fn on_rto(&mut self) {
        // RFC 6298 (5.5) The host MUST set RTO <- RTO * 2 ("back off the timer").  The
        // maximum value discussed in (2.5) above may be used to provide
        // an upper bound to this doubling operation.
        let rto = self.tail_rto.as_mut().unwrap_or(&mut self.rto);
        *rto = (*rto * 2).min(RTTE_MAX_RTO);
        tcp_trace!("rtte: doubling rto to {:?}", self.rto);

        // RFC 6298: a TCP implementation MAY clear SRTT and RTTVAR after
        // backing off the timer multiple times as it is likely that the current
        // SRTT and RTTVAR are bogus in this situation.  Once SRTT and RTTVAR
        // are cleared, they should be initialized with the next RTT sample
        // taken per (2.2) rather than using (2.3).
        self.rto_count += 1;
        if self.rto_count >= 3 {
            self.rto_count = 0;
            self.have_measurement = false;
            tcp_trace!("rtte: too many retransmissions, clearing srtt, rttvar.");
        }
    }

    /// WSOS: the peer answered something sent more than once. That is no
    /// sample (Karn's algorithm), and on a path that loses every fifth packet
    /// there may be none for long: the timeout doubled to 16 s and more,
    /// though every answer took 20 ms. It starts anew, but not below the
    /// initial one: `on_early` takes that back.
    fn on_progress(&mut self) {
        // The report of a spurious timeout comes a whole timeout after the
        // answer, right when the data sent on that answer would time out too:
        // a quarter more lets the report be first.
        let anew = self.estimated_rto().max(RTTE_INITIAL_RTO) / 4 * 5;
        if !self.was_early && self.rto > anew {
            self.backed_off = Some(self.rto);
            self.rto = anew;
            self.rto_count = 0;
        }
    }

    /// WSOS: the peer got both copies, the timeout was too early for the path:
    /// until the next sample it only grows.
    fn on_early(&mut self) {
        self.was_early = true;
        self.tail_rto = None;
        if let Some(rto) = self.backed_off.take() {
            self.rto = self.rto.max(rto);
        }
    }

    fn on_retransmit(&mut self) {
        if self.timestamp.is_some() {
            tcp_trace!("rtte: abort sampling due to retransmit");
        }
        self.timestamp = None;
        self.hystart.on_retransmit();
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
enum Timer {
    Idle {
        keep_alive_at: Option<Instant>,
    },
    Retransmit {
        expires_at: Instant,
    },
    FastRetransmit,
    ZeroWindowProbe {
        expires_at: Instant,
        delay: Duration,
    },
    Close {
        expires_at: Instant,
    },
}

const ACK_DELAY_DEFAULT: Duration = Duration::from_millis(10);
const CLOSE_DELAY: Duration = Duration::from_millis(10_000);

impl Timer {
    fn new() -> Timer {
        Timer::Idle {
            keep_alive_at: None,
        }
    }

    fn should_keep_alive(&self, timestamp: Instant) -> bool {
        match *self {
            Timer::Idle {
                keep_alive_at: Some(keep_alive_at),
            } if timestamp >= keep_alive_at => true,
            _ => false,
        }
    }

    fn should_retransmit(&self, timestamp: Instant) -> bool {
        match *self {
            Timer::Retransmit { expires_at } if timestamp >= expires_at => true,
            Timer::FastRetransmit => true,
            _ => false,
        }
    }

    fn should_close(&self, timestamp: Instant) -> bool {
        match *self {
            Timer::Close { expires_at } if timestamp >= expires_at => true,
            _ => false,
        }
    }

    fn should_zero_window_probe(&self, timestamp: Instant) -> bool {
        match *self {
            Timer::ZeroWindowProbe { expires_at, .. } if timestamp >= expires_at => true,
            _ => false,
        }
    }

    fn poll_at(&self) -> PollAt {
        match *self {
            Timer::Idle {
                keep_alive_at: Some(keep_alive_at),
            } => PollAt::Time(keep_alive_at),
            Timer::Idle {
                keep_alive_at: None,
            } => PollAt::Ingress,
            Timer::ZeroWindowProbe { expires_at, .. } => PollAt::Time(expires_at),
            Timer::Retransmit { expires_at, .. } => PollAt::Time(expires_at),
            Timer::FastRetransmit => PollAt::Now,
            Timer::Close { expires_at } => PollAt::Time(expires_at),
        }
    }

    fn set_for_idle(&mut self, timestamp: Instant, interval: Option<Duration>) {
        *self = Timer::Idle {
            keep_alive_at: interval.map(|interval| timestamp + interval),
        }
    }

    // WSOS: и при смене интервала у взведённого таймера — иначе новый,
    // более короткий интервал (TCP_KEEPIDLE после соединения) ждал бы
    // прежнего срока, а `timeout` уже рвал бы соединение.
    fn set_keep_alive(&mut self) {
        if let Timer::Idle { keep_alive_at } = self {
            *keep_alive_at = Some(Instant::from_millis(0))
        }
    }

    fn rewind_keep_alive(&mut self, timestamp: Instant, interval: Option<Duration>) {
        if let Timer::Idle { keep_alive_at } = self {
            *keep_alive_at = interval.map(|interval| timestamp + interval)
        }
    }

    fn set_for_retransmit(&mut self, timestamp: Instant, delay: Duration) {
        match *self {
            Timer::Idle { .. }
            | Timer::FastRetransmit
            | Timer::Retransmit { .. }
            | Timer::ZeroWindowProbe { .. } => {
                *self = Timer::Retransmit {
                    expires_at: timestamp + delay,
                }
            }
            Timer::Close { .. } => (),
        }
    }

    fn set_for_fast_retransmit(&mut self) {
        *self = Timer::FastRetransmit
    }

    fn set_for_close(&mut self, timestamp: Instant) {
        *self = Timer::Close {
            expires_at: timestamp + CLOSE_DELAY,
        }
    }

    fn set_for_zero_window_probe(&mut self, timestamp: Instant, delay: Duration) {
        *self = Timer::ZeroWindowProbe {
            expires_at: timestamp + delay,
            delay,
        }
    }

    fn rewind_zero_window_probe(&mut self, timestamp: Instant) {
        if let Timer::ZeroWindowProbe { mut delay, .. } = *self {
            delay = (delay * 2).min(Duration::from_millis(RTTE_MAX_RTO as _));
            *self = Timer::ZeroWindowProbe {
                expires_at: timestamp + delay,
                delay,
            }
        }
    }

    fn is_idle(&self) -> bool {
        matches!(self, Timer::Idle { .. })
    }

    fn is_zero_window_probe(&self) -> bool {
        matches!(self, Timer::ZeroWindowProbe { .. })
    }

    fn is_retransmit(&self) -> bool {
        matches!(self, Timer::Retransmit { .. } | Timer::FastRetransmit)
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum AckDelayTimer {
    Idle,
    Waiting(Instant),
    Immediate,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
struct Tuple {
    local: IpEndpoint,
    remote: IpEndpoint,
}

impl Display for Tuple {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.local, self.remote)
    }
}

/// A congestion control algorithm.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum CongestionControl {
    None,

    #[cfg(feature = "socket-tcp-reno")]
    Reno,

    #[cfg(feature = "socket-tcp-cubic")]
    Cubic,
}

/// WSOS: генератор начальных номеров (локальный адрес, удалённый) → номер.
pub type IsnGenerator = fn(IpEndpoint, IpEndpoint) -> u32;

/// WSOS: задаётся один раз при старте (до первого соединения).
static ISN_GENERATOR: IsnCell = IsnCell(core::cell::OnceCell::new());

struct IsnCell(core::cell::OnceCell<IsnGenerator>);

impl IsnCell {
    fn get(&self) -> Option<IsnGenerator> {
        self.0.get().copied()
    }
}

// WSOS: OnceCell не Sync; значение пишется один раз до первого соединения, а
// стек smoltcp ядра работает в одном потоке под блокировкой.
#[allow(unsafe_code)]
unsafe impl Sync for IsnCell {}

/// WSOS: задать генератор начальных номеров TCP. Повторный вызов — `Err`.
pub fn set_isn_generator(f: IsnGenerator) -> Result<(), IsnGenerator> {
    ISN_GENERATOR.0.set(f)
}

/// WSOS: SYN, который не принял ни один сокет, на этот локальный порт —
/// отбросить молча (`true`) вместо RST. Так ведёт себя Linux, когда очередь
/// `accept` полна: клиент повторит SYN, а не получит отказ.
/// Адрес — потому что слушать порт могут только на части адресов
/// ([`Socket::set_listen_filter`]): на остальных он закрыт, нужен отказ.
/// Аргументы: адреса клиента и назначения, порт.
pub type SynDropPolicy = fn(IpAddress, IpAddress, u16) -> bool;

struct SynDropCell(core::cell::OnceCell<SynDropPolicy>);

// WSOS: как у IsnCell — пишется один раз при старте.
#[allow(unsafe_code)]
unsafe impl Sync for SynDropCell {}

static SYN_DROP: SynDropCell = SynDropCell(core::cell::OnceCell::new());

/// WSOS: задать политику для SYN без сокета. Повторный вызов — `Err`.
pub fn set_syn_drop_policy(f: SynDropPolicy) -> Result<(), SynDropPolicy> {
    SYN_DROP.0.set(f)
}

/// WSOS: SYN от `src` без сокета на порт `port` адреса `dst` отбросить молча.
pub(crate) fn drop_unmatched_syn(src: IpAddress, dst: IpAddress, port: u16) -> bool {
    SYN_DROP.0.get().is_some_and(|f| f(src, dst, port))
}

/// WSOS: что клиент предложил в SYN и что cookie обязан вернуть с его ACK.
/// Масштаб окна и SACK запоминает метка времени: без меток (`timestamps`) их
/// нет.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SynOptions {
    pub mss: u16,
    pub window_scale: Option<u8>,
    pub sack: bool,
    pub timestamps: bool,
}

/// WSOS: SYN cookies (FAILURES С5). `make(локальный, удалённый, ISN клиента,
/// параметры SYN)` — номер для SYN-ACK без сокета и его метка времени, пока
/// порт выдаёт cookie; `None` — SYN идёт обычным путём, а без свободного
/// сокета отбрасывается. Метка уходит только клиенту с метками.
/// `check(локальный, удалённый, ISN клиента, номер, вернувшаяся метка)` —
/// параметры SYN, если ACK подтверждает номер и метку, выданные `make`: тогда
/// свободный слушающий сокет порта принимает соединение без хранимого SYN.
#[derive(Clone, Copy)]
pub struct SynCookies {
    pub make: fn(IpEndpoint, IpEndpoint, u32, SynOptions) -> Option<(u32, u32)>,
    pub check: fn(IpEndpoint, IpEndpoint, u32, u32, Option<u32>) -> Option<SynOptions>,
    /// Часы меток соединения, принятого с меткой: не отстают от меток `make`,
    /// иначе клиент отбросит сегменты как старые (PAWS, RFC 7323).
    pub clock: TcpTimestampGenerator,
    /// Масштаб своего окна в SYN-ACK: сокета ещё нет, и он один для всех.
    pub window_shift: u8,
}

struct CookieCell(core::cell::OnceCell<SynCookies>);

// WSOS: как у IsnCell — пишется один раз при старте.
#[allow(unsafe_code)]
unsafe impl Sync for CookieCell {}

static SYN_COOKIES: CookieCell = CookieCell(core::cell::OnceCell::new());

/// WSOS: задать SYN cookies. Повторный вызов — `Err`.
pub fn set_syn_cookies(c: SynCookies) -> Result<(), SynCookies> {
    SYN_COOKIES.0.set(c)
}

/// WSOS: окно в SYN-ACK с cookie — не больше самого малого приёмного буфера
/// сокетов ядра (`TCP_RX_BUFFER`, 4 КиБ). Сокет, принявший соединение, всё
/// равно ограничивает окно своим буфером (`adopt_syn_cookie`, `process`):
/// данные сверх буфера иначе роняли `enqueue_unallocated` (аудит 16.12, C1).
const COOKIE_WINDOW: u16 = 4096;

pub(crate) fn syn_cookies() -> Option<SynCookies> {
    SYN_COOKIES.0.get().copied()
}

/// WSOS: вызывается при каждой смене состояния сокета, добавленного в
/// `SocketSet`, с его дескриптором: ядро обходит пулы сокетов только по
/// изменившимся, а не все (тысячи соединений входной точки).
pub type StateHook = fn(crate::iface::SocketHandle);

struct StateHookCell(core::cell::OnceCell<StateHook>);

// WSOS: как у IsnCell — пишется один раз при старте.
#[allow(unsafe_code)]
unsafe impl Sync for StateHookCell {}

static STATE_HOOK: StateHookCell = StateHookCell(core::cell::OnceCell::new());

/// WSOS: задать хук смены состояния. Повторный вызов — `Err`.
pub fn set_state_hook(f: StateHook) -> Result<(), StateHook> {
    STATE_HOOK.0.set(f)
}

/// WSOS: буферы отправки по требованию ([`Socket::set_tx_lazy`]): `alloc`
/// даёт буфер (не меньше запрошенного; `None` — памяти нет), `free`
/// принимает освобождённый. Простаивающее соединение не держит буфер
/// отправки: у входной точки тысячи keep-alive соединений, а отвечают
/// одновременно десятки.
#[cfg(feature = "alloc")]
#[derive(Clone, Copy)]
pub struct TxBufferHooks {
    /// `true` — у сокета нет начального буфера ([`Socket::set_tx_start`]).
    pub alloc: fn(usize, bool) -> Option<alloc::vec::Vec<u8>>,
    pub free: fn(alloc::vec::Vec<u8>),
    /// Большой буфер приёма ([`Socket::set_rx_grow`]) и его возврат.
    /// `true` — сокет со своим пределом ([`Socket::set_rx_allowance`]).
    pub alloc_rx: fn(usize, bool) -> Option<alloc::vec::Vec<u8>>,
    pub free_rx: fn(alloc::vec::Vec<u8>, bool),
    /// Большой буфер отправки ([`Socket::set_tx_grow`]) и его возврат;
    /// `true` — у сокета есть [`Socket::set_tx_large_allowance`].
    pub alloc_large: fn(usize, bool) -> Option<alloc::vec::Vec<u8>>,
    /// Обычный буфер отправки вместо начального ([`Socket::set_tx_start`]) и
    /// его возврат.
    pub alloc_full: fn(usize) -> Option<alloc::vec::Vec<u8>>,
    pub free_full: fn(alloc::vec::Vec<u8>),
    pub free_large: fn(alloc::vec::Vec<u8>, bool),
}

/// WSOS: предел больших буферов приёма на все сокеты одного владельца
/// ([`Socket::set_rx_allowance`]).
#[derive(Debug)]
pub struct RxAllowance {
    used: core::sync::atomic::AtomicUsize,
    limit: usize,
}

impl RxAllowance {
    pub const fn new(limit: usize) -> Self {
        Self {
            used: core::sync::atomic::AtomicUsize::new(0),
            limit,
        }
    }

    /// Байт в больших буферах сейчас.
    pub fn used(&self) -> usize {
        self.used.load(core::sync::atomic::Ordering::Relaxed)
    }

    fn free(&self) -> usize {
        self.limit.saturating_sub(self.used())
    }

    fn take(&self, len: usize) -> bool {
        use core::sync::atomic::Ordering::Relaxed;
        self.used
            .try_update(Relaxed, Relaxed, |u| u.checked_add(len).filter(|&n| n <= self.limit))
            .is_ok()
    }

    fn give(&self, len: usize) {
        self.used.fetch_sub(len, core::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(feature = "alloc")]
struct TxHooksCell(core::cell::OnceCell<TxBufferHooks>);

// WSOS: как у IsnCell — пишется один раз при старте.
#[cfg(feature = "alloc")]
#[allow(unsafe_code)]
unsafe impl Sync for TxHooksCell {}

#[cfg(feature = "alloc")]
static TX_HOOKS: TxHooksCell = TxHooksCell(core::cell::OnceCell::new());

/// WSOS: задать выдачу буферов отправки. Повторный вызов — `Err`.
#[cfg(feature = "alloc")]
pub fn set_tx_buffer_hooks(h: TxBufferHooks) -> Result<(), TxBufferHooks> {
    TX_HOOKS.0.set(h)
}

/// A Transmission Control Protocol socket.
///
/// A TCP socket may passively listen for connections or actively connect to another endpoint.
/// Note that, for listening sockets, there is no "backlog"; to be able to simultaneously
/// accept several connections, as many sockets must be allocated, or any new connection
/// attempts will be reset.
#[derive(Debug)]
pub struct Socket<'a> {
    state: State,
    /// WSOS: какие адреса назначения принимает слушающий сокет без адреса
    /// в `listen_endpoint` (см. [`Socket::set_listen_filter`]).
    listen_filter: Option<fn(IpAddress, IpAddress) -> bool>,
    /// WSOS: см. [`Socket::set_listen_gate`].
    listen_gate: Option<fn(u16, IpEndpoint) -> bool>,
    /// WSOS: дескриптор в `SocketSet` — для хука смены состояния.
    wsos_handle: Option<crate::iface::SocketHandle>,
    timer: Timer,
    rtte: RttEstimator,
    assembler: Assembler,
    rx_buffer: SocketBuffer<'a>,
    rx_fin_received: bool,
    tx_buffer: SocketBuffer<'a>,
    /// WSOS: ёмкость буфера отправки по требованию (0 — буфер постоянный).
    tx_lazy: usize,
    /// WSOS: с какой ёмкости буфер по требованию начинает
    /// ([`Socket::set_tx_start`]); 0 — сразу с `tx_lazy`.
    tx_start: usize,
    /// WSOS: прошлый ответ не уместился в `tx_start` — следующий буфер сразу
    /// обычный.
    tx_was_full: bool,
    /// WSOS: в обычном буфере отказано: не просить, пока не освободится место.
    tx_full_denied: bool,
    /// WSOS: чей предел тратят обычные буферы вместо начальных.
    #[cfg(feature = "alloc")]
    tx_allowance: Option<alloc::sync::Arc<RxAllowance>>,
    /// WSOS: чей предел тратят большие буферы отправки.
    #[cfg(feature = "alloc")]
    tx_large_allowance: Option<alloc::sync::Arc<RxAllowance>>,
    /// WSOS: буфер отправки растёт до стольких байт; 0 — не растёт.
    tx_grow: usize,
    /// WSOS: прошлый ответ не уместился в `tx_lazy` — следующий буфер сразу
    /// большой.
    tx_large: bool,
    /// WSOS: ещё больший буфер для дальнего клиента
    /// ([`Socket::set_tx_wide`]); 0 — нет.
    tx_wide: usize,
    /// WSOS: прошлый ответ занял больше `tx_grow` — следующий буфер сразу
    /// широкий.
    tx_was_wide: bool,
    /// WSOS: широкий буфер — и под одну большую запись ([`Socket::set_tx_bulk`]).
    tx_bulk: bool,
    /// WSOS: в широком буфере отказано — до этого времени не просить.
    tx_wide_after: Instant,
    /// WSOS: [`set_tx_low`](Self::set_tx_low) и когда пишущего будили.
    tx_low: usize,
    tx_woken: Instant,
    /// WSOS: больше всего байт в очереди с тех пор, как буфер взят.
    tx_peak: usize,
    /// WSOS: буфер приёма растёт до стольких байт; 0 — постоянный.
    rx_grow: usize,
    /// WSOS: ёмкость буфера приёма для дальнего клиента (0 — нет).
    rx_wide: usize,
    /// WSOS: начало счёта и байты, пришедшие с него ([`Self::widen_rx`]).
    rx_epoch: Option<(Instant, usize)>,
    /// WSOS: принято подряд, без единой отправки своих данных.
    rx_streak: usize,
    /// WSOS: исходный буфер приёма, пока вместо него большой.
    rx_base: Option<SocketBuffer<'a>>,
    /// WSOS: чей предел тратит большой буфер приёма.
    #[cfg(feature = "alloc")]
    rx_allowance: Option<alloc::sync::Arc<RxAllowance>>,
    /// Interval after which, if no inbound packets are received, the connection is aborted.
    timeout: Option<Duration>,
    /// WSOS: the connection ended by `timeout`, and nobody has asked yet, see
    /// [`take_expired`](Socket::take_expired).
    expired: bool,
    /// WSOS: the peer reset the connection while its stream was open, and
    /// nobody has asked yet, see [`take_reset`](Socket::take_reset).
    was_reset: bool,
    /// WSOS: when to repeat the SYN, see [`set_syn_retry`](Socket::set_syn_retry).
    syn_retry: Option<Duration>,
    /// WSOS: the peer of a connection given up in silence, see
    /// [`knock`](Socket::knock).
    lost: Option<Tuple>,
    /// WSOS: the closed socket sends a probe and not a reset.
    knocking: bool,
    /// Interval at which keep-alive packets will be sent.
    keep_alive: Option<Duration>,
    /// WSOS: the interval was set since the last dispatch: count it from there.
    keep_alive_set: bool,
    /// The time-to-live (IPv4) or hop limit (IPv6) value used in outgoing packets.
    hop_limit: Option<u8>,
    /// Address passed to listen(). Listen address is set when listen() is called and
    /// used every time the socket is reset back to the LISTEN state.
    listen_endpoint: IpListenEndpoint,
    /// Current 4-tuple (local and remote endpoints).
    tuple: Option<Tuple>,
    /// The sequence number corresponding to the beginning of the transmit buffer.
    /// I.e. an ACK(local_seq_no+n) packet removes n bytes from the transmit buffer.
    local_seq_no: TcpSeqNumber,
    /// The sequence number corresponding to the beginning of the receive buffer.
    /// I.e. userspace reading n bytes adds n to remote_seq_no.
    remote_seq_no: TcpSeqNumber,
    /// The last sequence number sent.
    /// I.e. in an idle socket, local_seq_no+tx_buffer.len().
    remote_last_seq: TcpSeqNumber,
    /// The last acknowledgement number sent.
    /// I.e. in an idle socket, remote_seq_no+rx_buffer.len().
    remote_last_ack: Option<TcpSeqNumber>,
    /// The last window length sent.
    remote_last_win: u16,
    /// WSOS: the furthest edge of the window ever offered ([`Self::offered`]).
    remote_win_edge: Option<TcpSeqNumber>,
    /// The sending window scaling factor advertised to remotes which support RFC 1323.
    /// It is zero if the window <= 64KiB and/or the remote does not support it.
    remote_win_shift: u8,
    /// The remote window size, relative to local_seq_no
    /// I.e. we're allowed to send octets until local_seq_no+remote_win_len
    remote_win_len: usize,
    /// The receive window scaling factor for remotes which support RFC 1323, None if unsupported.
    remote_win_scale: Option<u8>,
    /// Whether or not the remote supports selective ACK as described in RFC 2018.
    remote_has_sack: bool,
    /// The maximum number of data octets that the remote side may receive.
    /// WSOS: lowered by the path MTU (ICMP or a black hole); what the remote
    /// announced stays in `peer_mss`.
    remote_mss: usize,
    /// WSOS: the MSS the remote announced, the ceiling of `remote_mss`.
    peer_mss: usize,
    /// WSOS: RTOs in a row that may be an MTU black hole, see `lower_mss`.
    mtu_rtos: u8,
    /// WSOS: when the full MSS may be tried again; `None` — not armed yet.
    raise_at: Option<Instant>,
    /// WSOS: the pause before the next try.
    raise_wait: Duration,
    /// WSOS: the try in flight.
    raise_probe: Option<MssProbe>,
    /// The timestamp of the last packet received.
    remote_last_ts: Option<Instant>,
    /// WSOS: see [`set_unacked_timeout`](Socket::set_unacked_timeout).
    unacked_timeout: Option<Duration>,
    /// WSOS: since when data or the FIN waits for an ACK with no progress.
    unacked_since: Option<Instant>,
    /// The sequence number of the last packet received, used for sACK
    local_rx_last_seq: Option<TcpSeqNumber>,
    /// WSOS: where the blocks of the last SACK began ([`Self::sack_blocks`]).
    sack_sent: [Option<TcpSeqNumber>; 2],
    /// WSOS: the segment being answered came a second time.
    rx_duplicate: Option<(TcpSeqNumber, TcpSeqNumber)>,
    /// The ACK number of the last packet received.
    local_rx_last_ack: Option<TcpSeqNumber>,
    /// The number of packets received directly after
    /// each other which have the same ACK number.
    local_rx_dup_acks: u8,
    /// If a fast retransmit needs to occur
    pending_fast_retransmit: bool,
    /// WSOS: NewReno recovery point (RFC 6582): the highest sequence number
    /// sent when loss was detected. ACKs below it are partial: the next hole
    /// is retransmitted at once instead of waiting for three more duplicate
    /// ACKs (which never come when the window is full) or for the RTO.
    recover: Option<TcpSeqNumber>,
    /// WSOS: what the peer received beyond the cumulative ACK (RFC 2018).
    sack: sack::Scoreboard,
    /// WSOS: segments that overtake one on this path without a loss, as far as
    /// is known (`tcp_reordering` of Linux).
    reordering: u8,
    /// WSOS: the last resend followed a silence, not a report of a hole: a
    /// copy of it tells nothing about the order.
    resent_blindly: bool,
    /// WSOS: how much the recovery with SACK sends (RFC 6937).
    reduction: Option<sack::Reduction>,
    /// WSOS: the running retransmit timer is a loss probe, not the RTO.
    probe_armed: bool,
    /// WSOS: a probe already fired since the last ACK of new data.
    probe_used: bool,
    /// WSOS: a probe is to go out, whatever the congestion window says.
    probe_due: bool,
    /// WSOS: a probe of one segment fired since the last ACK of new data.
    probe_asked: bool,
    /// WSOS: the probe whose answer tells whether anything was lost.
    tail_probe: Option<TailProbe>,
    /// WSOS: a lone segment is probed for this much later, ms.
    peer_ack_delay: u32,

    /// Duration for Delayed ACK. If None no ACKs will be delayed.
    ack_delay: Option<Duration>,
    /// Delayed ack timer. If set, packets containing exclusively
    /// ACK or window updates (ie, no data) won't be sent until expiry.
    ack_delay_timer: AckDelayTimer,

    /// Used for rate-limiting: No more challenge ACKs will be sent until this instant.
    challenge_ack_timer: Instant,

    /// Nagle's Algorithm enabled.
    nagle: bool,

    /// The congestion control algorithm.
    congestion_controller: congestion::AnyController,

    /// tsval generator - if some, tcp timestamp is enabled
    tsval_generator: Option<TcpTimestampGenerator>,
    /// WSOS: the generator came with a SYN cookie and leaves with the connection.
    cookie_timestamps: bool,

    /// 0 if not seen or timestamp not enabled
    last_remote_tsval: u32,

    #[cfg(feature = "async")]
    rx_waker: WakerRegistration,
    #[cfg(feature = "async")]
    tx_waker: WakerRegistration,

    /// If this is set, we will not send a SYN|ACK until this is unset.
    #[cfg(feature = "socket-tcp-pause-synack")]
    synack_paused: bool,
}

const DEFAULT_MSS: usize = 536;

/// Minimum MSS we accept from the remote, same value as Linux's `TCP_MIN_SND_MSS`.
/// Without it, a peer advertising a tiny MSS could force segments to carry little
/// or no payload once the TCP options length is subtracted from the effective MSS,
/// stalling the connection in an endless stream of empty segments.
///
/// Must exceed the maximum possible length of the TCP options (currently 12, for
/// timestamps) so that every segment carries some payload.
const MIN_REMOTE_MSS: usize = 48;

impl<'a> Socket<'a> {
    #[allow(unused_comparisons)] // small usize platforms always pass rx_capacity check
    /// Create a socket using the given buffers.
    pub fn new<T>(rx_buffer: T, tx_buffer: T) -> Socket<'a>
    where
        T: Into<SocketBuffer<'a>>,
    {
        let (rx_buffer, tx_buffer) = (rx_buffer.into(), tx_buffer.into());
        let rx_capacity = rx_buffer.capacity();

        // From RFC 1323:
        // [...] the above constraints imply that 2 * the max window size must be less
        // than 2**31 [...] Thus, the shift count must be limited to 14 (which allows
        // windows of 2**30 = 1 Gbyte).
        #[cfg(not(target_pointer_width = "16"))] // Prevent overflow
        if rx_capacity > (1 << 30) {
            panic!("receiving buffer too large, cannot exceed 1 GiB")
        }
        let rx_cap_log2 = mem::size_of::<usize>() * 8 - rx_capacity.leading_zeros() as usize;

        Socket {
            state: State::Closed,
            timer: Timer::new(),
            rtte: RttEstimator::default(),
            assembler: Assembler::new(),
            tx_buffer,
            tx_lazy: 0,
            tx_start: 0,
            tx_was_full: false,
            tx_full_denied: false,
            #[cfg(feature = "alloc")]
            tx_allowance: None,
            #[cfg(feature = "alloc")]
            tx_large_allowance: None,
            tx_grow: 0,
            tx_wide: 0,
            tx_was_wide: false,
            tx_bulk: false,
            tx_wide_after: Instant::ZERO,
            tx_low: 0,
            tx_woken: Instant::ZERO,
            tx_large: false,
            tx_peak: 0,
            rx_grow: 0,
            rx_wide: 0,
            rx_epoch: None,
            rx_streak: 0,
            rx_base: None,
            #[cfg(feature = "alloc")]
            rx_allowance: None,
            rx_buffer,
            rx_fin_received: false,
            timeout: None,
            expired: false,
            was_reset: false,
            syn_retry: None,
            lost: None,
            knocking: false,
            keep_alive: None,
            keep_alive_set: false,
            hop_limit: None,
            listen_endpoint: IpListenEndpoint::default(),
            tuple: None,
            listen_filter: None,
            listen_gate: None,
            wsos_handle: None,
            local_seq_no: TcpSeqNumber::default(),
            remote_seq_no: TcpSeqNumber::default(),
            remote_last_seq: TcpSeqNumber::default(),
            remote_last_ack: None,
            remote_last_win: 0,
            remote_win_edge: None,
            remote_win_len: 0,
            remote_win_shift: rx_cap_log2.saturating_sub(16) as u8,
            remote_win_scale: None,
            remote_has_sack: false,
            remote_mss: DEFAULT_MSS,
            peer_mss: DEFAULT_MSS,
            mtu_rtos: 0,
            raise_at: None,
            raise_wait: MTU_RAISE_MIN,
            raise_probe: None,
            remote_last_ts: None,
            unacked_timeout: None,
            unacked_since: None,
            local_rx_last_ack: None,
            local_rx_last_seq: None,
            sack_sent: [None; 2],
            rx_duplicate: None,
            local_rx_dup_acks: 0,
            pending_fast_retransmit: false,
            recover: None,
            sack: sack::Scoreboard::new(),
            reordering: 2,
            resent_blindly: false,
            reduction: None,
            probe_armed: false,
            probe_used: false,
            probe_due: false,
            probe_asked: false,
            tail_probe: None,
            peer_ack_delay: PEER_ACK_DELAY_MS,
            ack_delay: Some(ACK_DELAY_DEFAULT),
            ack_delay_timer: AckDelayTimer::Idle,
            challenge_ack_timer: Instant::from_secs(0),
            nagle: true,
            tsval_generator: None,
            cookie_timestamps: false,
            last_remote_tsval: 0,
            congestion_controller: congestion::AnyController::new(),

            #[cfg(feature = "async")]
            rx_waker: WakerRegistration::new(),
            #[cfg(feature = "async")]
            tx_waker: WakerRegistration::new(),

            #[cfg(feature = "socket-tcp-pause-synack")]
            synack_paused: false,
        }
    }

    /// Enable or disable TCP Timestamp.
    pub fn set_tsval_generator(&mut self, generator: Option<TcpTimestampGenerator>) {
        self.tsval_generator = generator;
    }

    /// Return whether TCP Timestamp is enabled.
    pub fn timestamp_enabled(&self) -> bool {
        self.tsval_generator.is_some()
    }

    /// Set an algorithm for congestion control.
    ///
    /// `CongestionControl::None` indicates that no congestion control is applied.
    /// Options `CongestionControl::Cubic` and `CongestionControl::Reno` are also available.
    /// To use Reno and Cubic, please enable the `socket-tcp-reno` and `socket-tcp-cubic` features
    /// in the `smoltcp` crate, respectively.
    ///
    /// `CongestionControl::Reno` is a classic congestion control algorithm valued for its simplicity.
    /// Despite having a lower algorithmic complexity than `Cubic`,
    /// it is less efficient in terms of bandwidth usage.
    ///
    /// `CongestionControl::Cubic` represents a modern congestion control algorithm designed to
    /// be more efficient and fair compared to `CongestionControl::Reno`.
    /// It is the default choice for Linux, Windows, and macOS.
    /// `CongestionControl::Cubic` relies on double precision (`f64`) floating point operations, which may cause issues in some contexts:
    /// * Small embedded processors (such as Cortex-M0, Cortex-M1, and Cortex-M3) do not have an FPU, and floating point operations consume significant amounts of CPU time and Flash space.
    /// * Interrupt handlers should almost always avoid floating-point operations.
    /// * Kernel-mode code on desktop processors usually avoids FPU operations to reduce the penalty of saving and restoring FPU registers.
    ///
    /// In all these cases, `CongestionControl::Reno` is a better choice of congestion control algorithm.
    pub fn set_congestion_control(&mut self, congestion_control: CongestionControl) {
        use congestion::*;

        self.congestion_controller = match congestion_control {
            CongestionControl::None => AnyController::None(no_control::NoControl),

            #[cfg(feature = "socket-tcp-reno")]
            CongestionControl::Reno => AnyController::Reno(reno::Reno::new()),

            #[cfg(feature = "socket-tcp-cubic")]
            CongestionControl::Cubic => AnyController::Cubic(cubic::Cubic::new()),
        }
    }

    /// Return the current congestion control algorithm.
    pub fn congestion_control(&self) -> CongestionControl {
        use congestion::*;

        match self.congestion_controller {
            AnyController::None(_) => CongestionControl::None,

            #[cfg(feature = "socket-tcp-reno")]
            AnyController::Reno(_) => CongestionControl::Reno,

            #[cfg(feature = "socket-tcp-cubic")]
            AnyController::Cubic(_) => CongestionControl::Cubic,
        }
    }

    /// Register a waker for receive operations.
    ///
    /// The waker is woken on state changes that might affect the return value
    /// of `recv` method calls, such as receiving data, or the socket closing.
    ///
    /// Notes:
    ///
    /// - Only one waker can be registered at a time. If another waker was previously registered,
    ///   it is overwritten and will no longer be woken.
    /// - The Waker is woken only once. Once woken, you must register it again to receive more wakes.
    /// - "Spurious wakes" are allowed: a wake doesn't guarantee the result of `recv` has
    ///   necessarily changed.
    #[cfg(feature = "async")]
    pub fn register_recv_waker(&mut self, waker: &Waker) {
        self.rx_waker.register(waker)
    }

    /// Register a waker for send operations.
    ///
    /// The waker is woken on state changes that might affect the return value
    /// of `send` method calls, such as space becoming available in the transmit
    /// buffer, or the socket closing.
    ///
    /// Notes:
    ///
    /// - Only one waker can be registered at a time. If another waker was previously registered,
    ///   it is overwritten and will no longer be woken.
    /// - The Waker is woken only once. Once woken, you must register it again to receive more wakes.
    /// - "Spurious wakes" are allowed: a wake doesn't guarantee the result of `send` has
    ///   necessarily changed.
    #[cfg(feature = "async")]
    pub fn register_send_waker(&mut self, waker: &Waker) {
        self.tx_waker.register(waker)
    }

    /// Return the timeout duration.
    ///
    /// See also the [set_timeout](#method.set_timeout) method.
    pub fn timeout(&self) -> Option<Duration> {
        self.timeout
    }

    /// Return the ACK delay duration.
    ///
    /// See also the [set_ack_delay](#method.set_ack_delay) method.
    pub fn ack_delay(&self) -> Option<Duration> {
        self.ack_delay
    }

    /// Return whether Nagle's Algorithm is enabled.
    ///
    /// See also the [set_nagle_enabled](#method.set_nagle_enabled) method.
    pub fn nagle_enabled(&self) -> bool {
        self.nagle
    }

    /// Pause sending of SYN|ACK packets.
    ///
    /// When this flag is set, the socket will get stuck in `SynReceived` state without sending
    /// any SYN|ACK packets back, until this flag is unset. This is useful for certain niche TCP
    /// proxy usecases.
    #[cfg(feature = "socket-tcp-pause-synack")]
    pub fn pause_synack(&mut self, pause: bool) {
        self.synack_paused = pause;
    }

    /// Return the current window field value, including scaling according to RFC 1323.
    ///
    /// Used in internal calculations as well as packet generation.
    #[inline]
    fn scaled_window(&self) -> u16 {
        u16::try_from(self.rx_buffer.window() >> self.remote_win_shift).unwrap_or(u16::MAX)
    }

    /// Return the last window field value, including scaling according to RFC 1323.
    ///
    /// Used in internal calculations as well as packet generation.
    ///
    /// Unlike `remote_last_win`, we take into account new packets received (but not acknowledged)
    /// since the last window update and adjust the window length accordingly. This ensures a fair
    /// comparison between the last window length and the new window length we're going to
    /// advertise.
    #[inline]
    fn last_scaled_window(&self) -> Option<u16> {
        let last_ack = self.remote_last_ack?;
        let next_ack = self.remote_seq_no + self.rx_buffer.len();

        let last_win = (self.remote_last_win as usize) << self.remote_win_shift;
        // WSOS: data may lie past this edge, up to an earlier one (`offered`).
        let edge = last_ack + last_win;
        let last_win_adjusted = if edge > next_ack { edge - next_ack } else { 0 };

        Some(u16::try_from(last_win_adjusted >> self.remote_win_shift).unwrap_or(u16::MAX))
    }

    /// Set the timeout duration.
    ///
    /// A socket with a timeout duration set will abort the connection if either of the following
    /// occurs:
    ///
    ///   * After a [connect](#method.connect) call, the remote endpoint does not respond within
    ///     the specified duration;
    ///   * After establishing a connection, there is data in the transmit buffer and the remote
    ///     endpoint exceeds the specified duration between any two packets it sends;
    ///   * After enabling [keep-alive](#method.set_keep_alive), the remote endpoint exceeds
    ///     the specified duration between any two packets it sends.
    pub fn set_timeout(&mut self, duration: Option<Duration>) {
        self.timeout = duration
    }

    /// WSOS: how long data or the FIN may wait for an ACK with no progress, like
    /// `tcp_retries2` in Linux. Unlike [`set_timeout`](Self::set_timeout), other
    /// segments of the peer do not extend it: one that is alive but never
    /// acknowledges would hold the connection and its buffers forever. A peer
    /// that answers with a zero window is waited for. Checked when the socket
    /// sends or resends, so it may end up to one RTO later.
    pub fn set_unacked_timeout(&mut self, duration: Option<Duration>) {
        self.unacked_timeout = duration
    }

    /// Set the ACK delay duration.
    ///
    /// By default, the ACK delay is set to 10ms.
    pub fn set_ack_delay(&mut self, duration: Option<Duration>) {
        self.ack_delay = duration
    }

    /// Enable or disable Nagle's Algorithm.
    ///
    /// Also known as "tinygram prevention". By default, it is enabled.
    /// Disabling it is equivalent to Linux's TCP_NODELAY flag.
    ///
    /// When enabled, Nagle's Algorithm prevents sending segments smaller than MSS if
    /// there is data in flight (sent but not acknowledged). In other words, it ensures
    /// at most only one segment smaller than MSS is in flight at a time.
    ///
    /// It ensures better network utilization by preventing sending many very small packets,
    /// at the cost of increased latency in some situations, particularly when the remote peer
    /// has ACK delay enabled.
    pub fn set_nagle_enabled(&mut self, enabled: bool) {
        self.nagle = enabled
    }

    /// Return the keep-alive interval.
    ///
    /// See also the [set_keep_alive](#method.set_keep_alive) method.
    pub fn keep_alive(&self) -> Option<Duration> {
        self.keep_alive
    }

    /// Set the keep-alive interval.
    ///
    /// An idle socket with a keep-alive interval set will transmit a "keep-alive ACK" packet
    /// every time it receives no communication during that interval. As a result, three things
    /// may happen:
    ///
    ///   * The remote endpoint is fine and answers with an ACK packet.
    ///   * The remote endpoint has rebooted and answers with an RST packet.
    ///   * The remote endpoint has crashed and does not answer.
    ///
    /// The keep-alive functionality together with the timeout functionality allows to react
    /// to these error conditions.
    pub fn set_keep_alive(&mut self, interval: Option<Duration>) {
        self.keep_alive = interval;
        if self.keep_alive.is_some() {
            // If the connection is idle and we've just set the option, it would not take effect
            // until the next packet, unless we wind up the timer explicitly.
            // WSOS: the wind-up only gets us a dispatch, which knows the time and starts the
            // interval. A probe at once would go out for every option a program sets.
            self.timer.set_keep_alive();
            self.keep_alive_set = true;
        } else {
            self.keep_alive_set = false;
            self.timer.rewind_keep_alive(Instant::from_millis(0), None);
        }
    }

    /// Return the time-to-live (IPv4) or hop limit (IPv6) value used in outgoing packets.
    ///
    /// See also the [set_hop_limit](#method.set_hop_limit) method
    pub fn hop_limit(&self) -> Option<u8> {
        self.hop_limit
    }

    /// Set the time-to-live (IPv4) or hop limit (IPv6) value used in outgoing packets.
    ///
    /// A socket without an explicitly set hop limit value uses the default [IANA recommended]
    /// value (64).
    ///
    /// # Panics
    ///
    /// This function panics if a hop limit value of 0 is given. See [RFC 1122 § 3.2.1.7].
    ///
    /// [IANA recommended]: https://www.iana.org/assignments/ip-parameters/ip-parameters.xhtml
    /// [RFC 1122 § 3.2.1.7]: https://tools.ietf.org/html/rfc1122#section-3.2.1.7
    pub fn set_hop_limit(&mut self, hop_limit: Option<u8>) {
        // A host MUST NOT send a datagram with a hop limit value of 0
        if let Some(0) = hop_limit {
            panic!("the time-to-live value of a packet must not be zero")
        }

        self.hop_limit = hop_limit
    }

    /// Return the listen endpoint
    #[inline]
    pub fn listen_endpoint(&self) -> IpListenEndpoint {
        self.listen_endpoint
    }

    /// Return the local endpoint, or None if not connected.
    #[inline]
    pub fn local_endpoint(&self) -> Option<IpEndpoint> {
        Some(self.tuple?.local)
    }

    /// Return the remote endpoint, or None if not connected.
    #[inline]
    pub fn remote_endpoint(&self) -> Option<IpEndpoint> {
        Some(self.tuple?.remote)
    }

    /// Return the connection state, in terms of the TCP state machine.
    #[inline]
    pub fn state(&self) -> State {
        self.state
    }

    /// WSOS: сокет, слушающий порт без адреса, принимает SYN только с тех и на
    /// те адреса (клиент, назначение), для которых `filter` отвечает `true`: у машины несколько адресов, и
    /// они меняются, а один порт делят сокет на 127.0.0.1 и сокет на всех
    /// остальных. Остаётся после `abort` и нового `listen`.
    pub fn set_listen_filter(&mut self, filter: Option<fn(IpAddress, IpAddress) -> bool>) {
        self.listen_filter = filter;
    }

    /// WSOS: какие SYN слушающий сокет оставляет другим: `gate` (порт сокета,
    /// клиент) отвечает `true`, если этот клиент может его занять. Зовётся
    /// последним, когда адреса и порт уже подошли, и для одного SYN — не раз.
    /// Остаётся после `abort` и нового `listen`.
    pub fn set_listen_gate(&mut self, gate: Option<fn(u16, IpEndpoint) -> bool>) {
        self.listen_gate = gate;
    }

    /// WSOS: MTU пути из ICMP «Fragmentation Needed» (RFC 1191) или «Packet
    /// Too Big» (RFC 8201): `seq` — номер из заголовка TCP внутри сообщения,
    /// `ip_mtu` — MTU следующего звена. Принимается, только если `seq` — ещё
    /// не подтверждённый отправленный байт (RFC 5927: подделка вслепую не
    /// угадает окно) и MSS от этого уменьшается. Тогда MSS — по MTU (не ниже
    /// 552 байт для IPv4 и 1280 для IPv6), и всё неподтверждённое уходит
    /// заново сегментами нового размера: пакеты, что не прошли, не придут.
    /// Это не потеря от перегрузки — окно не уменьшается. Новый MSS или
    /// `None`.
    pub fn path_mtu(&mut self, seq: TcpSeqNumber, ip_mtu: usize) -> Option<usize> {
        let tuple = self.tuple?;
        if !(self.local_seq_no <= seq && seq < self.remote_last_seq) {
            return None;
        }
        let (floor, ip_header) = match tuple.remote.addr {
            #[cfg(feature = "proto-ipv4")]
            IpAddress::Ipv4(_) => (552, 20),
            #[cfg(feature = "proto-ipv6")]
            IpAddress::Ipv6(_) => (1280, 40),
        };
        let mss = ip_mtu.max(floor) - ip_header - TCP_HEADER_LEN;
        if mss >= self.remote_mss {
            return None;
        }
        self.set_mss(mss);
        self.raise_wait = MTU_RAISE_MAX;
        self.remote_last_seq = self.local_seq_no;
        self.recover = None;
        self.sack.clear();
        self.reduction = None;
        self.pending_fast_retransmit = false;
        Some(self.remote_mss)
    }

    /// WSOS: the MSS the remote announced in its SYN.
    fn set_peer_mss(&mut self, mss: u16) {
        self.peer_mss = (mss as usize).max(MIN_REMOTE_MSS);
        self.set_mss(self.peer_mss);
    }

    /// WSOS: a new MSS; the search for the path MTU starts over from it.
    fn set_mss(&mut self, mss: usize) {
        self.remote_mss = mss.max(MIN_REMOTE_MSS);
        self.congestion_controller
            .inner_mut()
            .set_mss(self.remote_mss);
        self.mtu_rtos = 0;
        self.raise_at = None;
        self.raise_probe = None;
    }

    /// WSOS: called at every RTO. A router that drops packets over its MTU
    /// and whose ICMP is filtered on the way (VPN, PPPoE) looks like this:
    /// small segments pass, the full-sized one at the head of the window
    /// never does. After `MTU_BLACKHOLE_RTOS` timeouts in a row with no
    /// progress the MSS goes down one step (RFC 4821 section 7.7, Linux
    /// `tcp_mtu_probing=1`). Timeouts of a segment that the step would not
    /// shorten say nothing about the MTU, nor do those with a closed window.
    /// An outage ends the same way; `raise_size` brings the MSS back.
    fn lower_mss(&mut self, local_mss: usize, options_len: usize) {
        let synchronized = matches!(
            self.state,
            State::Established
                | State::FinWait1
                | State::Closing
                | State::CloseWait
                | State::LastAck
        );
        let Some(tuple) = self.tuple.filter(|_| synchronized && self.remote_win_len > 0) else {
            return;
        };
        let (steps, ip_header): (&[usize], usize) = match tuple.remote.addr {
            #[cfg(feature = "proto-ipv4")]
            IpAddress::Ipv4(_) => (&MTU_STEPS_V4, crate::wire::IPV4_HEADER_LEN),
            #[cfg(feature = "proto-ipv6")]
            IpAddress::Ipv6(_) => (&MTU_STEPS_V6, crate::wire::IPV6_HEADER_LEN),
        };
        let current = local_mss.min(self.remote_mss);
        let Some(lower) = steps
            .iter()
            .map(|mtu| mtu - ip_header - TCP_HEADER_LEN)
            .find(|&mss| mss < current)
        else {
            return;
        };
        let head = self.tx_buffer.len().min(self.remote_win_len);
        if head.min(current - options_len) <= lower - options_len {
            return;
        }
        self.mtu_rtos += 1;
        if self.mtu_rtos >= MTU_BLACKHOLE_RTOS {
            net_debug!("MTU black hole: MSS {} -> {}", current, lower);
            self.set_mss(lower);
            WSOS_MTU_LOWERED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
    }

    /// WSOS: the payload of a segment of the full size to send now instead
    /// of an ordinary one, if it is time to check whether the path takes it
    /// again. `limit` is the window left. Only new data: an ACK of something
    /// sent before could come without the probe. And only with more data to
    /// follow (`MTU_RAISE_TAIL`), or its loss would cost a timeout.
    fn raise_size(&self, now: Instant, full_mss: usize, options_len: usize, limit: usize) -> Option<usize> {
        let size = full_mss - options_len;
        let needed = size + MTU_RAISE_TAIL * self.remote_mss;
        let unsent = self.tx_buffer.len().saturating_sub(self.flight_size());
        (self.remote_mss < full_mss
            && self.raise_probe.is_none()
            && self.raise_at.is_some_and(|at| now >= at)
            && self.recover.is_none()
            && self.mtu_rtos == 0
            && self.rtte.max_seq_sent.is_none_or(|sent| self.remote_last_seq >= sent)
            && unsent.min(limit).min(self.congestion_controller.inner().window()) >= needed)
            .then_some(size)
    }

    /// WSOS: см. [`set_state_hook`].
    pub(crate) fn set_wsos_handle(&mut self, handle: crate::iface::SocketHandle) {
        self.wsos_handle = Some(handle);
    }

    fn notify_state(&self) {
        if let (Some(handle), Some(hook)) = (self.wsos_handle, STATE_HOOK.0.get()) {
            hook(handle);
        }
    }

    fn reset(&mut self) {
        self.release_rx();
        self.rx_streak = 0;
        self.rx_epoch = None;
        // WSOS: the scale is fixed by the SYN, so it has to fit the grown buffer.
        let rx_cap_log2 = mem::size_of::<usize>() * 8
            - self
                .rx_buffer
                .capacity()
                .max(self.rx_grow)
                .max(self.rx_wide)
                .leading_zeros() as usize;

        if self.state != State::Closed {
            self.notify_state();
        }
        self.state = State::Closed;
        self.timer = Timer::new();
        self.rtte = RttEstimator::default();
        self.assembler = Assembler::new();
        self.tx_buffer.clear();
        self.release_tx();
        self.rx_buffer.clear();
        self.rx_fin_received = false;
        self.expired = false;
        self.was_reset = false;
        self.syn_retry = None;
        self.lost = None;
        self.knocking = false;
        // WSOS: what the previous peer was sent says nothing about the next.
        self.tx_large = false;
        self.tx_was_full = false;
        self.tx_was_wide = false;
        self.tx_wide_after = Instant::from_secs(0);
        self.tx_woken = Instant::from_secs(0);
        self.local_rx_last_seq = None;
        self.sack_sent = [None; 2];
        self.rx_duplicate = None;
        self.last_remote_tsval = 0;
        if mem::take(&mut self.cookie_timestamps) {
            self.tsval_generator = None;
        }
        self.listen_endpoint = IpListenEndpoint::default();
        self.tuple = None;
        self.local_seq_no = TcpSeqNumber::default();
        self.remote_seq_no = TcpSeqNumber::default();
        self.remote_last_seq = TcpSeqNumber::default();
        self.remote_last_ack = None;
        self.remote_last_win = 0;
        self.remote_win_edge = None;
        self.remote_win_len = 0;
        self.remote_win_scale = None;
        self.remote_win_shift = rx_cap_log2.saturating_sub(16) as u8;
        self.remote_mss = DEFAULT_MSS;
        self.peer_mss = DEFAULT_MSS;
        self.mtu_rtos = 0;
        self.raise_at = None;
        self.raise_wait = MTU_RAISE_MIN;
        self.raise_probe = None;
        self.remote_last_ts = None;
        self.unacked_since = None;
        self.ack_delay_timer = AckDelayTimer::Idle;
        self.challenge_ack_timer = Instant::from_secs(0);
        // WSOS: loss recovery of the previous connection must not leak into
        // the next one on this socket.
        self.local_rx_last_ack = None;
        self.local_rx_dup_acks = 0;
        self.pending_fast_retransmit = false;
        self.recover = None;
        self.sack.clear();
        self.sack.set_tolerance(0);
        self.reordering = 2;
        self.resent_blindly = false;
        self.reduction = None;
        self.probe_armed = false;
        self.probe_used = false;
        self.probe_due = false;
        self.probe_asked = false;
        self.tail_probe = None;
        self.peer_ack_delay = PEER_ACK_DELAY_MS;
        self.congestion_controller.renew();

        #[cfg(feature = "async")]
        {
            self.rx_waker.wake();
            self.tx_waker.wake();
        }
    }

    /// Start listening on the given endpoint.
    ///
    /// This function returns `Err(Error::InvalidState)` if the socket was already open
    /// (see [is_open](#method.is_open)), and `Err(Error::Unaddressable)`
    /// if the port in the given endpoint is zero.
    pub fn listen<T>(&mut self, local_endpoint: T) -> Result<(), ListenError>
    where
        T: Into<IpListenEndpoint>,
    {
        let local_endpoint = local_endpoint.into();
        if local_endpoint.port == 0 {
            return Err(ListenError::Unaddressable);
        }

        if self.is_open() {
            // If we were already listening to same endpoint there is nothing to do; exit early.
            //
            // In the past listening on an socket that was already listening was an error,
            // however this makes writing an acceptor loop with multiple sockets impossible.
            // Without this early exit, if you tried to listen on a socket that's already listening you'll
            // immediately get an error. The only way around this is to abort the socket first
            // before listening again, but this means that incoming connections can actually
            // get aborted between the abort() and the next listen().
            if matches!(self.state, State::Listen) && self.listen_endpoint == local_endpoint {
                return Ok(());
            } else {
                return Err(ListenError::InvalidState);
            }
        }

        self.reset();
        self.listen_endpoint = local_endpoint;
        self.tuple = None;
        self.set_state(State::Listen);
        Ok(())
    }

    /// Connect to a given endpoint.
    ///
    /// The local port must be provided explicitly. Assuming `fn get_ephemeral_port() -> u16`
    /// allocates a port between 49152 and 65535, a connection may be established as follows:
    ///
    /// ```no_run
    /// # #[cfg(all(
    /// #     feature = "medium-ethernet",
    /// #     feature = "proto-ipv4",
    /// # ))]
    /// # {
    /// # use smoltcp::socket::tcp::{Socket, SocketBuffer};
    /// # use smoltcp::iface::Interface;
    /// # use smoltcp::wire::IpAddress;
    /// #
    /// # fn get_ephemeral_port() -> u16 {
    /// #     49152
    /// # }
    /// #
    /// # let mut socket = Socket::new(
    /// #     SocketBuffer::new(vec![0; 1200]),
    /// #     SocketBuffer::new(vec![0; 1200])
    /// # );
    /// #
    /// # let mut iface: Interface = todo!();
    /// #
    /// socket.connect(
    ///     iface.context(),
    ///     (IpAddress::v4(10, 0, 0, 1), 80),
    ///     get_ephemeral_port()
    /// ).unwrap();
    /// # }
    /// ```
    ///
    /// The local address may optionally be provided.
    ///
    /// This function returns an error if the socket was open; see [is_open](#method.is_open).
    /// It also returns an error if the local or remote port is zero, or if the remote address
    /// is unspecified.
    pub fn connect<T, U>(
        &mut self,
        cx: &mut Context,
        remote_endpoint: T,
        local_endpoint: U,
    ) -> Result<(), ConnectError>
    where
        T: Into<IpEndpoint>,
        U: Into<IpListenEndpoint>,
    {
        let remote_endpoint: IpEndpoint = remote_endpoint.into();
        let local_endpoint: IpListenEndpoint = local_endpoint.into();

        if self.is_open() {
            return Err(ConnectError::InvalidState);
        }
        if remote_endpoint.port == 0 || remote_endpoint.addr.is_unspecified() {
            return Err(ConnectError::Unaddressable);
        }
        if local_endpoint.port == 0 {
            return Err(ConnectError::Unaddressable);
        }

        // If local address is not provided, choose it automatically.
        let local_endpoint = IpEndpoint {
            addr: match local_endpoint.addr {
                Some(addr) => {
                    if addr.is_unspecified() {
                        return Err(ConnectError::Unaddressable);
                    }
                    addr
                }
                None => cx
                    .get_source_address(&remote_endpoint.addr)
                    .ok_or(ConnectError::Unaddressable)?,
            },
            port: local_endpoint.port,
        };

        if local_endpoint.addr.version() != remote_endpoint.addr.version() {
            return Err(ConnectError::Unaddressable);
        }

        self.reset();
        self.tuple = Some(Tuple {
            local: local_endpoint,
            remote: remote_endpoint,
        });
        self.set_state(State::SynSent);

        let seq = self.initial_seq_no(cx);
        self.local_seq_no = seq;
        self.remote_last_seq = seq;
        Ok(())
    }

    #[cfg(test)]
    fn random_seq_no(_cx: &mut Context) -> TcpSeqNumber {
        TcpSeqNumber(10000)
    }

    #[cfg(not(test))]
    fn random_seq_no(cx: &mut Context) -> TcpSeqNumber {
        TcpSeqNumber(cx.rand().rand_u32() as i32)
    }

    /// WSOS: начальный номер от генератора, заданного [`set_isn_generator`]
    /// (RFC 6528: таймер плюс ключевая функция от четвёрки адресов), иначе —
    /// от `Rand` интерфейса (PCG32: по нескольким номерам состояние
    /// восстанавливается, и номера следующих соединений предсказуемы).
    fn initial_seq_no(&self, cx: &mut Context) -> TcpSeqNumber {
        match (ISN_GENERATOR.get(), self.tuple) {
            #[cfg(not(test))]
            (Some(f), Some(t)) => TcpSeqNumber(f(t.local, t.remote) as i32),
            _ => Self::random_seq_no(cx),
        }
    }

    /// Close the transmit half of the full-duplex connection.
    ///
    /// Note that there is no corresponding function for the receive half of the full-duplex
    /// connection; only the remote end can close it. If you no longer wish to receive any
    /// data and would like to reuse the socket right away, use [abort](#method.abort).
    pub fn close(&mut self) {
        match self.state {
            // In the LISTEN state there is no established connection.
            State::Listen => self.set_state(State::Closed),
            // In the SYN-SENT state the remote endpoint is not yet synchronized and, upon
            // receiving an RST, will abort the connection.
            State::SynSent => self.set_state(State::Closed),
            // In the SYN-RECEIVED, ESTABLISHED and CLOSE-WAIT states the transmit half
            // of the connection is open, and needs to be explicitly closed with a FIN.
            State::SynReceived | State::Established => self.set_state(State::FinWait1),
            State::CloseWait => self.set_state(State::LastAck),
            // In the FIN-WAIT-1, FIN-WAIT-2, CLOSING, LAST-ACK, TIME-WAIT and CLOSED states,
            // the transmit half of the connection is already closed, and no further
            // action is needed.
            State::FinWait1
            | State::FinWait2
            | State::Closing
            | State::TimeWait
            | State::LastAck
            | State::Closed => (),
        }
    }

    /// Aborts the connection, if any.
    ///
    /// This function instantly closes the socket. One reset packet will be sent to the remote
    /// endpoint.
    ///
    /// In terms of the TCP state machine, the socket may be in any state and is moved to
    /// the `CLOSED` state.
    pub fn abort(&mut self) {
        self.set_state(State::Closed);
    }

    /// WSOS: drops a handshake the peer did not finish, without a reset: a peer
    /// on a lossy path repeats its SYN and gets a new handshake, while a reset
    /// would end its attempt. The socket is `CLOSED` and has no peer.
    pub fn forget_handshake(&mut self) {
        if self.state == State::SynReceived {
            self.reset();
        }
    }

    /// WSOS: aborts a connection whose peer keeps silent: the reset may get
    /// lost like everything before it, so the peer is remembered for
    /// [`knock`](Self::knock).
    pub fn give_up(&mut self) {
        if !matches!(
            self.state,
            State::Closed | State::Listen | State::SynSent | State::SynReceived
        ) {
            self.lost = self.tuple;
        }
        self.set_state(State::Closed);
    }

    /// WSOS: whether the connection was given up ([`give_up`](Self::give_up)
    /// or the timeout) and its peer may still hold it.
    pub fn is_lost(&self) -> bool {
        self.state == State::Closed && self.lost.is_some()
    }

    /// WSOS: whether the connection ended by its timeout. Says so once, like
    /// `SO_ERROR`.
    pub fn take_expired(&mut self) -> bool {
        mem::take(&mut self.expired)
    }

    /// WSOS: same, for the readiness: does not take the answer.
    pub fn expired(&self) -> bool {
        self.expired
    }

    /// WSOS: repeat the SYN after `delay` and not a second, for a path that
    /// loses nothing: a SYN there is dropped only by a full accept queue, and
    /// the queue has room again in milliseconds. The delay doubles up to
    /// `SYN_RETRY_MAX`. Call after [`connect`](Self::connect).
    pub fn set_syn_retry(&mut self, delay: Duration) {
        self.syn_retry = Some(delay);
    }

    /// WSOS: whether the peer reset the connection before it ended its
    /// stream: what was received may be cut off. Says so once.
    pub fn take_reset(&mut self) -> bool {
        mem::take(&mut self.was_reset)
    }

    /// WSOS: same, for the readiness: does not take the answer.
    pub fn was_reset(&self) -> bool {
        self.was_reset
    }

    /// WSOS: sends one keep-alive probe to the peer of a lost connection. A
    /// peer that still holds it answers with its sequence number, and as no
    /// socket takes the answer, the interface resets the connection exactly.
    /// A blind reset would have to guess that number.
    pub fn knock(&mut self) {
        if self.is_lost() && self.tuple.is_none() {
            self.tuple = self.lost;
            self.knocking = true;
            self.timeout = None;
            self.timer = Timer::new();
        }
    }

    /// WSOS: forgets the connection without telling the peer.
    ///
    /// For a connection that both sides have nothing to send on: our data and
    /// FIN are acknowledged, the peer has not closed yet. A reset here would
    /// make the peer drop what it has received but not read.
    pub fn forget(&mut self) {
        self.reset();
    }

    /// Return whether the socket is passively listening for incoming connections.
    ///
    /// In terms of the TCP state machine, the socket must be in the `LISTEN` state.
    #[inline]
    pub fn is_listening(&self) -> bool {
        match self.state {
            State::Listen => true,
            _ => false,
        }
    }

    /// Return whether the socket is open.
    ///
    /// This function returns true if the socket will process incoming or dispatch outgoing
    /// packets. Note that this does not mean that it is possible to send or receive data through
    /// the socket; for that, use [can_send](#method.can_send) or [can_recv](#method.can_recv).
    ///
    /// In terms of the TCP state machine, the socket must not be in the `CLOSED`
    /// or `TIME-WAIT` states.
    #[inline]
    pub fn is_open(&self) -> bool {
        match self.state {
            State::Closed => false,
            State::TimeWait => false,
            _ => true,
        }
    }

    /// Return whether a connection is active.
    ///
    /// This function returns true if the socket is actively exchanging packets with
    /// a remote endpoint. Note that this does not mean that it is possible to send or receive
    /// data through the socket; for that, use [can_send](#method.can_send) or
    /// [can_recv](#method.can_recv).
    ///
    /// If a connection is established, [abort](#method.close) will send a reset to
    /// the remote endpoint.
    ///
    /// In terms of the TCP state machine, the socket must not be in the `CLOSED`, `TIME-WAIT`,
    /// or `LISTEN` state.
    #[inline]
    pub fn is_active(&self) -> bool {
        match self.state {
            State::Closed => false,
            State::TimeWait => false,
            State::Listen => false,
            _ => true,
        }
    }

    /// Return whether the transmit half of the full-duplex connection is open.
    ///
    /// This function returns true if it's possible to send data and have it arrive
    /// to the remote endpoint. However, it does not make any guarantees about the state
    /// of the transmit buffer, and even if it returns true, [send](#method.send) may
    /// not be able to enqueue any octets.
    ///
    /// In terms of the TCP state machine, the socket must be in the `ESTABLISHED` or
    /// `CLOSE-WAIT` state.
    #[inline]
    pub fn may_send(&self) -> bool {
        match self.state {
            State::Established => true,
            // In CLOSE-WAIT, the remote endpoint has closed our receive half of the connection
            // but we still can transmit indefinitely.
            State::CloseWait => true,
            _ => false,
        }
    }

    /// Return whether the receive half of the full-duplex connection is open.
    ///
    /// This function returns true if it's possible to receive data from the remote endpoint.
    /// It will return true while there is data in the receive buffer, and if there isn't,
    /// as long as the remote endpoint has not closed the connection.
    ///
    /// In terms of the TCP state machine, the socket must be in the `ESTABLISHED`,
    /// `FIN-WAIT-1`, or `FIN-WAIT-2` state, or have data in the receive buffer instead.
    #[inline]
    pub fn may_recv(&self) -> bool {
        match self.state {
            State::Established => true,
            // In FIN-WAIT-1/2, we have closed our transmit half of the connection but
            // we still can receive indefinitely.
            State::FinWait1 | State::FinWait2 => true,
            // If we have something in the receive buffer, we can receive that.
            _ if self.can_recv() => true,
            _ => false,
        }
    }

    /// Check whether the transmit half of the full-duplex connection is open
    /// (see [may_send](#method.may_send)), and the transmit buffer is not full.
    #[inline]
    pub fn can_send(&self) -> bool {
        if !self.may_send() {
            return false;
        }

        !self.tx_buffer.is_full() || self.tx_growable()
    }

    /// WSOS: буфер отправки ёмкостью `capacity` — по требованию: берётся у
    /// [`set_tx_buffer_hooks`] при первой записи и возвращается, когда все
    /// данные подтверждены (или соединение сброшено). Ёмкость для
    /// [`send_capacity`](Self::send_capacity) — `capacity` и тогда, когда
    /// буфера нет. 0 — буфер постоянный (по умолчанию).
    #[cfg(feature = "alloc")]
    pub fn set_tx_lazy(&mut self, capacity: usize) {
        self.tx_lazy = capacity;
        self.release_tx();
    }

    /// WSOS: буфер по требованию начинает с `capacity` и вырастает до
    /// [`set_tx_lazy`](Self::set_tx_lazy), когда запись в него не поместилась:
    /// короткий ответ не держит 64 КиБ, пока клиент его не подтвердит. Выросшие
    /// буферы — в пределе `allowance`, общем для сокетов владельца; отказ —
    /// отправка идёт с начальным.
    #[cfg(feature = "alloc")]
    pub fn set_tx_start(&mut self, capacity: usize, allowance: alloc::sync::Arc<RxAllowance>) {
        debug_assert!(self.tx_buffer.capacity() == 0 && capacity < self.tx_lazy);
        self.tx_start = capacity;
        self.tx_allowance = Some(allowance);
    }

    /// WSOS: буфер приёма вырастет до `capacity`, когда другая сторона пришлёт
    /// подряд больше, чем он вмещает: окном в 8 КиБ она отправляла бы по 8 КиБ
    /// за время пути. Большой буфер берётся у [`set_tx_buffer_hooks`] и
    /// возвращается при сбросе сокета (`listen`, `connect`) или
    /// [`release_rx`](Self::release_rx): объявленное окно уменьшать нельзя.
    /// Вызывать до соединения: масштаб окна объявляется в SYN.
    #[cfg(feature = "alloc")]
    pub fn set_rx_grow(&mut self, capacity: usize) {
        debug_assert!(!self.is_open());
        self.rx_grow = capacity;
        self.reset();
    }

    /// WSOS: буфер, выросший до [`set_rx_grow`](Self::set_rx_grow), вырастет и
    /// до `capacity`, если другую сторону держит окно, а путь не короче
    /// [`WIDE_RTT_MS`]. С 256 КиБ при 60 мс клиент передавал бы не больше
    /// 4,4 МБ/с. Вызывать до соединения, как `set_rx_grow`.
    #[cfg(feature = "alloc")]
    pub fn set_rx_wide(&mut self, capacity: usize) {
        debug_assert!(!self.is_open());
        self.rx_wide = capacity;
        self.reset();
    }

    /// WSOS: большие буферы приёма этого сокета — в пределе `allowance`, общем
    /// для сокетов владельца: одна программа не заберёт их у остальных.
    #[cfg(feature = "alloc")]
    pub fn set_rx_allowance(&mut self, allowance: alloc::sync::Arc<RxAllowance>) {
        debug_assert!(self.rx_base.is_none());
        self.rx_allowance = Some(allowance);
    }

    /// Большой буфер приёма вместо прежнего большого на `held` байт (0 — его
    /// нет): предел тратит разница, а прежний вернёт [`Self::give_rx`].
    #[cfg(feature = "alloc")]
    fn take_rx(&self, len: usize, held: usize) -> Option<alloc::vec::Vec<u8>> {
        let hooks = TX_HOOKS.0.get()?;
        let own = self.rx_allowance.as_deref();
        if own.is_some_and(|a| !a.take(len - held)) {
            return None;
        }
        let storage = (hooks.alloc_rx)(len, own.is_some());
        if let (None, Some(a)) = (&storage, own) {
            a.give(len - held);
        }
        storage
    }

    #[cfg(feature = "alloc")]
    fn give_rx(&self, buffer: SocketBuffer<'a>) {
        if let (Some(hooks), managed::ManagedSlice::Owned(v)) = (TX_HOOKS.0.get(), buffer.into_storage()) {
            (hooks.free_rx)(v, self.rx_allowance.is_some());
        }
    }

    /// WSOS: пришло `arrived` байт. Весь буфер меньше чем за два пути туда и
    /// обратно — отправитель упёрся в окно: взять широкий. Медленному каналу
    /// хватает прежнего. Отказ — следующая попытка через секунду.
    fn widen_rx(&mut self, now: Instant, arrived: usize) {
        #[cfg(feature = "alloc")]
        if self.rx_base.is_some()
            && self.rx_wide > self.rx_buffer.capacity()
            && (WIDE_RTT_MS..u32::MAX).contains(&self.rtte.min_rtt)
        {
            let (since, bytes) = self.rx_epoch.unwrap_or((now, 0));
            if now < since {
                return;
            }
            let bytes = bytes + arrived;
            self.rx_epoch = Some((since, bytes));
            // Уже расширенный наполовину (места было мало) растёт дальше.
            let held = self.rx_buffer.capacity();
            if bytes < held {
                return;
            }
            self.rx_epoch = Some((now, 0));
            if (now - since).total_millis() > 2 * u64::from(self.rtte.min_rtt) {
                return;
            }
            // У владельца с пределом широкий — не больше половины свободного:
            // одно соединение не оставит остальным исходных буферов.
            let mut size = self.rx_wide;
            if let Some(own) = &self.rx_allowance {
                while size > held && size - held > own.free() / 2 {
                    size /= 2;
                }
            }
            // Общий запас меньше широкого буфера или почти занят: взять, сколько даст.
            let mut storage = None;
            while size > held {
                storage = self.take_rx(size, held);
                if storage.is_some() {
                    break;
                }
                size /= 2;
            }
            let Some(storage) = storage else {
                self.rx_epoch = Some((now + Duration::from_secs(1), 0));
                return;
            };
            let wide = self.rx_buffer.moved_into(storage);
            let grown = mem::replace(&mut self.rx_buffer, wide);
            self.give_rx(grown);
        }
        let _ = (now, arrived);
    }

    fn grow_rx(&mut self) {
        #[cfg(feature = "alloc")]
        if self.rx_grow > self.rx_buffer.capacity()
            && self.rx_streak + self.rx_buffer.len() > self.rx_buffer.capacity()
        {
            // Отказ — следующая попытка через столько же принятых байт.
            self.rx_streak = 0;
            // Без масштаба окно шире 64 КиБ не объявить.
            if self.remote_win_scale.is_none() {
                return;
            }
            let Some(storage) = self.take_rx(self.rx_grow, 0) else { return };
            let grown = self.rx_buffer.moved_into(storage);
            self.rx_base = Some(mem::replace(&mut self.rx_buffer, grown));
        }
    }

    /// WSOS: вернуть большой буфер приёма ([`set_rx_grow`](Self::set_rx_grow)).
    /// Только у закрытого сокета и перед удалением: данные теряются.
    pub fn release_rx(&mut self) {
        #[cfg(feature = "alloc")]
        if let Some(mut base) = self.rx_base.take() {
            base.clear();
            let grown = mem::replace(&mut self.rx_buffer, base);
            if let Some(a) = &self.rx_allowance {
                a.give(grown.capacity());
            }
            self.give_rx(grown);
        }
    }

    /// WSOS: вернуть оба буфера, взятых у [`set_tx_buffer_hooks`], вместе с
    /// неотправленными данными — перед удалением сокета.
    pub fn release_buffers(&mut self) {
        self.release_rx();
        if self.tx_lazy > 0 {
            self.tx_buffer.clear();
            self.release_tx();
        }
    }

    fn tx_growable(&self) -> bool {
        self.tx_buffer.capacity() < self.tx_lazy
            && !(self.tx_full_denied && self.tx_buffer.capacity() > 0)
    }

    /// WSOS: приготовить буфер отправки под запись `size` байт; ответ — сколько
    /// в него поместится сейчас.
    pub fn reserve_tx(&mut self, size: usize) -> usize {
        self.grow_tx(size);
        self.tx_buffer.window()
    }

    /// WSOS: буфер отправки по требованию ([`set_tx_lazy`](Self::set_tx_lazy))
    /// вырастет до `capacity`, когда ответ в него не уместился: за время пути
    /// уходит не больше буфера, и с 64 КиБ при 50 мс клиент получал бы не
    /// больше 1,3 МБ/с. Отказ в большом буфере — отправка идёт с обычным.
    #[cfg(feature = "alloc")]
    pub fn set_tx_grow(&mut self, capacity: usize) {
        self.tx_grow = capacity;
    }

    /// WSOS: буфер, выросший до [`set_tx_grow`](Self::set_tx_grow), вырастет и
    /// до `capacity`, если отправку держит он сам: окна клиента и контроля
    /// перегрузки шире, а путь не короче [`WIDE_RTT_MS`]. С 256 КиБ при
    /// 100 мс клиент получал бы не больше 2,6 МБ/с.
    #[cfg(feature = "alloc")]
    pub fn set_tx_wide(&mut self, capacity: usize) {
        self.tx_wide = capacity;
    }

    /// WSOS: запись вдвое больше [`set_tx_grow`](Self::set_tx_grow) берёт широкий
    /// буфер сразу, на любом расстоянии. Соседней машине хватило бы и прежнего, но
    /// программа платит за каждую неполную запись: Bun сдвигает в памяти весь
    /// остаток запроса, и 8 МБ по 512 КиБ уходили втрое дольше, чем нужно сети.
    #[cfg(feature = "alloc")]
    pub fn set_tx_bulk(&mut self, bulk: bool) {
        self.tx_bulk = bulk;
    }

    /// WSOS: под запись `size` байт нужен широкий буфер.
    #[cfg(feature = "alloc")]
    fn bulk_write(&self, size: usize) -> bool {
        self.tx_bulk
            && self.tx_lazy > 0
            && self.tx_grow > self.tx_lazy
            && self.tx_wide > self.tx_grow
            && size / 2 >= self.tx_grow
    }

    /// WSOS: большие буферы отправки этого сокета тратят предел `allowance`,
    /// общий у сокетов одного владельца; сверх него остаётся прежний буфер.
    #[cfg(feature = "alloc")]
    pub fn set_tx_large_allowance(&mut self, allowance: alloc::sync::Arc<RxAllowance>) {
        debug_assert!(self.tx_buffer.capacity() == 0);
        self.tx_large_allowance = Some(allowance);
    }

    /// Большой буфер отправки — в пределе владельца, если он задан. Прежний
    /// ещё занят: при переходе к широкому тратятся оба, пока он не возвращён.
    #[cfg(feature = "alloc")]
    fn take_large(&self, hooks: &TxBufferHooks, len: usize) -> Option<alloc::vec::Vec<u8>> {
        let own = self.tx_large_allowance.as_deref();
        if own.is_some_and(|a| !a.take(len)) {
            return None;
        }
        let storage = (hooks.alloc_large)(len, own.is_some());
        if let (None, Some(a)) = (&storage, own) {
            a.give(len);
        }
        storage
    }

    /// WSOS: подтверждение будит пишущего, когда места в буфере отправки не
    /// меньше `low` и четверти буфера, буфер пуст или прошлый раз был
    /// [`TX_LOW_MS`] назад. Без этого каждое подтверждение приносит в буфер
    /// крохи, и большой ответ уходит мелкими кадрами. Срок — чтобы медленный
    /// клиент не выглядел остановившимся. 0 — будит каждое.
    pub fn set_tx_low(&mut self, low: usize) {
        self.tx_low = low;
    }

    #[cfg(feature = "async")]
    fn wake_writer(&mut self, now: Instant) {
        let capacity = self.tx_buffer.capacity();
        // Рядом широкий буфер взят ради крупных записей: место копится до
        // четверти. Далеко — как обычно: очередь должна покрывать путь.
        let near = !self.rtte.have_measurement || self.rtte.min_rtt < WIDE_RTT_MS;
        let low = if self.tx_bulk && near && capacity > self.tx_grow {
            capacity / 4
        } else {
            self.tx_low.min(capacity / 4)
        };
        if self.tx_buffer.is_empty()
            || capacity - self.tx_buffer.len() >= low
            || now >= self.tx_woken + TX_LOW_MS
        {
            self.tx_woken = now;
            self.tx_waker.wake();
        }
    }

    /// WSOS: за время пути ушло бы больше `tx_grow`, будь буфер шире.
    #[cfg(feature = "alloc")]
    fn wants_wide(&self) -> bool {
        self.tx_lazy > 0
            && self.tx_grow > self.tx_lazy
            && self.tx_wide > self.tx_grow
            && self.rtte.have_measurement
            && self.rtte.min_rtt >= WIDE_RTT_MS
            && self.remote_win_len >= self.tx_grow
            && self.congestion_controller.inner().window() >= self.tx_grow
    }

    /// WSOS: подтверждено `acked` байт; если до этого буфер
    /// [`set_tx_grow`](Self::set_tx_grow) был почти полон, взять широкий.
    /// Отказ — следующая просьба через секунду.
    fn widen_tx(&mut self, now: Instant, acked: usize) {
        // Место появилось: отказ в обычном буфере больше не держит.
        if acked > 0 {
            self.tx_full_denied = false;
        }
        #[cfg(feature = "alloc")]
        if acked > 0
            && self.tx_buffer.capacity() == self.tx_grow
            && self.wants_wide()
            && self.tx_buffer.len() + acked >= self.tx_grow / 4 * 3
            && now >= self.tx_wide_after
        {
            let Some(hooks) = TX_HOOKS.0.get() else { return };
            let Some(storage) = self.take_large(hooks, self.tx_wide) else {
                self.tx_wide_after = now + Duration::from_secs(1);
                return;
            };
            self.move_tx(storage);
        }
        let _ = (now, acked);
    }

    /// WSOS: очередь отправки переходит в `storage`, прежний буфер —
    /// владельцу.
    #[cfg(feature = "alloc")]
    fn move_tx(&mut self, storage: alloc::vec::Vec<u8>) {
        let Some(hooks) = TX_HOOKS.0.get() else { return };
        let mut grown = SocketBuffer::new(storage);
        while !self.tx_buffer.is_empty() {
            self.tx_buffer.dequeue_many_with(|chunk| (grown.enqueue_slice(chunk), ()));
        }
        let old = mem::replace(&mut self.tx_buffer, grown);
        self.give_tx(hooks, old);
    }

    /// WSOS: буфер отправки — туда, откуда взят.
    #[cfg(feature = "alloc")]
    fn give_tx(&self, hooks: &TxBufferHooks, buffer: SocketBuffer<'a>) {
        let managed::ManagedSlice::Owned(v) = buffer.into_storage() else { return };
        if v.len() > self.tx_lazy {
            let own = self.tx_large_allowance.as_deref();
            if let Some(a) = own {
                a.give(v.len());
            }
            (hooks.free_large)(v, own.is_some());
        } else if self.tx_start > 0 && v.len() == self.tx_lazy {
            if let Some(a) = &self.tx_allowance {
                a.give(v.len());
            }
            (hooks.free_full)(v);
        } else if !v.is_empty() {
            (hooks.free)(v);
        }
    }

    /// WSOS: обычный буфер вместо начального — в пределе владельца.
    #[cfg(feature = "alloc")]
    fn take_full(&self, hooks: &TxBufferHooks) -> Option<alloc::vec::Vec<u8>> {
        let own = self.tx_allowance.as_deref();
        if own.is_some_and(|a| !a.take(self.tx_lazy)) {
            return None;
        }
        let storage = (hooks.alloc_full)(self.tx_lazy);
        if let (None, Some(a)) = (&storage, own) {
            a.give(self.tx_lazy);
        }
        storage
    }

    /// WSOS: буфер не больше обычного под запись `size` байт: начальный, если
    /// она поместится. `None` — остаётся прежний.
    #[cfg(feature = "alloc")]
    fn take_usual(&mut self, hooks: &TxBufferHooks, size: usize) -> Option<alloc::vec::Vec<u8>> {
        if self.tx_start == 0 {
            return (hooks.alloc)(self.tx_lazy, true);
        }
        let absent = self.tx_buffer.capacity() == 0;
        let room = self.tx_start - self.tx_buffer.len();
        let tight = size > room || (size == 0 && room <= self.tx_start / 2);
        if !self.tx_full_denied && (tight || (absent && self.tx_was_full)) {
            let full = self.take_full(hooks);
            if full.is_some() {
                return full;
            }
            self.tx_full_denied = true;
        }
        if absent { (hooks.alloc)(self.tx_start, false) } else { None }
    }

    /// WSOS: взять буфер отправки под запись `size` байт (0 — неизвестно
    /// сколько); данные в очереди переходят в новый буфер в том же порядке
    /// (смещения отправки — от его начала).
    fn grow_tx(&mut self, size: usize) {
        #[cfg(feature = "alloc")]
        {
            let (len, capacity) = (self.tx_buffer.len(), self.tx_buffer.capacity());
            let absent = capacity < self.tx_lazy;
            let room = capacity.max(self.tx_lazy) - len;
            // Ровно полный буфер откажет следующей записи раньше, чем она
            // попросит большой: рост — уже на той, что его заполняет.
            let tight = size > room || (len > 0 && size == room) || (size == 0 && !absent && room <= capacity / 2);
            let grows = self.tx_lazy > 0 && self.tx_grow > capacity.max(self.tx_lazy);
            let Some(hooks) = TX_HOOKS.0.get() else { return };
            let bulk = self.bulk_write(size) && capacity < self.tx_wide;
            let widened = if bulk { self.take_large(hooks, self.tx_wide) } else { None };
            let large = if widened.is_some() {
                self.tx_large = true;
                widened
            } else if grows && (tight || (absent && self.tx_large)) {
                self.tx_large = true;
                let wide = if absent && self.tx_was_wide && self.wants_wide() {
                    self.take_large(hooks, self.tx_wide)
                } else {
                    None
                };
                wide.or_else(|| self.take_large(hooks, self.tx_grow))
            } else {
                None
            };
            let storage = match large {
                Some(v) => Some(v),
                None if absent => self.take_usual(hooks, size),
                None => None,
            };
            let Some(storage) = storage else { return };
            self.move_tx(storage);
        }
        let _ = size;
    }

    /// WSOS: буфер отправки по требованию пуст — вернуть.
    fn release_tx(&mut self) {
        #[cfg(feature = "alloc")]
        if self.tx_lazy > 0 && self.tx_buffer.is_empty() && self.tx_buffer.capacity() > 0 {
            let Some(hooks) = TX_HOOKS.0.get() else { return };
            let old = mem::replace(&mut self.tx_buffer, SocketBuffer::new(alloc::vec::Vec::new()));
            if old.capacity() > self.tx_lazy {
                self.tx_large = self.tx_peak > self.tx_lazy;
                self.tx_was_wide = self.tx_peak > self.tx_grow;
            }
            self.give_tx(hooks, old);
            self.tx_was_full = self.tx_peak > self.tx_start;
            self.tx_full_denied = false;
            self.tx_peak = 0;
        }
    }

    /// Return the maximum number of bytes inside the recv buffer.
    #[inline]
    pub fn recv_capacity(&self) -> usize {
        self.rx_buffer.capacity()
    }

    /// Return the maximum number of bytes inside the transmit buffer.
    #[inline]
    pub fn send_capacity(&self) -> usize {
        let capacity = self.tx_buffer.capacity();
        if self.tx_full_denied && capacity > 0 {
            return capacity;
        }
        capacity.max(self.tx_lazy)
    }

    /// WSOS: сколько войдёт в буфер отправки наверняка: рост начального
    /// ([`set_tx_start`](Self::set_tx_start)) не обещан.
    pub fn send_certain(&self) -> usize {
        let capacity = self.tx_buffer.capacity();
        let sure = if self.tx_start > 0 && capacity < self.tx_lazy {
            self.tx_start
        } else {
            capacity.max(self.tx_lazy)
        };
        sure - self.tx_buffer.len()
    }

    /// WSOS: the most a write can take now: the room in the transmit buffer,
    /// grown if it may grow ([`set_tx_grow`](Self::set_tx_grow)).
    ///
    /// The wide buffer of a large write ([`set_tx_bulk`](Self::set_tx_bulk)) is
    /// not promised here: it may be refused.
    pub fn send_room(&self) -> usize {
        let grown = if self.tx_lazy > 0 { self.tx_grow } else { 0 };
        self.send_capacity().max(grown) - self.tx_buffer.len()
    }

    /// Check whether the receive buffer is not empty.
    #[inline]
    pub fn can_recv(&self) -> bool {
        !self.rx_buffer.is_empty()
    }

    fn send_impl<'b, F, R>(&'b mut self, wanted: usize, f: F) -> Result<R, SendError>
    where
        F: FnOnce(&'b mut SocketBuffer<'a>) -> (usize, R),
    {
        if !self.may_send() {
            return Err(SendError::InvalidState);
        }

        // WSOS: буфер по требованию — при записи.
        self.grow_tx(wanted);
        let old_length = self.tx_buffer.len();
        let (size, result) = f(&mut self.tx_buffer);
        if size > 0 {
            self.tx_peak = self.tx_peak.max(old_length + size);
            self.rx_streak = 0;
            // The connection might have been idle for a long time, and so remote_last_ts
            // would be far in the past. Unless we clear it here, we'll abort the connection
            // down over in dispatch() by erroneously detecting it as timed out.
            if old_length == 0 {
                self.remote_last_ts = None
            }

            // if remote win is zero and we go from having no data to some data pending to
            // send, start the zero window probe timer.
            if self.remote_win_len == 0 && self.timer.is_idle() {
                let delay = self.rtte.retransmission_timeout();
                tcp_trace!("starting zero-window-probe timer for t+{}", delay);

                // We don't have access to the current time here, so use Instant::ZERO instead.
                // this will cause the first ZWP to be sent immediately, but that's okay.
                self.timer.set_for_zero_window_probe(Instant::ZERO, delay);
            }

            #[cfg(any(test, feature = "verbose"))]
            tcp_trace!(
                "tx buffer: enqueueing {} octets (now {})",
                size,
                old_length + size
            );
        }
        Ok(result)
    }

    /// Call `f` with the largest contiguous slice of octets in the transmit buffer,
    /// and enqueue the amount of elements returned by `f`.
    ///
    /// This function returns `Err(Error::Illegal)` if the transmit half of
    /// the connection is not open; see [may_send](#method.may_send).
    pub fn send<'b, F, R>(&'b mut self, f: F) -> Result<R, SendError>
    where
        F: FnOnce(&'b mut [u8]) -> (usize, R),
    {
        self.send_impl(0, |tx_buffer| tx_buffer.enqueue_many_with(f))
    }

    /// Enqueue a sequence of octets to be sent, and fill it from a slice.
    ///
    /// This function returns the amount of octets actually enqueued, which is limited
    /// by the amount of free space in the transmit buffer; down to zero.
    ///
    /// See also [send](#method.send).
    pub fn send_slice(&mut self, data: &[u8]) -> Result<usize, SendError> {
        self.send_impl(data.len(), |tx_buffer| {
            let size = tx_buffer.enqueue_slice(data);
            (size, size)
        })
    }

    /// WSOS: поставить в очередь до `max` байт, которые `put(место, смещение)`
    /// кладёт прямо в буфер отправки. `put` ответил `false` — в очередь не
    /// попало ничего (`None`).
    pub fn send_with(
        &mut self,
        max: usize,
        mut put: impl FnMut(&mut [u8], usize) -> bool,
    ) -> Result<Option<usize>, SendError> {
        self.send_impl(max, |tx_buffer| {
            // Пустой буфер — с начала хранилища, как у `send_slice`.
            let _ = tx_buffer.enqueue_many(0);
            let size = tx_buffer.window().min(max);
            let mut done = 0;
            while done < size {
                let part = tx_buffer.get_unallocated(done, size - done);
                if !put(part, done) {
                    return (0, None);
                }
                done += part.len();
            }
            tx_buffer.enqueue_unallocated(size);
            (size, Some(size))
        })
    }

    /// WSOS: прочитать до `max` байт: `take(данные, смещение)` забирает их
    /// прямо из буфера приёма. `take` ответил `false` — всё осталось в буфере
    /// (`None`).
    pub fn recv_with(
        &mut self,
        max: usize,
        mut take: impl FnMut(&[u8], usize) -> bool,
    ) -> Result<Option<usize>, RecvError> {
        self.recv_impl(|rx_buffer| {
            let size = rx_buffer.len().min(max);
            let mut done = 0;
            while done < size {
                let part = rx_buffer.get_allocated(done, size - done);
                if !take(part, done) {
                    return (0, None);
                }
                done += part.len();
            }
            rx_buffer.dequeue_allocated(size);
            (size, Some(size))
        })
    }

    fn recv_error_check(&mut self) -> Result<(), RecvError> {
        // We may have received some data inside the initial SYN, but until the connection
        // is fully open we must not dequeue any data, as it may be overwritten by e.g.
        // another (stale) SYN. (We do not support TCP Fast Open.)
        if !self.may_recv() {
            if self.rx_fin_received {
                return Err(RecvError::Finished);
            }
            return Err(RecvError::InvalidState);
        }

        Ok(())
    }

    fn recv_impl<'b, F, R>(&'b mut self, f: F) -> Result<R, RecvError>
    where
        F: FnOnce(&'b mut SocketBuffer<'a>) -> (usize, R),
    {
        self.recv_error_check()?;

        self.grow_rx();
        let _old_length = self.rx_buffer.len();
        let (size, result) = f(&mut self.rx_buffer);
        self.remote_seq_no += size;
        if size > 0 {
            self.rx_streak = self.rx_streak.saturating_add(size);
            #[cfg(any(test, feature = "verbose"))]
            tcp_trace!(
                "rx buffer: dequeueing {} octets (now {})",
                size,
                _old_length - size
            );
        }
        Ok(result)
    }

    /// Call `f` with the largest contiguous slice of octets in the receive buffer,
    /// and dequeue the amount of elements returned by `f`.
    ///
    /// This function errors if the receive half of the connection is not open.
    ///
    /// If the receive half has been gracefully closed (with a FIN packet), `Err(Error::Finished)`
    /// is returned. In this case, the previously received data is guaranteed to be complete.
    ///
    /// In all other cases, `Err(Error::Illegal)` is returned and previously received data (if any)
    /// may be incomplete (truncated).
    pub fn recv<'b, F, R>(&'b mut self, f: F) -> Result<R, RecvError>
    where
        F: FnOnce(&'b mut [u8]) -> (usize, R),
    {
        self.recv_impl(|rx_buffer| rx_buffer.dequeue_many_with(f))
    }

    /// Dequeue a sequence of received octets, and fill a slice from it.
    ///
    /// This function returns the amount of octets actually dequeued, which is limited
    /// by the amount of occupied space in the receive buffer; down to zero.
    ///
    /// See also [recv](#method.recv).
    pub fn recv_slice(&mut self, data: &mut [u8]) -> Result<usize, RecvError> {
        self.recv_impl(|rx_buffer| {
            let size = rx_buffer.dequeue_slice(data);
            (size, size)
        })
    }

    /// Peek at a sequence of received octets without removing them from
    /// the receive buffer, and return a pointer to it.
    ///
    /// This function otherwise behaves identically to [recv](#method.recv).
    pub fn peek(&mut self, size: usize) -> Result<&[u8], RecvError> {
        self.recv_error_check()?;

        let buffer = self.rx_buffer.get_allocated(0, size);
        if !buffer.is_empty() {
            #[cfg(any(test, feature = "verbose"))]
            tcp_trace!("rx buffer: peeking at {} octets", buffer.len());
        }
        Ok(buffer)
    }

    /// Peek at a sequence of received octets without removing them from
    /// the receive buffer, and fill a slice from it.
    ///
    /// This function otherwise behaves identically to [recv_slice](#method.recv_slice).
    pub fn peek_slice(&mut self, data: &mut [u8]) -> Result<usize, RecvError> {
        Ok(self.rx_buffer.read_allocated(0, data))
    }

    /// Return the amount of octets queued in the transmit buffer.
    ///
    /// Note that the Berkeley sockets interface does not have an equivalent of this API.
    pub fn send_queue(&self) -> usize {
        self.tx_buffer.len()
    }

    /// WSOS: the first sequence number the peer has not acknowledged. It moves
    /// whenever the peer takes something, while `send_queue` may well be the
    /// same again after another response of the same length.
    pub fn first_unacked(&self) -> i32 {
        self.local_seq_no.0
    }

    /// WSOS: when the last segment of the peer came, µs. A peer that does not
    /// read still answers window probes; one behind a broken path is silent.
    pub fn last_heard(&self) -> i64 {
        self.remote_last_ts.map_or(0, |t| t.total_micros())
    }

    /// WSOS: the peer closed its window: it does not read. With the window open
    /// what is not acknowledged was lost on the way.
    pub fn peer_window_shut(&self) -> bool {
        self.remote_win_len == 0
    }

    /// Number of octets transmitted but not yet ACKed.
    fn flight_size(&self) -> usize {
        self.remote_last_seq - self.local_seq_no
    }

    /// WSOS: starts the retransmit timer. With more than one segment in
    /// flight and no probe yet since the last ACK of new data, it first fires
    /// as a loss probe after 2·SRTT (RFC 8985 TLP; the receiver ACKs every
    /// second segment at once, so no delayed ACK is mistaken for a loss).
    /// A run of segments lost up to the end of the window brings no
    /// duplicate ACKs, and without the probe only the RTO (200 ms or more)
    /// noticed it: EC2 drops such runs above the instance PPS allowance.
    /// A lone segment, most often a short response, is probed for as well, but
    /// only after the time a peer may hold back its ACK, and only if the peer
    /// can tell that the copy was not needed.
    fn arm_retransmit(&mut self, now: Instant) {
        let mut rto = self.rtte.retransmission_timeout();
        if let (State::SynSent, Some(delay)) = (self.state, self.syn_retry) {
            rto = delay;
        }
        self.probe_armed = false;
        let alone = self.flight_size() <= self.remote_mss;
        let asks = !alone || self.remote_has_sack && self.remote_win_len > 0 && !self.tx_buffer.is_empty();
        if !self.probe_used && asks {
            let wait = Duration::from_millis(if alone { self.peer_ack_delay as u64 } else { 0 });
            if let Some(pto) = self.rtte.probe_timeout().map(|pto| pto + wait).filter(|&pto| pto < rto) {
                self.timer.set_for_retransmit(now, pto);
                self.probe_armed = self.timer.is_retransmit();
                return;
            }
        }
        self.timer.set_for_retransmit(now, rto);
    }

    fn cwnd_remaining(&self) -> usize {
        let in_network = self.in_network();
        let window = self.congestion_controller.inner().window();
        let room = window.saturating_sub(in_network);
        match self.reduction {
            // The window went down at once, but the sending slows down in
            // proportion to what arrives, not to silence.
            Some(r) if in_network > window => r.budget,
            // With nothing in the network no ACK will raise the budget.
            Some(r) if in_network == 0 => room.min(r.budget.max(self.remote_mss)),
            Some(r) => room.min(r.budget),
            None => room,
        }
    }

    /// WSOS: the bytes the congestion window is spent on: those in flight
    /// less the ones the peer has and the ones that were lost.
    fn in_network(&self) -> usize {
        if self.sack.is_clear() {
            return self.flight_size();
        }
        self.sack
            .in_network(self.local_seq_no, self.remote_last_seq, self.remote_mss)
    }

    /// WSOS: lost data to resend now: the offset in the transmit buffer and
    /// the length that the congestion window allows.
    fn lost_to_resend(&self) -> Option<(usize, usize)> {
        if self.recover.is_none() || self.sack.is_clear() {
            return None;
        }
        let (start, end) = self.sack.hole(self.local_seq_no, self.remote_mss)?;
        let offset = start - self.local_seq_no;
        // The FIN is in the sequence numbers, not in the buffer.
        let len = (end - self.local_seq_no).min(self.tx_buffer.len()).checked_sub(offset)?;
        let len = len.min(self.cwnd_room(len));
        (len > 0).then_some((offset, len))
    }

    /// WSOS: how much of `want` bytes the congestion window lets out now:
    /// whole segments, or every ACK would send a short one in what is left of
    /// the window. With nothing in the network no ACK will come to wait for.
    fn cwnd_room(&self, want: usize) -> usize {
        let room = self.cwnd_remaining();
        if room >= want || self.in_network() == 0 {
            room
        } else {
            room - room % self.remote_mss
        }
    }

    /// WSOS: the window has let out a little of the `want` bytes: wait for the
    /// next ACK until it lets out a third of itself or a whole frame, as
    /// `tcp_tso_should_defer` of Linux does. A frame costs the card and the
    /// host the same whatever its size, and with a hundred connections, two
    /// segments per ACK, the frames ran out before the link did.
    #[cfg(feature = "segmentation-offload")]
    fn waits_for_frame(&self, cx: &Context, room: usize, want: usize, mss: usize) -> bool {
        if room >= want || self.recover.is_some() || !cx.segmentation_caps().any() {
            return false;
        }
        // Below that much in the network no ACK would come to wait for.
        let window = self.congestion_controller.inner().window();
        self.in_network() > window / 2 && room < (window / 3).min(self.frame_for_rate(mss)).min(MAX_FRAME_WAIT)
    }

    #[cfg(not(feature = "segmentation-offload"))]
    fn waits_for_frame(&self, _: &Context, _: usize, _: usize, _: usize) -> bool {
        false
    }

    /// WSOS: what an ACK says about the loss probe (RFC 8985 section 7.4.2).
    fn take_probe_answer(&mut self, now: Instant, repr: &TcpRepr, ack: TcpSeqNumber) {
        let Some(probe) = self.tail_probe else {
            return;
        };
        if ack < probe.end {
            // Only the probe arrived: what the peer lacks below it is lost.
            if self.sack.lost_below(probe.end) {
                self.tail_probe = None;
            }
            return;
        }
        // A range below the ACK: the probe came second, nothing was lost.
        let twice = repr.sack_ranges[0].is_some_and(|(start, _)| TcpSeqNumber(start as i32) < ack);
        if !probe.again || twice {
            self.tail_probe = None;
            if twice && probe.alone {
                self.peer_ack_delay = (self.peer_ack_delay * 2).min(RTTE_MAX_RTO);
            }
        } else if ack > probe.end {
            // The probe filled the only hole: a loss all the same.
            self.tail_probe = None;
            if self.recover.is_none() {
                let in_flight = self.flight_size();
                self.congestion_controller.inner_mut().on_loss(now, in_flight);
            }
        }
    }

    /// WSOS: takes the reports of the peer in an ACK.
    fn take_sack(&mut self, now: Instant, repr: &TcpRepr, ack: TcpSeqNumber) {
        if !self.remote_has_sack {
            return;
        }
        // A range below the ACK: the peer got something twice (RFC 2883). It
        // was late, not lost: later ones are waited for longer. But not more
        // than a quarter of the flight: a real loss still has to show.
        let twice = repr.sack_ranges[0].is_some_and(|(start, _)| TcpSeqNumber(start as i32) < ack);
        if twice && !self.resent_blindly && self.tail_probe.is_none() {
            self.reordering = (self.reordering * 2).min(MAX_REORDERING);
        }
        // After a timeout it means the timeout was early, unless this ACK also
        // tells of new data: then the first answer was lost.
        if twice && self.resent_blindly && self.tail_probe.is_none() && ack == self.local_seq_no {
            self.rtte.on_early();
            if let Timer::Retransmit { .. } = self.timer {
                self.probe_armed = false;
                self.timer.set_for_retransmit(now, self.rtte.retransmission_timeout());
            }
        }
        if self.reordering > 2 {
            let most = usize::from(self.reordering) * self.remote_mss;
            self.sack.set_tolerance(most.min(self.flight_size() / 4));
        }
        let before = self.sack.received();
        self.sack.ack(ack);
        let next = self.remote_last_seq.min(self.local_seq_no + self.tx_buffer_end(ack));
        for &(start, end) in repr.sack_ranges.iter().flatten() {
            let (start, end) = (TcpSeqNumber(start as i32), TcpSeqNumber(end as i32));
            self.sack.insert(start, end, ack, next);
        }
        if self.rtte.on_sack(now, |end| self.sack.has_end(end)) {
            // The timer may still run for the timeout before the sample.
            let rto = self.rtte.retransmission_timeout();
            if let Timer::Retransmit { expires_at } = self.timer
                && now + rto < expires_at
            {
                self.timer.set_for_retransmit(now, rto);
            }
        }
        let acked = ack - self.local_seq_no;
        let arrived = (acked + self.sack.received()).saturating_sub(before);
        if arrived > 0 && self.rtte.have_measurement {
            self.sack.arrived(now.total_millis() as u32, self.rtte.late_after());
        }
        if let Some(mut r) = self.reduction {
            let in_network = if self.remote_last_seq >= ack {
                self.sack.in_network(ack, self.remote_last_seq, self.remote_mss)
            } else {
                0
            };
            let target = self.congestion_controller.inner().window();
            r.on_ack(arrived, target, in_network, self.remote_mss);
            self.reduction = Some(r);
        }
    }

    /// WSOS: the end of the transmit buffer from `local_seq_no`, when the
    /// data up to `ack` has already left the buffer.
    fn tx_buffer_end(&self, ack: TcpSeqNumber) -> usize {
        (ack - self.local_seq_no) + self.tx_buffer.len()
    }

    /// Return the amount of octets queued in the receive buffer. This value can be larger than
    /// the slice read by the next `recv` or `peek` call because it includes all queued octets,
    /// and not only the octets that may be returned as a contiguous slice.
    ///
    /// Note that the Berkeley sockets interface does not have an equivalent of this API.
    pub fn recv_queue(&self) -> usize {
        self.rx_buffer.len()
    }

    fn set_state(&mut self, state: State) {
        if self.state != state {
            tcp_trace!("state={}=>{}", self.state, state);
            self.notify_state();
        }

        self.state = state;

        #[cfg(feature = "async")]
        {
            // Wake all tasks waiting. Even if we haven't received/sent data, this
            // is needed because return values of functions may change depending on the state.
            // For example, a pending read has to fail with an error if the socket is closed.
            self.rx_waker.wake();
            self.tx_waker.wake();
        }
    }

    pub(crate) fn reply(ip_repr: &IpRepr, repr: &TcpRepr) -> (IpRepr, TcpRepr<'static>) {
        let reply_repr = TcpRepr {
            src_port: repr.dst_port,
            dst_port: repr.src_port,
            control: TcpControl::None,
            seq_number: TcpSeqNumber(0),
            ack_number: None,
            window_len: 0,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        let ip_reply_repr = IpRepr::new(
            ip_repr.dst_addr(),
            ip_repr.src_addr(),
            IpProtocol::Tcp,
            reply_repr.buffer_len(),
            64,
        );
        (ip_reply_repr, reply_repr)
    }

    /// WSOS: что в SYN клиента запомнит cookie. Без меток времени масштаб
    /// окна и SACK запомнить нечем.
    pub(crate) fn syn_options(repr: &TcpRepr) -> SynOptions {
        let timestamps = repr.timestamp.is_some();
        SynOptions {
            mss: repr.max_seg_size.unwrap_or(DEFAULT_MSS as u16),
            window_scale: repr.window_scale.filter(|_| timestamps),
            sack: repr.sack_permitted && timestamps,
            timestamps,
        }
    }

    /// WSOS: SYN-ACK с номером-cookie `number` и меткой `tsval`, без сокета.
    /// Масштаб окна, SACK и метка — только те, что вернёт `check`.
    pub(crate) fn cookie_reply(
        ip_repr: &IpRepr,
        repr: &TcpRepr,
        (number, tsval): (u32, u32),
        options: SynOptions,
        window_shift: u8,
        mss: u16,
    ) -> (IpRepr, TcpRepr<'static>) {
        let (_, mut reply_repr) = Self::reply(ip_repr, repr);
        reply_repr.control = TcpControl::Syn;
        reply_repr.seq_number = TcpSeqNumber(number as i32);
        reply_repr.ack_number = Some(repr.seq_number + 1);
        reply_repr.window_len = COOKIE_WINDOW;
        reply_repr.max_seg_size = Some(mss);
        reply_repr.window_scale = options.window_scale.map(|_| window_shift);
        reply_repr.sack_permitted = options.sack;
        reply_repr.timestamp = repr
            .timestamp
            .filter(|_| options.timestamps)
            .map(|theirs| TcpTimestampRepr::new(tsval, theirs.tsval));
        // Длина — уже с опциями.
        let ip_reply_repr = IpRepr::new(
            ip_repr.dst_addr(),
            ip_repr.src_addr(),
            IpProtocol::Tcp,
            reply_repr.buffer_len(),
            64,
        );
        (ip_reply_repr, reply_repr)
    }

    /// WSOS: слушающий сокет принимает соединение по ACK на SYN cookie
    /// (`options` — из cookie): переходит в SYN-RECEIVED так, будто SYN-ACK с
    /// номером `ack − 1` отправил он сам; сегмент затем обрабатывается как
    /// обычно (`process`) и переводит его в ESTABLISHED. `false` — сокет не
    /// слушает этот адрес и порт.
    pub(crate) fn adopt_syn_cookie(
        &mut self,
        cx: &mut Context,
        ip_repr: &IpRepr,
        repr: &TcpRepr,
        options: SynOptions,
        cookies: &SynCookies,
    ) -> bool {
        let Some(ack) = repr.ack_number else {
            return false;
        };
        if self.state != State::Listen || repr.control.quash_psh() != TcpControl::None {
            return false;
        }
        if !self.listens_for(ip_repr, repr) {
            return false;
        }
        self.set_peer_mss(options.mss);
        self.tuple = Some(Tuple {
            local: IpEndpoint::new(ip_repr.dst_addr(), repr.dst_port),
            remote: IpEndpoint::new(ip_repr.src_addr(), repr.src_port),
        });
        self.local_seq_no = ack - 1;
        self.remote_seq_no = repr.seq_number;
        self.remote_last_seq = ack;
        // Окно, объявленное в SYN-ACK с cookie: без него данные клиента
        // считались бы вне окна.
        self.remote_last_ack = Some(repr.seq_number);
        // Не больше свободного места в буфере сокета: окно cookie объявлено
        // без сокета. В SYN-ACK оно без масштаба, а край окна считается с ним.
        self.remote_win_shift = options.window_scale.map_or(0, |_| cookies.window_shift);
        self.remote_last_win =
            (usize::from(COOKIE_WINDOW).min(self.rx_buffer.window()) >> self.remote_win_shift) as u16;
        self.remote_has_sack = options.sack;
        self.remote_win_scale = options.window_scale;
        self.tsval_generator = options.timestamps.then_some(cookies.clock);
        self.cookie_timestamps = options.timestamps;
        self.set_state(State::SynReceived);
        self.timer.set_for_idle(cx.now(), self.keep_alive);
        true
    }

    pub(crate) fn rst_reply(ip_repr: &IpRepr, repr: &TcpRepr) -> (IpRepr, TcpRepr<'static>) {
        debug_assert!(repr.control != TcpControl::Rst);

        let (ip_reply_repr, mut reply_repr) = Self::reply(ip_repr, repr);

        // See https://www.snellman.net/blog/archive/2016-02-01-tcp-rst/ for explanation
        // of why we sometimes send an RST and sometimes an RST|ACK
        reply_repr.control = TcpControl::Rst;
        reply_repr.seq_number = repr.ack_number.unwrap_or_default();
        if repr.control == TcpControl::Syn && repr.ack_number.is_none() {
            reply_repr.ack_number = Some(repr.seq_number + repr.segment_len());
        }

        (ip_reply_repr, reply_repr)
    }

    /// WSOS: the sequence number of a segment that occupies no sequence space:
    /// SND.NXT (RFC 9293 3.10.7.4), the highest number ever sent, and not
    /// `remote_last_seq`, which a retransmission timeout rewinds. The peer may
    /// have received everything past the rewound number: it then drops such an
    /// ACK (or RST) as out of its window, with the acknowledgement in it, and
    /// when both sides are resending data at once, neither ever learns that
    /// it arrived (found by the `tcp` fuzzer). Within the peer's window, like
    /// `tcp_acceptable_seq` in Linux.
    fn acceptable_seq(&self) -> TcpSeqNumber {
        let edge = self.local_seq_no + self.remote_win_len;
        match self.rtte.max_seq_sent {
            Some(sent) => sent.min(edge).max(self.remote_last_seq),
            None => self.remote_last_seq,
        }
    }

    /// WSOS: remember the edge of the window just sent. The next ACK rounds its
    /// window down to the scale, so its edge may lie up to 63 bytes earlier.
    /// What the peer sent up to the old edge has to be taken all the same (RFC
    /// 9293, 3.8.6): it saw the cut tail as a loss, and at the start of a
    /// connection that leaves it a tiny congestion window for seconds.
    fn offered(
        before: Option<TcpSeqNumber>,
        ack: Option<TcpSeqNumber>,
        window: usize,
    ) -> Option<TcpSeqNumber> {
        let edge = ack? + window;
        Some(before.map_or(edge, |old| old.max(edge)))
    }

    /// WSOS: up to three blocks. RFC 2883: a duplicate goes first, so that the
    /// peer sees that its resend was needless and does not slow down for it.
    /// RFC 2018: next the block with the segment that caused this ACK, then
    /// those of the ACKs before: a lost ACK must not hide a block. Free places
    /// get the lowest blocks.
    fn sack_blocks(&mut self, ack: TcpSeqNumber) -> [Option<(u32, u32)>; 3] {
        let mut blocks = [None; 3];
        let mut n = 0;
        if let Some((left, right)) = self.rx_duplicate.take() {
            blocks[0] = Some((left.0 as u32, right.0 as u32));
            n = 1;
        }
        if self.assembler.is_empty() {
            return blocks;
        }
        let first = n;
        let mut lefts = [TcpSeqNumber::default(); 3];
        let ranges = || {
            self.assembler
                .iter_data()
                .map(|(left, right)| (ack + left, ack + right))
        };
        let wanted = [self.local_rx_last_seq, self.sack_sent[0], self.sack_sent[1]];
        let recent = wanted
            .iter()
            .flatten()
            .filter_map(|&seq| ranges().find(|&(left, right)| left <= seq && seq < right));
        for (left, right) in recent.chain(ranges().take(3)) {
            if n == blocks.len() {
                break;
            }
            if !lefts[first..n].contains(&left) {
                blocks[n] = Some((left.0 as u32, right.0 as u32));
                lefts[n] = left;
                n += 1;
            }
        }
        self.sack_sent = [
            (n > first).then(|| lefts[first]),
            (n > first + 1).then(|| lefts[first + 1]),
        ];
        blocks
    }

    fn ack_reply(&mut self, ip_repr: &IpRepr, repr: &TcpRepr) -> (IpRepr, TcpRepr<'static>) {
        let (mut ip_reply_repr, mut reply_repr) = Self::reply(ip_repr, repr);
        reply_repr.timestamp = repr
            .timestamp
            .and_then(|tcp_ts| tcp_ts.generate_reply(self.tsval_generator));

        // From RFC 793:
        // [...] an empty acknowledgment segment containing the current send-sequence number
        // and an acknowledgment indicating the next sequence number expected
        // to be received.
        reply_repr.seq_number = self.acceptable_seq();
        reply_repr.ack_number = Some(self.remote_seq_no + self.rx_buffer.len());
        self.remote_last_ack = reply_repr.ack_number;

        // From RFC 1323:
        // The window field [...] of every outgoing segment, with the exception of SYN
        // segments, is right-shifted by [advertised scale value] bits[...]
        reply_repr.window_len = self.scaled_window();
        self.remote_last_win = reply_repr.window_len;
        self.remote_win_edge = Self::offered(
            self.remote_win_edge,
            self.remote_last_ack,
            ((self.remote_last_win as usize) << self.remote_win_shift).min(self.rx_buffer.window()),
        );

        // If the remote supports selective acknowledgement, add the option to the outgoing
        // segment.
        if self.remote_has_sack {
            net_debug!("sending sACK option with current assembler ranges");

            let ack = self.remote_seq_no + self.rx_buffer.len();
            reply_repr.sack_ranges = self.sack_blocks(ack);
        }

        // Since the sACK option may have changed the length of the payload, update that.
        ip_reply_repr.set_payload_len(reply_repr.buffer_len());
        (ip_reply_repr, reply_repr)
    }

    fn challenge_ack_reply(
        &mut self,
        cx: &mut Context,
        ip_repr: &IpRepr,
        repr: &TcpRepr,
    ) -> Option<(IpRepr, TcpRepr<'static>)> {
        if cx.now() < self.challenge_ack_timer {
            return None;
        }

        // Rate-limit to 1 per second max.
        self.challenge_ack_timer = cx.now() + Duration::from_secs(1);

        Some(self.ack_reply(ip_repr, repr))
    }

    pub(crate) fn accepts(&self, _cx: &mut Context, ip_repr: &IpRepr, repr: &TcpRepr) -> bool {
        if self.state == State::Closed {
            return false;
        }

        // If we're still listening for SYNs and the packet has an ACK or a RST,
        // it cannot be destined to this socket, but another one may well listen
        // on the same local endpoint.
        if self.state == State::Listen
            && (repr.ack_number.is_some() || repr.control == TcpControl::Rst)
        {
            return false;
        }

        if let Some(tuple) = &self.tuple {
            // Reject packets not matching the 4-tuple
            ip_repr.dst_addr() == tuple.local.addr
                && repr.dst_port == tuple.local.port
                && ip_repr.src_addr() == tuple.remote.addr
                && repr.src_port == tuple.remote.port
        } else {
            // We're listening, reject packets not matching the listen endpoint.
            self.listens_for(ip_repr, repr)
        }
    }

    /// WSOS: the listening socket takes this client on this address and port,
    /// whether it comes with a SYN or returns a cookie
    /// ([`Socket::set_listen_filter`], [`Socket::set_listen_gate`]).
    fn listens_for(&self, ip_repr: &IpRepr, repr: &TcpRepr) -> bool {
        let port = repr.dst_port;
        let addr_ok = match self.listen_endpoint.addr {
            Some(addr) => ip_repr.dst_addr() == addr,
            None => self.listen_filter.is_none_or(|f| f(ip_repr.src_addr(), ip_repr.dst_addr())),
        };
        addr_ok
            && port != 0
            && port == self.listen_endpoint.port
            && self.listen_gate.is_none_or(|f| f(port, IpEndpoint::new(ip_repr.src_addr(), repr.src_port)))
    }

    /// WSOS: the end of the receive window that begins at `window_start`.
    fn window_end(&self, window_start: TcpSeqNumber) -> TcpSeqNumber {
        let Some(last_ack) = self.remote_last_ack else {
            return window_start;
        };
        // WSOS: объявленное окно не может быть шире свободного места в
        // буфере: всё принятое в окне ставится в очередь буфера
        // (`enqueue_unallocated` с `assert!`), лишнее уронило бы ядро.
        let edge = last_ack + ((self.remote_last_win as usize) << self.remote_win_shift);
        self.remote_win_edge
            .map_or(edge, |offered| offered.max(edge))
            .min(window_start + self.rx_buffer.window())
            // WSOS: a FIN takes a number of its own past the edge it was
            // offered: with the data before it at the edge, the edge is
            // one less than the next number. That is an empty window, not
            // a negative one: the slices in `process` would panic.
            .max(window_start)
    }

    /// WSOS: for the fuzzer, which aims at the edges: the first number not
    /// acknowledged by the peer, the highest ever sent, the next expected one
    /// and the end of the receive window.
    #[cfg(fuzzing)]
    pub fn edges(&self) -> [TcpSeqNumber; 4] {
        let next = self.remote_seq_no + self.rx_buffer.len();
        let queued = self.local_seq_no + self.tx_buffer.len() + 1;
        let sent = self.rtte.max_seq_sent.unwrap_or(queued);
        [self.local_seq_no, sent, next, self.window_end(next)]
    }

    pub(crate) fn process(
        &mut self,
        cx: &mut Context,
        ip_repr: &IpRepr,
        repr: &TcpRepr,
    ) -> Option<(IpRepr, TcpRepr<'static>)> {
        debug_assert!(self.accepts(cx, ip_repr, repr));

        // Consider how much the sequence number space differs from the transmit buffer space.
        let (sent_syn, sent_fin) = match self.state {
            // In SYN-SENT or SYN-RECEIVED, we've just sent a SYN.
            State::SynSent | State::SynReceived => (true, false),
            // In FIN-WAIT-1, LAST-ACK, or CLOSING, we've just sent a FIN.
            State::FinWait1 | State::LastAck | State::Closing => (false, true),
            // In all other states we've already got acknowledgements for
            // all of the control flags we sent.
            _ => (false, false),
        };
        let control_len = (sent_syn as usize) + (sent_fin as usize);

        // Reject unacceptable acknowledgements.
        match (self.state, repr.control, repr.ack_number) {
            // An RST received in response to initial SYN is acceptable if it acknowledges
            // the initial SYN.
            (State::SynSent, TcpControl::Rst, None) => {
                net_debug!("unacceptable RST (expecting RST|ACK) in response to initial SYN");
                return None;
            }
            (State::SynSent, TcpControl::Rst, Some(ack_number)) => {
                if ack_number != self.local_seq_no + 1 {
                    net_debug!("unacceptable RST|ACK in response to initial SYN");
                    return None;
                }
            }
            // Any other RST need only have a valid sequence number.
            (_, TcpControl::Rst, _) => (),
            // The initial SYN cannot contain an acknowledgement.
            (State::Listen, _, None) => (),
            // This case is handled in `accepts()`.
            (State::Listen, _, Some(_)) => unreachable!(),
            // SYN|ACK in the SYN-SENT state must have the exact ACK number.
            (State::SynSent, TcpControl::Syn, Some(ack_number)) => {
                if ack_number != self.local_seq_no + 1 {
                    net_debug!("unacceptable SYN|ACK in response to initial SYN");
                    return Some(Self::rst_reply(ip_repr, repr));
                }
            }
            // TCP simultaneous open.
            // This is required by RFC 9293, which states "A TCP implementation MUST support
            // simultaneous open attempts (MUST-10)."
            (State::SynSent, TcpControl::Syn, None) => (),
            // ACKs in the SYN-SENT state are invalid.
            (State::SynSent, TcpControl::None, Some(ack_number)) => {
                // If the sequence number matches, ignore it instead of RSTing.
                // I'm not sure why, I think it may be a workaround for broken TCP
                // servers, or a defense against reordering. Either way, if Linux
                // does it, we do too.
                if ack_number == self.local_seq_no + 1 {
                    net_debug!(
                        "expecting a SYN|ACK, received an ACK with the right ack_number, ignoring."
                    );
                    return None;
                }

                net_debug!(
                    "expecting a SYN|ACK, received an ACK with the wrong ack_number, sending RST."
                );
                return Some(Self::rst_reply(ip_repr, repr));
            }
            // Anything else in the SYN-SENT state is invalid.
            (State::SynSent, _, _) => {
                net_debug!("expecting a SYN|ACK");
                return None;
            }
            // WSOS: a SYN on a connection we still hold: the peer has forgotten it
            // and took the same port again. RFC 9293 (3.10.7.4) and RFC 5961
            // (4.2): a challenge ACK, which the peer answers with a RST, and its
            // next SYN opens a new connection. Without an answer it would repeat
            // the SYN for as long as our side of the old connection lives.
            //
            // The same SYN again before the handshake is over: the peer waits for
            // our SYN|ACK, so the last one is lost. It goes out now, not when our
            // own timer expires: by then the peer has waited twice.
            (State::SynReceived, TcpControl::Syn, None) if repr.seq_number + 1 == self.remote_seq_no => {
                if self.remote_last_seq != self.local_seq_no && cx.now() >= self.challenge_ack_timer {
                    net_debug!("the SYN again: SYN|ACK again");
                    self.challenge_ack_timer = cx.now() + SYN_ACK_AGAIN;
                    self.remote_last_seq = self.local_seq_no;
                    self.rtte.on_retransmit();
                }
                return None;
            }
            (_, TcpControl::Syn, None) => {
                net_debug!("SYN on a connection in use: challenge ACK");
                return self.challenge_ack_reply(cx, ip_repr, repr);
            }
            // Every packet after the initial SYN must be an acknowledgement.
            (_, _, None) => {
                net_debug!("expecting an ACK");
                return None;
            }
            // ACK in the SYN-RECEIVED state must have the exact ACK number, or we RST it.
            (State::SynReceived, _, Some(ack_number)) => {
                if ack_number != self.local_seq_no + 1 {
                    net_debug!("unacceptable ACK in response to SYN|ACK");
                    return Some(Self::rst_reply(ip_repr, repr));
                }
            }
            // Every acknowledgement must be for transmitted but unacknowledged data.
            (_, _, Some(ack_number)) => {
                let unacknowledged = self.tx_buffer.len() + control_len;

                // Acceptable ACK range (both inclusive)
                let mut ack_min = self.local_seq_no;
                // WSOS: nothing beyond what was ever sent (RFC 9293 section
                // 3.10.7.4): an ACK of data still waiting in the buffer would
                // drop it unsent.
                let queued = self.local_seq_no + unacknowledged;
                let ack_max = self.rtte.max_seq_sent.map_or(queued, |sent| sent.min(queued));

                // If we have sent a SYN, it MUST be acknowledged.
                if sent_syn {
                    ack_min += 1;
                }

                if ack_number < ack_min {
                    net_debug!(
                        "duplicate ACK ({} not in {}...{})",
                        ack_number,
                        ack_min,
                        ack_max
                    );
                    return None;
                }

                if ack_number > ack_max {
                    net_debug!(
                        "unacceptable ACK ({} not in {}...{})",
                        ack_number,
                        ack_min,
                        ack_max
                    );
                    return self.challenge_ack_reply(cx, ip_repr, repr);
                }
            }
        }

        let window_start = self.remote_seq_no + self.rx_buffer.len();
        let window_end = self.window_end(window_start);
        let segment_start = repr.seq_number;
        let segment_end = repr.seq_number + repr.payload.len();

        let (payload, payload_offset) = match self.state {
            // In LISTEN and SYN-SENT states, we have not yet synchronized with the remote end.
            State::Listen | State::SynSent => (&[][..], 0),
            _ => {
                // https://www.rfc-editor.org/rfc/rfc9293.html#name-segment-acceptability-tests
                let segment_in_window = match (
                    segment_start == segment_end,
                    window_start == window_end,
                ) {
                    (true, _) if segment_end == window_start - 1 => {
                        net_debug!(
                            "received a keep-alive or window probe packet, will send an ACK"
                        );
                        false
                    }
                    // WSOS: the data is known, but the FIN after it has a
                    // number of its own, and that one is next: a resend of the
                    // last data with the FIN. Refused, it cost the peer one
                    // more timeout.
                    (false, _) if repr.control == TcpControl::Fin && segment_end == window_start => true,
                    (true, true) => {
                        if window_start == segment_start {
                            true
                        } else {
                            net_debug!(
                                "zero-length segment not inside zero-length window, will send an ACK."
                            );
                            false
                        }
                    }
                    (true, false) => {
                        if window_start <= segment_start && segment_start < window_end {
                            true
                        } else {
                            net_debug!("zero-length segment not inside window, will send an ACK.");
                            false
                        }
                    }
                    (false, true) => {
                        net_debug!(
                            "non-zero-length segment with zero receive window, will only send an ACK"
                        );
                        false
                    }
                    (false, false) => {
                        // WSOS: any overlap, also of a segment that begins
                        // before the window and ends after it.
                        if segment_start < window_end && window_start < segment_end {
                            true
                        } else {
                            net_debug!(
                                "segment not in receive window ({}..{} not intersecting {}..{}), will send challenge ACK",
                                segment_start,
                                segment_end,
                                window_start,
                                window_end
                            );
                            false
                        }
                    }
                };

                // WSOS: RFC 5961 section 3.2: only the exact next number resets.
                // A guess anywhere in the window (16 thousand packets for a
                // window of 256 KiB) would close a connection of others. A peer
                // that did reset, whose data before the RST got lost, answers
                // the ACK with a RST of the number in it.
                if segment_in_window
                    && repr.control == TcpControl::Rst
                    && segment_start != window_start
                {
                    net_debug!("RST in the window, but not the next number: challenge ACK");
                    return self.challenge_ack_reply(cx, ip_repr, repr);
                }

                if segment_in_window {
                    let overlap_start = window_start.max(segment_start);
                    let overlap_end = window_end.min(segment_end);

                    // the checks done above imply this.
                    debug_assert!(overlap_start <= overlap_end);

                    self.local_rx_last_seq = Some(repr.seq_number);

                    (
                        &repr.payload[overlap_start - segment_start..overlap_end - segment_start],
                        overlap_start - window_start,
                    )
                } else {
                    // Out-of-window RSTs are silently dropped, per RFC 9293
                    // (3.10.7.4) and RFC 5961 (3.2): no reply is sent, and the
                    // TIME-WAIT timer below is not refreshed. RST senders don't
                    // need a reply to make progress.
                    if repr.control == TcpControl::Rst {
                        net_debug!("dropping out-of-window RST");
                        return None;
                    }

                    // If we're in the TIME-WAIT state, restart the TIME-WAIT timeout, since
                    // the remote end may not have realized we've closed the connection.
                    if self.state == State::TimeWait {
                        self.timer.set_for_close(cx.now());
                    }

                    // Segments carrying data are exempt from challenge ACK rate
                    // limiting: an out-of-window data segment is a retransmission
                    // whose ACK was lost, or a window probe, and per RFC 9293
                    // (3.10.7.4, 3.8.6.1) it should elicit an ACK so the remote
                    // can make progress. Withholding these ACKs strands the
                    // remote in retransmission backoff or persist state. The
                    // rate limit exists to break ACK loops between desynced
                    // peers, and exempting data segments cannot sustain such a
                    // loop: the remote paces them with its retransmission and
                    // persist timers, and the data it may send in response to a
                    // duplicate ACK of ours (fast recovery) is bounded by its
                    // send window, which never advances during a desync.
                    //
                    // The exemption covers FIN (a retransmitted final segment is
                    // the same lost-ACK situation) but not SYN: a SYN in a
                    // synchronized state is a challenge ACK situation (RFC 5961
                    // 4.2), and challenge ACKs should be throttled (RFC 5961 7).
                    // One per second is ample for a restarted peer to complete
                    // the challenge exchange, since it retransmits its SYN on
                    // its own timer.
                    if !repr.payload.is_empty()
                        && matches!(
                            repr.control,
                            TcpControl::None | TcpControl::Psh | TcpControl::Fin
                        )
                    {
                        if segment_end <= window_start {
                            self.rx_duplicate = Some((segment_start, segment_end));
                        }
                        return Some(self.ack_reply(ip_repr, repr));
                    }

                    return self.challenge_ack_reply(cx, ip_repr, repr);
                }
            }
        };

        // Compute the amount of acknowledged octets, removing the SYN and FIN bits
        // from the sequence space.
        let mut ack_len = 0;
        let mut ack_of_fin = false;
        let mut ack_all = false;
        if repr.control != TcpControl::Rst
            && let Some(ack_number) = repr.ack_number
        {
            // Sequence number corresponding to the first byte in `tx_buffer`.
            // This normally equals `local_seq_no`, but is 1 higher if we have sent a SYN,
            // as the SYN occupies 1 sequence number "before" the data.
            let tx_buffer_start_seq = self.local_seq_no + (sent_syn as usize);

            if ack_number >= tx_buffer_start_seq {
                ack_len = ack_number - tx_buffer_start_seq;

                // We could've sent data before the FIN, so only remove FIN from the sequence
                // space if all of that data is acknowledged.
                if sent_fin && self.tx_buffer.len() + 1 == ack_len {
                    ack_len -= 1;
                    tcp_trace!("received ACK of FIN");
                    ack_of_fin = true;
                }

                ack_all = self.remote_last_seq <= ack_number;
            }
        }

        // Disregard control flags we don't care about or shouldn't act on yet.
        let mut control = repr.control;
        control = control.quash_psh();

        // If a FIN is received at the end of the current segment, but
        // we have a hole in the assembler before the current segment, disregard this FIN.
        // WSOS: nor if the end of the segment did not fit the window: the FIN
        // would be acknowledged over lost data.
        if control == TcpControl::Fin
            && (window_start < segment_start || (segment_end > window_end && !repr.payload.is_empty()))
        {
            tcp_trace!(
                "ignoring FIN because we don't have full data yet. window_start={} segment_start={}",
                window_start,
                segment_start
            );
            control = TcpControl::None;
        }

        // Validate and update the state.
        match (self.state, control) {
            // RSTs are not accepted in the LISTEN state.
            (State::Listen, TcpControl::Rst) => return None,

            // RSTs in SYN-RECEIVED flip the socket back to the LISTEN state.
            // Here we need to additionally check `listen_endpoint`, because we want to make sure
            // that SYN-RECEIVED was actually converted from the LISTEN state (another possible
            // reason is TCP simultaneous open).
            (State::SynReceived, TcpControl::Rst) if self.listen_endpoint.port != 0 => {
                tcp_trace!("received RST");
                // WSOS: nothing of this peer may stay for the next one: its
                // lack of window scaling, its MSS, our highest number sent.
                let listen_endpoint = self.listen_endpoint;
                self.reset();
                self.listen_endpoint = listen_endpoint;
                self.set_state(State::Listen);
                return None;
            }

            // RSTs in any other state close the socket.
            (_, TcpControl::Rst) => {
                tcp_trace!("received RST");
                // WSOS: after a FIN the stream is whole, before the handshake
                // there is none.
                self.was_reset = matches!(
                    self.state,
                    State::Established | State::FinWait1 | State::FinWait2
                );
                self.set_state(State::Closed);
                self.tuple = None;
                return None;
            }

            // SYN packets in the LISTEN state change it to SYN-RECEIVED.
            (State::Listen, TcpControl::Syn) => {
                tcp_trace!("received SYN");
                if let Some(max_seg_size) = repr.max_seg_size {
                    // Treat a zero MSS as if the option were absent, like Linux does.
                    if max_seg_size != 0 {
                        self.set_peer_mss(max_seg_size);
                    }
                }

                self.tuple = Some(Tuple {
                    local: IpEndpoint::new(ip_repr.dst_addr(), repr.dst_port),
                    remote: IpEndpoint::new(ip_repr.src_addr(), repr.src_port),
                });
                self.local_seq_no = self.initial_seq_no(cx);
                self.remote_seq_no = repr.seq_number + 1;
                self.remote_last_seq = self.local_seq_no;
                self.remote_has_sack = repr.sack_permitted;
                self.remote_win_scale = repr.window_scale;
                // Remote doesn't support window scaling, don't do it.
                if self.remote_win_scale.is_none() {
                    self.remote_win_shift = 0;
                }
                // Remote doesn't support timestamping, don't do it.
                if repr.timestamp.is_none() {
                    self.tsval_generator = None;
                }
                self.set_state(State::SynReceived);
                self.timer.set_for_idle(cx.now(), self.keep_alive);
            }

            // ACK packets in the SYN-RECEIVED state change it to ESTABLISHED.
            (State::SynReceived, TcpControl::None) => {
                self.rtte.on_progress();
                self.set_state(State::Established);
            }

            // FIN packets in the SYN-RECEIVED state change it to CLOSE-WAIT.
            // It's not obvious from RFC 793 that this is permitted, but
            // 7th and 8th steps in the "SEGMENT ARRIVES" event describe this behavior.
            (State::SynReceived, TcpControl::Fin) => {
                self.remote_seq_no += 1;
                self.rx_fin_received = true;
                self.set_state(State::CloseWait);
            }

            // SYN|ACK packets in the SYN-SENT state change it to ESTABLISHED.
            // SYN packets in the SYN-SENT state change it to SYN-RECEIVED.
            (State::SynSent, TcpControl::Syn) => {
                if repr.ack_number.is_some() {
                    tcp_trace!("received SYN|ACK");
                } else {
                    tcp_trace!("received SYN");
                }
                if let Some(max_seg_size) = repr.max_seg_size {
                    // Treat a zero MSS as if the option were absent, like Linux does.
                    if max_seg_size != 0 {
                        self.set_peer_mss(max_seg_size);
                    }
                }

                self.remote_seq_no = repr.seq_number + 1;
                self.remote_last_seq = self.local_seq_no + 1;
                self.remote_last_ack = Some(repr.seq_number);
                self.remote_has_sack = repr.sack_permitted;
                self.remote_win_scale = repr.window_scale;
                // Remote doesn't support window scaling, don't do it.
                if self.remote_win_scale.is_none() {
                    self.remote_win_shift = 0;
                }
                // Remote doesn't support timestamping, don't do it.
                if repr.timestamp.is_none() {
                    self.tsval_generator = None;
                }

                if repr.ack_number.is_some() {
                    self.rtte.on_progress();
                    self.set_state(State::Established);
                } else {
                    self.set_state(State::SynReceived);
                }
            }

            (State::Established, TcpControl::None) => {}

            // FIN packets in ESTABLISHED state indicate the remote side has closed.
            (State::Established, TcpControl::Fin) => {
                self.remote_seq_no += 1;
                self.rx_fin_received = true;
                self.set_state(State::CloseWait);
            }

            // ACK packets in FIN-WAIT-1 state change it to FIN-WAIT-2, if we've already
            // sent everything in the transmit buffer. If not, they reset the retransmit timer.
            (State::FinWait1, TcpControl::None) => {
                if ack_of_fin {
                    self.set_state(State::FinWait2);
                }
            }

            // FIN packets in FIN-WAIT-1 state change it to CLOSING, or to TIME-WAIT
            // if they also acknowledge our FIN.
            (State::FinWait1, TcpControl::Fin) => {
                self.remote_seq_no += 1;
                self.rx_fin_received = true;
                if ack_of_fin {
                    self.set_state(State::TimeWait);
                    self.timer.set_for_close(cx.now());
                } else {
                    self.set_state(State::Closing);
                }
            }

            (State::FinWait2, TcpControl::None) => {}

            // FIN packets in FIN-WAIT-2 state change it to TIME-WAIT.
            (State::FinWait2, TcpControl::Fin) => {
                self.remote_seq_no += 1;
                self.rx_fin_received = true;
                self.set_state(State::TimeWait);
                self.timer.set_for_close(cx.now());
            }

            // ACK packets in CLOSING state change it to TIME-WAIT.
            (State::Closing, TcpControl::None) => {
                if ack_of_fin {
                    self.set_state(State::TimeWait);
                    self.timer.set_for_close(cx.now());
                }
            }

            (State::CloseWait, TcpControl::None) => {}

            // ACK packets in LAST-ACK state change it to CLOSED.
            (State::LastAck, TcpControl::None) => {
                if ack_of_fin {
                    // Clear the remote endpoint, or we'll send an RST there.
                    self.set_state(State::Closed);
                    self.tuple = None;
                } else if ack_len == 0 {
                    // Duplicate ACK; our FIN has not been acknowledged.
                    // Per RFC 9293 (3.10.7.4), send a challenge ACK.
                    return self.challenge_ack_reply(cx, ip_repr, repr);
                }
                // Partial ACK: fall through to advance SND.UNA normally.
            }

            _ => {
                net_debug!("unexpected packet {}", repr);
                return None;
            }
        }

        // Update remote state.
        self.remote_last_ts = Some(cx.now());

        // RFC 1323: The window field (SEG.WND) in the header of every incoming segment, with the
        // exception of SYN segments, is left-shifted by Snd.Wind.Scale bits before updating SND.WND.
        let scale = match repr.control {
            TcpControl::Syn => 0,
            _ => self.remote_win_scale.unwrap_or(0),
        };
        let new_remote_win_len = (repr.window_len as usize) << (scale as usize);
        let is_window_update = new_remote_win_len != self.remote_win_len;
        self.remote_win_len = new_remote_win_len;
        if ack_len > 0 || new_remote_win_len == 0 {
            self.unacked_since = None;
        }

        self.congestion_controller
            .inner_mut()
            .set_remote_window(new_remote_win_len);

        if ack_len > 0 {
            // Dequeue acknowledged octets.
            debug_assert!(self.tx_buffer.len() >= ack_len);
            tcp_trace!(
                "tx buffer: dequeueing {} octets (now {})",
                ack_len,
                self.tx_buffer.len() - ack_len
            );
            self.tx_buffer.dequeue_allocated(ack_len);
            self.release_tx();

            // There's new room available in tx_buffer, wake the waiting task if any.
            #[cfg(feature = "async")]
            self.wake_writer(cx.now());
        }

        if let Some(ack_number) = repr.ack_number {
            // TODO: When flow control is implemented,
            // refractor the following block within that implementation

            let reported = self.sack.received();

            match self.local_rx_last_ack {
                // Duplicate ACK if payload empty and ACK doesn't move send window ->
                // Increment duplicate ACK count, notify congestion controller and
                // set for retransmit if we just received the third duplicate ACK
                Some(last_rx_ack)
                    if repr.payload.is_empty()
                        && last_rx_ack == ack_number
                        && ack_number < self.remote_last_seq
                        && !is_window_update =>
                {
                    self.take_sack(cx.now(), repr, ack_number);

                    // Increment duplicate ACK count
                    self.local_rx_dup_acks = self.local_rx_dup_acks.saturating_add(1);

                    net_debug!(
                        "received duplicate ACK for seq {} (duplicate nr {}{})",
                        ack_number,
                        self.local_rx_dup_acks,
                        if self.local_rx_dup_acks == u8::MAX {
                            "+"
                        } else {
                            ""
                        }
                    );

                    // WSOS: in NewReno recovery the duplicate ACKs come from
                    // segments sent before the loss; another fast retransmit
                    // of the same hole would only add to the load.
                    // With SACK, what was received above the hole tells of a
                    // loss sooner than the third duplicate.
                    if (self.local_rx_dup_acks == 3 && self.reordering == 2 || self.sack.is_lost(ack_number, self.remote_mss))
                        && self.recover.is_none()
                    {
                        self.timer.set_for_fast_retransmit();
                        self.probe_armed = false;
                        net_debug!("started fast retransmit");
                    }

                    // Notify of duplicate ACK
                    let in_flight = self.flight_size();
                    // WSOS: the window is inflated by the segments that left
                    // the network; with SACK they are counted exactly.
                    if self.sack.is_clear() {
                        self.congestion_controller.inner_mut().on_dup_ack(
                            cx.now(),
                            self.remote_mss,
                            in_flight,
                        );
                    }
                }

                // No duplicate ACK means we reset the duplicate ACK count
                // and notify the congestion controller of the fresh ACK
                _ => {
                    if self.local_rx_dup_acks > 0 {
                        self.local_rx_dup_acks = 0;
                        net_debug!("reset duplicate ACK count");
                    }
                    self.local_rx_last_ack = Some(ack_number);
                    if ack_number >= self.local_seq_no {
                        self.take_sack(cx.now(), repr, ack_number);
                    }

                    // Notify of fresh ACK
                    self.rtte.on_ack(cx.now(), ack_number);
                    // Without SACK nothing would tell of an early timeout.
                    if ack_len > 0 && self.remote_has_sack {
                        self.rtte.on_progress();
                    }
                    let end = ack_number + self.tx_buffer.len();
                    if ack_len > 0 && self.rtte.max_seq_sent.is_some_and(|sent| sent >= end) {
                        self.rtte.on_tail_progress();
                    }
                    let new_flight_size = self.flight_size().saturating_sub(ack_len);
                    self.congestion_controller.inner_mut().on_ack(
                        cx.now(),
                        ack_len,
                        new_flight_size,
                        &self.rtte,
                    );
                }
            };

            self.widen_tx(cx.now(), ack_len);
            if self.rtte.have_measurement && self.rtte.min_rtt >= WIDE_RTT_MS {
                let arrived = (ack_len + self.sack.received()).saturating_sub(reported);
                let window = self.congestion_controller.inner().window();
                let (mss, srtt) = (self.remote_mss, self.rtte.srtt);
                self.rtte.pace.on_ack(cx.now(), arrived, mss, srtt, window);
            }

            // WSOS: NewReno (RFC 6582). A partial ACK in recovery means the
            // next segment was lost too: resend it now. A full ACK ends it.
            if let Some(recover) = self.recover {
                if ack_number >= recover {
                    self.recover = None;
                    self.sack.finish();
                    self.reduction = None;
                } else if ack_len > 0 && !self.remote_has_sack {
                    // With SACK the holes are known and resent on their own
                    // (`lost_to_resend`); what is not reported is on its way.
                    self.pending_fast_retransmit = true;
                    WSOS_PARTIAL_ACK_RETRANSMITS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                }
            }

            // WSOS: the full-sized segment arrived (nothing has resent its
            // bytes since): the path takes it.
            if let Some(probe) = self.raise_probe.filter(|p| ack_number >= p.end) {
                net_debug!("path takes full segments again: MSS {}", probe.mss);
                self.set_mss(probe.mss);
                WSOS_MTU_RAISED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            }

            // We've processed everything in the incoming segment, so advance the local
            // sequence number past it.
            self.local_seq_no = ack_number;

            // During retransmission, if an earlier segment got lost but later was
            // successfully received, self.local_seq_no can move past self.remote_last_seq.
            // Do not attempt to retransmit the latter segments; not only this is pointless
            // in theory but also impossible in practice, since they have been already
            // deallocated from the buffer.
            if self.remote_last_seq < self.local_seq_no {
                self.remote_last_seq = self.local_seq_no
            }
        }

        // update last remote tsval
        if let Some(timestamp) = repr.timestamp {
            self.last_remote_tsval = timestamp.tsval;
        }

        // WSOS: an ACK of new data starts a new loss probe episode.
        if ack_len > 0 {
            self.probe_used = false;
            self.probe_asked = false;
            self.mtu_rtos = 0;
        }

        // update timers.
        match self.timer {
            Timer::Retransmit { .. } | Timer::FastRetransmit => {
                if ack_all {
                    // RFC 6298: (5.2) ACK of all outstanding data turn off the retransmit timer.
                    self.timer.set_for_idle(cx.now(), self.keep_alive);
                    self.probe_armed = false;
                } else if ack_len > 0 {
                    // (5.3) ACK of new data in ESTABLISHED state restart the retransmit timer.
                    self.arm_retransmit(cx.now());
                }
            }
            Timer::Idle { .. } => {
                // any packet on idle refresh the keepalive timer.
                self.timer.set_for_idle(cx.now(), self.keep_alive);
            }
            _ => {}
        }

        if let Some(ack_number) = repr.ack_number {
            self.take_probe_answer(cx.now(), repr, ack_number);
        }

        // WSOS: a loss that an ACK of new data reports, for instance among the
        // data sent during the recovery that just ended: no duplicate ACKs may
        // follow. Nor do ACKs with data or a new window count as duplicates;
        // what they report of the loss is the same.
        if (ack_len > 0 || repr.sack_ranges[0].is_some())
            && self.recover.is_none()
            && self.sack.is_lost(self.local_seq_no, self.remote_mss)
            && matches!(self.timer, Timer::Retransmit { .. })
        {
            self.timer.set_for_fast_retransmit();
            self.probe_armed = false;
        }

        // start/stop the Zero Window Probe timer.
        // WSOS: not over data in flight, sent before the peer took its window
        // back: a probe carries the byte after that data, and there may be
        // none. The retransmit timer goes on; it rewinds, and then the
        // probes begin.
        if self.remote_win_len == 0
            && !self.tx_buffer.is_empty()
            && (self.timer.is_idle() || (ack_len > 0 && self.flight_size() == 0))
        {
            let delay = self.rtte.retransmission_timeout();
            tcp_trace!("starting zero-window-probe timer for t+{}", delay);
            self.timer.set_for_zero_window_probe(cx.now(), delay);
        }
        if self.remote_win_len != 0 && self.timer.is_zero_window_probe() {
            tcp_trace!("stopping zero-window-probe timer");
            self.timer.set_for_idle(cx.now(), self.keep_alive);
            // WSOS: what is still in flight may be lost, and only the timer
            // will tell.
            if self.flight_size() > 0 {
                self.arm_retransmit(cx.now());
            }
        }

        let payload_len = payload.len();
        if payload_len == 0 {
            return None;
        }

        let assembler_was_empty = self.assembler.is_empty();
        if !assembler_was_empty
            && self
                .assembler
                .iter_data()
                .any(|(left, right)| left <= payload_offset && payload_offset + payload_len <= right)
        {
            let start = window_start + payload_offset;
            self.rx_duplicate = Some((start, start + payload_len));
        }

        // Try adding payload octets to the assembler.
        let Ok(contig_len) = self
            .assembler
            .add_then_remove_front(payload_offset, payload_len)
        else {
            net_debug!(
                "assembler: too many holes to add {} octets at offset {}",
                payload_len,
                payload_offset
            );
            // WSOS: the segment is dropped, but the peer has to learn of the
            // holes: RFC 5681 wants an ACK for every segment out of order.
            return Some(self.ack_reply(ip_repr, repr));
        };

        // Place payload octets into the buffer.
        tcp_trace!(
            "rx buffer: receiving {} octets at offset {}",
            payload_len,
            payload_offset
        );
        let len_written = self.rx_buffer.write_unallocated(payload_offset, payload);
        debug_assert!(len_written == payload_len);

        if contig_len != 0 {
            // Enqueue the contiguous data octets in front of the buffer.
            tcp_trace!(
                "rx buffer: enqueueing {} octets (now {})",
                contig_len,
                self.rx_buffer.len() + contig_len
            );
            self.rx_buffer.enqueue_unallocated(contig_len);

            // There's new data in rx_buffer, notify waiting task if any.
            #[cfg(feature = "async")]
            self.rx_waker.wake();
        }
        self.widen_rx(cx.now(), payload_len);

        if !self.assembler.is_empty() {
            // Print the ranges recorded in the assembler.
            tcp_trace!("assembler: {}", self.assembler);
        }

        // Handle delayed acks
        if let Some(ack_delay) = self.ack_delay
            && self.ack_to_transmit()
        {
            self.ack_delay_timer = match self.ack_delay_timer {
                AckDelayTimer::Idle => {
                    tcp_trace!("starting delayed ack timer");
                    AckDelayTimer::Waiting(cx.now() + ack_delay)
                }
                AckDelayTimer::Waiting(_) if self.immediate_ack_to_transmit() => {
                    tcp_trace!("delayed ack timer already started, forcing expiry");
                    AckDelayTimer::Immediate
                }
                timer @ AckDelayTimer::Waiting(_) => {
                    tcp_trace!("waiting until delayed ack timer expires");
                    timer
                }
                AckDelayTimer::Immediate => {
                    tcp_trace!("delayed ack timer already force-expired");
                    AckDelayTimer::Immediate
                }
            };
        }

        // Per RFC 5681, we should send an immediate ACK when either:
        //  1) an out-of-order segment is received, or
        //  2) a segment arrives that fills in all or part of a gap in sequence space.
        if !self.assembler.is_empty() || !assembler_was_empty {
            // Note that we change the transmitter state here.
            // This is fine because smoltcp assumes that it can always transmit zero or one
            // packets for every packet it receives.
            tcp_trace!("ACKing incoming segment");
            Some(self.ack_reply(ip_repr, repr))
        } else {
            None
        }
    }

    fn timed_out(&self, timestamp: Instant) -> bool {
        match (self.remote_last_ts, self.timeout) {
            (Some(remote_last_ts), Some(timeout)) => timestamp >= remote_last_ts + timeout,
            (_, _) => false,
        }
    }

    /// WSOS: [`set_unacked_timeout`](Self::set_unacked_timeout) is over.
    fn unacked_too_long(&mut self, now: Instant) -> bool {
        let waits = match self.state {
            State::Established | State::CloseWait => !self.tx_buffer.is_empty(),
            State::FinWait1 | State::Closing | State::LastAck => true,
            _ => false,
        };
        if !waits {
            self.unacked_since = None;
            return false;
        }
        let since = *self.unacked_since.get_or_insert(now);
        self.unacked_timeout.is_some_and(|t| now >= since + t)
    }

    /// WSOS: after a timeout: resend what the peer has not reported, or, when
    /// it reported nothing, everything from the last ACK.
    fn resend_lost(&mut self) {
        self.pending_fast_retransmit = false;
        self.reduction = None;
        self.probe_due = false;
        self.tail_probe = None;
        self.resent_blindly = true;
        // Only the FIN is left: the reports find lost data, and it is none. The
        // peer may have reported the data right before a FIN it did not get.
        if self.tx_buffer.is_empty() {
            self.sack.clear();
        }
        if self.sack.timeout(self.local_seq_no, self.remote_last_seq) {
            self.recover = Some(self.remote_last_seq);
        } else {
            // Rewind "last sequence number sent", as if we never had sent
            // them. This will cause all data in the queue to be sent again.
            self.remote_last_seq = self.local_seq_no;
            // WSOS: go-back-N resends everything; NewReno recovery is over.
            self.recover = None;
        }
    }

    /// WSOS: data waits for the pace; see `pace.rs`.
    fn paced_until(&self, now: Instant) -> Option<Instant> {
        if self.tx_buffer.is_empty() || self.pending_fast_retransmit || self.probe_due {
            return None;
        }
        self.rtte.pace.wait(now)
    }

    fn seq_to_transmit(&self, cx: &mut Context) -> bool {
        self.paced_until(cx.now()).is_none() && self.has_to_transmit(cx)
    }

    fn has_to_transmit(&self, cx: &mut Context) -> bool {
        // Fast retransmits should always send, even if later congestion checks would disallow
        if (self.pending_fast_retransmit || self.probe_due) && !self.tx_buffer.is_empty() {
            return true;
        }
        if self.lost_to_resend().is_some() {
            return true;
        }

        let ip_header_len = match self.tuple.unwrap().local.addr {
            #[cfg(feature = "proto-ipv4")]
            IpAddress::Ipv4(_) => crate::wire::IPV4_HEADER_LEN,
            #[cfg(feature = "proto-ipv6")]
            IpAddress::Ipv6(_) => crate::wire::IPV6_HEADER_LEN,
        };

        // The effective max segment size, taking into account the options and the local and remote limits.
        let options_len = if self.tsval_generator.is_some() {
            12
        } else {
            0
        };

        let local_mss = cx.ip_mtu() - ip_header_len - TCP_HEADER_LEN;
        let effective_mss = local_mss.min(self.remote_mss).saturating_sub(options_len);

        // Have we sent data that hasn't been ACKed yet?
        let data_in_flight = self.remote_last_seq != self.local_seq_no;

        // If we want to send a SYN and we haven't done so, do it!
        if matches!(self.state, State::SynSent | State::SynReceived) && !data_in_flight {
            return true;
        }

        // max sequence number we can send.
        let max_send_seq =
            self.local_seq_no + core::cmp::min(self.remote_win_len, self.tx_buffer.len());

        // Max amount of octets we can send.
        let capped_send_seq = if max_send_seq >= self.remote_last_seq {
            max_send_seq - self.remote_last_seq
        } else {
            0
        };

        // compare max bytes allowed by cwnd with max bytes allowed by remote
        let max_send = capped_send_seq.min(self.cwnd_room(capped_send_seq));
        let max_send = if self.waits_for_frame(cx, max_send, capped_send_seq, effective_mss) {
            0
        } else {
            max_send
        };

        // Can we send at least 1 octet?
        let mut can_send = max_send != 0;
        // Can we send at least 1 full segment?
        let can_send_full = max_send >= effective_mss;

        // Do we have to send a FIN?
        let want_fin = match self.state {
            State::FinWait1 => true,
            State::Closing => true,
            State::LastAck => true,
            _ => false,
        };

        // If we're applying the Nagle algorithm we don't want to send more
        // until one of:
        // * There's no data in flight
        // * We can send a full packet
        // * We have all the data we'll ever send (we're closing send)
        if self.nagle && data_in_flight && !can_send_full && !want_fin {
            can_send = false;
        }

        // Can we actually send the FIN? We can send it if:
        // 1. We have unsent data that fits in the remote window.
        // 2. We have no unsent data.
        // This condition matches only if #2, because #1 is already covered by can_data and we're ORing them.
        let can_fin = want_fin && self.remote_last_seq == self.local_seq_no + self.tx_buffer.len();

        can_send || can_fin
    }

    fn delayed_ack_expired(&self, timestamp: Instant) -> bool {
        match self.ack_delay_timer {
            AckDelayTimer::Idle => true,
            AckDelayTimer::Waiting(t) => t <= timestamp,
            AckDelayTimer::Immediate => true,
        }
    }

    fn ack_to_transmit(&self) -> bool {
        if let Some(remote_last_ack) = self.remote_last_ack {
            remote_last_ack < self.remote_seq_no + self.rx_buffer.len()
        } else {
            false
        }
    }

    /// Return whether to send ACK immediately due to the amount of unacknowledged data.
    ///
    /// RFC 9293 states "An ACK SHOULD be generated for at least every second full-sized segment or
    /// 2*RMSS bytes of new data (where RMSS is the MSS specified by the TCP endpoint receiving the
    /// segments to be acknowledged, or the default value if not specified) (SHLD-19)."
    ///
    /// Note that the RFC above only says "at least 2*RMSS bytes", which is not a hard requirement.
    /// In practice, we follow the Linux kernel's empirical value of sending an ACK for every RMSS
    /// byte of new data. For details, see
    /// <https://elixir.bootlin.com/linux/v6.11.4/source/net/ipv4/tcp_input.c#L5747>.
    fn immediate_ack_to_transmit(&self) -> bool {
        if let Some(remote_last_ack) = self.remote_last_ack {
            // WSOS: what the path to the remote takes does not change how
            // often its own segments are acknowledged.
            let mss = self.remote_mss.max(self.peer_mss);
            remote_last_ack + mss < self.remote_seq_no + self.rx_buffer.len()
        } else {
            false
        }
    }

    /// Return whether we should send ACK immediately due to significant window updates.
    ///
    /// ACKs with significant window updates should be sent immediately to let the sender know that
    /// more data can be sent. According to the Linux kernel implementation, "significant" means
    /// doubling the receive window. The Linux kernel implementation can be found at
    /// <https://elixir.bootlin.com/linux/v6.9.9/source/net/ipv4/tcp.c#L1472>.
    fn window_to_update(&self) -> bool {
        match self.state {
            State::SynSent
            | State::SynReceived
            | State::Established
            | State::FinWait1
            | State::FinWait2 => {
                let new_win = self.scaled_window();
                if let Some(last_win) = self.last_scaled_window() {
                    // WSOS: the peer of a grown buffer is limited by the window
                    // alone; waiting for it to double would halve the rate.
                    let step = if self.rx_base.is_some() {
                        (self.rx_buffer.capacity() / 8) >> self.remote_win_shift
                    } else {
                        usize::MAX
                    };
                    new_win > 0
                        && (new_win / 2 >= last_win
                            || usize::from(new_win.saturating_sub(last_win)) >= step)
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    /// WSOS: how much goes to the device in one frame: what the connection
    /// sends in a millisecond, at least two segments, as `tcp_tso_autosize`
    /// of Linux does. A peer judges by the first large frame how much memory
    /// the data takes and keeps the window it offers by that: after a burst of
    /// ten segments Linux offered half the window it offers another Linux.
    /// Next door there is no limit: a frame costs the same whatever its size.
    #[cfg(feature = "segmentation-offload")]
    fn frame_for_rate(&self, mss: usize) -> usize {
        let rtt = self.rtte.smoothed_rtt() as usize;
        // By the shortest round trip: the queue of a hundred connections
        // makes the smoothed one long, and small frames only add to it.
        if rtt < 2 || self.rtte.min_rtt < 2 || mss == 0 {
            return usize::MAX;
        }
        let rate = self.congestion_controller.inner().window().saturating_mul(2) / rtt;
        let near = 65536 >> (2 * rtt).min(31);
        let bytes = rate.saturating_add(near).max(2 * mss);
        bytes - bytes % mss
    }

    pub(crate) fn dispatch<F, E>(&mut self, cx: &mut Context, emit: F) -> Result<(), E>
    where
        F: FnOnce(&mut Context, PacketMeta, (IpRepr, TcpRepr)) -> Result<(), E>,
    {
        if core::mem::take(&mut self.keep_alive_set) {
            self.timer.rewind_keep_alive(cx.now(), self.keep_alive);
        }
        if self.tuple.is_none() {
            return Ok(());
        }

        // NOTE(unwrap): we check tuple is not None above.
        let tuple = self.tuple.unwrap();

        // Check if the interface still has our source IP address.
        // If not (e.g. the interface's IP changed), reset the socket.
        // We use reset() instead of set_state(Closed) to avoid sending
        // an RST packet with the now-invalid source IP.
        if !cx.has_ip_addr(tuple.local.addr) {
            net_debug!("source IP address no longer available, closing socket");
            self.reset();
            return Ok(());
        }

        if self.remote_last_ts.is_none() {
            // We get here in exactly two cases:
            //  1) This socket just transitioned into SYN-SENT.
            //  2) This socket had an empty transmit buffer and some data was added there.
            // Both are similar in that the socket has been quiet for an indefinite
            // period of time, it isn't anymore, and the local endpoint is talking.
            // So, we start counting the timeout not from the last received packet
            // but from the first transmitted one.
            self.remote_last_ts = Some(cx.now());
        }

        self.congestion_controller
            .inner_mut()
            .pre_transmit(cx.now());

        // Check if any state needs to be changed because of a timer.
        let unacked = self.unacked_too_long(cx.now());
        if unacked || self.timed_out(cx.now()) {
            // If a timeout expires, we should abort the connection.
            net_debug!("timeout exceeded");
            self.expired = true;
            self.give_up();
        } else if self.timer.should_retransmit(cx.now()) {
            if let (Timer::Retransmit { .. }, true) = (self.timer, self.probe_armed) {
                // WSOS: loss probe. Nothing was ACKed for 2·SRTT with
                // several segments in flight: the tail of the window is lost,
                // or the answer is late. One segment asks which; the SACK of
                // it shows every hole below, and only then the window goes
                // down. Resending everything at once sent thousands of
                // segments twice when a queue made the answers late.
                // No answer to that either, or no such reports: resend from
                // the last ACK like the RTO, but halve the window as for a
                // loss instead of collapsing it to one segment, and with no
                // RTO backoff. On a path that loses every fifth packet the
                // probe is lost as often. Next time the full RTO.
                net_debug!("loss probe");
                let alone = self.flight_size() <= self.remote_mss;
                WSOS_LOSS_PROBES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                if self.remote_has_sack
                    && !self.probe_asked
                    && self.sack.is_clear()
                    && self.recover.is_none()
                    && self.remote_win_len > 0
                    && !self.tx_buffer.is_empty()
                {
                    self.probe_due = true;
                    self.probe_asked = true;
                } else {
                    let in_flight = self.flight_size();
                    self.congestion_controller
                        .inner_mut()
                        .on_loss(cx.now(), in_flight);
                    self.resend_lost();
                    // The answer will tell how much the path takes.
                    if self.recover.is_some() {
                        self.reduction = Some(sack::Reduction::new(in_flight, 2 * self.remote_mss));
                    }
                }
                self.probe_armed = false;
                // A lone segment is asked about once.
                self.probe_used = alone || !self.probe_due;
                self.raise_probe = None;
                self.raise_at = None;
            } else if let Timer::Retransmit { .. } = self.timer {
                // If a retransmit timer expired, we should resend data starting at the last ACK.
                net_debug!("retransmitting after rto");
                WSOS_RTO_RETRANSMITS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                if self.recover.is_some() {
                    WSOS_RTO_IN_RECOVERY.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                } else if self.local_rx_dup_acks < 3 {
                    WSOS_RTO_FEW_DUP_ACKS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                }

                // WSOS: before the window collapses to one segment — of the
                // new size. The probe of the full size, if any, is resent too.
                self.raise_probe = None;
                self.raise_at = None;
                let ip_header_len = match tuple.local.addr {
                    #[cfg(feature = "proto-ipv4")]
                    IpAddress::Ipv4(_) => crate::wire::IPV4_HEADER_LEN,
                    #[cfg(feature = "proto-ipv6")]
                    IpAddress::Ipv6(_) => crate::wire::IPV6_HEADER_LEN,
                };
                let options_len = if self.tsval_generator.is_some() { 12 } else { 0 };
                self.lower_mss(cx.ip_mtu() - ip_header_len - TCP_HEADER_LEN, options_len);

                // Inform the congestion controller that we're retransmitting and should enter the slow start state
                // WSOS: not after a quick SYN retry: the peer had no room for
                // the connection, which says nothing about the path.
                let in_flight = self.flight_size();
                let quick = self.syn_retry.as_mut().filter(|_| self.state == State::SynSent);
                if let Some(delay) = quick {
                    *delay = (*delay * 2).min(SYN_RETRY_MAX);
                    self.resend_lost();
                } else {
                    // WSOS: one lost SYN or SYN|ACK keeps the initial window
                    // (RFC 6928 section 2). With one segment in flight nothing
                    // tells of its loss but the timer.
                    let handshake = matches!(self.state, State::SynSent | State::SynReceived);
                    if !handshake || self.rtte.rto_count > 0 {
                        self.congestion_controller
                            .inner_mut()
                            .on_rto(cx.now(), in_flight);
                    }

                    self.resend_lost();

                    // Inform RTTE, so that it can can handle RTO backoff
                    self.rtte.on_rto();
                }
            } else {
                // If a fast rentrasmit timer expired, we should resend only the earliest unAcked segment
                net_debug!("retransmitting for fast-retransmit");
                WSOS_FAST_RETRANSMITS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);

                // Inform the congestion controller that we're doing a fast retransmit and should enter the fast recovery state
                // WSOS: unless it is the full-sized probe that was lost: that
                // is the path MTU, not congestion (RFC 4821 section 7.5).
                let in_flight = self.flight_size();
                if self.raise_probe.is_none_or(|p| p.start != self.local_seq_no) {
                    self.congestion_controller
                        .inner_mut()
                        .on_loss(cx.now(), in_flight);
                }

                self.pending_fast_retransmit = true;
                self.resent_blindly = false;
                self.recover = Some(self.remote_last_seq);
                self.sack.start(self.local_seq_no);
                if self.remote_has_sack {
                    // What arrived above the loss has left the network: as
                    // much goes out at once, if the smaller window has room.
                    // One segment alone started the window anew, a round
                    // trip for each doubling.
                    let target = self.congestion_controller.inner().window();
                    let room = target.saturating_sub(self.in_network());
                    let budget = room.min(self.sack.received());
                    self.reduction = Some(sack::Reduction::new(in_flight, budget));
                }
                // WSOS: only the FIN is left, and the fast retransmit sends
                // data. The timer is idle below: the FIN goes out again now,
                // or it never would.
                if self.tx_buffer.is_empty() {
                    self.resend_lost();
                }
            }

            // Clear the `should_retransmit` state. If we can't retransmit right
            // now for whatever reason (like zero window), this avoids an
            // infinite polling loop where `poll_at` returns `Now` but `dispatch`
            // can't actually do anything.
            self.timer.set_for_idle(cx.now(), self.keep_alive);
            self.probe_armed = false;
            // WSOS: the peer closed its window over data in flight. Nothing can
            // be resent, and the update that opens the window may get lost:
            // without probes the connection would wait for it forever.
            if self.remote_win_len == 0 && !self.tx_buffer.is_empty() && self.state != State::Closed {
                let delay = self.rtte.retransmission_timeout();
                self.timer.set_for_zero_window_probe(cx.now(), delay);
            }

            // Inform RTTE, so that it can avoid bogus measurements.
            self.rtte.on_retransmit();
        }

        #[cfg(feature = "socket-tcp-pause-synack")]
        if matches!(self.state, State::SynReceived) && self.synack_paused {
            return Ok(());
        }

        // Decide whether we're sending a packet.
        if self.seq_to_transmit(cx) {
            // If we have data to transmit and it fits into partner's window, do it.
            tcp_trace!("outgoing segment will send data or flags");
        } else if self.ack_to_transmit() && self.delayed_ack_expired(cx.now()) {
            // If we have data to acknowledge, do it.
            tcp_trace!("outgoing segment will acknowledge");
        } else if self.window_to_update() {
            // If we have window length increase to advertise, do it.
            tcp_trace!("outgoing segment will update window");
        } else if self.state == State::Closed {
            // If we need to abort the connection, do it.
            tcp_trace!("outgoing segment will abort connection");
        } else if self.timer.should_keep_alive(cx.now()) {
            // If we need to transmit a keep-alive packet, do it.
            tcp_trace!("keep-alive timer expired");
        } else if self.timer.should_zero_window_probe(cx.now()) {
            tcp_trace!("sending zero-window probe");
        } else if self.timer.should_close(cx.now()) {
            // If we have spent enough time in the TIME-WAIT state, close the socket.
            tcp_trace!("TIME-WAIT timer expired");
            self.reset();
            return Ok(());
        } else {
            return Ok(());
        }

        // Construct the lowered IP representation.
        // We might need this to calculate the MSS, so do it early.
        let mut ip_repr = IpRepr::new(
            tuple.local.addr,
            tuple.remote.addr,
            IpProtocol::Tcp,
            0,
            self.hop_limit.unwrap_or(64),
        );

        // Construct the basic TCP representation, an empty ACK packet.
        // We'll adjust this to be more specific as needed.
        let mut repr = TcpRepr {
            src_port: tuple.local.port,
            dst_port: tuple.remote.port,
            control: TcpControl::None,
            seq_number: self.remote_last_seq,
            ack_number: Some(self.remote_seq_no + self.rx_buffer.len()),
            window_len: self.scaled_window(),
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: TcpTimestampRepr::generate_reply_with_tsval(
                self.tsval_generator,
                self.last_remote_tsval,
            ),
            payload: &[],
        };

        let mut is_zero_window_probe = false;
        let mut fast_retransmit = false;
        let mut probes = None;
        let mut resends_lost = false;
        // WSOS: the MSS to take if this segment, of the full size, is ACKed.
        let mut raising = None;

        #[cfg_attr(
            not(feature = "segmentation-offload"),
            expect(
                unused_mut,
                reason = "The default is not mutated if the segmentation offload feature is not enabled."
            )
        )]
        let mut packet_meta = PacketMeta::default();

        match self.state {
            // We transmit an RST in the CLOSED state. If we ended up in the CLOSED state
            // with a specified endpoint, it means that the socket was aborted.
            State::Closed if self.knocking => {
                // The same probe as the keep-alive below.
                repr.seq_number = self.local_seq_no - 1;
                repr.payload = b"\x00";
            }
            State::Closed => {
                repr.control = TcpControl::Rst;
            }

            // We never transmit anything in the LISTEN state.
            State::Listen => return Ok(()),

            // We transmit a SYN in the SYN-SENT state.
            // We transmit a SYN|ACK in the SYN-RECEIVED state.
            State::SynSent | State::SynReceived => {
                repr.control = TcpControl::Syn;
                repr.seq_number = self.local_seq_no;
                // window len must NOT be scaled in SYNs.
                repr.window_len = u16::try_from(self.rx_buffer.window()).unwrap_or(u16::MAX);
                if self.state == State::SynSent {
                    repr.ack_number = None;
                    repr.window_scale = Some(self.remote_win_shift);
                    repr.sack_permitted = true;
                } else {
                    repr.sack_permitted = self.remote_has_sack;
                    repr.window_scale = self.remote_win_scale.map(|_| self.remote_win_shift);
                }
            }

            // We transmit data in all states where we may have data in the buffer,
            // or the transmit half of the connection is still open.
            State::Established
            | State::FinWait1
            | State::Closing
            | State::CloseWait
            | State::LastAck => {
                // Extract as much data as the remote side can receive in this packet
                // from the transmit buffer.

                // Maximum size we're allowed to send. This can be limited by 4 factors:
                // 1. remote window
                // 2. MSS the remote is willing to accept, probably determined by their MTU
                // 3. MSS we can send, determined by our MTU.
                // 4. Our congestion window
                let options_len = repr.header_len() - TCP_HEADER_LEN;
                let local_mss = cx.ip_mtu() - ip_repr.header_len() - TCP_HEADER_LEN;
                let effective_mss = local_mss.min(self.remote_mss).saturating_sub(options_len);
                // WSOS: the MSS without what the path MTU took off.
                let full_mss = local_mss.min(self.peer_mss);
                if self.remote_mss < full_mss && self.raise_at.is_none() && self.raise_probe.is_none() {
                    self.raise_at = Some(cx.now() + self.raise_wait);
                }

                #[cfg(not(feature = "segmentation-offload"))]
                let device_limit = effective_mss;

                #[cfg(feature = "segmentation-offload")]
                let device_limit = {
                    let segmentation_caps = cx.segmentation_caps();
                    match ip_repr.version() {
                        #[cfg(feature = "proto-ipv4")]
                        crate::wire::IpVersion::Ipv4 => segmentation_caps.tcpv4,
                        #[cfg(feature = "proto-ipv6")]
                        crate::wire::IpVersion::Ipv6 => segmentation_caps.tcpv6,
                    }
                    .map(|buf_size| {
                        let pre_ip_header_len = cx.max_transmission_unit() - cx.ip_mtu();
                        let room = buf_size.get()
                            - pre_ip_header_len
                            - ip_repr.header_len()
                            - TCP_HEADER_LEN
                            - options_len;
                        // WSOS: whole segments only, or every frame of a
                        // long response ends in a short one.
                        if room > effective_mss && effective_mss > 0 {
                            room - room % effective_mss
                        } else {
                            room
                        }
                    })
                    .map(|limit| limit.min(self.frame_for_rate(effective_mss)))
                    .unwrap_or(effective_mss)
                };

                let offset = if self.pending_fast_retransmit {
                    let size = effective_mss.min(self.tx_buffer.len());
                    repr.seq_number = self.local_seq_no;
                    repr.payload = self.tx_buffer.get_allocated(0, size);

                    // WSOS: the flag is cleared only once the segment is in
                    // the device (after `emit` below). Cleared here, a full
                    // device queue lost the retransmit: the fast-retransmit
                    // expiry had already idled the timer, so the connection
                    // stalled with no RTO (EC2, 10 s until the server gave up).
                    fast_retransmit = true;

                    0
                } else if self.probe_due {
                    // WSOS: new data if there is any: it cannot be a waste.
                    // Otherwise the last segment, for a report of all holes.
                    let sent = self.flight_size().min(self.tx_buffer.len());
                    let new = (self.tx_buffer.len() - sent)
                        .min(self.remote_win_len.saturating_sub(sent))
                        .min(effective_mss);
                    let (offset, size) = if new > 0 && (new == effective_mss || sent + new == self.tx_buffer.len()) {
                        (sent, new)
                    } else {
                        let size = sent.min(effective_mss);
                        (sent - size, size)
                    };
                    repr.seq_number = self.local_seq_no + offset;
                    repr.payload = self.tx_buffer.get_allocated(offset, size);
                    probes = Some(TailProbe {
                        end: repr.seq_number + repr.payload.len(),
                        again: offset < sent,
                        alone: self.flight_size() <= self.remote_mss,
                    });
                    offset
                } else if let Some((offset, len)) = self.lost_to_resend() {
                    // WSOS: the next hole the peer reported, or what is left
                    // of it.
                    repr.seq_number = self.local_seq_no + offset;
                    repr.payload = self.tx_buffer.get_allocated(offset, len.min(device_limit));
                    resends_lost = true;
                    offset
                } else {
                    // Right edge of window, ie the max sequence number we're allowed to send.
                    let win_right_edge = self.local_seq_no + self.remote_win_len;

                    // Max amount of octets we're allowed to send according to the remote window.
                    let mut win_limit = if win_right_edge >= self.remote_last_seq {
                        win_right_edge - self.remote_last_seq
                    } else {
                        // This can happen if we've sent some data and later the remote side
                        // has shrunk its window so that data is no longer inside the window.
                        // This should be very rare and is strongly discouraged by the RFCs,
                        // but it does happen in practice.
                        // http://www.tcpipguide.com/free/t_TCPWindowManagementIssues.htm
                        0
                    };

                    // To send a zero-window-probe, force the window limit to at least 1 byte.
                    if win_limit == 0 && self.timer.should_zero_window_probe(cx.now()) {
                        win_limit = 1;
                        is_zero_window_probe = true;
                    }

                    // Maximum size we're allowed to send. This can be limited by 4 factors:
                    // 1. remote window
                    // 2. congestion window
                    // 3. MSS the remote is willing to accept, probably determined by their MTU
                    // 4. MSS we can send, determined by our MTU.
                    //
                    // If the device supports its offload, segmentation that is needed
                    // to comply with the latter two will be handled by the device based on the
                    // metadata we provide.

                    let size = if is_zero_window_probe {
                        // Zero-window probes are exempt from the congestion window: they
                        // are sent precisely when normal transmission is impossible, and
                        // an empty segment elicits no reply, so capping the probe to a
                        // zero length would stall the connection if a window update from
                        // the remote got lost.
                        win_limit.min(device_limit)
                    } else {
                        let want = win_limit.min(self.tx_buffer.len().saturating_sub(self.flight_size()));
                        win_limit.min(device_limit).min(self.cwnd_room(want))
                    };

                    let offset = self.flight_size();
                    repr.payload = self.tx_buffer.get_allocated(offset, size);

                    if !is_zero_window_probe
                        && size > 0
                        && let Some(full) = self.raise_size(cx.now(), full_mss, options_len, win_limit)
                    {
                        // Shorter at the end of the ring buffer: next time.
                        let payload = self.tx_buffer.get_allocated(offset, full);
                        if payload.len() == full {
                            repr.payload = payload;
                            raising = Some(full_mss);
                        }
                    }

                    offset
                };

                #[cfg(feature = "segmentation-offload")]
                if repr.payload.len() > effective_mss && raising.is_none() {
                    packet_meta.segmentation_offload_size =
                        core::num::NonZeroU16::try_from(u16::try_from(effective_mss).unwrap())
                            .unwrap()
                            .into();
                    // WSOS: the card sets PSH on the last segment only, and the
                    // peer's card then hands the frame over instead of joining
                    // it with the next one. Linux does the same: its window
                    // opens with every frame it takes, and with ours joined it
                    // stayed at half of the buffer.
                    repr.control = TcpControl::Psh;
                }

                // If we've sent everything we had in the buffer, follow it with the PSH or FIN
                // flags, depending on whether the transmit half of the connection is open.
                if offset + repr.payload.len() == self.tx_buffer.len() {
                    match self.state {
                        State::FinWait1 | State::LastAck | State::Closing => {
                            repr.control = TcpControl::Fin
                        }
                        State::Established | State::CloseWait if !repr.payload.is_empty() => {
                            repr.control = TcpControl::Psh
                        }
                        _ => (),
                    }
                }
            }

            // In FIN-WAIT-2 and TIME-WAIT states we may only transmit ACKs for incoming data or FIN
            State::FinWait2 | State::TimeWait => {}
        }

        // There might be more than one reason to send a packet. E.g. the keep-alive timer
        // has expired, and we also have data in transmit buffer. Since any packet that occupies
        // sequence space will elicit an ACK, we only need to send an explicit packet if we
        // couldn't fill the sequence space with anything.
        let is_keep_alive;
        if self.timer.should_keep_alive(cx.now()) && repr.is_empty() {
            // WSOS: before what the peer acknowledged, not before what was
            // sent: a peer without the last of it would take this byte as data.
            repr.seq_number = self.local_seq_no - 1;
            repr.payload = b"\x00"; // RFC 1122 says we should do this
            is_keep_alive = true;
        } else {
            is_keep_alive = false;
            // WSOS: see `acceptable_seq`. A SYN is never empty here.
            if repr.payload.is_empty() && matches!(repr.control, TcpControl::None | TcpControl::Rst) {
                repr.seq_number = self.acceptable_seq();
            }
        }

        // Trace a summary of what will be sent.
        if is_keep_alive {
            tcp_trace!("sending a keep-alive");
        } else if !repr.payload.is_empty() {
            tcp_trace!(
                "tx buffer: sending {} octets at offset {}",
                repr.payload.len(),
                self.flight_size()
            );
        }
        if repr.control != TcpControl::None || repr.payload.is_empty() {
            let flags = match (repr.control, repr.ack_number) {
                (TcpControl::Syn, None) => "SYN",
                (TcpControl::Syn, Some(_)) => "SYN|ACK",
                (TcpControl::Fin, Some(_)) => "FIN|ACK",
                (TcpControl::Rst, Some(_)) => "RST|ACK",
                (TcpControl::Psh, Some(_)) => "PSH|ACK",
                (TcpControl::None, Some(_)) => "ACK",
                _ => "<unreachable>",
            };
            tcp_trace!("sending {}", flags);
        }

        if repr.control == TcpControl::Syn {
            // Fill the MSS option. See RFC 6691 for an explanation of this calculation.
            let max_segment_size = cx.ip_mtu() - ip_repr.header_len() - TCP_HEADER_LEN;
            repr.max_seg_size = Some(max_segment_size as u16);
        }

        // Actually send the packet. If this succeeds, it means the packet is in
        // the device buffer, and its transmission is imminent. If not, we might have
        // a number of problems, e.g. we need neighbor discovery.
        //
        // Bailing out if the packet isn't placed in the device buffer allows us
        // to not waste time waiting for the retransmit timer on packets that we know
        // for sure will not be successfully transmitted.
        ip_repr.set_payload_len(repr.buffer_len());
        emit(cx, packet_meta, (ip_repr, repr))?;
        if fast_retransmit || resends_lost {
            if resends_lost {
                WSOS_SACK_RETRANSMITS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                self.rtte.on_retransmit();
            }
            self.pending_fast_retransmit = false;
            let end = repr.seq_number + repr.payload.len();
            self.sack.resent(repr.seq_number, end, cx.now().total_millis() as u32);
            // WSOS: bytes of the full-sized probe went out again in an
            // ordinary segment: their ACK no longer says that it passed.
            let end = repr.seq_number + repr.segment_len();
            if self.raise_probe.is_some_and(|p| p.start < end) {
                self.raise_probe = None;
                self.raise_at = None;
            }
        }
        if probes.is_some() {
            self.probe_due = false;
            self.tail_probe = probes;
        }
        if let Some(mss) = raising {
            self.raise_probe = Some(MssProbe {
                start: repr.seq_number,
                end: repr.seq_number + repr.payload.len(),
                mss,
            });
            self.raise_wait = (self.raise_wait * 2).min(MTU_RAISE_MAX);
            WSOS_MTU_PROBES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }

        if let Some(r) = self.reduction.as_mut() {
            r.on_send(repr.payload.len());
        }
        self.rtte.pace.on_send(cx.now(), repr.payload.len());

        // We've sent something, whether useful data or a keep-alive packet, so rewind
        // the keep-alive timer.
        self.timer.rewind_keep_alive(cx.now(), self.keep_alive);

        // Reset delayed-ack timer
        match self.ack_delay_timer {
            AckDelayTimer::Idle => {}
            AckDelayTimer::Waiting(_) => {
                tcp_trace!("stop delayed ack timer")
            }
            AckDelayTimer::Immediate => {
                tcp_trace!("stop delayed ack timer (was force-expired)")
            }
        }
        self.ack_delay_timer = AckDelayTimer::Idle;

        // Leave the rest of the state intact if sending a zero-window probe.
        if is_zero_window_probe {
            self.timer.rewind_zero_window_probe(cx.now());
            // WSOS: the peer may take the byte and acknowledge it.
            let end = repr.seq_number + repr.segment_len();
            self.rtte.max_seq_sent = self.rtte.max_seq_sent.map(|sent| sent.max(end));
            return Ok(());
        }

        // Leave the rest of the state intact if sending a keep-alive packet, since those
        // carry a fake segment.
        if is_keep_alive {
            return Ok(());
        }

        // We've sent a packet successfully, so we can update the internal state now.
        // Use max() so a fast-retransmit segment (whose seq_number is local_seq_no, well
        // behind the current frontier) doesn't rewind the tracked "highest sent" sequence.
        // WSOS: a bare ACK in the middle of resending carries the highest number
        // (`acceptable_seq`) and must not cancel the rewind.
        if repr.segment_len() > 0 {
            self.remote_last_seq = self
                .remote_last_seq
                .max(repr.seq_number + repr.segment_len());
        }
        self.remote_last_ack = repr.ack_number;
        self.remote_last_win = repr.window_len;
        self.remote_win_edge = Self::offered(
            self.remote_win_edge,
            self.remote_last_ack,
            ((self.remote_last_win as usize) << self.remote_win_shift).min(self.rx_buffer.window()),
        );

        if repr.segment_len() > 0 {
            let first = repr.segment_len().min(2 * self.remote_mss);
            self.rtte.on_send(
                cx.now(),
                repr.seq_number + repr.segment_len(),
                repr.seq_number + first,
            );
            self.congestion_controller
                .inner_mut()
                .post_transmit(cx.now(), repr.segment_len());
        }

        // WSOS: the first hole goes out again: the timer waits for it anew, as in Linux.
        let first_hole = resends_lost && repr.seq_number == self.local_seq_no;
        if repr.segment_len() > 0 && (first_hole || !self.timer.is_retransmit()) {
            // RFC 6298 (5.1) Every time a packet containing data is sent (including a
            // retransmission), if the timer is not running, start it running
            // so that it will expire after RTO seconds.
            self.arm_retransmit(cx.now());
        } else if repr.segment_len() > 0 && !self.probe_used {
            // WSOS: the timer started with one segment in flight (a burst
            // after idle); with more now, the probe comes first, or sooner.
            if let (Timer::Retransmit { expires_at }, Some(pto)) = (self.timer, self.rtte.probe_timeout()) {
                if self.flight_size() > self.remote_mss && cx.now() + pto < expires_at {
                    self.timer.set_for_retransmit(cx.now(), pto);
                    self.probe_armed = true;
                }
            }
        }

        if self.state == State::Closed {
            // When aborting a connection, forget about it after sending a single RST packet.
            self.tuple = None;
            // WSOS: данные сброшенного соединения не нужны — буфер по
            // требованию возвращается сразу, а не при следующем `listen`.
            if self.tx_lazy > 0 {
                self.tx_buffer.clear();
                self.release_tx();
            }
            #[cfg(feature = "async")]
            {
                // Wake tx now so that async users can wait for the RST to be sent
                self.tx_waker.wake();
            }
        }

        Ok(())
    }

    #[allow(clippy::if_same_then_else)]
    pub(crate) fn poll_at(&self, cx: &mut Context) -> PollAt {
        // The logic here mirrors the beginning of dispatch() closely.
        if self.tuple.is_none() {
            // No one to talk to, nothing to transmit.
            PollAt::Ingress
        } else if self.remote_last_ts.is_none() {
            // Socket stopped being quiet recently, we need to acquire a timestamp.
            PollAt::Now
        } else if self.state == State::Closed {
            // Socket was aborted, we have an RST packet to transmit.
            PollAt::Now
        } else if self.seq_to_transmit(cx) {
            // We have a data or flag packet to transmit.
            PollAt::Now
        } else if self.window_to_update() {
            // The receive window has been raised significantly.
            PollAt::Now
        } else {
            let want_ack = self.ack_to_transmit();

            let delayed_ack_poll_at = match (want_ack, self.ack_delay_timer) {
                (false, _) => PollAt::Ingress,
                (true, AckDelayTimer::Idle) => PollAt::Now,
                (true, AckDelayTimer::Waiting(t)) => PollAt::Time(t),
                (true, AckDelayTimer::Immediate) => PollAt::Now,
            };

            let timeout_poll_at = match (self.remote_last_ts, self.timeout) {
                // If we're transmitting or retransmitting data, we need to poll at the moment
                // when the timeout would expire.
                (Some(remote_last_ts), Some(timeout)) => PollAt::Time(remote_last_ts + timeout),
                // Otherwise we have no timeout.
                (_, _) => PollAt::Ingress,
            };

            let pace_poll_at = match self.paced_until(cx.now()) {
                Some(t) if self.has_to_transmit(cx) => PollAt::Time(t),
                _ => PollAt::Ingress,
            };

            // We wait for the earliest of our timers to fire.
            *[self.timer.poll_at(), timeout_poll_at, delayed_ack_poll_at, pace_poll_at]
                .iter()
                .min()
                .unwrap_or(&PollAt::Ingress)
        }
    }
}

impl<'a> fmt::Write for Socket<'a> {
    fn write_str(&mut self, slice: &str) -> fmt::Result {
        let slice = slice.as_bytes();
        if self.send_slice(slice) == Ok(slice.len()) {
            Ok(())
        } else {
            Err(fmt::Error)
        }
    }
}

// TODO: TCP should work for all features. For now, we only test with the IP feature. We could do
// it for other features as well with rstest, however, this means we have to modify a lot of the
// tests in here, which I didn't had the time for at the moment.
#[cfg(all(test, feature = "medium-ip"))]
mod test {
    use super::*;
    use crate::config::IFACE_MAX_ADDR_COUNT;
    use crate::wire::{IpCidr, IpRepr};
    use std::ops::{Deref, DerefMut};
    use std::vec::Vec;

    // =========================================================================================//
    // Constants
    // =========================================================================================//

    const LOCAL_PORT: u16 = 80;
    const REMOTE_PORT: u16 = 49500;
    const LISTEN_END: IpListenEndpoint = IpListenEndpoint {
        addr: None,
        port: LOCAL_PORT,
    };
    const TUPLE: Tuple = Tuple {
        local: LOCAL_END,
        remote: REMOTE_END,
    };
    const LOCAL_SEQ: TcpSeqNumber = TcpSeqNumber(10000);
    const REMOTE_SEQ: TcpSeqNumber = TcpSeqNumber(-10001);

    cfg_if::cfg_if! {
        if #[cfg(feature = "proto-ipv4")] {
            use crate::wire::Ipv4Address as IpvXAddress;
            use crate::wire::Ipv4Repr as IpvXRepr;
            use IpRepr::Ipv4 as IpReprIpvX;

            const LOCAL_ADDR: IpvXAddress = IpvXAddress::new(192, 168, 1, 1);
            const REMOTE_ADDR: IpvXAddress = IpvXAddress::new(192, 168, 1, 2);
            const OTHER_ADDR: IpvXAddress = IpvXAddress::new(192, 168, 1, 3);

            const BASE_MSS: u16 = 1460;

            const LOCAL_END: IpEndpoint = IpEndpoint {
                addr: IpAddress::Ipv4(LOCAL_ADDR),
                port: LOCAL_PORT,
            };
            const REMOTE_END: IpEndpoint = IpEndpoint {
                addr: IpAddress::Ipv4(REMOTE_ADDR),
                port: REMOTE_PORT,
            };
        } else {
            use crate::wire::Ipv6Address as IpvXAddress;
            use crate::wire::Ipv6Repr as IpvXRepr;
            use IpRepr::Ipv6 as IpReprIpvX;

            const LOCAL_ADDR: IpvXAddress = IpvXAddress::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
            const REMOTE_ADDR: IpvXAddress = IpvXAddress::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
            const OTHER_ADDR: IpvXAddress = IpvXAddress::new(0xfe80, 0, 0, 0, 0, 0, 0, 3);

            const BASE_MSS: u16 = 1440;

            const LOCAL_END: IpEndpoint = IpEndpoint {
                addr: IpAddress::Ipv6(LOCAL_ADDR),
                port: LOCAL_PORT,
            };
            const REMOTE_END: IpEndpoint = IpEndpoint {
                addr: IpAddress::Ipv6(REMOTE_ADDR),
                port: REMOTE_PORT,
            };
        }
    }

    const SEND_IP_TEMPL: IpRepr = IpReprIpvX(IpvXRepr {
        src_addr: LOCAL_ADDR,
        dst_addr: REMOTE_ADDR,
        next_header: IpProtocol::Tcp,
        payload_len: 20,
        hop_limit: 64,
    });
    /// WSOS: cookie клиента без меток времени.
    const COOKIE_OPTIONS: SynOptions = SynOptions {
        mss: 1460,
        window_scale: None,
        sack: false,
        timestamps: false,
    };
    const COOKIES: SynCookies = SynCookies {
        make: |_, _, _, _| None,
        check: |_, _, _, _, _| None,
        clock: || 1000,
        window_shift: 6,
    };
    const SEND_TEMPL: TcpRepr<'static> = TcpRepr {
        src_port: REMOTE_PORT,
        dst_port: LOCAL_PORT,
        control: TcpControl::None,
        seq_number: TcpSeqNumber(0),
        ack_number: Some(TcpSeqNumber(0)),
        window_len: 256,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };
    const _RECV_IP_TEMPL: IpRepr = IpReprIpvX(IpvXRepr {
        src_addr: LOCAL_ADDR,
        dst_addr: REMOTE_ADDR,
        next_header: IpProtocol::Tcp,
        payload_len: 20,
        hop_limit: 64,
    });
    const RECV_TEMPL: TcpRepr<'static> = TcpRepr {
        src_port: LOCAL_PORT,
        dst_port: REMOTE_PORT,
        control: TcpControl::None,
        seq_number: TcpSeqNumber(0),
        ack_number: Some(TcpSeqNumber(0)),
        window_len: 64,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };

    // =========================================================================================//
    // Helper functions
    // =========================================================================================//

    struct TestSocket {
        socket: Socket<'static>,
        cx: Context,
    }

    impl Deref for TestSocket {
        type Target = Socket<'static>;
        fn deref(&self) -> &Self::Target {
            &self.socket
        }
    }

    impl DerefMut for TestSocket {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.socket
        }
    }

    #[track_caller]
    fn send(
        socket: &mut TestSocket,
        timestamp: Instant,
        repr: &TcpRepr,
    ) -> Option<TcpRepr<'static>> {
        socket.cx.set_now(timestamp);

        let ip_repr = IpReprIpvX(IpvXRepr {
            src_addr: REMOTE_ADDR,
            dst_addr: LOCAL_ADDR,
            next_header: IpProtocol::Tcp,
            payload_len: repr.buffer_len(),
            hop_limit: 64,
        });
        net_trace!("send: {}", repr);

        assert!(socket.socket.accepts(&mut socket.cx, &ip_repr, repr));

        match socket.socket.process(&mut socket.cx, &ip_repr, repr) {
            Some((_ip_repr, repr)) => {
                net_trace!("recv: {}", repr);
                Some(repr)
            }
            None => None,
        }
    }

    #[track_caller]
    fn recv<F>(socket: &mut TestSocket, timestamp: Instant, mut f: F)
    where
        F: FnMut(Result<TcpRepr, ()>),
    {
        socket.cx.set_now(timestamp);

        let mut sent = 0;
        let result = socket
            .socket
            .dispatch(&mut socket.cx, |_, _, (ip_repr, tcp_repr)| {
                assert_eq!(ip_repr.next_header(), IpProtocol::Tcp);
                assert_eq!(ip_repr.src_addr(), LOCAL_ADDR.into());
                assert_eq!(ip_repr.dst_addr(), REMOTE_ADDR.into());
                assert_eq!(ip_repr.payload_len(), tcp_repr.buffer_len());

                net_trace!("recv: {}", tcp_repr);
                sent += 1;
                Ok(f(Ok(tcp_repr)))
            });
        match result {
            Ok(()) => assert_eq!(sent, 1, "Exactly one packet should be sent"),
            Err(e) => f(Err(e)),
        }
    }

    #[track_caller]
    fn recv_nothing(socket: &mut TestSocket, timestamp: Instant) {
        socket.cx.set_now(timestamp);

        let mut fail = false;
        let result: Result<(), ()> = socket.socket.dispatch(&mut socket.cx, |_, _, _| {
            fail = true;
            Ok(())
        });
        if fail {
            panic!("Should not send a packet")
        }

        assert_eq!(result, Ok(()))
    }

    #[collapse_debuginfo(yes)]
    macro_rules! send {
        ($socket:ident, $repr:expr) =>
            (send!($socket, time 0, $repr));
        ($socket:ident, $repr:expr, $result:expr) =>
            (send!($socket, time 0, $repr, $result));
        ($socket:ident, time $time:expr, $repr:expr) =>
            (send!($socket, time $time, $repr, None));
        ($socket:ident, time $time:expr, $repr:expr, $result:expr) =>
            (assert_eq!(send(&mut $socket, Instant::from_millis($time), &$repr), $result));
    }

    #[collapse_debuginfo(yes)]
    macro_rules! recv {
        ($socket:ident, [$( $repr:expr ),*]) => ({
            $( recv!($socket, Ok($repr)); )*
            recv_nothing!($socket)
        });
        ($socket:ident, time $time:expr, [$( $repr:expr ),*]) => ({
            $( recv!($socket, time $time, Ok($repr)); )*
            recv_nothing!($socket, time $time)
        });
        ($socket:ident, $result:expr) =>
            (recv!($socket, time 0, $result));
        ($socket:ident, time $time:expr, $result:expr) =>
            (recv(&mut $socket, Instant::from_millis($time), |result| {
                // Most of the time we don't care about the PSH flag.
                let result = result.map(|mut repr| {
                    repr.control = repr.control.quash_psh();
                    repr
                });
                assert_eq!(result, $result)
            }));
        ($socket:ident, time $time:expr, $result:expr, exact) =>
            (recv(&mut $socket, Instant::from_millis($time), |repr| assert_eq!(repr, $result)));
    }

    #[collapse_debuginfo(yes)]
    macro_rules! recv_nothing {
        ($socket:ident) => (recv_nothing!($socket, time 0));
        ($socket:ident, time $time:expr) => (recv_nothing(&mut $socket, Instant::from_millis($time)));
    }

    #[collapse_debuginfo(yes)]
    macro_rules! sanity {
        ($socket1:expr, $socket2:expr) => {{
            let (s1, s2) = ($socket1, $socket2);
            assert_eq!(s1.state, s2.state, "state");
            assert_eq!(s1.tuple, s2.tuple, "tuple");
            assert_eq!(s1.local_seq_no, s2.local_seq_no, "local_seq_no");
            assert_eq!(s1.remote_seq_no, s2.remote_seq_no, "remote_seq_no");
            assert_eq!(s1.remote_last_seq, s2.remote_last_seq, "remote_last_seq");
            assert_eq!(s1.remote_last_ack, s2.remote_last_ack, "remote_last_ack");
            assert_eq!(s1.remote_last_win, s2.remote_last_win, "remote_last_win");
            assert_eq!(s1.remote_win_len, s2.remote_win_len, "remote_win_len");
            assert_eq!(s1.timer, s2.timer, "timer");
        }};
    }

    fn socket() -> TestSocket {
        socket_with_buffer_sizes(64, 64)
    }

    fn socket_with_buffer_sizes(tx_len: usize, rx_len: usize) -> TestSocket {
        let (iface, _, _) = crate::tests::setup(crate::phy::Medium::Ip);

        let rx_buffer = SocketBuffer::new(vec![0; rx_len]);
        let tx_buffer = SocketBuffer::new(vec![0; tx_len]);
        let mut socket = Socket::new(rx_buffer, tx_buffer);
        socket.set_ack_delay(None);
        TestSocket {
            socket,
            cx: iface.inner,
        }
    }

    fn socket_syn_received_with_buffer_sizes(tx_len: usize, rx_len: usize) -> TestSocket {
        let mut s = socket_with_buffer_sizes(tx_len, rx_len);
        s.state = State::SynReceived;
        s.tuple = Some(TUPLE);
        s.local_seq_no = LOCAL_SEQ;
        s.remote_seq_no = REMOTE_SEQ + 1;
        s.remote_last_seq = LOCAL_SEQ;
        s.remote_win_len = 256;
        s
    }

    fn socket_syn_received() -> TestSocket {
        socket_syn_received_with_buffer_sizes(64, 64)
    }

    fn socket_syn_sent_with_buffer_sizes(tx_len: usize, rx_len: usize) -> TestSocket {
        let mut s = socket_with_buffer_sizes(tx_len, rx_len);
        s.state = State::SynSent;
        s.tuple = Some(TUPLE);
        s.local_seq_no = LOCAL_SEQ;
        s.remote_last_seq = LOCAL_SEQ;
        s
    }

    fn socket_syn_sent() -> TestSocket {
        socket_syn_sent_with_buffer_sizes(64, 64)
    }

    fn socket_established_with_buffer_sizes(tx_len: usize, rx_len: usize) -> TestSocket {
        let mut s = socket_syn_received_with_buffer_sizes(tx_len, rx_len);
        s.state = State::Established;
        s.local_seq_no = LOCAL_SEQ + 1;
        s.remote_last_seq = LOCAL_SEQ + 1;
        s.remote_last_ack = Some(REMOTE_SEQ + 1);
        s.remote_last_win = s.scaled_window();
        s
    }

    fn socket_established() -> TestSocket {
        socket_established_with_buffer_sizes(64, 64)
    }

    fn socket_fin_wait_1() -> TestSocket {
        let mut s = socket_established();
        s.state = State::FinWait1;
        s
    }

    fn socket_fin_wait_2() -> TestSocket {
        let mut s = socket_fin_wait_1();
        s.state = State::FinWait2;
        s.local_seq_no = LOCAL_SEQ + 1 + 1;
        s.remote_last_seq = LOCAL_SEQ + 1 + 1;
        s
    }

    fn socket_closing() -> TestSocket {
        let mut s = socket_fin_wait_1();
        s.state = State::Closing;
        s.remote_last_seq = LOCAL_SEQ + 1 + 1;
        s.remote_seq_no = REMOTE_SEQ + 1 + 1;
        s.timer = Timer::Retransmit {
            expires_at: Instant::from_millis_const(1000),
        };
        s
    }

    fn socket_time_wait(from_closing: bool) -> TestSocket {
        let mut s = socket_fin_wait_2();
        s.state = State::TimeWait;
        s.remote_seq_no = REMOTE_SEQ + 1 + 1;
        if from_closing {
            s.remote_last_ack = Some(REMOTE_SEQ + 1 + 1);
        }
        s.timer = Timer::Close {
            expires_at: Instant::from_secs(1) + CLOSE_DELAY,
        };
        s
    }

    fn socket_close_wait() -> TestSocket {
        let mut s = socket_established();
        s.state = State::CloseWait;
        s.remote_seq_no = REMOTE_SEQ + 1 + 1;
        s.remote_last_ack = Some(REMOTE_SEQ + 1 + 1);
        s
    }

    fn socket_last_ack() -> TestSocket {
        let mut s = socket_close_wait();
        s.state = State::LastAck;
        s
    }

    fn socket_recved() -> TestSocket {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 58,
                ..RECV_TEMPL
            }]
        );
        s
    }

    // =========================================================================================//
    // Tests for the CLOSED state.
    // =========================================================================================//
    #[test]
    fn test_closed_reject() {
        let mut s = socket();
        assert_eq!(s.state, State::Closed);

        let tcp_repr = TcpRepr {
            control: TcpControl::Syn,
            ..SEND_TEMPL
        };
        assert!(!s.socket.accepts(&mut s.cx, &SEND_IP_TEMPL, &tcp_repr));
    }

    #[test]
    fn test_closed_reject_after_listen() {
        let mut s = socket();
        s.listen(LOCAL_END).unwrap();
        s.close();

        let tcp_repr = TcpRepr {
            control: TcpControl::Syn,
            ..SEND_TEMPL
        };
        assert!(!s.socket.accepts(&mut s.cx, &SEND_IP_TEMPL, &tcp_repr));
    }

    #[test]
    fn test_closed_close() {
        let mut s = socket();
        s.close();
        assert_eq!(s.state, State::Closed);
    }

    // =========================================================================================//
    // Tests for the LISTEN state.
    // =========================================================================================//
    fn socket_listen() -> TestSocket {
        let mut s = socket();
        s.state = State::Listen;
        s.listen_endpoint = LISTEN_END;
        s
    }

    #[test]
    fn test_listen_sack_option() {
        let mut s = socket_listen();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                sack_permitted: false,
                ..SEND_TEMPL
            }
        );
        assert!(!s.remote_has_sack);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );

        let mut s = socket_listen();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                sack_permitted: true,
                ..SEND_TEMPL
            }
        );
        assert!(s.remote_has_sack);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_listen_syn_win_scale_buffers() {
        for (buffer_size, shift_amt) in &[
            (64, 0),
            (128, 0),
            (1024, 0),
            (65535, 0),
            (65536, 1),
            (65537, 1),
            (131071, 1),
            (131072, 2),
            (524287, 3),
            (524288, 4),
            (655350, 4),
            (1048576, 5),
        ] {
            let mut s = socket_with_buffer_sizes(64, *buffer_size);
            s.state = State::Listen;
            s.listen_endpoint = LISTEN_END;
            assert_eq!(s.remote_win_shift, *shift_amt);
            send!(
                s,
                TcpRepr {
                    control: TcpControl::Syn,
                    seq_number: REMOTE_SEQ,
                    ack_number: None,
                    window_scale: Some(0),
                    ..SEND_TEMPL
                }
            );
            assert_eq!(s.remote_win_shift, *shift_amt);
            recv!(
                s,
                [TcpRepr {
                    control: TcpControl::Syn,
                    seq_number: LOCAL_SEQ,
                    ack_number: Some(REMOTE_SEQ + 1),
                    max_seg_size: Some(BASE_MSS),
                    window_scale: Some(*shift_amt),
                    window_len: u16::try_from(*buffer_size).unwrap_or(u16::MAX),
                    ..RECV_TEMPL
                }]
            );
        }
    }

    #[test]
    fn test_listen_syn_tiny_mss_is_clamped() {
        let mut s = socket_listen();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                max_seg_size: Some(10),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::SynReceived);
        assert_eq!(s.remote_mss, MIN_REMOTE_MSS);
    }

    #[test]
    fn test_listen_syn_zero_mss_is_ignored() {
        let mut s = socket_listen();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                max_seg_size: Some(0),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::SynReceived);
        assert_eq!(s.remote_mss, DEFAULT_MSS);
    }

    #[test]
    fn test_listen_sanity() {
        let mut s = socket();
        s.listen(LOCAL_PORT).unwrap();
        sanity!(s, socket_listen());
    }

    #[test]
    fn test_listen_validation() {
        let mut s = socket();
        assert_eq!(s.listen(0), Err(ListenError::Unaddressable));
    }

    /// WSOS: the filter decides only for sockets without an address, and
    /// outlives an abort.
    #[test]
    fn test_listen_filter() {
        let syn = TcpRepr {
            control: TcpControl::Syn,
            seq_number: REMOTE_SEQ,
            ack_number: None,
            ..SEND_TEMPL
        };
        let mut s = socket();
        s.set_listen_filter(Some(|src, _| src != LOCAL_ADDR.into()));
        s.listen(LOCAL_PORT).unwrap();
        assert!(!s.socket.accepts(&mut s.cx, &SEND_IP_TEMPL, &syn));
        s.abort();
        s.listen(LOCAL_PORT).unwrap();
        assert!(!s.socket.accepts(&mut s.cx, &SEND_IP_TEMPL, &syn));
        s.set_listen_filter(Some(|_, dst| dst == REMOTE_ADDR.into()));
        assert!(s.socket.accepts(&mut s.cx, &SEND_IP_TEMPL, &syn));
        s.set_listen_gate(Some(|to, from| (to, from) != (LOCAL_PORT, IpEndpoint::new(LOCAL_ADDR.into(), REMOTE_PORT))));
        assert!(!s.socket.accepts(&mut s.cx, &SEND_IP_TEMPL, &syn));
        s.set_listen_gate(Some(|to, from| (to, from) == (LOCAL_PORT, IpEndpoint::new(LOCAL_ADDR.into(), REMOTE_PORT))));
        assert!(s.socket.accepts(&mut s.cx, &SEND_IP_TEMPL, &syn));

        // A returned cookie passes the same filter and gate as a SYN.
        let ack = TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        };
        s.set_listen_gate(Some(|_, _| false));
        assert!(!s.socket.adopt_syn_cookie(&mut s.cx, &SEND_IP_TEMPL, &ack, COOKIE_OPTIONS, &COOKIES));
        s.set_listen_gate(None);
        s.set_listen_filter(Some(|_, _| false));
        assert!(!s.socket.adopt_syn_cookie(&mut s.cx, &SEND_IP_TEMPL, &ack, COOKIE_OPTIONS, &COOKIES));
        s.set_listen_filter(None);
        assert!(s.socket.adopt_syn_cookie(&mut s.cx, &SEND_IP_TEMPL, &ack, COOKIE_OPTIONS, &COOKIES));
    }

    /// WSOS: MTU пути из ICMP уменьшает MSS и повторяет неподтверждённое
    /// сегментами нового размера; номер вне окна и рост MSS — без действия.
    #[test]
    fn test_path_mtu() {
        // Все сегменты, что сокет готов отправить сейчас: (номер, длина).
        fn drain(s: &mut TestSocket) -> Vec<(TcpSeqNumber, usize)> {
            let mut out = Vec::new();
            loop {
                let before = out.len();
                let _ = s.socket.dispatch(&mut s.cx, |_, _, (_, tcp_repr)| {
                    out.push((tcp_repr.seq_number, tcp_repr.payload.len()));
                    Ok::<(), ()>(())
                });
                if out.len() == before {
                    return out;
                }
            }
        }
        let mut s = socket_established_with_buffer_sizes(4096, 64);
        // Весь буфер разом: начальное окно перегрузки меньше.
        s.set_congestion_control(CongestionControl::None);
        s.remote_win_len = 65535;
        let mss = BASE_MSS as usize;
        s.remote_mss = mss;
        let v6 = IpAddress::from(LOCAL_ADDR).version() != crate::wire::IpVersion::Ipv4;
        let header = if v6 { 40 } else { 20 };
        s.send_slice(&[7; 3000]).unwrap();
        let sent = drain(&mut s);
        assert!(sent.len() >= 2, "{sent:?}");
        assert_eq!(sent[0], (LOCAL_SEQ + 1, mss));
        // Номер не из окна отправленного — подделка: без действия.
        assert_eq!(s.path_mtu(LOCAL_SEQ + 1 + 5000, 1000), None);
        assert_eq!(s.path_mtu(LOCAL_SEQ, 1000), None);
        // Рост MSS — без действия.
        assert_eq!(s.path_mtu(LOCAL_SEQ + 1, 9000), None);
        let new = 1300 - header - 20;
        assert_eq!(s.path_mtu(LOCAL_SEQ + 1 + mss, 1300), Some(new));
        // Неподтверждённое — заново с первого байта, сегментами нового размера.
        let again = drain(&mut s);
        assert_eq!(again.first(), Some(&(LOCAL_SEQ + 1, new)), "{again:?}");
        assert!(again.iter().all(|&(_, l)| l <= new), "{again:?}");
        // Ниже минимума протокола MTU не опускается.
        let floor = if v6 { 1280 } else { 552 } - header - 20;
        assert_eq!(s.path_mtu(LOCAL_SEQ + 1, 100), Some(floor));
    }

    /// WSOS: all segments the socket is ready to send at `now`.
    fn mtu_drain(s: &mut TestSocket, now: Instant) -> Vec<(TcpSeqNumber, usize)> {
        s.cx.set_now(now);
        let mut out = Vec::new();
        loop {
            let before = out.len();
            let _ = s.socket.dispatch(&mut s.cx, |_, _, (_, tcp_repr)| {
                out.push((tcp_repr.seq_number, tcp_repr.payload.len()));
                Ok::<(), ()>(())
            });
            if out.len() == before {
                return out;
            }
        }
    }

    /// WSOS: a path that drops segments over `pass` bytes without ICMP (and
    /// everything while `pass` is 0). Runs until `until`, refilling the
    /// transmit buffer; returns the sizes sent.
    fn mtu_path(s: &mut TestSocket, now: &mut Instant, until: Instant, pass: usize, got: &mut TcpSeqNumber) -> Vec<usize> {
        let mut sizes = Vec::new();
        while *now < until {
            let room = s.socket.send_capacity() - s.socket.send_queue();
            s.socket.send_slice(&vec![7; room]).unwrap();
            let sent = mtu_drain(s, *now);
            *now += Duration::from_millis(5);
            s.cx.set_now(*now);
            for &(seq, len) in &sent {
                sizes.push(len);
                if pass == 0 || len > pass {
                    continue;
                }
                // A receiver without out-of-order data: duplicate ACKs.
                if seq <= *got && seq + len > *got {
                    *got = seq + len;
                }
                let ack = TcpRepr {
                    seq_number: REMOTE_SEQ + 1,
                    ack_number: Some(*got),
                    window_len: 60000,
                    ..SEND_TEMPL
                };
                send(s, *now, &ack);
            }
        }
        sizes
    }

    fn mtu_socket() -> (TestSocket, usize) {
        let mut s = socket_established_with_buffer_sizes(32768, 64);
        s.remote_win_len = 60000;
        s.set_peer_mss(BASE_MSS);
        s.congestion_controller.inner_mut().set_remote_window(60000);
        let v6 = IpAddress::from(LOCAL_ADDR).version() != crate::wire::IpVersion::Ipv4;
        (s, 1280 - if v6 { 40 } else { 20 } - 20)
    }

    /// WSOS: full segments vanish without ICMP: the MSS goes down, the data
    /// moves on; the full size is tried rarely and comes back once it passes.
    #[test]
    fn test_mtu_black_hole() {
        let (mut s, low) = mtu_socket();
        let full = BASE_MSS as usize;
        assert!(low < full);
        let (mut now, mut got) = (Instant::from_secs(1), LOCAL_SEQ + 1);
        let t = now;
        mtu_path(&mut s, &mut now, t + Duration::from_secs(8), low, &mut got);
        assert_eq!(s.remote_mss, low);
        assert_eq!(s.peer_mss, full);
        assert!(got - (LOCAL_SEQ + 1) > 100_000, "{}", got - (LOCAL_SEQ + 1));
        // 10, 20, 40, 80 s: four tries in 160 s, none of them passes.
        let sizes = mtu_path(&mut s, &mut now, t + Duration::from_secs(160), low, &mut got);
        assert_eq!(s.remote_mss, low);
        let tries = sizes.iter().filter(|&&l| l > low).count();
        assert!((3..=5).contains(&tries), "{tries}");
        // The path takes everything again.
        mtu_path(&mut s, &mut now, t + Duration::from_secs(500), usize::MAX, &mut got);
        assert_eq!(s.remote_mss, full);
        assert!(s.raise_probe.is_none());
    }

    /// WSOS: an outage looks like a black hole, but does not shrink the
    /// segments for good.
    #[test]
    fn test_mtu_outage_recovers() {
        let (mut s, low) = mtu_socket();
        let full = BASE_MSS as usize;
        let (mut now, mut got) = (Instant::from_secs(1), LOCAL_SEQ + 1);
        let t = now;
        mtu_path(&mut s, &mut now, t + Duration::from_secs(1), full, &mut got);
        assert_eq!(s.remote_mss, full);
        mtu_path(&mut s, &mut now, t + Duration::from_secs(5), 0, &mut got);
        assert!(s.remote_mss <= low);
        mtu_path(&mut s, &mut now, t + Duration::from_secs(60), full, &mut got);
        assert_eq!(s.remote_mss, full);
    }

    /// WSOS: timeouts that say nothing about the MTU leave the MSS alone:
    /// short segments, a closed window, two timeouts before an ACK.
    #[test]
    fn test_mtu_unrelated_timeouts() {
        let (mut s, low) = mtu_socket();
        s.send_slice(&vec![7; low]).unwrap();
        for i in 0..60 {
            mtu_drain(&mut s, Instant::from_secs(1 + i));
        }
        assert_eq!((s.remote_mss, s.mtu_rtos), (BASE_MSS as usize, 0));

        let (mut s, _) = mtu_socket();
        s.remote_win_len = 0;
        s.send_slice(&vec![7; 8000]).unwrap();
        for i in 0..60 {
            mtu_drain(&mut s, Instant::from_secs(1 + i));
        }
        assert_eq!((s.remote_mss, s.mtu_rtos), (BASE_MSS as usize, 0));

        let (mut s, _) = mtu_socket();
        s.send_slice(&vec![7; 8000]).unwrap();
        for i in 0..60 {
            mtu_drain(&mut s, Instant::from_millis(1000 + i * 100));
            if s.mtu_rtos == 2 {
                break;
            }
        }
        assert_eq!(s.mtu_rtos, 2);
        let ack = TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 100),
            window_len: 60000,
            ..SEND_TEMPL
        };
        let now = s.cx.now();
        send(&mut s, now, &ack);
        assert_eq!((s.remote_mss, s.mtu_rtos), (BASE_MSS as usize, 0));
    }

    #[test]
    fn test_listen_twice() {
        let mut s = socket();
        assert_eq!(s.listen(80), Ok(()));
        // multiple calls to listen are okay if its the same local endpoint and the state is still in listening
        assert_eq!(s.listen(80), Ok(()));
        s.set_state(State::SynReceived); // state change, simulate incoming connection
        assert_eq!(s.listen(80), Err(ListenError::InvalidState));
    }

    fn cookie_ack() -> TcpRepr<'static> {
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            window_len: 100,
            timestamp: Some(TcpTimestampRepr::new(500, 40)),
            ..SEND_TEMPL
        }
    }

    /// Адреса — как у `send`.
    fn cookie_ip(repr: &TcpRepr) -> IpRepr {
        IpReprIpvX(IpvXRepr {
            src_addr: REMOTE_ADDR,
            dst_addr: LOCAL_ADDR,
            next_header: IpProtocol::Tcp,
            payload_len: repr.buffer_len(),
            hop_limit: 64,
        })
    }

    /// WSOS: cookie вернул масштаб окна, SACK и метки — соединение работает с
    /// ними, как обычное, а следующее на этом сокете их не наследует.
    #[test]
    fn test_syn_cookie_with_options() {
        let mut s = socket_with_buffer_sizes(4096, 4096);
        s.set_rx_grow(256 * 1024);
        s.listen(LOCAL_PORT).unwrap();
        let options = SynOptions {
            mss: 1460,
            window_scale: Some(7),
            sack: true,
            timestamps: true,
        };
        let ack = cookie_ack();
        assert!(s.socket.adopt_syn_cookie(&mut s.cx, &cookie_ip(&ack), &ack, options, &COOKIES));
        assert_eq!(usize::from(s.remote_last_win) << s.remote_win_shift, 4096);
        send!(s, ack);
        assert_eq!(s.state, State::Established);
        // Окно клиента — 100 << 7, а не 100.
        assert_eq!(s.remote_win_len, 12800);

        // Дыра перед сегментом: ACK с блоком SACK, меткой и масштабом окна.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 10,
                payload: &b"abc"[..],
                timestamp: Some(TcpTimestampRepr::new(501, 40)),
                ..ack
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                window_len: 4096 >> 6,
                sack_ranges: [
                    Some(((REMOTE_SEQ + 11).0 as u32, (REMOTE_SEQ + 14).0 as u32)),
                    None,
                    None
                ],
                timestamp: Some(TcpTimestampRepr::new(1000, 501)),
                ..RECV_TEMPL
            })
        );
        // Ответ уходит дальше 100 байт, и на метку в сегменте оставлено место.
        s.send_slice(&[0x5a; 2 * 1448]).unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                window_len: 4096 >> 6,
                payload: &[0x5a; 1460 - 12][..],
                timestamp: Some(TcpTimestampRepr::new(1000, 501)),
                ..RECV_TEMPL
            }, TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1448,
                ack_number: Some(REMOTE_SEQ + 1),
                window_len: 4096 >> 6,
                payload: &[0x5a; 1448][..],
                timestamp: Some(TcpTimestampRepr::new(1000, 501)),
                ..RECV_TEMPL
            }]
        );

        s.abort();
        s.set_state(State::Closed);
        s.tuple = None;
        s.listen(LOCAL_PORT).unwrap();
        assert!(!s.timestamp_enabled());
        assert_eq!(s.remote_win_scale, None);
    }

    /// WSOS: клиент без меток — прежнее соединение по cookie: без масштаба
    /// окна, SACK и меток, что бы он ни прислал в ACK.
    #[test]
    fn test_syn_cookie_without_options() {
        let mut s = socket_with_buffer_sizes(64, 4096);
        s.set_rx_grow(256 * 1024);
        s.listen(LOCAL_PORT).unwrap();
        let ack = cookie_ack();
        assert!(s.socket.adopt_syn_cookie(&mut s.cx, &cookie_ip(&ack), &ack, COOKIE_OPTIONS, &COOKIES));
        send!(s, ack);
        assert_eq!(s.state, State::Established);
        assert_eq!(s.remote_win_len, 100);
        assert_eq!((s.remote_win_shift, s.remote_last_win), (0, 4096));
        assert!(!s.remote_has_sack && !s.timestamp_enabled());
    }

    /// WSOS, аудит 16.12 (C1): соединение по SYN cookie с приёмным буфером
    /// меньше окна cookie. Данные сверх буфера раньше проходили проверку
    /// окна и роняли `enqueue_unallocated`.
    #[test]
    fn test_syn_cookie_data_beyond_rx_buffer() {
        let mut s = socket_with_buffer_sizes(64, 64);
        s.state = State::Listen;
        s.listen_endpoint = LISTEN_END;
        let payload = [0x5a; 1024];
        let repr = TcpRepr {
            src_port: REMOTE_PORT,
            dst_port: LOCAL_PORT,
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &payload,
            ..SEND_TEMPL
        };
        let ip_repr = IpReprIpvX(IpvXRepr {
            src_addr: REMOTE_ADDR,
            dst_addr: LOCAL_ADDR,
            next_header: IpProtocol::Tcp,
            payload_len: repr.buffer_len(),
            hop_limit: 64,
        });
        let TestSocket { socket, cx } = &mut s;
        assert!(socket.adopt_syn_cookie(cx, &ip_repr, &repr, COOKIE_OPTIONS, &COOKIES));
        assert_eq!(socket.remote_last_win, 64);
        let _ = send(&mut s, Instant::from_millis(0), &repr);
        assert_eq!(s.state, State::Established);
        assert_eq!(s.rx_buffer.len(), 64);
        assert_eq!(s.rx_buffer.window(), 0);
    }

    /// WSOS: окно шире буфера (cookie или устаревшее объявление) не даёт
    /// принять больше, чем помещается в буфер.
    #[test]
    fn test_established_window_wider_than_buffer() {
        let mut s = socket_established_with_buffer_sizes(64, 64);
        s.remote_last_win = 16384;
        let payload = [0x5a; 512];
        let _ = send(
            &mut s,
            Instant::from_millis(0),
            &TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &payload,
                ..SEND_TEMPL
            },
        );
        assert_eq!(s.rx_buffer.len(), 64);
    }

    #[test]
    fn test_listen_syn() {
        let mut s = socket_listen();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                ..SEND_TEMPL
            }
        );
        sanity!(s, socket_syn_received());
    }

    #[test]
    fn test_listen_syn_reject_ack() {
        let mut s = socket_listen();

        let tcp_repr = TcpRepr {
            control: TcpControl::Syn,
            seq_number: REMOTE_SEQ,
            ack_number: Some(LOCAL_SEQ),
            ..SEND_TEMPL
        };
        assert!(!s.socket.accepts(&mut s.cx, &SEND_IP_TEMPL, &tcp_repr));

        assert_eq!(s.state, State::Listen);
    }

    #[test]
    fn test_listen_rst() {
        let mut s = socket_listen();
        let tcp_repr = TcpRepr {
            control: TcpControl::Rst,
            seq_number: REMOTE_SEQ,
            ack_number: None,
            ..SEND_TEMPL
        };
        assert!(!s.socket.accepts(&mut s.cx, &SEND_IP_TEMPL, &tcp_repr));
        assert_eq!(s.state, State::Listen);
    }

    #[test]
    fn test_listen_close() {
        let mut s = socket_listen();
        s.close();
        assert_eq!(s.state, State::Closed);
    }

    // =========================================================================================//
    // Tests for the SYN-RECEIVED state.
    // =========================================================================================//

    #[test]
    fn test_syn_received_ack() {
        let mut s = socket_syn_received();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
        sanity!(s, socket_established());
    }

    #[cfg(feature = "socket-tcp-pause-synack")]
    #[test]
    fn test_syn_paused_ack() {
        let mut s = socket_syn_received();

        s.pause_synack(true);
        recv_nothing!(s);
        assert_eq!(s.state, State::SynReceived);

        s.pause_synack(false);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
    }

    #[test]
    fn test_syn_received_the_same_syn_again() {
        let mut s = socket_syn_received();
        let syn = TcpRepr {
            control: TcpControl::Syn,
            seq_number: REMOTE_SEQ,
            ack_number: None,
            ..SEND_TEMPL
        };
        let syn_ack = TcpRepr {
            control: TcpControl::Syn,
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            max_seg_size: Some(BASE_MSS),
            ..RECV_TEMPL
        };
        recv!(s, time 0, Ok(syn_ack));
        recv_nothing!(s, time 300);
        // Our timer would send it at 1000.
        send!(s, time 400, syn);
        recv!(s, time 400, Ok(syn_ack));
        // Not at every SYN: somebody else may send them.
        send!(s, time 500, syn);
        recv_nothing!(s, time 500);
        send!(
            s,
            time 600,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
    }

    #[test]
    fn test_syn_received_another_syn_from_the_same_port() {
        let mut s = socket_syn_received();
        s.listen_endpoint = LISTEN_END;
        s.remote_last_seq = LOCAL_SEQ + 1;
        send!(
            s,
            time 0,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ + 5000,
                ack_number: None,
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            })
        );
        // The peer answers that ACK with a reset and repeats its SYN.
        send!(
            s,
            time 10,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1,
                ack_number: None,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Listen);
    }

    #[test]
    fn test_a_forgotten_handshake_sends_nothing() {
        let mut s = socket_syn_received();
        s.forget_handshake();
        assert_eq!(s.state, State::Closed);
        assert_eq!(s.remote_endpoint(), None);
        recv_nothing!(s);
        let mut s = socket_established();
        s.forget_handshake();
        assert_eq!(s.state, State::Established);
    }

    #[test]
    fn test_syn_received_ack_too_low() {
        let mut s = socket_syn_received();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ), // wrong
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                control: TcpControl::Rst,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                window_len: 0,
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.state, State::SynReceived);
    }

    #[test]
    fn test_syn_received_ack_too_high() {
        let mut s = socket_syn_received();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 2), // wrong
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                control: TcpControl::Rst,
                seq_number: LOCAL_SEQ + 2,
                ack_number: None,
                window_len: 0,
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.state, State::SynReceived);
    }

    #[test]
    fn test_syn_received_fin() {
        let mut s = socket_syn_received();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6 + 1),
                window_len: 58,
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::CloseWait);

        let mut s2 = socket_close_wait();
        s2.remote_last_ack = Some(REMOTE_SEQ + 1 + 6 + 1);
        s2.remote_last_win = 58;
        sanity!(s, s2);
    }

    #[test]
    fn test_syn_received_rst() {
        let mut s = socket_syn_received();
        s.listen_endpoint = LISTEN_END;
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Listen);
        assert_eq!(s.listen_endpoint, LISTEN_END);
        assert_eq!(s.tuple, None);
        // WSOS: the next peer starts from scratch.
        assert_eq!(s.rtte.max_seq_sent, None);
        assert_eq!(s.remote_last_ack, None);
        assert_eq!(s.remote_mss, DEFAULT_MSS);
    }

    #[test]
    fn test_syn_received_no_window_scaling() {
        let mut s = socket_listen();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state(), State::SynReceived);
        assert_eq!(s.tuple, Some(TUPLE));
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                window_scale: None,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_scale: None,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.remote_win_shift, 0);
        assert_eq!(s.remote_win_scale, None);
    }

    #[test]
    fn test_syn_received_window_scaling() {
        for scale in 0..14 {
            let mut s = socket_listen();
            send!(
                s,
                TcpRepr {
                    control: TcpControl::Syn,
                    seq_number: REMOTE_SEQ,
                    ack_number: None,
                    window_scale: Some(scale),
                    ..SEND_TEMPL
                }
            );
            assert_eq!(s.state(), State::SynReceived);
            assert_eq!(s.tuple, Some(TUPLE));
            recv!(
                s,
                [TcpRepr {
                    control: TcpControl::Syn,
                    seq_number: LOCAL_SEQ,
                    ack_number: Some(REMOTE_SEQ + 1),
                    max_seg_size: Some(BASE_MSS),
                    window_scale: Some(0),
                    ..RECV_TEMPL
                }]
            );
            send!(
                s,
                TcpRepr {
                    seq_number: REMOTE_SEQ + 1,
                    ack_number: Some(LOCAL_SEQ + 1),
                    window_scale: None,
                    ..SEND_TEMPL
                }
            );
            assert_eq!(s.remote_win_scale, Some(scale));
        }
    }

    #[test]
    fn test_syn_received_close() {
        let mut s = socket_syn_received();
        s.close();
        assert_eq!(s.state, State::FinWait1);
    }

    // =========================================================================================//
    // Tests for the SYN-SENT state.
    // =========================================================================================//

    #[test]
    fn test_connect_validation() {
        let mut s = socket();
        assert_eq!(
            s.socket
                .connect(&mut s.cx, REMOTE_END, (IpvXAddress::UNSPECIFIED, 0)),
            Err(ConnectError::Unaddressable)
        );
        assert_eq!(
            s.socket
                .connect(&mut s.cx, REMOTE_END, (IpvXAddress::UNSPECIFIED, 1024)),
            Err(ConnectError::Unaddressable)
        );
        assert_eq!(
            s.socket
                .connect(&mut s.cx, (IpvXAddress::UNSPECIFIED, 0), LOCAL_END),
            Err(ConnectError::Unaddressable)
        );
        s.socket
            .connect(&mut s.cx, REMOTE_END, LOCAL_END)
            .expect("Connect failed with valid parameters");
        assert_eq!(s.tuple, Some(TUPLE));
    }

    #[test]
    fn test_connect() {
        let mut s = socket();
        s.local_seq_no = LOCAL_SEQ;
        s.socket
            .connect(&mut s.cx, REMOTE_END, LOCAL_END.port)
            .unwrap();
        assert_eq!(s.tuple, Some(TUPLE));
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.tuple, Some(TUPLE));
    }

    #[test]
    fn test_connect_synack_tiny_mss_is_clamped() {
        let mut s = socket();
        s.local_seq_no = LOCAL_SEQ;
        s.socket
            .connect(&mut s.cx, REMOTE_END, LOCAL_END.port)
            .unwrap();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(10),
                window_scale: Some(0),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
        assert_eq!(s.remote_mss, MIN_REMOTE_MSS);
    }

    #[test]
    fn test_connect_synack_zero_mss_is_ignored() {
        let mut s = socket();
        s.local_seq_no = LOCAL_SEQ;
        s.socket
            .connect(&mut s.cx, REMOTE_END, LOCAL_END.port)
            .unwrap();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(0),
                window_scale: Some(0),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
        assert_eq!(s.remote_mss, DEFAULT_MSS);
    }

    #[test]
    fn test_connect_unspecified_local() {
        let mut s = socket();
        assert_eq!(s.socket.connect(&mut s.cx, REMOTE_END, 80), Ok(()));
    }

    #[test]
    fn test_connect_specified_local() {
        let mut s = socket();
        assert_eq!(
            s.socket.connect(&mut s.cx, REMOTE_END, (REMOTE_ADDR, 80)),
            Ok(())
        );
    }

    #[test]
    fn test_connect_twice() {
        let mut s = socket();
        assert_eq!(s.socket.connect(&mut s.cx, REMOTE_END, 80), Ok(()));
        assert_eq!(
            s.socket.connect(&mut s.cx, REMOTE_END, 80),
            Err(ConnectError::InvalidState)
        );
    }

    #[test]
    fn test_syn_sent_sanity() {
        let mut s = socket();
        s.local_seq_no = LOCAL_SEQ;
        s.socket.connect(&mut s.cx, REMOTE_END, LOCAL_END).unwrap();
        sanity!(s, socket_syn_sent());
    }

    #[test]
    fn test_syn_sent_syn_ack() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            }]
        );
        recv_nothing!(s, time 1000);
        assert_eq!(s.state, State::Established);
        sanity!(s, socket_established());
    }

    #[test]
    fn test_syn_sent_syn_received_ack() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );

        // A SYN packet changes the SYN-SENT state to SYN-RECEIVED.
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::SynReceived);

        // The socket will then send a SYN|ACK packet.
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                ..RECV_TEMPL
            }]
        );
        recv_nothing!(s);

        // The socket may retransmit the SYN|ACK packet.
        recv!(
            s,
            time 1001,
            Ok(TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                ..RECV_TEMPL
            })
        );

        // An ACK packet changes the SYN-RECEIVED state to ESTABLISHED.
        send!(
            s,
            TcpRepr {
                control: TcpControl::None,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
        sanity!(s, socket_established());
    }

    #[test]
    fn test_syn_sent_syn_ack_not_incremented() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ), // WRONG
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                control: TcpControl::Rst,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                window_len: 0,
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.state, State::SynSent);
    }

    #[test]
    fn test_syn_sent_syn_received_rst() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );

        // A SYN packet changes the SYN-SENT state to SYN-RECEIVED.
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::SynReceived);

        // A RST packet changes the SYN-RECEIVED state to CLOSED.
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_syn_sent_rst() {
        let mut s = socket_syn_sent();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_syn_sent_rst_no_ack() {
        let mut s = socket_syn_sent();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::SynSent);
    }

    #[test]
    fn test_syn_sent_rst_bad_ack() {
        let mut s = socket_syn_sent();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ,
                ack_number: Some(TcpSeqNumber(1234)),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::SynSent);
    }

    #[test]
    fn test_syn_sent_bad_ack() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::None, // Unexpected
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1), // Correct
                ..SEND_TEMPL
            }
        );

        // It should trigger no response and change no state
        recv!(s, []);
        assert_eq!(s.state, State::SynSent);
    }

    #[test]
    fn test_syn_sent_bad_ack_seq_1() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::None,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ), // WRONG
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                control: TcpControl::Rst,
                seq_number: LOCAL_SEQ, // matching the ack_number of the unexpected ack
                ack_number: None,
                window_len: 0,
                ..RECV_TEMPL
            })
        );

        // It should trigger a RST, and change no state
        assert_eq!(s.state, State::SynSent);
    }

    #[test]
    fn test_syn_sent_bad_ack_seq_2() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::None,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 123456), // WRONG
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                control: TcpControl::Rst,
                seq_number: LOCAL_SEQ + 123456, // matching the ack_number of the unexpected ack
                ack_number: None,
                window_len: 0,
                ..RECV_TEMPL
            })
        );

        // It should trigger a RST, and change no state
        assert_eq!(s.state, State::SynSent);
    }

    #[test]
    fn test_syn_sent_close() {
        let mut s = socket();
        s.close();
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_syn_sent_sack_option() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                sack_permitted: true,
                ..SEND_TEMPL
            }
        );
        assert!(s.remote_has_sack);

        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                sack_permitted: false,
                ..SEND_TEMPL
            }
        );
        assert!(!s.remote_has_sack);
    }

    #[test]
    fn test_syn_sent_win_scale_buffers() {
        for (buffer_size, shift_amt) in &[
            (64, 0),
            (128, 0),
            (1024, 0),
            (65535, 0),
            (65536, 1),
            (65537, 1),
            (131071, 1),
            (131072, 2),
            (524287, 3),
            (524288, 4),
            (655350, 4),
            (1048576, 5),
        ] {
            let mut s = socket_with_buffer_sizes(64, *buffer_size);
            s.local_seq_no = LOCAL_SEQ;
            assert_eq!(s.remote_win_shift, *shift_amt);
            s.socket.connect(&mut s.cx, REMOTE_END, LOCAL_END).unwrap();
            recv!(
                s,
                [TcpRepr {
                    control: TcpControl::Syn,
                    seq_number: LOCAL_SEQ,
                    ack_number: None,
                    max_seg_size: Some(BASE_MSS),
                    window_scale: Some(*shift_amt),
                    window_len: u16::try_from(*buffer_size).unwrap_or(u16::MAX),
                    sack_permitted: true,
                    ..RECV_TEMPL
                }]
            );
        }
    }

    #[test]
    fn test_syn_sent_syn_ack_no_window_scaling() {
        let mut s = socket_syn_sent_with_buffer_sizes(1048576, 1048576);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                // scaling does NOT apply to the window value in SYN packets
                window_len: 65535,
                window_scale: Some(5),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.remote_win_shift, 5);
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: None,
                window_len: 42,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
        assert_eq!(s.remote_win_shift, 0);
        assert_eq!(s.remote_win_scale, None);
        assert_eq!(s.remote_win_len, 42);
    }

    #[test]
    fn test_syn_sent_syn_ack_window_scaling() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(7),
                window_len: 42,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
        assert_eq!(s.remote_win_scale, Some(7));
        // scaling does NOT apply to the window value in SYN packets
        assert_eq!(s.remote_win_len, 42);
    }

    // =========================================================================================//
    // Tests for the ESTABLISHED state.
    // =========================================================================================//

    #[test]
    fn test_established_recv() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 58,
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.rx_buffer.dequeue_many(6), &b"abcdef"[..]);
    }

    #[test]
    fn test_peek_slice() {
        const BUF_SIZE: usize = 10;

        let send_buf = b"0123456";

        let mut s = socket_established_with_buffer_sizes(BUF_SIZE, BUF_SIZE);

        // Populate the recv buffer
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &send_buf[..],
                ..SEND_TEMPL
            }
        );

        // Peek into the recv buffer
        let mut peeked_buf = [0u8; BUF_SIZE];
        let actually_peeked = s.peek_slice(&mut peeked_buf[..]).unwrap();
        let mut recv_buf = [0u8; BUF_SIZE];
        let actually_recvd = s.recv_slice(&mut recv_buf[..]).unwrap();
        assert_eq!(
            &mut peeked_buf[..actually_peeked],
            &mut recv_buf[..actually_recvd]
        );
    }

    #[test]
    fn test_peek_slice_buffer_wrap() {
        const BUF_SIZE: usize = 10;

        let send_buf = b"0123456789";

        let mut s = socket_established_with_buffer_sizes(BUF_SIZE, BUF_SIZE);

        let _ = s.rx_buffer.enqueue_slice(&send_buf[..8]);
        let _ = s.rx_buffer.dequeue_many(6);
        let _ = s.rx_buffer.enqueue_slice(&send_buf[..5]);

        let mut peeked_buf = [0u8; BUF_SIZE];
        let actually_peeked = s.peek_slice(&mut peeked_buf[..]).unwrap();
        let mut recv_buf = [0u8; BUF_SIZE];
        let actually_recvd = s.recv_slice(&mut recv_buf[..]).unwrap();
        assert_eq!(
            &mut peeked_buf[..actually_peeked],
            &mut recv_buf[..actually_recvd]
        );
    }

    fn setup_rfc2018_cases() -> (TestSocket, Vec<u8>) {
        // This is a utility function used by the tests for RFC 2018 cases. It configures a socket
        // in a particular way suitable for those cases.
        //
        // RFC 2018: Assume the left window edge is 5000 and that the data transmitter sends [...]
        // segments, each containing 500 data bytes.
        let mut s = socket_established_with_buffer_sizes(4000, 4000);
        s.remote_has_sack = true;

        // create a segment that is 500 bytes long
        let mut segment: Vec<u8> = Vec::with_capacity(500);

        // move the last ack to 5000 by sending ten of them
        for _ in 0..50 {
            segment.extend_from_slice(b"abcdefghij")
        }
        for offset in (0..5000).step_by(500) {
            send!(
                s,
                TcpRepr {
                    seq_number: REMOTE_SEQ + 1 + offset,
                    ack_number: Some(LOCAL_SEQ + 1),
                    payload: &segment,
                    ..SEND_TEMPL
                }
            );
            recv!(
                s,
                [TcpRepr {
                    seq_number: LOCAL_SEQ + 1,
                    ack_number: Some(REMOTE_SEQ + 1 + offset + 500),
                    window_len: 3500,
                    ..RECV_TEMPL
                }]
            );
            s.recv(|data| {
                assert_eq!(data.len(), 500);
                assert_eq!(data, segment.as_slice());
                (500, ())
            })
            .unwrap();
        }
        assert_eq!(s.remote_last_win, 3500);
        (s, segment)
    }

    #[test]
    fn test_established_rfc2018_cases() {
        // This test case verifies the exact scenarios described on pages 8-9 of RFC 2018. Please
        // ensure its behavior does not deviate from those scenarios.

        let (mut s, segment) = setup_rfc2018_cases();
        // RFC 2018:
        //
        // Case 2: The first segment is dropped but the remaining 7 are received.
        //
        // Upon receiving each of the last seven packets, the data receiver will return a TCP ACK
        // segment that acknowledges sequence number 5000 and contains a SACK option specifying one
        // block of queued data:
        //
        //   Triggering   ACK      Left Edge  Right Edge
        //   Segment
        //
        //   5000         (lost)
        //   5500         5000     5500       6000
        //   6000         5000     5500       6500
        //   6500         5000     5500       7000
        //   7000         5000     5500       7500
        //   7500         5000     5500       8000
        //   8000         5000     5500       8500
        //   8500         5000     5500       9000
        //
        for offset in (500..3500).step_by(500) {
            send!(
                s,
                TcpRepr {
                    seq_number: REMOTE_SEQ + 1 + offset + 5000,
                    ack_number: Some(LOCAL_SEQ + 1),
                    payload: &segment,
                    ..SEND_TEMPL
                },
                Some(TcpRepr {
                    seq_number: LOCAL_SEQ + 1,
                    ack_number: Some(REMOTE_SEQ + 1 + 5000),
                    window_len: 4000,
                    sack_ranges: [
                        Some((
                            REMOTE_SEQ.0 as u32 + 1 + 5500,
                            REMOTE_SEQ.0 as u32 + 1 + 5500 + offset as u32
                        )),
                        None,
                        None
                    ],
                    ..RECV_TEMPL
                })
            );
        }
    }

    // WSOS: the window in an ACK is rounded down to the scale; data up to the
    // edge offered before is still taken whole.
    #[test]
    fn test_window_edge_is_not_withdrawn() {
        let mut s = socket_with_buffer_sizes(64, 8192);
        s.set_rx_grow(1 << 18);
        s.set_rx_wide(1 << 21);
        s.listen(LISTEN_END).unwrap();
        send!(
            s,
            time 0,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                window_scale: Some(0),
                ..SEND_TEMPL
            }
        );
        let _ = recv(&mut s, Instant::from_millis(0), |repr| {
            assert_eq!(repr.unwrap().window_len, 8192);
        });
        let acked = Some(s.local_seq_no + 1);
        for (at, len) in [(0, 5757), (5757, 2435)] {
            send!(
                s,
                time 60,
                TcpRepr {
                    seq_number: REMOTE_SEQ + 1 + at,
                    ack_number: acked,
                    payload: &[7; 5757][..len],
                    ..SEND_TEMPL
                }
            );
            // Не паникует и с данными за последней, округлённой границей.
            let _ = s.window_to_update();
            let _ = recv(&mut s, Instant::from_millis(60), |repr| {
                let repr = repr.unwrap();
                assert_eq!(repr.ack_number, Some(REMOTE_SEQ + 1 + at + len));
                assert_eq!(repr.window_len, if at == 0 { 38 } else { 0 });
            });
        }
        assert_eq!(s.recv_queue(), 8192);
        // Дальше предложенной границы данных не берём.
        let reply = send(
            &mut s,
            Instant::from_millis(60),
            &TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 8192,
                ack_number: acked,
                payload: &[7; 10],
                ..SEND_TEMPL
            },
        );
        assert_eq!(reply.unwrap().ack_number, Some(REMOTE_SEQ + 1 + 8192));
        assert_eq!(s.recv_queue(), 8192);
    }

    // WSOS: blocks of the last SACKs are repeated, duplicates are reported,
    // and a segment with no room among the holes is still answered.
    #[test]
    fn test_sack_blocks() {
        let mut s = socket_established_with_buffer_sizes(64, 4096);
        s.remote_has_sack = true;
        s.remote_last_win = 4096;
        let mut put = |at: usize, len: usize| {
            let r = send(
                &mut s,
                Instant::from_millis(0),
                &TcpRepr {
                    seq_number: REMOTE_SEQ + 1 + at,
                    ack_number: Some(LOCAL_SEQ + 1),
                    payload: &[7; 64][..len],
                    ..SEND_TEMPL
                },
            )
            .unwrap();
            let base = (REMOTE_SEQ + 1).0 as u32;
            let blocks: Vec<_> = r
                .sack_ranges
                .iter()
                .flatten()
                .map(|&(a, b)| (a - base, b - base))
                .collect();
            (r.ack_number.unwrap() - (REMOTE_SEQ + 1), blocks)
        };
        assert_eq!(put(10, 10), (0, vec![(10, 20)]));
        assert_eq!(put(30, 10), (0, vec![(30, 40), (10, 20)]));
        assert_eq!(put(50, 10), (0, vec![(50, 60), (30, 40), (10, 20)]));
        assert_eq!(put(20, 5), (0, vec![(10, 25), (50, 60), (30, 40)]));
        // Дубликат за дырой: он, затем блок с ним.
        assert_eq!(put(32, 4), (0, vec![(32, 36), (30, 40), (10, 25)]));
        // Первая дыра закрыта.
        assert_eq!(put(0, 10), (25, vec![(30, 40), (50, 60)]));
        // Дубликат уже подтверждённого.
        assert_eq!(put(5, 10), (25, vec![(5, 15), (30, 40), (50, 60)]));
        assert_eq!(put(25, 5), (40, vec![(50, 60)]));
        assert_eq!(put(40, 10), (60, vec![]));
        assert_eq!(put(40, 10), (60, vec![(40, 50)]));
        // Дыр больше, чем помещается: ответ есть на каждый сегмент.
        for i in 0..crate::config::ASSEMBLER_MAX_SEGMENT_COUNT + 2 {
            let (ack, blocks) = put(100 + i * 20, 10);
            assert_eq!((ack, blocks.is_empty()), (60, false));
        }
    }

    #[test]
    fn test_established_sack_no_overflow_on_near_max_seqnumber() {
        let mut s = socket_established();
        s.remote_has_sack = true;
        s.remote_seq_no = TcpSeqNumber(-4);
        s.remote_last_ack = Some(TcpSeqNumber(-4));

        // Send an out-of-order segment 10 bytes past the expected sequence,
        // creating a 10-byte hole at the front of the assembler.
        send!(
            s,
            TcpRepr {
                seq_number: TcpSeqNumber(-4 + 10),
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"AAAAAAAAAA"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(TcpSeqNumber(-4)),
                window_len: 64,
                sack_ranges: [
                    Some(((-4_i32 + 10) as u32, (-4_i32 + 20) as u32,)),
                    None,
                    None,
                ],
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_established_sliding_window_recv() {
        let mut s = socket_established();
        // Update our scaling parameters for a TCP with a scaled buffer.
        assert_eq!(s.rx_buffer.len(), 0);
        s.rx_buffer = SocketBuffer::new(vec![0; 262143]);
        s.assembler = Assembler::new();
        s.remote_win_scale = Some(0);
        s.remote_last_win = 65535;
        s.remote_win_shift = 2;

        // Create a TCP segment that will mostly fill an IP frame.
        let mut segment: Vec<u8> = Vec::with_capacity(1400);
        for _ in 0..100 {
            segment.extend_from_slice(b"abcdefghijklmn")
        }
        assert_eq!(segment.len(), 1400);

        // Send the frame
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &segment,
                ..SEND_TEMPL
            }
        );

        // Ensure that the received window size is shifted right by 2.
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1400),
                window_len: 65185,
                ..RECV_TEMPL
            }]
        );
    }

    // WSOS: recv_with and send_with move data across the end of the ring, and
    // a refusal in the middle leaves the buffers and the window as they were.
    #[test]
    fn test_copy_with() {
        let mut s = socket_established();
        s.rx_buffer = SocketBuffer::new(vec![0; 8]);
        s.tx_buffer = SocketBuffer::new(vec![0; 8]);
        // Both rings start in the middle of their storage.
        assert_eq!(s.rx_buffer.enqueue_slice(b"......"), 6);
        s.rx_buffer.dequeue_allocated(5);
        assert_eq!(s.tx_buffer.enqueue_slice(b"......"), 6);
        s.tx_buffer.dequeue_allocated(5);
        assert_eq!(s.rx_buffer.enqueue_slice(b"abcdefg"), 7);

        let seq = s.remote_seq_no;
        assert_eq!(s.recv_with(8, |_, at| at == 0), Ok(None));
        assert_eq!((s.rx_buffer.len(), s.remote_seq_no), (8, seq));
        let mut got = vec![];
        assert_eq!(
            s.recv_with(5, |part, at| {
                assert_eq!(at, got.len());
                got.extend_from_slice(part);
                true
            }),
            Ok(Some(5))
        );
        assert_eq!((&got[..], s.remote_seq_no), (&b".abcd"[..], seq + 5));
        assert_eq!(s.recv_with(0, |_, _| false), Ok(Some(0)));

        let data = b"0123456789";
        assert_eq!(s.send_with(10, |_, at| at == 0), Ok(None));
        assert_eq!(s.tx_buffer.len(), 1);
        assert_eq!(
            s.send_with(10, |part, at| {
                part.copy_from_slice(&data[at..at + part.len()]);
                true
            }),
            Ok(Some(7))
        );
        let mut sent = [0; 8];
        assert_eq!(s.tx_buffer.dequeue_slice(&mut sent), 8);
        assert_eq!(&sent, b".0123456");
    }

    // WSOS: буфер отправки по требованию.
    /// Столько памяти под приём тестовые хуки не дают.
    const REFUSED_RX: usize = 1 << 22;

    fn set_test_hooks() {
        let _ = set_tx_buffer_hooks(TxBufferHooks {
            alloc: |n, _| Some(alloc::vec![0; n]),
            free: drop,
            alloc_rx: |n, _| (n < REFUSED_RX).then(|| alloc::vec![0; n]),
            free_rx: |_, _| (),
            // Больше 1 МиБ «нет памяти»: отказ в большом буфере.
            alloc_large: |n, _| (n <= 1 << 20).then(|| alloc::vec![0; n]),
            free_large: |_, _| (),
            alloc_full: |n| Some(alloc::vec![0; n]),
            free_full: drop,
        });
    }

    // WSOS: a short response keeps a small buffer, a longer one gets the usual
    // one within the owner's limit, and past the limit the small one goes on.
    #[test]
    fn test_tx_start() {
        set_test_hooks();
        let own = alloc::sync::Arc::new(RxAllowance::new(64));
        let socket = || {
            let mut s = socket_established();
            s.set_tx_lazy(64);
            s.set_tx_start(16, own.clone());
            s
        };
        let ack = |s: &mut TestSocket, acked: usize| {
            s.remote_last_seq = s.local_seq_no + s.tx_buffer.len();
            let ack_number = Some(s.local_seq_no + acked);
            let _ = send(
                s,
                Instant::ZERO,
                &TcpRepr {
                    seq_number: REMOTE_SEQ + 1,
                    ack_number,
                    ..SEND_TEMPL
                },
            );
        };
        let mut s = socket();
        assert_eq!((s.send_capacity(), s.send_certain()), (64, 16));
        // Fills the small one to the brim: there is still room to write.
        assert_eq!(s.send_slice(&[b'a'; 16]).unwrap(), 16);
        assert_eq!((s.tx_buffer.capacity(), own.used()), (16, 0));
        assert!(s.can_send());
        assert_eq!(s.send_certain(), 0);
        assert_eq!(s.send_slice(&[b'b'; 30]).unwrap(), 30);
        assert_eq!((s.tx_buffer.capacity(), own.used()), (64, 64));
        assert_eq!(s.send_certain(), 18);
        assert_eq!(s.tx_buffer.get_allocated(0, 16), &[b'a'; 16]);
        assert_eq!(s.tx_buffer.get_allocated(16, 30), &[b'b'; 30]);

        // The limit is used up: the other socket writes with the small one,
        // is not told there is room, and is told so again after an ACK.
        let mut other = socket();
        assert_eq!(other.send_slice(&[b'c'; 40]).unwrap(), 16);
        assert_eq!(other.tx_buffer.capacity(), 16);
        assert_eq!(other.send_capacity(), 16);
        assert!(!other.can_send());
        ack(&mut other, 6);
        assert!(other.can_send());
        assert_eq!(other.send_slice(&[b'd'; 40]).unwrap(), 6);
        assert!(!other.can_send());

        // All acknowledged: given back; the next one starts where it ended.
        ack(&mut s, 46);
        assert_eq!((s.tx_buffer.capacity(), own.used()), (0, 0));
        assert_eq!(s.send_slice(b"e").unwrap(), 1);
        assert_eq!((s.tx_buffer.capacity(), own.used()), (64, 64));
        ack(&mut s, 1);
        assert_eq!(s.send_slice(b"f").unwrap(), 1);
        assert_eq!((s.tx_buffer.capacity(), own.used()), (16, 0));

        // The unread remains are dropped with the socket, the limit is not.
        ack(&mut other, 16);
        assert_eq!(other.reserve_tx(40), 64);
        assert_eq!(own.used(), 64);
        other.release_buffers();
        assert_eq!(own.used(), 0);

        // Past the usual one the buffer grows as before.
        let mut s = socket();
        s.set_tx_grow(256);
        assert_eq!(s.send_slice(&[b'g'; 10]).unwrap(), 10);
        assert_eq!(s.send_slice(&[b'h'; 100]).unwrap(), 100);
        assert_eq!((s.tx_buffer.capacity(), own.used()), (256, 0));
    }

    // WSOS: a peer that sends more than the buffer in a row gets a larger
    // window; the data behind a hole survives the move.
    #[test]
    fn test_rx_grow() {
        set_test_hooks();
        let mut s = socket_established_with_buffer_sizes(8, 64);
        s.rx_grow = 1 << 18;
        s.remote_win_scale = Some(0);
        s.remote_win_shift = 3;
        let mut at = REMOTE_SEQ + 1;
        let recv = |s: &mut TestSocket, offset: usize, data: &[u8]| {
            let seq_number = REMOTE_SEQ + 1 + offset;
            let _ = send(
                s,
                Instant::ZERO,
                &TcpRepr {
                    seq_number,
                    ack_number: Some(LOCAL_SEQ + 1),
                    payload: data,
                    ..SEND_TEMPL
                },
            );
        };
        // Одно окно ровно — ещё не рост.
        recv(&mut s, 0, &[b'a'; 64]);
        assert_eq!(s.recv_slice(&mut [0; 64]).unwrap(), 64);
        assert_eq!(s.rx_buffer.capacity(), 64);
        // Дыра: 8 байт с 64-го не пришли, следующие 8 лежат за ними.
        recv(&mut s, 68, b"EFGH");
        recv(&mut s, 64, b"AB");
        assert_eq!(s.recv_slice(&mut [0; 64]).unwrap(), 2);
        assert_eq!(s.rx_buffer.capacity(), 1 << 18);
        recv(&mut s, 66, b"CD");
        let mut out = [0; 8];
        assert_eq!(s.recv_slice(&mut out).unwrap(), 6);
        assert_eq!(&out[..6], b"CDEFGH");
        assert_eq!(s.scaled_window(), (1u32 << 18 >> 3) as u16);
        at += 72;
        assert_eq!(s.remote_seq_no, at);
        // Окно обновляется, когда освободилась восьмая часть, а не половина.
        s.remote_last_ack = Some(at);
        s.remote_last_win = s.scaled_window() - (1 << 15 >> 3) + 1;
        assert!(!s.window_to_update());
        s.remote_last_win -= 1;
        assert!(s.window_to_update());
        // Сброс возвращает исходный буфер, масштаб в следующем SYN — прежний.
        s.reset();
        assert_eq!(s.rx_buffer.capacity(), 64);
        assert!(s.rx_base.is_none());
        assert_eq!(s.remote_win_shift, 3);
    }

    // WSOS: a far peer that fills the window every round trip gets the wide
    // buffer; a near one, a slow one and a refused one keep the grown buffer.
    #[test]
    fn test_rx_wide() {
        set_test_hooks();
        const GROWN: usize = 1024;
        // Round-trip time, ms between frames of 128 bytes, wide capacity.
        let run = |rtt: u32, gap: i64, wide: usize, frames: usize| {
            let mut s = socket_established_with_buffer_sizes(8, 64);
            s.rx_grow = GROWN;
            s.rx_wide = wide;
            s.remote_win_scale = Some(0);
            s.rtte.min_rtt = rtt;
            s.rx_base = Some(SocketBuffer::new(vec![0; 64]));
            s.rx_buffer = SocketBuffer::new(vec![0; GROWN]);
            s.remote_last_win = GROWN as u16;
            for i in 0..frames {
                // Every frame leaves a hole of 8 bytes that closes at once.
                for (at, len) in [(8, 120), (0, 8)] {
                    let _ = send(
                        &mut s,
                        Instant::from_millis(1000 + i as i64 * gap),
                        &TcpRepr {
                            seq_number: REMOTE_SEQ + 1 + i * 128 + at,
                            ack_number: Some(LOCAL_SEQ + 1),
                            payload: &[i as u8; 128][..len],
                            ..SEND_TEMPL
                        },
                    );
                }
                let mut out = [0; 128];
                assert_eq!(s.recv_slice(&mut out).unwrap(), 128);
                assert_eq!(out, [i as u8; 128]);
                s.remote_last_ack = Some(s.remote_seq_no);
            }
            s
        };
        assert_eq!(run(60, 5, 4096, 7).rx_buffer.capacity(), GROWN);
        let mut s = run(60, 5, 4096, 24);
        assert_eq!(s.rx_buffer.capacity(), 4096);
        // Сброс возвращает исходный буфер.
        s.reset();
        assert_eq!(s.rx_buffer.capacity(), 64);
        assert_eq!(run(1, 0, 4096, 24).rx_buffer.capacity(), GROWN);
        assert_eq!(run(60, 40, 4096, 24).rx_buffer.capacity(), GROWN);
        assert_eq!(run(60, 5, 0, 24).rx_buffer.capacity(), GROWN);
        // Время пути ещё не измерено.
        assert_eq!(run(u32::MAX, 5, 4096, 24).rx_buffer.capacity(), GROWN);
        let s = run(60, 5, 2 * GROWN, 24);
        assert_eq!(s.rx_buffer.capacity(), 2 * GROWN);
        // Такого не дали — вдвое меньший.
        let s = run(60, 5, REFUSED_RX, 24);
        assert_eq!(s.rx_buffer.capacity(), REFUSED_RX / 2);
    }

    // WSOS: sockets of one owner grow within its allowance, and get it back.
    #[test]
    fn test_rx_allowance() {
        set_test_hooks();
        let own = alloc::sync::Arc::new(RxAllowance::new(3 << 18));
        let mut sockets: Vec<TestSocket> = (0..4)
            .map(|_| {
                let mut s = socket_established_with_buffer_sizes(8, 64);
                s.rx_grow = 1 << 18;
                s.remote_win_scale = Some(0);
                s.set_rx_allowance(own.clone());
                s.rx_streak = 64;
                s.rx_buffer.enqueue_slice(b"a");
                s.grow_rx();
                s
            })
            .collect();
        let grown = |s: &TestSocket| s.rx_buffer.capacity() == 1 << 18;
        assert_eq!(sockets.iter().map(grown).collect::<Vec<_>>(), [true, true, true, false]);
        assert_eq!(own.used(), 3 << 18);
        sockets[1].reset();
        sockets[2].release_buffers();
        assert_eq!(own.used(), 1 << 18);
        // Широкому — не больше половины свободного (2 << 18): просил
        // вчетверо больше прежнего, получил вдвое, а прежний большой ему зачтён.
        let s = &mut sockets[0];
        s.rx_wide = 1 << 20;
        s.rtte.min_rtt = 20;
        s.widen_rx(Instant::from_millis(1), 1 << 18);
        assert_eq!((s.rx_buffer.capacity(), own.used()), (1 << 19, 1 << 19));
        // Отказ: приём идёт дальше, попытка — через секунду.
        s.widen_rx(Instant::from_millis(2), 1 << 19);
        assert_eq!((s.rx_buffer.capacity(), own.used()), (1 << 19, 1 << 19));
        assert_eq!(s.rx_epoch, Some((Instant::from_millis(1002), 0)));
        // Память не дали: предел не потрачен.
        let s = &mut sockets[3];
        s.set_rx_allowance(alloc::sync::Arc::new(RxAllowance::new(REFUSED_RX)));
        assert!(s.take_rx(REFUSED_RX, 0).is_none());
        assert_eq!(s.rx_allowance.as_ref().unwrap().used(), 0);
        assert_eq!(own.used(), 1 << 19);
        // Широкий целиком не дали — вдвое меньший.
        let own = alloc::sync::Arc::new(RxAllowance::new(REFUSED_RX * 8));
        s.set_rx_allowance(own.clone());
        s.rx_streak = 64;
        s.rx_buffer.enqueue_slice(b"a");
        s.grow_rx();
        s.rtte.min_rtt = 20;
        s.rx_wide = 1 << 19;
        s.widen_rx(Instant::from_millis(1), 1 << 18);
        assert_eq!((s.rx_buffer.capacity(), own.used()), (1 << 19, 1 << 19));
        // И расширенный наполовину растёт дальше.
        s.rx_wide = REFUSED_RX;
        s.widen_rx(Instant::from_millis(2), 1 << 19);
        assert_eq!((s.rx_buffer.capacity(), own.used()), (REFUSED_RX / 2, REFUSED_RX / 2));
        s.release_buffers();
        assert_eq!(own.used(), 0);
        let own = sockets[0].rx_allowance.clone().unwrap();
        sockets.iter_mut().for_each(|s| s.release_buffers());
        assert_eq!(own.used(), 0);
    }

    // WSOS: the handshake alone measures the path, and the scale in the
    // SYN-ACK fits the wide buffer.
    #[test]
    fn test_rx_wide_after_handshake() {
        let mut s = socket_with_buffer_sizes(64, 64);
        s.set_rx_grow(1 << 18);
        s.set_rx_wide(1 << 21);
        assert_eq!(s.remote_win_shift, 6);
        s.listen(LISTEN_END).unwrap();
        send!(
            s,
            time 0,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                window_scale: Some(0),
                ..SEND_TEMPL
            }
        );
        let _ = recv(&mut s, Instant::from_millis(0), |repr| {
            assert_eq!(repr.unwrap().window_scale, Some(6));
        });
        let acked = Some(s.local_seq_no + 1);
        send!(
            s,
            time 60,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: acked,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
        assert_eq!(s.rtte.min_rtt, 60);
    }

    // WSOS: requests answered one by one never need the large buffer, and a
    // peer without window scaling cannot use it.
    #[test]
    fn test_rx_grow_only_for_uploads() {
        set_test_hooks();
        for (scale, reply) in [(Some(0), true), (None, false)] {
            let mut s = socket_established_with_buffer_sizes(8, 64);
            s.rx_grow = 1 << 18;
            s.remote_win_scale = scale;
            for i in 0..16 {
                let _ = send(
                    &mut s,
                    Instant::ZERO,
                    &TcpRepr {
                        seq_number: REMOTE_SEQ + 1 + i * 32,
                        ack_number: Some(LOCAL_SEQ + 1),
                        payload: &[b'a'; 32],
                        ..SEND_TEMPL
                    },
                );
                assert_eq!(s.recv_slice(&mut [0; 64]).unwrap(), 32);
                s.remote_last_ack = Some(s.remote_seq_no);
                if reply {
                    let _ = s.send_slice(b"a");
                    s.tx_buffer.clear();
                }
            }
            assert_eq!(s.rx_buffer.capacity(), 64);
        }
    }

    // WSOS: a response that does not fit gets a larger buffer, the next one
    // starts with it, a short one returns the socket to the usual size.
    #[test]
    fn test_tx_grow() {
        set_test_hooks();
        let mut s = socket_established();
        s.set_tx_lazy(64);
        s.set_tx_grow(256);
        let mut acked = LOCAL_SEQ + 1;
        let ack = |s: &mut TestSocket, acked: &mut TcpSeqNumber| {
            // Всё отправить и подтвердить.
            let len = s.tx_buffer.len();
            s.remote_last_seq = s.local_seq_no + len;
            *acked += len;
            let _ = send(
                s,
                Instant::ZERO,
                &TcpRepr {
                    seq_number: REMOTE_SEQ + 1,
                    ack_number: Some(*acked),
                    ..SEND_TEMPL
                },
            );
            assert_eq!(s.tx_buffer.capacity(), 0);
        };
        assert_eq!(s.send_slice(&[b'a'; 40]).unwrap(), 40);
        assert_eq!(s.tx_buffer.capacity(), 64);
        // Не уместилось: очередь переезжает в большой буфер, порядок тот же.
        assert_eq!(s.send_slice(&[b'b'; 60]).unwrap(), 60);
        assert_eq!(s.tx_buffer.capacity(), 256);
        assert_eq!(s.tx_buffer.get_allocated(0, 40), &[b'a'; 40]);
        assert_eq!(s.tx_buffer.get_allocated(40, 60), &[b'b'; 60]);
        ack(&mut s, &mut acked);
        // Следующий ответ — сразу в большом, но он короткий…
        assert_eq!(s.send_slice(b"c").unwrap(), 1);
        assert_eq!(s.tx_buffer.capacity(), 256);
        ack(&mut s, &mut acked);
        // …и дальше снова обычный.
        assert_eq!(s.send_slice(b"d").unwrap(), 1);
        assert_eq!(s.tx_buffer.capacity(), 64);
        ack(&mut s, &mut acked);
        // Одна запись больше обычного буфера — сразу большой.
        assert_eq!(s.send_slice(&[b'e'; 100]).unwrap(), 100);
        assert_eq!(s.tx_buffer.capacity(), 256);
        ack(&mut s, &mut acked);
        // Большого не дали — работает обычный.
        s.tx_large = false;
        s.set_tx_grow(1 << 21);
        assert_eq!(s.send_slice(&[b'f'; 100]).unwrap(), 64);
        assert_eq!(s.tx_buffer.capacity(), 64);
        assert!(!s.can_send());
    }

    // WSOS: a far client gets a wider buffer only when the buffer is what
    // holds the sending back.
    #[test]
    #[cfg(feature = "async")]
    fn test_tx_low() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Count(AtomicUsize);
        impl std::task::Wake for Count {
            fn wake(self: std::sync::Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let count = std::sync::Arc::new(Count(AtomicUsize::new(0)));
        let mut s = socket_established_with_buffer_sizes(64, 1024);
        s.set_tx_low(16);
        assert_eq!(s.send_slice(&[b'a'; 64]).unwrap(), 64);
        s.remote_last_seq = s.local_seq_no + 64;
        let mut ack = |now: i64, acked: usize| {
            s.register_send_waker(&count.clone().into());
            let ack_number = Some(s.local_seq_no + acked);
            let _ = send(
                &mut s,
                Instant::from_millis(now),
                &TcpRepr {
                    seq_number: REMOTE_SEQ + 1,
                    ack_number,
                    window_len: 256,
                    ..SEND_TEMPL
                },
            );
            count.0.swap(0, Ordering::Relaxed)
        };
        // The first one finds the writer long asleep, the next are too small,
        // and the fourth makes a quarter of the buffer.
        assert_eq!(ack(1000, 4), 1);
        assert_eq!(ack(1001, 4), 0);
        assert_eq!(ack(1002, 4), 0);
        assert_eq!(ack(1003, 4), 1);
        // The writer added nothing, so there is room at every one.
        assert_eq!(ack(1004, 4), 1);
        let mut s = socket_established_with_buffer_sizes(64, 1024);
        s.set_tx_low(16);
        assert_eq!(s.send_slice(&[b'a'; 64]).unwrap(), 64);
        s.remote_last_seq = s.local_seq_no + 64;
        // A slow client is seen moving every TX_LOW_MS.
        for now in [1000, 1100, 1200] {
            s.register_send_waker(&count.clone().into());
            let ack_number = Some(s.local_seq_no + 2);
            let _ = send(
                &mut s,
                Instant::from_millis(now),
                &TcpRepr {
                    seq_number: REMOTE_SEQ + 1,
                    ack_number,
                    window_len: 256,
                    ..SEND_TEMPL
                },
            );
            assert_eq!(count.0.swap(0, Ordering::Relaxed), 1);
        }
    }

    // WSOS: writes that fill the usual buffer to the byte grow it too: a full
    // buffer refuses the next write before it could ask for a larger one.
    #[test]
    fn test_tx_grow_even_writes() {
        set_test_hooks();
        let mut s = socket_established();
        s.set_tx_lazy(64);
        s.set_tx_grow(256);
        for _ in 0..16 {
            assert!(s.can_send());
            assert_eq!(s.send_slice(&[b'a'; 16]).unwrap(), 16);
        }
        assert_eq!(s.tx_buffer.capacity(), 256);
        // One write of the whole buffer is a response that fits.
        let mut s = socket_established();
        s.set_tx_lazy(64);
        s.set_tx_grow(256);
        assert_eq!(s.send_slice(&[b'a'; 64]).unwrap(), 64);
        assert_eq!(s.tx_buffer.capacity(), 64);
    }

    // WSOS: large send buffers stay within the owner's limit; past it the
    // usual one goes on, and a returned buffer frees the limit.
    #[test]
    fn test_tx_large_allowance() {
        set_test_hooks();
        let own = alloc::sync::Arc::new(RxAllowance::new(300));
        let socket = || {
            let mut s = socket_established();
            s.set_tx_lazy(64);
            s.set_tx_grow(256);
            s.set_tx_large_allowance(own.clone());
            s
        };
        let (mut a, mut b) = (socket(), socket());
        assert_eq!(a.send_slice(&[b'a'; 200]).unwrap(), 200);
        assert_eq!((a.tx_buffer.capacity(), own.used()), (256, 256));
        assert_eq!(b.send_slice(&[b'b'; 200]).unwrap(), 64);
        assert_eq!((b.tx_buffer.capacity(), own.used()), (64, 256));
        a.remote_last_seq = a.local_seq_no + 200;
        let ack = a.local_seq_no + 200;
        let _ = send(
            &mut a,
            Instant::from_secs(1),
            &TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(ack),
                window_len: 256,
                ..SEND_TEMPL
            },
        );
        assert_eq!((a.tx_buffer.capacity(), own.used()), (0, 0));
        // A refusal by the hooks gives the limit back as well.
        let wide = alloc::sync::Arc::new(RxAllowance::new(1 << 22));
        let mut c = socket_established();
        c.set_tx_lazy(64);
        c.set_tx_grow(1 << 21);
        c.set_tx_large_allowance(wide.clone());
        assert_eq!(c.send_slice(&[b'c'; 200]).unwrap(), 64);
        assert_eq!(wide.used(), 0);
    }

    #[test]
    fn test_tx_wide() {
        set_test_hooks();
        let socket = |srtt: u32, window: usize| {
            let mut s = socket_established();
            s.set_tx_lazy(64);
            s.set_tx_grow(256);
            s.set_tx_wide(1024);
            s.rtte.have_measurement = true;
            s.rtte.srtt = srtt;
            s.rtte.min_rtt = srtt;
            s.remote_win_len = window;
            s.remote_win_scale = Some(2);
            assert_eq!(s.send_slice(&[b'a'; 256]).unwrap(), 256);
            assert_eq!(s.tx_buffer.capacity(), 256);
            s.remote_last_seq = s.local_seq_no + 256;
            s
        };
        let ack = |s: &mut TestSocket, now: i64, acked: usize, window: u16| {
            let ack = s.local_seq_no + acked;
            let _ = send(
                s,
                Instant::from_secs(now),
                &TcpRepr {
                    seq_number: REMOTE_SEQ + 1,
                    ack_number: Some(ack),
                    window_len: window,
                    ..SEND_TEMPL
                },
            );
        };
        // A near client, a narrow window: no wider buffer.
        let mut s = socket(1, 1024);
        ack(&mut s, 1, 100, 256);
        assert_eq!(s.tx_buffer.capacity(), 256);
        let mut s = socket(40, 1024);
        ack(&mut s, 1, 100, 60);
        assert_eq!(s.tx_buffer.capacity(), 256);
        // A refusal: the next request is a second later.
        let mut s = socket(40, 1024);
        s.set_tx_wide(1 << 21);
        ack(&mut s, 1, 10, 256);
        assert_eq!(s.tx_buffer.capacity(), 256);
        s.set_tx_wide(1024);
        ack(&mut s, 1, 10, 256);
        assert_eq!(s.tx_buffer.capacity(), 256);
        ack(&mut s, 3, 10, 256);
        assert_eq!(s.tx_buffer.capacity(), 1024);
        // The queue is the same, the sending goes on from the same place.
        assert_eq!(s.tx_buffer.len(), 226);
        assert_eq!(s.send_slice(&[b'b'; 700]).unwrap(), 700);
        assert_eq!(s.tx_buffer.get_allocated(0, 226), &[b'a'; 226]);
        assert_eq!(s.tx_buffer.get_allocated(226, 700), &[b'b'; 700]);
        // All acknowledged: the next response takes the wide one at once,
        // the one after a short response does not.
        s.remote_last_seq = s.local_seq_no + 926;
        ack(&mut s, 4, 926, 256);
        assert_eq!(s.tx_buffer.capacity(), 0);
        assert_eq!(s.send_slice(b"c").unwrap(), 1);
        assert_eq!(s.tx_buffer.capacity(), 1024);
        s.remote_last_seq = s.local_seq_no + 1;
        ack(&mut s, 5, 1, 256);
        assert_eq!(s.send_slice(&[b'd'; 100]).unwrap(), 100);
        assert_eq!(s.tx_buffer.capacity(), 256);
    }

    // WSOS: a write twice as large as the grown buffer takes the wide one at
    // once, on a near path too; a refusal leaves the grown one.
    #[test]
    fn test_tx_bulk() {
        set_test_hooks();
        let socket = |bulk: bool, wide: usize| {
            let mut s = socket_established();
            s.set_tx_lazy(64);
            s.set_tx_grow(256);
            s.set_tx_wide(wide);
            s.set_tx_bulk(bulk);
            s
        };
        let mut s = socket(true, 1024);
        assert_eq!(s.reserve_tx(511), 256);
        assert_eq!(s.reserve_tx(512), 1024);
        assert_eq!(s.send_slice(&[b'a'; 2000]).unwrap(), 1024);
        // The data already queued keeps its order.
        let mut s = socket(true, 1024);
        assert_eq!(s.send_slice(&[b'a'; 200]).unwrap(), 200);
        assert_eq!(s.send_slice(&[b'b'; 600]).unwrap(), 600);
        assert_eq!(s.tx_buffer.capacity(), 1024);
        assert_eq!(s.tx_buffer.get_allocated(0, 200), &[b'a'; 200]);
        assert_eq!(s.tx_buffer.get_allocated(200, 600), &[b'b'; 600]);
        // Not asked for, or refused.
        assert_eq!(socket(false, 1024).reserve_tx(4096), 256);
        assert_eq!(socket(true, 1 << 21).reserve_tx(4096), 256);
        // The owner's limit holds.
        let mut s = socket(true, 1024);
        s.set_tx_large_allowance(alloc::sync::Arc::new(RxAllowance::new(1000)));
        assert_eq!(s.reserve_tx(4096), 256);
    }

    #[test]
    fn test_tx_lazy() {
        set_test_hooks();
        let mut s = socket_established();
        s.set_nagle_enabled(false);
        s.set_tx_lazy(64);
        assert_eq!(s.tx_buffer.capacity(), 0);
        assert_eq!(s.send_capacity(), 64);
        assert!(s.can_send());
        s.send_slice(b"abcdef").unwrap();
        assert_eq!(s.tx_buffer.capacity(), 64);
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );
        // Ёмкость растёт при неподтверждённых данных: они переезжают в
        // новый буфер, отправка продолжается с того же места.
        s.set_tx_lazy(128);
        s.send_slice(b"ghi").unwrap();
        assert_eq!(s.tx_buffer.capacity(), 128);
        assert_eq!(s.tx_buffer.len(), 9);
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"ghi"[..],
                ..RECV_TEMPL
            }]
        );
        // Подтверждена часть — буфер остаётся.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.tx_buffer.capacity(), 128);
        assert_eq!(s.tx_buffer.len(), 3);
        // Подтверждено всё — буфер возвращён.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 9),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.tx_buffer.capacity(), 0);
        assert_eq!(s.send_capacity(), 128);
        // Сброс тоже возвращает буфер: отправленный RST — `reset`.
        s.send_slice(b"x").unwrap();
        assert_eq!(s.tx_buffer.capacity(), 128);
        s.abort();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Rst,
                seq_number: LOCAL_SEQ + 1 + 9,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.tx_buffer.capacity(), 0);
    }

    #[test]
    fn test_established_send() {
        let mut s = socket_established();
        // First roundtrip after establishing.
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.tx_buffer.len(), 6);
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.tx_buffer.len(), 0);
        // Second roundtrip.
        s.send_slice(b"foobar").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"foobar"[..],
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6 + 6),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.tx_buffer.len(), 0);
    }

    #[test]
    fn test_established_send_no_ack_send() {
        let mut s = socket_established();
        s.set_nagle_enabled(false);
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );
        s.send_slice(b"foobar").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"foobar"[..],
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_established_send_buf_gt_win() {
        let mut data = [0; 32];
        for (i, elem) in data.iter_mut().enumerate() {
            *elem = i as u8
        }

        let mut s = socket_established();
        s.remote_win_len = 16;
        s.send_slice(&data[..]).unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &data[0..16],
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_established_send_window_shrink() {
        let mut s = socket_established();

        // 6 octets fit on the remote side's window, so we send them.
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.tx_buffer.len(), 6);

        println!(
            "local_seq_no={} remote_win_len={} remote_last_seq={}",
            s.local_seq_no, s.remote_win_len, s.remote_last_seq
        );

        // - Peer doesn't ack them yet
        // - Sends data so we need to reply with an ACK
        // - ...AND and sends a window announcement that SHRINKS the window, so data we've
        //   previously sent is now outside the window. Yes, this is allowed by TCP.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 3,
                payload: &b"xyzxyz"[..],
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.tx_buffer.len(), 6);

        println!(
            "local_seq_no={} remote_win_len={} remote_last_seq={}",
            s.local_seq_no, s.remote_win_len, s.remote_last_seq
        );

        // More data should not get sent since it doesn't fit in the window
        s.send_slice(b"foobar").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 64 - 6,
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_established_receive_partially_outside_window() {
        let mut s = socket_established();

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );

        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();

        // Peer decides to retransmit (perhaps because the ACK was lost)
        // and also pushed data.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );

        s.recv(|data| {
            assert_eq!(data, b"def");
            (3, ())
        })
        .unwrap();
    }

    #[test]
    fn test_established_receive_partially_outside_window_fin() {
        let mut s = socket_established();

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );

        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();

        // Peer decides to retransmit (perhaps because the ACK was lost)
        // and also pushed data, and sent a FIN.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                control: TcpControl::Fin,
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );

        s.recv(|data| {
            assert_eq!(data, b"def");
            (3, ())
        })
        .unwrap();

        // We should accept the FIN, because even though the last packet was partially
        // outside the receive window, there is no hole after adding its data to the assembler.
        assert_eq!(s.state, State::CloseWait);
    }

    #[test]
    fn test_established_send_wrap() {
        let mut s = socket_established();
        let local_seq_start = TcpSeqNumber(i32::MAX - 1);
        s.local_seq_no = local_seq_start + 1;
        s.remote_last_seq = local_seq_start + 1;
        s.send_slice(b"abc").unwrap();
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: local_seq_start + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abc"[..],
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_established_no_ack() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: None,
                ..SEND_TEMPL
            }
        );
    }

    #[test]
    fn test_established_bad_ack() {
        let mut s = socket_established();
        // Already acknowledged data.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(TcpSeqNumber(LOCAL_SEQ.0 - 1)),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.local_seq_no, LOCAL_SEQ + 1);
        // Data not yet transmitted.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 10),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.local_seq_no, LOCAL_SEQ + 1);
    }

    #[test]
    fn test_established_bad_seq() {
        let mut s = socket_established();
        // Data outside of receive window.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 256,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.remote_seq_no, REMOTE_SEQ + 1);

        // Challenge ACKs are rate-limited, we don't get a second one immediately.
        send!(
            s,
            time 100,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 256,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );

        // If we wait a bit, we do get a new one.
        send!(
            s,
            time 2000,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 256,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.remote_seq_no, REMOTE_SEQ + 1);
    }

    #[test]
    fn test_old_data_ack_not_rate_limited() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 58,
                ..RECV_TEMPL
            }]
        );
        s.recv(|data| {
            assert_eq!(data, b"abcdef");
            (6, ())
        })
        .unwrap();
        // The remote retransmits data we already acknowledged, e.g. because
        // the ACK above was lost. Each retransmission must elicit a duplicate
        // ACK, even within the challenge ACK rate limit window: withholding it
        // strands the remote in retransmission backoff.
        send!(
            s,
            time 100,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                ..RECV_TEMPL
            })
        );
        send!(
            s,
            time 200,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_bad_seq_rst_dropped_silently() {
        let mut s = socket_established();
        // Out-of-window RSTs are silently dropped, per RFC 9293 (3.10.7.4)
        // and RFC 5961 (3.2): no challenge ACK, no state change.
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1 + 256,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);

        // A payload doesn't make it eligible for the data segment exemption
        // from challenge ACK rate limiting either: still no reply.
        send!(
            s,
            time 100,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1 + 256,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
    }

    #[test]
    fn test_bad_seq_syn_with_data_rate_limited() {
        let mut s = socket_established();
        // An out-of-window SYN carrying data must not be exempt from challenge
        // ACK rate limiting: RFC 5961 (4.2) says challenge ACKs sent in
        // response to SYNs should be throttled.
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ + 1 + 256,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            })
        );

        // The second one within the rate limit window gets no reply.
        send!(
            s,
            time 100,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ + 1 + 256,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
    }

    // WSOS: the peer lost the connection and opens a new one from the same port.
    #[test]
    fn test_syn_on_connection_in_use_challenge_ack() {
        for (mut s, remote_next) in [
            (socket_established(), REMOTE_SEQ + 1),
            (socket_fin_wait_2(), REMOTE_SEQ + 1),
            (socket_close_wait(), REMOTE_SEQ + 1 + 1),
            (socket_time_wait(true), REMOTE_SEQ + 1 + 1),
        ] {
            let state = s.state;
            // The number may fall into the window or not.
            for (at, seq) in [(0, REMOTE_SEQ + 100_000), (1100, remote_next + 1)] {
                let syn = TcpRepr {
                    control: TcpControl::Syn,
                    seq_number: seq,
                    ack_number: None,
                    ..SEND_TEMPL
                };
                let reply = send(&mut s, Instant::from_millis(at), &syn).expect("no answer to the SYN");
                assert_eq!(reply.control, TcpControl::None);
                assert_eq!(reply.ack_number, Some(remote_next));
                assert_eq!(s.state, state);
                // At most one a second.
                assert_eq!(send(&mut s, Instant::from_millis(at + 100), &syn), None);
            }
            // The peer knows no such connection: a RST with the number it was told.
            let rst = TcpRepr {
                control: TcpControl::Rst,
                seq_number: remote_next,
                ack_number: None,
                ..SEND_TEMPL
            };
            assert_eq!(send(&mut s, Instant::from_millis(1300), &rst), None);
            assert_eq!(s.state, State::Closed);
        }
    }

    // WSOS: a repeated SYN of a handshake in progress gets the SYN-ACK of the timer.
    #[test]
    fn test_syn_received_repeated_syn_is_silent() {
        let mut s = socket_syn_received();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::SynReceived);
    }

    #[test]
    fn test_established_options_reduce_payload_when_local_mss_limited() {
        const EFFECTIVE_MSS: usize = 64;

        // construct socket where remote MSS is less than local MSS
        let mut s = socket_established();
        s.set_tsval_generator(Some(|| 1));
        s.remote_mss = EFFECTIVE_MSS;

        // Payload should contain 12 bytes less due to timestamp
        s.send_slice(&[0; EFFECTIVE_MSS]).unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &[0; EFFECTIVE_MSS - 12],
                timestamp: Some(TcpTimestampRepr::new(1, 0)),
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_established_options_reduce_payload_when_remote_mss_limited() {
        const EFFECTIVE_MSS: usize = BASE_MSS as usize;

        // construct socket where remote MSS is more than local MSS
        let mut s = socket_established_with_buffer_sizes(EFFECTIVE_MSS, 64);
        s.set_tsval_generator(Some(|| 1));
        s.remote_mss = 9999;
        s.remote_win_len = 9999;

        // Payload should contain 12 bytes less due to timestamp
        s.send_slice(&[0; EFFECTIVE_MSS]).unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &[0; EFFECTIVE_MSS - 12],
                timestamp: Some(TcpTimestampRepr::new(1, 0)),
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_established_tiny_mss_with_options_makes_progress() {
        // Connect with timestamps enabled to a remote advertising an absurdly
        // small MSS. Without the MIN_SND_MSS clamp, an MSS smaller than the
        // options length would result in an effective MSS of zero, sending
        // empty segments in a loop without ever making progress.
        let mut s = socket();
        s.set_tsval_generator(Some(|| 1));
        s.local_seq_no = LOCAL_SEQ;
        s.socket
            .connect(&mut s.cx, REMOTE_END, LOCAL_END.port)
            .unwrap();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                timestamp: Some(TcpTimestampRepr::new(1, 0)),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(10),
                window_scale: Some(0),
                timestamp: Some(TcpTimestampRepr::new(500, 1)),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
        assert_eq!(s.remote_mss, MIN_REMOTE_MSS);

        s.send_slice(&[0; 64]).unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &[0; MIN_REMOTE_MSS - 12],
                timestamp: Some(TcpTimestampRepr::new(1, 500)),
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_established_fin() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::CloseWait);
        sanity!(s, socket_close_wait());
    }

    #[test]
    fn test_established_fin_after_missing() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1 + 6,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"123456"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.state, State::Established);
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6 + 6),
                window_len: 52,
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.state, State::Established);
    }

    #[test]
    fn test_established_send_fin() {
        let mut s = socket_established();
        s.send_slice(b"abcdef").unwrap();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::CloseWait);
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_established_rst() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_established_rst_no_ack() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1,
                ack_number: None,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_established_close() {
        let mut s = socket_established();
        s.close();
        assert_eq!(s.state, State::FinWait1);
        sanity!(s, socket_fin_wait_1());
    }

    #[test]
    fn test_established_abort() {
        let mut s = socket_established();
        s.abort();
        assert_eq!(s.state, State::Closed);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Rst,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_established_rst_bad_seq() {
        let mut s = socket_established();
        // Out-of-window RSTs are dropped silently, per RFC 9293 (3.10.7.4)
        // and RFC 5961 (3.2).
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ, // Wrong seq
                ack_number: None,
                ..SEND_TEMPL
            }
        );

        assert_eq!(s.state, State::Established);

        // An in-window RST still resets the connection.
        send!(
            s,
            time 2000,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1, // Correct seq
                ack_number: None,
                ..SEND_TEMPL
            }
        );

        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_established_bad_seq_challenge_ack_updated() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ, // Wrong seq
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            })
        );

        assert_eq!(s.state, State::Established);

        // Send something to advance seq by 1
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1, // correct seq
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"a"[..],
                ..SEND_TEMPL
            }
        );

        // Send the wrong seq again, check that the challenge ack is correctly updated
        // The ack number must be updated even if we don't call dispatch on the socket
        // See https://github.com/smoltcp-rs/smoltcp/issues/338
        send!(
            s,
            time 2000,
            TcpRepr {
                seq_number: REMOTE_SEQ, // Wrong seq
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 2), // this has changed
                window_len: 63,
                ..RECV_TEMPL
            })
        );
    }

    // =========================================================================================//
    // Tests for the FIN-WAIT-1 state.
    // =========================================================================================//

    #[test]
    fn test_fin_wait_1_fin_ack() {
        let mut s = socket_fin_wait_1();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::FinWait2);
        sanity!(s, socket_fin_wait_2());
    }

    #[test]
    fn test_fin_wait_1_fin_fin() {
        let mut s = socket_fin_wait_1();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closing);
        sanity!(s, socket_closing());
    }

    #[test]
    fn test_fin_wait_1_fin_with_data_queued() {
        let mut s = socket_established();
        s.remote_win_len = 6;
        s.send_slice(b"abcdef123456").unwrap();
        s.close();
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            })
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::FinWait1);
    }

    #[test]
    fn test_fin_wait_1_recv() {
        let mut s = socket_fin_wait_1();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::FinWait1);
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();
    }

    #[test]
    fn test_fin_wait_1_close() {
        let mut s = socket_fin_wait_1();
        s.close();
        assert_eq!(s.state, State::FinWait1);
    }

    // =========================================================================================//
    // Tests for the FIN-WAIT-2 state.
    // =========================================================================================//

    #[test]
    fn test_fin_wait_2_fin() {
        let mut s = socket_fin_wait_2();
        send!(s, time 1_000, TcpRepr {
            control: TcpControl::Fin,
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 1),
            ..SEND_TEMPL
        });
        assert_eq!(s.state, State::TimeWait);
        sanity!(s, socket_time_wait(false));
    }

    #[test]
    fn test_fin_wait_2_recv() {
        let mut s = socket_fin_wait_2();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::FinWait2);
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 3),
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_fin_wait_2_close() {
        let mut s = socket_fin_wait_2();
        s.close();
        assert_eq!(s.state, State::FinWait2);
    }

    #[test]
    fn test_fin_wait_2_forget_is_silent() {
        let mut s = socket_fin_wait_2();
        s.forget();
        assert_eq!(s.state, State::Closed);
        recv!(s, []);
    }

    // =========================================================================================//
    // Tests for the CLOSING state.
    // =========================================================================================//

    #[test]
    fn test_closing_ack_fin() {
        let mut s = socket_closing();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        send!(s, time 1_000, TcpRepr {
            seq_number: REMOTE_SEQ + 1 + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 1),
            ..SEND_TEMPL
        });
        assert_eq!(s.state, State::TimeWait);
        sanity!(s, socket_time_wait(true));
    }

    #[test]
    fn test_closing_close() {
        let mut s = socket_closing();
        s.close();
        assert_eq!(s.state, State::Closing);
    }

    // =========================================================================================//
    // Tests for the TIME-WAIT state.
    // =========================================================================================//

    #[test]
    fn test_time_wait_from_fin_wait_2_ack() {
        let mut s = socket_time_wait(false);
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_time_wait_from_closing_no_ack() {
        let mut s = socket_time_wait(true);
        recv!(s, []);
    }

    #[test]
    fn test_time_wait_close() {
        let mut s = socket_time_wait(false);
        s.close();
        assert_eq!(s.state, State::TimeWait);
    }

    #[test]
    fn test_time_wait_retransmit() {
        let mut s = socket_time_wait(false);
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        send!(s, time 5_000, TcpRepr {
            control: TcpControl::Fin,
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 1),
            ..SEND_TEMPL
        }, Some(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 1),
            ..RECV_TEMPL
        }));
        assert_eq!(
            s.timer,
            Timer::Close {
                expires_at: Instant::from_secs(5) + CLOSE_DELAY
            }
        );
    }

    #[test]
    fn test_time_wait_timeout() {
        let mut s = socket_time_wait(false);
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::TimeWait);
        recv_nothing!(s, time 60_000);
        assert_eq!(s.state, State::Closed);
    }

    // =========================================================================================//
    // Tests for the CLOSE-WAIT state.
    // =========================================================================================//

    #[test]
    fn test_close_wait_ack() {
        let mut s = socket_close_wait();
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6),
                ..SEND_TEMPL
            }
        );
    }

    #[test]
    fn test_close_wait_close() {
        let mut s = socket_close_wait();
        s.close();
        assert_eq!(s.state, State::LastAck);
        sanity!(s, socket_last_ack());
    }

    // =========================================================================================//
    // Tests for the LAST-ACK state.
    // =========================================================================================//
    #[test]
    fn test_last_ack_fin_ack() {
        let mut s = socket_last_ack();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::LastAck);
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_last_ack_ack_not_of_fin() {
        let mut s = socket_last_ack();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::LastAck);

        // A duplicate ACK (ack_number == SND.UNA, not the FIN ACK) must elicit a
        // challenge ACK per RFC 9293 §3.10.7.4 and must keep the state in LAST-ACK.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.state, State::LastAck);

        // ACK received of fin: socket should change to Closed.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closed);
    }

    // RFC 9293 §3.10.7.4: duplicate ACK in LAST-ACK must elicit a challenge ACK,
    // not be silently dropped.
    #[test]
    fn test_last_ack_duplicate_ack_challenge_ack() {
        let mut s = socket_last_ack();
        // Trigger dispatch so our FIN is sent and remote_last_seq advances.
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::LastAck);

        // Remote re-sends an ACK for SND.UNA (not the FIN).  RFC 9293 requires a
        // challenge ACK in response so the remote can learn the current state.
        let challenge = send(
            &mut s,
            Instant::from_millis(0),
            &TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            },
        );
        assert_eq!(
            challenge,
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }),
            "expected challenge ACK in response to duplicate ACK in LAST-ACK"
        );
        // State must remain LAST-ACK: we have not received the FIN ACK.
        assert_eq!(s.state, State::LastAck);

        // A second duplicate in the same second is rate-limited; the FIN ACK
        // must still be correctly accepted regardless.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closed);
    }

    // A partial ACK in LAST-ACK (ack_len > 0 but not FIN ACK) advances SND.UNA
    // without a challenge ACK; the FIN will be retransmitted by the timer.
    #[test]
    fn test_last_ack_partial_ack_no_challenge_ack() {
        // Build a LAST-ACK socket that has one byte of data still unacknowledged
        // before the FIN.  We manually wire the state so we can send a partial ACK.
        let mut s = socket_last_ack();
        // Push one byte into the tx buffer to simulate data that preceded the FIN.
        let _ = s.tx_buffer.enqueue_slice(b"x");
        // Mark it as already sent (remote_last_seq is past the data byte and the FIN).
        s.remote_last_seq = LOCAL_SEQ + 1 + 1 + 1; // data(1) + FIN(1)

        // Remote ACKs just the data byte, not the FIN (partial ACK).
        // ack_number = local_seq_no + 1  =>  ack_len = 1, ack_of_fin = false.
        // Per RFC 9293, a valid partial ACK should advance SND.UNA normally;
        // no challenge ACK should be emitted.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1), // acks the data byte, not FIN
                ..SEND_TEMPL
            }
        );
        // State remains LAST-ACK; FIN retransmission is handled by the timer.
        assert_eq!(s.state, State::LastAck);
        // SND.UNA has advanced to the partial ACK number.
        assert_eq!(s.local_seq_no, LOCAL_SEQ + 1 + 1);
    }

    #[test]
    fn test_last_ack_close() {
        let mut s = socket_last_ack();
        s.close();
        assert_eq!(s.state, State::LastAck);
    }

    // =========================================================================================//
    // Tests for transitioning through multiple states.
    // =========================================================================================//

    #[test]
    fn test_listen() {
        let mut s = socket();
        s.listen(LISTEN_END).unwrap();
        assert_eq!(s.state, State::Listen);
    }

    #[test]
    fn test_three_way_handshake() {
        let mut s = socket_listen();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state(), State::SynReceived);
        assert_eq!(s.tuple, Some(TUPLE));
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state(), State::Established);
        assert_eq!(s.local_seq_no, LOCAL_SEQ + 1);
        assert_eq!(s.remote_seq_no, REMOTE_SEQ + 1);
    }

    #[test]
    fn test_remote_close() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::CloseWait);
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        s.close();
        assert_eq!(s.state, State::LastAck);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_local_close() {
        let mut s = socket_established();
        s.close();
        assert_eq!(s.state, State::FinWait1);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::FinWait2);
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::TimeWait);
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_simultaneous_close() {
        let mut s = socket_established();
        s.close();
        assert_eq!(s.state, State::FinWait1);
        recv!(
            s,
            [TcpRepr {
                // due to reordering, this is logically located...
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closing);
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        // ... at this point
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::TimeWait);
        recv!(s, []);
    }

    #[test]
    fn test_simultaneous_close_combined_fin_ack() {
        let mut s = socket_established();
        s.close();
        assert_eq!(s.state, State::FinWait1);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::TimeWait);
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_simultaneous_close_raced() {
        let mut s = socket_established();
        s.close();
        assert_eq!(s.state, State::FinWait1);

        // Socket receives FIN before it has a chance to send its own FIN
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closing);

        // FIN + ack-of-FIN
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::Closing);

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::TimeWait);
        recv!(s, []);
    }

    #[test]
    fn test_simultaneous_close_raced_with_data() {
        let mut s = socket_established();
        s.send_slice(b"abcdef").unwrap();
        s.close();
        assert_eq!(s.state, State::FinWait1);

        // Socket receives FIN before it has a chance to send its own data+FIN
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closing);

        // data + FIN + ack-of-FIN
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::Closing);

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::TimeWait);
        recv!(s, []);
    }

    #[test]
    fn test_fin_with_data() {
        let mut s = socket_established();
        s.send_slice(b"abcdef").unwrap();
        s.close();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        )
    }

    #[test]
    fn test_mutual_close_with_data_1() {
        let mut s = socket_established();
        s.send_slice(b"abcdef").unwrap();
        s.close();
        assert_eq!(s.state, State::FinWait1);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6 + 1),
                ..SEND_TEMPL
            }
        );
    }

    #[test]
    fn test_mutual_close_with_data_2() {
        let mut s = socket_established();
        s.send_slice(b"abcdef").unwrap();
        s.close();
        assert_eq!(s.state, State::FinWait1);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::FinWait2);
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6 + 1),
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::TimeWait);
    }

    // =========================================================================================//
    // Tests for retransmission on packet loss.
    // =========================================================================================//

    #[test]
    fn test_duplicate_seq_ack() {
        let mut s = socket_recved();
        // remote retransmission
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 58,
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_data_retransmit() {
        let mut s = socket_established();
        s.send_slice(b"abcdef").unwrap();
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 1050);
        recv!(s, time 2000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
    }

    #[test]
    #[cfg(feature = "socket-tcp-reno")]
    fn test_congestion_window_limits_data_in_flight() {
        let mut s = socket_established_with_buffer_sizes(8192, 64);
        s.set_congestion_control(CongestionControl::Reno);
        s.remote_win_len = 65535;
        s.remote_mss = 1024;

        let data = [b'x'; 8192];
        s.send_slice(&data[..]).unwrap();

        // Reno's initial congestion window is 2048 bytes: only two
        // 1024-byte segments may be in flight, the rest must wait for ACKs.
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &data[..1024],
            ..RECV_TEMPL
        }));
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 1024,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &data[..1024],
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 0);

        // ACKing one segment frees congestion window space and grows
        // cwnd (slow start), allowing further segments out.
        send!(s, time 10, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 1024),
            window_len: 65535,
            ..SEND_TEMPL
        });
        recv!(s, time 10, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 2048,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &data[..1024],
            ..RECV_TEMPL
        }));
    }

    #[test]
    #[cfg(feature = "socket-tcp-reno")]
    fn test_congestion_window_doesnt_limit_fast_retransmit() {
        let mut s = socket_established_with_buffer_sizes(8192, 64);
        s.set_congestion_control(CongestionControl::Reno);
        s.remote_win_len = 65535;
        s.remote_mss = 1024;

        // Normal ACK of previously received segment
        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            window_len: 65535,
            ..SEND_TEMPL
        });

        let data = [b'x'; 8192];
        s.send_slice(&data[..]).unwrap();

        // Reno's initial congestion window is 2048 bytes, allowing 2 segments
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &data[..1024],
            ..RECV_TEMPL
        }));

        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 1024,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &data[..1024],
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 0);

        // Send three duplicate ACKS, treating the first segment as lost
        send!(s, time 10, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            window_len: 65535,
            ..SEND_TEMPL
        });
        send!(s, time 10, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            window_len: 65535,
            ..SEND_TEMPL
        });
        send!(s, time 10, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            window_len: 65535,
            ..SEND_TEMPL
        });

        // A fast retrnasmit should be sent and not be blocked by congestion control
        recv!(s, time 20, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &data[..1024],
            ..RECV_TEMPL
        }));
    }

    // WSOS: both sides sent data, both lost the ACK. A resent segment must not
    // rewind the number of our ACK below what the peer already has.
    #[test]
    fn test_ack_after_rewind_is_acceptable() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"abcdef012345").unwrap();
        for (seq, payload, control) in [
            (LOCAL_SEQ + 1, &b"abcdef"[..], TcpControl::None),
            (LOCAL_SEQ + 1 + 6, &b"012345"[..], TcpControl::Psh),
        ] {
            recv!(s, time 0, Ok(TcpRepr {
                control,
                seq_number: seq,
                ack_number: Some(REMOTE_SEQ + 1),
                payload,
                ..RECV_TEMPL
            }), exact);
        }
        let data = TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &b"xyz"[..],
            ..SEND_TEMPL
        };
        send!(s, time 100, data);
        // The timer expires: the first segment only, the number is rewound.
        s.remote_last_seq = s.local_seq_no;
        // The peer resends what we have: the answer must be in its window.
        let reply = send(&mut s, Instant::from_millis(200), &data).expect("an ACK");
        assert_eq!(reply.seq_number, LOCAL_SEQ + 1 + 12);
        assert_eq!(reply.ack_number, Some(REMOTE_SEQ + 1 + 3));
        // The abort is for the peer's window too.
        s.abort();
        recv!(s, time 300, Ok(TcpRepr {
            control: TcpControl::Rst,
            seq_number: LOCAL_SEQ + 1 + 12,
            ack_number: Some(REMOTE_SEQ + 1 + 3),
            window_len: 61,
            ..RECV_TEMPL
        }));
    }

    // WSOS: a bare ACK sent while resending carries the highest number, but the
    // resending goes on from where it was.
    #[test]
    #[cfg(feature = "socket-tcp-reno")]
    fn test_ack_does_not_cancel_rewind() {
        let mut s = socket_established_with_buffer_sizes(8192, 64);
        s.set_congestion_control(CongestionControl::Reno);
        s.set_ack_delay(None);
        s.remote_win_len = 65535;
        s.remote_mss = 1024;
        let data = [b'x'; 2048];
        s.send_slice(&data[..]).unwrap();
        fn sent(s: &mut TestSocket, at: i64) -> (TcpSeqNumber, usize) {
            let mut out = None;
            recv(s, Instant::from_millis(at), |r| {
                let r = r.unwrap();
                out = Some((r.seq_number, r.payload.len()));
            });
            out.unwrap()
        }
        assert_eq!(sent(&mut s, 0), (LOCAL_SEQ + 1, 1024));
        assert_eq!(sent(&mut s, 0), (LOCAL_SEQ + 1 + 1024, 1024));
        // The timer expires: one segment, the congestion window holds the rest.
        assert_eq!(sent(&mut s, 3000), (LOCAL_SEQ + 1, 1024));
        recv_nothing!(s, time 3000);
        let peer = TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &b"xyz"[..],
            window_len: 65535,
            ..SEND_TEMPL
        };
        send!(s, time 3010, peer);
        assert_eq!(sent(&mut s, 3010), (LOCAL_SEQ + 1 + 2048, 0));
        // The first segment is ACKed: the second goes out at once, not after
        // another timeout.
        send!(s, time 3020, TcpRepr {
            seq_number: REMOTE_SEQ + 1 + 3,
            ack_number: Some(LOCAL_SEQ + 1 + 1024),
            window_len: 65535,
            ..SEND_TEMPL
        });
        assert_eq!(sent(&mut s, 3020), (LOCAL_SEQ + 1 + 1024, 1024));
    }

    #[test]
    fn test_data_retransmit_bursts() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"abcdef012345").unwrap();

        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::None,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }), exact);
        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::Psh,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"012345"[..],
            ..RECV_TEMPL
        }), exact);
        recv_nothing!(s, time 0);

        recv_nothing!(s, time 50);

        recv!(s, time 1000, Ok(TcpRepr {
            control:    TcpControl::None,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }), exact);
        recv!(s, time 1500, Ok(TcpRepr {
            control:    TcpControl::Psh,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"012345"[..],
            ..RECV_TEMPL
        }), exact);
        recv_nothing!(s, time 1550);
    }

    #[test]
    fn test_data_retransmit_bursts_half_ack() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"abcdef012345").unwrap();

        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::None,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }), exact);
        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::Psh,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"012345"[..],
            ..RECV_TEMPL
        }), exact);
        // Acknowledge the first packet
        send!(s, time 5, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        // The second packet should be re-sent.
        recv!(s, time 1500, Ok(TcpRepr {
            control:    TcpControl::Psh,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"012345"[..],
            ..RECV_TEMPL
        }), exact);

        recv_nothing!(s, time 1550);
    }

    #[test]
    fn test_retransmit_timer_restart_on_partial_ack() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"abcdef012345").unwrap();

        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::None,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }), exact);
        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::Psh,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"012345"[..],
            ..RECV_TEMPL
        }), exact);
        // Acknowledge the first packet
        send!(s, time 600, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        // The ACK of the first packet should restart the retransmit timer and delay a retransmission.
        recv_nothing!(s, time 2399);
        // The second packet should be re-sent.
        recv!(s, time 2400, Ok(TcpRepr {
            control:    TcpControl::Psh,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"012345"[..],
            ..RECV_TEMPL
        }), exact);
    }

    // WSOS: every segment of the tail is lost once more after the one before
    // it got through: the timeout doesn't add up over them.
    #[test]
    fn test_tail_timeout_does_not_accumulate() {
        fn send_all(s: &mut TestSocket) -> usize {
            let mut sent = 0;
            loop {
                let before = sent;
                let _ = s.socket.dispatch(&mut s.cx, |_, _, _| {
                    sent += 1;
                    Ok::<_, ()>(())
                });
                if sent == before {
                    return sent;
                }
            }
        }
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"abcdef012345ABCDEF").unwrap();
        s.close();
        for data in [&b"abcdef"[..], b"012345", b"ABCDEF"] {
            assert!(s.socket.dispatch(&mut s.cx, |_, _, (_, repr)| {
                assert_eq!(repr.payload, data);
                Ok::<_, ()>(())
            }).is_ok());
        }
        let first = s.rtte.retransmission_timeout();
        let mut now = 0;
        for n in 1..=2 {
            // Two timeouts in a row, then an answer.
            for backoff in [1, 2] {
                let wait = (first * backoff).total_millis() as i64;
                recv_nothing!(s, time now + wait - 1);
                now += wait;
                s.cx.set_now(Instant::from_millis(now));
                assert!(send_all(&mut s) > 0);
                assert_eq!(s.rtte.retransmission_timeout(), first * (2 * backoff));
            }
            send!(s, time now, TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6 * n),
                ..SEND_TEMPL
            });
            assert_eq!(s.rtte.retransmission_timeout(), first);
            send_all(&mut s);
        }
    }

    #[test]
    fn test_data_retransmit_bursts_half_ack_close() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"abcdef012345").unwrap();
        s.close();

        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::None,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }), exact);
        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::Fin,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"012345"[..],
            ..RECV_TEMPL
        }), exact);
        // Acknowledge the first packet
        send!(s, time 5, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        // The second packet should be re-sent.
        recv!(s, time 1500, Ok(TcpRepr {
            control:    TcpControl::Fin,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"012345"[..],
            ..RECV_TEMPL
        }), exact);

        recv_nothing!(s, time 1550);
    }

    #[test]
    fn test_send_data_after_syn_ack_retransmit() {
        let mut s = socket_syn_received();
        recv!(s, time 50, Ok(TcpRepr {
            control:    TcpControl::Syn,
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            max_seg_size: Some(BASE_MSS),
            ..RECV_TEMPL
        }));
        recv!(s, time 1050, Ok(TcpRepr { // retransmit
            control:    TcpControl::Syn,
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            max_seg_size: Some(BASE_MSS),
            ..RECV_TEMPL
        }));
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state(), State::Established);
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        )
    }

    /// One SYN|ACK got lost: the first data starts with a fresh timer and the
    /// whole initial window.
    #[test]
    #[cfg(feature = "socket-tcp-cubic")]
    fn test_a_lost_syn_ack_does_not_slow_the_data() {
        let mut s = socket_syn_received_with_buffer_sizes(16384, 64);
        s.remote_has_sack = true;
        s.set_congestion_control(CongestionControl::Cubic);
        s.congestion_controller.inner_mut().set_mss(1000);
        let window = s.congestion_controller.inner_mut().window();
        let syn_ack = TcpRepr {
            control: TcpControl::Syn,
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            max_seg_size: Some(BASE_MSS),
            sack_permitted: true,
            ..RECV_TEMPL
        };
        recv!(s, time 0, Ok(syn_ack));
        recv!(s, time 1000, Ok(syn_ack));
        send!(
            s,
            time 1020,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
        assert_eq!(s.congestion_controller.inner_mut().window(), window);
        s.send_slice(b"abcdef").unwrap();
        let data = TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &b"abcdef"[..],
            ..RECV_TEMPL
        };
        recv!(s, time 1100, Ok(data));
        recv_nothing!(s, time 2349);
        recv!(s, time 2350, Ok(data));
    }

    /// Every segment goes out twice, and each is answered: the timeout does
    /// not add up from one to the next.
    #[test]
    fn test_answered_retransmits_start_the_timeout_anew() {
        let mut s = sack_socket();
        s.probe_used = true;
        s.timer.set_for_retransmit(Instant::from_millis(1010), Duration::from_millis(990));
        s.rtte.rto = 1000;
        recv!(s, time 2000, Ok(sack_data(0, b"aaa")));
        assert_eq!(s.rtte.rto, 2000);
        recv!(s, time 4000, Ok(sack_data(0, b"aaa")));
        assert_eq!(s.rtte.rto, 4000);
        send!(s, time 4020, sack_ack(3, &[]));
        assert_eq!(s.rtte.rto, 1250);
        // The first answer was lost, the second tells of new data too.
        s.resent_blindly = true;
        send!(s, time 4021, sack_ack(9, &[(3, 6)]));
        assert_eq!(s.rtte.rto, 1250);

        recv!(s, time 4021, Ok(sack_data(9, b"ddd")));

        // Both copies arrived: the way there and back is longer than that.
        s.tail_probe = None;
        send!(s, time 4022, sack_ack(9, &[(0, 3)]));
        assert_eq!(s.rtte.rto, 4000);
        let Timer::Retransmit { expires_at } = s.timer else {
            panic!("{:?}", s.timer);
        };
        assert_eq!(expires_at, Instant::from_millis(8022));
        send!(s, time 4030, sack_ack(12, &[]));
        assert_eq!(s.rtte.rto, 4000);
        // A sample settles it.
        s.rtte.sample(20);
        assert!(!s.rtte.was_early);
    }

    #[test]
    fn test_established_retransmit_for_dup_ack() {
        let mut s = socket_established();
        // Duplicate ACKs do not replace the retransmission timer
        s.send_slice(b"abc").unwrap();
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abc"[..],
            ..RECV_TEMPL
        }));
        // Retransmit timer is on because all data was sent
        assert_eq!(s.tx_buffer.len(), 3);
        // ACK nothing new
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        // Retransmit
        recv!(s, time 4000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abc"[..],
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_established_retransmit_reset_after_ack() {
        let mut s = socket_established();
        s.remote_win_len = 6;
        s.send_slice(b"abcdef").unwrap();
        s.send_slice(b"123456").unwrap();
        s.send_slice(b"ABCDEF").unwrap();
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
        send!(s, time 1005, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        recv!(s, time 1010, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"123456"[..],
            ..RECV_TEMPL
        }));
        send!(s, time 1015, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        recv!(s, time 1020, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"ABCDEF"[..],
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_established_queue_during_retransmission() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"abcdef123456ABCDEF").unwrap();
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        })); // this one is dropped
        recv!(s, time 1005, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"123456"[..],
            ..RECV_TEMPL
        })); // this one is received
        recv!(s, time 1010, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"ABCDEF"[..],
            ..RECV_TEMPL
        })); // also dropped
        recv!(s, time 3000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        })); // retransmission
        send!(s, time 3005, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6 + 6),
            ..SEND_TEMPL
        }); // acknowledgement of both segments
        recv!(s, time 3010, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"ABCDEF"[..],
            ..RECV_TEMPL
        })); // retransmission of only unacknowledged data
    }

    #[test]
    fn test_close_wait_retransmit_reset_after_ack() {
        let mut s = socket_close_wait();
        s.remote_win_len = 6;
        s.send_slice(b"abcdef").unwrap();
        s.send_slice(b"123456").unwrap();
        s.send_slice(b"ABCDEF").unwrap();
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
        send!(s, time 1005, TcpRepr {
            seq_number: REMOTE_SEQ + 1 + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        recv!(s, time 1010, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1 + 1),
            payload:    &b"123456"[..],
            ..RECV_TEMPL
        }));
        send!(s, time 1015, TcpRepr {
            seq_number: REMOTE_SEQ + 1 + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        recv!(s, time 1020, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6 + 6,
            ack_number: Some(REMOTE_SEQ + 1 + 1),
            payload:    &b"ABCDEF"[..],
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_fin_wait_1_retransmit_reset_after_ack() {
        let mut s = socket_established();
        s.remote_win_len = 6;
        s.send_slice(b"abcdef").unwrap();
        s.send_slice(b"123456").unwrap();
        s.send_slice(b"ABCDEF").unwrap();
        s.close();
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
        send!(s, time 1005, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        recv!(s, time 1010, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"123456"[..],
            ..RECV_TEMPL
        }));
        send!(s, time 1015, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        recv!(s, time 1020, Ok(TcpRepr {
            control:    TcpControl::Fin,
            seq_number: LOCAL_SEQ + 1 + 6 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"ABCDEF"[..],
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_fast_retransmit_after_triple_duplicate_ack() {
        let mut s = socket_established();
        s.remote_mss = 3;

        // Normal ACK of previously received segment
        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });

        // Send a long string of text divided into several packets
        // because of previously received "window_len"
        s.send_slice(b"aaaBBBcccDDDeeeFFF").unwrap();

        // This packet is lost
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"aaa"[..],
            ..RECV_TEMPL
        }));

        // These packets arrive
        recv!(s, time 1005, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 3,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"BBB"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 1010, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + (3 * 2),
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"ccc"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 1015, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + (3 * 3),
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"DDD"[..],
            ..RECV_TEMPL
        }));

        // Duplicate ACKs trigger fast rentramsit after 3rd successive one
        send!(s, time 1050, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        send!(s, time 1055, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        send!(s, time 1060, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });

        // Fast retransmit should have triggered
        recv!(s, time 1100, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"aaa"[..],
            ..RECV_TEMPL
        }));

        // Transmission should continue as normal after re-transitting the first segment
        recv!(s, time 1105, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + (3 * 4),
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"eee"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 1110, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + (3 * 5),
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"FFF"[..],
            ..RECV_TEMPL
        }));

        // ACK all received segments
        send!(s, time 1120, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + (3 * 5)),
            ..SEND_TEMPL
        });
    }

    /// WSOS: two segments lost in one window. After the fast retransmit of
    /// the first, the partial ACK resends the second at once (NewReno), with
    /// no further duplicate ACKs and no RTO; the full ACK ends recovery.
    #[test]
    fn test_newreno_partial_ack_retransmits_next_hole() {
        let mut s = socket_established();
        s.remote_mss = 3;
        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        s.send_slice(b"aaaBBBcccDDDeee").unwrap();
        for (i, chunk) in [&b"aaa"[..], b"BBB", b"ccc", b"DDD", b"eee"].iter().enumerate() {
            recv!(s, time 1000 + i as i64, Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 3 * i,
                ack_number: Some(REMOTE_SEQ + 1),
                payload:    chunk,
                ..RECV_TEMPL
            }));
        }
        // "aaa" and "ccc" are lost: BBB, DDD, eee bring three duplicate ACKs.
        for t in [1050, 1051, 1052] {
            send!(s, time t, TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            });
        }
        recv!(s, time 1060, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"aaa"[..],
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 1061);
        // The retransmitted "aaa" fills the first hole: ACK up to "ccc".
        send!(s, time 1070, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6),
            ..SEND_TEMPL
        });
        recv!(s, time 1071, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"ccc"[..],
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 1072);
        assert_eq!(s.recover, Some(LOCAL_SEQ + 1 + 15));
        send!(s, time 1080, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 15),
            ..SEND_TEMPL
        });
        assert_eq!(s.recover, None);
        recv_nothing!(s, time 1081);
    }

    /// WSOS: two segments of eight are lost. The peer reports what it has,
    /// both go out at once, and nothing else is sent again.
    #[test]
    fn test_sack_resends_all_holes() {
        let mut s = sack_socket();
        for i in [2, 3] {
            send!(s, time 1050 + i as i64, sack_ack(0, &[(3, 3 * (i - 1) + 3)]));
        }
        recv_nothing!(s, time 1055);
        // Above six bytes there are more than two segments received.
        send!(s, time 1060, sack_ack(0, &[(18, 24), (3, 12)]));
        recv!(s, time 1061, Ok(sack_data(0, b"aaa")));
        assert_eq!(s.recover, Some(LOCAL_SEQ + 1 + 24));
        recv_nothing!(s, time 1062);
        send!(s, time 1063, sack_ack(0, &[(15, 24), (3, 12)]));
        recv!(s, time 1064, Ok(sack_data(12, b"eee")));
        recv_nothing!(s, time 1065);
        // The first hole is filled: the second is already on its way.
        send!(s, time 1070, sack_ack(12, &[(15, 24)]));
        recv_nothing!(s, time 1071);
        send!(s, time 1072, sack_ack(24, &[]));
        assert_eq!(s.recover, None);
        assert!(s.sack.is_clear());
        recv_nothing!(s, time 1073);
    }

    /// WSOS: the first three segments are lost. They go out at once: five
    /// have left the network. One of them is lost again, and the arrival of
    /// another tells of it before the timer does.
    #[test]
    fn test_sack_resends_as_much_as_arrived() {
        let mut s = sack_socket();
        s.rtte.sample(20);
        send!(s, time 1060, sack_ack(0, &[(9, 24)]));
        recv!(s, time 1061, Ok(sack_data(0, b"aaa")));
        recv!(s, time 1061, Ok(sack_data(3, b"bbb")));
        recv!(s, time 1061, Ok(sack_data(6, b"ccc")));
        recv_nothing!(s, time 1062);
        let late = 1061 + s.rtte.late_after() as i64;
        send!(s, time late - 1, sack_ack(0, &[(6, 24)]));
        recv_nothing!(s, time late - 1);
        send!(s, time late, sack_ack(0, &[(3, 24)]));
        recv!(s, time late, Ok(sack_data(0, b"aaa")));
        recv_nothing!(s, time late + 1);
        send!(s, time late + 20, sack_ack(24, &[]));
        assert_eq!(s.recover, None);
        assert!(s.sack.is_clear());
    }

    /// WSOS: a block half the number space wide compares both ways (audit of
    /// 21 December 2026, С-1): one such ACK stopped the kernel. Every block
    /// is arbitrary: the peer writes it.
    #[test]
    fn test_sack_hostile_blocks() {
        let edges = [0, 1, 3, 12, 24, 25, 1000, 1 << 31, 1 << 30, (1 << 31) - 1, (1 << 31) + 1, u32::MAX];
        for start in edges {
            for width in edges {
                for data in [false, true] {
                    let mut s = if data { sack_socket() } else { socket_established() };
                    s.remote_has_sack = true;
                    let acked = (LOCAL_SEQ + 1).0 as u32;
                    let left = acked.wrapping_add(start);
                    let mut repr = sack_ack(0, &[(3, 9)]);
                    repr.sack_ranges[1] = Some((left, left.wrapping_add(width)));
                    for t in 0..3 {
                        send!(s, time 1050 + t, repr);
                    }
                    assert!(s.sack.received() <= 21);
                }
            }
        }
    }

    /// WSOS: after a timeout only what the peer lacks is sent again; after
    /// the second one in a row its reports are no longer relied on.
    #[test]
    fn test_sack_timeout() {
        let mut s = sack_socket();
        send!(s, time 1050, sack_ack(0, &[(3, 9)]));
        recv_nothing!(s, time 1060);
        s.probe_used = true;
        s.timer.set_for_retransmit(Instant::from_millis(1060), Duration::from_millis(200));
        recv!(s, time 1270, Ok(sack_data(0, b"aaa")));
        for (i, part) in [b"ddd", b"eee", b"fff", b"ggg", b"hhh"].iter().enumerate() {
            recv!(s, time 1271, Ok(sack_data(9 + 3 * i, *part)));
        }
        recv_nothing!(s, time 1280);
        recv!(s, time 9000, Ok(sack_data(0, b"aaa")));
        assert!(s.sack.is_clear());
        recv!(s, time 9001, Ok(sack_data(3, b"bbb")));
    }

    /// The round trip is measured by a SACK too: with a hole below, no other
    /// ACK would tell it before a retransmission, and the timeout would stay
    /// backed off, the running one included.
    #[test]
    fn test_sack_gives_round_trip() {
        let mut s = sack_socket();
        send!(s, time 1100, sack_ack(3, &[]));
        let backed_off = |s: &mut TestSocket| {
            s.rtte.rto = RTTE_MAX_RTO;
            s.probe_used = true;
            s.probe_armed = false;
            s.timer
                .set_for_retransmit(Instant::from_millis(1101), Duration::from_millis(RTTE_MAX_RTO as _));
        };
        s.send_slice(b"iii").unwrap();
        recv!(s, time 1101, Ok(sack_data(24, b"iii")));
        backed_off(&mut s);
        // Another segment is reported: it is not the one measured.
        send!(s, time 1150, sack_ack(3, &[(6, 9)]));
        assert_eq!(s.rtte.rto, RTTE_MAX_RTO);
        send!(s, time 1201, sack_ack(3, &[(24, 27), (6, 9)]));
        assert!(s.rtte.rto < 1000, "{}", s.rtte.rto);
        let Timer::Retransmit { expires_at } = s.timer else {
            panic!("{:?}", s.timer);
        };
        assert_eq!(expires_at, Instant::from_millis(1201 + s.rtte.rto as i64));

        // After a retransmission it is not known which copy arrived.
        backed_off(&mut s);
        s.rtte.timestamp = Some((Instant::from_millis(1101), LOCAL_SEQ + 1 + 27));
        s.rtte.on_retransmit();
        send!(s, time 1202, sack_ack(3, &[(24, 27), (6, 12)]));
        assert_eq!(s.rtte.rto, RTTE_MAX_RTO);
    }

    /// Eight segments of three bytes in flight to a peer with SACK.
    fn sack_socket() -> TestSocket {
        let mut s = socket_established();
        s.remote_mss = 3;
        s.remote_has_sack = true;
        send!(s, time 0, sack_ack(0, &[]));
        s.send_slice(b"aaabbbcccdddeeefffggghhh").unwrap();
        for i in 0..8 {
            s.cx.set_now(Instant::from_millis(1000 + i));
            let _ = s.socket.dispatch(&mut s.cx, |_, _, _| Ok::<_, ()>(()));
        }
        assert_eq!(s.flight_size(), 24);
        s
    }

    fn sack_ack(ack: usize, received: &[(usize, usize)]) -> TcpRepr<'static> {
        let at = |n: usize| (LOCAL_SEQ + 1 + n).0 as u32;
        let mut sack_ranges = [None; 3];
        for (to, &(a, b)) in sack_ranges.iter_mut().zip(received) {
            *to = Some((at(a), at(b)));
        }
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + ack),
            sack_ranges,
            ..SEND_TEMPL
        }
    }

    fn sack_data(at: usize, payload: &[u8]) -> TcpRepr<'_> {
        TcpRepr {
            seq_number: LOCAL_SEQ + 1 + at,
            ack_number: Some(REMOTE_SEQ + 1),
            payload,
            ..RECV_TEMPL
        }
    }

    /// WSOS: the device refuses the fast retransmit (queue full). The
    /// retransmit stays pending and goes out on the next dispatch, instead of
    /// being forgotten with the timer already idle.
    #[test]
    fn test_fast_retransmit_survives_full_device() {
        let mut s = socket_established();
        s.remote_mss = 3;
        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        s.send_slice(b"aaaBBBcccDDD").unwrap();
        for (i, chunk) in [&b"aaa"[..], b"BBB", b"ccc", b"DDD"].iter().enumerate() {
            recv!(s, time 1000 + i as i64, Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 3 * i,
                ack_number: Some(REMOTE_SEQ + 1),
                payload:    chunk,
                ..RECV_TEMPL
            }));
        }
        for t in [1050, 1051, 1052] {
            send!(s, time t, TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            });
        }
        // The device queue is full: the retransmit is not sent.
        s.cx.set_now(Instant::from_millis(1060));
        let result = s.socket.dispatch(&mut s.cx, |_, _, _| Err(()));
        assert!(result.is_err());
        assert!(s.pending_fast_retransmit);
        recv!(s, time 1061, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"aaa"[..],
            ..RECV_TEMPL
        }));
        assert!(!s.pending_fast_retransmit);
        assert!(s.timer.is_retransmit());
    }

    /// WSOS: the tail of the window is lost and no ACK comes back. The loss
    /// probe resends from the last ACK after 2·SRTT (at least 10 ms), not
    /// after the RTO; a second silence waits for the full RTO.
    #[test]
    fn test_loss_probe_resends_lost_tail() {
        let mut s = socket_established();
        s.remote_mss = 3;
        // One RTT sample of 2 ms.
        s.send_slice(b"xxx").unwrap();
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"xxx"[..],
            ..RECV_TEMPL
        }));
        send!(s, time 2, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 3),
            ..SEND_TEMPL
        });
        // Three segments, all lost.
        s.send_slice(b"aaaBBBccc").unwrap();
        for (i, chunk) in [&b"aaa"[..], b"BBB", b"ccc"].iter().enumerate() {
            recv!(s, time 10, Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 3 + 3 * i,
                ack_number: Some(REMOTE_SEQ + 1),
                payload:    chunk,
                ..RECV_TEMPL
            }));
        }
        recv_nothing!(s, time 19);
        // 10 ms later: the probe resends from the last ACK.
        recv!(s, time 20, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 3,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"aaa"[..],
            ..RECV_TEMPL
        }));
        assert!(s.probe_used);
        // Go-back-N: the rest of the lost tail follows.
        for (i, chunk) in [&b"BBB"[..], b"ccc"].iter().enumerate() {
            recv!(s, time 20, Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6 + 3 * i,
                ack_number: Some(REMOTE_SEQ + 1),
                payload:    chunk,
                ..RECV_TEMPL
            }));
        }
        // No answer again: the next retransmission waits for the RTO.
        recv_nothing!(s, time 60);
        // An ACK of new data starts a new episode.
        send!(s, time 100, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6),
            ..SEND_TEMPL
        });
        assert!(!s.probe_used);
    }

    /// Eight segments in flight, no answer: a loss probe is to go out at 1020.
    fn silent_socket() -> TestSocket {
        let mut s = sack_socket();
        s.set_congestion_control(CongestionControl::Cubic);
        s.congestion_controller.inner_mut().set_mss(3);
        s.rtte.sample(2);
        s.arm_retransmit(Instant::from_millis(1010));
        assert!(s.probe_armed);
        s
    }

    fn window(s: &TestSocket) -> usize {
        s.congestion_controller.inner().window()
    }

    /// WSOS: a segment resent though it was only late: the next one that late
    /// is waited for. A new connection starts anew.
    #[test]
    fn test_reordering_is_learned() {
        let mut s = socket_established();
        s.remote_mss = 3;
        s.remote_has_sack = true;
        send!(s, time 0, sack_ack(0, &[]));
        s.send_slice(&[7; 60]).unwrap();
        for i in 0..20 {
            s.cx.set_now(Instant::from_millis(1000 + i));
            let _ = s.socket.dispatch(&mut s.cx, |_, _, _| Ok::<_, ()>(()));
        }
        // Three segments overtook the first one: resent.
        send!(s, time 1050, sack_ack(0, &[(3, 12)]));
        recv!(s, time 1050, Ok(sack_data(0, &[7; 3])));
        // The late one arrives, then the copy.
        send!(s, time 1051, sack_ack(12, &[]));
        send!(s, time 1052, sack_ack(12, &[(0, 3)]));
        assert_eq!(s.reordering, 4);
        s.recover = None;
        s.sack.finish();
        // Three again: not a loss. Five are.
        send!(s, time 1053, sack_ack(12, &[(15, 24)]));
        recv_nothing!(s, time 1053);
        send!(s, time 1054, sack_ack(12, &[(15, 30)]));
        recv!(s, time 1054, Ok(sack_data(12, &[7; 3])));
        s.reset();
        assert_eq!(s.reordering, 2);
    }

    /// WSOS: a peer with SACK is asked with the last segment alone; its report
    /// shows the holes, and only then the window goes down.
    #[cfg(feature = "socket-tcp-cubic")]
    #[test]
    fn test_loss_probe_finds_the_holes() {
        let mut s = silent_socket();
        let before = window(&s);
        recv_nothing!(s, time 1019);
        recv!(s, time 1020, Ok(sack_data(21, b"hhh")));
        recv_nothing!(s, time 1021);
        assert_eq!(window(&s), before);
        assert_eq!(s.flight_size(), 24);
        // Two segments below the probe are lost: too few for three duplicates.
        send!(s, time 1022, sack_ack(15, &[(21, 24)]));
        let grown = window(&s);
        recv!(s, time 1022, Ok(sack_data(15, b"fff")));
        assert!(window(&s) < grown);
        recv_nothing!(s, time 1022);
        send!(s, time 1024, sack_ack(18, &[(21, 24)]));
        recv!(s, time 1024, Ok(sack_data(18, b"ggg")));
        recv_nothing!(s, time 1024);
        send!(s, time 1026, sack_ack(24, &[]));
        assert!(s.recover.is_none() && s.tail_probe.is_none());
    }

    /// The probe is lost too: after as long again everything is resent.
    #[cfg(feature = "socket-tcp-cubic")]
    #[test]
    fn test_loss_probe_is_lost() {
        let mut s = silent_socket();
        let before = window(&s);
        recv!(s, time 1020, Ok(sack_data(21, b"hhh")));
        recv_nothing!(s, time 1029);
        for (i, part) in [b"aaa", b"bbb", b"ccc"].iter().enumerate() {
            recv!(s, time 1030, Ok(sack_data(3 * i, *part)));
        }
        assert!(s.probe_used && s.tail_probe.is_none());
        assert!(window(&s) < before + 9);
    }

    /// The answer was only late: nothing goes out twice but the probe, and the
    /// window stays.
    #[cfg(feature = "socket-tcp-cubic")]
    #[test]
    fn test_loss_probe_for_a_late_answer() {
        let mut s = silent_socket();
        let before = window(&s);
        recv!(s, time 1020, Ok(sack_data(21, b"hhh")));
        send!(s, time 1021, sack_ack(24, &[]));
        assert!(s.tail_probe.is_some(), "not known yet which copy arrived");
        s.send_slice(b"iii").unwrap();
        recv!(s, time 1022, Ok(sack_data(24, b"iii")));
        // The second copy is reported (RFC 2883).
        send!(s, time 1023, sack_ack(24, &[(21, 24)]));
        assert!(s.tail_probe.is_none());
        send!(s, time 1024, sack_ack(27, &[]));
        assert!(window(&s) >= before);
    }

    /// The probe itself filled the only hole: a loss, though nothing else
    /// tells of it.
    #[cfg(feature = "socket-tcp-cubic")]
    #[test]
    fn test_loss_probe_repairs_the_loss() {
        let mut s = silent_socket();
        recv!(s, time 1020, Ok(sack_data(21, b"hhh")));
        send!(s, time 1022, sack_ack(24, &[]));
        let before = window(&s);
        s.send_slice(b"iii").unwrap();
        recv!(s, time 1023, Ok(sack_data(24, b"iii")));
        send!(s, time 1025, sack_ack(27, &[]));
        assert!(s.tail_probe.is_none());
        send!(s, time 1026, sack_ack(27, &[]));
        assert!(window(&s) < before, "{} {before}", window(&s));
    }

    /// One segment in flight, sent at 1000, the round trip takes 2 ms.
    fn lone_segment() -> TestSocket {
        let mut s = socket_established();
        s.remote_mss = 3;
        s.remote_has_sack = true;
        s.rtte.sample(2);
        s.send_slice(b"aaa").unwrap();
        recv!(s, time 1000, Ok(sack_data(0, b"aaa")));
        assert!(s.probe_armed);
        s
    }

    /// A short response is lost: it goes out again after the time the peer may
    /// hold back its ACK, not after the RTO. Once: then the RTO.
    #[test]
    fn test_lone_segment_is_probed() {
        let mut s = lone_segment();
        recv_nothing!(s, time 1059);
        recv!(s, time 1060, Ok(sack_data(0, b"aaa")));
        recv_nothing!(s, time 1259);
        recv!(s, time 1260, Ok(sack_data(0, b"aaa")));
    }

    /// The peer only held its ACK back: next time it gets longer.
    #[test]
    fn test_lone_segment_learns_the_delay() {
        let mut s = lone_segment();
        recv!(s, time 1060, Ok(sack_data(0, b"aaa")));
        send!(s, time 1061, sack_ack(3, &[(0, 3)]));
        assert!(s.tail_probe.is_none());
        s.send_slice(b"bbb").unwrap();
        recv!(s, time 1100, Ok(sack_data(3, b"bbb")));
        recv_nothing!(s, time 1209);
        recv!(s, time 1210, Ok(sack_data(3, b"bbb")));
        s.reset();
        assert_eq!(s.peer_ack_delay, PEER_ACK_DELAY_MS);
    }

    /// A peer that cannot report a copy waits for the RTO, as before.
    #[test]
    fn test_lone_segment_without_sack() {
        let mut s = lone_segment();
        s.remote_has_sack = false;
        s.arm_retransmit(Instant::from_millis(1000));
        assert!(!s.probe_armed);
        recv_nothing!(s, time 1199);
    }

    /// More segments follow: the delay no longer counts.
    #[test]
    fn test_lone_segment_gets_company() {
        let mut s = lone_segment();
        s.send_slice(b"bbbccc").unwrap();
        recv!(s, time 1001, Ok(sack_data(3, b"bbb")));
        recv!(s, time 1001, Ok(sack_data(6, b"ccc")));
        recv_nothing!(s, time 1010);
        recv!(s, time 1011, Ok(sack_data(6, b"ccc")));
    }

    /// New data, if there is any, asks as well and is never a waste. The full
    /// congestion window does not hold it.
    #[cfg(feature = "socket-tcp-cubic")]
    #[test]
    fn test_loss_probe_takes_new_data() {
        let mut s = silent_socket();
        s.send_slice(b"iiijjj").unwrap();
        s.congestion_controller.inner_mut().on_rto(Instant::from_millis(1010), 24);
        recv_nothing!(s, time 1019);
        // The device is full: the probe is not forgotten.
        s.cx.set_now(Instant::from_millis(1020));
        assert!(s.socket.dispatch(&mut s.cx, |_, _, _| Err(())).is_err());
        recv!(s, time 1020, Ok(sack_data(24, b"iii")));
        recv_nothing!(s, time 1020);
        assert!(s.tail_probe.is_some_and(|p| !p.again));
    }

    /// WSOS: a little room in the window waits for the next ACK, but never
    /// with too little in the network, in recovery or at the end of the data.
    #[cfg(all(feature = "segmentation-offload", feature = "socket-tcp-cubic"))]
    #[test]
    fn test_waits_for_a_whole_frame() {
        let (interface, _, _) = crate::tests::segmentation_offload::setup_segmenting(crate::phy::Medium::Ip);
        let mut s = TestSocket {
            cx: interface.inner,
            ..sack_socket()
        };
        s.set_congestion_control(CongestionControl::Cubic);
        s.congestion_controller.inner_mut().set_mss(3);
        let window = window(&s);
        assert_eq!(window, 30);
        let waits = |s: &TestSocket, room, want| s.waits_for_frame(&s.cx, room, want, 3);
        assert!(waits(&s, 6, 100));
        assert!(!waits(&s, 10, 100), "a third of the window");
        assert!(!waits(&s, 6, 6), "the end of the data");
        s.recover = Some(LOCAL_SEQ + 1 + 24);
        assert!(!waits(&s, 6, 100), "recovery");
        s.recover = None;
        s.remote_last_seq = s.local_seq_no + 15;
        assert!(!waits(&s, 6, 100), "half of the window is in the network");
        let plain = sack_socket();
        assert!(!plain.waits_for_frame(&plain.cx, 6, 100, 3), "the device does not cut frames");
    }

    #[test]
    fn test_fast_retransmit_duplicate_detection_with_data() {
        let mut s = socket_established();

        s.send_slice(b"abc").unwrap(); // This is lost
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abc"[..],
            ..RECV_TEMPL
        }));

        // Normal ACK of previously received segment
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        // First duplicate
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        // Second duplicate
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );

        assert_eq!(s.local_rx_dup_acks, 2, "duplicate ACK counter is not set");

        // This packet has content, hence should not be detected
        // as a duplicate ACK and should reset the duplicate ACK count
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"xxxxxx"[..],
                ..SEND_TEMPL
            }
        );

        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 3,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 58,
                ..RECV_TEMPL
            }]
        );

        assert_eq!(
            s.local_rx_dup_acks, 0,
            "duplicate ACK counter is not reset when receiving data"
        );
    }

    #[test]
    fn test_fast_retransmit_duplicate_detection_with_window_update() {
        let mut s = socket_established();

        s.send_slice(b"abc").unwrap(); // This is lost
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abc"[..],
            ..RECV_TEMPL
        }));

        // Normal ACK of previously received segment
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        // First duplicate
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        // Second duplicate
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );

        assert_eq!(s.local_rx_dup_acks, 2, "duplicate ACK counter is not set");

        // This packet has a window update, hence should not be detected
        // as a duplicate ACK and should reset the duplicate ACK count
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 400,
                ..SEND_TEMPL
            }
        );

        assert_eq!(
            s.local_rx_dup_acks, 0,
            "duplicate ACK counter is not reset when receiving a window update"
        );
    }

    #[test]
    fn test_fast_retransmit_duplicate_detection() {
        let mut s = socket_established();
        s.remote_mss = 6;

        // Normal ACK of previously received segment
        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });

        // First duplicate, should not be counted as there is nothing to resend
        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });

        assert_eq!(
            s.local_rx_dup_acks, 0,
            "duplicate ACK counter is set but wound not transmit data"
        );

        // Send a long string of text divided into several packets
        // because of small remote_mss
        s.send_slice(b"xxxxxxyyyyyywwwwwwzzzzzz").unwrap();

        // This packet is reordered in network
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"xxxxxx"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 1005, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"yyyyyy"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 1010, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + (6 * 2),
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"wwwwww"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 1015, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + (6 * 3),
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"zzzzzz"[..],
            ..RECV_TEMPL
        }));

        // First duplicate ACK
        send!(s, time 1050, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        // Second duplicate ACK
        send!(s, time 1055, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        // Reordered packet arrives which should reset duplicate ACK count
        send!(s, time 1060, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + (6 * 3)),
            ..SEND_TEMPL
        });

        assert_eq!(
            s.local_rx_dup_acks, 0,
            "duplicate ACK counter is not reset when receiving ACK which updates send window"
        );

        // ACK all received segments
        send!(s, time 1120, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + (6 * 4)),
            ..SEND_TEMPL
        });
    }

    #[test]
    fn test_fast_retransmit_dup_acks_counter() {
        let mut s = socket_established();

        s.send_slice(b"abc").unwrap(); // This is lost
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abc"[..],
            ..RECV_TEMPL
        }));

        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });

        // A lot of retransmits happen here
        s.local_rx_dup_acks = u8::MAX - 1;

        // Send 3 more ACKs, which could overflow local_rx_dup_acks,
        // but intended behaviour is that we saturate the bounds
        // of local_rx_dup_acks
        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        assert_eq!(
            s.local_rx_dup_acks,
            u8::MAX,
            "duplicate ACK count should not overflow but saturate"
        );
    }

    #[test]
    fn test_fast_retransmit_zero_window() {
        let mut s = socket_established();

        send!(s, time 1000, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });

        s.send_slice(b"abc").unwrap();

        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abc"[..],
            ..RECV_TEMPL
        }));

        // 3 dup acks
        send!(s, time 1050, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        send!(s, time 1050, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        send!(s, time 1050, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            window_len: 0, // boom
            ..SEND_TEMPL
        });

        // even though we're in "fast retransmit", we shouldn't
        // force-send anything because the remote's window is full.
        recv_nothing!(s);
    }

    #[test]
    fn test_retransmit_exponential_backoff() {
        let mut s = socket_established();
        s.send_slice(b"abcdef").unwrap();
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));

        let expected_retransmission_instant = s.rtte.retransmission_timeout().total_millis() as i64;
        recv_nothing!(s, time expected_retransmission_instant - 1);
        recv!(s, time expected_retransmission_instant, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));

        // "current time" is expected_retransmission_instant, and we want to wait 2 * retransmission timeout
        let expected_retransmission_instant = 3 * expected_retransmission_instant;

        recv_nothing!(s, time expected_retransmission_instant - 1);
        recv!(s, time expected_retransmission_instant, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_data_retransmit_ack_more_than_expected() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"aaaaaabbbbbbcccccc").unwrap();

        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"aaaaaa"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"bbbbbb"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 12,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"cccccc"[..],
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 0);

        recv_nothing!(s, time 50);

        // retransmit timer expires, we want to retransmit all 3 packets
        // but we only manage to retransmit 2 (due to e.g. lack of device buffer space)
        assert!(s.timer.is_retransmit());
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"aaaaaa"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"bbbbbb"[..],
            ..RECV_TEMPL
        }));

        // ack first packet.
        send!(
            s,
            time 3000,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6),
                ..SEND_TEMPL
            }
        );

        // this should keep retransmit timer on, because there's
        // still unacked data.
        assert!(s.timer.is_retransmit());

        // ack all three packets.
        // This might confuse the TCP stack because after the retransmit
        // it "thinks" the 3rd packet hasn't been transmitted yet, but it is getting acked.
        send!(
            s,
            time 3000,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 18),
                ..SEND_TEMPL
            }
        );

        // this should exit retransmit mode.
        assert!(!s.timer.is_retransmit());
        // and consider all data ACKed.
        assert!(s.tx_buffer.is_empty());
        recv_nothing!(s, time 5000);
    }

    #[test]
    fn test_retransmit_fin() {
        let mut s = socket_established();
        s.close();
        recv!(s, time 0, Ok(TcpRepr {
            control: TcpControl::Fin,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        }));

        recv_nothing!(s, time 999);
        recv!(s, time 1000, Ok(TcpRepr {
            control: TcpControl::Fin,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_retransmit_fin_wait() {
        let mut s = socket_fin_wait_1();
        // we send FIN
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            }]
        );
        // remote also sends FIN, does NOT ack ours.
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        // we ack it
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::None,
                seq_number: LOCAL_SEQ + 2,
                ack_number: Some(REMOTE_SEQ + 2),
                ..RECV_TEMPL
            }]
        );

        // we haven't got an ACK for our FIN, we should retransmit.
        recv_nothing!(s, time 999);
        recv!(
            s,
            time 1000,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 2),
                ..RECV_TEMPL
            }]
        );
        recv_nothing!(s, time 2999);
        recv!(
            s,
            time 3000,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 2),
                ..RECV_TEMPL
            }]
        );
    }

    // =========================================================================================//
    // Tests for window management.
    // =========================================================================================//

    #[test]
    fn test_maximum_segment_size() {
        let mut s = socket_listen();
        s.tx_buffer = SocketBuffer::new(vec![0; 32767]);
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                max_seg_size: Some(1000),
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 32767,
                ..SEND_TEMPL
            }
        );
        s.send_slice(&[0; 1200][..]).unwrap();
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &[0; 1000][..],
                ..RECV_TEMPL
            })
        );
    }

    /// WSOS: the first frames of a far connection are small, the window grows
    /// them; next door the size is the device's.
    #[cfg(all(feature = "segmentation-offload", feature = "socket-tcp-cubic"))]
    #[test]
    fn test_frame_follows_the_rate() {
        let mut s = socket_established();
        s.set_congestion_control(CongestionControl::Cubic);
        assert_eq!(s.frame_for_rate(1410), usize::MAX, "no measurement yet");
        s.rtte.sample(1);
        assert_eq!(s.frame_for_rate(1410), usize::MAX);
        s.rtte = RttEstimator::default();
        s.rtte.sample(20);
        assert_eq!(s.frame_for_rate(1410), 2 * 1410);
        s.rtte = RttEstimator::default();
        s.rtte.sample(2);
        let window = s.congestion_controller.inner().window();
        assert_eq!(s.frame_for_rate(100), (window + 4096) / 100 * 100);
        // A queue made the round trip long; the path itself is next door.
        s.rtte.min_rtt = 1;
        s.rtte.srtt = 20;
        assert_eq!(s.frame_for_rate(1410), usize::MAX);
    }

    #[cfg(feature = "segmentation-offload")]
    #[test]
    fn test_segmentation_offload() {
        use crate::tests::segmentation_offload::MAX_SEGMENTABLE_SIZE;
        use crate::wire;

        let (interface, _, _) =
            crate::tests::segmentation_offload::setup_segmenting(crate::phy::Medium::Ip);
        let mut s = TestSocket {
            cx: interface.inner,
            ..socket_listen()
        };
        s.set_congestion_control(CongestionControl::None);
        s.tx_buffer = SocketBuffer::new(vec![0; 2 * MAX_SEGMENTABLE_SIZE]);

        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                window_scale: Some(2),
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: u16::MAX,
                ..SEND_TEMPL
            }
        );

        s.send_slice(&[0; 2 * MAX_SEGMENTABLE_SIZE][..]).unwrap();

        // We want to ensure that the size of the unsegmented packets exceed the
        // maximum allowed by the length field in the IP headers to check if the
        // relevant code incorrectly assumes that the length fits into the
        // field.
        let ip_header_len = match s.local_endpoint().unwrap().addr {
            #[cfg(feature = "proto-ipv4")]
            IpAddress::Ipv4(_) => {
                assert!(MAX_SEGMENTABLE_SIZE > usize::from(u16::MAX));
                wire::IPV4_HEADER_LEN
            }
            #[cfg(feature = "proto-ipv6")]
            IpAddress::Ipv6(_) => {
                assert!(MAX_SEGMENTABLE_SIZE - wire::IPV6_HEADER_LEN > usize::from(u16::MAX));
                wire::IPV6_HEADER_LEN
            }
        };
        // WSOS: whole segments only; the SYN announced no MSS.
        let room = MAX_SEGMENTABLE_SIZE - ip_header_len - TCP_HEADER_LEN;
        let payload = vec![0; room - room % DEFAULT_MSS];
        assert!(
            payload.len() > usize::from(BASE_MSS),
            "the payload is not large enough to require segmentation!"
        );

        for frame in 0..2 {
            recv!(
                s,
                time 0,
                Ok(TcpRepr {
                    control: TcpControl::Psh,
                    seq_number: LOCAL_SEQ + frame * payload.len() + 1,
                    ack_number: Some(REMOTE_SEQ + 1),
                    payload: payload.as_slice(),
                    ..RECV_TEMPL
                }),
                exact
            );
        }
        recv_nothing!(s);
    }

    #[test]
    fn test_recv_out_of_recv_win() {
        let mut s = socket_established();
        s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
        s.remote_mss = 32;
        s.peer_mss = 32;

        // No ACKs are sent due to the ACK delay.
        send!(
            s,
            TcpRepr {
                control: TcpControl::Psh,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &[0; 32],
                ..SEND_TEMPL
            }
        );
        recv_nothing!(s);

        // RMSS+1 bytes of data has been received, so ACK is sent without delay.
        send!(
            s,
            TcpRepr {
                control: TcpControl::Psh,
                seq_number: REMOTE_SEQ + 33,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &[0; 1],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 34),
                window_len: 31,
                ..RECV_TEMPL
            })
        );

        // This frees up a byte in the receive buffer. However, the remote shouldn't be aware of
        // this since no ACKs are sent.
        s.recv_slice(&mut [0; 1]).unwrap();
        recv_nothing!(s);

        // Now, if the remote wants to send one byte outside of the receive window that we
        // previously advertised, it should not succeed.
        send!(
            s,
            TcpRepr {
                control: TcpControl::Psh,
                seq_number: REMOTE_SEQ + 34,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &[0; 32],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 65),
                window_len: 1, // The last byte isn't accepted.
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_close_wait_no_window_update() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &[1, 2, 3, 4],
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::CloseWait);

        // we ack the FIN, with the reduced window size.
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 6),
                window_len: 60,
                ..RECV_TEMPL
            })
        );

        let rx_buf = &mut [0; 32];
        assert_eq!(s.recv_slice(rx_buf), Ok(4));

        // check that we do NOT send a window update even if it has changed.
        recv_nothing!(s);
    }

    #[test]
    fn test_time_wait_no_window_update() {
        let mut s = socket_fin_wait_2();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 2),
                payload: &[1, 2, 3, 4],
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::TimeWait);

        // we ack the FIN, with the reduced window size.
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 2,
                ack_number: Some(REMOTE_SEQ + 6),
                window_len: 60,
                ..RECV_TEMPL
            })
        );

        let rx_buf = &mut [0; 32];
        assert_eq!(s.recv_slice(rx_buf), Ok(4));

        // check that we do NOT send a window update even if it has changed.
        recv_nothing!(s);
    }

    // =========================================================================================//
    // Tests for flow control.
    // =========================================================================================//

    #[test]
    fn test_psh_transmit() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"abcdef").unwrap();
        s.send_slice(b"123456").unwrap();
        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::None,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }), exact);
        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::Psh,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"123456"[..],
            ..RECV_TEMPL
        }), exact);
    }

    #[test]
    fn test_psh_receive() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Psh,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 58,
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_zero_window_ack() {
        let mut s = socket_established();
        s.rx_buffer = SocketBuffer::new(vec![0; 6]);
        s.assembler = Assembler::new();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 0,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 6,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"123456"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 0,
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_zero_window_ack_not_rate_limited() {
        let mut s = socket_established();
        s.rx_buffer = SocketBuffer::new(vec![0; 6]);
        s.assembler = Assembler::new();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 0,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 6,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"123456"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 0,
                ..RECV_TEMPL
            })
        );
        // The remote retransmits into the zero window again within a second,
        // e.g. because the ACK above was lost. The ACK must not be withheld by
        // challenge ACK rate limiting: it is the remote's only way to learn
        // the window state, and a data segment cannot cause an ACK loop.
        send!(
            s,
            time 100,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 6,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"123456"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 0,
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_zero_window_fin() {
        let mut s = socket_established();
        s.rx_buffer = SocketBuffer::new(vec![0; 6]);
        s.assembler = Assembler::new();
        s.ack_delay = None;

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 0,
                ..RECV_TEMPL
            }]
        );

        // Even though the sequence space for the FIN itself is outside the window,
        // it is not data, so FIN must be accepted when window full.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 6,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &[],
                control: TcpControl::Fin,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::CloseWait);

        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 7),
                window_len: 0,
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_zero_window_ack_on_window_growth() {
        let mut s = socket_established();
        s.rx_buffer = SocketBuffer::new(vec![0; 6]);
        s.assembler = Assembler::new();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 0,
                ..RECV_TEMPL
            }]
        );
        recv_nothing!(s, time 0);
        s.recv(|buffer| {
            assert_eq!(&buffer[..3], b"abc");
            (3, ())
        })
        .unwrap();
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 6),
            window_len: 3,
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 0);
        s.recv(|buffer| {
            assert_eq!(buffer, b"def");
            (buffer.len(), ())
        })
        .unwrap();
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 6),
            window_len: 6,
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_window_update_with_delay_ack() {
        let mut s = socket_established_with_buffer_sizes(6, 6);
        s.ack_delay = Some(Duration::from_millis(10));

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );

        recv_nothing!(s, time 5);

        s.recv(|buffer| {
            assert_eq!(&buffer[..2], b"ab");
            (2, ())
        })
        .unwrap();
        recv!(
            s,
            time 5,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 2,
                ..RECV_TEMPL
            })
        );

        s.recv(|buffer| {
            assert_eq!(&buffer[..1], b"c");
            (1, ())
        })
        .unwrap();
        recv_nothing!(s, time 5);

        s.recv(|buffer| {
            assert_eq!(&buffer[..1], b"d");
            (1, ())
        })
        .unwrap();
        recv!(
            s,
            time 5,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 4,
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_fill_peer_window() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"abcdef123456!@#$%^").unwrap();
        recv!(
            s,
            [
                TcpRepr {
                    seq_number: LOCAL_SEQ + 1,
                    ack_number: Some(REMOTE_SEQ + 1),
                    payload: &b"abcdef"[..],
                    ..RECV_TEMPL
                },
                TcpRepr {
                    seq_number: LOCAL_SEQ + 1 + 6,
                    ack_number: Some(REMOTE_SEQ + 1),
                    payload: &b"123456"[..],
                    ..RECV_TEMPL
                },
                TcpRepr {
                    seq_number: LOCAL_SEQ + 1 + 6 + 6,
                    ack_number: Some(REMOTE_SEQ + 1),
                    payload: &b"!@#$%^"[..],
                    ..RECV_TEMPL
                }
            ]
        );
    }

    #[test]
    fn test_announce_window_after_read() {
        let mut s = socket_established();
        s.rx_buffer = SocketBuffer::new(vec![0; 6]);
        s.assembler = Assembler::new();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 3),
                window_len: 3,
                ..RECV_TEMPL
            }]
        );
        // Test that `dispatch` updates `remote_last_win`
        assert_eq!(s.remote_last_win, s.rx_buffer.window() as u16);
        s.recv(|buffer| (buffer.len(), ())).unwrap();
        assert!(s.window_to_update());
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 3),
                window_len: 6,
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.remote_last_win, s.rx_buffer.window() as u16);
        // Provoke immediate ACK to test that `process` updates `remote_last_win`
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 6,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"def"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 3),
                window_len: 6,
                ..RECV_TEMPL
            })
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 3,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 9),
                window_len: 0,
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.remote_last_win, s.rx_buffer.window() as u16);
        s.recv(|buffer| (buffer.len(), ())).unwrap();
        assert!(s.window_to_update());
    }

    // =========================================================================================//
    // Tests for zero-window probes.
    // =========================================================================================//

    #[test]
    fn test_zero_window_probe_enter_on_win_update() {
        let mut s = socket_established();

        assert!(!s.timer.is_zero_window_probe());

        s.send_slice(b"abcdef123456!@#$%^").unwrap();

        assert!(!s.timer.is_zero_window_probe());

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        assert!(s.timer.is_zero_window_probe());
    }

    #[test]
    fn test_zero_window_probe_enter_on_send() {
        let mut s = socket_established();

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        assert!(!s.timer.is_zero_window_probe());

        s.send_slice(b"abcdef123456!@#$%^").unwrap();

        assert!(s.timer.is_zero_window_probe());
    }

    #[test]
    fn test_zero_window_probe_exit() {
        let mut s = socket_established();

        s.send_slice(b"abcdef123456!@#$%^").unwrap();

        assert!(!s.timer.is_zero_window_probe());

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        assert!(s.timer.is_zero_window_probe());

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 6,
                ..SEND_TEMPL
            }
        );

        assert!(!s.timer.is_zero_window_probe());
    }

    #[test]
    fn test_zero_window_probe_exit_ack() {
        let mut s = socket_established();

        s.send_slice(b"abcdef123456!@#$%^").unwrap();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        recv!(
            s,
            time 1000,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"a"[..],
                ..RECV_TEMPL
            }]
        );

        send!(
            s,
            time 1010,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 2),
                window_len: 6,
                ..SEND_TEMPL
            }
        );

        recv!(
            s,
            time 1010,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 2,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"bcdef1"[..],
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    #[cfg(feature = "socket-tcp-reno")]
    fn test_zero_window_probe_not_capped_by_cwnd() {
        let mut s = socket_established_with_buffer_sizes(8192, 64);
        s.set_congestion_control(CongestionControl::Reno);
        s.remote_win_len = 65535;
        s.remote_mss = 1024;

        let data = [b'x'; 4096];
        s.send_slice(&data[..]).unwrap();

        // Reno's initial cwnd is 2048: two segments fill the congestion window
        // exactly, leaving cwnd_remaining() == 0.
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &data[..1024],
            ..RECV_TEMPL
        }));
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 1024,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &data[..1024],
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 0);

        // The remote closes its window without acknowledging anything new, so
        // no congestion window space is freed either.
        send!(s, time 10, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            window_len: 0,
            ..SEND_TEMPL
        });

        // Arm the probe timer. (Set directly because the ACK above carries no
        // new data; in real traffic this state is reached e.g. when the
        // controller shrinks cwnd below the flight size while probing.)
        s.timer
            .set_for_zero_window_probe(Instant::from_millis(10), Duration::from_millis(100));

        // The probe must carry 1 byte of data past the window edge even though
        // the congestion window is exhausted: an empty probe occupies no
        // sequence space and elicits no reply, so the connection would stall
        // if the remote's window update got lost.
        recv!(s, time 110, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 2048,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &data[..1],
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_zero_window_probe_backoff_nack_reply() {
        let mut s = socket_established();
        s.send_slice(b"abcdef123456!@#$%^").unwrap();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        recv_nothing!(s, time 999);
        recv!(
            s,
            time 1000,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"a"[..],
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            time 1100,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        recv_nothing!(s, time 2999);
        recv!(
            s,
            time 3000,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"a"[..],
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            time 3100,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        recv_nothing!(s, time 6999);
        recv!(
            s,
            time 7000,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"a"[..],
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_zero_window_probe_backoff_no_reply() {
        let mut s = socket_established();
        s.send_slice(b"abcdef123456!@#$%^").unwrap();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        recv_nothing!(s, time 999);
        recv!(
            s,
            time 1000,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"a"[..],
                ..RECV_TEMPL
            }]
        );

        recv_nothing!(s, time 2999);
        recv!(
            s,
            time 3000,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"a"[..],
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_zero_window_probe_shift() {
        let mut s = socket_established();

        s.send_slice(b"abcdef123456!@#$%^").unwrap();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        recv_nothing!(s, time 999);
        recv!(
            s,
            time 1000,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"a"[..],
                ..RECV_TEMPL
            }]
        );

        recv_nothing!(s, time 2999);
        recv!(
            s,
            time 3000,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"a"[..],
                ..RECV_TEMPL
            }]
        );

        // ack the ZWP byte, but still advertise zero window.
        // this should restart the ZWP timer.
        send!(
            s,
            time 3100,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 2),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        // ZWP should be sent at 3100+1000 = 4100
        recv_nothing!(s, time 4099);
        recv!(
            s,
            time 4100,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 2,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"b"[..],
                ..RECV_TEMPL
            }]
        );
    }

    // =========================================================================================//
    // Tests for timeouts.
    // =========================================================================================//

    #[test]
    fn test_listen_timeout() {
        let mut s = socket_listen();
        s.set_timeout(Some(Duration::from_millis(100)));
        assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Ingress);
    }

    #[test]
    fn test_connect_timeout() {
        let mut s = socket();
        s.local_seq_no = LOCAL_SEQ;
        s.socket
            .connect(&mut s.cx, REMOTE_END, LOCAL_END.port)
            .unwrap();
        s.set_timeout(Some(Duration::from_millis(100)));
        recv!(s, time 150, Ok(TcpRepr {
            control:    TcpControl::Syn,
            seq_number: LOCAL_SEQ,
            ack_number: None,
            max_seg_size: Some(BASE_MSS),
            window_scale: Some(0),
            sack_permitted: true,
            ..RECV_TEMPL
        }));
        assert_eq!(s.state, State::SynSent);
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(250))
        );
        recv!(s, time 250, Ok(TcpRepr {
            control:    TcpControl::Rst,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(TcpSeqNumber(0)),
            window_scale: None,
            ..RECV_TEMPL
        }));
        assert_eq!(s.state, State::Closed);
        assert!(s.take_expired() && !s.is_lost());
    }

    #[test]
    fn test_established_timeout() {
        let mut s = socket_established();
        s.set_timeout(Some(Duration::from_millis(2000)));
        recv_nothing!(s, time 250);
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(2250))
        );
        s.send_slice(b"abcdef").unwrap();
        assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Now);
        recv!(s, time 255, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(1255))
        );
        recv!(s, time 1255, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(2255))
        );
        recv!(s, time 2255, Ok(TcpRepr {
            control:    TcpControl::Rst,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        }));
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_quick_syn_retry() {
        let syn = TcpRepr {
            control: TcpControl::Syn,
            seq_number: LOCAL_SEQ,
            ack_number: None,
            max_seg_size: Some(BASE_MSS),
            window_scale: Some(0),
            sack_permitted: true,
            ..RECV_TEMPL
        };
        let mut s = socket_syn_sent();
        s.set_syn_retry(Duration::from_millis(300));
        let window = s.congestion_controller.inner().window();
        // 300 ms, 600 ms, then the most: a second.
        for time in [0, 300, 900, 1900, 2900] {
            if time > 0 {
                recv_nothing!(s, time time - 1);
            }
            recv!(s, time time, Ok(syn));
        }
        // The retries say nothing about the path.
        assert_eq!(s.congestion_controller.inner().window(), window);
        assert_eq!(s.rtte.retransmission_timeout(), Duration::from_millis(RTTE_INITIAL_RTO as _));
    }

    #[test]
    fn test_reset_is_told_once() {
        let rst = TcpRepr {
            control: TcpControl::Rst,
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        };
        let mut s = socket_established();
        assert!(!s.was_reset());
        send!(s, rst);
        assert_eq!(s.state, State::Closed);
        assert!(s.was_reset() && s.take_reset() && !s.take_reset());

        // The peer has ended its stream: nothing is cut off.
        let mut s = socket_close_wait();
        send!(s, TcpRepr { seq_number: REMOTE_SEQ + 1 + 1, ..rst });
        assert_eq!(s.state, State::Closed);
        assert!(!s.was_reset());

        // A refused connection is not a reset one.
        let mut s = socket_syn_sent();
        send!(s, TcpRepr { seq_number: REMOTE_SEQ, ..rst });
        assert_eq!(s.state, State::Closed);
        assert!(!s.was_reset());

        // Neither is the next connection of the same socket.
        let mut s = socket_established();
        send!(s, rst);
        s.reset();
        assert!(!s.was_reset());
    }

    /// Runs the socket from `from` to `to` in seconds; `reply` answers it once
    /// a second.
    fn run_unacked(
        s: &mut TestSocket,
        from: i64,
        to: i64,
        mut reply: impl FnMut(&mut TestSocket, i64),
    ) {
        for t in from..to {
            let now = Instant::from_secs(t);
            s.cx.set_now(now);
            let _ = s.socket.dispatch(&mut s.cx, |_, _, _| Ok::<_, ()>(()));
            if s.state == State::Closed {
                return;
            }
            reply(s, t);
        }
    }

    #[test]
    fn test_unacked_timeout_ignores_other_segments() {
        // The peer talks, but its ACK does not move.
        let mut s = socket_established();
        s.set_unacked_timeout(Some(Duration::from_secs(300)));
        s.send_slice(b"abcdef").unwrap();
        let mut talked = 0;
        run_unacked(&mut s, 0, 290, |s, t| {
            let _ = send(
                s,
                Instant::from_secs(t),
                &TcpRepr {
                    seq_number: REMOTE_SEQ + 1 + talked,
                    ack_number: Some(LOCAL_SEQ + 1),
                    payload: b"x",
                    ..SEND_TEMPL
                },
            );
            talked += 1;
            let _ = s.recv(|data| (data.len(), ()));
        });
        assert_eq!(s.state, State::Established);
        run_unacked(&mut s, 290, 370, |_, _| ());
        assert_eq!(s.state, State::Closed);
        assert!(s.is_lost() && s.take_expired());
    }

    #[test]
    fn test_unacked_timeout_starts_over_with_progress() {
        let mut s = socket_established();
        s.set_unacked_timeout(Some(Duration::from_secs(300)));
        s.send_slice(b"abcdef").unwrap();
        // One octet every 250 s: slow, but alive.
        for n in 1..=6 {
            run_unacked(&mut s, 250 * (n - 1), 250 * n, |_, _| ());
            assert_eq!(s.state, State::Established);
            let _ = send(
                &mut s,
                Instant::from_secs(250 * n),
                &TcpRepr {
                    seq_number: REMOTE_SEQ + 1,
                    ack_number: Some(LOCAL_SEQ + 1 + n as usize),
                    ..SEND_TEMPL
                },
            );
        }
        // Nothing to acknowledge: an idle connection has no limit.
        run_unacked(&mut s, 1501, 9000, |_, _| ());
        assert_eq!(s.state, State::Established);
        // The time counts from the new data, not from the idle hours.
        s.send_slice(b"g").unwrap();
        run_unacked(&mut s, 9000, 9290, |_, _| ());
        assert_eq!(s.state, State::Established);
        // Neither does an unanswered FIN hold the socket.
        s.close();
        run_unacked(&mut s, 9290, 9380, |_, _| ());
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_unacked_timeout_waits_for_a_zero_window() {
        let mut s = socket_established();
        s.set_unacked_timeout(Some(Duration::from_secs(300)));
        s.send_slice(b"abcdef").unwrap();
        let full = |s: &mut TestSocket, t| {
            let _ = send(
                s,
                Instant::from_secs(t),
                &TcpRepr {
                    seq_number: REMOTE_SEQ + 1,
                    ack_number: Some(LOCAL_SEQ + 1),
                    window_len: 0,
                    ..SEND_TEMPL
                },
            );
        };
        full(&mut s, 0);
        run_unacked(&mut s, 0, 2000, full);
        assert_eq!(s.state, State::Established);
        // The peer is gone: the probes have no answer.
        run_unacked(&mut s, 2000, 2400, |_, _| ());
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_knock_after_timeout() {
        let mut s = socket_established();
        s.set_timeout(Some(Duration::from_millis(100)));
        recv_nothing!(s, time 0);
        assert!(!s.is_lost());
        s.knock();
        recv_nothing!(s, time 0);
        recv!(s, time 100, Ok(TcpRepr {
            control:    TcpControl::Rst,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        }));
        assert_eq!(s.state, State::Closed);
        assert!(s.is_lost());
        assert!(s.expired() && s.take_expired() && !s.take_expired());
        recv_nothing!(s, time 200);
        for time in [300, 400_000] {
            s.knock();
            assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Now);
            recv!(s, time time, Ok(TcpRepr {
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                payload:    &[0],
                ..RECV_TEMPL
            }));
            recv_nothing!(s, time time);
            assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Ingress);
        }
        // The answer is nobody's: the interface replies with a reset.
        assert!(!s.socket.accepts(
            &mut s.cx,
            &IpReprIpvX(IpvXRepr {
                src_addr: REMOTE_ADDR,
                dst_addr: LOCAL_ADDR,
                next_header: IpProtocol::Tcp,
                payload_len: 20,
                hop_limit: 64,
            }),
            &TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        ));
        assert!(!s.take_expired());
    }

    #[test]
    fn test_knock_needs_a_peer() {
        // Not connected yet: nobody holds the connection.
        let mut s = socket_syn_sent();
        s.give_up();
        assert!(!s.is_lost());
        // Closed for a peer that answers.
        let mut s = socket_established();
        s.abort();
        assert!(!s.is_lost());
        // Given up with data on the way: the peer may or may not have it.
        let mut s = socket_established();
        s.send_slice(b"abcdef").unwrap();
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
        s.give_up();
        recv!(s, time 10, Ok(TcpRepr {
            control:    TcpControl::Rst,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        }));
        s.knock();
        recv!(s, time 20, Ok(TcpRepr {
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &[0],
            ..RECV_TEMPL
        }));
        // A new connection of the same socket starts clean.
        s.reset();
        assert!(!s.is_lost());
        s.knock();
        recv_nothing!(s, time 30);
    }

    #[test]
    fn test_established_keep_alive_timeout() {
        let mut s = socket_established();
        s.set_keep_alive(Some(Duration::from_millis(50)));
        s.set_timeout(Some(Duration::from_millis(100)));
        recv_nothing!(s, time 50);
        recv!(s, time 100, Ok(TcpRepr {
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &[0],
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 100);
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(150))
        );
        send!(s, time 105, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(155))
        );
        recv!(s, time 155, Ok(TcpRepr {
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &[0],
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 155);
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(205))
        );
        recv_nothing!(s, time 200);
        recv!(s, time 205, Ok(TcpRepr {
            control:    TcpControl::Rst,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 205);
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_fin_wait_1_timeout() {
        let mut s = socket_fin_wait_1();
        s.set_timeout(Some(Duration::from_millis(1000)));
        recv!(s, time 100, Ok(TcpRepr {
            control:    TcpControl::Fin,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        }));
        recv!(s, time 1100, Ok(TcpRepr {
            control:    TcpControl::Rst,
            seq_number: LOCAL_SEQ + 1 + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        }));
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_last_ack_timeout() {
        let mut s = socket_last_ack();
        s.set_timeout(Some(Duration::from_millis(1000)));
        recv!(s, time 100, Ok(TcpRepr {
            control:    TcpControl::Fin,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 1),
            ..RECV_TEMPL
        }));
        recv!(s, time 1100, Ok(TcpRepr {
            control:    TcpControl::Rst,
            seq_number: LOCAL_SEQ + 1 + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 1),
            ..RECV_TEMPL
        }));
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_closed_timeout() {
        let mut s = socket_established();
        s.set_timeout(Some(Duration::from_millis(200)));
        s.remote_last_ts = Some(Instant::from_millis(100));
        s.abort();
        assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Now);
        recv!(s, time 100, Ok(TcpRepr {
            control:    TcpControl::Rst,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        }));
        assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Ingress);
    }

    // =========================================================================================//
    // Tests for keep-alive.
    // =========================================================================================//

    #[test]
    fn test_responds_to_keep_alive() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_sends_keep_alive() {
        let mut s = socket_established();
        // WSOS: setting the options, one after another, sends nothing.
        for _ in 0..4 {
            s.set_keep_alive(Some(Duration::from_millis(100)));
            recv_nothing!(s, time 0);
        }

        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(100))
        );
        recv_nothing!(s, time 95);
        recv!(s, time 100, Ok(TcpRepr {
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &[0],
            ..RECV_TEMPL
        }));

        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(200))
        );
        recv_nothing!(s, time 195);
        recv!(s, time 200, Ok(TcpRepr {
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &[0],
            ..RECV_TEMPL
        }));

        send!(s, time 250, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(350))
        );
        recv_nothing!(s, time 345);
        recv!(s, time 350, Ok(TcpRepr {
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"\x00"[..],
            ..RECV_TEMPL
        }));
    }

    // =========================================================================================//
    // Tests for time-to-live configuration.
    // =========================================================================================//

    #[test]
    fn test_set_hop_limit() {
        let mut s = socket_syn_received();

        s.set_hop_limit(Some(0x2a));
        assert_eq!(
            s.socket.dispatch(&mut s.cx, |_, _, (ip_repr, _)| {
                assert_eq!(ip_repr.hop_limit(), 0x2a);
                Ok::<_, ()>(())
            }),
            Ok(())
        );

        // assert that user-configurable settings are kept,
        // see https://github.com/smoltcp-rs/smoltcp/issues/601.
        s.reset();
        assert_eq!(s.hop_limit(), Some(0x2a));
    }

    #[test]
    #[should_panic(expected = "the time-to-live value of a packet must not be zero")]
    fn test_set_hop_limit_zero() {
        let mut s = socket_syn_received();
        s.set_hop_limit(Some(0));
    }

    // =========================================================================================//
    // Tests for reassembly.
    // =========================================================================================//

    #[test]
    fn test_out_of_order() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 3,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"def"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            })
        );
        s.recv(|buffer| {
            assert_eq!(buffer, b"");
            (buffer.len(), ())
        })
        .unwrap();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 58,
                ..RECV_TEMPL
            })
        );
        s.recv(|buffer| {
            assert_eq!(buffer, b"abcdef");
            (buffer.len(), ())
        })
        .unwrap();
    }

    #[test]
    fn test_buffer_wraparound_rx() {
        let mut s = socket_established();
        s.rx_buffer = SocketBuffer::new(vec![0; 6]);
        s.assembler = Assembler::new();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        s.recv(|buffer| {
            assert_eq!(buffer, b"abc");
            (buffer.len(), ())
        })
        .unwrap();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 3,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"defghi"[..],
                ..SEND_TEMPL
            }
        );
        let mut data = [0; 6];
        assert_eq!(s.recv_slice(&mut data[..]), Ok(6));
        assert_eq!(data, &b"defghi"[..]);
    }

    #[test]
    fn test_buffer_wraparound_tx() {
        let mut s = socket_established();
        s.set_nagle_enabled(false);

        s.tx_buffer = SocketBuffer::new(vec![b'.'; 9]);
        assert_eq!(s.send_slice(b"xxxyyy"), Ok(6));
        assert_eq!(s.tx_buffer.dequeue_many(3), &b"xxx"[..]);
        assert_eq!(s.tx_buffer.len(), 3);

        // "abcdef" not contiguous in tx buffer
        assert_eq!(s.send_slice(b"abcdef"), Ok(6));
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"yyyabc"[..],
                ..RECV_TEMPL
            })
        );
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"def"[..],
                ..RECV_TEMPL
            })
        );
    }

    // =========================================================================================//
    // Tests for graceful vs ungraceful rx close
    // =========================================================================================//

    #[test]
    fn test_rx_close_fin() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();
        assert_eq!(s.recv(|_| (0, ())), Err(RecvError::Finished));
    }

    #[test]
    fn test_rx_close_fin_in_fin_wait_1() {
        let mut s = socket_fin_wait_1();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closing);
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();
        assert_eq!(s.recv(|_| (0, ())), Err(RecvError::Finished));
    }

    #[test]
    fn test_rx_close_fin_in_fin_wait_2() {
        let mut s = socket_fin_wait_2();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::TimeWait);
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();
        assert_eq!(s.recv(|_| (0, ())), Err(RecvError::Finished));
    }

    #[test]
    fn test_rx_close_fin_with_hole() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1 + 6,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"ghi"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 3),
                window_len: 61,
                ..RECV_TEMPL
            })
        );
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();
        s.recv(|data| {
            assert_eq!(data, b"");
            (0, ())
        })
        .unwrap();
        // WSOS: beyond the hole the RST is only answered (RFC 5961); the peer
        // repeats it with the number from the answer.
        send!(
            s,
            time 1000,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1 + 9,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 3),
                window_len: 64,
                ..RECV_TEMPL
            })
        );
        send!(
            s,
            time 1001,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1 + 3,
                ack_number: None,
                ..SEND_TEMPL
            }
        );
        // Error must be `Illegal` even if we've received a FIN,
        // because we are missing data.
        assert_eq!(s.recv(|_| (0, ())), Err(RecvError::InvalidState));
    }

    #[test]
    fn test_rx_close_rst() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1 + 3,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();
        assert_eq!(s.recv(|_| (0, ())), Err(RecvError::InvalidState));
    }

    #[test]
    fn test_rx_close_rst_with_hole() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 6,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"ghi"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 3),
                window_len: 61,
                ..RECV_TEMPL
            })
        );
        // WSOS: beyond the hole the RST is only answered (RFC 5961); the peer
        // repeats it with the number from the answer.
        send!(
            s,
            time 1000,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1 + 9,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 3),
                window_len: 61,
                ..RECV_TEMPL
            })
        );
        send!(
            s,
            time 1001,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1 + 3,
                ack_number: None,
                ..SEND_TEMPL
            }
        );
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();
        assert_eq!(s.recv(|_| (0, ())), Err(RecvError::InvalidState));
    }

    // =========================================================================================//
    // Tests for delayed ACK
    // =========================================================================================//

    #[test]
    fn test_delayed_ack() {
        let mut s = socket_established();
        s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );

        // No ACK is immediately sent.
        recv_nothing!(s);

        // After 10ms, it is sent.
        recv!(s, time 11, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 3),
            window_len: 61,
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_delayed_ack_win() {
        let mut s = socket_established();
        s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );

        // Reading the data off the buffer should cause a window update.
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();

        // However, no ACK or window update is immediately sent.
        recv_nothing!(s);

        // After 10ms, it is sent.
        recv!(s, time 11, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 3),
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_delayed_ack_reply() {
        let mut s = socket_established();
        s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );

        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();

        s.send_slice(&b"xyz"[..]).unwrap();

        // Writing data to the socket causes ACK to not be delayed,
        // because it is immediately sent with the data.
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 3),
                payload: &b"xyz"[..],
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_delayed_ack_every_rmss() {
        let mut s = socket_established_with_buffer_sizes(DEFAULT_MSS * 2, DEFAULT_MSS * 2);
        s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &[0; DEFAULT_MSS - 1],
                ..SEND_TEMPL
            }
        );

        // No ACK is immediately sent.
        recv_nothing!(s);

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + (DEFAULT_MSS - 1),
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"a"[..],
                ..SEND_TEMPL
            }
        );

        // No ACK is immediately sent.
        recv_nothing!(s);

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + DEFAULT_MSS,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"a"[..],
                ..SEND_TEMPL
            }
        );

        // RMSS+1 bytes of data has been received, so ACK is sent without delay.
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + (DEFAULT_MSS + 1)),
                window_len: (DEFAULT_MSS - 1) as u16,
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_delayed_ack_every_rmss_or_more() {
        let mut s = socket_established_with_buffer_sizes(DEFAULT_MSS * 2, DEFAULT_MSS * 2);
        s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &[0; DEFAULT_MSS],
                ..SEND_TEMPL
            }
        );

        // No ACK is immediately sent.
        recv_nothing!(s);

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + DEFAULT_MSS,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"a"[..],
                ..SEND_TEMPL
            }
        );

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + (DEFAULT_MSS + 1),
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"b"[..],
                ..SEND_TEMPL
            }
        );

        // RMSS+2 bytes of data has been received, so ACK is sent without delay.
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + (DEFAULT_MSS + 2)),
                window_len: (DEFAULT_MSS - 2) as u16,
                ..RECV_TEMPL
            })
        );
    }

    // =========================================================================================//
    // Tests for Nagle's Algorithm
    // =========================================================================================//

    #[test]
    fn test_nagle() {
        let mut s = socket_established();
        s.remote_mss = 6;

        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );

        // If there's data in flight, full segments get sent.
        s.send_slice(b"foobar").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"foobar"[..],
                ..RECV_TEMPL
            }]
        );

        s.send_slice(b"aaabbbccc").unwrap();
        // If there's data in flight, not-full segments don't get sent.
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6 + 6,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"aaabbb"[..],
                ..RECV_TEMPL
            }]
        );

        // Data gets ACKd, so there's no longer data in flight
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6 + 6 + 6),
                ..SEND_TEMPL
            }
        );

        // Now non-full segment gets sent.
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6 + 6 + 6,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"ccc"[..],
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_nagle_works_with_reduced_payload_from_options() {
        const EFFECTIVE_MSS: usize = 64;

        let mut s = socket_established_with_buffer_sizes(256, 64);
        s.set_nagle_enabled(true);
        s.set_tsval_generator(Some(|| 1));
        s.remote_mss = EFFECTIVE_MSS;

        // Send small segment to "arm" Nagle's
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                timestamp: Some(TcpTimestampRepr::new(1, 0)),
                ..RECV_TEMPL
            }]
        );

        // A full segment (once options are accounted for) should not be delayed and contain 12 bytes less due to timestamp
        s.send_slice(&[0; EFFECTIVE_MSS - 12]).unwrap();
        recv!(
            s,
            time 0,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &[0; EFFECTIVE_MSS - 12],
                timestamp: Some(TcpTimestampRepr::new(1, 0)),
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_final_packet_in_stream_doesnt_wait_for_nagle() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"abcdef0").unwrap();
        s.socket.close();

        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::None,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }), exact);
        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::Fin,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"0"[..],
            ..RECV_TEMPL
        }), exact);
    }

    // =========================================================================================//
    // Tests for packet filtering.
    // =========================================================================================//

    #[test]
    fn test_doesnt_accept_wrong_port() {
        let mut s = socket_established();
        s.rx_buffer = SocketBuffer::new(vec![0; 6]);
        s.assembler = Assembler::new();

        let tcp_repr = TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            dst_port: LOCAL_PORT + 1,
            ..SEND_TEMPL
        };
        assert!(!s.socket.accepts(&mut s.cx, &SEND_IP_TEMPL, &tcp_repr));

        let tcp_repr = TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            src_port: REMOTE_PORT + 1,
            ..SEND_TEMPL
        };
        assert!(!s.socket.accepts(&mut s.cx, &SEND_IP_TEMPL, &tcp_repr));
    }

    #[test]
    fn test_doesnt_accept_wrong_ip() {
        let mut s = socket_established();

        let tcp_repr = TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &b"abcdef"[..],
            ..SEND_TEMPL
        };

        let ip_repr = IpReprIpvX(IpvXRepr {
            src_addr: REMOTE_ADDR,
            dst_addr: LOCAL_ADDR,
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        });
        assert!(s.socket.accepts(&mut s.cx, &ip_repr, &tcp_repr));

        let ip_repr_wrong_src = IpReprIpvX(IpvXRepr {
            src_addr: OTHER_ADDR,
            dst_addr: LOCAL_ADDR,
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        });
        assert!(!s.socket.accepts(&mut s.cx, &ip_repr_wrong_src, &tcp_repr));

        let ip_repr_wrong_dst = IpReprIpvX(IpvXRepr {
            src_addr: REMOTE_ADDR,
            dst_addr: OTHER_ADDR,
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        });
        assert!(!s.socket.accepts(&mut s.cx, &ip_repr_wrong_dst, &tcp_repr));
    }

    // =========================================================================================//
    // Timer tests
    // =========================================================================================//

    #[test]
    fn test_timer_retransmit() {
        const RTO: Duration = Duration::from_millis(100);
        let mut r = Timer::new();
        assert!(!r.should_retransmit(Instant::from_secs(1)));
        r.set_for_retransmit(Instant::from_millis(1000), RTO);
        assert!(!r.should_retransmit(Instant::from_millis(1000)));
        assert!(!r.should_retransmit(Instant::from_millis(1050)));
        assert!(r.should_retransmit(Instant::from_millis(1101)));
        r.set_for_retransmit(Instant::from_millis(1101), RTO);
        assert!(!r.should_retransmit(Instant::from_millis(1101)));
        assert!(!r.should_retransmit(Instant::from_millis(1150)));
        assert!(!r.should_retransmit(Instant::from_millis(1200)));
        assert!(r.should_retransmit(Instant::from_millis(1301)));
        r.set_for_idle(Instant::from_millis(1301), None);
        assert!(!r.should_retransmit(Instant::from_millis(1350)));
    }

    #[test]
    fn test_rtt_estimator() {
        let mut r = RttEstimator::default();

        let rtos = &[
            6000, 5000, 4252, 3692, 3272, 2956, 2720, 2540, 2408, 2308, 2232, 2176, 2132, 2100,
            2076, 2060, 2048, 2036, 2028, 2024, 2020, 2016, 2012, 2012,
        ];

        for &rto in rtos {
            r.sample(2000);
            assert_eq!(r.retransmission_timeout(), Duration::from_millis(rto));
        }
    }

    #[test]
    fn test_set_get_congestion_control() {
        let mut s = socket_established();

        #[cfg(feature = "socket-tcp-reno")]
        {
            s.set_congestion_control(CongestionControl::Reno);
            assert_eq!(s.congestion_control(), CongestionControl::Reno);
        }

        #[cfg(feature = "socket-tcp-cubic")]
        {
            s.set_congestion_control(CongestionControl::Cubic);
            assert_eq!(s.congestion_control(), CongestionControl::Cubic);
        }

        s.set_congestion_control(CongestionControl::None);
        assert_eq!(s.congestion_control(), CongestionControl::None);
    }

    // =========================================================================================//
    // Timestamp tests
    // =========================================================================================//

    #[test]
    fn test_tsval_established_connection() {
        let mut s = socket_established();
        s.set_tsval_generator(Some(|| 1));

        assert!(s.timestamp_enabled());

        // First roundtrip after establishing.
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                timestamp: Some(TcpTimestampRepr::new(1, 0)),
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.tx_buffer.len(), 6);
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6),
                timestamp: Some(TcpTimestampRepr::new(500, 1)),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.tx_buffer.len(), 0);
        // Second roundtrip.
        s.send_slice(b"foobar").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"foobar"[..],
                timestamp: Some(TcpTimestampRepr::new(1, 500)),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6 + 6),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.tx_buffer.len(), 0);
    }

    #[test]
    fn test_tsval_disabled_in_remote_client() {
        let mut s = socket_listen();
        s.set_tsval_generator(Some(|| 1));
        assert!(s.timestamp_enabled());
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state(), State::SynReceived);
        assert_eq!(s.tuple, Some(TUPLE));
        assert!(!s.timestamp_enabled());
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state(), State::Established);
        assert_eq!(s.local_seq_no, LOCAL_SEQ + 1);
        assert_eq!(s.remote_seq_no, REMOTE_SEQ + 1);
    }

    #[test]
    fn test_tsval_disabled_in_local_server() {
        let mut s = socket_listen();
        // s.set_timestamp(false); // commented to alert if the default state changes
        assert!(!s.timestamp_enabled());
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                timestamp: Some(TcpTimestampRepr::new(500, 0)),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state(), State::SynReceived);
        assert_eq!(s.tuple, Some(TUPLE));
        assert!(!s.timestamp_enabled());
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state(), State::Established);
        assert_eq!(s.local_seq_no, LOCAL_SEQ + 1);
        assert_eq!(s.remote_seq_no, REMOTE_SEQ + 1);
    }

    #[test]
    fn test_tsval_disabled_in_remote_server() {
        let mut s = socket();
        s.set_tsval_generator(Some(|| 1));
        assert!(s.timestamp_enabled());
        s.local_seq_no = LOCAL_SEQ;
        s.socket
            .connect(&mut s.cx, REMOTE_END, LOCAL_END.port)
            .unwrap();
        assert_eq!(s.tuple, Some(TUPLE));
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                timestamp: Some(TcpTimestampRepr::new(1, 0)),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                timestamp: None,
                ..SEND_TEMPL
            }
        );
        assert!(!s.timestamp_enabled());
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                timestamp: None,
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_tsval_disabled_in_local_client() {
        let mut s = socket();
        // s.set_timestamp(false); // commented to alert if the default state changes
        assert!(!s.timestamp_enabled());
        s.local_seq_no = LOCAL_SEQ;
        s.socket
            .connect(&mut s.cx, REMOTE_END, LOCAL_END.port)
            .unwrap();
        assert_eq!(s.tuple, Some(TUPLE));
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                timestamp: Some(TcpTimestampRepr::new(500, 0)),
                ..SEND_TEMPL
            }
        );
        assert!(!s.timestamp_enabled());
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                timestamp: None,
                ..RECV_TEMPL
            }]
        );
    }

    // =========================================================================================//
    // Tests for source IP address change.
    // =========================================================================================//

    #[test]
    fn test_established_close_on_src_ip_change() {
        let mut s = socket_established();

        // Verify socket is working normally
        s.send_slice(b"abc").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abc"[..],
                ..RECV_TEMPL
            }]
        );

        // Simulate interface IP change - remove the socket's source IP
        // and add a different one.
        let mut new_addrs = heapless::Vec::<IpCidr, IFACE_MAX_ADDR_COUNT>::new();
        new_addrs.push(IpCidr::new(OTHER_ADDR.into(), 24)).unwrap();
        s.cx.set_ip_addrs(new_addrs);

        // The socket's source IP is no longer on the interface.
        // When dispatch() runs, it should detect this and reset the socket
        // silently (no RST sent, since that would use the invalid source IP).
        s.send_slice(b"def").unwrap();
        recv_nothing!(s);
        assert_eq!(s.state, State::Closed);
    }

    // =========================================================================================//
    // WSOS: findings of the audit of 2026-12-20.
    // =========================================================================================//

    /// RFC 5961 section 3.2: a guessed number in the window does not reset.
    #[test]
    fn test_rst_resets_only_with_the_next_number() {
        let mut s = socket_established();
        let rst = |seq| TcpRepr {
            control: TcpControl::Rst,
            seq_number: seq,
            ack_number: None,
            ..SEND_TEMPL
        };
        send!(
            s,
            time 1000,
            rst(REMOTE_SEQ + 1 + 10),
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.state, State::Established);
        // One answer per second: no amplifier.
        send!(s, time 1001, rst(REMOTE_SEQ + 1 + 11), None);
        assert_eq!(s.state, State::Established);
        send!(s, time 1002, rst(REMOTE_SEQ + 1), None);
        assert_eq!(s.state, State::Closed);
    }

    /// An ACK of data that was not sent yet must not drop it.
    #[test]
    fn test_ack_of_unsent_data() {
        let mut s = socket_established();
        s.send_slice(b"abc").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abc"[..],
                ..RECV_TEMPL
            }]
        );
        s.send_slice(b"def").unwrap();
        send!(
            s,
            time 1000,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 3,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.tx_buffer.len(), 6);
    }

    /// A FIN after data that did not fit the window is not accepted, or the
    /// end of the data would be acknowledged without being received.
    #[test]
    fn test_fin_past_the_window() {
        let mut s = socket_established();
        let data = [b'x'; 70];
        let fin = TcpRepr {
            control: TcpControl::Fin,
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &data,
            ..SEND_TEMPL
        };
        send(&mut s, Instant::from_millis(0), &fin);
        assert_eq!(s.state, State::Established);
        assert_eq!(s.rx_buffer.len(), 64);
        assert!(!s.rx_fin_received);
    }

    /// A segment that begins before the window and ends after it carries the
    /// data the window waits for.
    #[test]
    fn test_segment_around_the_window() {
        let mut s = socket_established();
        let data = [b'x'; 80];
        let first = TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &data[..3],
            ..SEND_TEMPL
        };
        send(&mut s, Instant::from_millis(0), &first);
        let all = TcpRepr { payload: &data, ..first };
        send(&mut s, Instant::from_millis(0), &all);
        assert_eq!(s.rx_buffer.len(), 64);
    }

    /// A FIN right after data that filled the window moves the next number one
    /// past the edge. A segment across that edge is outside the empty window.
    #[test]
    fn test_segment_over_the_edge_after_fin() {
        for state in [
            State::SynReceived,
            State::Established,
            State::FinWait1,
            State::FinWait2,
        ] {
            let mut s = match state {
                State::SynReceived => socket_syn_received(),
                State::Established => socket_established(),
                State::FinWait1 => socket_fin_wait_1(),
                _ => socket_fin_wait_2(),
            };
            // Our SYN|ACK with the window is out.
            s.remote_last_ack = Some(REMOTE_SEQ + 1);
            s.remote_last_win = s.scaled_window();
            let ours = match state {
                State::FinWait2 => LOCAL_SEQ + 1 + 1,
                _ => LOCAL_SEQ + 1,
            };
            let data = [b'x'; 80];
            let fin = TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(ours),
                payload: &data[..64],
                ..SEND_TEMPL
            };
            send(&mut s, Instant::from_millis(0), &fin);
            assert!(s.rx_fin_received, "{state:?}");
            for (start, len) in [(0, 80), (10, 70), (63, 2), (63, 3), (64, 1), (64, 2), (65, 1)] {
                for control in [TcpControl::None, TcpControl::Psh, TcpControl::Fin] {
                    let across = TcpRepr {
                        control,
                        seq_number: REMOTE_SEQ + 1 + start,
                        payload: &data[..len],
                        ..fin
                    };
                    send(&mut s, Instant::from_millis(0), &across);
                    assert_eq!(s.rx_buffer.len(), 64, "{state:?} {start} {len}");
                }
            }
        }
    }

    /// The peer closed the window over data in flight: after the timeout the
    /// connection probes it instead of waiting for an update that may be lost.
    #[test]
    fn test_zero_window_over_data_in_flight() {
        let mut s = socket_established();
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            time 0,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            })
        );
        send!(
            s,
            time 10,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );
        assert!(!s.timer.is_zero_window_probe());
        let mut probes = 0;
        for ms in (0..20_000).step_by(100) {
            s.cx.set_now(Instant::from_millis(ms));
            let _ = s.socket.dispatch(&mut s.cx, |_, _, (_, repr)| {
                probes += usize::from(repr.payload == b"a" && repr.seq_number == LOCAL_SEQ + 1);
                Ok::<_, ()>(())
            });
        }
        assert!(probes >= 2, "{probes} probes");
        // The peer takes the byte of a probe.
        send!(
            s,
            time 20_001,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                window_len: 64,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.tx_buffer.len(), 5);
    }

    /// The peer acknowledges a part of the data in flight and closes the
    /// window over the rest, which is lost. Whether the window opens again at
    /// once or the update is lost too, the rest goes out again.
    #[test]
    fn test_zero_window_with_partial_ack() {
        for update in [true, false] {
            let mut s = socket_established();
            s.send_slice(b"abcdef").unwrap();
            recv!(
                s,
                time 0,
                Ok(TcpRepr {
                    seq_number: LOCAL_SEQ + 1,
                    ack_number: Some(REMOTE_SEQ + 1),
                    payload: &b"abcdef"[..],
                    ..RECV_TEMPL
                })
            );
            let ack = |window_len| TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 3),
                window_len,
                ..SEND_TEMPL
            };
            send!(s, time 10, ack(0));
            if update {
                send!(s, time 11, ack(64));
            }
            let mut again = 0;
            for ms in (20..20_000).step_by(100) {
                s.cx.set_now(Instant::from_millis(ms));
                let _ = s.socket.dispatch(&mut s.cx, |_, _, (_, repr)| {
                    let wanted: &[u8] = if update { b"def" } else { b"d" };
                    again += usize::from(repr.payload == wanted && repr.seq_number == LOCAL_SEQ + 1 + 3);
                    Ok::<_, ()>(())
                });
            }
            assert!(again >= 2, "update {update}: sent again {again} times");
        }
    }

    /// The FIN is lost together with the data at the start, and the peer
    /// reports the data in between: the FIN goes out again after that data.
    #[test]
    fn test_lost_fin_after_reported_data() {
        let mut s = socket_established();
        s.remote_has_sack = true;
        s.remote_mss = 3;
        s.send_slice(b"abcdef").unwrap();
        s.close();
        let dispatch = |s: &mut TestSocket, ms: i64| {
            let mut sent = None;
            s.cx.set_now(Instant::from_millis(ms));
            let _ = s.socket.dispatch(&mut s.cx, |_, _, (_, repr)| {
                sent = Some((repr.control, repr.seq_number, repr.payload.to_vec()));
                Ok::<_, ()>(())
            });
            sent
        };
        assert_eq!(dispatch(&mut s, 0), Some((TcpControl::None, LOCAL_SEQ + 1, b"abc".to_vec())));
        assert_eq!(dispatch(&mut s, 1), Some((TcpControl::Fin, LOCAL_SEQ + 4, b"def".to_vec())));
        let edge = |n: usize| (LOCAL_SEQ + n).0 as u32;
        send!(
            s,
            time 10,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                sack_ranges: [Some((edge(4), edge(7))), None, None],
                ..SEND_TEMPL
            }
        );
        let resent = (20..5_000).step_by(10).find(|&ms| {
            dispatch(&mut s, ms).is_some_and(|(_, seq, data)| seq == LOCAL_SEQ + 1 && data == b"abc")
        });
        let resent = resent.expect("the data goes out again");
        send!(
            s,
            time resent + 1,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 7),
                ..SEND_TEMPL
            }
        );
        assert!(
            (resent + 10..resent + 10_000)
                .step_by(10)
                .any(|ms| dispatch(&mut s, ms).is_some_and(|(c, seq, _)| c == TcpControl::Fin && seq == LOCAL_SEQ + 7)),
            "the FIN is never sent again"
        );
    }

    /// The byte of a keep-alive probe lies before what the peer acknowledged:
    /// one that did not get the end of the data must not take it as data.
    #[test]
    fn test_keep_alive_over_unacknowledged_data() {
        let mut s = socket_established();
        s.set_keep_alive(Some(Duration::from_millis(100)));
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            time 0,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            })
        );
        s.timer.set_for_idle(Instant::from_millis(0), Some(Duration::from_millis(100)));
        recv!(
            s,
            time 100,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"\x00"[..],
                ..RECV_TEMPL
            })
        );
    }

    /// Only the FIN is lost, and the peer repeats its ACK three times: the
    /// fast retransmit sends the FIN.
    #[test]
    fn test_fast_retransmit_of_fin() {
        for sack in [false, true] {
            let mut s = socket_established();
            s.remote_has_sack = sack;
            s.send_slice(b"abcdef").unwrap();
            s.close();
            let fin = |s: &mut TestSocket, ms: i64| {
                let mut fin = false;
                s.cx.set_now(Instant::from_millis(ms));
                let _ = s.socket.dispatch(&mut s.cx, |_, _, (_, repr)| {
                    fin = repr.control == TcpControl::Fin;
                    Ok::<_, ()>(())
                });
                fin
            };
            assert!(fin(&mut s, 0));
            for i in 0..4 {
                send!(
                    s,
                    time 10 + i,
                    TcpRepr {
                        seq_number: REMOTE_SEQ + 1,
                        ack_number: Some(LOCAL_SEQ + 1 + 6),
                        ..SEND_TEMPL
                    }
                );
            }
            assert!((20..10_000).step_by(10).any(|ms| fin(&mut s, ms)), "sack {sack}");
        }
    }

    /// The last data comes again, now with the FIN: the FIN is new. Also with
    /// a full receive buffer.
    #[test]
    fn test_fin_after_known_data() {
        for (len, read) in [(6, true), (6, false), (64, false)] {
            let mut s = socket_established();
            let data = [7; 64];
            let mut frame = TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &data[..len],
                ..SEND_TEMPL
            };
            send(&mut s, Instant::from_millis(0), &frame);
            if read {
                s.recv(|d| (d.len(), ())).unwrap();
            }
            frame.control = TcpControl::Fin;
            for ms in [500, 600] {
                send(&mut s, Instant::from_millis(ms), &frame);
                assert_eq!(s.state, State::CloseWait);
                assert_eq!(s.remote_seq_no + s.rx_buffer.len(), REMOTE_SEQ + 1 + len + 1);
            }
            assert_eq!(s.recv_queue(), if read { 0 } else { len });
        }
    }
}
