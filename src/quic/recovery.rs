//! Loss detection and congestion control (RFC 9002)
//!
//! A benchmark client is not a general transport. It runs against a server
//! that is usually one hop away, it wants to keep the pipe full, and every
//! connection is short. So the RTT estimator and the loss rules here follow
//! the specification, while congestion control is deliberately plain: enough
//! to be well behaved, not enough to be worth tuning.

use std::time::Duration;

use crate::clock::Instant;

use super::packet::Space;

/// RFC 9002 Section 6.1.1: a packet is lost once a later one has been
/// acknowledged and it is more than this many packets behind
const REORDER_THRESHOLD: u64 = 3;
/// RFC 9002 Section 6.1.2, as a fraction: 9/8 of the greater of RTT and
/// smoothed RTT
const TIME_THRESHOLD_NUM: u32 = 9;
const TIME_THRESHOLD_DEN: u32 = 8;
/// RFC 9002 Section 6.2.1
const TIMER_GRANULARITY: Duration = Duration::from_millis(1);
/// RFC 9002 Section 7.6.1 calls this kPersistentCongestionThreshold
const PERSISTENT_CONGESTION_THRESHOLD: u32 = 3;
/// RFC 9002 Section 6.2.2, the value to use before the first RTT sample
const INITIAL_RTT: Duration = Duration::from_millis(333);

/// A packet we have sent and not yet heard about
pub struct SentPacket {
    /// What the ACK in this packet acknowledged, if it carried one. A field
    /// rather than a [`SentFrame`], because a packet that is nothing but an
    /// ACK is the commonest thing a client sends and one in `frames` would
    /// mean an allocation for each of them.
    pub ack_largest: Option<u64>,
    pub number: u64,
    pub time_sent: Instant,
    pub size: usize,
    pub ack_eliciting: bool,
    /// What has to be sent again if this packet is declared lost. Indexes
    /// into the connection's own record of what it put in the packet.
    pub frames: Vec<SentFrame>,
}

/// The parts of a packet that have to be recovered if it is lost. An ACK is
/// deliberately not here: the next one carries the same ranges. The flow
/// control frames are, but what goes out again is not the lost value: it is
/// the current one (RFC 9000 Section 13.3), since a limit grows only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SentFrame {
    Crypto {
        offset: u64,
        len: usize,
    },
    Stream {
        id: u64,
        offset: u64,
        len: usize,
        fin: bool,
    },
    /// A PING sent purely to make the peer acknowledge something
    Ping,
    /// A connection ID of the peer's we have stopped using; it has to hear
    /// so, or it keeps the ID reserved for us (RFC 9000 Section 19.16)
    RetireConnectionId(u64),
    /// A stream given up on at the peer's request; until it hears so it
    /// keeps waiting for the rest (RFC 9000 Section 3.5)
    ResetStream {
        id: u64,
        error: u64,
        final_size: u64,
    },
    /// Connection-level credit; a peer that never hears of it stalls at the
    /// old limit for good, since nothing else raises it
    MaxData(u64),
    /// Credit for one stream, the same way
    MaxStreamData {
        id: u64,
        limit: u64,
    },
}

#[derive(Default)]
pub struct Rtt {
    pub latest: Duration,
    pub smoothed: Option<Duration>,
    pub var: Duration,
    pub min: Option<Duration>,
}

impl Rtt {
    /// RFC 9002 Section 5.3
    pub fn update(&mut self, sample: Duration, ack_delay: Duration, max_ack_delay: Duration) {
        self.latest = sample;
        let min = match self.min {
            Some(min) => min.min(sample),
            None => sample,
        };
        self.min = Some(min);
        let Some(smoothed) = self.smoothed else {
            // First sample: there is nothing to smooth against
            self.smoothed = Some(sample);
            self.var = sample / 2;
            return;
        };
        // Only take the peer's reported delay out if doing so leaves a sample
        // above the minimum we have seen, which is the spec's guard against a
        // peer inflating it
        let adjusted = if sample > min {
            sample.saturating_sub(ack_delay.min(max_ack_delay))
        } else {
            sample
        };
        let adjusted = adjusted.max(min);
        let var_sample = smoothed.abs_diff(adjusted);
        self.var = (self.var * 3 + var_sample) / 4;
        self.smoothed = Some((smoothed * 7 + adjusted) / 8);
    }

    pub fn smoothed_or_initial(&self) -> Duration {
        self.smoothed.unwrap_or(INITIAL_RTT)
    }

    /// RFC 9002 Section 6.2.1
    pub fn pto(&self, max_ack_delay: Duration) -> Duration {
        self.smoothed_or_initial() + (self.var * 4).max(TIMER_GRANULARITY) + max_ack_delay
    }

    /// How long everything has to be lost for before the path counts as gone
    /// rather than merely congested (RFC 9002 Section 7.6.1)
    pub fn persistent_congestion_duration(&self, max_ack_delay: Duration) -> Duration {
        self.pto(max_ack_delay) * PERSISTENT_CONGESTION_THRESHOLD
    }

    /// RFC 9002 Section 6.1.2
    pub fn loss_delay(&self) -> Duration {
        let base = self.latest.max(self.smoothed_or_initial());
        (base * TIME_THRESHOLD_NUM / TIME_THRESHOLD_DEN).max(TIMER_GRANULARITY)
    }
}

/// Sent packets for one packet number space, kept in flight order
#[derive(Default)]
pub struct SentPackets {
    /// Ascending by packet number, which is the order they were sent in
    packets: Vec<SentPacket>,
    // Updated on insertion, acknowledgement and loss. A GSO batch checks
    // congestion for each datagram, even when no packets have left flight.
    in_flight: usize,
    pub largest_acked: Option<u64>,
    /// When the most recent ack-eliciting packet went out, for the PTO timer
    pub last_ack_eliciting: Option<Instant>,
}

impl SentPackets {
    pub fn push(&mut self, packet: SentPacket) {
        if packet.ack_eliciting {
            debug_assert!(packet.size > 0);
            self.in_flight += packet.size;
            self.last_ack_eliciting = Some(packet.time_sent);
        }
        self.packets.push(packet);
    }

    pub fn any_ack_eliciting(&self) -> bool {
        self.in_flight != 0
    }

    /// Move the packets the peer has acknowledged out of flight and into
    /// `acked`, which the caller reuses rather than allocating one a time
    pub fn drain_acked(&mut self, ranges: &[(u64, u64)], acked: &mut Vec<SentPacket>) {
        // Packets stay in send order. When one ACK range covers the entire
        // flight, exchange the reusable buffers without moving each packet.
        if let &[(lo, hi)] = ranges
            && let Some(first) = self.packets.first()
            && lo <= first.number
            && let Some(last) = self.packets.last()
            && last.number <= hi
            && acked.is_empty()
        {
            self.largest_acked = self.largest_acked.max(Some(last.number));
            self.in_flight = 0;
            std::mem::swap(&mut self.packets, acked);
            return;
        }
        // Preserve packet order while compacting survivors only once. Repeated
        // Vec::remove shifts the same suffix for every acknowledged packet.
        acked.extend(self.packets.extract_if(.., |p| {
            let matched = ranges
                .iter()
                .any(|&(lo, hi)| p.number >= lo && p.number <= hi);
            if matched && p.ack_eliciting {
                self.in_flight -= p.size;
            }
            matched
        }));
        if let Some(max) = acked.iter().map(|p| p.number).max() {
            self.largest_acked = Some(match self.largest_acked {
                Some(prev) => prev.max(max),
                None => max,
            });
        }
    }

    /// Packets that count as lost now (RFC 9002 Section 6.1), removed from
    /// flight, plus when the next one would become lost by time alone
    pub fn detect_lost(
        &mut self,
        now: Instant,
        loss_delay: Duration,
    ) -> (Vec<SentPacket>, Option<Instant>) {
        let Some(largest_acked) = self.largest_acked else {
            return (Vec::new(), None);
        };
        // Packets stay in send order. If the oldest outstanding packet
        // is newer than the largest ACK, none can be declared lost yet.
        if self
            .packets
            .first()
            .is_none_or(|p| p.number > largest_acked)
        {
            return (Vec::new(), None);
        }
        let mut next_deadline: Option<Instant> = None;
        let lost = self
            .packets
            .extract_if(.., |p| {
                if p.number > largest_acked {
                    return false;
                }
                let by_reorder = largest_acked >= p.number + REORDER_THRESHOLD;
                let deadline = p.time_sent + loss_delay;
                if by_reorder || deadline <= now {
                    if p.ack_eliciting {
                        self.in_flight -= p.size;
                    }
                    true
                } else {
                    next_deadline = Some(match next_deadline {
                        Some(d) => d.min(deadline),
                        None => deadline,
                    });
                    false
                }
            })
            .collect();
        (lost, next_deadline)
    }

    /// Bytes the congestion window has to cover
    ///
    /// Only ack-eliciting packets count (RFC 9002 Section 2). A packet
    /// carrying nothing but an ACK never draws one back, so counting it would
    /// mean it never leaves this figure - and a connection answering a large
    /// response sends a great many of them. Once enough had piled up to fill
    /// the window, the connection could no longer send anything ack-eliciting,
    /// so the peer had no reason to acknowledge anything, so nothing ever left
    /// the count. The request in flight at that moment was never sent, and the
    /// run waited on it for ever.
    pub fn bytes_in_flight(&self) -> usize {
        self.in_flight
    }
}

/// Congestion control
///
/// Deliberately simple: slow start with a large initial window, and a plain
/// halving on loss. shb runs against a server on the same machine or the same
/// network, where the interesting limit is the kernel and the server rather
/// than the path, and a benchmark client that models a congested wide-area
/// path would be measuring its own controller.
pub struct Congestion {
    pub window: usize,
    ssthresh: usize,
    /// When the current recovery period began. Anything sent at or before
    /// this was already in flight when the loss happened, so what becomes of
    /// it says nothing new about the path (RFC 9002 Section 7.3.2).
    recovery_start: Option<Instant>,
    /// Bytes acknowledged towards the next increase. Congestion avoidance
    /// adds a packet per window of data, which for a window of megabytes is a
    /// fraction of a packet per acknowledgement: computed per acknowledgement
    /// the division rounded it to nothing, and the window never recovered
    /// from a halving.
    acked_since_increase: usize,
}

/// RFC 9002 Section 7.2 puts the initial window at ten packets; shb starts
/// far above that because the path it cares about does not lose packets and
/// slow start would otherwise dominate a short run
const INITIAL_WINDOW: usize = 4 * 1024 * 1024;
pub const MIN_WINDOW: usize = 2 * 1200;

impl Default for Congestion {
    fn default() -> Self {
        Self {
            window: INITIAL_WINDOW,
            ssthresh: usize::MAX,
            recovery_start: None,
            acked_since_increase: 0,
        }
    }
}

impl Congestion {
    /// `sent` is when the newest thing being acknowledged went out
    pub fn on_ack(&mut self, bytes: usize, sent: Instant) {
        // Recovery ends when something sent after it began comes back. This
        // used to compare the time the acknowledgement arrived, which is
        // always after the recovery began, so it never held and the window
        // grew straight back through a recovery.
        if self.recovery_start.is_some_and(|t| sent <= t) {
            return;
        }
        if self.window < self.ssthresh {
            self.window += bytes;
            return;
        }
        // Congestion avoidance: one more packet per window of data, with the
        // remainder carried so a wide window still grows
        self.acked_since_increase += bytes;
        if self.acked_since_increase >= self.window {
            self.acked_since_increase -= self.window;
            self.window += 1200;
        }
    }

    pub fn on_loss(&mut self, sent: Instant, now: Instant) {
        // One halving per round trip, not one per lost packet
        if self.recovery_start.is_some_and(|t| sent <= t) {
            return;
        }
        self.window = (self.window / 2).max(MIN_WINDOW);
        self.ssthresh = self.window;
        self.recovery_start = Some(now);
        self.acked_since_increase = 0;
    }

    /// Everything sent across a whole stretch was lost, so the path is not
    /// congested but unusable, and halving is not enough: RFC 9002 Section
    /// 7.6.2 puts the window on the floor and starts again from there.
    ///
    /// This is what recovers a connection whose every datagram is being
    /// dropped for being too big or too bursty. Halving from a window that
    /// starts megabytes wide would take a dozen round trips of loss to reach a
    /// size that gets through, and each of those round trips is a probe
    /// timeout that has already doubled.
    pub fn on_persistent_congestion(&mut self) {
        self.window = MIN_WINDOW;
        self.ssthresh = usize::MAX;
        self.recovery_start = None;
        self.acked_since_increase = 0;
    }

    pub fn can_send(&self, in_flight: usize) -> bool {
        in_flight < self.window
    }
}

/// Which space needs a probe next, and when (RFC 9002 Section 6.2)
///
/// `unacked_handshake` is the space to probe in when nothing is in flight.
/// Until the peer has acknowledged a Handshake packet, a client keeps the
/// timer armed regardless (Section 6.2.2.1): a server held to the
/// amplification limit may be unable to send another byte until the client
/// sends something, and with nothing in flight the client would otherwise
/// never do so. That timer runs from the last ack-eliciting packet sent in
/// any space.
pub fn pto_deadline(
    spaces: &[&SentPackets; 3],
    rtt: &Rtt,
    max_ack_delay: Duration,
    pto_count: u32,
    unacked_handshake: Option<Space>,
) -> Option<(Space, Instant)> {
    let mut best: Option<(Space, Instant)> = None;
    for (i, space) in Space::ALL.iter().enumerate() {
        let sent = spaces[i];
        if !sent.any_ack_eliciting() {
            continue;
        }
        let Some(last) = sent.last_ack_eliciting else {
            continue;
        };
        // The handshake spaces do not wait on the peer's ack delay, since it
        // is only committed to one after the handshake (RFC 9002 Section 6.2.1)
        let delay = if *space == Space::Data {
            max_ack_delay
        } else {
            Duration::ZERO
        };
        let timeout = rtt.pto(delay) * 2u32.saturating_pow(pto_count);
        let at = last + timeout;
        if best.is_none_or(|(_, t)| at < t) {
            best = Some((*space, at));
        }
    }
    if best.is_none()
        && let Some(space) = unacked_handshake
        && let Some(last) = spaces.iter().filter_map(|s| s.last_ack_eliciting).max()
    {
        best = Some((
            space,
            last + rtt.pto(Duration::ZERO) * 2u32.saturating_pow(pto_count),
        ));
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The window must not grow again on an acknowledgement for something
    /// that was already in flight when the loss happened. The guard used to
    /// compare the time the acknowledgement arrived, which is always after
    /// the recovery began, so it never held and the halving was undone by the
    /// next packet to come back.
    #[test]
    fn an_ack_from_before_a_loss_does_not_reopen_the_window() {
        let t0 = Instant::now();
        let mut c = Congestion::default();
        let full = c.window;
        c.on_loss(t0, t0 + Duration::from_millis(1));
        let halved = c.window;
        assert!(halved < full, "a loss halves the window");

        // A whole window's worth, which is what congestion avoidance asks
        // for before it adds a packet
        c.on_ack(halved, t0);
        assert_eq!(c.window, halved, "sent before the loss: still in recovery");

        c.on_ack(halved, t0 + Duration::from_millis(2));
        assert_eq!(c.window, halved + 1200, "sent after it: recovery is over");
    }

    /// Congestion avoidance adds a packet per window of data. Worked out per
    /// acknowledgement that is a division by a window of megabytes, which
    /// rounds one packet's worth to nothing: the window could only grow when
    /// a single acknowledgement covered a whole window, so after a halving it
    /// never grew at all.
    #[test]
    fn a_wide_window_grows_from_ordinary_acknowledgements() {
        let t0 = Instant::now();
        let mut c = Congestion::default();
        c.on_loss(t0, t0);
        let halved = c.window;
        let after = t0 + Duration::from_millis(1);
        // A window's worth, one ordinary packet at a time
        for _ in 0..halved.div_ceil(1200) {
            c.on_ack(1200, after);
        }
        assert_eq!(c.window, halved + 1200, "one packet per window of data");
    }

    fn sent(number: u64, at: Instant, ack_eliciting: bool) -> SentPacket {
        SentPacket {
            ack_largest: None,
            number,
            time_sent: at,
            size: 1200,
            ack_eliciting,
            frames: Vec::new(),
        }
    }

    #[test]
    fn full_ack_preserves_the_high_water_mark_and_reuses_buffers() {
        let now = Instant::now();
        let mut packets = SentPackets::default();
        for n in 0..4 {
            packets.push(sent(n, now, n != 1));
        }
        let mut acked = Vec::new();
        packets.drain_acked(&[(3, 3)], &mut acked);
        assert_eq!(packets.bytes_in_flight(), 2400);
        acked.clear();
        let flight = packets.packets.as_ptr();
        let spare = acked.as_ptr();
        packets.drain_acked(&[(0, 2)], &mut acked);
        assert_eq!(acked.as_ptr(), flight);
        assert_eq!(packets.packets.as_ptr(), spare);
        assert_eq!(
            acked.iter().map(|p| p.number).collect::<Vec<_>>(),
            [0, 1, 2]
        );
        assert_eq!(packets.largest_acked, Some(3));
        assert_eq!(packets.bytes_in_flight(), 0);

        // A caller appending to a nonempty output must keep its earlier packets.
        packets.push(sent(4, now, true));
        packets.drain_acked(&[(4, 4)], &mut acked);
        assert_eq!(acked.len(), 4);
        assert_eq!(packets.largest_acked, Some(4));
        assert_eq!(packets.bytes_in_flight(), 0);
    }

    #[test]
    fn ack_and_loss_batches_preserve_packet_order_and_flight_accounting() {
        let at = Instant::now();
        let mut packets = SentPackets::default();
        let mut live: Vec<u64> = (0..257).collect();
        for &number in &live {
            let mut packet = sent(
                number,
                at + Duration::from_micros(number * 10),
                number % 3 != 0,
            );
            packet.size = 900 + number as usize;
            packet.frames.push(SentFrame::Stream {
                id: number,
                offset: number * 2,
                len: 7,
                fin: true,
            });
            packets.push(packet);
        }
        let expected_bytes = |numbers: &[u64]| {
            numbers
                .iter()
                .filter(|&&n| n % 3 != 0)
                .map(|&n| 900 + n as usize)
                .sum::<usize>()
        };
        assert_eq!(packets.bytes_in_flight(), expected_bytes(&live));
        let mut largest = None;
        let mut acked = Vec::new();
        for round in 0..8 {
            // Include gaps, overlapping ranges and repeats of earlier ACKs.
            let ranges = [
                (round * 29, round * 29 + 11),
                (3, 9),
                (round * 29 + 7, round * 29 + 15),
            ];
            let expected: Vec<_> = live
                .iter()
                .copied()
                .filter(|n| ranges.iter().any(|(lo, hi)| n >= lo && n <= hi))
                .collect();
            acked.clear();
            packets.drain_acked(&ranges, &mut acked);
            assert_eq!(acked.iter().map(|p| p.number).collect::<Vec<_>>(), expected);
            live.retain(|n| !expected.contains(n));
            assert_eq!(packets.bytes_in_flight(), expected_bytes(&live));
            for packet in &acked {
                assert_eq!(
                    packet.frames,
                    [SentFrame::Stream {
                        id: packet.number,
                        offset: packet.number * 2,
                        len: 7,
                        fin: true,
                    }]
                );
            }
            largest = largest.max(expected.iter().copied().max());
            assert_eq!(packets.largest_acked, largest);
            let now = at + Duration::from_micros(round * 350);
            let delay = Duration::from_micros(400);
            let expected_lost: Vec<_> = live
                .iter()
                .copied()
                .filter(|&n| {
                    largest.is_some_and(|hi| {
                        n <= hi
                            && (hi - n >= 3 || at + Duration::from_micros(n * 10) + delay <= now)
                    })
                })
                .collect();
            let (lost, deadline) = packets.detect_lost(now, delay);
            assert_eq!(
                lost.iter().map(|p| p.number).collect::<Vec<_>>(),
                expected_lost
            );
            live.retain(|n| !expected_lost.contains(n));
            let expected_deadline = live
                .iter()
                .copied()
                .filter(|&n| largest.is_some_and(|hi| n <= hi))
                .map(|n| at + Duration::from_micros(n * 10) + delay)
                .min();
            assert_eq!(deadline, expected_deadline);
            assert_eq!(
                packets.packets.iter().map(|p| p.number).collect::<Vec<_>>(),
                live
            );
            assert_eq!(packets.bytes_in_flight(), expected_bytes(&live));
        }
        acked.clear();
        packets.drain_acked(&[(0, u64::MAX)], &mut acked);
        assert_eq!(acked.iter().map(|p| p.number).collect::<Vec<_>>(), live);
        assert_eq!(packets.bytes_in_flight(), 0);
        assert!(!packets.any_ack_eliciting());
        packets.push(sent(300, at, false));
        packets.push(sent(301, at, true));
        assert_eq!(packets.bytes_in_flight(), 1200);
    }

    /// RFC 9002 Section 5.3: the first sample is taken as-is and the variance
    /// starts at half of it
    #[test]
    fn the_first_rtt_sample_seeds_the_estimator() {
        let mut rtt = Rtt::default();
        rtt.update(
            Duration::from_millis(100),
            Duration::ZERO,
            Duration::from_millis(25),
        );
        assert_eq!(rtt.smoothed, Some(Duration::from_millis(100)));
        assert_eq!(rtt.var, Duration::from_millis(50));
        assert_eq!(rtt.min, Some(Duration::from_millis(100)));
    }

    #[test]
    fn later_samples_are_smoothed() {
        let mut rtt = Rtt::default();
        let max = Duration::from_millis(25);
        rtt.update(Duration::from_millis(100), Duration::ZERO, max);
        rtt.update(Duration::from_millis(200), Duration::ZERO, max);
        // 7/8 of 100 plus 1/8 of 200
        assert_eq!(
            rtt.smoothed,
            Some(Duration::from_millis(112) + Duration::from_micros(500))
        );
        assert_eq!(
            rtt.min,
            Some(Duration::from_millis(100)),
            "the minimum holds"
        );
    }

    /// The peer's reported ack delay is only removed while that leaves a
    /// sample at or above the minimum seen, so a peer cannot talk the
    /// estimate down by inflating it
    #[test]
    fn a_peer_cannot_inflate_the_ack_delay_to_shrink_the_rtt() {
        let mut rtt = Rtt::default();
        let max = Duration::from_millis(25);
        rtt.update(Duration::from_millis(100), Duration::ZERO, max);
        rtt.update(Duration::from_millis(101), Duration::from_millis(90), max);
        assert!(
            rtt.smoothed.unwrap() >= Duration::from_millis(99),
            "smoothed {:?} fell below the minimum",
            rtt.smoothed
        );
    }

    /// And the delay is capped at what the peer committed to
    #[test]
    fn the_reported_delay_is_capped_at_max_ack_delay() {
        let mut a = Rtt::default();
        let mut b = Rtt::default();
        let max = Duration::from_millis(25);
        for rtt in [&mut a, &mut b] {
            rtt.update(Duration::from_millis(10), Duration::ZERO, max);
        }
        a.update(Duration::from_millis(200), Duration::from_millis(25), max);
        b.update(Duration::from_millis(200), Duration::from_millis(500), max);
        assert_eq!(a.smoothed, b.smoothed, "anything past the cap is ignored");
    }

    #[test]
    fn the_pto_covers_the_round_trip_and_the_peers_delay() {
        let mut rtt = Rtt::default();
        rtt.update(
            Duration::from_millis(100),
            Duration::ZERO,
            Duration::from_millis(25),
        );
        // smoothed 100ms + 4 * 50ms variance + 25ms
        assert_eq!(
            rtt.pto(Duration::from_millis(25)),
            Duration::from_millis(325)
        );
    }

    #[test]
    fn loss_delay_is_nine_eighths_of_the_rtt() {
        let mut rtt = Rtt::default();
        rtt.update(
            Duration::from_millis(80),
            Duration::ZERO,
            Duration::from_millis(25),
        );
        assert_eq!(rtt.loss_delay(), Duration::from_millis(90));
    }

    /// RFC 9002 Section 6.1.1: three packets past a later acknowledgement
    #[test]
    fn packets_far_enough_behind_an_ack_are_lost() {
        let now = Instant::now();
        let mut s = SentPackets::default();
        for n in 0..5 {
            s.push(sent(n, now, true));
        }
        s.drain_acked(&[(4, 4)], &mut Vec::new());
        let (lost, _) = s.detect_lost(now, Duration::from_secs(10));
        let numbers: Vec<_> = lost.iter().map(|p| p.number).collect();
        assert_eq!(numbers, vec![0, 1], "0 and 1 are three or more behind 4");
    }

    /// And a packet only slightly behind is held until the timer says so
    #[test]
    fn a_recently_sent_packet_waits_for_the_timer() {
        let now = Instant::now();
        let mut s = SentPackets::default();
        s.push(sent(0, now, true));
        s.push(sent(1, now, true));
        s.drain_acked(&[(1, 1)], &mut Vec::new());
        let (lost, deadline) = s.detect_lost(now, Duration::from_millis(50));
        assert!(lost.is_empty(), "not yet");
        assert_eq!(deadline, Some(now + Duration::from_millis(50)));

        let (lost, _) = s.detect_lost(now + Duration::from_millis(50), Duration::from_millis(50));
        assert_eq!(lost.len(), 1, "the timer has expired");
    }

    #[test]
    fn nothing_is_lost_before_the_first_acknowledgement() {
        let sent_at = Instant::now();
        let mut s = SentPackets::default();
        s.push(sent(0, sent_at, true));
        let (lost, deadline) =
            s.detect_lost(sent_at + Duration::from_secs(60), Duration::from_millis(1));
        assert!(lost.is_empty(), "loss is only ever inferred from an ACK");
        assert!(deadline.is_none());
    }

    #[test]
    fn acknowledgement_removes_packets_from_flight() {
        let now = Instant::now();
        let mut s = SentPackets::default();
        for n in 0..4 {
            s.push(sent(n, now, true));
        }
        assert_eq!(s.bytes_in_flight(), 4 * 1200);
        let mut acked = Vec::new();
        s.drain_acked(&[(1, 2)], &mut acked);
        assert_eq!(acked.len(), 2);
        assert_eq!(s.bytes_in_flight(), 2 * 1200);
        assert_eq!(s.largest_acked, Some(2));
    }

    /// A later ACK naming an older packet must not walk the largest backwards
    #[test]
    fn the_largest_acknowledged_only_grows() {
        let now = Instant::now();
        let mut s = SentPackets::default();
        for n in 0..4 {
            s.push(sent(n, now, true));
        }
        s.drain_acked(&[(3, 3)], &mut Vec::new());
        s.drain_acked(&[(0, 0)], &mut Vec::new());
        assert_eq!(s.largest_acked, Some(3));
    }

    #[test]
    fn the_window_halves_once_per_round_trip_not_once_per_packet() {
        // Offset so that the packet sent 1ms before `now` is still a moment
        // this run has reached; a clock cannot be asked about the time before
        // it started.
        let now = Instant::now() + Duration::from_millis(1);
        let mut c = Congestion::default();
        let start = c.window;
        c.on_loss(now, now);
        let after_one = c.window;
        assert_eq!(after_one, start / 2);
        // A second loss from a packet sent before recovery began changes
        // nothing; one sent after it halves again
        c.on_loss(now - Duration::from_millis(1), now);
        assert_eq!(c.window, after_one);
        c.on_loss(
            now + Duration::from_millis(1),
            now + Duration::from_millis(1),
        );
        assert_eq!(c.window, after_one / 2);
    }

    #[test]
    fn the_window_never_falls_below_two_packets() {
        let mut now = Instant::now();
        let mut c = Congestion::default();
        for _ in 0..40 {
            c.on_loss(now, now);
            now += Duration::from_millis(1);
        }
        assert_eq!(c.window, MIN_WINDOW);
        assert!(c.can_send(0));
    }

    #[test]
    fn a_probe_is_scheduled_only_where_something_is_in_flight() {
        let now = Instant::now();
        let mut initial = SentPackets::default();
        let handshake = SentPackets::default();
        let mut data = SentPackets::default();
        initial.push(sent(0, now, true));
        data.push(sent(0, now + Duration::from_millis(10), true));
        let rtt = Rtt::default();
        let (space, at) = pto_deadline(
            &[&initial, &handshake, &data],
            &rtt,
            Duration::from_millis(25),
            0,
            None,
        )
        .unwrap();
        assert_eq!(space, Space::Initial, "the older one fires first");
        assert_eq!(at, now + rtt.pto(Duration::ZERO));

        let empty = SentPackets::default();
        assert!(
            pto_deadline(
                &[&empty, &empty, &empty],
                &rtt,
                Duration::from_millis(25),
                0,
                None,
            )
            .is_none()
        );
    }

    /// RFC 9002 Section 6.2.2.1: with nothing in flight the timer still
    /// runs while no Handshake packet has been acknowledged, from the last
    /// ack-eliciting packet sent, in the space the caller names
    #[test]
    fn a_probe_is_armed_before_the_handshake_even_with_nothing_in_flight() {
        let now = Instant::now();
        let rtt = Rtt::default();
        let mut initial = SentPackets::default();
        initial.push(sent(0, now, true));
        // Acknowledged: nothing in flight, but the time it was sent remains
        initial.drain_acked(&[(0, 0)], &mut Vec::new());
        let empty = SentPackets::default();
        let spaces = [&initial, &empty, &empty];
        assert!(pto_deadline(&spaces, &rtt, Duration::ZERO, 0, None).is_none());
        let (space, at) = pto_deadline(&spaces, &rtt, Duration::ZERO, 1, Some(Space::Handshake))
            .expect("armed for the handshake");
        assert_eq!(space, Space::Handshake);
        assert_eq!(at, now + rtt.pto(Duration::ZERO) * 2, "and backs off");

        // Nothing ever sent: nothing to time from, and nothing to wait for
        // either, since the next transmit sends
        let nothing = [&empty, &empty, &empty];
        assert!(pto_deadline(&nothing, &rtt, Duration::ZERO, 0, Some(Space::Initial)).is_none());
    }

    /// A packet carrying only an ACK does not arm the probe timer: there is
    /// nothing to recover if it is lost
    #[test]
    fn a_non_ack_eliciting_packet_does_not_arm_the_timer() {
        let now = Instant::now();
        let mut s = SentPackets::default();
        s.push(sent(0, now, false));
        assert!(!s.any_ack_eliciting());
        let rtt = Rtt::default();
        let empty = SentPackets::default();
        assert!(pto_deadline(&[&s, &empty, &empty], &rtt, Duration::ZERO, 0, None).is_none());
    }

    #[test]
    fn the_probe_timeout_backs_off_exponentially() {
        let now = Instant::now();
        let mut s = SentPackets::default();
        s.push(sent(0, now, true));
        let rtt = Rtt::default();
        let empty = SentPackets::default();
        let (_, first) =
            pto_deadline(&[&s, &empty, &empty], &rtt, Duration::ZERO, 0, None).unwrap();
        let (_, second) =
            pto_deadline(&[&s, &empty, &empty], &rtt, Duration::ZERO, 1, None).unwrap();
        // Exactly double, up to what the clock rounds off either deadline
        let (one, two) = (first - now, second - now);
        let drift = two.abs_diff(one * 2);
        assert!(drift < Duration::from_micros(1), "{one:?} then {two:?}");
    }
    #[test]
    fn persistent_congestion_puts_the_window_on_the_floor() {
        // Halving is for a path that is congested. A path where nothing at all
        // arrives for three probe timeouts is not congested, and halving from
        // a window that starts megabytes wide would take a dozen rounds of
        // loss to reach a size that gets through - each of them a timeout that
        // has already doubled.
        let mut c = Congestion::default();
        assert!(c.window > MIN_WINDOW * 100, "the window starts wide");
        c.on_persistent_congestion();
        assert_eq!(c.window, MIN_WINDOW);
        // And it grows again from there rather than staying pinned
        let now = Instant::now();
        c.on_ack(1200, now);
        assert!(c.window > MIN_WINDOW);
    }

    #[test]
    fn the_persistent_congestion_window_spans_three_probe_timeouts() {
        let mut rtt = Rtt::default();
        let max_ack_delay = Duration::from_millis(25);
        rtt.update(Duration::from_millis(100), Duration::ZERO, max_ack_delay);
        assert_eq!(
            rtt.persistent_congestion_duration(max_ack_delay),
            rtt.pto(max_ack_delay) * 3
        );
    }
    #[test]
    fn a_packet_carrying_only_an_ack_is_not_in_flight() {
        // The peer never acknowledges one, so if it counted it would stay in
        // the figure for ever. Enough of them fill the congestion window,
        // nothing ack-eliciting can go out, the peer has no reason to
        // acknowledge anything, and the connection never sends again.
        let now = Instant::now();
        let mut s = SentPackets::default();
        s.push(sent(0, now, true));
        assert_eq!(s.bytes_in_flight(), 1200);
        for n in 1..20 {
            s.push(sent(n, now, false));
        }
        assert_eq!(
            s.bytes_in_flight(),
            1200,
            "nineteen ack-only packets add nothing"
        );
    }
}
