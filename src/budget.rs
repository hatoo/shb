//! What ends a run
//!
//! `-n` and `-z` are mutually exclusive, and clap enforces that, but the two
//! used to be carried separately: a request count and an optional duration.
//! Duration mode then had to spell itself as a count of `u64::MAX`, and every
//! place that read the count had to remember to check the duration first -
//! reserving room for the latencies of `u64::MAX` requests is the obvious way
//! to get that wrong. One value that can only be one of the two removes the
//! question. Workers dispatch once to `Counted` or `Timed` after pacing has
//! converted any rate schedule to a request count; hot loops never carry this enum.

use crate::backend;
use anyhow::{Context, Result};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Budget {
    /// Stop after this many requests
    Requests(u64),
    /// Stop after this long, however many requests fit
    Duration(Duration),
}

impl Budget {
    /// One budget per thread
    ///
    /// A request count is divided, with the remainder going to the first
    /// threads; a duration applies to every thread as it stands.
    pub fn split(&self, threads: usize) -> Vec<Budget> {
        match self {
            Budget::Duration(d) => vec![Budget::Duration(*d); threads],
            Budget::Requests(total) => (0..threads as u64)
                .map(|i| {
                    Budget::Requests(total / threads as u64 + u64::from(i < total % threads as u64))
                })
                .collect(),
        }
    }
}

/// Worker-local budget policy, selected once before entering the event loop.
/// These concrete types remove mode tests from per-request admission checks.
pub trait RunBudget: Copy {
    /// Only a zero request count is empty; a zero duration still arms its timer.
    fn is_empty(self) -> bool;
    /// Duration runs admit requests until their external timer stops the worker.
    fn may_start(self, started: u64) -> bool;
    /// Duration runs finish on their timer, never on a completion count.
    fn is_met(self, finished: u64) -> bool;
    fn expected_requests(self) -> Option<u64>;
    fn deadline(self) -> Option<Duration>;
}

#[derive(Clone, Copy)]
pub struct Counted(pub u64);

impl RunBudget for Counted {
    #[inline]
    fn is_empty(self) -> bool {
        self.0 == 0
    }
    #[inline]
    fn may_start(self, started: u64) -> bool {
        started < self.0
    }
    #[inline]
    fn is_met(self, finished: u64) -> bool {
        finished >= self.0
    }
    #[inline]
    fn expected_requests(self) -> Option<u64> {
        Some(self.0)
    }
    #[inline]
    fn deadline(self) -> Option<Duration> {
        None
    }
}

#[derive(Clone, Copy)]
pub struct Timed(pub Duration);

impl RunBudget for Timed {
    #[inline]
    fn is_empty(self) -> bool {
        false
    }
    #[inline]
    fn may_start(self, _: u64) -> bool {
        true
    }
    #[inline]
    fn is_met(self, _: u64) -> bool {
        false
    }
    #[inline]
    fn expected_requests(self) -> Option<u64> {
        None
    }
    #[inline]
    fn deadline(self) -> Option<Duration> {
        Some(self.0)
    }
}

// Keep the former runtime policy as an oracle for unit tests. Production
// workers only instantiate Counted and Timed.
#[cfg(test)]
impl RunBudget for Budget {
    /// Nothing to do at all
    fn is_empty(self) -> bool {
        self == Budget::Requests(0)
    }

    /// May another request be started, given how many already have been?
    ///
    /// A duration run is bounded by its timer rather than by a count.
    fn may_start(self, started: u64) -> bool {
        match self {
            Budget::Requests(n) => started < n,
            Budget::Duration(_) => true,
        }
    }

    /// Has the run met its own terms? A duration run ends on the timeout
    /// instead, so this is never true for one.
    fn is_met(self, finished: u64) -> bool {
        match self {
            Budget::Requests(n) => finished >= n,
            Budget::Duration(_) => false,
        }
    }

    /// How many requests this will take, when that is knowable in advance
    fn expected_requests(self) -> Option<u64> {
        match self {
            Budget::Requests(n) => Some(n),
            Budget::Duration(_) => None,
        }
    }

    /// The deadline to arm, if there is one
    fn deadline(self) -> Option<Duration> {
        match self {
            Budget::Duration(d) => Some(d),
            Budget::Requests(_) => None,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Timeouts {
    pub connect: Duration,
    pub request: Option<Duration>,
    pub drain: bool,
}

/// Duration runs stop admitting work at the deadline. With --drain the
/// worker keeps driving existing requests until the ledger balances.
pub struct RunControl<B> {
    pub budget: B,
    pub stopped: bool,
    pub drain: bool,
    // Unpaced drains check admission even before the timer CQE arrives.
    // FixedRate supplies its own deadline relative to the shared epoch.
    issue_until: Option<std::time::Instant>,
}

impl<B: RunBudget> RunControl<B> {
    pub fn new(budget: B, drain: bool) -> Result<Self> {
        let issue_until = if drain && let Some(duration) = budget.deadline() {
            Some(
                std::time::Instant::now()
                    .checked_add(duration)
                    .context("duration is too large")?,
            )
        } else {
            None
        };
        Ok(Self {
            budget,
            stopped: false,
            drain,
            issue_until,
        })
    }

    pub fn may_start(&self, started: u64) -> bool {
        self.budget.may_start(started) && !self.issuing_ended()
    }

    pub fn issuing_ended(&self) -> bool {
        self.stopped
            || self
                .issue_until
                .is_some_and(|end| std::time::Instant::now() >= end)
    }

    /// True only on entry to drain mode. This is when multiplexed workers
    /// settle any rejections still awaiting a retry decision.
    pub fn stop_issuing(&mut self) -> bool {
        let entering = !self.stopped && self.drain;
        self.stopped = true;
        entering
    }

    pub fn draining(&self) -> bool {
        self.stopped && self.drain
    }

    // Avoid scanning every connection while waiting for the last response.
    pub fn done(&self, pace: &impl crate::rate::Pacer, started: u64, finished: u64) -> bool {
        (self.budget.is_met(finished) && pace.arrivals_finished())
            || (self.stopped && (!self.drain || started == finished))
    }

    pub fn wait_timeout(&self) -> Duration {
        if !self.stopped
            && let Some(end) = self.issue_until
        {
            return end
                .saturating_duration_since(std::time::Instant::now())
                .min(backend::WAIT_TIMEOUT);
        }
        backend::WAIT_TIMEOUT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agrees_with_runtime_policy<B: RunBudget>(policy: B, original: Budget) {
        assert_eq!(policy.is_empty(), original.is_empty());
        assert_eq!(policy.expected_requests(), original.expected_requests());
        assert_eq!(policy.deadline(), original.deadline());
        for used in [0, 1, 2, 3, 4, u64::MAX - 1, u64::MAX] {
            assert_eq!(policy.may_start(used), original.may_start(used));
            assert_eq!(policy.is_met(used), original.is_met(used));
        }
    }

    #[test]
    fn concrete_policies_preserve_boundaries_including_zero_and_maximum() {
        for n in [0, 1, 3, u64::MAX] {
            agrees_with_runtime_policy(Counted(n), Budget::Requests(n));
        }
        for duration in [Duration::ZERO, Duration::from_nanos(1), Duration::MAX] {
            agrees_with_runtime_policy(Timed(duration), Budget::Duration(duration));
        }
    }

    #[test]
    fn a_request_count_bounds_what_may_start() {
        let b = Budget::Requests(3);
        assert!(b.may_start(0));
        assert!(b.may_start(2));
        assert!(!b.may_start(3));
    }

    /// A duration run is bounded by its timer, so the count never stops it
    #[test]
    fn a_duration_never_runs_out_of_requests() {
        let b = Budget::Duration(Duration::from_secs(10));
        assert!(b.may_start(0));
        assert!(b.may_start(u64::MAX - 1));
        assert!(!b.is_met(u64::MAX - 1));
    }

    #[test]
    fn a_request_count_is_met_when_it_is_reached() {
        let b = Budget::Requests(5);
        assert!(!b.is_met(4));
        assert!(b.is_met(5));
        assert!(b.is_met(6), "overshooting still counts as met");
    }

    /// Only a counted run knows how many latencies to make room for. Asking a
    /// duration run gives None rather than a number to allocate against,
    /// which is what the separate count made easy to get wrong.
    #[test]
    fn only_a_counted_run_can_be_reserved_for() {
        assert_eq!(Budget::Requests(1000).expected_requests(), Some(1000));
        assert_eq!(
            Budget::Duration(Duration::from_secs(1)).expected_requests(),
            None
        );
    }

    #[test]
    fn only_a_timed_run_arms_a_deadline() {
        assert_eq!(Budget::Requests(10).deadline(), None);
        assert_eq!(
            Budget::Duration(Duration::from_millis(250)).deadline(),
            Some(Duration::from_millis(250))
        );
    }

    #[test]
    fn a_count_splits_with_the_remainder_at_the_front() {
        let parts = Budget::Requests(10).split(3);
        assert_eq!(
            parts,
            vec![
                Budget::Requests(4),
                Budget::Requests(3),
                Budget::Requests(3)
            ]
        );
        let total: u64 = parts.iter().filter_map(|b| b.expected_requests()).sum();
        assert_eq!(total, 10, "nothing is lost in the division");
    }

    /// Every thread runs for the whole duration; it is not divided
    #[test]
    fn a_duration_is_given_to_every_thread_whole() {
        let d = Duration::from_secs(7);
        assert_eq!(Budget::Duration(d).split(3), vec![Budget::Duration(d); 3]);
    }

    #[test]
    fn fewer_requests_than_threads_leaves_some_with_none() {
        let parts = Budget::Requests(2).split(4);
        assert_eq!(parts[0], Budget::Requests(1));
        assert_eq!(parts[1], Budget::Requests(1));
        assert!(parts[2].is_empty());
        assert!(parts[3].is_empty());
    }
}
