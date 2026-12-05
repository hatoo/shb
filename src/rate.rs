//! Compile-time admission policy. Unlimited is zero-sized; its inlined hooks
//! leave the existing connection layouts, clocks and I/O paths unchanged.
use std::collections::HashMap;
use std::time::Duration;

use crate::{budget::Budget, clock::Instant, stats::Stats};

pub trait Pacer {
    const ENABLED: bool;
    #[inline(always)]
    fn budget(&self, original: Budget) -> Budget {
        original
    }
    #[inline(always)]
    fn ready(&self) -> bool {
        true
    }
    #[inline(always)]
    fn expired(&self) -> bool {
        false
    }
    #[inline(always)]
    fn arrivals_finished(&self) -> bool {
        true
    }
    #[inline(always)]
    fn wait(&self, original: Duration) -> Duration {
        original
    }
    #[inline(always)]
    fn claim(&mut self, _conn: usize, _stream: u64) {}
    #[inline(always)]
    fn discard(&mut self, _conn: usize, _stream: u64) {}
    #[inline(always)]
    fn clear(&mut self, _conn: usize) {}
    #[inline(always)]
    fn record(
        &mut self,
        stats: &mut Stats,
        status: u16,
        actual: Instant,
        _conn: usize,
        _stream: u64,
    ) {
        stats.record_success(status, actual);
    }
    #[inline(always)]
    fn finish(&self, _stats: &mut Stats) {}
}

pub struct Unlimited;
impl Pacer for Unlimited {
    const ENABLED: bool = false;
}

#[derive(Clone, Copy)]
pub struct Config {
    pub rate: u64,
    pub epoch: Instant,
    pub worker: usize,
    pub workers: usize,
    pub budget: Budget,
    pub drain: Duration,
    pub latency_from: crate::LatencyFrom,
}

pub struct FixedRate {
    config: Config,
    total: u64,
    next: u64,
    deadline: Option<Instant>,
    starts: Vec<HashMap<u64, Instant>>,
    late: u64,
    queue_delay_ns: u128,
    max_queue_delay_ns: u64,
}

// Slots have offsets k/R, beginning at zero. Count slots strictly before an
// interval's end, including fractional final intervals, without float drift.
fn arrivals(duration: Duration, rate: u64) -> u64 {
    (duration.as_nanos() * u128::from(rate))
        .div_ceil(1_000_000_000)
        .min(u128::from(u64::MAX)) as u64
}
fn share(total: u64, worker: usize, workers: usize) -> u64 {
    total / workers as u64 + u64::from((worker as u64) < total % workers as u64)
}

impl FixedRate {
    pub fn new(config: Config, connections: usize) -> anyhow::Result<Self> {
        let (total, deadline) = match config.budget {
            Budget::Requests(total) => (total, None),
            Budget::Duration(duration) => {
                let limit = duration.checked_add(config.drain).ok_or_else(|| {
                    anyhow::anyhow!("rate duration plus drain timeout is too large")
                })?;
                // minstant does not expose checked_add. Bound before converting
                // to its clock representation, including the epoch's age.
                anyhow::ensure!(
                    limit.as_secs() <= 365 * 24 * 3600,
                    "rate duration plus drain timeout must not exceed one year"
                );
                (arrivals(duration, config.rate), Some(config.epoch + limit))
            }
        };
        anyhow::ensure!(
            u128::from(total) * 1_000_000_000 / u128::from(config.rate)
                <= 365 * 24 * 3600 * 1_000_000_000u128,
            "rate schedule must not exceed one year"
        );
        Ok(Self {
            total: share(total, config.worker, config.workers),
            config,
            next: 0,
            deadline,
            starts: (0..connections).map(|_| HashMap::new()).collect(),
            late: 0,
            queue_delay_ns: 0,
            max_queue_delay_ns: 0,
        })
    }

    fn offset(&self, index: u64) -> Duration {
        let slot = u128::from(index) * self.config.workers as u128 + self.config.worker as u128;
        let nanos = slot * 1_000_000_000 / u128::from(self.config.rate);
        Duration::new(
            (nanos / 1_000_000_000) as u64,
            (nanos % 1_000_000_000) as u32,
        )
    }

    fn scheduled(&self) -> u64 {
        let elapsed = self.config.epoch.elapsed();
        let elapsed = match self.config.budget {
            Budget::Duration(duration) => elapsed.min(duration),
            Budget::Requests(_) => elapsed,
        };
        share(
            arrivals(elapsed, self.config.rate),
            self.config.worker,
            self.config.workers,
        )
        .min(self.total)
        .max(self.next)
    }
}

impl Pacer for FixedRate {
    const ENABLED: bool = true;
    fn budget(&self, _: Budget) -> Budget {
        Budget::Requests(self.total)
    }
    fn ready(&self) -> bool {
        self.next < self.total
            && !self.expired()
            && self.config.epoch.elapsed() >= self.offset(self.next)
    }
    fn arrivals_finished(&self) -> bool {
        match self.config.budget {
            Budget::Requests(_) => true,
            Budget::Duration(duration) => self.config.epoch.elapsed() >= duration,
        }
    }
    fn expired(&self) -> bool {
        self.deadline.is_some_and(|end| Instant::now() >= end)
    }
    fn wait(&self, original: Duration) -> Duration {
        let mut wait = original;
        if let Budget::Duration(duration) = self.config.budget {
            let remaining = duration.saturating_sub(self.config.epoch.elapsed());
            if !remaining.is_zero() {
                wait = wait.min(remaining);
            }
        }
        if self.next < self.total {
            let remaining = self
                .offset(self.next)
                .saturating_sub(self.config.epoch.elapsed());
            // An overdue slot with no free stream must wait for I/O, not spin.
            if !remaining.is_zero() {
                wait = wait.min(remaining);
            }
        }
        if let Some(end) = self.deadline {
            wait = wait.min(end.saturating_duration_since(Instant::now()));
        }
        wait
    }
    fn claim(&mut self, conn: usize, stream: u64) {
        let scheduled = self.config.epoch + self.offset(self.next);
        let delay = scheduled.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
        self.next += 1;
        self.late += u64::from(delay > 0);
        self.queue_delay_ns += u128::from(delay);
        self.max_queue_delay_ns = self.max_queue_delay_ns.max(delay);
        assert!(self.starts[conn].insert(stream, scheduled).is_none());
    }
    fn discard(&mut self, conn: usize, stream: u64) {
        self.starts[conn].remove(&stream);
    }
    fn clear(&mut self, conn: usize) {
        self.starts[conn].clear();
    }
    fn record(
        &mut self,
        stats: &mut Stats,
        status: u16,
        actual: Instant,
        conn: usize,
        stream: u64,
    ) {
        let scheduled = self.starts[conn]
            .remove(&stream)
            .expect("scheduled request");
        stats.record_success(
            status,
            if self.config.latency_from == crate::LatencyFrom::Scheduled {
                scheduled
            } else {
                actual
            },
        );
    }
    fn finish(&self, stats: &mut Stats) {
        debug_assert_eq!(self.next, stats.budget_used);
        stats.rate = Some(Box::new(crate::stats::RateReport {
            target: self.config.rate,
            latency_from: if self.config.latency_from == crate::LatencyFrom::Scheduled {
                "scheduled"
            } else {
                "send"
            },
            scheduled: self.scheduled(),
            issued: self.next,
            late: self.late,
            queue_delay_ns: self.queue_delay_ns,
            max_queue_delay_ns: self.max_queue_delay_ns,
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(rate: u64, worker: usize, workers: usize, budget: Budget) -> Config {
        Config {
            rate,
            epoch: Instant::now(),
            worker,
            workers,
            budget,
            drain: Duration::from_secs(1),
            latency_from: crate::LatencyFrom::Scheduled,
        }
    }

    #[test]
    fn interleaved_workers_match_a_global_rational_schedule() {
        for rate in [1, 3, 7, 20_000, 1_000_000_000] {
            for workers in [1, 2, 7, 32] {
                let mut slots = Vec::new();
                for worker in 0..workers {
                    let pace =
                        FixedRate::new(config(rate, worker, workers, Budget::Requests(103)), 1)
                            .unwrap();
                    for index in 0..pace.total {
                        slots.push(pace.offset(index).as_nanos());
                    }
                }
                slots.sort_unstable();
                let want: Vec<_> = (0..103u128)
                    .map(|i| i * 1_000_000_000 / u128::from(rate))
                    .collect();
                assert_eq!(slots, want, "rate={rate}, workers={workers}");
            }
        }
    }

    #[test]
    fn duration_slots_exclude_the_end_and_keep_fractional_intervals() {
        for (nanos, rate, count) in [
            (0, 7, 0),
            (1, 7, 1),
            (500_000_000, 3, 2),
            (1_000_000_000, 3, 3),
            (1_000_000_001, 3, 4),
        ] {
            assert_eq!(arrivals(Duration::from_nanos(nanos), rate), count);
            let total: u64 = (0..9)
                .map(|worker| {
                    let pace = FixedRate::new(
                        config(
                            rate,
                            worker,
                            9,
                            Budget::Duration(Duration::from_nanos(nanos)),
                        ),
                        1,
                    )
                    .unwrap();
                    pace.total
                })
                .sum();
            assert_eq!(total, count);
        }
    }

    #[test]
    fn deadlines_do_not_accumulate_rounding_error() {
        let pace = FixedRate::new(config(7, 0, 1, Budget::Requests(7_000_001)), 1).unwrap();
        assert_eq!(pace.offset(7_000_000), Duration::from_secs(1_000_000));
        assert_eq!(pace.offset(1), Duration::from_nanos(142_857_142));
    }

    #[test]
    fn overdue_slots_wait_for_io_instead_of_spinning() {
        let mut pace = FixedRate::new(config(1, 0, 1, Budget::Requests(2)), 1).unwrap();
        assert!(pace.ready());
        let maximum = Duration::from_millis(100);
        assert_eq!(pace.wait(maximum), maximum);
        pace.claim(0, 0);
        assert!(!pace.ready());
        assert!(pace.wait(Duration::from_secs(2)) <= Duration::from_secs(1));
        pace.discard(0, 0);
        assert!(pace.starts[0].is_empty());
    }

    #[test]
    fn unlimited_policy_has_no_per_connection_or_per_request_storage() {
        assert_eq!(std::mem::size_of::<Unlimited>(), 0);
        let mut pace = Unlimited;
        assert!(pace.ready());
        assert!(!pace.expired());
        pace.claim(usize::MAX, u64::MAX);
        pace.clear(usize::MAX);
        assert_eq!(pace.wait(Duration::from_secs(1)), Duration::from_secs(1));
    }

    #[test]
    fn oversized_schedules_are_rejected_before_clock_arithmetic() {
        assert!(FixedRate::new(config(1, 0, 1, Budget::Requests(u64::MAX)), 1).is_err());
        assert!(FixedRate::new(config(1, 0, 1, Budget::Duration(Duration::MAX)), 1).is_err());
    }
}
