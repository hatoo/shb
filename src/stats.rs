use crate::clock::Instant;

mod latencies;
use latencies::LatencySamples;

#[derive(Default)]
pub struct RateReport {
    pub target: u64,
    pub latency_from: &'static str,
    pub scheduled: u64,
    pub issued: u64,
    pub late: u64,
    pub queue_delay_ns: u128,
    pub max_queue_delay_ns: u64,
}

impl RateReport {
    pub fn merge(&mut self, other: &Self) {
        self.target = other.target;
        self.latency_from = other.latency_from;
        self.scheduled += other.scheduled;
        self.issued += other.issued;
        self.late += other.late;
        self.queue_delay_ns += other.queue_delay_ns;
        self.max_queue_delay_ns = self.max_queue_delay_ns.max(other.max_queue_delay_ns);
    }
}

pub struct Stats {
    pub rate: Option<Box<RateReport>>,
    pub completed: u64,
    pub errors: u64,
    pub connect_errors: u64,
    pub bytes_received: u64,
    pub bytes_sent: u64,
    pub latencies_ns: LatencySamples,
    /// One slot per three-digit status. The valid ones are 100 to 599 (RFC
    /// 9110 Section 15), but every decoder accepts any three digits - a
    /// CDN's 999 is a real answer a run gets - and a response that counts as
    /// ok has to be in this table, or it does not sum to what the report says
    /// completed.
    pub status_counts: Box<[u64; 1000]>,
    /// Net worker request budget consumed, including failed connection charges
    /// and excluding refunded retries. This is not a count of wire requests.
    pub budget_used: u64,
    /// Budget still owned at worker exit: active requests (possibly unsent)
    /// and unprocessed requests whose retry/error verdict is still pending.
    pub unresolved: u64,
}

impl Default for Stats {
    fn default() -> Self {
        Stats {
            rate: None,
            completed: 0,
            errors: 0,
            connect_errors: 0,
            bytes_received: 0,
            bytes_sent: 0,
            latencies_ns: LatencySamples::default(),
            status_counts: Box::new([0u64; 1000]),
            budget_used: 0,
            unresolved: 0,
        }
    }
}

impl Stats {
    /// Snapshot once, before teardown erases request ownership. The caller
    /// counts unresolved work from live state, independently of the budget.
    /// Never turn a broken ledger into an apparently complete report.
    pub fn finish_requests(&mut self, budget_used: u64, unresolved: u64) -> std::io::Result<()> {
        if self
            .completed
            .checked_add(self.errors)
            .and_then(|total| total.checked_add(unresolved))
            != Some(budget_used)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "request budget mismatch: {budget_used} used, {} completed, {} errors, {unresolved} unresolved",
                    self.completed, self.errors,
                ),
            ));
        }
        self.budget_used = budget_used;
        self.unresolved = unresolved;
        Ok(())
    }

    /// `status_code` is three digits, which is what every decoder produces,
    /// so it is always in the table. Convert inside the successful duration
    /// branch so the compiler can fold the seconds/nanoseconds round trip.
    pub fn record_success(&mut self, status_code: u16, request_start: Instant) {
        self.completed += 1;
        self.status_counts[usize::from(status_code)] += 1;
        self.latencies_ns.push(
            Instant::now()
                .checked_duration_since(request_start)
                .map_or(0, |elapsed| elapsed.as_nanos() as u64),
        );
    }

    /// Record a completion timestamp supplied by tracing or the receive loop.
    #[inline(always)]
    pub fn record_success_at(&mut self, status_code: u16, request_start: Instant, end: Instant) {
        self.record_successes_at(status_code, request_start, end, 1);
    }

    /// Record consecutive responses with identical status and timing.
    #[inline]
    pub fn record_successes_at(&mut self, status: u16, start: Instant, end: Instant, count: usize) {
        self.completed += count as u64;
        self.status_counts[usize::from(status)] += count as u64;
        let ns = end
            .checked_duration_since(start)
            .map_or(0, |elapsed| elapsed.as_nanos() as u64);
        self.latencies_ns.push_repeated(ns, count);
    }

    pub fn merge(&mut self, other: Stats) {
        if let Some(report) = &other.rate {
            self.rate.get_or_insert_with(Default::default).merge(report);
        }
        self.completed += other.completed;
        self.errors += other.errors;
        self.connect_errors += other.connect_errors;
        self.budget_used += other.budget_used;
        self.unresolved += other.unresolved;
        self.bytes_received += other.bytes_received;
        self.bytes_sent += other.bytes_sent;
        self.latencies_ns.append(other.latencies_ns);
        for (a, b) in self
            .status_counts
            .iter_mut()
            .zip(other.status_counts.iter())
        {
            *a += *b;
        }
    }
}

/// Transfer worker samples after the benchmark's elapsed time is captured.
/// Sample buffers remain intact until reporting materializes the percentile
/// input. A sole worker also retains its original status table.
pub fn merge_workers<E>(mut results: Vec<Result<Stats, E>>) -> Result<Stats, E> {
    if results.len() == 1 {
        return results.pop().unwrap();
    }
    let mut stats = Stats::default();
    for result in results {
        stats.merge(result?);
    }
    Ok(stats)
}

/// Percentile sample points, matching oha's latency distribution
pub const PERCENTILES: [f64; 9] = [10.0, 25.0, 50.0, 75.0, 90.0, 95.0, 99.0, 99.9, 99.99];

/// Latency summary (in seconds)
pub struct LatencySummary {
    pub min: f64,
    pub mean: f64,
    pub max: f64,
    /// Percentiles paired with [`PERCENTILES`] (seconds)
    pub percentiles: [f64; 9],
}

fn percentile_ranks(len: usize) -> [usize; PERCENTILES.len()] {
    // Same index formula as oha: floor(p/100 * len), clamped to the last element.
    PERCENTILES.map(|p| ((p / 100.0 * len as f64) as usize).min(len - 1))
}

/// Selects exact percentile ranks in place; large unordered samples do not need
/// a full sort or copy. The sample multiset is preserved, but its order is
/// unspecified.
pub fn latency_summary(latencies_ns: &mut [u64]) -> Option<LatencySummary> {
    if latencies_ns.is_empty() {
        return None;
    }
    let lat = latencies_ns;
    let len = lat.len();
    // The total can exceed u64 even when every individual sample fits.
    let mean = lat.iter().map(|&ns| u128::from(ns)).sum::<u128>() as f64 / len as f64 / 1e9;
    let ranks = percentile_ranks(len);

    // Sorting is cheaper for small inputs. Preserve the linear ordered-input
    // path too: selection would repeatedly partition those same samples.
    if len <= 1024 {
        lat.sort_unstable();
    }
    let (min, max) = if len <= 1024 || lat.is_sorted() {
        (lat[0], lat[len - 1])
    } else if is_nonincreasing(lat) {
        return Some(LatencySummary {
            min: lat[len - 1] as f64 / 1e9,
            mean,
            max: lat[0] as f64 / 1e9,
            percentiles: ranks.map(|rank| lat[len - 1 - rank] as f64 / 1e9),
        });
    } else if let Some(summary) = histogram_summary(lat, ranks, mean) {
        return Some(summary);
    } else {
        select_ranks(lat, &ranks, 0);
        // Everything outside these boundary partitions lies between the
        // lowest and highest selected percentiles.
        (
            *lat[..=ranks[0]].iter().min().unwrap(),
            *lat[ranks[ranks.len() - 1]..].iter().max().unwrap(),
        )
    };
    Some(LatencySummary {
        min: min as f64 / 1e9,
        mean,
        max: max as f64 / 1e9,
        percentiles: ranks.map(|rank| lat[rank] as f64 / 1e9),
    })
}

// An unordered chunked input already tried and rejected the histogram.
fn selection_summary(lat: &mut [u64], ranks: [usize; 9], mean: f64) -> LatencySummary {
    select_ranks(lat, &ranks, 0);
    // Everything outside these boundary partitions lies between the lowest
    // and highest selected percentiles.
    LatencySummary {
        min: *lat[..=ranks[0]].iter().min().unwrap() as f64 / 1e9,
        mean,
        max: *lat[ranks[ranks.len() - 1]..].iter().max().unwrap() as f64 / 1e9,
        percentiles: ranks.map(|rank| lat[rank] as f64 / 1e9),
    }
}

// Confirm descending samples in groups so the ordered fast path needs
// fewer loop branches. The boundary to the previous group is also checked.
#[inline(never)]
fn is_nonincreasing(lat: &[u64]) -> bool {
    let (chunks, tail) = lat.as_chunks::<4>();
    let mut prev = u64::MAX;
    for &[a, b, c, d] in chunks {
        if !((prev >= a) & (a >= b) & (b >= c) & (c >= d)) {
            return false;
        }
        prev = d;
    }
    for &ns in tail {
        if prev < ns {
            return false;
        }
        prev = ns;
    }
    true
}

const HISTOGRAM_BINS: usize = 4096;
const HISTOGRAM_MARK: u32 = 1 << 31;

// Stagger the offsets to avoid aliasing periodic cohorts.
fn probe_index(len: usize, i: usize) -> usize {
    if i == 31 {
        len - 1
    } else {
        let stride = len / 32;
        i * stride + (i * 257 + i * i * 31) % stride
    }
}

#[derive(Clone, Copy)]
struct NarrowWindow {
    start: u64,
    shift: u32,
    residue: u64,
    mask: u64,
}

impl NarrowWindow {
    fn new(first: u64, hi: u64, shift: u32) -> Option<Self> {
        let lo = first >> shift;
        let span = (hi >> shift) - lo;
        if span >= HISTOGRAM_BINS as u64 {
            return None;
        }
        let mask = (1u64 << shift) - 1;
        Some(Self {
            start: lo.saturating_sub((HISTOGRAM_BINS as u64 - 1 - span) / 2),
            shift,
            residue: first & mask,
            mask,
        })
    }

    #[inline]
    fn bin(self, ns: u64) -> Option<usize> {
        let i = (ns >> self.shift).wrapping_sub(self.start);
        (ns & self.mask == self.residue && i < HISTOGRAM_BINS as u64).then_some(i as usize)
    }

    #[inline]
    fn value(self, i: usize) -> u64 {
        ((self.start + i as u64) << self.shift) | self.residue
    }
}

#[inline]
fn coarse_bucket(ns: u64, shift: u32) -> usize {
    (ns >> shift).min(HISTOGRAM_BINS as u64) as usize
}

// Exact post-run histogram selection. Sampling chooses an algorithm/window
// only; no sampled or rounded value participates in the reported ranks.
#[inline(never)]
fn histogram_summary(lat: &mut [u64], ranks: [usize; 9], mean: f64) -> Option<LatencySummary> {
    // Keep small summaries on the existing selection path. Counters are
    // u32, with one bit reserved for the coarse-bucket selection marker.
    if lat.len() < 32768 || lat.len() >= 1usize << 31 {
        return None;
    }
    let mut sample: [u64; 32] = std::array::from_fn(|i| lat[probe_index(lat.len(), i)]);
    sample.sort_unstable();
    if let Some((first, hi, shift)) = narrow_window(&sample) {
        return narrow_summary(lat, ranks, mean, first, hi, shift);
    }
    // Only try coarse buckets on high-cardinality right-skewed latency data.
    // Uniform, broad low-cardinality and small inputs keep the existing
    // selection path: the extra histogram scan would often cost more.
    broad_summary(lat, ranks, mean, broad_shift(&sample)?)
}

fn narrow_window(sample: &[u64; 32]) -> Option<(u64, u64, u32)> {
    // Prefer the whole probe. Trim only when a few outliers hide a narrow range.
    let chosen = sample.windows(28).min_by_key(|w| w[27] - w[0]).unwrap();
    for window in [&sample[..], chosen] {
        let first = window[0];
        let hi = *window.last().unwrap();
        let vary = window.iter().fold(0u64, |bits, &x| bits | (first ^ x));
        let shift = if vary == 0 { 0 } else { vary.trailing_zeros() };
        // Values outside the sampled window are not discarded.
        if (hi >> shift) - (first >> shift) < HISTOGRAM_BINS as u64 {
            return Some((first, hi, shift));
        }
    }
    None
}

fn broad_shift(sample: &[u64; 32]) -> Option<u32> {
    if sample.windows(2).filter(|w| w[0] != w[1]).count() < 24
        || sample[27] - sample[16] <= (sample[16] - sample[4]).saturating_mul(2)
    {
        return None;
    }
    Some((64 - sample[27].leading_zeros()).saturating_sub(12))
}
// A bounded exact histogram for the central values, plus an in-place
// outlier partition. Sorting just those exceptions recovers their exact
// order relative to the occupied bins.
#[inline(never)]
fn narrow_summary(
    lat: &mut [u64],
    ranks: [usize; 9],
    mean: f64,
    first: u64,
    hi: u64,
    shift: u32,
) -> Option<LatencySummary> {
    let window = NarrowWindow::new(first, hi, shift)?;
    let mut bins = [0u32; HISTOGRAM_BINS];
    let mut outside_len = 0;
    // If too many samples miss the window, fall back without losing any.
    let limit = lat.len() / 8;
    // Each outlier replaces an already-classified inlier (or itself), so
    // no unvisited sample is overwritten. Even on fallback the multiset
    // is unchanged, and only the outliers occupy the leading slice.
    for j in 0..lat.len() {
        let ns = lat[j];
        if let Some(i) = window.bin(ns) {
            bins[i] += 1;
        } else {
            if outside_len == limit {
                return None;
            }
            lat.swap(j, outside_len);
            outside_len += 1;
        }
    }
    let lat_len = lat.len();
    let outside = &mut lat[..outside_len];
    narrow_finish(&bins, outside, lat_len, mean, ranks, window)
}

fn narrow_finish(
    bins: &[u32; HISTOGRAM_BINS],
    outside: &mut [u64],
    len: usize,
    mean: f64,
    ranks: [usize; 9],
    window: NarrowWindow,
) -> Option<LatencySummary> {
    outside.sort_unstable();
    let min_bin = bins.iter().position(|&n| n != 0)?;
    let max_bin = bins.iter().rposition(|&n| n != 0)?;
    let ns = |i: usize| window.value(i);
    let min = outside.first().map_or(ns(min_bin), |&x| x.min(ns(min_bin)));
    let max = outside.last().map_or(ns(max_bin), |&x| x.max(ns(max_bin)));
    let mut values = [0u64; 9];
    let mut end = 0usize;
    let mut rank = 0usize;
    let mut oi = 0usize;
    for (i, &count) in bins.iter().enumerate().take(max_bin + 1).skip(min_bin) {
        if count == 0 {
            continue;
        }
        let value = ns(i);
        while oi < outside.len() && outside[oi] < value {
            end += 1;
            while rank < ranks.len() && ranks[rank] < end {
                values[rank] = outside[oi];
                rank += 1;
            }
            oi += 1;
        }
        end += count as usize;
        while rank < ranks.len() && ranks[rank] < end {
            values[rank] = value;
            rank += 1;
        }
    }
    while oi < outside.len() {
        end += 1;
        while rank < ranks.len() && ranks[rank] < end {
            values[rank] = outside[oi];
            rank += 1;
        }
        oi += 1;
    }
    debug_assert_eq!(rank, ranks.len());
    debug_assert_eq!(end, len);
    Some(LatencySummary {
        min: min as f64 / 1e9,
        mean,
        max: max as f64 / 1e9,
        percentiles: values.map(|x| x as f64 / 1e9),
    })
}

// Count coarse buckets in one pass, then move only the buckets containing
// the requested order statistics (including min and max) into a prefix.
// The existing selector refines the exact ranks in that smaller multiset.
#[inline(never)]
fn broad_summary(
    lat: &mut [u64],
    ranks: [usize; 9],
    mean: f64,
    shift: u32,
) -> Option<LatencySummary> {
    // The caller bounds the count, leaving the high bit free as a marker.
    let bucket = |ns: u64| coarse_bucket(ns, shift);
    let mut counts = [0u32; HISTOGRAM_BINS + 1];
    for &ns in lat.iter() {
        counts[bucket(ns)] += 1;
    }
    let plan = broad_plan(&mut counts, lat.len(), ranks, shift)?;
    let mut j = 0;
    if plan.selected_count != 0 {
        for i in 0..lat.len() {
            if counts[bucket(lat[i])] & HISTOGRAM_MARK != 0 {
                lat.swap(i, j);
                j += 1;
            }
        }
    }
    Some(plan.finish(&mut lat[..j], mean))
}

struct BroadPlan {
    values: [u64; 11],
    selected_ranks: [usize; 11],
    selected_positions: [usize; 11],
    selected_count: usize,
    selected_total: usize,
}

fn broad_plan(
    counts: &mut [u32; HISTOGRAM_BINS + 1],
    len: usize,
    ranks: [usize; 9],
    shift: u32,
) -> Option<BroadPlan> {
    let mut all_ranks = [0usize; 11];
    all_ranks[1..10].copy_from_slice(&ranks);
    all_ranks[10] = len - 1;
    let ranks = all_ranks;
    let exact = shift == 0;
    let mut values = [0u64; 11];
    let mut selected_ranks = [0usize; 11];
    let mut selected_positions = [0usize; 11];
    let (mut prefix, mut rank, mut selected_count, mut selected_total) =
        (0usize, 0usize, 0usize, 0usize);
    for (bin, count) in counts.iter_mut().enumerate() {
        let end = prefix + *count as usize;
        let needs_select = !exact || bin == HISTOGRAM_BINS;
        let prev = rank;
        while rank < ranks.len() && ranks[rank] < end {
            if needs_select {
                selected_ranks[selected_count] = selected_total + ranks[rank] - prefix;
                selected_positions[selected_count] = rank;
                selected_count += 1;
            } else {
                values[rank] = bin as u64;
            }
            rank += 1;
        }
        if needs_select && prev != rank {
            selected_total += *count as usize;
            *count |= HISTOGRAM_MARK;
        }
        prefix = end;
    }
    debug_assert_eq!(rank, ranks.len());
    debug_assert_eq!(prefix, len);
    // A poor histogram should not perform a second scan and another large
    // selection. No sample has been moved yet.
    if selected_total > len / 2 {
        return None;
    }
    Some(BroadPlan {
        values,
        selected_ranks,
        selected_positions,
        selected_count,
        selected_total,
    })
}

impl BroadPlan {
    fn finish(mut self, selected: &mut [u64], mean: f64) -> LatencySummary {
        debug_assert_eq!(selected.len(), self.selected_total);
        select_ranks(selected, &self.selected_ranks[..self.selected_count], 0);
        for k in 0..self.selected_count {
            self.values[self.selected_positions[k]] = selected[self.selected_ranks[k]];
        }
        LatencySummary {
            min: self.values[0] as f64 / 1e9,
            mean,
            max: self.values[10] as f64 / 1e9,
            percentiles: std::array::from_fn(|i| self.values[i + 1] as f64 / 1e9),
        }
    }
}

/// Place each requested order statistic at its original index. Ranks are
/// nondecreasing; selecting near the partition midpoint limits repeated scans.
fn select_ranks(samples: &mut [u64], ranks: &[usize], offset: usize) {
    if ranks.is_empty() {
        return;
    }
    let middle = offset + samples.len() / 2;
    let split = ranks
        .partition_point(|&rank| rank < middle)
        .min(ranks.len() - 1);
    let rank = ranks[split];
    let (lower, _, upper) = samples.select_nth_unstable(rank - offset);
    // Coincident ranks all refer to this pivot; neither child includes it.
    let lower_end = ranks.partition_point(|&r| r < rank);
    let upper_start = ranks.partition_point(|&r| r <= rank);
    select_ranks(lower, &ranks[..lower_end], offset);
    select_ranks(upper, &ranks[upper_start..], rank + 1);
}

/// Successes in one receive or QUIC event batch share the first completion
/// time. Consecutive equal samples can be stored as one weighted observation.
#[derive(Default)]
pub(crate) struct ResponseBatch {
    pending: Option<Responses>,
}

struct Responses {
    end: Instant,
    start: Instant,
    status: u16,
    count: usize,
}

impl ResponseBatch {
    #[cfg(test)]
    pub fn completion_time(&self) -> Instant {
        self.pending.as_ref().unwrap().end
    }

    #[inline(always)]
    pub fn push(&mut self, stats: &mut Stats, status: u16, start: Instant) {
        let end = match &mut self.pending {
            Some(group) if group.start == start && group.status == status => {
                group.count += 1;
                return;
            }
            Some(group) => {
                group.record(stats);
                group.end
            }
            None => Instant::now(),
        };
        self.pending = Some(Responses {
            start,
            end,
            status,
            count: 1,
        });
    }

    #[inline]
    pub fn finish(self, stats: &mut Stats) {
        if let Some(group) = self.pending {
            group.record(stats);
        }
    }
}

impl Responses {
    fn record(&self, stats: &mut Stats) {
        stats.record_successes_at(self.status, self.start, self.end, self.count);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn ms(values: &[u64]) -> Vec<u64> {
        values.iter().map(|v| v * 1_000_000).collect()
    }

    fn assert_matches_sort(mut samples: Vec<u64>) {
        let mut sorted = samples.clone();
        sorted.sort_unstable();
        let got = latency_summary(&mut samples);
        if sorted.is_empty() {
            assert!(got.is_none());
            assert!(samples.is_empty());
            return;
        }
        let got = got.unwrap();
        let len = sorted.len();
        assert_eq!(got.min.to_bits(), (sorted[0] as f64 / 1e9).to_bits());
        assert_eq!(got.max.to_bits(), (sorted[len - 1] as f64 / 1e9).to_bits());
        let total = sorted.iter().fold(0u128, |sum, &ns| sum + u128::from(ns));
        assert_eq!(
            got.mean.to_bits(),
            (total as f64 / len as f64 / 1e9).to_bits()
        );
        if let Ok(total) = u64::try_from(total) {
            assert_eq!(
                got.mean.to_bits(),
                (total as f64 / len as f64 / 1e9).to_bits(),
                "means within the old accumulator's range must retain their exact bits"
            );
        }
        for (p, actual) in PERCENTILES.iter().zip(got.percentiles) {
            let idx = ((p / 100.0 * len as f64) as usize).min(len - 1);
            assert_eq!(
                actual.to_bits(),
                (sorted[idx] as f64 / 1e9).to_bits(),
                "p{p} of {len} samples"
            );
        }
        // A second report of the same samples must agree too.
        let again = latency_summary(&mut samples).unwrap();
        assert_eq!(again.min.to_bits(), got.min.to_bits());
        assert_eq!(again.mean.to_bits(), got.mean.to_bits());
        assert_eq!(again.max.to_bits(), got.max.to_bits());
        assert_eq!(
            again.percentiles.map(f64::to_bits),
            got.percentiles.map(f64::to_bits)
        );
        samples.sort_unstable();
        assert_eq!(samples, sorted, "every sample must be retained exactly");
    }

    #[test]
    fn selection_matches_sort_for_all_small_ternary_inputs() {
        // Exhaustively cover ties, coincident ranks, and every ordering.
        for len in 0..=8u32 {
            for mut code in 0..3usize.pow(len) {
                let samples: Vec<_> = (0..len)
                    .map(|_| {
                        let value = (code % 3) as u64;
                        code /= 3;
                        value
                    })
                    .collect();
                if !samples.is_empty() {
                    // Exercise selection itself even below the sort cutoff.
                    let mut selected = samples.clone();
                    let mut sorted = samples.clone();
                    sorted.sort_unstable();
                    let ranks = PERCENTILES.map(|p| {
                        ((p / 100.0 * samples.len() as f64) as usize).min(samples.len() - 1)
                    });
                    select_ranks(&mut selected, &ranks, 0);
                    for rank in ranks {
                        assert_eq!(selected[rank], sorted[rank]);
                    }
                    selected.sort_unstable();
                    assert_eq!(selected, sorted);
                }
                assert_matches_sort(samples);
            }
        }
    }

    #[test]
    fn selection_matches_sort_at_percentile_boundaries() {
        for len in (1..=130).chain([999, 1000, 1001, 1023, 1024, 1025, 9999, 10_000, 10_001]) {
            assert_matches_sort(vec![0; len]);
            assert_matches_sort(vec![123_456_789; len]);
            assert_matches_sort((0..len as u64).collect());
            assert_matches_sort((0..len as u64).rev().collect());
            let mut skewed = vec![42; len];
            skewed[len / 2] = 1_000_000_000_000;
            skewed[len - 1] = 0;
            assert_matches_sort(skewed);
        }
    }

    #[test]
    fn selection_matches_sort_for_seeded_large_inputs() {
        for seed in [1u64, 0xc73, 0x0123_4567_89ab_cdef] {
            let mut state = seed;
            for len in [32, 1024, 65_537, 1_000_000] {
                let samples: Vec<_> = (0..len)
                    .map(|_| {
                        state ^= state << 13;
                        state ^= state >> 7;
                        state ^= state << 17;
                        state % 1_000_000_000
                    })
                    .collect();
                assert_matches_sort(samples.iter().map(|v| v % 11).collect());
                assert_matches_sort(samples);
            }
        }
    }

    #[test]
    fn selection_preserves_large_values_and_integer_mean() {
        // Preserve the existing conversion order even near f64's precision limit.
        assert_matches_sort(vec![u64::MAX]);
        assert_matches_sort(vec![0, u64::MAX, 0, 0]);
        assert_matches_sort(vec![u64::MAX / 2, 0, u64::MAX / 2, 1]);
        assert_matches_sort(vec![1 << 53, (1 << 53) + 1, (1 << 53) + 3, 0]);
    }

    #[test]
    fn mean_handles_totals_below_at_and_above_u64_limit() {
        for samples in [
            vec![u64::MAX - 1, 0],
            vec![u64::MAX, 0],
            vec![u64::MAX, 1],
            vec![u64::MAX, 2],
            vec![u64::MAX, u64::MAX],
            vec![0, u64::MAX, 1, 2, u64::MAX, 0, 7],
        ] {
            assert_matches_sort(samples);
        }
    }

    #[test]
    fn mean_of_many_equal_samples_stays_equal_across_sum_overflow() {
        // At 2^20 samples the total is exactly 2^64 ns. Derive the expected
        // mean from one sample, independently of any summation algorithm.
        let value = 1u64 << 44;
        let expected = (value as f64 / 1e9).to_bits();
        for len in [(1 << 20) - 1, 1 << 20, (1 << 20) + 1] {
            let mut samples = vec![value; len];
            let got = latency_summary(&mut samples).unwrap();
            assert_eq!(got.mean.to_bits(), expected, "{len} equal samples");
            assert_eq!(got.min.to_bits(), expected);
            assert_eq!(got.max.to_bits(), expected);
            assert_eq!(got.percentiles.map(f64::to_bits), [expected; 9]);
            assert_eq!(samples.len(), len);
            assert!(samples.iter().all(|&ns| ns == value));
        }
    }

    #[test]
    fn wide_totals_preserve_selection_in_every_input_order() {
        let mut state = 0x0123_4567_89ab_cdefu64;
        for len in [1024, 1025, 4096] {
            let samples: Vec<_> = (0..len)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    state
                })
                .collect();
            let ties = samples
                .iter()
                .map(|ns| [0, 1 << 53, u64::MAX][(ns % 3) as usize])
                .collect();
            for mut values in [samples, ties] {
                assert_matches_sort(values.clone());
                values.sort_unstable();
                assert_matches_sort(values.clone());
                values.reverse();
                assert_matches_sort(values);
            }
        }
    }

    #[test]
    fn descending_groups_check_every_boundary() {
        for len in 0..=33 {
            let sorted: Vec<_> = (0..len)
                .rev()
                .map(|i| u64::MAX - len as u64 + i as u64)
                .collect();
            assert!(is_nonincreasing(&sorted));
            for i in 0..len {
                let mut changed = sorted.clone();
                changed[i] = 0;
                assert_eq!(
                    is_nonincreasing(&changed),
                    changed.is_sorted_by(|a, b| a >= b)
                );
                changed[i] = u64::MAX;
                assert_eq!(
                    is_nonincreasing(&changed),
                    changed.is_sorted_by(|a, b| a >= b)
                );
            }
            assert!(is_nonincreasing(&vec![u64::MAX; len]));
        }
    }

    fn check_histogram(mut samples: Vec<u64>) {
        let mut sorted = samples.clone();
        sorted.sort_unstable();
        let expected = latency_summary(&mut sorted).unwrap();
        let len = samples.len();
        let ranks = percentile_ranks(len);
        let mean = samples.iter().map(|&ns| u128::from(ns)).sum::<u128>() as f64 / len as f64 / 1e9;
        let got = histogram_summary(&mut samples, ranks, mean).expect("histogram should be used");
        assert_eq!(got.min.to_bits(), expected.min.to_bits());
        assert_eq!(got.mean.to_bits(), expected.mean.to_bits());
        assert_eq!(got.max.to_bits(), expected.max.to_bits());
        assert_eq!(
            got.percentiles.map(f64::to_bits),
            expected.percentiles.map(f64::to_bits)
        );
        samples.sort_unstable();
        assert_eq!(samples, sorted);
    }

    #[test]
    fn histogram_exact_with_quantization_and_outliers() {
        let n = 65536;
        let mut state = 0x9f1a_671b_302c_951du64;
        let mut samples: Vec<_> = (0..n)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                u64::MAX - (state % 128) * 16
            })
            .collect();
        // Neither these exceptions nor their residue should be discarded.
        samples[1] = 0;
        samples[n - 2] = u64::MAX - 3;
        samples[n - 3] = u64::MAX - 100_000;
        samples[37..102].fill(12);
        check_histogram(samples.clone());
        assert_matches_sort(samples);
        // A full-width shift and coincident percentile bins.
        let samples: Vec<_> = (0..n)
            .map(|i| if i % 3 == 0 { 0 } else { 1u64 << 63 })
            .collect();
        check_histogram(samples.clone());
        assert_matches_sort(samples);
    }

    #[test]
    fn coarse_histogram_refines_original_ranks() {
        let mut state = 0x2319_831a_671b_432du64;
        let mut samples: Vec<_> = (0..131072)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                if state % 5 == 0 {
                    1_000_000 + state % 1_000_000
                } else {
                    100_000 + state % 20_000
                }
            })
            .collect();
        // Extreme values outside the coarse window must remain exact,
        // including the min/max and tail percentile ranks.
        samples[1] = 0;
        samples[2] = u64::MAX;
        check_histogram(samples.clone());
        assert_matches_sort(samples);
    }

    #[test]
    fn histogram_fallback_preserves_all_samples() {
        let n = 32768;
        let mut samples: Vec<_> = (0..n).map(|i| 100_000 + (i % 1024) as u64).collect();
        samples[3 * n / 4..].fill(u64::MAX);
        let mut sorted = samples.clone();
        sorted.sort_unstable();
        let ranks = percentile_ranks(n);
        let mean = samples.iter().map(|&ns| u128::from(ns)).sum::<u128>() as f64 / n as f64 / 1e9;
        assert!(narrow_summary(&mut samples, ranks, mean, 100_000, 101_023, 0).is_none());
        samples.sort_unstable();
        assert_eq!(samples, sorted);
        // A coarse bucket that includes nearly all values is rejected before
        // the exact-selection compaction. No mutation is necessary.
        let mut samples: Vec<_> = (0..n).map(|i| (i % 123) as u64).collect();
        let before = samples.clone();
        assert!(broad_summary(&mut samples, ranks, 0.0, 32).is_none());
        assert_eq!(samples, before);
        assert_matches_sort(samples);
    }

    #[test]
    fn no_samples_have_no_summary() {
        assert!(latency_summary(&mut []).is_none());
    }

    /// Expected values worked out by hand rather than by re-running the
    /// formula: with 100 samples the index is floor(p/100 * 100), so p50 is
    /// the 51st sample rather than the 50th.
    #[test]
    fn percentile_indices_are_the_ones_oha_picks() {
        let mut lat = ms(&(1..=100).collect::<Vec<_>>());
        let s = latency_summary(&mut lat).unwrap();
        let got: Vec<u64> = s
            .percentiles
            .iter()
            .map(|p| (p * 1000.0).round() as u64)
            .collect();
        assert_eq!(
            got,
            vec![11, 26, 51, 76, 91, 96, 100, 100, 100],
            "p10 p25 p50 p75 p90 p95 p99 p99.9 p99.99, in milliseconds"
        );
        assert_eq!(s.min, 0.001);
        assert_eq!(s.max, 0.1);
        assert!((s.mean - 0.0505).abs() < 1e-12, "mean of 1..=100 ms");
    }

    #[test]
    fn the_top_percentiles_stay_inside_the_samples() {
        // oha reads values[(p/100 * len) as usize]; for the largest percentile
        // shb reports, 0.9999 * len is always below len, so the index is
        // always in range however few samples there are
        for len in [1usize, 2, 3, 7, 100, 10_000] {
            let mut lat = ms(&(1..=len as u64).collect::<Vec<_>>());
            let s = latency_summary(&mut lat).unwrap();
            for (p, v) in PERCENTILES.iter().zip(s.percentiles) {
                let idx = (p / 100.0 * len as f64) as usize;
                assert!(idx < len, "p{p} with {len} samples indexes past the end");
                assert_eq!(v, lat[idx] as f64 / 1e9, "p{p} with {len} samples");
            }
        }
    }

    #[test]
    fn a_single_sample_is_every_percentile() {
        let s = latency_summary(&mut ms(&[7])).unwrap();
        assert_eq!(s.min, 0.007);
        assert_eq!(s.max, 0.007);
        assert_eq!(s.mean, 0.007);
        assert!(s.percentiles.iter().all(|p| *p == 0.007));
    }

    #[test]
    fn samples_do_not_have_to_arrive_in_order() {
        let sorted = latency_summary(&mut ms(&[1, 2, 3, 4, 5])).unwrap();
        let shuffled = latency_summary(&mut ms(&[4, 1, 5, 3, 2])).unwrap();
        assert_eq!(sorted.percentiles, shuffled.percentiles);
        assert_eq!(sorted.min, shuffled.min);
        assert_eq!(sorted.max, shuffled.max);
    }

    #[test]
    fn response_batch_preserves_each_status_and_overlapping_start_times() {
        let mut stats = Stats::default();
        let mut batch = ResponseBatch::default();
        let start = Instant::now();
        for _ in 0..8 {
            batch.push(&mut stats, 200, start);
        }
        batch.push(&mut stats, 404, start);
        let later = batch.completion_time() + Duration::from_secs(1);
        batch.push(&mut stats, 404, later);
        batch.push(&mut stats, 200, start);
        batch.finish(&mut stats);

        assert_eq!(stats.completed, 11);
        assert_eq!(stats.status_counts[200], 9);
        assert_eq!(stats.status_counts[404], 2);
        let samples: Vec<_> = stats.latencies_ns.iter().copied().collect();
        assert_eq!(samples.len(), 11);
        assert_eq!(samples[..9], [samples[0]; 9]);
        assert_eq!(samples[9], 0);
        assert_eq!(samples[10], samples[0]);
    }

    #[test]
    fn recording_a_success_tallies_the_status_and_keeps_the_latency() {
        let mut stats = Stats::default();
        // Slept rather than backdated: `Instant` cannot name a time before the
        // run began, and what is under test is that the latency is measured
        // from the instant handed in.
        let start = Instant::now();
        std::thread::sleep(Duration::from_millis(5));
        stats.record_success(200, start);
        stats.record_success(404, start);
        stats.record_success(200, start);
        assert_eq!(stats.completed, 3);
        assert_eq!(stats.status_counts[200], 2);
        assert_eq!(stats.status_counts[404], 1);
        assert_eq!(stats.latencies_ns.len(), 3);
        assert!(stats.latencies_ns.iter().all(|ns| *ns >= 5_000_000));
    }

    #[test]
    fn recorded_latency_matches_saturating_duration_at_boundaries() {
        let start = Instant::now();
        let mut stats = Stats::default();
        for nanos in [
            0,
            1,
            999_999_999,
            1_000_000_000,
            1_000_000_001,
            u32::MAX as u64,
            86_400_000_000_000,
            31_536_000_000_000_000,
        ] {
            let end = start + Duration::from_nanos(nanos);
            for (start, end) in [(start, end), (end, start)] {
                let expected = end.saturating_duration_since(start).as_nanos() as u64;
                stats.record_success_at(200, start, end);
                assert_eq!(stats.latencies_ns.iter().last(), Some(&expected));
            }
        }
        // The non-tracing path must retain the same backwards-clock policy.
        stats.record_success(200, start + Duration::from_secs(3600));
        assert_eq!(stats.latencies_ns.iter().last(), Some(&0));
        assert_eq!(stats.completed, 17);
        assert_eq!(stats.status_counts[200], 17);
        assert_eq!(stats.latencies_ns.len(), 17);
    }

    /// Every three-digit status has a slot, so the table always sums to the
    /// completed count the report prints next to it. A 999 used to be
    /// counted as ok and left out of the table.
    #[test]
    fn every_three_digit_status_is_tallied() {
        let mut stats = Stats::default();
        for status in [0, 100, 200, 599, 600, 999] {
            stats.record_success(status, Instant::now());
        }
        assert_eq!(stats.completed, 6);
        assert_eq!(stats.status_counts.iter().sum::<u64>(), stats.completed);
        assert_eq!(stats.status_counts[999], 1);
        assert_eq!(stats.status_counts[600], 1);
    }

    #[test]
    fn merging_adds_every_counter() {
        let mut a = Stats::default();
        a.record_success(200, Instant::now());
        a.errors = 2;
        a.connect_errors = 1;
        a.bytes_received = 100;
        a.bytes_sent = 10;
        a.finish_requests(7, 4).unwrap();

        let mut b = Stats::default();
        b.record_success(200, Instant::now());
        b.record_success(500, Instant::now());
        b.errors = 3;
        b.connect_errors = 2;
        b.bytes_received = 200;
        b.bytes_sent = 20;
        b.finish_requests(11, 6).unwrap();

        a.merge(b);
        assert_eq!(a.completed, 3);
        assert_eq!(a.errors, 5);
        assert_eq!(a.connect_errors, 3);
        assert_eq!(a.bytes_received, 300);
        assert_eq!(a.bytes_sent, 30);
        assert_eq!(a.status_counts[200], 2);
        assert_eq!(a.status_counts[500], 1);
        assert_eq!(a.latencies_ns.len(), 3);
        assert_eq!((a.budget_used, a.unresolved), (18, 10));
    }

    fn assert_same_stats(actual: &Stats, expected: &Stats) {
        assert_eq!(actual.completed, expected.completed);
        assert_eq!(actual.errors, expected.errors);
        assert_eq!(actual.connect_errors, expected.connect_errors);
        assert_eq!(actual.budget_used, expected.budget_used);
        assert_eq!(actual.unresolved, expected.unresolved);
        assert_eq!(actual.bytes_received, expected.bytes_received);
        assert_eq!(actual.bytes_sent, expected.bytes_sent);
        assert_eq!(actual.latencies_ns, expected.latencies_ns);
        assert_eq!(actual.status_counts, expected.status_counts);
    }

    #[test]
    fn final_budget_preserves_samples_and_rejects_inconsistent_or_overflowed_ledgers() {
        let mut stats = Stats::default();
        stats.record_success(200, Instant::now());
        stats.errors = 2;
        stats.connect_errors = 1;
        let samples = stats.latencies_ns.clone();
        let pointer = stats.latencies_ns.iter().next().map(std::ptr::from_ref);
        stats.finish_requests(7, 4).unwrap();
        for (used, unresolved) in [(2, 0), (8, 4), (7, 0), (2, u64::MAX)] {
            let error = stats.finish_requests(used, unresolved).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            assert_eq!((stats.budget_used, stats.unresolved), (7, 4));
        }
        assert_eq!(stats.latencies_ns, samples);
        assert_eq!(
            stats.latencies_ns.iter().next().map(std::ptr::from_ref),
            pointer
        );
        assert_eq!(stats.status_counts[200], 1);
        assert_eq!(
            (stats.completed, stats.errors, stats.connect_errors),
            (1, 2, 1)
        );
        stats.completed = u64::MAX;
        assert!(stats.finish_requests(1, 0).is_err());
    }

    fn worker(id: usize) -> Stats {
        let mut stats = Stats::default();
        for i in 0..(id % 4) * 333 {
            stats.latencies_ns.push([0, 73, 73, u64::MAX][i % 4]);
            stats.status_counts[(i + id * 17) % 1000] += 1;
            stats.completed += 1;
        }
        stats.errors = id as u64 * 3;
        stats.connect_errors = id as u64;
        stats.bytes_received = id as u64 * 197;
        stats.bytes_sent = id as u64 * 97;
        stats
            .finish_requests(stats.completed + stats.errors + id as u64, id as u64)
            .unwrap();
        stats
    }

    #[test]
    fn a_single_worker_retains_its_samples_and_status_table() {
        for id in 0..4 {
            let mut input = worker(id);
            // Include an empty but reserved buffer and spare sample capacity.
            if input.latencies_ns.is_empty() {
                input.latencies_ns.reserve_first_chunk(4096);
            }
            let samples_pointer = input.latencies_ns.iter().next().map(std::ptr::from_ref);
            let capacity = input.latencies_ns.capacity();
            let status_pointer = input.status_counts.as_ptr();
            let result = merge_workers(vec![Ok::<_, ()>(input)]).unwrap();
            assert_same_stats(&result, &worker(id));
            assert_eq!(
                result.latencies_ns.iter().next().map(std::ptr::from_ref),
                samples_pointer
            );
            assert_eq!(result.latencies_ns.capacity(), capacity);
            assert_eq!(result.status_counts.as_ptr(), status_pointer);
        }
    }

    #[test]
    fn zero_workers_produce_empty_statistics() {
        let result = merge_workers(Vec::<Result<Stats, ()>>::new()).unwrap();
        assert_same_stats(&result, &Stats::default());
        assert_eq!(result.latencies_ns.capacity(), 0);
    }

    #[test]
    fn multiple_workers_keep_every_sample_and_counter_in_worker_order() {
        for count in [2, 4, 16] {
            for first in 0..4 {
                let mut expected = Stats::default();
                let mut inputs = Vec::new();
                for id in first..first + count {
                    expected.merge(worker(id));
                    inputs.push(Ok::<_, ()>(worker(id)));
                }
                let mut actual = merge_workers(inputs).unwrap();
                assert_same_stats(&actual, &expected);
                assert_eq!(
                    actual.latencies_ns.make_contiguous().len(),
                    expected.latencies_ns.len()
                );
            }
        }
    }

    #[test]
    fn uneven_workers_and_empty_reserved_buffers_merge_exactly() {
        for lengths in [[0, 0, 0, 0], [0, 1, 10003, 0], [10003, 0, 1, 7]] {
            let mut expected = Stats::default();
            let mut inputs = Vec::new();
            for (id, len) in lengths.into_iter().enumerate() {
                let mut input = worker(id);
                input.latencies_ns = LatencySamples::default();
                input.latencies_ns.reserve_first_chunk(len + 4096);
                input.completed = len as u64;
                input
                    .finish_requests(input.completed + input.errors + id as u64, id as u64)
                    .unwrap();
                input.status_counts.fill(0);
                for i in 0..len {
                    input.latencies_ns.push([u64::MAX, 0, 73, 73][(i + id) % 4]);
                    input.status_counts[(i + id) % 1000] += 1;
                }
                expected.completed += input.completed;
                expected.errors += input.errors;
                expected.connect_errors += input.connect_errors;
                expected.budget_used += input.budget_used;
                expected.unresolved += input.unresolved;
                expected.bytes_received += input.bytes_received;
                expected.bytes_sent += input.bytes_sent;
                for &sample in input.latencies_ns.iter() {
                    expected.latencies_ns.push(sample);
                }
                for (a, b) in expected
                    .status_counts
                    .iter_mut()
                    .zip(input.status_counts.iter())
                {
                    *a += *b;
                }
                inputs.push(Ok::<_, ()>(input));
            }
            let mut actual = merge_workers(inputs).unwrap();
            assert_same_stats(&actual, &expected);
            assert_eq!(
                actual.latencies_ns.make_contiguous().capacity(),
                expected.latencies_ns.len()
            );
        }
    }

    #[test]
    fn aggregation_returns_the_first_worker_error() {
        for count in [1, 2, 4, 16] {
            for first_error in 0..count {
                let results = (0..count)
                    .map(|id| {
                        if id >= first_error {
                            Err(id)
                        } else {
                            Ok(worker(id))
                        }
                    })
                    .collect();
                match merge_workers(results) {
                    Err(id) => assert_eq!(id, first_error),
                    Ok(_) => panic!("worker error was lost"),
                }
            }
        }
    }
}
