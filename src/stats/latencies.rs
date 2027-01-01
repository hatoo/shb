// 64 KiB per sample allocation. Growing the chunk directory moves only Vec
// descriptors; recording never copies older sample buffers.
const CHUNK_SAMPLES: usize = 8192;

#[derive(Clone, Debug, Default)]
pub struct LatencySamples {
    sealed: Vec<Vec<u64>>,
    sealed_len: usize,
    current: Vec<u64>,
    // (stored sample index, number of additional copies). Singleton samples
    // keep the original dense layout, including all traced requests.
    repeats: Vec<(usize, usize)>,
    extra: usize,
}

impl LatencySamples {
    pub fn len(&self) -> usize {
        self.stored_len() + self.extra
    }

    fn stored_len(&self) -> usize {
        self.sealed_len + self.current.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn capacity(&self) -> usize {
        self.sealed.iter().map(Vec::capacity).sum::<usize>() + self.current.capacity()
    }

    /// Optional startup reservation, bounded even for a huge request budget.
    pub fn reserve_first_chunk(&mut self, samples: usize) {
        assert!(self.is_empty());
        self.current.reserve_exact(samples.min(CHUNK_SAMPLES));
    }

    #[inline(always)]
    pub fn push(&mut self, sample: u64) {
        if self.current.len() == self.current.capacity() {
            self.next_chunk();
        }
        self.current.push(sample);
    }

    #[inline]
    pub(super) fn push_repeated(&mut self, sample: u64, mut count: usize) {
        // A run costs one sample and two usizes. Store short runs directly.
        if count >= 4 {
            self.repeats.push((self.stored_len(), count - 1));
            self.extra += count - 1;
            return self.push(sample);
        }
        if count == 1 {
            return self.push(sample);
        }
        while count != 0 {
            let len = self.current.len();
            if len == self.current.capacity() {
                self.next_chunk();
                continue;
            }
            let n = count.min(self.current.capacity() - len);
            self.current.resize(len + n, sample);
            count -= n;
        }
    }

    #[cold]
    #[inline(never)]
    fn next_chunk(&mut self) {
        self.seal_current();
        self.current = Vec::with_capacity(CHUNK_SAMPLES);
    }

    fn seal_current(&mut self) {
        if !self.current.is_empty() {
            self.sealed_len += self.current.len();
            self.sealed.push(std::mem::take(&mut self.current));
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &u64> {
        self.groups()
            .flat_map(|(ns, count)| std::iter::repeat_n(ns, count))
    }

    fn groups(&self) -> impl Iterator<Item = (&u64, usize)> {
        let mut repeats = self.repeats.iter().peekable();
        self.sealed
            .iter()
            .flat_map(|chunk| chunk.iter())
            .chain(self.current.iter())
            .enumerate()
            .map(move |(i, ns)| {
                let count = repeats
                    .next_if(|&&(at, _)| i == at)
                    .map_or(1, |&(_, extra)| extra + 1);
                (ns, count)
            })
    }

    /// Transfer ownership in worker order without copying any sample buffers.
    pub fn append(&mut self, mut other: Self) {
        if other.is_empty() {
            return;
        }
        if self.is_empty() {
            *self = other;
            return;
        }
        let offset = self.stored_len();
        self.extra += other.extra;
        self.repeats.extend(
            other
                .repeats
                .into_iter()
                .map(|(i, extra)| (offset + i, extra)),
        );
        self.seal_current();
        self.sealed_len += other.sealed_len;
        self.sealed.append(&mut other.sealed);
        self.current = other.current;
    }

    pub fn summary(&mut self) -> Option<super::LatencySummary> {
        // A weighted pair occupies two words. Keep the existing selection
        // path when the dense representation is smaller.
        if self.extra <= self.stored_len() {
            return super::latency_summary(self.make_contiguous());
        }
        let mut groups = Vec::with_capacity(self.stored_len());
        // Initialize the dense stored pairs and their singleton contribution
        // sequentially. Repeat indices are already in this same logical order;
        // apply extra weights separately instead of testing a peek on every row.
        let mut sum = 0u128;
        for chunk in self.sealed.iter().chain(std::iter::once(&self.current)) {
            groups.extend(chunk.iter().map(|&ns| {
                sum += u128::from(ns);
                (ns, 1)
            }));
        }
        for &(i, extra) in &self.repeats {
            let group = &mut groups[i];
            group.1 += extra;
            sum += u128::from(group.0) * extra as u128;
        }
        if prefer_weighted_selection(&groups) {
            return Some(weighted_selection_summary(&mut groups, self.len(), sum));
        }
        groups.sort_unstable_by_key(|&(ns, _)| ns);
        let mut i = 0;
        let mut end = groups[0].1;
        let percentiles = super::percentile_ranks(self.len()).map(|rank| {
            while rank >= end {
                i += 1;
                end += groups[i].1;
            }
            groups[i].0 as f64 / 1e9
        });
        Some(super::LatencySummary {
            min: groups[0].0 as f64 / 1e9,
            mean: sum as f64 / self.len() as f64 / 1e9,
            max: groups.last().unwrap().0 as f64 / 1e9,
            percentiles,
        })
    }

    /// Reporting only: materialize once, after the benchmark clock has stopped.
    /// A single chunk retains its allocation; multiple chunks use one exact
    /// reservation, freeing each old buffer as it is consumed.
    pub fn make_contiguous(&mut self) -> &mut Vec<u64> {
        if self.extra != 0 {
            let mut expanded = Vec::with_capacity(self.len());
            // Repeats are sparse indices into the stored samples. Copy the
            // singleton spans in bulk and fill only the repeated values.
            let mut repeats = self.repeats.iter().peekable();
            let mut offset = 0;
            for chunk in self.sealed.iter().chain(std::iter::once(&self.current)) {
                let end = offset + chunk.len();
                let mut from = 0;
                while let Some(&&(index, extra)) = repeats.peek() {
                    if index >= end {
                        break;
                    }
                    let at = index - offset;
                    expanded.extend_from_slice(&chunk[from..at]);
                    expanded.resize(expanded.len() + extra + 1, chunk[at]);
                    from = at + 1;
                    repeats.next();
                }
                expanded.extend_from_slice(&chunk[from..]);
                offset = end;
            }
            debug_assert!(repeats.next().is_none());
            debug_assert_eq!(expanded.len(), self.len());
            *self = expanded.into();
        }
        debug_assert!(self.capacity() >= self.len());
        if !self.sealed.is_empty() {
            let mut samples = Vec::with_capacity(self.len());
            for chunk in std::mem::take(&mut self.sealed) {
                samples.extend_from_slice(&chunk);
            }
            samples.append(&mut self.current);
            self.current = samples;
            self.sealed_len = 0;
        }
        &mut self.current
    }
}

// Choose between two exact algorithms. Sorting wins for small slices, ordered
// runs and low-cardinality values; a bounded sample detects those cases without
// scanning the full array. Sampling is solely a performance heuristic and
// never changes the rank or weight arithmetic.
#[inline(never)]
fn prefer_weighted_selection(groups: &[(u64, usize)]) -> bool {
    const PROBE: usize = 64;
    if groups.len() < PROBE * PROBE {
        return false;
    }
    let stride = groups.len() / PROBE + 1;
    let mut keys: [u64; PROBE] = std::array::from_fn(|i| groups[i * stride].0);
    if keys.is_sorted() || keys.is_sorted_by(|a, b| a >= b) {
        return false;
    }
    keys.sort_unstable();
    keys.windows(2).filter(|w| w[0] != w[1]).count() >= 47
}

#[inline(never)]
fn weighted_selection_summary(
    groups: &mut [(u64, usize)],
    len: usize,
    sum: u128,
) -> super::LatencySummary {
    let ranks = super::percentile_ranks(len);
    let (min, max) = groups.iter().fold((u64::MAX, 0), |(min, max), &(ns, _)| {
        (min.min(ns), max.max(ns))
    });
    let mut values = [0; 9];
    select_weighted_ranks(groups, &ranks, 0, &mut values);
    super::LatencySummary {
        min: min as f64 / 1e9,
        mean: sum as f64 / len as f64 / 1e9,
        max: max as f64 / 1e9,
        percentiles: values.map(|ns| ns as f64 / 1e9),
    }
}

// Resolve expanded-sample ranks in a sorted slice of weighted observations.
fn sorted_weighted_ranks<'a>(
    mut groups: impl Iterator<Item = &'a (u64, usize)>,
    ranks: &[usize],
    offset: usize,
    values: &mut [u64],
) {
    let (mut ns, count) = *groups.next().unwrap();
    let mut end = offset + count;
    for (&rank, value) in ranks.iter().zip(values) {
        while rank >= end {
            let (next_ns, count) = *groups.next().unwrap();
            ns = next_ns;
            end += count;
        }
        *value = ns;
    }
}

// Split by the median observation, not the median expanded sample. The
// weights of lower observations determine which requested expanded ranks
// fall in each child. A pivot can satisfy several ranks (including equal
// ranks). Balancing by stored observations bounds recursion irrespective
// of their weights; sorting the short leaves avoids repeated tiny scans.
fn select_weighted_ranks(
    groups: &mut [(u64, usize)],
    ranks: &[usize],
    offset: usize,
    values: &mut [u64],
) {
    if ranks.is_empty() {
        return;
    }
    if groups.len() <= 1024 {
        groups.sort_unstable_by_key(|&(ns, _)| ns);
        sorted_weighted_ranks(groups.iter(), ranks, offset, values);
        return;
    }
    let middle = groups.len() / 2;
    let (lower, pivot, upper) = groups.select_nth_unstable_by_key(middle, |&(ns, _)| ns);
    let first = offset + lower.iter().map(|&(_, count)| count).sum::<usize>();
    let end = first + pivot.1;
    let lo = ranks.partition_point(|&rank| rank < first);
    let hi = ranks.partition_point(|&rank| rank < end);
    values[lo..hi].fill(pivot.0);
    select_weighted_ranks(lower, &ranks[..lo], offset, &mut values[..lo]);
    select_weighted_ranks(upper, &ranks[hi..], end, &mut values[hi..]);
}

impl From<Vec<u64>> for LatencySamples {
    fn from(current: Vec<u64>) -> Self {
        Self {
            current,
            ..Self::default()
        }
    }
}

impl PartialEq for LatencySamples {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter())
    }
}

impl PartialEq<Vec<u64>> for LatencySamples {
    fn eq(&self, other: &Vec<u64>) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter())
    }
}

impl<const N: usize> PartialEq<[u64; N]> for LatencySamples {
    fn eq(&self, other: &[u64; N]) -> bool {
        self.len() == N && self.iter().eq(other.iter())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weighted_summary_matches_expanded_samples_across_workers() {
        for large_run in [4, 512, CHUNK_SAMPLES + 1] {
            let mut combined = LatencySamples::default();
            let mut expected = Vec::new();
            for worker in 0..3 {
                let mut part = LatencySamples::default();
                for i in 0..257 {
                    let count = if i % 29 == 0 { large_run } else { i % 4 };
                    let ns = [0, 5, u64::MAX, 73, 5, 11][(worker + i) % 6];
                    part.push_repeated(ns, count);
                    expected.extend(std::iter::repeat_n(ns, count));
                }
                combined.append(part);
            }
            assert_eq!(combined, expected);
            assert_eq!(combined.clone().make_contiguous(), &expected);
            let actual = combined.summary().unwrap();
            let oracle = super::super::latency_summary(&mut expected.clone()).unwrap();
            assert_eq!(actual.percentiles, oracle.percentiles);
            assert_eq!(actual.mean, oracle.mean);
            assert_eq!(actual.min, oracle.min);
            assert_eq!(actual.max, oracle.max);
            if large_run > 4 {
                assert!(combined.stored_len() < combined.len() / 2);
            }
        }
    }

    #[test]
    fn weighted_selection_matches_full_sort_with_wide_values_and_skewed_weights() {
        // Compare expanded ranks directly without materializing prohibitively
        // large weights. An equal-key pivot may cover any subset of its value.
        for distinct in [3, 32, 8193] {
            let mut rng = 0x8173_a3df_3e29_68bdu64;
            let mut groups: Vec<_> = (0..8193)
                .map(|i| {
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    let ns = u64::MAX - rng % distinct;
                    let count = if i % 23 == 0 {
                        usize::MAX / 8193 / 4
                    } else {
                        1 + (rng as usize % 19)
                    };
                    (ns, count)
                })
                .collect();
            let total = groups.iter().map(|&(_, count)| count).sum::<usize>();
            let mut ranks = super::super::percentile_ranks(total).to_vec();
            ranks.extend([0, 0, total / 2, total - 1, total - 1]);
            ranks.sort_unstable();
            let mut sorted = groups.clone();
            sorted.sort_unstable_by_key(|&(ns, _)| ns);
            let expected: Vec<_> = ranks
                .iter()
                .map(|&rank| {
                    let mut cumulative = 0;
                    for &(ns, count) in &sorted {
                        cumulative += count;
                        if rank < cumulative {
                            return ns;
                        }
                    }
                    unreachable!()
                })
                .collect();
            let mut actual = vec![0; ranks.len()];
            select_weighted_ranks(&mut groups, &ranks, 0, &mut actual);
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn large_compressed_worker_report_matches_expanded_sort_without_mutating_samples() {
        let mut rng = 0x71b5_f551_28a2_c88du64;
        let mut combined = LatencySamples::default();
        let mut expanded = Vec::new();
        for _ in 0..3 {
            let mut part = LatencySamples::default();
            for i in 0..8193 {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let ns = if i % 31 == 0 { u64::MAX } else { rng };
                let count = if i % 7 == 0 { 1 } else { 4 + rng as usize % 17 };
                part.push_repeated(ns, count);
                expanded.extend(std::iter::repeat_n(ns, count));
            }
            combined.append(part);
        }
        let groups: Vec<_> = combined.groups().map(|(&ns, count)| (ns, count)).collect();
        assert!(prefer_weighted_selection(&groups));
        assert!(combined.extra > combined.stored_len());
        let mut sorted = expanded.clone();
        sorted.sort_unstable();
        let len = sorted.len();
        let expected_mean =
            sorted.iter().map(|&ns| u128::from(ns)).sum::<u128>() as f64 / len as f64 / 1e9;
        let expected_ranks = super::super::percentile_ranks(len);
        for _ in 0..2 {
            let actual = combined.summary().unwrap();
            assert_eq!(actual.min.to_bits(), (sorted[0] as f64 / 1e9).to_bits());
            assert_eq!(
                actual.max.to_bits(),
                (sorted[len - 1] as f64 / 1e9).to_bits()
            );
            assert_eq!(actual.mean.to_bits(), expected_mean.to_bits());
            assert_eq!(
                actual.percentiles.map(f64::to_bits),
                expected_ranks.map(|rank| (sorted[rank] as f64 / 1e9).to_bits())
            );
            assert_eq!(combined, expanded);
        }
        assert_eq!(combined.stored_len(), groups.len());
    }

    #[test]
    fn materialized_weights_and_sum_are_exact_across_chunk_and_worker_boundaries() {
        // A weighted report can represent far more samples than can be
        // materialized. Keep the oracle as independently sorted pairs.
        let mut combined = LatencySamples::default();
        let mut expected = Vec::new();
        for worker in 0..4 {
            let mut part = LatencySamples::default();
            part.reserve_first_chunk(3);
            for i in 0..8197 {
                let ns = match (worker + i) % 5 {
                    0 => u64::MAX,
                    1 => u64::MAX - 1,
                    2 => (1u64 << 53) + 1,
                    3 => 0,
                    _ => i as u64,
                };
                // Cross the first reservation and the regular chunk boundary;
                // include a repeat at the first and last sample of workers.
                let count = if i == 0 {
                    usize::MAX / 8
                } else if matches!(i, 2 | 3 | 8194 | 8195 | 8196) {
                    131
                } else {
                    1
                };
                part.push_repeated(ns, count);
                expected.push((ns, count));
            }
            combined.append(part);
        }
        let len = expected.iter().map(|&(_, count)| count).sum::<usize>();
        let sum = expected
            .iter()
            .map(|&(ns, count)| u128::from(ns) * count as u128)
            .sum::<u128>();
        expected.sort_unstable_by_key(|&(ns, _)| ns);
        let ranks = super::super::percentile_ranks(len);
        let values = ranks.map(|rank| {
            let mut end = 0;
            for &(ns, count) in &expected {
                end += count;
                if rank < end {
                    return (ns as f64 / 1e9).to_bits();
                }
            }
            unreachable!()
        });
        let before = combined.clone();
        assert_eq!(combined.len(), len);
        for _ in 0..2 {
            let actual = combined.summary().unwrap();
            assert_eq!(
                actual.mean.to_bits(),
                (sum as f64 / len as f64 / 1e9).to_bits()
            );
            assert_eq!(actual.min.to_bits(), (expected[0].0 as f64 / 1e9).to_bits());
            assert_eq!(
                actual.max.to_bits(),
                (expected.last().unwrap().0 as f64 / 1e9).to_bits()
            );
            assert_eq!(actual.percentiles.map(f64::to_bits), values);
            assert_eq!(combined.sealed, before.sealed);
            assert_eq!(combined.sealed_len, before.sealed_len);
            assert_eq!(combined.current, before.current);
            assert_eq!(combined.repeats, before.repeats);
            assert_eq!(combined.extra, before.extra);
        }
    }

    #[test]
    fn weighted_strategy_keeps_sort_for_ordered_and_low_cardinality_inputs() {
        for size in [4095, 4096, 8193] {
            let sorted: Vec<_> = (0..size).map(|i| (i as u64, 4)).collect();
            assert!(!prefer_weighted_selection(&sorted));
            let reversed: Vec<_> = sorted.iter().rev().copied().collect();
            assert!(!prefer_weighted_selection(&reversed));
            let duplicates: Vec<_> = (0..size).map(|i| ((i * 17 % 32) as u64, 4)).collect();
            assert!(!prefer_weighted_selection(&duplicates));
        }
    }

    #[test]
    fn large_batch_has_one_stored_value_and_exact_ranks() {
        let mut samples = LatencySamples::default();
        samples.push_repeated(u64::MAX, 1_000_000);
        assert_eq!(samples.stored_len(), 1);
        assert_eq!(samples.len(), 1_000_000);
        assert_eq!(
            samples.summary().unwrap().percentiles,
            [u64::MAX as f64 / 1e9; 9]
        );
        assert_eq!(samples.stored_len(), 1);
    }

    #[test]
    fn bulk_expansion_preserves_order_at_chunk_and_worker_boundaries() {
        for spacing in [1, 7, 97, CHUNK_SAMPLES] {
            let mut samples = LatencySamples::default();
            let mut expected = Vec::new();
            for (worker, first_chunk, size) in [
                (0, 3, 2 * CHUNK_SAMPLES + 7),
                (1, 1, CHUNK_SAMPLES + 3),
                (2, CHUNK_SAMPLES, 0),
                (3, CHUNK_SAMPLES, CHUNK_SAMPLES + 1),
            ] {
                let mut part = LatencySamples::default();
                part.reserve_first_chunk(first_chunk);
                for i in 0..size {
                    // Runs at the first/last positions, on chunk boundaries
                    // and consecutive indices, interspersed with singletons.
                    let count = if i == 0
                        || i + 1 == size
                        || i == first_chunk - 1
                        || i == first_chunk
                        || i % spacing == 0
                    {
                        4 + i % 11
                    } else {
                        1
                    };
                    let value = u64::MAX - (i + worker) as u64;
                    part.push_repeated(value, count);
                    expected.extend(std::iter::repeat_n(value, count));
                }
                samples.append(part);
            }
            assert_eq!(samples.make_contiguous(), &expected);
            let pointer = samples.current.as_ptr();
            assert_eq!(samples.make_contiguous().as_ptr(), pointer);
            assert!(samples.repeats.is_empty());
            assert_eq!(samples.extra, 0);
            assert!(samples.sealed.is_empty());
            samples.push_repeated(73, 5);
            expected.extend([73; 5]);
            assert_eq!(samples.make_contiguous(), &expected);
        }
    }

    #[test]
    fn repeated_samples_span_partial_and_full_chunks() {
        let mut samples = LatencySamples::default();
        samples.reserve_first_chunk(3);
        samples.push(1);
        samples.push_repeated(2, 2 * CHUNK_SAMPLES + 3);
        samples.push_repeated(3, 1);
        samples.push_repeated(4, 0);
        assert!(
            samples.iter().copied().eq(std::iter::once(1)
                .chain(std::iter::repeat_n(2, 2 * CHUNK_SAMPLES + 3))
                .chain([3]))
        );
        assert!(samples.sealed.iter().all(|c| c.len() <= CHUNK_SAMPLES));
    }

    #[test]
    fn rollover_preserves_buffers_and_every_sample() {
        let mut samples = LatencySamples::default();
        samples.reserve_first_chunk(usize::MAX);
        assert_eq!(samples.capacity(), CHUNK_SAMPLES);
        samples.push(0);
        let first = samples.iter().next().unwrap() as *const u64;
        // Cross several directory growth boundaries without moving samples.
        for i in 1..CHUNK_SAMPLES * 17 + 17 {
            samples.push(i as u64);
        }
        assert_eq!(first, samples.iter().next().unwrap() as *const u64);
        assert!(samples.sealed.iter().all(|c| c.capacity() == CHUNK_SAMPLES));
        let expected: Vec<_> = (0..(CHUNK_SAMPLES * 17 + 17) as u64).collect();
        assert_eq!(samples, expected);
        assert_eq!(samples.make_contiguous(), &expected);
        samples.push(u64::MAX);
        assert_eq!(samples.iter().last(), Some(&u64::MAX));
        assert_eq!(samples.len(), expected.len() + 1);
    }

    #[test]
    fn merge_moves_partial_and_full_chunks_in_order() {
        let mut combined = LatencySamples::default();
        let mut expected = Vec::new();
        let mut addresses = Vec::new();
        for size in [0, 3, CHUNK_SAMPLES * 2 + 1, 0, 7] {
            let mut part = LatencySamples::default();
            for i in 0..size {
                let value = if i % 2 == 0 { u64::MAX } else { i as u64 };
                part.push(value);
                expected.push(value);
            }
            addresses.extend(part.iter().map(|v| v as *const u64));
            combined.append(part);
        }
        assert_eq!(
            combined.iter().map(|v| v as *const u64).collect::<Vec<_>>(),
            addresses
        );
        assert_eq!(combined.make_contiguous(), &expected);
        let pointer = combined.current.as_ptr();
        assert_eq!(combined.make_contiguous().as_ptr(), pointer);
    }
}
