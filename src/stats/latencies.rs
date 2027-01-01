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

    // Large dense reports can retain their per-worker chunks. Probe the same
    // exact histogram windows as the contiguous path, and materialize only
    // the samples that actually need refinement. Ordered input needs no copy.
    #[inline(never)]
    fn chunked_summary(&mut self) -> Option<super::LatencySummary> {
        let len = self.stored_len();
        if !(32768..1usize << 31).contains(&len) {
            return None;
        }
        let mut chunks = self.sealed.iter().chain(std::iter::once(&self.current));
        let mut chunk = chunks.next()?;
        let mut offset = 0;
        let mut sample = std::array::from_fn(|i| {
            let at = super::probe_index(len, i);
            while at >= offset + chunk.len() {
                offset += chunk.len();
                chunk = chunks.next().unwrap();
            }
            chunk[at - offset]
        });
        // The probe only chooses an algorithm: verify order across every
        // chunk boundary before returning exact order statistics.
        if sample.is_sorted()
            && let Some(summary) = self.chunked_ordered_summary(len, false)
        {
            return Some(summary);
        }
        if sample.is_sorted_by(|a, b| a >= b)
            && let Some(summary) = self.chunked_ordered_summary(len, true)
        {
            return Some(summary);
        }
        sample.sort_unstable();
        if let Some((first, hi, shift)) = super::narrow_window(&sample) {
            return self.chunked_narrow_summary(len, first, hi, shift);
        }
        let shift = super::broad_shift(&sample)?;
        let bucket = |ns: u64| super::coarse_bucket(ns, shift);
        let mut counts = [0u32; super::HISTOGRAM_BINS + 1];
        let mut sum = 0u128;
        for chunk in self.sealed.iter().chain(std::iter::once(&self.current)) {
            for &ns in chunk {
                sum += u128::from(ns);
                counts[bucket(ns)] += 1;
            }
        }
        let ranks = super::percentile_ranks(len);
        let mean = sum as f64 / len as f64 / 1e9;
        let Some(plan) = super::broad_plan(&mut counts, len, ranks, shift) else {
            // This unordered input already rejected the same histogram.
            // Materialize only once, without repeating the histogram scan.
            return Some(super::selection_summary(
                self.make_contiguous(),
                ranks,
                mean,
            ));
        };
        let mut selected = Vec::with_capacity(plan.selected_total);
        if plan.selected_count != 0 {
            for chunk in self.sealed.iter().chain(std::iter::once(&self.current)) {
                for &ns in chunk {
                    if counts[bucket(ns)] & super::HISTOGRAM_MARK != 0 {
                        selected.push(ns);
                    }
                }
            }
        }
        Some(plan.finish(&mut selected, mean))
    }

    #[inline(never)]
    fn chunked_narrow_summary(
        &mut self,
        len: usize,
        first: u64,
        hi: u64,
        shift: u32,
    ) -> Option<super::LatencySummary> {
        let window = super::NarrowWindow::new(first, hi, shift)?;
        // Avoid a duplicate full scan on a poor narrow-window prediction.
        // A larger staggered probe is still only a performance heuristic.
        let mut chunks = self.sealed.iter().chain(std::iter::once(&self.current));
        let mut chunk = chunks.next()?;
        let mut offset = 0;
        let stride = len / 128;
        let mut misses = 0;
        for i in 0..128 {
            let at = i * stride + (i * 67 + i * i * 17) % stride;
            while at >= offset + chunk.len() {
                offset += chunk.len();
                chunk = chunks.next().unwrap();
            }
            misses += usize::from(window.bin(chunk[at - offset]).is_none());
            if misses > 8 {
                return None;
            }
        }
        let mut bins = [0u32; super::HISTOGRAM_BINS];
        let mut outside = Vec::new();
        let limit = len / 8;
        for chunk in self.sealed.iter().chain(std::iter::once(&self.current)) {
            for &ns in chunk {
                if let Some(i) = window.bin(ns) {
                    bins[i] += 1;
                } else {
                    if outside.len() == limit {
                        drop(outside);
                        let lat = self.make_contiguous();
                        let mean = lat.iter().map(|&x| u128::from(x)).sum::<u128>() as f64
                            / len as f64
                            / 1e9;
                        return Some(super::selection_summary(
                            lat,
                            super::percentile_ranks(len),
                            mean,
                        ));
                    }
                    outside.push(ns);
                }
            }
        }
        // Exact bins already contain the multiplicity of every inlier.
        // Only occupied values are representable, so skip empty bins.
        let sum = bins
            .iter()
            .enumerate()
            .filter(|&(_, &count)| count != 0)
            .map(|(i, &count)| u128::from(window.value(i)) * u128::from(count))
            .sum::<u128>()
            + outside.iter().map(|&ns| u128::from(ns)).sum::<u128>();
        super::narrow_finish(
            &bins,
            &mut outside,
            len,
            sum as f64 / len as f64 / 1e9,
            super::percentile_ranks(len),
            window,
        )
    }

    #[inline(never)]
    fn chunked_ordered_summary(&self, len: usize, reverse: bool) -> Option<super::LatencySummary> {
        // Reject unordered chunk endpoints cheaply before scanning any long
        // ordered prefix. The full within-chunk scan is still required.
        let mut last_endpoint = None;
        for chunk in self
            .sealed
            .iter()
            .chain(std::iter::once(&self.current))
            .filter(|c| !c.is_empty())
        {
            let first = chunk[0];
            let last = *chunk.last().unwrap();
            if (if reverse { first < last } else { first > last })
                || last_endpoint
                    .is_some_and(|prev| if reverse { prev < first } else { prev > first })
            {
                return None;
            }
            last_endpoint = Some(last);
        }
        let mut prev = None;
        let ranks = super::percentile_ranks(len);
        let mut all_ranks = [0usize; 11];
        all_ranks[1..10].copy_from_slice(&ranks);
        all_ranks[10] = len - 1;
        if reverse {
            all_ranks.reverse();
            for rank in &mut all_ranks {
                *rank = len - 1 - *rank;
            }
        }
        let mut values = [0u64; 11];
        let mut sum = 0u128;
        let mut offset = 0;
        let mut pos = 0;
        for chunk in self.sealed.iter().chain(std::iter::once(&self.current)) {
            if chunk.is_empty() {
                continue;
            }
            if let Some(last) = prev
                && (if reverse {
                    last < chunk[0]
                } else {
                    last > chunk[0]
                })
            {
                return None;
            }
            if if reverse {
                !super::is_nonincreasing(chunk)
            } else {
                !chunk.is_sorted()
            } {
                return None;
            }
            prev = chunk.last().copied();
            sum += chunk.iter().map(|&x| u128::from(x)).sum::<u128>();
            while pos < all_ranks.len() && all_ranks[pos] < offset + chunk.len() {
                values[pos] = chunk[all_ranks[pos] - offset];
                pos += 1;
            }
            offset += chunk.len();
        }
        debug_assert_eq!(pos, all_ranks.len());
        if reverse {
            values.reverse();
        }
        Some(super::LatencySummary {
            min: values[0] as f64 / 1e9,
            mean: sum as f64 / len as f64 / 1e9,
            max: values[10] as f64 / 1e9,
            percentiles: std::array::from_fn(|i| values[i + 1] as f64 / 1e9),
        })
    }

    #[inline(never)]
    pub fn summary(&mut self) -> Option<super::LatencySummary> {
        if self.extra == 0
            && !self.sealed.is_empty()
            && let Some(summary) = self.chunked_summary()
        {
            return Some(summary);
        }
        self.summary_fallback()
    }

    #[inline(never)]
    fn summary_fallback(&mut self) -> Option<super::LatencySummary> {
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
        let len = self.len();
        match weighted_method(&groups, len) {
            WeightedMethod::Sort => {}
            WeightedMethod::Select => {
                return Some(weighted_selection_summary(&mut groups, len, sum));
            }
            WeightedMethod::Coarse(shift) => {
                let ranks = super::percentile_ranks(len);
                let mean = sum as f64 / len as f64 / 1e9;
                if let Some(summary) =
                    weighted_broad_histogram(&mut groups, len, ranks, mean, shift)
                {
                    return Some(summary);
                }
                return Some(weighted_selection_summary(&mut groups, len, sum));
            }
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

// Choose among exact algorithms. Sorting wins for small slices, ordered
// runs and low-cardinality values; a bounded sample detects those cases without
// scanning the full array. Sampling is solely a performance heuristic and
// never changes the rank or weight arithmetic.
enum WeightedMethod {
    Sort,
    Select,
    Coarse(u32),
}

#[inline(never)]
fn weighted_method(groups: &[(u64, usize)], len: usize) -> WeightedMethod {
    const PROBE: usize = 64;
    if groups.len() < PROBE * PROBE {
        return WeightedMethod::Sort;
    }
    let stride = groups.len() / PROBE + 1;
    let mut keys: [u64; PROBE] = std::array::from_fn(|i| groups[i * stride].0);
    if keys.is_sorted() || keys.is_sorted_by(|a, b| a >= b) {
        return WeightedMethod::Sort;
    }
    keys.sort_unstable();
    if keys.windows(2).filter(|w| w[0] != w[1]).count() < 47 {
        return WeightedMethod::Sort;
    }
    // Reuse the sorted selection probe. Only strongly right-skewed,
    // high-cardinality reports amortize a coarse histogram scan.
    if groups.len() >= 32768
        && len < 1usize << 31
        && keys[54] - keys[32] > (keys[32] - keys[8]).saturating_mul(3)
    {
        return WeightedMethod::Coarse((64 - keys[54].leading_zeros()).saturating_sub(12));
    }
    WeightedMethod::Select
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

// Reporting only, once after the benchmark measurement has stopped.
#[cold]
#[inline(never)]
fn weighted_broad_histogram(
    groups: &mut [(u64, usize)],
    len: usize,
    ranks: [usize; 9],
    mean: f64,
    shift: u32,
) -> Option<super::LatencySummary> {
    // len is the expanded population, bounded below the high marker bit
    // by weighted_method. Every positive group weight fits the counters.
    debug_assert!(len < 1usize << 31);
    let bucket = |ns: u64| super::coarse_bucket(ns, shift);
    let mut counts = [0u32; super::HISTOGRAM_BINS + 1];
    for &(ns, weight) in groups.iter() {
        counts[bucket(ns)] += weight as u32;
    }
    let mut plan = super::broad_plan(&mut counts, len, ranks, shift)?;
    // The plan uses expanded ranks, but refine only the stored groups
    // in marked buckets. The existing weighted selector interprets those
    // ranks using their exact weights; no expanded sample copy is needed.
    let mut j = 0;
    if plan.selected_count != 0 {
        for i in 0..groups.len() {
            if counts[bucket(groups[i].0)] & super::HISTOGRAM_MARK != 0 {
                groups.swap(i, j);
                j += 1;
            }
        }
        debug_assert_eq!(
            groups[..j].iter().map(|g| g.1).sum::<usize>(),
            plan.selected_total
        );
        let mut selected = [0u64; 11];
        select_weighted_ranks(
            &mut groups[..j],
            &plan.selected_ranks[..plan.selected_count],
            0,
            &mut selected[..plan.selected_count],
        );
        for (k, ns) in selected.into_iter().enumerate().take(plan.selected_count) {
            plan.values[plan.selected_positions[k]] = ns;
        }
    }
    Some(super::LatencySummary {
        min: plan.values[0] as f64 / 1e9,
        mean,
        max: plan.values[10] as f64 / 1e9,
        percentiles: std::array::from_fn(|i| plan.values[i + 1] as f64 / 1e9),
    })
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

    fn dense_chunks(values: &[u64]) -> LatencySamples {
        let mut combined = LatencySamples::default();
        // Worker boundaries are deliberately unrelated to CHUNK_SAMPLES.
        for (worker, size) in [3, 8197, 319, values.len() - 8519].into_iter().enumerate() {
            let mut part = LatencySamples::default();
            part.reserve_first_chunk(1 + worker * 19);
            let from = combined.len();
            for &value in &values[from..from + size] {
                part.push(value);
            }
            combined.append(part);
        }
        combined
    }

    fn assert_dense_summary(samples: &mut LatencySamples, values: &[u64]) {
        let mut sorted = values.to_vec();
        sorted.sort_unstable();
        let len = sorted.len();
        let expected = [
            sorted[0] as f64 / 1e9,
            sorted.iter().map(|&x| u128::from(x)).sum::<u128>() as f64 / len as f64 / 1e9,
            sorted[len - 1] as f64 / 1e9,
        ]
        .into_iter()
        .chain(super::super::percentile_ranks(len).map(|i| sorted[i] as f64 / 1e9))
        .map(f64::to_bits)
        .collect::<Vec<_>>();
        for _ in 0..2 {
            let got = samples.summary().unwrap();
            assert_eq!(
                [got.min, got.mean, got.max]
                    .into_iter()
                    .chain(got.percentiles)
                    .map(f64::to_bits)
                    .collect::<Vec<_>>(),
                expected
            );
            let mut actual = samples.iter().copied().collect::<Vec<_>>();
            actual.sort_unstable();
            assert_eq!(actual, sorted);
        }
    }

    #[test]
    fn chunked_exact_reports_retain_original_chunks_and_all_bits() {
        const N: usize = 65_537;
        let mut seed = 0x7939_e645_37ea_91e1u64;
        let mut random = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut narrow: Vec<_> = (0..N).map(|_| u64::MAX - random() % 128 * 16).collect();
        narrow[1] = 0;
        narrow[N - 2] = u64::MAX - 3;
        narrow[N - 3] = u64::MAX - 100_000;
        let mut broad: Vec<_> = (0..N)
            .map(|_| {
                let x = random();
                if x % 5 == 0 {
                    1_000_000 + x % 1_000_000
                } else {
                    100_000 + x % 20_000
                }
            })
            .collect();
        broad[1] = 0;
        broad[2] = u64::MAX;
        for values in [
            narrow,
            broad,
            (0..N).map(|i| i as u64).collect(),
            (0..N).map(|i| u64::MAX - i as u64).collect(),
            vec![u64::MAX; N],
            (0..N)
                .map(|i| if i % 3 == 0 { 0 } else { 1u64 << 63 })
                .collect(),
        ] {
            let mut samples = dense_chunks(&values);
            let addresses: Vec<_> = samples.iter().map(|v| v as *const u64).collect();
            assert!(samples.chunked_summary().is_some());
            assert_dense_summary(&mut samples, &values);
            assert_eq!(samples.iter().copied().collect::<Vec<_>>(), values);
            assert_eq!(
                samples.iter().map(|v| v as *const u64).collect::<Vec<_>>(),
                addresses
            );
            assert!(!samples.sealed.is_empty());
        }
    }

    #[test]
    fn chunked_probe_never_assumes_order_at_worker_boundaries() {
        let n = 65_537;
        let mut values: Vec<_> = (0..n).map(|i| i as u64).collect();
        // Neither inversion is in the original probe, one crosses a worker
        // boundary. The exact summary must not treat this as ordered.
        values.swap(2, 3);
        values.swap(8518, 8519);
        let mut samples = dense_chunks(&values);
        assert!(samples.chunked_ordered_summary(n, false).is_none());
        assert_dense_summary(&mut samples, &values);
        values.reverse();
        let mut samples = dense_chunks(&values);
        assert!(samples.chunked_ordered_summary(n, true).is_none());
        assert_dense_summary(&mut samples, &values);
    }

    #[test]
    fn chunked_histogram_fallback_preserves_every_sample_after_misleading_probes() {
        let n = 65_536;
        // The first and larger probe both see only inliers, despite a quarter
        // of the actual values missing the narrow quantized window.
        let mut values: Vec<_> = (0..n)
            .map(|i| {
                if i % 4 == 0 {
                    u64::MAX
                } else {
                    100_000 + (i % 127) as u64
                }
            })
            .collect();
        for i in 0..32 {
            values[super::super::probe_index(n, i)] = 100_000 + (i * 53 % 127) as u64;
        }
        let stride = n / 128;
        for i in 0..128 {
            values[i * stride + (i * 67 + i * i * 17) % stride] = 100_000 + (i * 41 % 127) as u64;
        }
        let mut samples = dense_chunks(&values);
        assert!(samples.chunked_summary().is_some()); // after exact fallback
        assert!(samples.sealed.is_empty());
        assert_dense_summary(&mut samples, &values);
        // The coarse probe selects a huge bucket; direct fallback must not
        // lose a value, duplicate an index, or round the mean.
        let mut values: Vec<_> = (0..n).map(|i| 100_000 + (i % 127) as u64).collect();
        for i in 0..32 {
            values[super::super::probe_index(n, i)] = if i % 5 == 0 {
                1_000_000_000 + i as u64 * 100_000_000
            } else {
                100_000 + (i * 53 % 127) as u64
            };
        }
        let mut samples = dense_chunks(&values);
        assert!(samples.chunked_summary().is_some());
        assert!(samples.sealed.is_empty());
        assert_dense_summary(&mut samples, &values);
    }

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
        assert!(!matches!(
            weighted_method(&groups, usize::MAX),
            WeightedMethod::Sort
        ));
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
            assert!(matches!(
                weighted_method(&sorted, usize::MAX),
                WeightedMethod::Sort
            ));
            let reversed: Vec<_> = sorted.iter().rev().copied().collect();
            assert!(matches!(
                weighted_method(&reversed, usize::MAX),
                WeightedMethod::Sort
            ));
            let duplicates: Vec<_> = (0..size).map(|i| ((i * 17 % 32) as u64, 4)).collect();
            assert!(matches!(
                weighted_method(&duplicates, usize::MAX),
                WeightedMethod::Sort
            ));
        }
    }

    fn weighted_oracle(groups: &[(u64, usize)]) -> super::super::LatencySummary {
        let mut sorted = groups.to_vec();
        sorted.sort_unstable_by_key(|g| g.0);
        let len = sorted.iter().map(|g| g.1).sum::<usize>();
        let sum = sorted
            .iter()
            .map(|&(ns, weight)| u128::from(ns) * weight as u128)
            .sum::<u128>();
        let ranks = super::super::percentile_ranks(len);
        let mut i = 0;
        let mut end = sorted[0].1;
        super::super::LatencySummary {
            min: sorted[0].0 as f64 / 1e9,
            mean: sum as f64 / len as f64 / 1e9,
            max: sorted.last().unwrap().0 as f64 / 1e9,
            percentiles: ranks.map(|rank| {
                while rank >= end {
                    i += 1;
                    end += sorted[i].1;
                }
                sorted[i].0 as f64 / 1e9
            }),
        }
    }

    fn summary_bits(s: super::super::LatencySummary) -> [u64; 12] {
        let mut bits = [0; 12];
        bits[..3].copy_from_slice(&[s.min.to_bits(), s.mean.to_bits(), s.max.to_bits()]);
        bits[3..].copy_from_slice(&s.percentiles.map(f64::to_bits));
        bits
    }

    #[test]
    fn weighted_coarse_histogram_is_exact_with_large_weights_and_extremes() {
        // An exact-width bucket needs no refinement except the overflow
        // bucket. Expanded counts approach the reserved marker bit.
        let mut groups = vec![
            (u64::MAX, 1),
            (4096, 4),
            (0, 1),
            (123, (1usize << 31) - 10),
            (4095, 2),
        ];
        let expected = summary_bits(weighted_oracle(&groups));
        let len = groups.iter().map(|g| g.1).sum();
        let mean = weighted_oracle(&groups).mean;
        let actual = weighted_broad_histogram(
            &mut groups,
            len,
            super::super::percentile_ranks(len),
            mean,
            0,
        )
        .unwrap();
        assert_eq!(summary_bits(actual), expected);
        // Coarse bins must refine the exact weighted ranks, including tied
        // values, singleton extrema and a sparse overflow bucket.
        let mut rng = 0x31ab_8d9c_7143_109bu64;
        let mut groups: Vec<_> = (0..65537)
            .map(|i| {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let ns = if i == 0 {
                    0
                } else if i == 1 {
                    u64::MAX
                } else {
                    (rng % 200_000) * 7
                };
                (
                    ns,
                    if i % 3 == 0 {
                        1
                    } else {
                        4 + rng as usize % 125
                    },
                )
            })
            .collect();
        let expected = summary_bits(weighted_oracle(&groups));
        let len = groups.iter().map(|g| g.1).sum();
        let mean = weighted_oracle(&groups).mean;
        let mut before = groups.clone();
        before.sort_unstable();
        let actual = weighted_broad_histogram(
            &mut groups,
            len,
            super::super::percentile_ranks(len),
            mean,
            10,
        )
        .unwrap();
        assert_eq!(summary_bits(actual), expected);
        groups.sort_unstable();
        assert_eq!(groups, before);

        // A poor histogram rejects before moving any group.
        let mut groups = vec![(100, 8), (101, 16), (102, 32)];
        let before = groups.clone();
        let len = groups.iter().map(|g| g.1).sum();
        assert!(
            weighted_broad_histogram(
                &mut groups,
                len,
                super::super::percentile_ranks(len),
                weighted_oracle(&before).mean,
                16
            )
            .is_none()
        );
        assert_eq!(groups, before);
    }

    #[test]
    fn compressed_skewed_report_uses_exact_weighted_coarse_path() {
        let mut samples = LatencySamples::default();
        let mut rng = 0x574a_b1c6_0192_2bb1u64;
        for worker in 0..3 {
            let mut part = LatencySamples::default();
            for i in 0..65537 {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let ns = if i == 0 && worker == 0 {
                    0
                } else if i == 1 && worker == 0 {
                    u64::MAX
                } else if rng % 5 == 0 {
                    1_000_000 + rng % 1_000_000
                } else {
                    100_000 + rng % 20_000
                };
                let weight = if i % 7 == 0 { 1 } else { 4 + rng as usize % 29 };
                part.push_repeated(ns, weight);
            }
            samples.append(part);
        }
        let groups: Vec<_> = samples.groups().map(|(&ns, weight)| (ns, weight)).collect();
        let len = samples.len();
        assert!(matches!(
            weighted_method(&groups, len),
            WeightedMethod::Coarse(_)
        ));
        // Counts at or beyond the marker boundary stay with exact selection.
        assert!(matches!(
            weighted_method(&groups, 1usize << 31),
            WeightedMethod::Select
        ));
        let expected = summary_bits(weighted_oracle(&groups));
        let original = samples.clone();
        for _ in 0..2 {
            assert_eq!(summary_bits(samples.summary().unwrap()), expected);
            assert_eq!(samples.sealed, original.sealed);
            assert_eq!(samples.current, original.current);
            assert_eq!(samples.repeats, original.repeats);
            assert_eq!(samples.extra, original.extra);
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
