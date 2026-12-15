// 64 KiB per sample allocation. Growing the chunk directory moves only Vec
// descriptors; recording never copies older sample buffers.
const CHUNK_SAMPLES: usize = 8192;

#[derive(Clone, Debug, Default)]
pub struct LatencySamples {
    sealed: Vec<Vec<u64>>,
    sealed_len: usize,
    current: Vec<u64>,
}

impl LatencySamples {
    pub fn len(&self) -> usize {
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
        self.sealed
            .iter()
            .flat_map(|chunk| chunk.iter())
            .chain(self.current.iter())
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
        self.seal_current();
        self.sealed_len += other.sealed_len;
        self.sealed.append(&mut other.sealed);
        self.current = other.current;
    }

    /// Reporting only: materialize once, after the benchmark clock has stopped.
    /// A single chunk retains its allocation; multiple chunks use one exact
    /// reservation, freeing each old buffer as it is consumed.
    pub fn make_contiguous(&mut self) -> &mut Vec<u64> {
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
