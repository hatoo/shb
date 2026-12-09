//! Ordered connection slots without scanning inactive connection state.

/// Each summary bit identifies a nonempty word in the level below it. Finding
/// the next slot skips empty ranges, including an entirely empty set, without
/// walking every bitmap word. Storage is allocated once per worker.
pub(crate) struct ReadySlots {
    levels: Vec<Vec<u64>>,
    len: usize,
}

impl ReadySlots {
    pub fn new(len: usize) -> Self {
        let mut levels = Vec::new();
        let mut words = len.div_ceil(64);
        while words != 0 {
            levels.push(vec![0; words]);
            if words == 1 {
                break;
            }
            words = words.div_ceil(64);
        }
        Self { levels, len }
    }

    /// Marks coalesce: an idle socket's EOF must not enqueue it a second time.
    pub fn set(&mut self, mut index: usize, ready: bool) {
        assert!(index < self.len);
        for level in &mut self.levels {
            let word = &mut level[index / 64];
            let was_empty = *word == 0;
            let bit = 1 << (index % 64);
            if ready {
                *word |= bit;
            } else {
                *word &= !bit;
            }
            if (*word == 0) == was_empty {
                break;
            }
            index /= 64;
        }
    }

    pub fn next(&self, from: usize) -> Option<usize> {
        if from >= self.len {
            return None;
        }
        self.next_at(0, from)
    }

    fn next_at(&self, level: usize, from: usize) -> Option<usize> {
        let words = &self.levels[level];
        let word_index = from / 64;
        let remaining = *words.get(word_index)? & (u64::MAX << (from % 64));
        if remaining != 0 {
            return Some(word_index * 64 + remaining.trailing_zeros() as usize);
        }
        if level + 1 == self.levels.len() {
            return None;
        }
        let next_word = self.next_at(level + 1, word_index + 1)?;
        Some(next_word * 64 + words[next_word].trailing_zeros() as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn matches_ordered_set_across_summary_boundaries_and_duplicate_marks() {
        for len in [0, 1, 63, 64, 65, 4096, 4097, 1 << 20] {
            let mut slots = ReadySlots::new(len);
            let mut expected = BTreeSet::new();
            let mut seed = 7usize;
            for _ in 0..4000 {
                if len == 0 {
                    assert_eq!(slots.next(0), None);
                    break;
                }
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                let index = (seed >> 8) % len;
                let ready = seed & 3 != 0;
                slots.set(index, ready);
                slots.set(index, ready);
                if ready {
                    expected.insert(index);
                } else {
                    expected.remove(&index);
                }
                for from in [0, index, index + 1, len] {
                    assert_eq!(slots.next(from), expected.range(from..).next().copied());
                }
            }
            for index in expected {
                assert_eq!(slots.next(0), Some(index));
                slots.set(index, false);
            }
            assert_eq!(slots.next(0), None);
        }
    }
}
