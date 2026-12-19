use std::collections::VecDeque;

/// Consecutive client bidirectional streams have IDs four apart. Store each
/// run once, keeping the original FIFO order across gaps and retransmissions.
#[derive(Default)]
pub(super) struct SendQueue {
    runs: VecDeque<(u64, usize)>,
    len: usize,
}

impl SendQueue {
    pub(super) fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(super) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn push_batch(&mut self, first: u64, count: usize) {
        debug_assert!(count > 0);
        self.len += count;
        if let Some((start, n)) = self.runs.back_mut()
            && *start + 4 * *n as u64 == first
        {
            *n += count;
        } else {
            self.runs.push_back((first, count));
        }
    }

    pub(super) fn front(&self) -> Option<(u64, usize)> {
        self.runs.front().copied()
    }

    pub(super) fn consume(&mut self, count: usize) {
        let (first, n) = self.runs.front_mut().unwrap();
        debug_assert!(count <= *n);
        self.len -= count;
        if count == *n {
            self.runs.pop_front();
        } else {
            *first += 4 * count as u64;
            *n -= count;
        }
    }

    pub(super) fn pop_front(&mut self) -> Option<u64> {
        let (first, _) = self.front()?;
        self.consume(1);
        Some(first)
    }

    #[cfg(test)]
    pub(super) fn ids(&self) -> Vec<u64> {
        self.runs
            .iter()
            .flat_map(|&(first, count)| (0..count).map(move |i| first + 4 * i as u64))
            .collect()
    }
}

#[test]
fn partial_batches_and_requeued_streams_keep_fifo_order() {
    let mut queue = SendQueue::default();
    queue.push_batch(0, 4);
    queue.consume(2);
    queue.push_batch(16, 2);
    assert_eq!(queue.front(), Some((8, 4)));
    assert_eq!(queue.len(), 4);

    // Stream 8 needs another turn behind the remaining requests.
    let blocked = queue.pop_front().unwrap();
    assert_eq!(blocked, 8);
    queue.push_batch(blocked, 1);
    queue.push_batch(0, 2);
    assert_eq!(queue.front(), Some((12, 3)));
    assert_eq!(queue.ids(), [12, 16, 20, 8, 0, 4]);
    assert_eq!(queue.len(), 6);

    queue.consume(3);
    assert_eq!(queue.pop_front(), Some(8));
    assert_eq!(queue.front(), Some((0, 2)));
    queue.consume(2);
    assert!(queue.is_empty());
    assert_eq!(queue.pop_front(), None);
}
