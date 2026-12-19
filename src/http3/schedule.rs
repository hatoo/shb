//! Worker-local scheduling. Transport timers and optional request timeouts
//! use separate heaps, each with at most one entry per connection.
use super::{Conn, Connection, Duration, Instant, ReadySlots};

const ABSENT: usize = usize::MAX;

pub(super) struct Deadlines {
    heap: Vec<(Instant, usize)>,
    positions: Vec<usize>,
}

impl Deadlines {
    pub fn new(connections: usize) -> Self {
        Self {
            heap: Vec::with_capacity(connections),
            positions: vec![ABSENT; connections],
        }
    }

    pub fn next(&self) -> Option<Instant> {
        self.heap.first().map(|&(at, _)| at)
    }

    pub fn pop_due(&mut self, now: Instant) -> Option<usize> {
        let &(at, index) = self.heap.first()?;
        if at > now {
            return None;
        }
        self.set(index, None);
        Some(index)
    }

    /// A transport timer may be checked early, but never late. Keep an
    /// existing earlier check when ACKs postpone recovery; only an earlier
    /// deadline or cancellation needs a heap update on the receive hot path.
    pub fn check_by(&mut self, index: usize, at: Option<Instant>) {
        let position = self.positions[index];
        if position != ABSENT && at.is_some_and(|at| self.heap[position].0 <= at) {
            return;
        }
        self.set(index, at);
    }

    pub fn set(&mut self, index: usize, at: Option<Instant>) {
        let position = self.positions[index];
        match (position, at) {
            (ABSENT, None) => {}
            (ABSENT, Some(at)) => {
                let position = self.heap.len();
                self.heap.push((at, index));
                self.positions[index] = position;
                self.up(position);
            }
            (position, Some(at)) => {
                if self.heap[position].0 == at {
                    return;
                }
                self.heap[position].0 = at;
                self.repair(position);
            }
            (position, None) => {
                self.heap.swap_remove(position);
                self.positions[index] = ABSENT;
                if position < self.heap.len() {
                    self.positions[self.heap[position].1] = position;
                    self.repair(position);
                }
            }
        }
    }

    fn swap(&mut self, a: usize, b: usize) {
        self.heap.swap(a, b);
        self.positions[self.heap[a].1] = a;
        self.positions[self.heap[b].1] = b;
    }

    fn up(&mut self, mut position: usize) {
        while position > 0 {
            let parent = (position - 1) / 2;
            if self.heap[parent] <= self.heap[position] {
                break;
            }
            self.swap(parent, position);
            position = parent;
        }
    }

    fn repair(&mut self, mut position: usize) {
        if position > 0 && self.heap[position] < self.heap[(position - 1) / 2] {
            self.up(position);
            return;
        }
        loop {
            let left = position * 2 + 1;
            if left >= self.heap.len() {
                break;
            }
            let right = left + 1;
            let child = if right < self.heap.len() && self.heap[right] < self.heap[left] {
                right
            } else {
                left
            };
            if self.heap[position] <= self.heap[child] {
                break;
            }
            self.swap(position, child);
            position = child;
        }
    }
}

pub(super) struct Schedule {
    pub transport: Deadlines,
    pub requests: Option<Deadlines>,
    pub ready: Option<ReadySlots>,
    timeout: Option<Duration>,
    parallel: usize,
}

impl Schedule {
    pub fn new(
        connections: usize,
        timeout: Option<Duration>,
        parallel: usize,
        paced: bool,
    ) -> Self {
        Self {
            transport: Deadlines::new(connections),
            requests: timeout.map(|_| Deadlines::new(connections)),
            ready: paced.then(|| ReadySlots::new(connections)),
            timeout,
            parallel,
        }
    }

    pub fn update(&mut self, index: usize, conn: &Conn) {
        // Only the send CQE can make a closing socket ready for reuse.
        let timer = if conn.closing {
            None
        } else {
            conn.quic.as_ref().and_then(Connection::poll_timeout)
        };
        self.transport.check_by(index, timer);
        if let Some(requests) = &mut self.requests {
            requests.set(
                index,
                self.timeout.and_then(|limit| {
                    conn.streams
                        .slot(0)
                        .and_then(|oldest| oldest.start.checked_add(limit))
                }),
            );
        }
        if let Some(ready) = &mut self.ready {
            ready.set(
                index,
                !conn.closing
                    && (conn.fd < 0
                        || (conn.h3_ready
                            && conn.goaway.is_none()
                            && conn.streams.len() < self.parallel)),
            );
        }
    }

    pub fn next(&self) -> Option<Instant> {
        crate::uring::wait::earlier(
            self.transport.next(),
            self.requests.as_ref().and_then(Deadlines::next),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn updates_removals_and_due_order_match_a_linear_reference() {
        let start = Instant::now();
        for len in [1, 2, 17, 1000] {
            let mut deadlines = Deadlines::new(len);
            let mut expected = vec![None; len];
            let mut seed = 7u64;
            for turn in 0..10_000 {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                let index = (seed >> 32) as usize % len;
                let at = (seed & 3 != 0).then(|| start + Duration::from_millis((seed >> 8) % 100));
                deadlines.set(index, at);
                expected[index] = at;
                let next = expected
                    .iter()
                    .enumerate()
                    .filter_map(|(i, at)| at.map(|at| (at, i)))
                    .min();
                assert_eq!(deadlines.heap.first().copied(), next);
                assert_eq!(deadlines.heap.len(), expected.iter().flatten().count());
                for (pos, &(_, i)) in deadlines.heap.iter().enumerate() {
                    assert_eq!(deadlines.positions[i], pos);
                    if pos > 0 {
                        assert!(deadlines.heap[(pos - 1) / 2] <= deadlines.heap[pos]);
                    }
                }
                if turn % 3 == 0 {
                    let now = start + Duration::from_millis((seed >> 16) % 100);
                    let due = next.filter(|&(at, _)| at <= now).map(|(_, i)| i);
                    assert_eq!(deadlines.pop_due(now), due);
                    if let Some(i) = due {
                        expected[i] = None;
                    }
                }
            }
            let end = start + Duration::from_secs(1);
            let mut ordered: Vec<_> = expected
                .into_iter()
                .enumerate()
                .filter_map(|(i, at)| at.map(|at| (at, i)))
                .collect();
            ordered.sort();
            for (_, i) in ordered {
                assert_eq!(deadlines.pop_due(end), Some(i));
            }
            assert_eq!(deadlines.pop_due(end), None);
        }
    }

    #[test]
    fn postponed_transport_deadlines_keep_an_early_check_but_never_miss_an_earlier_one() {
        let start = Instant::now();
        let early = start + Duration::from_secs(1);
        let later = start + Duration::from_secs(2);
        let mut deadlines = Deadlines::new(1);
        deadlines.check_by(0, Some(early));
        deadlines.check_by(0, Some(later));
        assert_eq!(deadlines.pop_due(early), Some(0));
        // After rechecking the actual connection, rearm its current deadline.
        deadlines.check_by(0, Some(later));
        assert_eq!(deadlines.next(), Some(later));
        deadlines.check_by(0, Some(early));
        assert_eq!(deadlines.next(), Some(early));
        deadlines.check_by(0, None);
        assert_eq!(deadlines.pop_due(later), None);
    }

    #[test]
    fn completed_requests_move_the_deadline_before_timeout_processing() {
        use super::super::{InFlight, ResponseReader};
        let start = Instant::now();
        let limit = Duration::from_secs(1);
        let mut schedule = Schedule::new(1, Some(limit), 2, false);
        let mut conn = Conn::new();
        for (id, offset) in [(0, 0), (4, 1)] {
            conn.streams.push(
                id,
                InFlight {
                    start: start + Duration::from_secs(offset),
                    reader: ResponseReader::default(),
                    unsent: 0,
                },
            );
        }
        schedule.update(0, &conn);
        assert_eq!(schedule.next(), Some(start + limit));
        // A completion in the batch wins over the old request deadline.
        conn.streams.take(0);
        schedule.update(0, &conn);
        assert_eq!(
            schedule.requests.as_mut().unwrap().pop_due(start + limit),
            None
        );
        assert_eq!(
            schedule.next(),
            Some((start + Duration::from_secs(1)) + limit)
        );
        conn.streams.clear();
        schedule.update(0, &conn);
        assert_eq!(
            schedule
                .requests
                .as_mut()
                .unwrap()
                .pop_due(start + Duration::from_secs(3)),
            None
        );
    }

    #[test]
    fn draining_sends_cancels_timers_and_blocks_admission_until_socket_release() {
        let mut schedule = Schedule::new(1, Some(Duration::from_secs(1)), 4, true);
        let mut conn = Conn::new();
        let deadline = Instant::now() + Duration::from_millis(10);
        conn.closing = true;
        conn.sending = true;
        schedule.transport.set(0, Some(deadline));
        schedule.update(0, &conn);
        assert_eq!(schedule.transport.next(), None);
        assert_eq!(schedule.ready.as_ref().unwrap().next(0), None);
        conn.sending = false;
        conn.closing = false;
        schedule.update(0, &conn);
        assert_eq!(schedule.next(), None);
        assert_eq!(schedule.ready.as_ref().unwrap().next(0), Some(0));
        assert_eq!(schedule.transport.pop_due(deadline), None);
    }
}
