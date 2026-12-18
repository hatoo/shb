//! Requests in flight, found by stream number rather than searched for
//!
//! Both HTTP/2 and HTTP/3 hand out stream ids in order and evenly spaced, so a
//! request's id already says where it is: one slot per id, with the front
//! trimmed as requests finish. Scanning a list instead cost a third of the
//! HTTP/2 worker's userspace at 128 streams a connection, and grew with the
//! parallelism the run asked for.

/// `SHIFT` is the gap between consecutive ids, as a power of two, and `OFFSET`
/// is what ours leave in the bits below it. Both belong to the protocol rather
/// than to the run, so they are constants: the mask and the shift below fold
/// into immediates, and what is left of a lookup is an `and` and a subtract.
pub struct Ring<T, const SHIFT: u32, const OFFSET: u64> {
    /// In stream order, oldest first. A `VecDeque` is the obvious shape for
    /// this and was what it used to be, but wrapping a logical index onto a
    /// ring buffer cost more than everything else the lookup does: a plain
    /// vector with a moving front indexes by adding.
    slots: Vec<Option<T>>,
    /// While requests are in flight, `slots[head]` holds the oldest one.
    /// All slots before it have retired.
    head: usize,
    /// Stream number of `slots[head]`
    base: u64,
    /// How many slots hold a request
    open: usize,
}

/// Minimum retired prefix length before moving the remaining slots.
const COMPACT_FLOOR: usize = 64;

/// HTTP/2 client streams are 1, 3, 5 (RFC 9113 Section 5.1.1)
pub type H2Ring<T> = Ring<T, 1, 1>;

/// HTTP/3 client bidirectional streams are 0, 4, 8 (RFC 9000 Section 2.1)
pub type H3Ring<T> = Ring<T, 2, 0>;

impl<T> H3Ring<T> {
    /// Update a live stream and take it only if the update permits recycling.
    #[inline]
    pub fn take_if(&mut self, id: u64, release: impl FnOnce(&mut T) -> bool) -> Option<T> {
        let i = self.index(id)?;
        let item = self.slots[i].take_if(release)?;
        self.removed(i);
        Some(item)
    }

    /// Consecutive stream slots starting at `id`, including any holes.
    pub fn slots_from_mut(&mut self, id: u64) -> Option<&mut [Option<T>]> {
        let start = self.index(id)?;
        Some(&mut self.slots[start..])
    }

    #[cfg(test)]
    pub fn position(&self, id: u64) -> Option<usize> {
        self.index(id).map(|i| i - self.head)
    }

    #[cfg(test)]
    pub fn base_stream(&self) -> u64 {
        self.base
    }

    /// Derive client bidirectional stream IDs before skipping holes.
    pub fn entries_mut(&mut self) -> impl Iterator<Item = (u64, &mut T)> {
        let base = self.base;
        self.slots[self.head..]
            .iter_mut()
            .enumerate()
            .filter_map(move |(i, slot)| Some(((base + i as u64) << 2, slot.as_mut()?)))
    }
}

impl<T> H2Ring<T> {
    /// Retire a consecutive prefix of occupied slots inspected in wire order.
    /// If the whole ring drained, clear it without writing None to every slot.
    #[inline(never)]
    pub fn retire_prefix(&mut self, count: usize) {
        if count == 0 {
            return;
        }
        let end = self.head + count;
        debug_assert!(self.slots[self.head..end].iter().all(Option::is_some));
        self.open -= count;
        self.base += count as u64;
        if end == self.slots.len() {
            self.slots.clear();
            self.head = 0;
        } else {
            self.slots[self.head..end].fill_with(|| None);
            self.head = end;
            if self.slots[end].is_none() {
                self.settle();
            }
        }
    }

    /// Responses often arrive in request order. For the oldest stream the
    /// slot is already known, including after jumping over completed streams.
    #[inline(always)]
    pub fn remove_response<R>(
        &mut self,
        stream_id: u32,
        inspect: impl FnOnce(&T) -> R,
    ) -> Option<R> {
        let id = u64::from(stream_id);
        if id == (self.base << 1) | 1 {
            self.remove_at(self.head, inspect)
        } else {
            self.remove_with(id, inspect)
        }
    }

    /// Retire streams above a GOAWAY's last-stream id, in ascending order.
    /// The boundary can be even (or zero), although our stream ids are odd.
    /// Keep the suffix's empty slots while a prefix survives: subsequent ids
    /// must still land at their original positions.
    pub fn retire_after(&mut self, last: u32, mut retire: impl FnMut(T)) {
        let first = u64::from(last).div_ceil(2);
        let offset = first.saturating_sub(self.base).min(self.live() as u64) as usize;
        if offset == 0 {
            // Clear the storage even if a callback unwinds, keeping the
            // allocation for reuse. Only visit the live suffix: an almost
            // empty ring can still hold a large already-retired prefix.
            struct ClearOnDrop<'a, T>(&'a mut Vec<Option<T>>);
            impl<T> Drop for ClearOnDrop<'_, T> {
                fn drop(&mut self) {
                    self.0.clear();
                }
            }
            let retired_prefix = self.head;
            self.base += self.live() as u64;
            self.head = 0;
            self.open = 0;
            let clear = ClearOnDrop(&mut self.slots);
            for slot in &mut clear.0[retired_prefix..] {
                if let Some(item) = slot.take() {
                    retire(item);
                }
            }
        } else {
            // The oldest live slot survives, so no front settlement or
            // compaction is needed. In particular, don't scan that prefix.
            for slot in &mut self.slots[self.head + offset..] {
                if let Some(item) = slot.take() {
                    self.open -= 1;
                    retire(item);
                }
            }
        }
    }
}

impl<T, const SHIFT: u32, const OFFSET: u64> Ring<T, SHIFT, OFFSET> {
    /// Append a batch of consecutive stream IDs in wire order.
    pub fn extend_streams(&mut self, first: u64, streams: impl Iterator<Item = T>) {
        let base = first >> SHIFT;
        self.prepare_append();
        if self.slots.is_empty() {
            self.base = base;
        }
        debug_assert_eq!(base, self.base + self.live() as u64);
        let before = self.slots.len();
        self.slots.extend(streams.map(Some));
        self.open += self.slots.len() - before;
    }

    /// An id that leaves anything but `OFFSET` below the shift has no slot: it
    /// belongs to the peer or to the connection, and shifting it would land it
    /// on a request of ours.
    const MASK: u64 = (1 << SHIFT) - 1;

    pub fn new() -> Self {
        debug_assert!(OFFSET <= Self::MASK);
        Self {
            slots: Vec::new(),
            head: 0,
            base: 0,
            open: 0,
        }
    }

    /// How many requests are in flight
    #[inline]
    pub fn len(&self) -> usize {
        self.open
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.open == 0
    }

    pub fn clear(&mut self) {
        self.slots.clear();
        self.head = 0;
        self.base = 0;
        self.open = 0;
    }

    pub fn push(&mut self, stream_id: u64, item: T) {
        let n = stream_id >> SHIFT;
        self.prepare_append();
        if self.slots.is_empty() {
            self.base = n;
        }
        debug_assert_eq!(
            n,
            self.base + self.live() as u64,
            "streams are opened in order, so they land in order"
        );
        self.slots.push(Some(item));
        self.open += 1;
    }

    /// Slots from the front onwards, holes included
    #[inline(always)]
    fn live(&self) -> usize {
        self.slots.len() - self.head
    }

    #[inline(always)]
    fn index(&self, stream_id: u64) -> Option<usize> {
        if stream_id & Self::MASK != OFFSET {
            return None;
        }
        let i = (stream_id >> SHIFT).checked_sub(self.base)?;
        (i < self.live() as u64).then(|| self.head + i as usize)
    }

    #[inline(always)]
    pub fn get_mut(&mut self, stream_id: u64) -> Option<&mut T> {
        let i = self.index(stream_id)?;
        self.slots[i].as_mut()
    }

    #[inline(always)]
    pub fn take(&mut self, stream_id: u64) -> Option<T> {
        let i = self.index(stream_id)?;
        let taken = self.slots[i].take()?;
        self.removed(i);
        Some(taken)
    }

    /// Inspect a request before dropping it in its slot, returning only the
    /// completion data the caller needs rather than moving the whole request.
    #[inline(always)]
    pub fn remove_with<R>(&mut self, stream_id: u64, inspect: impl FnOnce(&T) -> R) -> Option<R> {
        let i = self.index(stream_id)?;
        self.remove_at(i, inspect)
    }

    #[inline(always)]
    fn remove_at<R>(&mut self, i: usize, inspect: impl FnOnce(&T) -> R) -> Option<R> {
        let slot = self.slots.get_mut(i)?;
        let result = inspect(slot.as_ref()?);
        *slot = None;
        self.removed(i);
        Some(result)
    }

    #[inline(always)]
    fn removed(&mut self, i: usize) {
        self.open -= 1;
        // Emptying anything but the front leaves the front where it was, so
        // only the front can start a trim, and the slot just emptied is the
        // first to go. Requests finish in order almost always, which makes
        // that one pop the whole of it; the loop is for the times they do
        // not, and stays out of line so the rest of this inlines.
        if i == self.head {
            self.head += 1;
            self.base += 1;
            // `None` here is the ring having drained, `Some(None)` a request
            // that finished ahead of this one; both are for `settle` to sort
            // out, and neither is the common case.
            if matches!(self.slots.get(self.head), None | Some(None)) {
                self.settle();
            }
        }
    }

    /// Advance past completed requests and clear the slots if drained.
    #[cold]
    fn settle(&mut self) {
        while matches!(self.slots.get(self.head), Some(None)) {
            self.head += 1;
            self.base += 1;
        }
        if self.head == self.slots.len() {
            self.slots.clear();
            self.head = 0;
        }
    }

    /// Wait until we append to reclaim the prefix. A batch of responses
    /// often drains the ring, in which case no slots need to move at all.
    /// Move at most one remaining slot per retired slot.
    #[inline]
    fn prepare_append(&mut self) {
        if self.head >= COMPACT_FLOOR && self.head >= self.live() {
            self.compact();
        }
    }

    #[cold]
    fn compact(&mut self) {
        self.slots.drain(..self.head);
        self.head = 0;
    }

    /// Slots the vector is holding on to, retired ones included. Only the
    /// tests care: it is what compacting exists to bound.
    #[cfg(test)]
    fn footprint(&self) -> usize {
        self.slots.len()
    }

    #[cfg(test)]
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.slots[self.head..].iter().flatten()
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.slots[self.head..].iter_mut().flatten()
    }

    /// How many slots there are, holes included, for a caller that walks them
    /// by position rather than by id
    #[inline]
    pub fn slot_count(&self) -> usize {
        self.live()
    }

    #[inline]
    pub fn slot_mut(&mut self, i: usize) -> Option<&mut T> {
        self.slots.get_mut(self.head + i)?.as_mut()
    }

    #[inline]
    pub fn slot(&self, i: usize) -> Option<&T> {
        self.slots.get(self.head + i)?.as_ref()
    }
}

#[cfg(test)]
#[path = "inflight_goaway_tests.rs"]
mod goaway_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h2_response_removal_handles_gaps_and_stale_ids() {
        let mut ring = H2Ring::new();
        let remove = |ring: &mut H2Ring<u32>, id| ring.remove_response(id, |value| *value);
        assert_eq!(remove(&mut ring, 1), None);
        for id in [5, 7, 9] {
            ring.push(id.into(), id);
        }
        assert_eq!(remove(&mut ring, 4), None);
        assert_eq!(remove(&mut ring, 7), Some(7));
        assert_eq!(remove(&mut ring, 7), None);
        assert_eq!(remove(&mut ring, 5), Some(5));
        assert_eq!(remove(&mut ring, 5), None);
        assert_eq!(remove(&mut ring, 9), Some(9));
        assert_eq!(remove(&mut ring, 11), None);
        assert!(ring.is_empty());
    }

    #[test]
    fn inspect_and_remove_drops_once_and_settles_holes() {
        use std::{cell::Cell, rc::Rc};
        struct Item(u64, Rc<Cell<usize>>);
        impl Drop for Item {
            fn drop(&mut self) {
                self.1.set(self.1.get() + 1);
            }
        }
        let drops = Rc::new(Cell::new(0));
        let mut ring = H3Ring::new();
        for id in [0, 4, 8] {
            ring.push(id, Item(id, drops.clone()));
        }
        assert_eq!(ring.remove_with(4, |item| item.0), Some(4));
        assert_eq!(drops.get(), 1);
        assert_eq!(
            ring.remove_with(4, |_| panic!("already removed")),
            None::<()>
        );
        assert_eq!(ring.remove_with(3, |_| panic!("peer stream")), None::<()>);
        assert_eq!(ring.remove_with(0, |item| item.0), Some(0));
        assert_eq!(ring.len(), 1);
        assert_eq!(ring.get_mut(8).unwrap().0, 8);
        assert_eq!(ring.remove_with(8, |item| item.0), Some(8));
        assert!(ring.is_empty());
        assert_eq!(ring.footprint(), 0);
        ring.push(12, Item(12, drops.clone()));
        drop(ring);
        assert_eq!(drops.get(), 4);
    }

    #[test]
    fn inspection_panic_leaves_the_request_in_its_slot() {
        let mut ring = H3Ring::new();
        ring.push(0, vec![1, 2, 3]);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ring.remove_with(0, |_| panic!("inspection failed"));
        }));
        assert!(result.is_err());
        assert_eq!(ring.len(), 1);
        assert_eq!(ring.take(0), Some(vec![1, 2, 3]));
        assert!(ring.is_empty());
    }

    #[test]
    fn compact_a_surviving_suffix_only_on_append() {
        let mut ring = h3();
        for n in 0..256 {
            ring.push(n * 4, n as u32);
        }
        for n in 0..200 {
            assert_eq!(ring.remove_with(n * 4, |x| *x), Some(n as u32));
        }
        assert_eq!(ring.len(), 56);
        assert_eq!(ring.footprint(), 256);
        ring.push(256 * 4, 256);
        assert_eq!(ring.footprint(), 57);
        for n in 200..=256 {
            assert_eq!(ring.remove_with(n * 4, |x| *x), Some(n as u32));
        }
        assert!(ring.is_empty());
    }

    #[test]
    fn batch_append_preserves_stream_ids_across_compaction() {
        let mut ring = h2();
        ring.extend_streams(1, 0..128);
        for n in 0..64 {
            assert_eq!(ring.remove_response(2 * n + 1, |x| *x), Some(n));
        }
        assert_eq!(ring.footprint(), 128);
        ring.extend_streams(257, 128..192);
        assert_eq!(ring.footprint(), 128);
        for n in 64..192 {
            assert_eq!(ring.remove_response(2 * n + 1, |x| *x), Some(n));
        }
        assert_eq!(ring.footprint(), 0);
    }

    /// HTTP/3: client bidirectional streams are 0, 4, 8
    fn h3() -> H3Ring<u32> {
        H3Ring::new()
    }

    /// HTTP/2: client streams are 1, 3, 5
    fn h2() -> H2Ring<u32> {
        H2Ring::new()
    }

    #[test]
    fn h3_entries_preserve_ids_across_holes_and_compaction() {
        let mut ring = h3();
        for n in 0..96 {
            ring.push(4 * n, n as u32);
        }
        ring.take(4 * 80);
        for n in 0..65 {
            ring.take(4 * n);
        }
        ring.push(4 * 96, 96);
        assert_eq!(ring.head, 0);
        let entries: Vec<_> = ring.entries_mut().map(|(id, value)| (id, *value)).collect();
        let expected: Vec<_> = (65..=96)
            .filter(|&n| n != 80)
            .map(|n| (4 * n, n as u32))
            .collect();
        assert_eq!(entries, expected);
    }

    #[test]
    fn conditional_take_keeps_updates_and_settles_holes_once() {
        let mut ring = h3();
        ring.extend_streams(0, 0..3);
        assert_eq!(
            ring.take_if(0, |v| {
                *v += 10;
                false
            }),
            None
        );
        assert_eq!(ring.len(), 3);
        assert_eq!(ring.take_if(4, |_| true), Some(1));
        for id in [3, 4, 12] {
            assert_eq!(ring.take_if(id, |_| panic!("no live stream")), None);
        }
        assert_eq!(ring.take_if(0, |v| *v == 10), Some(10));
        assert_eq!(ring.slot_count(), 1);
        assert_eq!(ring.take_if(8, |_| true), Some(2));
        assert!(ring.is_empty());
    }

    #[test]
    fn a_request_is_found_by_its_stream_id() {
        let mut r = h3();
        for (n, id) in [0u64, 4, 8].iter().enumerate() {
            r.push(*id, n as u32);
        }
        assert_eq!(r.get_mut(4).copied(), Some(1));
        assert_eq!(r.len(), 3);
        assert_eq!(r.take(4), Some(1));
        assert_eq!(r.get_mut(4), None, "taken once only");
        assert_eq!(r.len(), 2);
    }

    /// The bug this replaced: stream 3 is the peer's control stream, and
    /// dividing it by four lands it on the first request we opened
    #[test]
    fn an_id_that_is_not_ours_has_no_slot() {
        let mut r = h3();
        r.push(0, 7);
        assert_eq!(r.get_mut(3), None);
        assert_eq!(r.take(3), None);
        assert_eq!(r.get_mut(0).copied(), Some(7));

        let mut r = h2();
        r.push(1, 7);
        assert_eq!(r.get_mut(0), None, "the connection itself");
        assert_eq!(r.get_mut(2), None, "a stream the server opened");
        assert_eq!(r.get_mut(1).copied(), Some(7));
    }

    #[test]
    fn finishing_the_front_trims_the_ring() {
        let mut r = h2();
        for (n, id) in [1u64, 3, 5].iter().enumerate() {
            r.push(*id, n as u32);
        }
        assert_eq!(r.slot_count(), 3);
        // Out of order: the middle one leaves a hole the front cannot cross
        assert_eq!(r.take(3), Some(1));
        assert_eq!(r.slot_count(), 3, "still pinned by stream 1");
        assert_eq!(r.take(1), Some(0));
        assert_eq!(r.slot_count(), 1, "both holes go at once");
        assert_eq!(r.get_mut(5).copied(), Some(2), "and 5 is still there");
    }

    /// A request that never ends pins the front, and the ring grows behind it
    /// one slot per request. Nothing here fixes that; the run's timeout does.
    #[test]
    fn a_stalled_request_pins_the_front() {
        let mut r = h2();
        r.push(1, 0);
        for i in 1..10u64 {
            r.push(1 + i * 2, i as u32);
            assert_eq!(r.take(1 + i * 2), Some(i as u32));
        }
        assert_eq!(r.len(), 1);
        assert_eq!(r.slot_count(), 10);
    }

    /// One at a time, each finishing before the next starts: the ring empties
    /// every time, and holding on to what it retired would mean a slot per
    /// request for the length of the run.
    #[test]
    fn a_ring_that_empties_keeps_nothing() {
        let mut r = h2();
        for i in 0..10_000u64 {
            r.push(1 + i * 2, i as u32);
            assert_eq!(r.take(1 + i * 2), Some(i as u32));
        }
        assert!(r.is_empty());
        assert_eq!(r.footprint(), 0);
    }

    /// A steady eight in flight: the front chases the back for ever, so the
    /// retired prefix has to be reclaimed as it grows rather than only when
    /// the ring happens to empty.
    #[test]
    fn a_ring_that_never_empties_still_settles() {
        let mut r = h2();
        let (mut next, mut oldest) = (1u64, 1u64);
        for n in 0..8u32 {
            r.push(next, n);
            next += 2;
        }
        for n in 8..10_000u32 {
            r.push(next, n);
            next += 2;
            assert!(r.take(oldest).is_some());
            oldest += 2;
        }
        assert_eq!(r.len(), 8);
        assert!(
            r.footprint() <= COMPACT_FLOOR + 8,
            "grew to {}",
            r.footprint()
        );
    }

    #[test]
    fn an_id_below_the_base_has_no_slot() {
        let mut r = h2();
        r.push(1, 0);
        r.push(3, 1);
        assert_eq!(r.take(1), Some(0));
        assert_eq!(r.get_mut(1), None, "retired and trimmed away");
        assert_eq!(r.get_mut(3).copied(), Some(1));
    }

    #[test]
    fn h3_send_slots_keep_gaps_after_prefix_compaction() {
        let mut ring = H3Ring::new();
        ring.extend_streams(0, 0..68);
        for i in 0..64 {
            assert_eq!(ring.take(i * 4), Some(i));
        }
        assert_eq!(ring.take(66 * 4), Some(66));
        ring.push(68 * 4, 68);
        assert_eq!(ring.head, 0);
        assert_eq!(
            ring.slots_from_mut(65 * 4).unwrap(),
            [Some(65), None, Some(67), Some(68)]
        );
        for id in [63 * 4, 65 * 4 + 2, 69 * 4, (1 << 62) - 4] {
            assert!(ring.slots_from_mut(id).is_none());
        }
    }
}
