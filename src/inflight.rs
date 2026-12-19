//! Requests in flight, found by stream number rather than searched for
//!
//! Both HTTP/2 and HTTP/3 hand out stream ids in order and evenly spaced, so a
//! request's id already says where it is: one slot per id, with the front
//! trimmed as requests finish. Scanning a list instead cost a third of the
//! HTTP/2 worker's userspace at 128 streams a connection, and grew with the
//! parallelism the run asked for.

/// `SHIFT` is the gap between consecutive ids, as a power of two, and `OFFSET`
/// is what ours leave in the bits below it. Both belong to the protocol rather
/// than to the run, so they are constants: the compiler specializes the stream
/// type check and index calculation for each protocol.
pub struct Ring<T, const SHIFT: u32, const OFFSET: u64> {
    /// In stream order, oldest first. A `VecDeque` is the obvious shape for
    /// this and was what it used to be, but wrapping a logical index onto a
    /// ring buffer cost more than everything else the lookup does: a plain
    /// vector with a moving front indexes by adding.
    slots: Vec<Option<T>>,
    /// While requests are in flight, `slots[head]` holds the oldest one.
    /// All slots before it have retired.
    head: usize,
    /// Stream number of physical slot zero, unchanged as the head advances.
    first: u64,
    /// How many slots hold a request
    open: usize,
}

/// Minimum retired prefix length before moving the remaining slots.
const COMPACT_FLOOR: usize = 64;

/// HTTP/2 client streams are 1, 3, 5 (RFC 9113 Section 5.1.1)
pub type H2Ring<T> = Ring<T, 1, 1>;

/// HTTP/3 client bidirectional streams are 0, 4, 8 (RFC 9000 Section 2.1)
pub type H3Ring<T> = Ring<T, 2, 0>;

/// Defer trimming until every removal in a batch has been applied.
/// The exclusive borrow keeps the ring's stale front private until then.
pub(crate) struct Removals<'a, T>(&'a mut H3Ring<T>);

impl<T> Drop for Removals<'_, T> {
    fn drop(&mut self) {
        if matches!(self.0.slots.get(self.0.head), Some(None)) {
            self.0.settle();
        }
    }
}

impl<T> Removals<'_, T> {
    #[inline(always)]
    pub fn take_if(&mut self, id: u64, release: impl FnOnce(&mut T) -> bool) -> Option<T> {
        let i = self.0.index(id)?;
        let item = self.0.slots[i].take_if(release)?;
        self.0.open -= 1;
        Some(item)
    }
}

impl<T> H3Ring<T> {
    pub fn removals(&mut self) -> Removals<'_, T> {
        Removals(self)
    }

    /// Update a live stream and take it only if the update permits recycling.
    #[inline(always)]
    pub fn take_if(&mut self, id: u64, release: impl FnOnce(&mut T) -> bool) -> Option<T> {
        let i = self.index(id)?;
        let item = self.slots[i].take_if(release)?;
        self.removed(i);
        Some(item)
    }

    /// Visit completed requests in event order and trim the ring once.
    /// A stale or duplicate FIN cannot retire another request.
    #[inline]
    pub fn remove_batch(&mut self, ids: &[u64], mut visit: impl FnMut(u64, &T)) {
        let ring = self.removals();
        for &id in ids {
            let Some(i) = ring.0.index(id) else { continue };
            let slot = &mut ring.0.slots[i];
            if let Some(item) = slot.as_ref() {
                visit(id, item);
                ring.0.open -= 1;
                *slot = None;
            }
        }
    }

    /// Update the live part of a consecutive batch, skipping already
    /// released IDs. Trim the front once after all updates.
    pub fn remove_range_if(
        &mut self,
        first: u64,
        count: usize,
        mut release: impl FnMut(&mut T) -> bool,
    ) {
        debug_assert_eq!(first & 3, 0);
        let start = first >> 2;
        let offset = start.saturating_sub(self.base());
        let skip = self.base().saturating_sub(start);
        if offset >= self.live() as u64 || skip >= count as u64 {
            return;
        }
        let n = (count - skip as usize).min(self.live() - offset as usize);
        let i = self.head + offset as usize;
        for slot in &mut self.slots[i..i + n] {
            if slot.take_if(&mut release).is_some() {
                self.open -= 1;
            }
        }
        if offset == 0 && self.slots[i].is_none() {
            self.settle();
        }
    }

    /// Consecutive stream slots starting at `id`, including any holes.
    pub fn slots_from_mut(&mut self, id: u64) -> Option<&mut [Option<T>]> {
        let start = self.index(id).filter(|&i| i >= self.head)?;
        Some(&mut self.slots[start..])
    }

    #[cfg(test)]
    pub fn position(&self, id: u64) -> Option<usize> {
        self.index(id)?.checked_sub(self.head)
    }

    #[cfg(test)]
    pub fn base_stream(&self) -> u64 {
        self.base()
    }

    /// Derive client bidirectional stream IDs before skipping holes.
    pub fn entries_mut(&mut self) -> impl Iterator<Item = (u64, &mut T)> {
        let base = self.base();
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
        if end == self.slots.len() {
            self.first += end as u64;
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
        if id == (self.base() << 1) | 1 {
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
        let offset = first.saturating_sub(self.base()).min(self.live() as u64) as usize;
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
            self.first += self.slots.len() as u64;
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
            self.first = base;
        }
        debug_assert_eq!(base, self.first + self.slots.len() as u64);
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
            first: 0,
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
        self.first = 0;
        self.open = 0;
    }

    pub fn push(&mut self, stream_id: u64, item: T) {
        let n = stream_id >> SHIFT;
        self.prepare_append();
        if self.slots.is_empty() {
            self.first = n;
        }
        debug_assert_eq!(
            n,
            self.first + self.slots.len() as u64,
            "streams are opened in order, so they land in order"
        );
        self.slots.push(Some(item));
        self.open += 1;
    }

    fn base(&self) -> u64 {
        self.first + self.head as u64
    }

    /// Slots from the front onwards, holes included
    #[inline(always)]
    fn live(&self) -> usize {
        self.slots.len() - self.head
    }

    #[inline(always)]
    fn index(&self, stream_id: u64) -> Option<usize> {
        let number = if SHIFT == 2 && OFFSET == 0 {
            // Rotate the stream type into the high bits. A QUIC request
            // number is below 2^60, so other types (at least 2^62 after
            // rotation) cannot land in the request window.
            stream_id.rotate_right(SHIFT)
        } else {
            if stream_id & Self::MASK != OFFSET {
                return None;
            }
            stream_id >> SHIFT
        };
        // The prefix stays empty until compaction. A single bounds check
        // against the physical vector also rejects IDs before slot zero.
        let i = number.wrapping_sub(self.first);
        (i < self.slots.len() as u64).then_some(i as usize)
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
        // Out-of-order completions can leave a long run of empty slots.
        // When the last request finishes there is no live slot to find.
        if self.open == 0 {
            self.first += self.slots.len() as u64;
            self.slots.clear();
            self.head = 0;
            return;
        }
        while matches!(self.slots.get(self.head), Some(None)) {
            self.head += 1;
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
        self.first += self.head as u64;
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
    fn completion_batches_preserve_wire_order_and_skip_stale_ids() {
        let mut ring = H3Ring::new();
        for id in [4, 8, 12, 16, 20] {
            ring.push(id, id);
        }
        let mut seen = Vec::new();
        ring.remove_batch(&[12, 5, 0, 4, 12, 24], |id, item| {
            assert_eq!(*item, id);
            seen.push(id);
        });
        assert_eq!(seen, [12, 4]);
        assert_eq!(ring.len(), 3);
        assert_eq!(ring.slot(0), Some(&8));
        ring.remove_batch(&[4, 8, 12], |id, _| seen.push(id));
        assert_eq!(ring.slot(0), Some(&16));
        ring.remove_batch(&[20, 16], |id, _| seen.push(id));
        assert_eq!(seen, [12, 4, 8, 20, 16]);
        assert!(ring.is_empty());
        assert_eq!(ring.footprint(), 0);
        ring.push(24, 24);
        assert_eq!(ring.get_mut(24).copied(), Some(24));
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
    fn batch_panic_retires_only_visited_requests() {
        let mut ring = H3Ring::new();
        for id in [0, 4, 8] {
            ring.push(id, id);
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ring.remove_batch(&[0, 4, 8], |id, _| assert_ne!(id, 4));
        }));
        assert!(result.is_err());
        assert_eq!(ring.len(), 2);
        assert_eq!(ring.slot(0), Some(&4));
        assert_eq!(ring.slot(1), Some(&8));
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
    fn last_completion_skips_a_retired_suffix_and_preserves_the_next_id() {
        let mut ring = h3();
        ring.extend_streams(16, 0..128);
        for n in (0..128).rev() {
            assert_eq!(ring.take(16 + 4 * n), Some(n as u32));
        }
        assert_eq!(ring.footprint(), 0);
        assert_eq!(ring.base_stream(), 132);
        ring.push(528, 128);
        assert_eq!(ring.take(528), Some(128));
    }

    #[test]
    fn delivery_uses_the_current_window_after_retirement_and_compaction() {
        let mut ring = h3();
        let first = 0x4000;
        ring.extend_streams(first, 0..130);
        for i in 0..65 {
            ring.take(first + 4 * i);
        }
        ring.take(first + 4 * 67);
        for pass in 0..2 {
            if pass == 1 {
                ring.push(first + 4 * 130, 130);
                assert_eq!(ring.head, 0);
            }
            for id in [first - 4, first + 4 * 64, (1 << 62) - 4] {
                assert!(ring.get_mut(id).is_none());
                assert!(ring.slots_from_mut(id).is_none());
                assert!(ring.position(id).is_none());
                assert!(ring.remove_with(id, |_| panic!("stale ID")).is_none());
            }
            assert!(ring.get_mut(first + 4 * 67).is_none());
            assert!(ring.get_mut(first + 4 * 131).is_none());
            *ring.get_mut(first + 4 * 65).unwrap() += 1;
        }
        assert_eq!(ring.get_mut(first + 4 * 65).copied(), Some(67));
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
    fn released_batch_advances_over_an_existing_hole() {
        let mut ring = h3();
        ring.extend_streams(0, 0..6);
        ring.take(12);
        ring.remove_range_if(0, 3, |_| true);
        assert_eq!(ring.base_stream(), 4);
        assert_eq!(ring.len(), 2);
        ring.remove_range_if(16, 2, |_| true);
        assert!(ring.is_empty());
        assert_eq!(ring.footprint(), 0);
    }

    #[test]
    fn range_updates_skip_retired_prefix_and_holes() {
        let mut ring = h3();
        ring.extend_streams(0, 0..7);
        ring.take(0);
        ring.take(8);
        ring.remove_range_if(0, 5, |v| {
            *v += 10;
            *v != 13
        });
        assert_eq!(ring.len(), 3);
        assert_eq!(ring.base_stream(), 3);
        assert_eq!(ring.get_mut(12).copied(), Some(13));
        assert_eq!(ring.get_mut(20).copied(), Some(5));
        ring.remove_range_if(0, 3, |_| panic!("stale batch"));
        ring.remove_range_if(20, 3, |_| true);
        assert_eq!(ring.len(), 1);
        ring.remove_range_if(12, 1, |_| true);
        assert!(ring.is_empty());
        ring.remove_range_if(0, 7, |_| panic!("empty ring"));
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
    fn h3_stream_types_stay_distinct_at_the_end_of_the_id_space() {
        let last = (1u64 << 62) - 4;
        let mut ring = h3();
        ring.extend_streams(last - 4, [1, 2].into_iter());
        for id in [0, last - 8, last - 4, last] {
            for kind in 1..=3 {
                assert_eq!(ring.take(id | kind), None);
            }
        }
        assert_eq!(ring.take(last), Some(2));
        assert_eq!(ring.take(last - 4), Some(1));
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
