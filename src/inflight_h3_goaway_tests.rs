use super::*;
use std::collections::BTreeMap;

fn check(ring: &mut H3Ring<u64>, model: &BTreeMap<u64, u64>) {
    assert_eq!(ring.len(), model.len());
    assert_eq!(
        ring.iter().copied().collect::<Vec<_>>(),
        model.values().copied().collect::<Vec<_>>()
    );
    assert_eq!(ring.slots.iter().flatten().count(), ring.open);
    assert!(ring.slots[..ring.head].iter().all(Option::is_none));
    if let Some((&first, _)) = model.first_key_value() {
        assert!(ring.slots[ring.head].is_some());
        assert_eq!(ring.base * 4, first);
    } else {
        assert!(ring.slots.is_empty());
        assert_eq!(ring.head, 0);
        assert_eq!(ring.compact_at, COMPACT_FLOOR);
    }
    for (&id, &value) in model {
        assert_eq!(ring.get_mut(id).copied(), Some(value));
        for non_request in 1..4 {
            assert_eq!(ring.get_mut(id + non_request), None);
        }
    }
}

fn retire(ring: &mut H3Ring<u64>, model: &mut BTreeMap<u64, u64>, first: u64) {
    let expected: Vec<_> = model.range(first..).map(|(&id, &v)| (id, v)).collect();
    let mut actual = Vec::new();
    ring.retire_from(first, |value| actual.push(value));
    assert_eq!(actual, expected.iter().map(|&(_, v)| v).collect::<Vec<_>>());
    for (id, _) in expected {
        model.remove(&id);
    }
    check(ring, model);
}

#[test]
fn inclusive_suffix_matches_a_map_at_every_boundary_and_advanced_head() {
    for first in [0, 1024, (1 << 62) - 1024, u64::MAX - 1023] {
        for removed_prefix in [0, 1, 63, 64, 65, 129] {
            for boundary in [0, 1, 2, 3, 4, 255, 256, 257, 511, 512, 1020, 1023] {
                let mut ring = H3Ring::new();
                let mut model = BTreeMap::new();
                for i in 0..256 {
                    let id = first + 4 * i;
                    ring.push(id, id);
                    model.insert(id, id);
                }
                for i in 0..256 {
                    if i < removed_prefix || i % 7 == 3 {
                        let id = first + 4 * i;
                        assert_eq!(ring.take(id), model.remove(&id));
                    }
                }
                for limit in [u64::MAX, first + boundary, first + boundary, first + 8, 0] {
                    retire(&mut ring, &mut model, limit);
                }
                ring.push(0, 19);
                assert_eq!(ring.take(0), Some(19));
                check(&mut ring, &BTreeMap::new());
            }
        }
    }
}

#[test]
fn suffix_holes_keep_future_h3_stream_positions_and_storage_is_reusable() {
    let mut ring = H3Ring::new();
    for id in [0, 4, 8, 12] {
        ring.push(id, id);
    }
    let capacity = ring.slots.capacity();
    let mut ids = Vec::new();
    ring.retire_from(4, |id| ids.push(id));
    assert_eq!(ids, [4, 8, 12]);
    assert_eq!(ring.slot_count(), 4);
    ring.retire_from(4, |_| panic!("a retired stream cannot be returned twice"));
    ring.push(16, 16);
    assert_eq!(ring.take(0), Some(0));
    assert_eq!(ring.slot_count(), 1);
    ring.retire_from(16, |id| assert_eq!(id, 16));
    assert!(ring.is_empty());
    assert!(ring.slots.is_empty());
    assert!(ring.slots.capacity() >= capacity);
    ring.push(20, 20);
    assert_eq!(ring.take(20), Some(20));
}

#[test]
fn repeated_goaway_beyond_a_large_pending_prefix_changes_nothing() {
    let mut ring = H3Ring::new();
    for id in (0..65536 * 4).step_by(4) {
        ring.push(id, id);
    }
    for _ in 0..64 {
        ring.retire_from(65536 * 4, |_| panic!("no rejected streams"));
    }
    assert_eq!(ring.len(), 65536);
    assert_eq!(ring.slot_count(), 65536);
    for id in (0..65536 * 4).step_by(4) {
        assert_eq!(ring.take(id), Some(id));
    }
    assert!(ring.slots.is_empty());
}

#[test]
fn h3_suffix_retirement_matches_independent_operation_sequences() {
    for mut rng in [1_u64, 71, 0x1234_5678, 0xfeed_beef] {
        let mut ring = H3Ring::new();
        let mut model = BTreeMap::new();
        let mut next = 0_u64;
        for step in 0..4000 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            match rng % 10 {
                0..=4 => {
                    for _ in 0..1 + (rng >> 8) % 9 {
                        ring.push(next, step);
                        model.insert(next, step);
                        next += 4;
                    }
                }
                5 | 6 => {
                    let id = (rng >> 16) % (next + 1);
                    assert_eq!(ring.take(id), model.remove(&id));
                }
                7 => {
                    if let Some((&id, _)) = model.first_key_value() {
                        assert_eq!(ring.take(id), model.remove(&id));
                    }
                }
                8 => retire(&mut ring, &mut model, (rng >> 24) % (next + 4)),
                _ => {
                    ring.clear();
                    model.clear();
                    next = 0;
                }
            }
            check(&mut ring, &model);
        }
    }
}

#[test]
fn h3_callback_unwinding_drops_each_item_once_and_keeps_ring_invariants() {
    use std::cell::RefCell;
    use std::rc::Rc;
    struct Item(u64, Rc<RefCell<Vec<u64>>>);
    impl Drop for Item {
        fn drop(&mut self) {
            self.1.borrow_mut().push(self.0);
        }
    }
    for boundary in [0, 8] {
        let dropped = Rc::new(RefCell::new(Vec::new()));
        let mut ring = H3Ring::new();
        // Leave an already-retired prefix for the full-retirement branch.
        for id in [0, 4, 8, 12, 16] {
            ring.push(id, Item(id, dropped.clone()));
        }
        drop(ring.take(0));
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ring.retire_from(boundary, |item| {
                assert_eq!(item.0, if boundary == 0 { 4 } else { 8 });
                panic!("callback unwinds");
            });
        }));
        assert!(panic.is_err());
        if boundary == 0 {
            assert!(ring.is_empty());
            assert!(ring.slots.is_empty());
            assert_eq!(ring.head, 0);
        } else {
            assert_eq!(ring.len(), 3);
            assert_eq!(
                ring.iter().map(|item| item.0).collect::<Vec<_>>(),
                [4, 12, 16]
            );
        }
        ring.push(20, Item(20, dropped.clone()));
        drop(ring.take(20));
        drop(ring);
        dropped.borrow_mut().sort_unstable();
        assert_eq!(*dropped.borrow(), [0, 4, 8, 12, 16, 20]);
    }
}
