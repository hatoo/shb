use super::*;

fn payload(entries: &[(u16, u32)]) -> Vec<u8> {
    entries
        .iter()
        .flat_map(|(id, value)| id.to_be_bytes().into_iter().chain(value.to_be_bytes()))
        .collect()
}

// Sequential reference: apply each entry to every stream before considering
// the next one. Deliberately does not use extrema or the production parser.
fn eager(c: &mut Connection, entries: &[(u16, u32)]) -> Result<(), &'static str> {
    for &(id, value) in entries {
        match id {
            SETTINGS_HEADER_TABLE_SIZE if value < c.table_size => {
                c.table_size = value;
                c.table_size_update = Some(value);
            }
            SETTINGS_MAX_CONCURRENT_STREAMS => {
                c.max_concurrent = value;
                c.max_concurrent_assumed = false;
            }
            SETTINGS_INITIAL_WINDOW_SIZE => {
                if value > MAX_WINDOW {
                    return Err("SETTINGS_INITIAL_WINDOW_SIZE out of range");
                }
                if value != c.peer_initial_window {
                    let delta = i64::from(value) - i64::from(c.peer_initial_window);
                    c.peer_initial_window = value;
                    for stream in c.open.iter_mut() {
                        let next = stream.window + delta;
                        if next > i64::from(MAX_WINDOW) {
                            return Err("SETTINGS stream window overflow (FLOW_CONTROL_ERROR)");
                        }
                        stream.window = next;
                    }
                }
            }
            SETTINGS_MAX_FRAME_SIZE => {
                if !(DEFAULT_MAX_FRAME..=MAX_FRAME_CEILING).contains(&value) {
                    return Err("SETTINGS_MAX_FRAME_SIZE out of range");
                }
                c.peer_max_frame = value;
            }
            _ => {}
        }
    }
    if c.max_concurrent_assumed {
        c.max_concurrent = u32::MAX;
        c.max_concurrent_assumed = false;
    }
    c.out.extend(frame(SETTINGS, FLAG_ACK, 0, &[]));
    Ok(())
}

fn assert_state(actual: &Connection, expected: &Connection) {
    assert_eq!(actual.peer_initial_window, expected.peer_initial_window);
    assert_eq!(actual.peer_max_frame, expected.peer_max_frame);
    assert_eq!(actual.table_size, expected.table_size);
    assert_eq!(actual.table_size_update, expected.table_size_update);
    assert_eq!(actual.max_concurrent, expected.max_concurrent);
    assert_eq!(
        actual.max_concurrent_assumed,
        expected.max_concurrent_assumed
    );
    assert_eq!(actual.send_window, expected.send_window);
    assert_eq!(actual.next_id, expected.next_id);
    assert_eq!(actual.out, expected.out);
    let streams = |c: &Connection| {
        c.open
            .iter()
            .map(|s| (s.id, s.sent, s.window, s.status, s.no_body))
            .collect::<Vec<_>>()
    };
    assert_eq!(streams(actual), streams(expected));
}

fn seeded(initial: u32, windows: &[i64], holes: bool) -> Connection {
    let mut c = connected();
    c.peer_initial_window = initial;
    c.send_window = 0;
    for &window in windows {
        let id = c.start_stream(&[0x83], b"pending body").unwrap();
        c.open.get_mut(u64::from(id)).unwrap().window = window;
    }
    if holes {
        for id in (3..c.next_id).step_by(4) {
            c.feed(
                &frame(RST_STREAM, 0, id, &8u32.to_be_bytes()),
                &mut Vec::new(),
            )
            .unwrap();
        }
    }
    c.take_output();
    c
}

#[test]
fn mixed_settings_match_eager_model_with_signed_credit_and_sparse_streams() {
    let values = [0, 1, 65_535, MAX_WINDOW, MAX_WINDOW + 1];
    let windows = [
        -i64::from(MAX_WINDOW),
        -1,
        0,
        1,
        65_535,
        i64::from(MAX_WINDOW),
    ];
    for initial in [0, 1, 65_535, MAX_WINDOW] {
        for count in [0, 1, windows.len()] {
            for holes in [false, true] {
                for &first in &values {
                    for &last in &values {
                        for invalid_position in [None, Some(0), Some(3), Some(8)] {
                            let mut entries = vec![
                                (SETTINGS_HEADER_TABLE_SIZE, 128),
                                (SETTINGS_INITIAL_WINDOW_SIZE, first),
                                (SETTINGS_MAX_CONCURRENT_STREAMS, 32),
                                (SETTINGS_INITIAL_WINDOW_SIZE, initial),
                                (SETTINGS_HEADER_TABLE_SIZE, 4096),
                                (SETTINGS_MAX_FRAME_SIZE, 65_536),
                                (SETTINGS_INITIAL_WINDOW_SIZE, last),
                                (SETTINGS_HEADER_TABLE_SIZE, 0),
                            ];
                            if let Some(pos) = invalid_position {
                                entries.insert(pos, (SETTINGS_MAX_FRAME_SIZE, 0));
                            }
                            let mut c = seeded(initial, &windows[..count], holes);
                            let mut model = seeded(initial, &windows[..count], holes);
                            let expected = eager(&mut model, &entries);
                            let mut events = Vec::new();
                            let actual = c
                                .feed(&frame(SETTINGS, 0, 0, &payload(&entries)), &mut events)
                                .map_err(|e| e.to_string());
                            assert_eq!(
                                actual.as_ref().err().map(String::as_str),
                                expected.err(),
                                "{initial}/{entries:?}"
                            );
                            assert!(events.is_empty());
                            if actual.is_ok() {
                                assert_state(&c, &model);
                            } else {
                                // A connection error discards the connection;
                                // it must not enqueue an ACK or a completion.
                                assert!(c.take_output().is_none());
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn unchanged_and_zero_final_delta_have_different_overflow_behavior() {
    for values in [
        vec![0; 1024],
        vec![0, 1, 0],
        vec![1, 0],
        vec![0, MAX_WINDOW, 0],
    ] {
        let entries: Vec<_> = values
            .iter()
            .map(|&v| (SETTINGS_INITIAL_WINDOW_SIZE, v))
            .collect();
        let mut c = seeded(0, &[i64::from(MAX_WINDOW)], false);
        let result = c.feed(&frame(SETTINGS, 0, 0, &payload(&entries)), &mut Vec::new());
        assert_eq!(result.is_err(), values.iter().any(|&v| v != 0));
        if result.is_ok() {
            assert_eq!(c.open.get_mut(1).unwrap().window, i64::from(MAX_WINDOW));
            assert_eq!(c.take_output().unwrap(), frame(SETTINGS, FLAG_ACK, 0, &[]));
        } else {
            assert!(c.take_output().is_none());
        }
    }
}

#[test]
fn fragmented_settings_preserve_negative_credit_private_grants_and_upload_bytes() {
    let body: Vec<_> = (0..97).map(|i| (i % 251) as u8).collect();
    let setup = || {
        let mut c = connected();
        c.peer_initial_window = 7;
        c.send_window = 21;
        for _ in 0..3 {
            c.start_stream(&[0x83], &body).unwrap();
        }
        assert_eq!(body_burst::drain(&mut c).len(), 3);
        c.feed(
            &frame(
                SETTINGS,
                0,
                0,
                &payload(&[(SETTINGS_INITIAL_WINDOW_SIZE, 0)]),
            ),
            &mut Vec::new(),
        )
        .unwrap();
        c.feed(
            &frame(WINDOW_UPDATE, 0, 5, &11u32.to_be_bytes()),
            &mut Vec::new(),
        )
        .unwrap();
        c.feed(
            &frame(RST_STREAM, 0, 3, &8u32.to_be_bytes()),
            &mut Vec::new(),
        )
        .unwrap();
        c.take_output();
        c
    };
    let entries = [
        (SETTINGS_INITIAL_WINDOW_SIZE, 1),
        (SETTINGS_HEADER_TABLE_SIZE, 0),
        (SETTINGS_INITIAL_WINDOW_SIZE, 0),
        (SETTINGS_MAX_FRAME_SIZE, 65_536),
        (SETTINGS_INITIAL_WINDOW_SIZE, 97),
    ];
    let mut wire = frame(SETTINGS, 0, 0, &payload(&entries));
    wire.extend(frame(WINDOW_UPDATE, 0, 0, &1000u32.to_be_bytes()));
    for split in 0..=wire.len() {
        let mut c = setup();
        let mut model = setup();
        eager(&mut model, &entries).unwrap();
        model.send_window += 1000;
        let mut events = Vec::new();
        c.feed(&wire[..split], &mut events).unwrap();
        c.feed(&wire[split..], &mut events).unwrap();
        assert!(events.is_empty());
        assert_state(&c, &model);
        c.pump_bodies(&body);
        model.pump_bodies(&body);
        assert_state(&c, &model);
        assert_eq!(
            body_burst::drain(&mut c),
            vec![(1, true, body[7..].to_vec()), (5, true, body[7..].to_vec())]
        );
        for id in [1, 5] {
            c.feed(
                &frame(HEADERS, FLAG_END_HEADERS, id, &[0x88, 0x0f, 0x0d, 1, b'2']),
                &mut events,
            )
            .unwrap();
            c.feed(&frame(DATA, FLAG_END_STREAM, id, b"ok"), &mut events)
                .unwrap();
        }
        assert_eq!(c.open.len(), 0);
        assert!(matches!(
            events.as_slice(),
            [
                Event::Status {
                    stream_id: 1,
                    status: 200
                },
                Event::End { stream_id: 1, .. },
                Event::Status {
                    stream_id: 5,
                    status: 200
                },
                Event::End { stream_id: 5, .. }
            ]
        ));
    }
}

#[test]
fn first_settings_lifts_assumption_only_after_valid_prefix_succeeds() {
    for invalid in [false, true] {
        let mut c = preface_sent();
        let mut model = preface_sent();
        let mut entries = vec![
            (SETTINGS_INITIAL_WINDOW_SIZE, 0),
            (SETTINGS_INITIAL_WINDOW_SIZE, 65_535),
        ];
        if invalid {
            entries.push((SETTINGS_MAX_FRAME_SIZE, 1));
        }
        let expected = eager(&mut model, &entries);
        assert_eq!(
            c.feed(&frame(SETTINGS, 0, 0, &payload(&entries)), &mut Vec::new())
                .is_ok(),
            expected.is_ok()
        );
        assert_state(&c, &model);
        assert_eq!(c.max_concurrent_assumed, invalid);
    }
}

#[test]
fn stream_limit_tracks_peer_settings_and_local_parallelism() {
    let mut c = connected();
    for limit in [100, 0, 64, 512] {
        let settings = payload(&[(SETTINGS_MAX_CONCURRENT_STREAMS, limit)]);
        c.feed(&frame(SETTINGS, 0, 0, &settings), &mut Vec::new())
            .unwrap();
        assert_eq!(c.stream_limit(256), (limit as usize).min(256));
        assert_eq!(c.stream_limit(4), (limit as usize).min(4));
    }
}
