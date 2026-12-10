use super::*;

fn settings(values: &[u32]) -> Vec<u8> {
    let mut payload = Vec::new();
    for value in values {
        payload.extend(SETTINGS_INITIAL_WINDOW_SIZE.to_be_bytes());
        payload.extend(value.to_be_bytes());
    }
    frame(SETTINGS, 0, 0, &payload)
}

fn granted(window: u32) -> Connection {
    let mut c = connected();
    c.feed(&settings(&[0]), &mut Vec::new()).unwrap();
    let id = c.start_stream(&[0x83], b"upload").unwrap();
    c.feed(
        &frame(WINDOW_UPDATE, 0, id, &window.to_be_bytes()),
        &mut Vec::new(),
    )
    .unwrap();
    c.take_output();
    c
}

#[test]
fn intermediate_settings_overflow_fails_before_later_response() {
    for values in [&[1][..], &[1, 0], &[0, 1, 0], &[MAX_WINDOW, 0]] {
        let mut wire = settings(values);
        wire.extend(frame(
            HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            1,
            &[0x88],
        ));
        for cut in 0..=wire.len() {
            let mut c = granted(MAX_WINDOW);
            let mut events = Vec::new();
            let result = c
                .feed(&wire[..cut], &mut events)
                .and_then(|()| c.feed(&wire[cut..], &mut events));
            let error = result.unwrap_err();
            assert!(error.to_string().contains("window overflow"), "{error}");
            assert!(events.is_empty());
            assert!(
                c.take_output().is_none(),
                "invalid SETTINGS must not be ACKed"
            );
            assert_eq!(c.open.len(), 1);
        }
    }
}

#[test]
fn exact_maximum_and_decreases_keep_upload_credit() {
    let mut c = granted(MAX_WINDOW - 1);
    c.feed(&settings(&[1, 0, 1, 1]), &mut Vec::new()).unwrap();
    assert_eq!(c.open.get_mut(1).unwrap().window, i64::from(MAX_WINDOW));
    assert_eq!(c.take_output().unwrap(), frame(SETTINGS, FLAG_ACK, 0, &[]));
    c.pump_bodies(b"upload");
    assert_eq!(
        body_burst::drain(&mut c),
        vec![(1, true, b"upload".to_vec())]
    );
    c.feed(&settings(&[0]), &mut Vec::new()).unwrap();
    assert_eq!(c.open.get_mut(1).unwrap().window, i64::from(MAX_WINDOW) - 7);
}

#[test]
fn retired_stream_grant_does_not_cause_overflow() {
    let mut c = granted(MAX_WINDOW);
    c.feed(
        &frame(RST_STREAM, 0, 1, &8u32.to_be_bytes()),
        &mut Vec::new(),
    )
    .unwrap();
    let live = c.start_stream(&[0x83], b"upload").unwrap();
    c.take_output();
    c.feed(&settings(&[1, 0, MAX_WINDOW]), &mut Vec::new())
        .unwrap();
    assert_eq!(c.open.len(), 1);
    assert_eq!(
        c.open.get_mut(live as u64).unwrap().window,
        i64::from(MAX_WINDOW)
    );
    assert_eq!(c.take_output().unwrap(), frame(SETTINGS, FLAG_ACK, 0, &[]));
}

#[test]
fn settings_overflow_preserves_preceding_complete_response() {
    let mut c = granted(MAX_WINDOW);
    let later = c.start_stream(&[0x83], b"upload").unwrap();
    c.feed(
        &frame(WINDOW_UPDATE, 0, later, &MAX_WINDOW.to_be_bytes()),
        &mut Vec::new(),
    )
    .unwrap();
    c.take_output();
    let mut wire = frame(HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, 1, &[0x88]);
    wire.extend(settings(&[1, 0]));
    wire.extend(frame(
        HEADERS,
        FLAG_END_HEADERS | FLAG_END_STREAM,
        later,
        &[0x88],
    ));
    let mut events = Vec::new();
    assert!(c.feed(&wire, &mut events).is_err());
    assert!(matches!(
        events.as_slice(),
        [
            Event::Status {
                stream_id: 1,
                status: 200
            },
            Event::End { stream_id: 1, .. }
        ]
    ));
    assert_eq!(c.open.len(), 1);
    assert!(c.open.get_mut(later as u64).is_some());
    assert!(c.take_output().is_none());
}

#[test]
fn settings_window_error_keeps_entry_order() {
    let invalid = [0, 5, 0, 0, 0, 0];
    for overflow_first in [false, true] {
        let mut c = granted(MAX_WINDOW);
        let overflow = settings(&[1, 0])[FRAME_HEADER_LEN..].to_vec();
        let payload = if overflow_first {
            [overflow.as_slice(), &invalid].concat()
        } else {
            [&invalid, overflow.as_slice()].concat()
        };
        let error = c
            .feed(&frame(SETTINGS, 0, 0, &payload), &mut Vec::new())
            .unwrap_err();
        assert!(
            error.to_string().contains(if overflow_first {
                "window overflow"
            } else {
                "SETTINGS_MAX_FRAME_SIZE"
            }),
            "{error}"
        );
        assert!(c.take_output().is_none());
    }
}

#[test]
fn signed_window_extremes_match_sequential_limit_model() {
    for initial in [0, 1, 65_535, MAX_WINDOW] {
        for window in [
            -i64::from(MAX_WINDOW),
            -1,
            0,
            1,
            65_535,
            i64::from(MAX_WINDOW) - 1,
            i64::from(MAX_WINDOW),
        ] {
            for values in [
                &[0][..],
                &[1, 0],
                &[MAX_WINDOW, 0],
                &[0, MAX_WINDOW],
                &[1, 1, 65_535, 0],
                &[initial, initial],
            ] {
                let mut c = connected();
                c.feed(&settings(&[initial]), &mut Vec::new()).unwrap();
                let id = c.start_stream(&[0x83], b"upload").unwrap();
                // Model all legal signed starting credits, independent of
                // how many DATA/WINDOW_UPDATE frames established them.
                c.open.get_mut(id as u64).unwrap().window = window;
                c.take_output();
                let (mut expected, mut previous) = (window, initial);
                let mut failed = false;
                for &value in values {
                    expected += i64::from(value) - i64::from(previous);
                    previous = value;
                    if expected > i64::from(MAX_WINDOW) {
                        failed = true;
                        break;
                    }
                }
                let result = c.feed(&settings(values), &mut Vec::new());
                assert_eq!(
                    result.is_err(),
                    failed,
                    "initial={initial} window={window} values={values:?}"
                );
                if failed {
                    assert!(c.take_output().is_none());
                } else {
                    assert_eq!(c.open.get_mut(id as u64).unwrap().window, expected);
                    assert_eq!(c.take_output().unwrap(), frame(SETTINGS, FLAG_ACK, 0, &[]));
                }
            }
        }
    }
}
