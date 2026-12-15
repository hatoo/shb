//! Worker clock for latency samples and deadlines.
//!
//! On systems with a suitable timestamp counter, `minstant` converts
//! cycles to durations. Tests that construct instants by adding a duration
//! should allow for rounding when subtracting them again.
//!
//! Paced workers translate deadlines to `CLOCK_MONOTONIC` when arming
//! absolute kernel timers. Latency measurements stay on the worker clock.

pub use minstant::Instant;
