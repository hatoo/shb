//! Opt-in request history. Workers only append to private memory; Parquet is
//! written by the main thread after the benchmark's elapsed time is captured.
use std::cell::Cell;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use parquet::basic::{Compression, Encoding};
use parquet::data_type::{ByteArray, ByteArrayType, Int64Type};
use parquet::file::metadata::KeyValue;
use parquet::file::properties::WriterProperties;
use parquet::file::writer::SerializedFileWriter;
use parquet::schema::parser::parse_message_type;
use parquet::schema::types::ColumnPath;

use crate::{Args, budget::Budget, clock::Instant, rate, rate::Pacer, stats::Stats};

const CHUNK: usize = 8192;
const MISSING: u64 = u64::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Outcome {
    Success,
    Error,
    Timeout,
    ConnectError,
    Reset,
    Rejected,
    Unresolved,
    Cancelled,
    Aborted,
    Queued,
}

impl Outcome {
    fn name(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Error => "error",
            Self::Timeout => "timeout",
            Self::ConnectError => "connect_error",
            Self::Reset => "reset",
            Self::Rejected => "rejected",
            Self::Unresolved => "unresolved",
            Self::Cancelled => "cancelled",
            Self::Aborted => "aborted",
            Self::Queued => "queued",
        }
    }
}

/// 80 bytes per attempt, before chunk slack and the live-request index.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub(crate) struct Record {
    id: u64,
    connection: u64,
    stream: u64,
    generation: u64,
    scheduled: u64,
    admitted: u64,
    start: u64,
    end: u64,
    observed: u64,
    status: u16,
    outcome: Outcome,
}

const _: () = assert!(std::mem::size_of::<Record>() == 80);

#[derive(Default)]
pub struct Data {
    chunks: Vec<Vec<Record>>,
}

impl Data {
    fn push(&mut self, record: Record) {
        if self.chunks.last().is_none_or(|c| c.len() == CHUNK) {
            self.chunks.push(Vec::with_capacity(CHUNK));
        }
        self.chunks.last_mut().unwrap().push(record);
    }
}

pub type Slot = Arc<Mutex<Option<Data>>>;

pub struct Output {
    file: File,
    pub slots: Vec<Slot>,
}

impl Output {
    pub fn new(path: &Path, workers: usize) -> Result<Self> {
        // Reserve the destination before sending traffic; never truncate an
        // existing trace. There is no file I/O in any request callback.
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .with_context(|| format!("create request trace {}", path.display()))?;
        Ok(Self {
            file,
            slots: (0..workers).map(|_| Arc::new(Mutex::new(None))).collect(),
        })
    }

    pub fn write(self, args: &Args, wall: SystemTime, elapsed: Duration, ok: bool) -> Result<()> {
        let metadata = vec![
            KeyValue::new::<String>("shb.trace.version".into(), "1".into()),
            KeyValue::new::<String>("shb.version".into(), env!("CARGO_PKG_VERSION").into()),
            KeyValue::new::<String>("shb.clock".into(), "elapsed_monotonic_nanoseconds".into()),
            KeyValue::new::<String>(
                "shb.epoch_unix_ns".into(),
                wall.duration_since(UNIX_EPOCH)?.as_nanos().to_string(),
            ),
            KeyValue::new::<String>("shb.elapsed_ns".into(), elapsed.as_nanos().to_string()),
            KeyValue::new::<String>("shb.workers_ok".into(), ok.to_string()),
            KeyValue::new::<String>("shb.workers".into(), self.slots.len().to_string()),
            KeyValue::new::<String>(
                "shb.protocol".into(),
                if args.http3 {
                    "h3"
                } else if args.http2 {
                    "h2"
                } else {
                    "h1"
                }
                .into(),
            ),
            KeyValue::new::<String>(
                "shb.rate".into(),
                args.rate.map(|n| n.to_string()).unwrap_or_default(),
            ),
            KeyValue::new::<String>(
                "shb.latency_from".into(),
                format!("{:?}", args.latency_from).to_lowercase(),
            ),
        ];
        let schema = Arc::new(parse_message_type(SCHEMA)?);
        let mut properties = WriterProperties::builder()
            .set_compression(Compression::SNAPPY)
            .set_key_value_metadata(Some(metadata));
        // Delta coding avoids building dictionaries of almost unique request
        // IDs and timestamps. In multiplexed protocols the stream IDs also
        // advance or recur in nearby cohorts; use delta for those IDs and
        // their worker/generation fields. Keep the H1 constant-stream columns
        // on the existing dictionary path, as well as connection slots,
        // status and outcome for all protocols.
        let multiplexed = if args.http2 || args.http3 {
            &["worker_id", "connection_generation", "stream_id"][..]
        } else {
            &[]
        };
        for name in [
            "request_id",
            "scheduled_ns",
            "admitted_ns",
            "start_ns",
            "end_ns",
            "observed_ns",
            "latency_ns",
            "scheduled_latency_ns",
            "queue_ns",
        ]
        .into_iter()
        .chain(multiplexed.iter().copied())
        {
            let path = ColumnPath::from(name);
            properties = properties
                .set_column_dictionary_enabled(path.clone(), false)
                .set_column_encoding(path, Encoding::DELTA_BINARY_PACKED);
        }
        let properties = Arc::new(properties.build());
        let mut writer = SerializedFileWriter::new(self.file, schema, properties)?;
        let mut scratch = ColumnScratch::default();
        for (worker, slot) in self.slots.into_iter().enumerate() {
            let data = slot.lock().unwrap_or_else(|p| p.into_inner()).take();
            if let Some(data) = data {
                for chunk in data.chunks {
                    write_chunk(&mut writer, worker as u64, &chunk, &mut scratch)?;
                }
            }
        }
        writer
            .close()
            .context("finish request trace Parquet file")?;
        Ok(())
    }
}

const SCHEMA: &str = "message shb_request_trace {
    REQUIRED INT64 worker_id (INTEGER(64,false));
    REQUIRED INT64 request_id (INTEGER(64,false));
    OPTIONAL INT64 connection_slot (INTEGER(64,false));
    OPTIONAL INT64 connection_generation (INTEGER(64,false));
    OPTIONAL INT64 stream_id (INTEGER(64,false));
    OPTIONAL INT64 scheduled_ns (INTEGER(64,false));
    OPTIONAL INT64 admitted_ns (INTEGER(64,false));
    OPTIONAL INT64 start_ns (INTEGER(64,false));
    OPTIONAL INT64 end_ns (INTEGER(64,false));
    REQUIRED INT64 observed_ns (INTEGER(64,false));
    OPTIONAL INT64 latency_ns (INTEGER(64,false));
    OPTIONAL INT64 scheduled_latency_ns (INTEGER(64,false));
    OPTIONAL INT64 queue_ns (INTEGER(64,false));
    OPTIONAL INT64 status (INTEGER(64,false));
    REQUIRED BYTE_ARRAY outcome (UTF8);
}";

fn difference(end: u64, start: u64) -> u64 {
    if end == MISSING || start == MISSING {
        MISSING
    } else {
        end.saturating_sub(start)
    }
}

fn write_int_column<const OPTIONAL: bool>(
    group: &mut parquet::file::writer::SerializedRowGroupWriter<'_, File>,
    records: &[Record],
    values: &mut Vec<i64>,
    levels: &mut Vec<i16>,
    mut project: impl FnMut(&Record) -> u64,
) -> Result<()> {
    values.clear();
    levels.clear();
    if OPTIONAL {
        // The value buffer is compacted in place as it is filled. Before
        // processing row i, written <= i: even a null can safely write the
        // next unused slot. Only present values advance it and the final
        // truncate removes all unused slots. Definition levels remain dense.
        values.resize(records.len(), 0);
        levels.resize(records.len(), 0);
        let mut written = 0;
        for (r, level) in records.iter().zip(levels.iter_mut()) {
            let value = project(r);
            let valid = value != MISSING;
            *level = i16::from(valid);
            values[written] = value as i64;
            written += usize::from(valid);
        }
        values.truncate(written);
    } else {
        values.extend(records.iter().map(|r| project(r) as i64));
    }
    let mut column = group.next_column()?.unwrap();
    column
        .typed::<Int64Type>()
        .write_batch(values, OPTIONAL.then_some(levels.as_slice()), None)?;
    column.close()?;
    Ok(())
}

#[derive(Default)]
struct ColumnScratch {
    values: Vec<i64>,
    levels: Vec<i16>,
    outcomes: Vec<ByteArray>,
    kinds: Vec<Outcome>,
}

fn write_chunk(
    writer: &mut SerializedFileWriter<File>,
    worker: u64,
    records: &[Record],
    scratch: &mut ColumnScratch,
) -> Result<()> {
    let mut group = writer.next_row_group()?;
    let values = &mut scratch.values;
    let levels = &mut scratch.levels;
    values.clear();
    levels.clear();
    values.reserve(records.len());
    levels.reserve(records.len());
    write_int_column::<false>(&mut group, records, values, levels, |_: &Record| worker)?;
    write_int_column::<false>(&mut group, records, values, levels, |r: &Record| r.id)?;
    write_int_column::<true>(&mut group, records, values, levels, |r: &Record| {
        r.connection
    })?;
    write_int_column::<true>(&mut group, records, values, levels, |r: &Record| {
        r.generation
    })?;
    write_int_column::<true>(&mut group, records, values, levels, |r: &Record| r.stream)?;
    write_int_column::<true>(&mut group, records, values, levels, |r: &Record| {
        r.scheduled
    })?;
    write_int_column::<true>(&mut group, records, values, levels, |r: &Record| r.admitted)?;
    write_int_column::<true>(&mut group, records, values, levels, |r: &Record| r.start)?;
    write_int_column::<true>(&mut group, records, values, levels, |r: &Record| r.end)?;
    write_int_column::<false>(&mut group, records, values, levels, |r: &Record| r.observed)?;
    write_int_column::<true>(&mut group, records, values, levels, |r: &Record| {
        difference(r.end, r.start)
    })?;
    write_int_column::<true>(&mut group, records, values, levels, |r: &Record| {
        difference(r.end, r.scheduled)
    })?;
    write_int_column::<true>(&mut group, records, values, levels, |r: &Record| {
        difference(r.start, r.scheduled)
    })?;
    write_int_column::<true>(&mut group, records, values, levels, |r: &Record| {
        if r.status == 0 {
            MISSING
        } else {
            u64::from(r.status)
        }
    })?;
    static OUTCOMES: std::sync::OnceLock<[ByteArray; 10]> = std::sync::OnceLock::new();
    let names = OUTCOMES.get_or_init(|| {
        [
            Outcome::Success,
            Outcome::Error,
            Outcome::Timeout,
            Outcome::ConnectError,
            Outcome::Reset,
            Outcome::Rejected,
            Outcome::Unresolved,
            Outcome::Cancelled,
            Outcome::Aborted,
            Outcome::Queued,
        ]
        .map(|outcome| ByteArray::from(outcome.name()))
    });
    scratch
        .outcomes
        .reserve(records.len().saturating_sub(scratch.outcomes.len()));
    scratch
        .kinds
        .reserve(records.len().saturating_sub(scratch.kinds.len()));
    // Keep ByteArray handles for the same outcome in each physical slot.
    // A typical all-success trace can reuse the same 8192 handles for
    // every full row group, avoiding atomic refcount increments/decrements.
    for (i, r) in records.iter().enumerate() {
        if i < scratch.kinds.len() {
            if scratch.kinds[i] != r.outcome {
                scratch.kinds[i] = r.outcome;
                scratch.outcomes[i] = names[r.outcome as usize].clone();
            }
        } else {
            scratch.kinds.push(r.outcome);
            scratch.outcomes.push(names[r.outcome as usize].clone());
        }
    }
    let outcomes = &scratch.outcomes[..records.len()];
    let mut column = group.next_column()?.unwrap();
    column
        .typed::<ByteArrayType>()
        .write_batch(outcomes, None, None)?;
    column.close()?;
    group.close()?;
    Ok(())
}

// HTTP/1 workers have exactly one outstanding attempt per connection (stream
// zero). Keep that record directly in the connection-indexed vector instead
// of hashing a stream ID. Multiplexed protocols retain the sparse map,
// including their special connection-attempt IDs. Select the storage at the
// worker entry point so neither protocol pays a run-time dispatch cost.
pub(crate) trait Active {
    fn new(connections: usize) -> Self;
    fn insert(&mut self, conn: usize, stream: u64, record: Record) -> Option<Record>;
    fn get_mut(&mut self, conn: usize, stream: u64) -> Option<&mut Record>;
    fn remove(&mut self, conn: usize, stream: u64) -> Option<Record>;
    fn is_empty(&self, conn: usize) -> bool;
    fn drain(&mut self, conn: usize) -> impl Iterator<Item = Record>;
    fn drain_all(&mut self) -> impl Iterator<Item = Record>;
}

pub(crate) struct SingleActive(Vec<Option<Record>>);

impl Active for SingleActive {
    fn new(connections: usize) -> Self {
        Self(vec![None; connections])
    }
    fn insert(&mut self, conn: usize, stream: u64, record: Record) -> Option<Record> {
        assert_eq!(stream, 0, "HTTP/1 trace stream must be zero");
        self.0[conn].replace(record)
    }
    fn get_mut(&mut self, conn: usize, stream: u64) -> Option<&mut Record> {
        if stream == 0 {
            self.0[conn].as_mut()
        } else {
            None
        }
    }
    fn remove(&mut self, conn: usize, stream: u64) -> Option<Record> {
        if stream == 0 {
            self.0[conn].take()
        } else {
            None
        }
    }
    fn is_empty(&self, conn: usize) -> bool {
        self.0[conn].is_none()
    }
    fn drain(&mut self, conn: usize) -> impl Iterator<Item = Record> {
        self.0[conn].take().into_iter()
    }
    fn drain_all(&mut self) -> impl Iterator<Item = Record> {
        self.0.iter_mut().filter_map(Option::take)
    }
}

pub(crate) struct MultiActive(Vec<HashMap<u64, Record>>);

impl Active for MultiActive {
    fn new(connections: usize) -> Self {
        Self((0..connections).map(|_| HashMap::new()).collect())
    }
    fn insert(&mut self, conn: usize, stream: u64, record: Record) -> Option<Record> {
        self.0[conn].insert(stream, record)
    }
    fn get_mut(&mut self, conn: usize, stream: u64) -> Option<&mut Record> {
        self.0[conn].get_mut(&stream)
    }
    fn remove(&mut self, conn: usize, stream: u64) -> Option<Record> {
        self.0[conn].remove(&stream)
    }
    fn is_empty(&self, conn: usize) -> bool {
        self.0[conn].is_empty()
    }
    fn drain(&mut self, conn: usize) -> impl Iterator<Item = Record> {
        self.0[conn].drain().map(|(_, r)| r)
    }
    fn drain_all(&mut self) -> impl Iterator<Item = Record> {
        self.0
            .iter_mut()
            .flat_map(|map| map.drain().map(|(_, r)| r))
    }
}

/// Wrap the existing admission policy only when tracing was requested. The
/// ordinary Unlimited/FixedRate instantiations contain no history or callbacks.
pub struct Traced<P, A: Active = MultiActive> {
    inner: P,
    epoch: Instant,
    slot: Slot,
    active: A,
    data: Data,
    next: u64,
    finished: Cell<Option<Instant>>,
    queued: Cell<Option<(rate::Config, u64, u64)>>,
}

impl<P: Pacer, A: Active> Traced<P, A> {
    pub fn new(inner: P, epoch: Instant, slot: Slot, connections: usize) -> Self {
        Self {
            inner,
            epoch,
            slot,
            active: A::new(connections),
            data: Data::default(),
            next: 0,
            finished: Cell::new(None),
            queued: Cell::new(None),
        }
    }

    fn ns(&self, time: Instant) -> u64 {
        time.saturating_duration_since(self.epoch)
            .as_nanos()
            .min(u128::from(MISSING - 1)) as u64
    }

    fn end(&mut self, conn: usize, stream: u64, outcome: Outcome, status: u16, now: Instant) {
        if let Some(mut record) = self.active.remove(conn, stream) {
            record.observed = self.ns(now);
            record.end = record.observed;
            if status != 0 {
                record.status = status;
            }
            record.outcome = outcome;
            self.data.push(record);
        }
    }
}

impl<P: Pacer, A: Active> Pacer for Traced<P, A> {
    const ENABLED: bool = P::ENABLED;
    const TRACE: bool = true;
    fn budget(&self, original: Budget) -> Budget {
        self.inner.budget(original)
    }
    fn ready(&self) -> bool {
        self.inner.ready()
    }
    fn expired(&self) -> bool {
        self.inner.expired()
    }
    fn arrivals_finished(&self) -> bool {
        self.inner.arrivals_finished()
    }
    fn begin_turn(&mut self) {
        self.inner.begin_turn();
    }
    fn deadline(&self) -> Option<Instant> {
        self.inner.deadline()
    }
    fn claim(&mut self, conn: usize, stream: u64) {
        self.inner.claim(conn, stream);
        let scheduled = self
            .inner
            .trace_scheduled(conn, stream)
            .map(|t| self.ns(t))
            .unwrap_or(MISSING);
        let record = Record {
            id: self.next,
            connection: conn as u64,
            stream,
            generation: MISSING,
            scheduled,
            admitted: self.ns(Instant::now()),
            start: MISSING,
            end: MISSING,
            observed: MISSING,
            status: 0,
            outcome: Outcome::Unresolved,
        };
        self.next += 1;
        assert!(
            self.active.insert(conn, stream, record).is_none(),
            "duplicate traced attempt"
        );
    }
    fn trace_start(&mut self, conn: usize, stream: u64, start: Instant, generation: u64) {
        let start = self.ns(start);
        if let Some(record) = self.active.get_mut(conn, stream) {
            record.start = start;
            record.generation = generation;
        }
    }
    fn trace_status(&mut self, conn: usize, stream: u64, status: u16) {
        if let Some(record) = self.active.get_mut(conn, stream)
            && status != 0
        {
            record.status = status;
        }
    }
    fn trace_failure(&mut self, conn: usize, stream: u64, outcome: Outcome) {
        self.end(conn, stream, outcome, 0, Instant::now());
    }
    fn trace_clear(&mut self, conn: usize, outcome: Outcome) {
        // Successful completions already removed their records in `end`.
        if self.active.is_empty(conn) {
            return;
        }
        let now = self.ns(Instant::now());
        for mut record in self.active.drain(conn) {
            record.observed = now;
            record.end = if matches!(
                outcome,
                Outcome::Cancelled | Outcome::Unresolved | Outcome::Aborted
            ) {
                MISSING
            } else {
                now
            };
            record.outcome = outcome;
            self.data.push(record);
        }
    }
    fn discard(&mut self, conn: usize, stream: u64) {
        self.inner.discard(conn, stream);
        self.trace_failure(
            conn,
            stream,
            if stream == MISSING {
                Outcome::ConnectError
            } else {
                Outcome::Error
            },
        );
    }
    fn clear(&mut self, conn: usize) {
        self.inner.clear(conn);
        self.trace_clear(conn, Outcome::Error);
    }
    fn record(
        &mut self,
        stats: &mut Stats,
        status: u16,
        actual: Instant,
        conn: usize,
        stream: u64,
    ) {
        // Use the existing start, including H1's post-handshake start. A
        // completion clock is shared by the trace and aggregate statistics.
        let start = actual.saturating_duration_since(self.epoch).as_nanos() as u64;
        let end = Instant::now();
        // Take the record once instead of looking it up to overwrite the
        // start and then hashing the stream again to remove it.
        if let Some(mut record) = self.active.remove(conn, stream) {
            record.start = start;
            record.observed = self.ns(end);
            record.end = record.observed;
            if status != 0 {
                record.status = status;
            }
            record.outcome = Outcome::Success;
            self.data.push(record);
        }
        self.inner
            .record_at(stats, status, actual, conn, stream, end);
    }
    fn finish(&self, stats: &mut Stats) {
        self.inner.finish(stats);
        self.finished.set(Some(Instant::now()));
        if let (Some((config, next)), Some(report)) = (self.inner.trace_schedule(), &stats.rate) {
            self.queued.set(Some((config, next, report.scheduled)));
        }
    }
}

impl<P, A: Active> Drop for Traced<P, A> {
    fn drop(&mut self) {
        let at = self.finished.get().unwrap_or_else(Instant::now);
        let observed = at.saturating_duration_since(self.epoch).as_nanos() as u64;
        let outcome = if self.finished.get().is_none() {
            Outcome::Aborted
        } else if crate::shutdown::requested() {
            Outcome::Cancelled
        } else {
            Outcome::Unresolved
        };
        for mut record in self.active.drain_all() {
            record.observed = observed;
            record.outcome = outcome;
            // No completion took place: leave end/latency null.
            self.data.push(record);
        }
        if let Some((config, next, due)) = self.queued.get() {
            for index in next..due {
                let slot = u128::from(index) * config.workers as u128 + config.worker as u128;
                let scheduled = (slot * 1_000_000_000 / u128::from(config.rate)) as u64;
                self.data.push(Record {
                    id: self.next,
                    connection: MISSING,
                    stream: MISSING,
                    generation: MISSING,
                    scheduled,
                    admitted: MISSING,
                    start: MISSING,
                    end: MISSING,
                    observed,
                    status: 0,
                    outcome: Outcome::Queued,
                });
                self.next += 1;
            }
        }
        *self.slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(std::mem::take(&mut self.data));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn single_stream_trace_preserves_terminal_rows_and_connection_order() {
        fn test<A: Active>() {
            let slot = Arc::new(Mutex::new(None));
            let epoch = Instant::now();
            let mut stats = Stats::default();
            {
                let mut pace = Traced::<_, A>::new(rate::Unlimited, epoch, slot.clone(), 3);
                pace.claim(0, 0);
                pace.claim(1, 0);
                pace.trace_start(1, 0, Instant::now(), 2);
                pace.trace_status(1, 0, 204);
                // Unknown stream callbacks must not affect the outstanding row.
                pace.trace_status(1, 4, 503);
                pace.trace_failure(1, 4, Outcome::Error);
                pace.record(&mut stats, 0, Instant::now(), 1, 0);
                pace.clear(1);
                pace.trace_failure(0, 0, Outcome::ConnectError);
                pace.claim(0, 0);
                pace.trace_start(0, 0, Instant::now(), 3);
                pace.trace_clear(0, Outcome::Timeout);
                pace.clear(0);
                pace.claim(2, 0);
                pace.claim(0, 0);
                pace.finish(&mut stats);
            }
            let data = slot.lock().unwrap().take().unwrap();
            let rows = &data.chunks[0];
            assert_eq!(rows.len(), 5);
            assert_eq!(
                rows.iter().map(|r| r.id).collect::<Vec<_>>(),
                [1, 0, 2, 4, 3]
            );
            assert_eq!(
                rows.iter().map(|r| r.outcome).collect::<Vec<_>>(),
                [
                    Outcome::Success,
                    Outcome::ConnectError,
                    Outcome::Timeout,
                    Outcome::Unresolved,
                    Outcome::Unresolved,
                ]
            );
            assert_eq!((rows[0].status, rows[0].generation), (204, 2));
            assert_eq!(rows[1].start, MISSING);
            assert_eq!(rows[2].generation, 3);
            assert!(rows[..3].iter().all(|r| r.end == r.observed));
            assert!(rows[3..].iter().all(|r| r.end == MISSING));
            assert_eq!(stats.completed, 1);
            assert_eq!(stats.latencies_ns.len(), 1);
        }
        test::<SingleActive>();
        test::<MultiActive>();
    }

    #[test]
    fn unwinding_or_early_error_retains_pending_attempts_without_fabricating_completion() {
        let slot = Arc::new(Mutex::new(None));
        let epoch = Instant::now();
        {
            let mut pace = Traced::<_>::new(rate::Unlimited, epoch, slot.clone(), 1);
            pace.claim(0, 7);
            pace.trace_start(0, 7, Instant::now(), 2);
            pace.trace_status(0, 7, 200);
            // No finish(): the same Drop path runs on worker errors/unwind.
        }
        let data = slot.lock().unwrap().take().unwrap();
        let r = &data.chunks[0][0];
        assert_eq!(r.outcome, Outcome::Aborted);
        assert_eq!(r.end, MISSING);
        assert_ne!(r.start, MISSING);
        assert!(r.observed >= r.start);
        assert_eq!(r.generation, 2);
        assert_eq!(r.status, 200);
    }

    #[test]
    fn rejected_attempt_can_reuse_a_stream_id_without_reusing_request_identity() {
        let slot = Arc::new(Mutex::new(None));
        let epoch = Instant::now();
        let mut stats = Stats::default();
        {
            let mut pace = Traced::<_>::new(rate::Unlimited, epoch, slot.clone(), 1);
            pace.claim(0, 1);
            pace.trace_start(0, 1, Instant::now(), 0);
            pace.trace_failure(0, 1, Outcome::Rejected);
            pace.discard(0, 1); // Repeated retirement must not duplicate a row.
            pace.claim(0, 1);
            pace.trace_start(0, 1, Instant::now(), 1);
            pace.record(&mut stats, 200, Instant::now(), 0, 1);
            pace.discard(0, 1);
            pace.finish(&mut stats);
        }
        let data = slot.lock().unwrap().take().unwrap();
        let rows = &data.chunks[0];
        assert_eq!(rows.len(), 2);
        assert_eq!((rows[0].id, rows[1].id), (0, 1));
        assert_eq!(rows[0].outcome, Outcome::Rejected);
        assert_eq!(rows[1].outcome, Outcome::Success);
    }

    #[test]
    fn clearing_empty_connections_preserves_completed_and_pending_records() {
        let slot = Arc::new(Mutex::new(None));
        let epoch = Instant::now();
        let mut stats = Stats::default();
        {
            let mut pace = Traced::<_>::new(rate::Unlimited, epoch, slot.clone(), 1);
            pace.trace_clear(0, Outcome::Timeout);
            pace.claim(0, 7);
            pace.record(&mut stats, 200, Instant::now(), 0, 7);
            pace.clear(0);
            pace.claim(0, 9);
            pace.trace_clear(0, Outcome::Timeout);
            pace.clear(0);
            pace.finish(&mut stats);
        }
        let data = slot.lock().unwrap().take().unwrap();
        let rows = &data.chunks[0];
        assert_eq!(rows.len(), 2);
        assert_eq!((rows[0].id, rows[1].id), (0, 1));
        assert_eq!(rows[0].outcome, Outcome::Success);
        assert_eq!(rows[0].status, 200);
        assert_eq!(rows[1].outcome, Outcome::Timeout);
        assert_ne!(rows[1].end, MISSING);
        assert_eq!(stats.completed, 1);
    }

    #[test]
    fn success_replaces_start_and_uses_one_completion_for_trace_and_stats() {
        let slot = Arc::new(Mutex::new(None));
        let epoch = Instant::now();
        let mut stats = Stats::default();
        {
            let mut pace = Traced::<_>::new(rate::Unlimited, epoch, slot.clone(), 1);
            pace.claim(0, 7);
            pace.claim(0, 9);
            let first = Instant::now();
            pace.trace_start(0, 7, first, 3);
            pace.trace_status(0, 7, 204);
            pace.trace_start(0, 9, first, 3);
            let actual = Instant::now();
            pace.record(&mut stats, 200, actual, 0, 9);
            pace.record(&mut stats, 0, actual, 0, 7);
            pace.finish(&mut stats);
        }
        let data = slot.lock().unwrap().take().unwrap();
        let rows = &data.chunks[0];
        assert_eq!(rows.len(), 2);
        assert_eq!((rows[0].stream, rows[1].stream), (9, 7));
        assert_eq!((rows[0].status, rows[1].status), (200, 204));
        assert_eq!(rows[0].start, rows[1].start);
        for (row, sample) in rows.iter().zip(stats.latencies_ns.iter()) {
            assert_eq!(row.end, row.observed);
            assert_eq!(row.outcome, Outcome::Success);
            // Conversion from absolute ticks to ns can round independently.
            assert!((row.end - row.start).abs_diff(*sample) <= 2);
        }
        assert_eq!(stats.completed, 2);
    }

    #[test]
    fn delta_encoded_trace_preserves_unsigned_values_nulls_and_row_order() {
        use parquet::file::reader::{FileReader, SerializedFileReader};
        use parquet::record::Field;

        let path =
            std::env::temp_dir().join(format!("shb-trace-delta-{}.parquet", std::process::id()));
        let output = Output::new(&path, 1).unwrap();
        let mut data = Data::default();
        let mut expected = Vec::new();
        for i in 0..(CHUNK + 13) as u64 {
            // Deliberately nonmonotonic values crossing the signed boundary,
            // including the largest non-null value and gaps in optional clocks.
            let (start, end) = match i % 4 {
                0 => (1, u64::MAX - 1),
                1 => (1 << 63, (1 << 63) + 7),
                2 => (12, 10),
                _ => (MISSING, MISSING),
            };
            let scheduled = if i % 3 == 0 { MISSING } else { 8 };
            let stream = match i % 4 {
                0 => 0,
                1 => (1 << 62) - 4,
                2 => MISSING,
                _ => i * 4,
            };
            let generation = match i % 5 {
                0 => 0,
                1 => 1 << 63,
                2 => u64::MAX - 1,
                3 => MISSING,
                _ => i,
            };
            let status = if end == MISSING { 0 } else { 200 };
            let outcome = if end == MISSING {
                Outcome::Queued
            } else {
                Outcome::Success
            };
            let id = (CHUNK + 13) as u64 - i;
            let observed = if end == MISSING { 13 } else { end };
            data.push(Record {
                id,
                connection: 1,
                stream,
                generation,
                scheduled,
                admitted: start,
                start,
                end,
                observed,
                status,
                outcome,
            });
            let optional = |n| {
                if n == MISSING {
                    Field::Null
                } else {
                    Field::ULong(n)
                }
            };
            let elapsed = |a, b| {
                if a == MISSING || b == MISSING {
                    Field::Null
                } else {
                    Field::ULong(u64::saturating_sub(a, b))
                }
            };
            expected.push(vec![
                Field::ULong(0),
                Field::ULong(id),
                Field::ULong(1),
                optional(generation),
                optional(stream),
                optional(scheduled),
                optional(start),
                optional(start),
                optional(end),
                Field::ULong(observed),
                elapsed(end, start),
                elapsed(end, scheduled),
                elapsed(start, scheduled),
                if status == 0 {
                    Field::Null
                } else {
                    Field::ULong(200)
                },
                Field::Str(outcome.name().to_owned()),
            ]);
        }
        *output.slots[0].lock().unwrap() = Some(data);
        let args = Args::parse_from(["shb", "--http2", "http://127.0.0.1/"]);
        output
            .write(&args, UNIX_EPOCH, Duration::ZERO, true)
            .unwrap();
        let reader = SerializedFileReader::new(File::open(&path).unwrap()).unwrap();
        assert_eq!(reader.num_row_groups(), 2);
        for group in reader.metadata().row_groups() {
            for index in [0, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12] {
                assert!(
                    group
                        .column(index)
                        .encodings()
                        .any(|e| e == Encoding::DELTA_BINARY_PACKED)
                );
                assert!(
                    !group
                        .column(index)
                        .encodings()
                        .any(|e| e == Encoding::RLE_DICTIONARY)
                );
            }
        }
        let actual: Vec<Vec<Field>> = reader
            .get_row_iter(None)
            .unwrap()
            .map(|row| {
                row.unwrap()
                    .get_column_iter()
                    .map(|(_, field)| field.clone())
                    .collect()
            })
            .collect();
        assert_eq!(actual, expected);
        drop(reader);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn projection_scratch_reuses_slots_across_partial_groups_and_all_outcomes() {
        use parquet::file::reader::{FileReader, SerializedFileReader};
        use parquet::record::Field;

        let path = std::env::temp_dir().join(format!(
            "shb-trace-projection-{}.parquet",
            std::process::id()
        ));
        let output = Output::new(&path, 3).unwrap();
        let kinds = [
            Outcome::Success,
            Outcome::Error,
            Outcome::Timeout,
            Outcome::ConnectError,
            Outcome::Reset,
            Outcome::Rejected,
            Outcome::Unresolved,
            Outcome::Cancelled,
            Outcome::Aborted,
            Outcome::Queued,
        ];
        let mut expected = Vec::new();
        let opt = |v| {
            if v == MISSING {
                Field::Null
            } else {
                Field::ULong(v)
            }
        };
        for (worker, size) in [CHUNK + 3, 5, CHUNK + 7].into_iter().enumerate() {
            let mut data = Data::default();
            for i in 0..size {
                // Change outcome at every position when switching workers/groups.
                // Vary nulls independently and leave every field null in some rows.
                let outcome = kinds[(i + worker * 3 + i / CHUNK) % kinds.len()];
                let value = |offset| {
                    if (i + offset + worker) % 3 == 0 {
                        MISSING
                    } else {
                        (1u64 << 63) + i as u64 + offset as u64
                    }
                };
                let r = Record {
                    id: i as u64,
                    connection: value(0),
                    stream: value(1),
                    generation: value(2),
                    scheduled: value(3),
                    admitted: value(4),
                    start: value(5),
                    end: value(6),
                    observed: (1u64 << 63) + i as u64 + 50,
                    status: if i % 4 == 0 { 0 } else { 200 + i as u16 % 300 },
                    outcome,
                };
                expected.push(vec![
                    Field::ULong(worker as u64),
                    Field::ULong(r.id),
                    opt(r.connection),
                    opt(r.generation),
                    opt(r.stream),
                    opt(r.scheduled),
                    opt(r.admitted),
                    opt(r.start),
                    opt(r.end),
                    Field::ULong(r.observed),
                    opt(difference(r.end, r.start)),
                    opt(difference(r.end, r.scheduled)),
                    opt(difference(r.start, r.scheduled)),
                    if r.status == 0 {
                        Field::Null
                    } else {
                        Field::ULong(u64::from(r.status))
                    },
                    Field::Str(outcome.name().to_owned()),
                ]);
                data.push(r);
            }
            *output.slots[worker].lock().unwrap() = Some(data);
        }
        let args = Args::parse_from(["shb", "--http3", "https://127.0.0.1/"]);
        output
            .write(&args, UNIX_EPOCH, Duration::ZERO, true)
            .unwrap();
        let reader = SerializedFileReader::new(File::open(&path).unwrap()).unwrap();
        assert_eq!(reader.num_row_groups(), 5);
        let actual: Vec<Vec<Field>> = reader
            .get_row_iter(None)
            .unwrap()
            .map(|row| {
                row.unwrap()
                    .get_column_iter()
                    .map(|(_, field)| field.clone())
                    .collect()
            })
            .collect();
        assert_eq!(actual, expected);
        drop(reader);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn parquet_write_errors_are_returned() {
        let path = std::env::temp_dir().join(format!("shb-trace-readonly-{}", std::process::id()));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        drop(file);
        let output = Output {
            file: File::open(&path).unwrap(),
            slots: vec![],
        };
        let args = Args::parse_from(["shb", "http://127.0.0.1/"]);
        assert!(
            output
                .write(&args, SystemTime::now(), Duration::ZERO, true)
                .is_err()
        );
        std::fs::remove_file(path).unwrap();
    }
}
