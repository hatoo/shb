use std::time::Duration;
/// Existing unpaced wait bound, retained to avoid changing its kernel wait path.
/// Paced workers use deadline CQEs and shutdown notifications instead.
pub const WAIT_TIMEOUT: Duration = Duration::from_millis(100);

/// Automatic batch size cap for HTTP/1.1 and HTTP/3
///
/// Measured on loopback: 8 captures nearly all of the syscall saving, while 16
/// and 32 start giving it back.
const MAX_BATCH: usize = 8;

/// Automatic batch size cap for HTTP/2. See
/// [`BatchConfig::for_streams`].
const MAX_BATCH_MULTIPLEXED: usize = 32;

/// Default `min_wait_usec` for batches larger than one. A full batch can
/// return immediately. Once this interval elapses, one completion suffices.
/// With no completions the wait can continue until a separate timeout fires.
pub const DEFAULT_BATCH_LINGER: u32 = 500;

/// Immutable CLI batching settings, copied into each worker.
#[derive(Clone, Copy, Debug)]
pub struct BatchConfig {
    /// Zero selects the protocol's automatic completion count.
    pub size: usize,
    /// Time before a partial batch can wake the worker, in microseconds.
    pub linger: u32,
}

impl Default for BatchConfig {
    fn default() -> Self {
        Self {
            size: 0,
            linger: DEFAULT_BATCH_LINGER,
        }
    }
}

/// A worker's resolved wait settings. A batch is always at least one CQE;
/// larger batches are only selected when this ring supports min_wait_usec.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Batch {
    pub(crate) completions: usize,
    pub(crate) linger: u32,
}

impl Batch {
    /// Control/cleanup waits need one completion and no batching delay.
    pub const SINGLE: Self = Self {
        completions: 1,
        linger: 0,
    };
}

/// HTTP/1.1 and HTTP/3 automatically target a quarter of the worker's
/// connections, clamped to 1–8 completions. Larger batches save wakeups
/// but can delay work on sockets that are already ready.
const BATCH_SHARE: usize = 4;

impl BatchConfig {
    /// How many CQEs one io_uring_enter should wait for
    ///
    /// Without `min_wait_usec` support, an unfilled batch waits for the unpaced
    /// polling bound or a paced deadline. Fall back to the first completion.
    pub fn for_connections(self, connections: usize, min_timeout: bool) -> Batch {
        self.resolve((connections / BATCH_SHARE).clamp(1, MAX_BATCH), min_timeout)
    }

    /// HTTP/2 automatically targets half the stream concurrency per connection,
    /// clamped to 1–32 completions. Processing several completions together
    /// lets the worker combine new requests into one flush per connection.
    pub fn for_streams(self, parallel: usize, min_timeout: bool) -> Batch {
        self.resolve((parallel / 2).clamp(1, MAX_BATCH_MULTIPLEXED), min_timeout)
    }

    fn resolve(self, automatic: usize, min_timeout: bool) -> Batch {
        if !min_timeout {
            return Batch::SINGLE;
        }
        let completions = if self.size == 0 { automatic } else { self.size };
        if completions == 1 {
            Batch::SINGLE
        } else {
            Batch {
                completions,
                linger: self.linger,
            }
        }
    }
}
