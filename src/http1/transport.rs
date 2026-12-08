use super::*;

/// Transport state is selected once for the worker. Plain sockets carry no
/// session or owned send buffer; TLS owns both until kernel I/O has stopped.
pub(super) trait Transport: Default + Sized {
    type Setup: ?Sized;
    /// Worker-local receive storage; plaintext needs none.
    type Scratch;
    fn new_scratch() -> Self::Scratch;
    const TLS: bool;
    // Called after TCP Connect succeeds, before any send/receive processing.
    fn connect(&mut self, setup: &Self::Setup) -> Result<()>;
    fn outbound<'a>(&'a self, request: &'a [u8]) -> &'a [u8];
    fn reset(&mut self);
    fn close_notify(&mut self, fd: RawFd, sending: bool);
    fn feed(
        &mut self,
        parser: &mut Parser,
        bytes: &[u8],
        scratch: &mut Self::Scratch,
    ) -> Result<usize>;
    fn peer_closed(&self) -> bool;
    fn queue_and_flush(
        conn: &mut Conn<Self>,
        submitter: &Submitter<'_>,
        sq: &mut squeue::SubmissionQueue<'_>,
        idx: usize,
        request: &[u8],
    ) -> Result<()>;
    fn flush(
        conn: &mut Conn<Self>,
        submitter: &Submitter<'_>,
        sq: &mut squeue::SubmissionQueue<'_>,
        idx: usize,
        request: &[u8],
    ) -> Result<()>;
}

#[derive(Default)]
pub(super) struct Plaintext;

impl Transport for Plaintext {
    type Setup = ();
    type Scratch = ();
    fn new_scratch() {}
    const TLS: bool = false;
    fn connect(&mut self, _: &()) -> Result<()> {
        Ok(())
    }
    fn outbound<'a>(&'a self, request: &'a [u8]) -> &'a [u8] {
        request
    }
    fn reset(&mut self) {}
    fn close_notify(&mut self, _: RawFd, _: bool) {}
    fn feed(&mut self, parser: &mut Parser, bytes: &[u8], _: &mut Self::Scratch) -> Result<usize> {
        parser.feed(bytes)
    }
    fn peer_closed(&self) -> bool {
        false
    }
    fn queue_and_flush(
        conn: &mut Conn<Self>,
        submitter: &Submitter<'_>,
        sq: &mut squeue::SubmissionQueue<'_>,
        idx: usize,
        request: &[u8],
    ) -> Result<()> {
        // An early response must not rewind storage still borrowed by Send.
        if conn.sending {
            conn.queued = true;
        } else {
            conn.out_off = 0;
        }
        Self::flush(conn, submitter, sq, idx, request)
    }
    fn flush(
        conn: &mut Conn<Self>,
        submitter: &Submitter<'_>,
        sq: &mut squeue::SubmissionQueue<'_>,
        idx: usize,
        request: &[u8],
    ) -> Result<()> {
        if !conn.sending && conn.out_off < request.len() {
            conn.mark_sent();
            conn.sending = true;
            uring::push_send_slice(
                submitter,
                sq,
                idx,
                conn.generation,
                &request[conn.out_off..],
            )?;
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Tls {
    // Absent before Connect completes and after retirement.
    pub(super) session: Option<TlsSession>,
    // Must remain untouched while Send borrows it.
    pub(super) out: Vec<u8>,
}

impl Tls {
    fn submit(
        conn: &mut Conn<Self>,
        submitter: &Submitter<'_>,
        sq: &mut squeue::SubmissionQueue<'_>,
        idx: usize,
    ) -> Result<()> {
        if !conn.transport.out.is_empty() {
            if !conn
                .transport
                .session
                .as_ref()
                .expect("connected TLS session")
                .is_handshaking()
            {
                conn.mark_sent();
            }
            conn.out_off = 0;
            conn.sending = true;
            uring::push_send_slice(submitter, sq, idx, conn.generation, &conn.transport.out)?;
        }
        Ok(())
    }
}

impl Transport for Tls {
    type Setup = TlsSetup;
    type Scratch = Vec<u8>;
    fn new_scratch() -> Self::Scratch {
        vec![0; 32 * 1024]
    }
    const TLS: bool = true;
    fn connect(&mut self, setup: &TlsSetup) -> Result<()> {
        self.session = Some(TlsSession::new(setup)?);
        Ok(())
    }
    fn outbound<'a>(&'a self, _: &'a [u8]) -> &'a [u8] {
        &self.out
    }
    fn reset(&mut self) {
        self.session = None;
        self.out.clear();
    }
    fn close_notify(&mut self, fd: RawFd, sending: bool) {
        // Best-effort alert before closing the socket. Never splice it into
        // a pending or cancelled partial record.
        if sending {
            return;
        }
        let Some(tls) = &mut self.session else {
            return;
        };
        tls.send_close_notify();
        if tls.take_ciphertext_into(&mut self.out).is_err() || self.out.is_empty() {
            return;
        }
        unsafe {
            libc::send(
                fd,
                self.out.as_ptr().cast(),
                self.out.len(),
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            );
        }
    }
    fn feed(
        &mut self,
        parser: &mut Parser,
        bytes: &[u8],
        scratch: &mut Self::Scratch,
    ) -> Result<usize> {
        let mut completed = 0;
        self.session
            .as_mut()
            .expect("connected TLS session")
            .feed_into(bytes, scratch, |bytes| {
                completed += parser.feed(bytes)?;
                Ok(())
            })?;
        Ok(completed)
    }
    fn peer_closed(&self) -> bool {
        self.session.as_ref().is_some_and(TlsSession::peer_closed)
    }
    fn queue_and_flush(
        conn: &mut Conn<Self>,
        submitter: &Submitter<'_>,
        sq: &mut squeue::SubmissionQueue<'_>,
        idx: usize,
        request: &[u8],
    ) -> Result<()> {
        let tls = conn
            .transport
            .session
            .as_mut()
            .expect("connected TLS session");
        if conn.sending {
            tls.write_plaintext(request)?;
            Ok(())
        } else {
            tls.write_plaintext_and_take_ciphertext(request, &mut conn.transport.out)?;
            Self::submit(conn, submitter, sq, idx)
        }
    }
    fn flush(
        conn: &mut Conn<Self>,
        submitter: &Submitter<'_>,
        sq: &mut squeue::SubmissionQueue<'_>,
        idx: usize,
        _: &[u8],
    ) -> Result<()> {
        if conn.sending {
            return Ok(());
        }
        conn.transport
            .session
            .as_mut()
            .expect("connected TLS session")
            .take_ciphertext_into(&mut conn.transport.out)?;
        Self::submit(conn, submitter, sq, idx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plaintext_connection_carries_no_tls_storage() {
        assert_eq!(std::mem::size_of::<Plaintext>(), 0);
        assert!(std::mem::size_of::<Conn<Plaintext>>() < std::mem::size_of::<Conn<Tls>>());
        println!(
            "Conn<Plaintext>: {} bytes; Conn<Tls>: {} bytes",
            std::mem::size_of::<Conn<Plaintext>>(),
            std::mem::size_of::<Conn<Tls>>()
        );
    }
}
