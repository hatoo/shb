use super::*;

/// Select session storage and wire handling together, before the worker loop.
pub(super) trait Transport: Default {
    type Setup: ?Sized;
    /// Worker-local receive storage; plaintext needs none.
    type Scratch;
    fn new_scratch() -> Self::Scratch;
    fn connect(
        &mut self,
        setup: &Self::Setup,
        h2: &mut Connection<impl super::hpack::Table>,
    ) -> Result<()>;
    fn reset(&mut self);
    fn is_handshaking(&self) -> bool;
    fn feed(
        &mut self,
        h2: &mut Connection<impl super::hpack::Table>,
        bytes: &[u8],
        scratch: &mut Self::Scratch,
        events: &mut impl conn::EventSink,
    ) -> Result<FeedStatus>;
    // Called only after the previous Send has released out.
    fn prepare_output(
        &mut self,
        h2: &mut Connection<impl super::hpack::Table>,
        out: &mut Vec<u8>,
    ) -> Result<bool>;
    fn recycle_output(&mut self, h2: &mut Connection<impl super::hpack::Table>, out: &mut Vec<u8>);
    fn encode_goaway(&mut self, bytes: Vec<u8>) -> Vec<u8>;
}

pub(super) enum FeedStatus {
    Continue,
    AlpnRejected,
}

#[derive(Default)]
pub(super) struct Plaintext;

impl Transport for Plaintext {
    type Setup = ();
    type Scratch = ();
    fn new_scratch() {}
    fn connect(&mut self, _: &(), h2: &mut Connection<impl super::hpack::Table>) -> Result<()> {
        h2.initiate();
        Ok(())
    }
    fn reset(&mut self) {}
    fn is_handshaking(&self) -> bool {
        false
    }
    fn feed(
        &mut self,
        h2: &mut Connection<impl super::hpack::Table>,
        bytes: &[u8],
        _: &mut Self::Scratch,
        events: &mut impl conn::EventSink,
    ) -> Result<FeedStatus> {
        h2.feed(bytes, events)?;
        Ok(FeedStatus::Continue)
    }
    fn prepare_output(
        &mut self,
        h2: &mut Connection<impl super::hpack::Table>,
        out: &mut Vec<u8>,
    ) -> Result<bool> {
        if let Some(buf) = h2.take_output() {
            *out = buf;
            Ok(true)
        } else {
            Ok(false)
        }
    }
    fn recycle_output(&mut self, h2: &mut Connection<impl super::hpack::Table>, out: &mut Vec<u8>) {
        h2.recycle(std::mem::take(out));
    }
    fn encode_goaway(&mut self, bytes: Vec<u8>) -> Vec<u8> {
        bytes
    }
}

#[derive(Default)]
pub(super) struct Tls {
    // Absent before Connect succeeds and after retirement.
    session: Option<TlsSession>,
}

impl Transport for Tls {
    type Setup = TlsSetup;
    type Scratch = Vec<u8>;
    fn new_scratch() -> Self::Scratch {
        vec![0; 64 * 1024]
    }
    fn connect(
        &mut self,
        setup: &TlsSetup,
        _: &mut Connection<impl super::hpack::Table>,
    ) -> Result<()> {
        self.session = Some(TlsSession::new(setup)?);
        Ok(())
    }
    fn reset(&mut self) {
        self.session = None;
    }
    fn is_handshaking(&self) -> bool {
        self.session
            .as_ref()
            .is_some_and(TlsSession::is_handshaking)
    }
    fn feed(
        &mut self,
        h2: &mut Connection<impl super::hpack::Table>,
        bytes: &[u8],
        scratch: &mut Self::Scratch,
        events: &mut impl conn::EventSink,
    ) -> Result<FeedStatus> {
        let tls = self.session.as_mut().expect("connected TLS session");
        let was_handshaking = tls.is_handshaking();
        tls.feed_into(bytes, scratch, |plain| h2.feed(plain, events))?;
        // Send the preface only once TLS has negotiated h2. Missing/wrong ALPN
        // counts as a failed connection, without sending HTTP/2 to an HTTP/1 peer.
        if was_handshaking && !tls.is_handshaking() {
            if tls.alpn_protocol().is_some_and(|p| p == b"h2") {
                h2.initiate();
            } else {
                return Ok(FeedStatus::AlpnRejected);
            }
        }
        Ok(FeedStatus::Continue)
    }
    fn prepare_output(
        &mut self,
        h2: &mut Connection<impl super::hpack::Table>,
        out: &mut Vec<u8>,
    ) -> Result<bool> {
        let tls = self.session.as_mut().expect("connected TLS session");
        if let Some(buf) = h2.take_output() {
            let result = tls.write_plaintext_and_take_ciphertext(&buf, out);
            h2.recycle(buf);
            result?;
        } else {
            // Handshake messages and older backlog can exist without h2 output.
            tls.take_ciphertext_into(out)?;
        }
        Ok(!out.is_empty())
    }
    fn recycle_output(&mut self, _: &mut Connection<impl super::hpack::Table>, _: &mut Vec<u8>) {}
    fn encode_goaway(&mut self, bytes: Vec<u8>) -> Vec<u8> {
        let tls = self.session.as_mut().expect("connected TLS session");
        let _ = tls.write_plaintext(&bytes);
        tls.take_ciphertext().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plaintext_connection_carries_no_tls_session() {
        assert_eq!(std::mem::size_of::<Plaintext>(), 0);
        assert!(std::mem::size_of::<Conn<Plaintext>>() < std::mem::size_of::<Conn<Tls>>());
        println!(
            "HTTP/2 Conn<Plaintext>: {} bytes; Conn<Tls>: {} bytes",
            std::mem::size_of::<Conn<Plaintext>>(),
            std::mem::size_of::<Conn<Tls>>()
        );
    }
}
