//! Sans-IO TLS as a *layered* [`Machine`]: [`TlsClient`] wraps an inner
//! application machine and a sans-IO TLS engine, and presents itself as a
//! `Machine` whose wire bytes are ciphertext. A driver pumps it exactly like any
//! other machine — TLS is invisible to the driver, and the same `TlsClient`
//! works under both the blocking and async drivers.
//!
//! This is the composition the sans-IO pattern buys us: purecrypto's TLS
//! `Connection` is itself a buffer state machine, so a thin [`TlsEngine`]
//! adapter over it lets TLS carry HTTP/1, HTTP/2, WebSocket, etc., with no
//! socket logic of its own.
//!
//! This module holds the composition (proven through the real blocking driver
//! with a deterministic mock engine) plus the real [`PurecryptoEngine`]
//! adapter — proven with full in-memory handshakes against a purecrypto server
//! carrying an HTTP/1.1 exchange. `crate::tls::build_client_engine` builds a
//! configured engine without a socket.

use std::time::Instant;

use crate::error::Result;
use crate::io::Machine;

/// Negotiated TLS parameters a [`TlsEngine`] surfaces after the handshake, so a
/// frontend can populate its own TLS-info type ([`crate::http::TlsInfo`])
/// without depending on the backend. All fields hold their default
/// ("unknown"/empty) value until the handshake completes.
#[derive(Debug, Clone, Default)]
pub(crate) struct TlsParams {
    /// Negotiated protocol version (e.g. TLS 1.3).
    pub version: Option<crate::tls::ProtocolVersion>,
    /// Negotiated cipher suite (IANA id).
    pub cipher_suite: Option<u16>,
    /// Server-selected ALPN protocol (e.g. `b"h2"`), if any.
    pub alpn: Option<Vec<u8>>,
    /// Peer certificate chain, leaf first, each entry DER-encoded.
    pub peer_certificates: Vec<Vec<u8>>,
}

/// The sans-IO half of a TLS connection: a pure in-memory state machine that
/// converts between ciphertext (on the wire) and plaintext (the application).
///
/// purecrypto's `Connection` exposes exactly these operations. The outbound (encrypt) path is in-memory
/// buffering and therefore infallible, so it composes with the infallible
/// [`Machine::poll_transmit`]; only the inbound (decrypt) path, which can see a
/// malformed record, returns a `Result`.
pub(crate) trait TlsEngine {
    /// Whether the handshake is still in progress. While `true`, application
    /// data is neither sent nor expected.
    fn is_handshaking(&self) -> bool;

    /// Feed inbound ciphertext and advance the handshake/record state machine.
    /// All of `ciphertext` is taken, however much plaintext it decrypts to.
    /// Errors on a malformed or undecryptable record.
    fn feed_incoming(&mut self, ciphertext: &[u8]) -> Result<()>;

    /// Append any outbound ciphertext the engine wants to send — handshake
    /// flights, encrypted application data, alerts — to `out`. In-memory and
    /// infallible.
    fn drain_outgoing(&mut self, out: &mut Vec<u8>);

    /// Move up to `dst.len()` bytes of decrypted application plaintext into
    /// `dst`, returning the count (`0` when none is buffered).
    fn read_plaintext(&mut self, dst: &mut [u8]) -> Result<usize>;

    /// Queue application plaintext for encryption; the ciphertext is emitted by
    /// the next [`drain_outgoing`](TlsEngine::drain_outgoing). In-memory and
    /// infallible.
    fn write_plaintext(&mut self, plaintext: &[u8]);

    /// The negotiated TLS parameters once the handshake has completed (version,
    /// cipher suite, ALPN, peer certificate chain). Returns defaults while
    /// still handshaking.
    fn tls_params(&self) -> TlsParams;

    /// Whether the peer sent a `close_notify` alert. A transport EOF without
    /// one may be an attacker-injected FIN/RST (TLS-1), so a frontend must not
    /// trust EOF as the end of a connection-close-delimited body unless this
    /// is `true`.
    fn received_close_notify(&self) -> bool;
}

/// A TLS-wrapped application exchange: drives the handshake, then carries the
/// inner machine `M`'s bytes as encrypted records. Itself a [`Machine`], so a
/// driver pumps `TlsClient<E, M>` the same way it pumps a bare `M`.
pub(crate) struct TlsClient<E, M> {
    tls: E,
    inner: M,
    /// Scratch buffer for pulling plaintext out of the engine.
    scratch: Vec<u8>,
}

impl<E: TlsEngine, M: Machine> TlsClient<E, M> {
    pub(crate) fn new(tls: E, inner: M) -> TlsClient<E, M> {
        TlsClient {
            tls,
            inner,
            scratch: vec![0u8; 16 * 1024],
        }
    }

    /// The negotiated TLS parameters of the wrapped connection (valid after the
    /// driver has run the handshake to completion).
    pub(crate) fn tls_params(&self) -> TlsParams {
        self.tls.tls_params()
    }

    /// Whether the peer closed the TLS session with `close_notify` (see
    /// [`TlsEngine::received_close_notify`]).
    pub(crate) fn received_close_notify(&self) -> bool {
        self.tls.received_close_notify()
    }

    /// Consume the wrapper and return the underlying TLS engine, abandoning the
    /// (finished) inner exchange. Used to park a warm TLS session in the
    /// connection pool: a later request rebuilds a fresh [`TlsClient`] around the
    /// same engine, reusing the negotiated session instead of re-handshaking.
    pub(crate) fn into_engine(self) -> E {
        self.tls
    }

    /// Drain all currently-available decrypted plaintext into the inner machine.
    fn pump_inner_input(&mut self) -> Result<()> {
        loop {
            let n = self.tls.read_plaintext(&mut self.scratch)?;
            if n == 0 {
                return Ok(());
            }
            let chunk = self.scratch[..n].to_vec();
            self.inner.handle_input(&chunk)?;
        }
    }
}

impl<E: TlsEngine, M: Machine> Machine for TlsClient<E, M> {
    type Event = M::Event;

    fn handle_input(&mut self, wire: &[u8]) -> Result<usize> {
        self.tls.feed_incoming(wire)?;
        if !self.tls.is_handshaking() {
            self.pump_inner_input()?;
        }
        Ok(wire.len())
    }

    fn handle_eof(&mut self) -> Result<()> {
        // Surface any last decrypted bytes before telling the inner machine the
        // transport closed.
        if !self.tls.is_handshaking() {
            self.pump_inner_input()?;
        }
        self.inner.handle_eof()
    }

    fn poll_transmit(&mut self, out: &mut Vec<u8>) -> bool {
        // Once the handshake completes, hand the inner machine's outbound bytes
        // (e.g. the HTTP request) to TLS for encryption. During the handshake we
        // only forward the engine's own flights.
        if !self.tls.is_handshaking() {
            let mut plaintext = Vec::new();
            while self.inner.poll_transmit(&mut plaintext) {}
            if !plaintext.is_empty() {
                self.tls.write_plaintext(&plaintext);
            }
        }
        let before = out.len();
        self.tls.drain_outgoing(out);
        out.len() > before
    }

    fn poll_event(&mut self) -> Option<M::Event> {
        self.inner.poll_event()
    }

    fn handle_timeout(&mut self, now: Instant) {
        self.inner.handle_timeout(now);
    }

    fn next_timeout(&self) -> Option<Instant> {
        self.inner.next_timeout()
    }

    fn is_finished(&self) -> bool {
        // The exchange is done when the inner application machine is done; a TLS
        // close_notify is best-effort and not required for completeness.
        self.inner.is_finished()
    }
}

/// The real [`TlsEngine`] over purecrypto's sans-IO `Connection`. purecrypto's
/// handshake is *advanced* by `feed` (which processes the records and queues
/// the next flight) and *reported* by `handshake()` — so we feed, then refresh
/// a cached completion flag, and never loop on `handshake()` (which would spin
/// on `WantWrite` since it only reports queued output).
#[cfg(feature = "purecrypto-tls")]
pub(crate) struct PurecryptoEngine {
    conn: purecrypto::tls::Connection,
    /// Inbound wire that `feed` did not consume yet (it takes only a prefix).
    pending_wire: Vec<u8>,
    /// Decrypted plaintext pulled from `recv` but not yet handed out.
    plaintext: Vec<u8>,
    done: bool,
}

#[cfg(feature = "purecrypto-tls")]
fn pc_err(e: impl std::fmt::Debug) -> crate::error::Error {
    crate::error::Error::Io(std::io::Error::other(format!("tls: {e:?}")))
}

#[cfg(feature = "purecrypto-tls")]
impl PurecryptoEngine {
    pub(crate) fn new(conn: purecrypto::tls::Connection) -> Result<PurecryptoEngine> {
        // `Connection::client` already queues the ClientHello, popped by the
        // first `drain_outgoing`; nothing to pump here.
        let mut e = PurecryptoEngine {
            conn,
            pending_wire: Vec::new(),
            plaintext: Vec::new(),
            done: false,
        };
        e.refresh_done()?;
        Ok(e)
    }

    /// Write one bounded HTTP upload chunk on an already verified session.
    /// Propagate encryption and transport errors before accepting more input.
    pub(crate) fn write_chunk(&mut self, bytes: &[u8], out: &mut dyn std::io::Write) -> Result<()> {
        self.conn.send(bytes).map_err(pc_err)?;
        loop {
            let record = self.conn.pop().map_err(pc_err)?;
            if record.is_empty() {
                return Ok(());
            }
            out.write_all(&record)?;
        }
    }

    /// Update the cached handshake-completion flag from the engine's status.
    fn refresh_done(&mut self) -> Result<()> {
        if matches!(
            self.conn.handshake().map_err(pc_err)?,
            purecrypto::tls::HandshakeStatus::Complete
        ) {
            self.done = true;
        }
        Ok(())
    }
}

#[cfg(feature = "purecrypto-tls")]
impl TlsEngine for PurecryptoEngine {
    fn is_handshaking(&self) -> bool {
        !self.done
    }

    fn feed_incoming(&mut self, ciphertext: &[u8]) -> Result<()> {
        // `feed` consumes only a prefix per call; buffer any unconsumed tail and
        // retry it (prepended) on the next inbound bytes.
        self.pending_wire.extend_from_slice(ciphertext);
        let mut taken = 0;
        while taken < self.pending_wire.len() {
            let n = self
                .conn
                .feed(&self.pending_wire[taken..])
                .map_err(pc_err)?;
            if n == 0 {
                break;
            }
            taken += n;
        }
        self.pending_wire.drain(..taken);
        // `feed` advanced the handshake and may have queued our next flight.
        self.refresh_done()?;
        Ok(())
    }

    fn drain_outgoing(&mut self, out: &mut Vec<u8>) {
        loop {
            match self.conn.pop() {
                Ok(rec) if rec.is_empty() => break,
                Ok(rec) => out.extend_from_slice(&rec),
                // A pop error means the engine is broken; the next fallible call
                // (feed/recv) surfaces the real error.
                Err(_) => break,
            }
        }
    }

    fn read_plaintext(&mut self, dst: &mut [u8]) -> Result<usize> {
        if self.plaintext.is_empty() {
            let app = self.conn.recv().map_err(pc_err)?;
            self.plaintext.extend_from_slice(&app);
        }
        let n = dst.len().min(self.plaintext.len());
        dst[..n].copy_from_slice(&self.plaintext[..n]);
        self.plaintext.drain(..n);
        Ok(n)
    }

    fn write_plaintext(&mut self, plaintext: &[u8]) {
        let _ = self.conn.send(plaintext);
    }

    fn tls_params(&self) -> TlsParams {
        use crate::tls::ProtocolVersion;
        TlsParams {
            version: self.conn.negotiated_version().map(|v| match v {
                purecrypto::tls::ProtocolVersion::TLSv1_2 => ProtocolVersion::TLSv1_2,
                purecrypto::tls::ProtocolVersion::TLSv1_3 => ProtocolVersion::TLSv1_3,
                other => ProtocolVersion::Other(other.as_u16()),
            }),
            cipher_suite: self.conn.negotiated_cipher_suite(),
            alpn: self.conn.alpn_selected().map(|p| p.to_vec()),
            peer_certificates: self.conn.peer_certificates().to_vec(),
        }
    }

    fn received_close_notify(&self) -> bool {
        self.conn.received_close_notify()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::http1::{ClientExchange, Event};

    /// A deterministic stand-in for a real TLS engine used to prove the
    /// *layering* logic without a crypto handshake. "Encryption" is identity:
    /// ciphertext == plaintext. The handshake is a single round trip: the client
    /// emits `CHLO`, and becomes established once it has seen `SHLO`.
    #[derive(Default)]
    struct MockTls {
        sent_hello: bool,
        established: bool,
        outbox: Vec<u8>,
        plaintext_in: Vec<u8>,
    }

    impl TlsEngine for MockTls {
        fn is_handshaking(&self) -> bool {
            !self.established
        }

        fn feed_incoming(&mut self, ciphertext: &[u8]) -> Result<()> {
            if !self.established {
                // The handshake reply (possibly with trailing app data).
                if let Some(rest) = strip_prefix(ciphertext, b"SHLO") {
                    self.established = true;
                    self.plaintext_in.extend_from_slice(rest);
                }
            } else {
                self.plaintext_in.extend_from_slice(ciphertext);
            }
            Ok(())
        }

        fn drain_outgoing(&mut self, out: &mut Vec<u8>) {
            if !self.sent_hello {
                out.extend_from_slice(b"CHLO");
                self.sent_hello = true;
            }
            out.append(&mut self.outbox);
        }

        fn read_plaintext(&mut self, dst: &mut [u8]) -> Result<usize> {
            let n = dst.len().min(self.plaintext_in.len());
            dst[..n].copy_from_slice(&self.plaintext_in[..n]);
            self.plaintext_in.drain(..n);
            Ok(n)
        }

        fn write_plaintext(&mut self, plaintext: &[u8]) {
            self.outbox.extend_from_slice(plaintext); // identity "encryption"
        }

        fn tls_params(&self) -> TlsParams {
            TlsParams::default() // the mock negotiates nothing
        }

        fn received_close_notify(&self) -> bool {
            true
        }
    }

    fn strip_prefix<'a>(buf: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
        buf.starts_with(prefix).then(|| &buf[prefix.len()..])
    }

    fn request() -> Vec<u8> {
        ClientExchange::encode_request("GET", "/", &[("Host".into(), "x".into())], b"")
    }

    #[test]
    fn layered_handshake_then_request_then_response() {
        let mut tls = TlsClient::new(MockTls::default(), ClientExchange::new("GET", request()));

        // 1. First transmit: the handshake ClientHello, no request yet.
        let mut out = Vec::new();
        assert!(tls.poll_transmit(&mut out));
        assert_eq!(out, b"CHLO");

        // 2. Server responds to the handshake; now established.
        tls.handle_input(b"SHLO").unwrap();

        // 3. Next transmit carries the (identity-"encrypted") HTTP request.
        out.clear();
        assert!(tls.poll_transmit(&mut out));
        assert_eq!(out, request());

        // 4. Feed the encrypted HTTP response; the inner machine decodes it.
        tls.handle_input(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
            .unwrap();
        let Event::Response { head, body } = tls.poll_event().expect("response") else {
            panic!("expected Response event");
        };
        assert_eq!(head.status, 200);
        assert_eq!(body, b"hi");
        assert!(tls.is_finished());
    }

    #[test]
    fn handshake_reply_may_carry_app_data() {
        // A server that flights its response together with the handshake reply.
        let mut tls = TlsClient::new(MockTls::default(), ClientExchange::new("GET", request()));
        let mut out = Vec::new();
        tls.poll_transmit(&mut out); // CHLO
        tls.handle_input(b"SHLOHTTP/1.1 204 No Content\r\n\r\n")
            .unwrap();
        let Event::Response { head, .. } = tls.poll_event().expect("response") else {
            panic!("expected Response event");
        };
        assert_eq!(head.status, 204);
    }

    #[test]
    fn drives_through_the_real_blocking_driver() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::thread;

        // A server speaking the mock "TLS" handshake then a plain HTTP reply.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            // Expect CHLO, answer SHLO.
            let mut hello = [0u8; 4];
            if sock.read_exact(&mut hello).is_err() || &hello != b"CHLO" {
                return;
            }
            let _ = sock.write_all(b"SHLO");
            // Read the (identity-encrypted) request head, then reply.
            let mut buf = Vec::new();
            let mut byte = [0u8; 1];
            while sock.read(&mut byte).map(|n| n == 1).unwrap_or(false) {
                buf.push(byte[0]);
                if buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        });

        let mut sock = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let mut tls = TlsClient::new(MockTls::default(), ClientExchange::new("GET", request()));
        let events = crate::io::blocking::drive(&mut tls, &mut sock).unwrap();

        assert_eq!(events.len(), 1);
        let Event::Response { head, body } = &events[0] else {
            panic!("expected Response event");
        };
        assert_eq!(head.status, 200);
        assert_eq!(body, b"hello");
    }
}

/// Real-engine proofs for [`PurecryptoEngine`]: a genuine purecrypto client
/// driven through the adapter and the layered [`TlsClient`], entirely in memory
/// (no socket), against the purecrypto server of
/// [`crate::tls::test_server`].
#[cfg(all(test, feature = "purecrypto-tls"))]
mod purecrypto_tests {
    use super::*;
    use crate::proto::http1::{ClientExchange, Event};
    use crate::tls::test_server::{TestServer, CA_CERT_PEM};
    use crate::tls::ProtocolVersion::{TLSv1_2, TLSv1_3};

    #[test]
    fn purecrypto_adapter_emits_client_hello() {
        let cfg = purecrypto::tls::Config::builder()
            .roots(purecrypto::tls::RootCertStore::new())
            .server_name("localhost")
            .rng(std::sync::Arc::new(purecrypto::rng::OsRng))
            .build();
        let conn = purecrypto::tls::Connection::client(&cfg).unwrap();
        let mut eng = PurecryptoEngine::new(conn).unwrap();

        assert!(eng.is_handshaking());
        let mut out = Vec::new();
        eng.drain_outgoing(&mut out);
        // TLS record: content type 0x16 (handshake); first handshake message
        // (byte 5, after the 5-byte record header) is 0x01 (ClientHello).
        assert!(out.len() > 5, "expected a ClientHello record");
        assert_eq!(out[0], 0x16, "record content type should be handshake");
        assert_eq!(out[5], 0x01, "handshake message type should be ClientHello");
    }

    /// A client engine that verifies the server against the test CA.
    fn verifying_engine() -> PurecryptoEngine {
        let mut roots = purecrypto::tls::RootCertStore::new();
        roots.add_pem(CA_CERT_PEM).unwrap();
        let cfg = purecrypto::tls::Config::builder()
            .roots(roots)
            .server_name("localhost")
            .rng(std::sync::Arc::new(purecrypto::rng::OsRng))
            .build();
        PurecryptoEngine::new(purecrypto::tls::Connection::client(&cfg).unwrap()).unwrap()
    }

    /// Shuttle ciphertext between `engine` (carrying one HTTP/1.1 GET through
    /// [`TlsClient`]) and an in-memory server accepting `min..=max`, which
    /// answers the request with `response`. Everything the server has queued
    /// reaches the client as ONE `handle_input` batch. Returns the decoded
    /// status and body.
    fn exchange(
        engine: PurecryptoEngine,
        (min, max): (crate::tls::ProtocolVersion, crate::tls::ProtocolVersion),
        response: &[u8],
    ) -> (u16, Vec<u8>) {
        let req =
            ClientExchange::encode_request("GET", "/", &[("Host".into(), "localhost".into())], b"");
        let mut client = TlsClient::new(engine, ClientExchange::new("GET", req));
        let mut server = TestServer::new(min, max, false).connection();

        let mut server_req = Vec::new();
        let mut replied = false;
        for _ in 0..64 {
            // client -> server
            let mut c2s = Vec::new();
            while client.poll_transmit(&mut c2s) {}
            let mut cur = &c2s[..];
            while !cur.is_empty() {
                let used = server.feed(cur).unwrap();
                assert_ne!(used, 0, "server engine refused input");
                cur = &cur[used..];
            }

            // Server app logic: collect the request, reply once it's complete.
            if matches!(
                server.handshake().unwrap(),
                purecrypto::tls::HandshakeStatus::Complete
            ) {
                server_req.extend_from_slice(&server.recv().unwrap());
                if !replied && server_req.windows(4).any(|w| w == b"\r\n\r\n") {
                    server.send(response).unwrap();
                    replied = true;
                }
            }

            // server -> client
            let mut s2c = Vec::new();
            loop {
                let rec = server.pop().unwrap();
                if rec.is_empty() {
                    break;
                }
                s2c.extend_from_slice(&rec);
            }
            if !s2c.is_empty() {
                client.handle_input(&s2c).unwrap();
            }

            if let Some(Event::Response { head, body }) = client.poll_event() {
                return (head.status, body);
            }
        }
        panic!("TLS exchange did not complete within the iteration budget");
    }

    /// A full handshake — certificate chain verified against the test CA — on
    /// each protocol version, carrying an HTTP/1.1 exchange.
    #[test]
    fn real_handshake_carries_http_exchange() {
        for v in [TLSv1_2, TLSv1_3] {
            let (status, body) = exchange(
                verifying_engine(),
                (v, v),
                b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello pctls",
            );
            assert_eq!(
                (status, body.as_slice()),
                (200, &b"hello pctls"[..]),
                "{v:?}"
            );
        }
    }

    /// A single inbound batch holding several full records (64 KiB of
    /// plaintext, well past one 16 KiB record) must be taken whole: the
    /// engine's `feed` consumes a prefix per call, and `feed_incoming` has to
    /// honour its consume-all contract.
    #[test]
    fn large_inbound_batch_is_consumed_whole() {
        let payload: Vec<u8> = (0..64 * 1024u32).map(|i| (i % 251) as u8).collect();
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            payload.len()
        )
        .into_bytes();
        response.extend_from_slice(&payload);
        for v in [TLSv1_2, TLSv1_3] {
            let (status, body) = exchange(verifying_engine(), (v, v), &response);
            assert_eq!(status, 200, "{v:?}");
            assert_eq!(body, payload, "{v:?}");
        }
    }

    /// Connect-wiring proof: the crate's own configuration path
    /// (`crate::tls::build_client_engine`) yields a working sans-IO engine that
    /// completes a handshake and carries an HTTP/1.1 exchange.
    #[test]
    fn engine_from_build_client_engine_completes_handshake() {
        // `-k`-style: skip chain validation so the test need not thread the test
        // CA into TlsOpts roots; we are proving construction + drive, not the
        // (separately tested) verifier. With `verify = false` no trust store is
        // built at all, so this is independent of the default (embedded) roots.
        let mut opts = crate::tls::TlsOpts::verifying();
        opts.verify = false;
        let engine = crate::tls::build_client_engine("localhost", &mut opts).unwrap();
        let (status, body) = exchange(
            engine,
            (TLSv1_2, TLSv1_3),
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nwired",
        );
        assert_eq!((status, body.as_slice()), (200, &b"wired"[..]));
    }
}
