//! The blocking driver: pump a [`Machine`] to completion over a synchronous
//! byte stream. This is what the synchronous API, the C ABI, and the CLI use.
//!
//! The loop mirrors the abstract sans-IO cycle (flush transmits → drain events →
//! read input), and bounds each blocking read by the machine's next timer so a
//! protocol with deadlines (HTTP/2 keepalive, HTTP/3) gets `handle_timeout`
//! called on time. The stream is a [`NetStream`], which gives a real
//! `set_read_timeout` for that bound.

use std::io::ErrorKind;
use std::time::Instant;

use crate::error::{Error, Result};
use crate::io::Machine;
use crate::net::NetStream;

/// Drive `machine` to completion over the blocking stream `io`, returning the
/// application events it produced, in order.
///
/// A convenience wrapper over [`drive_streaming`] that collects events into a
/// `Vec`. The production HTTP path streams events instead (see
/// [`drive_streaming_observed`], used by `http::drive_collect`), so this is only
/// used by the driver's own tests.
///
/// Returns [`Error::UnexpectedEof`] if the transport closes while the machine
/// still expects bytes (its [`handle_eof`](Machine::handle_eof) rejects), and
/// propagates any transport or protocol error.
#[cfg(test)]
pub(crate) fn drive<M, S>(machine: &mut M, io: &mut S) -> Result<Vec<M::Event>>
where
    M: Machine,
    S: NetStream + ?Sized,
{
    let mut events = Vec::new();
    drive_streaming(machine, io, |ev| {
        events.push(ev);
        Ok(())
    })?;
    Ok(events)
}

/// Like [`drive_streaming_observed`] without the per-tick observer: relay each
/// event to `on_event` as it is produced. A machine in streaming mode emits its
/// head and body chunks incrementally, and `on_event` (e.g. writing a body chunk
/// to a sink) runs during the transfer rather than after it. An `on_event` error
/// aborts the drive and propagates. The HTTP path needs the observer variant (to
/// time `appconnect`), so this thinner wrapper is exercised by tests.
#[cfg(test)]
pub(crate) fn drive_streaming<M, S, F>(machine: &mut M, io: &mut S, on_event: F) -> Result<()>
where
    M: Machine,
    S: NetStream + ?Sized,
    F: FnMut(M::Event) -> Result<()>,
{
    drive_streaming_observed(machine, io, on_event, |_| {})
}

/// Drive `machine` to completion over the blocking stream `io`, relaying each
/// event to `on_event` and calling `on_tick(machine)` once per driver iteration
/// (after wire bytes are processed). The tick lets a frontend observe machine
/// state transitions that aren't surfaced as events — notably the TLS handshake
/// completing ([`Machine::handshake_done`]) so it can time `appconnect`.
/// `on_tick` must not perform I/O; it only reads machine state. This is the
/// entry the synchronous HTTP path uses.
pub(crate) fn drive_streaming_observed<M, S, F, O>(
    machine: &mut M,
    io: &mut S,
    mut on_event: F,
    mut on_tick: O,
) -> Result<()>
where
    M: Machine,
    S: NetStream + ?Sized,
    F: FnMut(M::Event) -> Result<()>,
    O: FnMut(&M),
{
    let mut pump = Pump::new();
    while let Some(ev) = pump.next_event(machine, io, &mut on_tick)? {
        on_event(ev)?;
    }
    Ok(())
}

/// The blocking driver loop in *pull* form: each [`next_event`](Pump::next_event)
/// call pumps the machine over the stream only until it has one more event to
/// hand back. [`drive_streaming_observed`] is this loop run to completion; a
/// caller that must return to its own caller between events (a `Read` over a
/// streamed response body) holds a `Pump` next to its machine and socket and
/// steps it on demand. The pump owns the driver state that has to survive
/// between steps: wire bytes read but not yet accepted by the machine, and
/// whether the transport has reported EOF.
pub(crate) struct Pump {
    scratch: Box<[u8]>,
    out: Vec<u8>,
    pending: Vec<u8>,
    eof_seen: bool,
}

impl Pump {
    pub(crate) fn new() -> Pump {
        Pump {
            scratch: vec![0u8; 16 * 1024].into_boxed_slice(),
            out: Vec::new(),
            pending: Vec::new(),
            eof_seen: false,
        }
    }

    /// Pump `machine` over `io` until it yields its next event, returning
    /// `Ok(None)` once the machine is finished. `on_tick(machine)` runs after
    /// each batch of wire bytes is processed (see [`drive_streaming_observed`]).
    ///
    /// Returns [`Error::UnexpectedEof`] if the transport closed while the
    /// machine still expects bytes. A read timeout (with no machine timer
    /// armed) surfaces as an [`ErrorKind::TimedOut`] I/O error and leaves the
    /// pump consistent: the call may be repeated to keep waiting.
    pub(crate) fn next_event<M, S, O>(
        &mut self,
        machine: &mut M,
        io: &mut S,
        mut on_tick: O,
    ) -> Result<Option<M::Event>>
    where
        M: Machine,
        S: NetStream + ?Sized,
        O: FnMut(&M),
    {
        loop {
            // 1. Flush everything the machine wants to send.
            self.out.clear();
            while machine.poll_transmit(&mut self.out) {}
            if !self.out.is_empty() {
                io.write_all(&self.out).map_err(Error::Io)?;
                io.flush().map_err(Error::Io)?;
            }

            // 2. Hand back the next event the machine has ready.
            if let Some(ev) = machine.poll_event() {
                return Ok(Some(ev));
            }

            if machine.is_finished() {
                return Ok(None);
            }

            if self.eof_seen {
                // The transport already closed and the machine still isn't done.
                return Err(Error::UnexpectedEof);
            }

            // 3. Bound the next read by the machine's timer, if any.
            let timer_armed = if let Some(deadline) = machine.next_timeout() {
                let now = Instant::now();
                if now >= deadline {
                    machine.handle_timeout(now);
                    continue;
                }
                io.set_read_timeout(Some(deadline - now))
                    .map_err(Error::Io)?;
                true
            } else {
                false
            };

            // 4. Read more wire bytes and feed them in.
            match io.read(&mut self.scratch) {
                Ok(0) => {
                    self.eof_seen = true;
                    machine.handle_eof()?;
                }
                Ok(n) => {
                    self.pending.extend_from_slice(&self.scratch[..n]);
                    crate::io::asyncio::feed(machine, &mut self.pending)?;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                    if !timer_armed {
                        // No machine timer was armed, so this is the caller's own
                        // socket read timeout — a genuine I/O timeout, not ours.
                        return Err(Error::Io(std::io::Error::new(
                            ErrorKind::TimedOut,
                            "read timed out",
                        )));
                    }
                    machine.handle_timeout(Instant::now());
                }
                Err(e) => return Err(Error::Io(e)),
            }

            on_tick(machine);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    use crate::proto::http1::{ClientExchange, Event};

    /// A tiny in-process HTTP/1.1 server that returns `response` verbatim after
    /// reading the request head. Returns the bound port.
    fn serve_once(response: &'static [u8]) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            // Drain the request head (until CRLF CRLF) so the client's write
            // completes, then reply.
            let mut buf = Vec::new();
            let mut byte = [0u8; 1];
            while sock.read(&mut byte).map(|n| n == 1).unwrap_or(false) {
                buf.push(byte[0]);
                if buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let _ = sock.write_all(response);
            // Drop closes the socket → EOF, which frames a Connection: close body.
        });
        port
    }

    #[test]
    fn blocking_get_content_length_over_real_socket() {
        let port = serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        let mut sock = TcpStream::connect(("127.0.0.1", port)).unwrap();

        let req =
            ClientExchange::encode_request("GET", "/", &[("Host".into(), "127.0.0.1".into())], b"");
        let mut x = ClientExchange::new("GET", req);
        let events = super::drive(&mut x, &mut sock).unwrap();

        assert_eq!(events.len(), 1);
        let Event::Response { head, body } = &events[0] else {
            panic!("expected Response event");
        };
        assert_eq!(head.status, 200);
        assert_eq!(body, b"hello");
    }

    #[test]
    fn blocking_get_eof_framed_body_over_real_socket() {
        // No Content-Length, no chunked → body framed by the server's close.
        let port = serve_once(b"HTTP/1.1 200 OK\r\nServer: t\r\n\r\nstreamed payload");
        let mut sock = TcpStream::connect(("127.0.0.1", port)).unwrap();

        let req = ClientExchange::encode_request("GET", "/", &[("Host".into(), "x".into())], b"");
        let mut x = ClientExchange::new("GET", req);
        let events = super::drive(&mut x, &mut sock).unwrap();

        let Event::Response { head, body } = &events[0] else {
            panic!("expected Response event");
        };
        assert_eq!(head.status, 200);
        assert_eq!(body, b"streamed payload");
    }

    #[test]
    fn drive_streaming_relays_head_body_end_in_order() {
        let port = serve_once(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
              5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
        );
        let mut sock = TcpStream::connect(("127.0.0.1", port)).unwrap();

        let req = ClientExchange::encode_request("GET", "/", &[("Host".into(), "x".into())], b"");
        let mut x = ClientExchange::new_streaming("GET", req);

        let mut kinds = Vec::new();
        let mut body = Vec::new();
        super::drive_streaming(&mut x, &mut sock, |ev| {
            match ev {
                Event::Head(h) => {
                    assert_eq!(h.status, 200);
                    kinds.push("head");
                }
                Event::Body(b) => {
                    body.extend_from_slice(&b);
                    kinds.push("body");
                }
                Event::End => kinds.push("end"),
                Event::Response { .. } => panic!("streaming mode should not emit Response"),
            }
            Ok(())
        })
        .unwrap();

        assert_eq!(kinds.first().copied(), Some("head"));
        assert_eq!(kinds.last().copied(), Some("end"));
        assert!(kinds.contains(&"body"));
        assert_eq!(body, b"hello world");
    }

    /// A caller-set read timeout must abort a stalled exchange rather than be
    /// swallowed as a (non-existent) machine timer and retried forever.
    #[test]
    fn read_timeout_without_machine_timer_surfaces() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf);
            // Head plus a partial body, then stall well past the read timeout.
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc");
            thread::sleep(std::time::Duration::from_secs(3));
        });
        let mut sock = TcpStream::connect(("127.0.0.1", port)).unwrap();
        sock.set_read_timeout(Some(std::time::Duration::from_millis(200)))
            .unwrap();

        let req = ClientExchange::encode_request("GET", "/", &[("Host".into(), "x".into())], b"");
        let mut x = ClientExchange::new("GET", req);
        let started = std::time::Instant::now();
        let err = super::drive(&mut x, &mut sock).unwrap_err();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "timeout was not honoured"
        );
        match err {
            crate::error::Error::Io(e) => assert_eq!(e.kind(), std::io::ErrorKind::TimedOut),
            other => panic!("expected a timeout, got {other:?}"),
        }
        drop(sock);
        server.join().unwrap();
    }
}
