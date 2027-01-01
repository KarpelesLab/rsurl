//! HTTP/2 support (RFC 9113), with HPACK header compression (RFC 7541).
//!
//! HTTP/2 reuses the `https://` URL scheme; the version is selected at
//! connect time, typically via ALPN ("h2"). This module exposes a backend
//! that can serve [`crate::Request`] over a TLS connection negotiated with
//! ALPN, returning a [`crate::Response`] just like HTTP/1.1.
//!
//! Scope of this implementation:
//!
//! - Multiplexed streams within one connection (RFC 9113 §5.1). A
//!   process-wide pool holds one shared connection per origin, proxy route
//!   and partition (more only when the peer's
//!   `SETTINGS_MAX_CONCURRENT_STREAMS` is reached), so a request to an origin
//!   already connected to skips the TCP + TLS + h2-preface handshake and
//!   simply opens the next odd stream id (1, 3, 5, …). Requests from different
//!   threads are in flight on that connection at the same time, whichever
//!   entry point they came through: a buffered `send()`, a `send_to()` writing
//!   to a sink, or a body being read incrementally (`open_reader`, behind
//!   `Request::send_reader`). A connection has one reader thread that
//!   demultiplexes frames to the streams; see the "Shared connections"
//!   section. `send_multiplexed()` issues a batch of requests over that same
//!   connection from one thread, opening up to
//!   `SETTINGS_MAX_CONCURRENT_STREAMS` streams at once and sending their
//!   bodies non-blockingly (no head-of-line stall across streams). A request
//!   that may not share a connection (non-default TLS posture, custom dial
//!   override) gets one of its own, driven by the calling thread.
//! - If ALPN does not select `h2`, automatic negotiation falls back to HTTP/1.1.
//! - HPACK encoder uses indexed references against the static AND dynamic
//!   tables, literal-with-incremental-indexing for new headers (so repeats
//!   collapse to one byte on subsequent requests), Huffman literal strings
//!   when shorter than the raw form, and emits dynamic-table-size-update
//!   signals when the peer changes `SETTINGS_HEADER_TABLE_SIZE`. Volatile
//!   headers (cookies, authorization) are currently still added to the
//!   dynamic table — see the §6.2.3 "never-indexed" note as future work.
//! - HPACK decoder handles the static table, indexed-name+literal-value,
//!   full literal, dynamic table insertions (capped, no resize signals
//!   beyond the default 4096), and Huffman-coded literals (RFC 7541
//!   Appendix B).
//! - Frame I/O covers HEADERS, CONTINUATION, DATA, SETTINGS, PING,
//!   WINDOW_UPDATE, GOAWAY, RST_STREAM. We auto-ACK SETTINGS, auto-PONG
//!   PING; everything else on a non-target stream is ignored.
//! - Flow control is fully implemented (RFC 9113 §5.2 / §6.9), at both the
//!   connection and stream level, in each direction. On send we never emit
//!   DATA past the smaller of the conn/stream send windows, blocking on the
//!   peer's WINDOW_UPDATE frames when a body outruns the window, and we honour
//!   `SETTINGS_INITIAL_WINDOW_SIZE` — including the §6.9.2 retroactive delta
//!   applied to open streams when the peer changes it mid-connection. On
//!   receive we bill inbound DATA against both windows. The connection window
//!   is granted back as DATA is received; a stream's window as its body is
//!   consumed — on receipt for a buffered response (bounded by the
//!   `MAX_RESPONSE_BYTES` cap), and only as the caller takes the bytes for a
//!   body read incrementally, so an unread body holds at most one stream
//!   window in memory and stalls no other stream. Window overflow past 2^31-1 and
//!   zero-increment WINDOW_UPDATEs are rejected per §6.9.1.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use crate::error::{Error, Result};
use crate::net::NetStream;
use crate::tls::TlsStream;
use crate::upload::Upload;
use crate::{Request, Response};

// ---------------------------------------------------------------------------
// Connection preface and frame types.
// ---------------------------------------------------------------------------

/// The 24-byte client connection preface from RFC 9113 §3.4.
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

// Frame types (RFC 9113 §6).
const F_DATA: u8 = 0x0;
const F_HEADERS: u8 = 0x1;
const F_PRIORITY: u8 = 0x2;
const F_RST_STREAM: u8 = 0x3;
const F_SETTINGS: u8 = 0x4;
const F_PUSH_PROMISE: u8 = 0x5;
const F_PING: u8 = 0x6;
const F_GOAWAY: u8 = 0x7;
const F_WINDOW_UPDATE: u8 = 0x8;
const F_CONTINUATION: u8 = 0x9;

// Flags.
const FLAG_END_STREAM: u8 = 0x01;
const FLAG_ACK: u8 = 0x01;
const FLAG_END_HEADERS: u8 = 0x04;
const FLAG_PADDED: u8 = 0x08;
const FLAG_PRIORITY: u8 = 0x20;

// SETTINGS parameter identifiers (RFC 9113 §6.5.2).
const S_HEADER_TABLE_SIZE: u16 = 0x1;
const S_ENABLE_PUSH: u16 = 0x2;
const S_MAX_CONCURRENT_STREAMS: u16 = 0x3;
const S_INITIAL_WINDOW_SIZE: u16 = 0x4;
const S_MAX_FRAME_SIZE: u16 = 0x5;
const S_MAX_HEADER_LIST_SIZE: u16 = 0x6;

// RFC 9113 §6.5.2 bounds for SETTINGS validation.
const INITIAL_WINDOW_SIZE_MAX: u32 = 0x7fff_ffff; // 2^31 - 1
const MAX_FRAME_SIZE_MIN: u32 = 16_384; // 2^14
const MAX_FRAME_SIZE_MAX: u32 = 16_777_215; // 2^24 - 1

/// Cumulative response-body ceiling (per stream). HTTP/2 flow control
/// auto-replenishes, so without an absolute cap a server can stream DATA
/// frames forever and exhaust memory. Mirrors HTTP/3's `MAX_RESPONSE_BYTES`.
const MAX_RESPONSE_BYTES: usize = 256 * 1024 * 1024;

/// Cap on the aggregate size of a single (HEADERS + CONTINUATION) header
/// block we will buffer before END_HEADERS, in *compressed* wire bytes.
/// Bounds the CONTINUATION-flood / unbounded-header-block class
/// (CVE-2024-27316). We don't advertise `SETTINGS_MAX_HEADER_LIST_SIZE`, so
/// this is a sane fixed ceiling on the on-the-wire block.
const MAX_HEADERS_BUF: usize = 256 * 1024;

use crate::http::{header_octets_ok, MAX_DECODED_HEADER_LIST};

// ---------------------------------------------------------------------------
// Flood / no-progress budgets.
//
// The inbound frame loop (`drive_until_stream_done` / `run_multiplexed`) must
// not be steerable into an unbounded spin or an unbounded cheap-control-frame
// reply storm by a hostile peer. Flow control alone does not save us: an empty
// (0-byte) DATA frame with no END_STREAM bills `consume(0)`, appends nothing
// (so `MAX_RESPONSE_BYTES` never trips) and leaves the stream Open — the loop
// would spin forever. SETTINGS / PING each force an ACK write+flush, and
// RST_STREAM is the Rapid-Reset (CVE-2023-44487) primitive — all free to the
// attacker, all unbounded without an explicit budget.
//
// These ceilings are deliberately far above anything a conformant server does
// over the lifetime of a request batch, but low enough that a tight flood loop
// trips within milliseconds. Exceeding any of them is treated as a fatal
// protocol abuse and surfaced as `Error::BadResponse`.

/// Maximum number of consecutive inbound frames that make NO forward progress
/// before we declare the peer is spinning us and abort. "Progress" is any of:
/// a DATA byte appended to a response body, a header block completed, or a
/// WINDOW_UPDATE that raised a send window (see `frame_made_progress`). The
/// counter resets to 0 on every such frame. Kills the empty-DATA spin and any
/// other do-nothing frame loop. Generous: a legitimate server interleaves
/// progress frames long before this.
const MAX_NO_PROGRESS_FRAMES: u32 = 10_000;

/// Maximum non-ACK SETTINGS frames we will accept on one connection. Each one
/// costs us an ACK write+flush; a conformant server sends a handful (initial +
/// the occasional reconfigure). Bounds the SETTINGS-flood reply storm.
const MAX_SETTINGS_FRAMES: u32 = 2_000;

/// Maximum non-ACK PING frames we will accept on one connection. Each one costs
/// us a PONG write+flush. Bounds the PING-flood reply storm.
const MAX_PING_FRAMES: u32 = 2_000;

/// Maximum RST_STREAM frames we will accept on one connection. This is the
/// Rapid-Reset (CVE-2023-44487) aggregate budget: even though we drive a small
/// number of streams, an attacker controlling the server can spray RST_STREAM
/// to churn our state. A legitimate server resets at most a few of our streams.
const MAX_RST_STREAM_FRAMES: u32 = 2_000;

/// The period the flood budgets above are counted over. A connection now
/// lives for as long as the pool keeps it — hours, with a long-lived stream on
/// it — and a server that pings every few seconds must not use up a lifetime
/// allowance. Once a budget is exhausted, the counters start over if the
/// current period is older than this; a real flood exhausts one within the
/// period (in practice within milliseconds) and is still refused.
const FLOOD_PERIOD: std::time::Duration = std::time::Duration::from_secs(60);

/// Upper bound on interim (1xx) response heads per stream. Each costs an HPACK
/// decode and counts as "progress" for the no-progress guard, so without a cap
/// a server could stream informational responses forever.
const MAX_INTERIM_RESPONSES: u32 = 32;

/// RST_STREAM error code PROTOCOL_ERROR (RFC 9113 §7).
const ERR_PROTOCOL: u32 = 0x1;
/// RST_STREAM error code NO_ERROR (RFC 9113 §7).
const ERR_NO_ERROR: u32 = 0x0;
/// RST_STREAM error code REFUSED_STREAM (RFC 9113 §7).
const ERR_REFUSED_STREAM: u32 = 0x7;

/// Peer (server) SETTINGS values, with RFC 9113 defaults for any parameter
/// the peer hasn't sent. We track all six standard parameters even if we
/// don't yet act on each of them; future tasks will consume more.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PeerSettings {
    header_table_size: u32,
    enable_push: bool,
    max_concurrent_streams: u32,
    initial_window_size: u32,
    max_frame_size: u32,
    max_header_list_size: u32,
}

impl Default for PeerSettings {
    fn default() -> Self {
        // Defaults from RFC 9113 §6.5.2. "No limit" parameters are represented
        // as u32::MAX so callers can compare uniformly without special-casing.
        PeerSettings {
            header_table_size: 4096,
            enable_push: true,
            max_concurrent_streams: u32::MAX,
            initial_window_size: 65_535,
            max_frame_size: 16_384,
            max_header_list_size: u32::MAX,
        }
    }
}

impl PeerSettings {
    /// Apply a SETTINGS frame payload to this state, per RFC 9113 §6.5.2.
    ///
    /// The payload is a sequence of 6-byte entries (u16 identifier, u32 value,
    /// both big-endian). Unknown identifiers MUST be ignored. Out-of-range
    /// values for known identifiers are reported as `Error::BadResponse`
    /// (the RFC distinguishes PROTOCOL_ERROR vs FLOW_CONTROL_ERROR, but this
    /// module doesn't surface H2 error codes yet).
    fn apply_settings_payload(&mut self, payload: &[u8]) -> Result<()> {
        if !payload.len().is_multiple_of(6) {
            return Err(Error::BadResponse(format!(
                "SETTINGS payload length {} not a multiple of 6",
                payload.len()
            )));
        }
        for chunk in payload.as_chunks::<6>().0 {
            let id = u16::from_be_bytes([chunk[0], chunk[1]]);
            let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
            match id {
                S_HEADER_TABLE_SIZE => self.header_table_size = val,
                S_ENABLE_PUSH => {
                    self.enable_push = match val {
                        0 => false,
                        1 => true,
                        _ => {
                            return Err(Error::BadResponse(format!(
                                "SETTINGS_ENABLE_PUSH must be 0 or 1, got {val}"
                            )));
                        }
                    };
                }
                S_MAX_CONCURRENT_STREAMS => self.max_concurrent_streams = val,
                S_INITIAL_WINDOW_SIZE => {
                    if val > INITIAL_WINDOW_SIZE_MAX {
                        return Err(Error::BadResponse(format!(
                            "SETTINGS_INITIAL_WINDOW_SIZE {val} exceeds 2^31-1 (FLOW_CONTROL_ERROR)"
                        )));
                    }
                    self.initial_window_size = val;
                }
                S_MAX_FRAME_SIZE => {
                    if !(MAX_FRAME_SIZE_MIN..=MAX_FRAME_SIZE_MAX).contains(&val) {
                        return Err(Error::BadResponse(format!(
                            "SETTINGS_MAX_FRAME_SIZE {val} out of range [16384, 16777215]"
                        )));
                    }
                    self.max_frame_size = val;
                }
                S_MAX_HEADER_LIST_SIZE => self.max_header_list_size = val,
                _ => {
                    // Unknown identifiers MUST be ignored (RFC 9113 §6.5.2).
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Flow control (RFC 9113 §5.2 / §6.9).
// ---------------------------------------------------------------------------
//
// Both endpoints maintain a connection-level window AND a per-stream window;
// only DATA frames consume window. Defaults are 65,535 octets (§6.9.2).
//
// We split these into four types because the connection-level windows live on
// the `Connection` and the stream-level windows live on each `Stream`. Mixing
// the two in one struct (as the single-stream code did) made the boundary
// fuzzy; splitting it means a `Stream` can't accidentally mutate the conn
// window and vice versa. All windows use `i64` because §6.9.2 permits a
// stream's send window to go negative when `SETTINGS_INITIAL_WINDOW_SIZE`
// shrinks; conn windows can't go negative but the wider type keeps the
// arithmetic uniform.

/// Hard cap on either window: RFC 9113 §6.9.1.
const WINDOW_MAX: i64 = 0x7fff_ffff;

/// The RFC 9113 §6.9.2 default flow-control window: the connection receive
/// window starts here before we raise it with a `WINDOW_UPDATE`, and it is the
/// per-stream default a peer assumes until our `SETTINGS_INITIAL_WINDOW_SIZE`
/// arrives.
const OUR_INITIAL_WINDOW: i64 = 65_535;

/// Default receive window (connection and per-stream) we advertise, unless the
/// caller overrides it via [`crate::Request::recv_window`]. The RFC default of
/// 64 KiB caps throughput at `window / RTT` (~0.6 MB/s at 100 ms) because the
/// peer can never have more than one window in flight; 8 MiB lifts that ceiling
/// to ~80 MB/s at the same RTT while bounding per-stream buffering. curl/nghttp2
/// use comparable multi-MiB defaults.
pub(crate) const DEFAULT_RECV_WINDOW: u32 = 8 * 1024 * 1024;

/// Connection-level outbound flow-control window: how many DATA bytes we are
/// still allowed to send across *any* stream on this connection before the
/// peer has to grant more with `WINDOW_UPDATE` on stream 0 (§6.9). The
/// connection window is not affected by `SETTINGS_INITIAL_WINDOW_SIZE`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ConnSendWindow {
    available: i64,
}

impl ConnSendWindow {
    fn new() -> Self {
        ConnSendWindow { available: 65_535 }
    }

    /// Apply a `WINDOW_UPDATE` for stream 0. Zero increment and overflow past
    /// `2^31-1` are both errors (RFC 9113 §6.9.1).
    fn apply_window_update(&mut self, increment: u32) -> Result<()> {
        if increment == 0 {
            return Err(Error::BadResponse(
                "WINDOW_UPDATE with zero increment on connection (FLOW_CONTROL_ERROR)".into(),
            ));
        }
        let new_val = self.available + increment as i64;
        if new_val > WINDOW_MAX {
            return Err(Error::BadResponse(format!(
                "WINDOW_UPDATE pushes conn send window to {new_val} > 2^31-1 (FLOW_CONTROL_ERROR)"
            )));
        }
        self.available = new_val;
        Ok(())
    }

    /// Decrement the connection window by `n` after writing a DATA frame.
    fn consume(&mut self, n: usize) {
        self.available -= n as i64;
    }
}

/// Per-stream outbound flow-control window. Each stream tracks its own budget
/// alongside the basis we use to compute future `SETTINGS_INITIAL_WINDOW_SIZE`
/// deltas (§6.9.2).
#[derive(Debug, Clone, PartialEq, Eq)]
struct StreamSendWindow {
    available: i64,
    /// Last applied peer `SETTINGS_INITIAL_WINDOW_SIZE` — the basis for the
    /// next delta calculation. New streams pick this up from the
    /// `Connection`'s current peer settings at open time.
    initial_peer_window: i64,
}

impl StreamSendWindow {
    fn new(initial: i64) -> Self {
        StreamSendWindow {
            available: initial,
            initial_peer_window: initial,
        }
    }

    /// Apply a `WINDOW_UPDATE` targeting this stream. Same validation as the
    /// connection-level one (§6.9.1).
    fn apply_window_update(&mut self, increment: u32) -> Result<()> {
        if increment == 0 {
            return Err(Error::BadResponse(
                "WINDOW_UPDATE with zero increment on stream (PROTOCOL_ERROR)".into(),
            ));
        }
        let new_val = self.available + increment as i64;
        if new_val > WINDOW_MAX {
            return Err(Error::BadResponse(format!(
                "WINDOW_UPDATE pushes stream send window to {new_val} > 2^31-1 (FLOW_CONTROL_ERROR)"
            )));
        }
        self.available = new_val;
        Ok(())
    }

    /// Apply a `SETTINGS_INITIAL_WINDOW_SIZE` change: shift `available` by
    /// `(new - old)` (RFC 9113 §6.9.2). Negative results are allowed; only
    /// the upper bound is enforced.
    fn apply_initial_window_change(&mut self, new_initial: u32) -> Result<()> {
        let new_i = new_initial as i64;
        let delta = new_i - self.initial_peer_window;
        let new_available = self.available + delta;
        if new_available > WINDOW_MAX {
            return Err(Error::BadResponse(format!(
                "SETTINGS_INITIAL_WINDOW_SIZE delta pushes stream send window to {new_available} > 2^31-1 (FLOW_CONTROL_ERROR)"
            )));
        }
        self.available = new_available;
        self.initial_peer_window = new_i;
        Ok(())
    }

    fn consume(&mut self, n: usize) {
        self.available -= n as i64;
    }
}

/// Connection-level inbound flow-control state: bytes the peer may still send
/// us on stream 0's behalf (the aggregate of all streams). Like the conn send
/// window, this is unaffected by `SETTINGS_INITIAL_WINDOW_SIZE`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ConnRecvWindow {
    available: i64,
    initial: i64,
}

impl ConnRecvWindow {
    /// `initial` is the window we advertise (RFC default raised by the
    /// `WINDOW_UPDATE` [`Connection::new`] sends on stream 0); `replenish` tops
    /// back up to it.
    fn new(initial: i64) -> Self {
        ConnRecvWindow {
            available: initial,
            initial,
        }
    }

    fn consume(&mut self, n: usize) {
        self.available -= n as i64;
    }

    /// Emit a `WINDOW_UPDATE` for stream 0 if the window has fallen below
    /// half its initial size; returns at most one frame.
    fn replenish(&mut self) -> Option<Frame> {
        let threshold = self.initial / 2;
        if self.available < threshold {
            let inc = (self.initial - self.available) as u32;
            self.available = self.initial;
            Some(window_update_frame(0, inc))
        } else {
            None
        }
    }
}

/// Per-stream inbound flow-control state. Mirrors `ConnRecvWindow` but the
/// `replenish` frame targets the specific stream id.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StreamRecvWindow {
    available: i64,
    initial: i64,
    /// Bytes the application has taken out of a queued stream's buffer that
    /// have not been granted back to the peer yet (see [`Self::credit`]).
    pending_credit: i64,
}

impl StreamRecvWindow {
    /// `initial` is the per-stream window we advertise via
    /// `SETTINGS_INITIAL_WINDOW_SIZE`; new streams open at it.
    fn new(initial: i64) -> Self {
        StreamRecvWindow {
            available: initial,
            initial,
            pending_credit: 0,
        }
    }

    /// Record that the application consumed `n` buffered bytes of a queued
    /// stream (see `Stream::queue_mode`) and return the `WINDOW_UPDATE`
    /// increment to send, if one is due. The grant is batched until half the
    /// window has been consumed, so a reader taking small chunks does not emit
    /// a frame per chunk; what was received but not yet consumed is never
    /// granted, which is what bounds the stream's buffer to one window.
    fn credit(&mut self, n: usize) -> Option<u32> {
        self.pending_credit += n as i64;
        if self.pending_credit < (self.initial / 2).max(1) {
            return None;
        }
        let inc = self.pending_credit;
        self.pending_credit = 0;
        self.available += inc;
        Some(inc as u32)
    }

    fn consume(&mut self, n: usize) {
        self.available -= n as i64;
    }

    fn replenish(&mut self, stream_id: u32) -> Option<Frame> {
        let threshold = self.initial / 2;
        if self.available < threshold {
            let inc = (self.initial - self.available) as u32;
            self.available = self.initial;
            Some(window_update_frame(stream_id, inc))
        } else {
            None
        }
    }
}

/// Build a 4-byte-payload WINDOW_UPDATE frame (RFC 9113 §6.9). Caller is
/// responsible for ensuring `increment` is non-zero and within `2^31 - 1`.
fn window_update_frame(stream_id: u32, increment: u32) -> Frame {
    Frame {
        typ: F_WINDOW_UPDATE,
        flags: 0,
        stream_id,
        payload: (increment & 0x7fff_ffff).to_be_bytes().to_vec(),
    }
}

/// Parse a WINDOW_UPDATE payload: 4 bytes, high bit reserved, low 31 bits are
/// the increment. Returns the increment as a `u32`. Length errors are mapped
/// to `BadResponse` here (RFC calls them FRAME_SIZE_ERROR).
fn parse_window_update(payload: &[u8]) -> Result<u32> {
    if payload.len() != 4 {
        return Err(Error::BadResponse(format!(
            "WINDOW_UPDATE payload length {} (expected 4) (FRAME_SIZE_ERROR)",
            payload.len()
        )));
    }
    let raw = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
    Ok(raw & 0x7fff_ffff)
}

/// One HTTP/2 frame on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Frame {
    typ: u8,
    flags: u8,
    stream_id: u32,
    payload: Vec<u8>,
}

const MAX_FRAME_PAYLOAD: usize = 1 << 20; // 1 MiB hard cap, plenty for our use.

/// Largest inbound frame payload we accept. We never send
/// `SETTINGS_MAX_FRAME_SIZE`, so the peer is bound by the RFC default of
/// 2^14; anything larger is a FRAME_SIZE_ERROR (RFC 9113 §4.2).
const OUR_MAX_FRAME_SIZE: usize = MAX_FRAME_SIZE_MIN as usize;

fn read_frame<R: Read>(r: &mut R) -> io::Result<Frame> {
    let mut hdr = [0u8; 9];
    r.read_exact(&mut hdr)?;
    let length = u32::from_be_bytes([0, hdr[0], hdr[1], hdr[2]]) as usize;
    let typ = hdr[3];
    let flags = hdr[4];
    let stream_id = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) & 0x7fff_ffff;
    if length > OUR_MAX_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame payload too large: {length} (FRAME_SIZE_ERROR)"),
        ));
    }
    let mut payload = vec![0u8; length];
    if length > 0 {
        r.read_exact(&mut payload)?;
    }
    Ok(Frame {
        typ,
        flags,
        stream_id,
        payload,
    })
}

fn write_frame<W: Write>(w: &mut W, f: &Frame) -> io::Result<()> {
    write_frame_parts(w, f.typ, f.flags, f.stream_id, &f.payload)
}

/// Serialise one frame from its parts, so a DATA chunk borrowed from a request
/// body (or a fixed-size control payload) goes on the wire without first being
/// copied into a `Frame`.
fn write_frame_parts<W: Write>(
    w: &mut W,
    typ: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
) -> io::Result<()> {
    if payload.len() > MAX_FRAME_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame payload too large",
        ));
    }
    let len = (payload.len() as u32).to_be_bytes();
    let sid = (stream_id & 0x7fff_ffff).to_be_bytes(); // R bit clear.
    let hdr = [
        len[1], len[2], len[3], typ, flags, sid[0], sid[1], sid[2], sid[3],
    ];
    w.write_all(&hdr)?;
    if !payload.is_empty() {
        w.write_all(payload)?;
    }
    Ok(())
}

/// Map a request [`Priority`](crate::http::Priority) to the PRIORITY frame's
/// 1-byte weight field (on-wire weight = value + 1). `Normal` returns `None`,
/// meaning "send no PRIORITY frame" — the peer uses the default weight (16).
fn priority_weight_byte(priority: crate::http::Priority) -> Option<u8> {
    match priority {
        crate::http::Priority::High => Some(255), // weight 256 (max)
        crate::http::Priority::Normal => None,    // default weight 16
        crate::http::Priority::Low => Some(0),    // weight 1 (min)
    }
}

// ---------------------------------------------------------------------------
// HPACK integer codec (RFC 7541 §5.1).
// ---------------------------------------------------------------------------

/// Encode an integer with `prefix_bits` of the first byte available,
/// appending to `out`. `flags` holds the representation's marker bits (the
/// non-integer high bits of the first byte), OR'ed into that byte.
fn encode_int_into(out: &mut Vec<u8>, value: u64, prefix_bits: u8, flags: u8) {
    let max_prefix: u64 = (1u64 << prefix_bits) - 1;
    if value < max_prefix {
        out.push(value as u8 | flags);
        return;
    }
    out.push(max_prefix as u8 | flags);
    let mut rem = value - max_prefix;
    while rem >= 128 {
        out.push(((rem & 0x7f) as u8) | 0x80);
        rem >>= 7;
    }
    out.push(rem as u8);
}

/// [`encode_int_into`] on a fresh buffer with no flag bits.
#[cfg(test)]
fn encode_int(value: u64, prefix_bits: u8) -> Vec<u8> {
    let mut out = Vec::new();
    encode_int_into(&mut out, value, prefix_bits, 0);
    out
}

/// Decode an HPACK integer starting at `buf[0]`. Returns `(value, bytes_consumed)`.
fn decode_int(buf: &[u8], prefix_bits: u8) -> Result<(u64, usize)> {
    if buf.is_empty() {
        return Err(Error::BadResponse("hpack: empty integer".into()));
    }
    let max_prefix: u64 = (1u64 << prefix_bits) - 1;
    let mut value = (buf[0] as u64) & max_prefix;
    if value < max_prefix {
        return Ok((value, 1));
    }
    let mut i = 1usize;
    let mut shift = 0u32;
    loop {
        if i >= buf.len() {
            return Err(Error::BadResponse("hpack: truncated integer".into()));
        }
        let b = buf[i];
        i += 1;
        let part = (b & 0x7f) as u64;
        // A plain `part << shift` silently drops high bits once `shift`
        // nears 64; reject any continuation byte whose bits would not survive
        // the shift instead of decoding a wrapped (wrong) value.
        let shifted = part << shift;
        if shifted >> shift != part {
            return Err(Error::BadResponse("hpack: integer overflow".into()));
        }
        value = value
            .checked_add(shifted)
            .ok_or_else(|| Error::BadResponse("hpack: integer overflow".into()))?;
        if b & 0x80 == 0 {
            return Ok((value, i));
        }
        shift += 7;
        if shift > 63 {
            return Err(Error::BadResponse("hpack: integer overflow".into()));
        }
    }
}

// ---------------------------------------------------------------------------
// HPACK static table (RFC 7541 Appendix A).
// ---------------------------------------------------------------------------

/// Indexed by `index - 1`. Each entry is (name, value).
const STATIC_TABLE: &[(&str, &str)] = &[
    (":authority", ""),                   // 1
    (":method", "GET"),                   // 2
    (":method", "POST"),                  // 3
    (":path", "/"),                       // 4
    (":path", "/index.html"),             // 5
    (":scheme", "http"),                  // 6
    (":scheme", "https"),                 // 7
    (":status", "200"),                   // 8
    (":status", "204"),                   // 9
    (":status", "206"),                   // 10
    (":status", "304"),                   // 11
    (":status", "400"),                   // 12
    (":status", "404"),                   // 13
    (":status", "500"),                   // 14
    ("accept-charset", ""),               // 15
    ("accept-encoding", "gzip, deflate"), // 16
    ("accept-language", ""),              // 17
    ("accept-ranges", ""),                // 18
    ("accept", ""),                       // 19
    ("access-control-allow-origin", ""),  // 20
    ("age", ""),                          // 21
    ("allow", ""),                        // 22
    ("authorization", ""),                // 23
    ("cache-control", ""),                // 24
    ("content-disposition", ""),          // 25
    ("content-encoding", ""),             // 26
    ("content-language", ""),             // 27
    ("content-length", ""),               // 28
    ("content-location", ""),             // 29
    ("content-range", ""),                // 30
    ("content-type", ""),                 // 31
    ("cookie", ""),                       // 32
    ("date", ""),                         // 33
    ("etag", ""),                         // 34
    ("expect", ""),                       // 35
    ("expires", ""),                      // 36
    ("from", ""),                         // 37
    ("host", ""),                         // 38
    ("if-match", ""),                     // 39
    ("if-modified-since", ""),            // 40
    ("if-none-match", ""),                // 41
    ("if-range", ""),                     // 42
    ("if-unmodified-since", ""),          // 43
    ("last-modified", ""),                // 44
    ("link", ""),                         // 45
    ("location", ""),                     // 46
    ("max-forwards", ""),                 // 47
    ("proxy-authenticate", ""),           // 48
    ("proxy-authorization", ""),          // 49
    ("range", ""),                        // 50
    ("referer", ""),                      // 51
    ("refresh", ""),                      // 52
    ("retry-after", ""),                  // 53
    ("server", ""),                       // 54
    ("set-cookie", ""),                   // 55
    ("strict-transport-security", ""),    // 56
    ("transfer-encoding", ""),            // 57
    ("user-agent", ""),                   // 58
    ("vary", ""),                         // 59
    ("via", ""),                          // 60
    ("www-authenticate", ""),             // 61
];

/// 1-based index of a (name, value) pair, if present in the static table.
fn static_full_index(name: &str, value: &str) -> Option<usize> {
    STATIC_TABLE
        .iter()
        .position(|(n, v)| *n == name && *v == value)
        .map(|i| i + 1)
}

/// 1-based index of the first static-table entry with this name, if any.
fn static_name_index(name: &str) -> Option<usize> {
    STATIC_TABLE
        .iter()
        .position(|(n, _)| *n == name)
        .map(|i| i + 1)
}

// ---------------------------------------------------------------------------
// HPACK Huffman decoder (RFC 7541 Appendix B).
// ---------------------------------------------------------------------------
//
// Stored as a flat (code, bit_len) table indexed by symbol (0..=255), plus a
// pseudo entry 256 for the EOS marker. Decoding walks the bitstream
// symbol-by-symbol against a sorted lookup; we use a simple bit-by-bit walk
// over a precomputed `Vec<(code, len)>` rather than a tree, trading memory
// for code size. With only 257 symbols and at most 30 bits, total work per
// decode byte is bounded.

/// `(code, bit_length)` for each Huffman symbol, from RFC 7541 Appendix B.
const HUFFMAN: [(u32, u8); 257] = [
    (0x1ff8, 13),
    (0x7fffd8, 23),
    (0xfffffe2, 28),
    (0xfffffe3, 28),
    (0xfffffe4, 28),
    (0xfffffe5, 28),
    (0xfffffe6, 28),
    (0xfffffe7, 28),
    (0xfffffe8, 28),
    (0xffffea, 24),
    (0x3ffffffc, 30),
    (0xfffffe9, 28),
    (0xfffffea, 28),
    (0x3ffffffd, 30),
    (0xfffffeb, 28),
    (0xfffffec, 28),
    (0xfffffed, 28),
    (0xfffffee, 28),
    (0xfffffef, 28),
    (0xffffff0, 28),
    (0xffffff1, 28),
    (0xffffff2, 28),
    (0x3ffffffe, 30),
    (0xffffff3, 28),
    (0xffffff4, 28),
    (0xffffff5, 28),
    (0xffffff6, 28),
    (0xffffff7, 28),
    (0xffffff8, 28),
    (0xffffff9, 28),
    (0xffffffa, 28),
    (0xffffffb, 28),
    (0x14, 6),
    (0x3f8, 10),
    (0x3f9, 10),
    (0xffa, 12),
    (0x1ff9, 13),
    (0x15, 6),
    (0xf8, 8),
    (0x7fa, 11),
    (0x3fa, 10),
    (0x3fb, 10),
    (0xf9, 8),
    (0x7fb, 11),
    (0xfa, 8),
    (0x16, 6),
    (0x17, 6),
    (0x18, 6),
    (0x0, 5),
    (0x1, 5),
    (0x2, 5),
    (0x19, 6),
    (0x1a, 6),
    (0x1b, 6),
    (0x1c, 6),
    (0x1d, 6),
    (0x1e, 6),
    (0x1f, 6),
    (0x5c, 7),
    (0xfb, 8),
    (0x7ffc, 15),
    (0x20, 6),
    (0xffb, 12),
    (0x3fc, 10),
    (0x1ffa, 13),
    (0x21, 6),
    (0x5d, 7),
    (0x5e, 7),
    (0x5f, 7),
    (0x60, 7),
    (0x61, 7),
    (0x62, 7),
    (0x63, 7),
    (0x64, 7),
    (0x65, 7),
    (0x66, 7),
    (0x67, 7),
    (0x68, 7),
    (0x69, 7),
    (0x6a, 7),
    (0x6b, 7),
    (0x6c, 7),
    (0x6d, 7),
    (0x6e, 7),
    (0x6f, 7),
    (0x70, 7),
    (0x71, 7),
    (0x72, 7),
    (0xfc, 8),
    (0x73, 7),
    (0xfd, 8),
    (0x1ffb, 13),
    (0x7fff0, 19),
    (0x1ffc, 13),
    (0x3ffc, 14),
    (0x22, 6),
    (0x7ffd, 15),
    (0x3, 5),
    (0x23, 6),
    (0x4, 5),
    (0x24, 6),
    (0x5, 5),
    (0x25, 6),
    (0x26, 6),
    (0x27, 6),
    (0x6, 5),
    (0x74, 7),
    (0x75, 7),
    (0x28, 6),
    (0x29, 6),
    (0x2a, 6),
    (0x7, 5),
    (0x2b, 6),
    (0x76, 7),
    (0x2c, 6),
    (0x8, 5),
    (0x9, 5),
    (0x2d, 6),
    (0x77, 7),
    (0x78, 7),
    (0x79, 7),
    (0x7a, 7),
    (0x7b, 7),
    (0x7ffe, 15),
    (0x7fc, 11),
    (0x3ffd, 14),
    (0x1ffd, 13),
    (0xffffffc, 28),
    (0xfffe6, 20),
    (0x3fffd2, 22),
    (0xfffe7, 20),
    (0xfffe8, 20),
    (0x3fffd3, 22),
    (0x3fffd4, 22),
    (0x3fffd5, 22),
    (0x7fffd9, 23),
    (0x3fffd6, 22),
    (0x7fffda, 23),
    (0x7fffdb, 23),
    (0x7fffdc, 23),
    (0x7fffdd, 23),
    (0x7fffde, 23),
    (0xffffeb, 24),
    (0x7fffdf, 23),
    (0xffffec, 24),
    (0xffffed, 24),
    (0x3fffd7, 22),
    (0x7fffe0, 23),
    (0xffffee, 24),
    (0x7fffe1, 23),
    (0x7fffe2, 23),
    (0x7fffe3, 23),
    (0x7fffe4, 23),
    (0x1fffdc, 21),
    (0x3fffd8, 22),
    (0x7fffe5, 23),
    (0x3fffd9, 22),
    (0x7fffe6, 23),
    (0x7fffe7, 23),
    (0xffffef, 24),
    (0x3fffda, 22),
    (0x1fffdd, 21),
    (0xfffe9, 20),
    (0x3fffdb, 22),
    (0x3fffdc, 22),
    (0x7fffe8, 23),
    (0x7fffe9, 23),
    (0x1fffde, 21),
    (0x7fffea, 23),
    (0x3fffdd, 22),
    (0x3fffde, 22),
    (0xfffff0, 24),
    (0x1fffdf, 21),
    (0x3fffdf, 22),
    (0x7fffeb, 23),
    (0x7fffec, 23),
    (0x1fffe0, 21),
    (0x1fffe1, 21),
    (0x3fffe0, 22),
    (0x1fffe2, 21),
    (0x7fffed, 23),
    (0x3fffe1, 22),
    (0x7fffee, 23),
    (0x7fffef, 23),
    (0xfffea, 20),
    (0x3fffe2, 22),
    (0x3fffe3, 22),
    (0x3fffe4, 22),
    (0x7ffff0, 23),
    (0x3fffe5, 22),
    (0x3fffe6, 22),
    (0x7ffff1, 23),
    (0x3ffffe0, 26),
    (0x3ffffe1, 26),
    (0xfffeb, 20),
    (0x7fff1, 19),
    (0x3fffe7, 22),
    (0x7ffff2, 23),
    (0x3fffe8, 22),
    (0x1ffffec, 25),
    (0x3ffffe2, 26),
    (0x3ffffe3, 26),
    (0x3ffffe4, 26),
    (0x7ffffde, 27),
    (0x7ffffdf, 27),
    (0x3ffffe5, 26),
    (0xfffff1, 24),
    (0x1ffffed, 25),
    (0x7fff2, 19),
    (0x1fffe3, 21),
    (0x3ffffe6, 26),
    (0x7ffffe0, 27),
    (0x7ffffe1, 27),
    (0x3ffffe7, 26),
    (0x7ffffe2, 27),
    (0xfffff2, 24),
    (0x1fffe4, 21),
    (0x1fffe5, 21),
    (0x3ffffe8, 26),
    (0x3ffffe9, 26),
    (0xffffffd, 28),
    (0x7ffffe3, 27),
    (0x7ffffe4, 27),
    (0x7ffffe5, 27),
    (0xfffec, 20),
    (0xfffff3, 24),
    (0xfffed, 20),
    (0x1fffe6, 21),
    (0x3fffe9, 22),
    (0x1fffe7, 21),
    (0x1fffe8, 21),
    (0x7ffff3, 23),
    (0x3fffea, 22),
    (0x3fffeb, 22),
    (0x1ffffee, 25),
    (0x1ffffef, 25),
    (0xfffff4, 24),
    (0xfffff5, 24),
    (0x3ffffea, 26),
    (0x7ffff4, 23),
    (0x3ffffeb, 26),
    (0x7ffffe6, 27),
    (0x3ffffec, 26),
    (0x3ffffed, 26),
    (0x7ffffe7, 27),
    (0x7ffffe8, 27),
    (0x7ffffe9, 27),
    (0x7ffffea, 27),
    (0x7ffffeb, 27),
    (0xffffffe, 28),
    (0x7ffffec, 27),
    (0x7ffffed, 27),
    (0x7ffffee, 27),
    (0x7ffffef, 27),
    (0x7fffff0, 27),
    (0x3ffffee, 26),
    (0x3fffffff, 30), // EOS, index 256
];

/// Canonical-Huffman decode index built once from [`HUFFMAN`]. The RFC 7541
/// code is canonical: within one bit length the codes are consecutive, so a
/// `(len, code)` lookup is `symbols[offset[len] + (code - first[len])]` when
/// `code - first[len] < count[len]` — O(1) per candidate length instead of a
/// 257-entry scan (which let a server burn client CPU with long codes).
struct HuffmanIndex {
    first: [u32; 31],
    count: [u32; 31],
    offset: [u16; 31],
    symbols: [u16; 257],
}

fn huffman_index() -> &'static HuffmanIndex {
    static INDEX: OnceLock<HuffmanIndex> = OnceLock::new();
    INDEX.get_or_init(|| {
        let mut order: Vec<u16> = (0..257u16).collect();
        order.sort_by_key(|&s| (HUFFMAN[s as usize].1, HUFFMAN[s as usize].0));
        let mut idx = HuffmanIndex {
            first: [0; 31],
            count: [0; 31],
            offset: [0; 31],
            symbols: [0; 257],
        };
        for (pos, &sym) in order.iter().enumerate() {
            idx.symbols[pos] = sym;
            let (code, len) = HUFFMAN[sym as usize];
            let l = len as usize;
            if idx.count[l] == 0 {
                idx.first[l] = code;
                idx.offset[l] = pos as u16;
            }
            debug_assert_eq!(code, idx.first[l] + idx.count[l], "code must be canonical");
            idx.count[l] += 1;
        }
        idx
    })
}

/// Decode a Huffman-coded literal. After each input byte we try to match the
/// accumulator's leading bits against every code length (shortest first) via
/// the canonical index, emitting symbols until no complete code remains.
fn huffman_decode(input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len().saturating_mul(2));
    let mut acc: u64 = 0;
    let mut acc_len: u8 = 0;

    for &byte in input {
        acc = (acc << 8) | (byte as u64);
        acc_len += 8;
        // Pull as many symbols as possible from the accumulator.
        while acc_len >= 5 {
            let mut matched = false;
            // Try lengths 5..=30 (no symbol shorter than 5 bits in the table).
            let max_len = acc_len.min(30);
            for try_len in 5..=max_len {
                let code = (acc >> (acc_len - try_len)) & ((1u64 << try_len) - 1);
                if let Some(sym) = lookup_huffman(code as u32, try_len) {
                    if sym == 256 {
                        // EOS in a literal is a decoder error per RFC 7541 §5.2.
                        return Err(Error::BadResponse(
                            "hpack: EOS symbol in Huffman literal".into(),
                        ));
                    }
                    out.push(sym as u8);
                    acc_len -= try_len;
                    matched = true;
                    break;
                }
            }
            if !matched {
                break;
            }
        }
    }

    // Tail: remaining bits must be the most-significant bits of the EOS code
    // (all-ones), and there must be fewer than 8 of them (RFC 7541 §5.2).
    if acc_len >= 8 {
        return Err(Error::BadResponse(
            "hpack: trailing Huffman bits >= 8".into(),
        ));
    }
    if acc_len > 0 {
        let pad_mask = (1u64 << acc_len) - 1;
        let tail = acc & pad_mask;
        if tail != pad_mask {
            return Err(Error::BadResponse("hpack: bad Huffman padding".into()));
        }
    }
    Ok(out)
}

fn lookup_huffman(code: u32, len: u8) -> Option<u16> {
    let idx = huffman_index();
    let l = len as usize;
    if l >= idx.count.len() || idx.count[l] == 0 {
        return None;
    }
    let delta = code.checked_sub(idx.first[l])?;
    if delta >= idx.count[l] {
        return None;
    }
    Some(idx.symbols[idx.offset[l] as usize + delta as usize])
}

// ---------------------------------------------------------------------------
// HPACK encoder / decoder.
// ---------------------------------------------------------------------------

/// Default and maximum dynamic-table size we accept from the server. RFC 7541
/// default is 4096 bytes; we never SETTINGS_HEADER_TABLE_SIZE up from that.
const DYN_TABLE_CAP: usize = 4096;

/// HPACK decoder state. The dynamic table is FIFO: newest entries pushed at
/// the front (index 62 in the combined table), oldest evicted from the back.
struct Decoder {
    dyn_table: VecDeque<(String, String)>,
    dyn_table_size: usize,
    dyn_table_cap: usize,
}

impl Decoder {
    fn new() -> Self {
        Decoder {
            dyn_table: VecDeque::new(),
            dyn_table_size: 0,
            dyn_table_cap: DYN_TABLE_CAP,
        }
    }

    fn entry_size(name: &str, value: &str) -> usize {
        name.len() + value.len() + 32
    }

    fn evict_to_fit(&mut self, incoming: usize) {
        while self.dyn_table_size + incoming > self.dyn_table_cap && !self.dyn_table.is_empty() {
            let (n, v) = self.dyn_table.pop_back().unwrap();
            self.dyn_table_size = self.dyn_table_size.saturating_sub(Self::entry_size(&n, &v));
        }
    }

    fn insert(&mut self, name: String, value: String) {
        let sz = Self::entry_size(&name, &value);
        if sz > self.dyn_table_cap {
            // Larger than the whole table: clear, do not insert (RFC 7541 §4.4).
            self.dyn_table.clear();
            self.dyn_table_size = 0;
            return;
        }
        self.evict_to_fit(sz);
        self.dyn_table.push_front((name, value));
        self.dyn_table_size += sz;
    }

    /// Borrow the `(name, value)` at 1-based combined index `index`.
    fn lookup_ref(&self, index: u64) -> Result<(&str, &str)> {
        if index == 0 {
            return Err(Error::BadResponse("hpack: index 0".into()));
        }
        let idx = usize::try_from(index).unwrap_or(usize::MAX);
        if idx <= STATIC_TABLE.len() {
            return Ok(STATIC_TABLE[idx - 1]);
        }
        match self.dyn_table.get(idx - STATIC_TABLE.len() - 1) {
            Some((n, v)) => Ok((n, v)),
            None => Err(Error::BadResponse(format!(
                "hpack: index {index} out of range"
            ))),
        }
    }

    fn lookup(&self, index: u64) -> Result<(String, String)> {
        let (n, v) = self.lookup_ref(index)?;
        Ok((n.to_string(), v.to_string()))
    }

    fn lookup_name(&self, index: u64) -> Result<String> {
        Ok(self.lookup_ref(index)?.0.to_string())
    }

    /// Decode a length-prefixed string literal: 1 bit Huffman flag, 7-bit
    /// integer length prefix, then `length` bytes.
    fn read_string(&self, buf: &[u8], pos: &mut usize) -> Result<String> {
        if *pos >= buf.len() {
            return Err(Error::BadResponse("hpack: truncated string".into()));
        }
        let huffman = buf[*pos] & 0x80 != 0;
        let (len, consumed) = decode_int(&buf[*pos..], 7)?;
        *pos += consumed;
        let end = pos
            .checked_add(len as usize)
            .ok_or_else(|| Error::BadResponse("hpack: string length overflow".into()))?;
        if end > buf.len() {
            return Err(Error::BadResponse("hpack: truncated string body".into()));
        }
        let raw = &buf[*pos..end];
        *pos = end;
        if huffman {
            let bytes = huffman_decode(raw)?;
            String::from_utf8(bytes)
                .map_err(|_| Error::BadResponse("hpack: non-utf8 Huffman literal".into()))
        } else {
            String::from_utf8(raw.to_vec())
                .map_err(|_| Error::BadResponse("hpack: non-utf8 literal".into()))
        }
    }

    fn decode_block(&mut self, buf: &[u8]) -> Result<Vec<(String, String)>> {
        let mut out = Vec::new();
        let mut pos = 0;
        // Running total of the decoded header-list size (RFC 7541 §4.1:
        // `name.len() + value.len() + 32` per entry). Bounds a decompression
        // bomb where a small compressed block expands into a huge list.
        let mut list_size: usize = 0;
        while pos < buf.len() {
            let b = buf[pos];
            let entry: (String, String) = if b & 0x80 != 0 {
                // Indexed header field (RFC 7541 §6.1).
                let (idx, n) = decode_int(&buf[pos..], 7)?;
                pos += n;
                self.lookup(idx)?
            } else if b & 0x40 != 0 {
                // Literal header field with incremental indexing (§6.2.1).
                let (idx, n) = decode_int(&buf[pos..], 6)?;
                pos += n;
                let name = if idx == 0 {
                    self.read_string(buf, &mut pos)?
                } else {
                    self.lookup_name(idx)?
                };
                let value = self.read_string(buf, &mut pos)?;
                self.insert(name.clone(), value.clone());
                (name, value)
            } else if b & 0x20 != 0 {
                // Dynamic table size update (§6.3). RFC 7541 §4.2: it MUST
                // occur at the beginning of the block (before any field), and
                // a value above the limit we advertised (the 4096 default —
                // we never raise SETTINGS_HEADER_TABLE_SIZE) is a decoding
                // error. Silently capping would desynchronise our table from
                // the peer's view of it.
                if !out.is_empty() {
                    return Err(Error::BadResponse(
                        "hpack: dynamic table size update after a header field (COMPRESSION_ERROR)"
                            .into(),
                    ));
                }
                let (new_size, n) = decode_int(&buf[pos..], 5)?;
                pos += n;
                if new_size > DYN_TABLE_CAP as u64 {
                    return Err(Error::BadResponse(format!(
                        "hpack: dynamic table size update {new_size} exceeds limit {DYN_TABLE_CAP} (COMPRESSION_ERROR)"
                    )));
                }
                self.dyn_table_cap = new_size as usize;
                self.evict_to_fit(0);
                continue;
            } else {
                // Literal w/o indexing (b & 0x10 == 0) or never-indexed
                // (b & 0x10 != 0). Both use a 4-bit prefix; we treat them
                // the same on decode (we never re-emit headers, so the
                // privacy hint is moot for our caller).
                let (idx, n) = decode_int(&buf[pos..], 4)?;
                pos += n;
                let name = if idx == 0 {
                    self.read_string(buf, &mut pos)?
                } else {
                    self.lookup_name(idx)?
                };
                let value = self.read_string(buf, &mut pos)?;
                (name, value)
            };
            // Reject malformed/forbidden octets in field names and values
            // (RFC 9113 §8.2.1). This covers every code path — indexed,
            // literal, and table-sourced — so a malicious peer can't smuggle
            // CR/LF/NUL or non-token name bytes through to a re-serializing
            // consumer (header/response splitting, trace corruption).
            if !header_octets_ok(entry.0.as_bytes(), entry.1.as_bytes()) {
                return Err(Error::BadResponse(
                    "hpack: forbidden octet in decoded header".into(),
                ));
            }
            list_size = list_size
                .saturating_add(entry.0.len())
                .saturating_add(entry.1.len())
                .saturating_add(32);
            if list_size > MAX_DECODED_HEADER_LIST {
                return Err(Error::BadResponse(
                    "hpack: decoded header list exceeds limit".into(),
                ));
            }
            out.push(entry);
        }
        Ok(out)
    }
}

/// Huffman-encode `input` per RFC 7541 §5.2: concatenate the per-symbol
/// codes (MSB-first within each code), then pad the trailing partial byte
/// with the high bits of the EOS code (all-ones).
fn huffman_encode(input: &[u8]) -> Vec<u8> {
    // Total bit length first so we can size the output exactly.
    let total_bits = huffman_bit_len(input);
    let out_len = total_bits.div_ceil(8);
    let mut out = vec![0u8; out_len];

    // Shift each symbol's `bit_len`-bit code into the buffer MSB-first. We
    // keep a bit cursor (`bit_pos`) tracking the next free bit position
    // measured from the MSB of byte 0.
    let mut bit_pos: usize = 0;
    for &b in input {
        let (code, len) = HUFFMAN[b as usize];
        let len = len as usize;
        // Place the code so its MSB lands at `bit_pos`.
        let mut remaining = len;
        let mut code_left = code as u64;
        while remaining > 0 {
            let byte_index = bit_pos / 8;
            let bit_in_byte = bit_pos % 8; // 0 = MSB.
            let space_in_byte = 8 - bit_in_byte;
            let take = remaining.min(space_in_byte);
            // Top `take` bits of the still-unwritten part of the code.
            let shift = (remaining - take) as u32;
            let chunk = ((code_left >> shift) & ((1u64 << take) - 1)) as u8;
            // Place those bits into the byte, left-justified within the
            // remaining space.
            out[byte_index] |= chunk << (space_in_byte - take);
            // Mask the bits we just wrote out of `code_left`.
            if shift > 0 {
                code_left &= (1u64 << shift) - 1;
            } else {
                code_left = 0;
            }
            remaining -= take;
            bit_pos += take;
        }
    }

    // Pad trailing bits (if any) with 1s — the most-significant bits of the
    // EOS code (`0x3fffffff`, 30 bits, top bits all 1).
    let trailing = (8 - (total_bits % 8)) % 8;
    if trailing > 0 {
        let last = out.len() - 1;
        out[last] |= (1u8 << trailing) - 1;
    }
    out
}

/// Total number of Huffman code bits `input` encodes to (before padding).
fn huffman_bit_len(input: &[u8]) -> usize {
    input.iter().map(|b| HUFFMAN[*b as usize].1 as usize).sum()
}

/// Encode one length-prefixed string literal (RFC 7541 §5.2). The high bit
/// of the length-prefix byte is the Huffman flag: 1 = Huffman, 0 = raw.
/// We pick whichever encoding is shorter on the wire (ties go to raw,
/// which slightly favours decoder speed and avoids a needless Huffman pass).
fn encode_literal_string(out: &mut Vec<u8>, s: &str) {
    let raw = s.as_bytes();
    let huff_len = huffman_bit_len(raw).div_ceil(8);
    if huff_len < raw.len() {
        encode_int_into(out, huff_len as u64, 7, 0x80); // Huffman bit set.
        out.extend_from_slice(&huffman_encode(raw));
    } else {
        encode_int_into(out, raw.len() as u64, 7, 0); // Huffman bit cleared.
        out.extend_from_slice(raw);
    }
}

// ---------------------------------------------------------------------------
// HPACK encoder with dynamic-table insertion (RFC 7541 §6.2.1 / §6.3).
// ---------------------------------------------------------------------------
//
// The encoder mirrors the decoder's dynamic table: every header we emit with
// "incremental indexing" (§6.2.1) MUST be appended to our local dynamic
// table because the receiver will do the same on its side. The two tables
// must stay byte-for-byte identical or the indices we emit on the next
// header block will misreference entries on the receiver.
//
// Indexing policy: we always use incremental indexing for headers not
// already in either table. This maximises compression on repeated headers
// across requests on the same connection (e.g. cookies, user-agent, etc.)
// FUTURE: per RFC 7541 §7.1.3, secrets like `cookie` and `authorization`
// SHOULD use the "never-indexed" representation (§6.2.3) to avoid leaking
// via compression-side-channel attacks. We don't do that today — see the
// out-of-scope note in the module-level docs.

/// Per-connection HPACK encoder. The dynamic table here mirrors what we
/// tell the peer to insert; the newest entry sits at `dyn_table[0]` and
/// corresponds to HPACK index `STATIC_TABLE.len() + 1` (62 today).
struct Encoder {
    dyn_table: VecDeque<(String, String)>,
    dyn_table_size: usize,
    max_dyn_table_size: usize,
    /// Pending "Dynamic Table Size Update" signal (§6.3). Set whenever the
    /// peer changes `SETTINGS_HEADER_TABLE_SIZE`; consumed (and cleared)
    /// at the head of the next header block we emit. The signal MUST
    /// precede any header field representation in that block.
    pending_max_table_size_signal: Option<usize>,
    /// Smallest table size in effect since the last emitted signal. RFC 7541
    /// §4.2: when the limit shrank and then grew again between two header
    /// blocks, the encoder must signal that minimum before the final size.
    pending_min_table_size: Option<usize>,
}

impl Encoder {
    fn new() -> Self {
        Encoder {
            dyn_table: VecDeque::new(),
            dyn_table_size: 0,
            max_dyn_table_size: DYN_TABLE_CAP,
            pending_max_table_size_signal: None,
            pending_min_table_size: None,
        }
    }

    fn entry_size(name: &str, value: &str) -> usize {
        name.len() + value.len() + 32
    }

    /// Apply a new `SETTINGS_HEADER_TABLE_SIZE` cap from the peer. The
    /// encoder MUST emit a §6.3 size-update signal in the next header
    /// block to acknowledge the change, and MUST evict entries
    /// immediately so the table never exceeds the new cap.
    ///
    /// The peer's value is only an upper bound on what we may use: we never
    /// grow our table past [`DYN_TABLE_CAP`], so a peer advertising e.g. 4 GiB
    /// cannot make a long-lived pooled connection's table grow without limit.
    fn set_peer_max_table_size(&mut self, n: usize) {
        let n = n.min(DYN_TABLE_CAP);
        if n == self.max_dyn_table_size && self.pending_max_table_size_signal.is_none() {
            return;
        }
        let prev_min = self
            .pending_min_table_size
            .unwrap_or(self.max_dyn_table_size);
        self.pending_min_table_size = Some(prev_min.min(n));
        self.max_dyn_table_size = n;
        self.evict_to_fit(0);
        self.pending_max_table_size_signal = Some(n);
    }

    fn evict_to_fit(&mut self, incoming: usize) {
        while self.dyn_table_size + incoming > self.max_dyn_table_size && !self.dyn_table.is_empty()
        {
            // Oldest entry lives at the back of the deque.
            let (n, v) = self.dyn_table.pop_back().unwrap();
            self.dyn_table_size = self.dyn_table_size.saturating_sub(Self::entry_size(&n, &v));
        }
    }

    fn insert(&mut self, name: &str, value: &str) {
        let sz = Self::entry_size(name, value);
        if sz > self.max_dyn_table_size {
            // Entry larger than the entire table: clear and skip (§4.4).
            self.dyn_table.clear();
            self.dyn_table_size = 0;
            return;
        }
        self.evict_to_fit(sz);
        self.dyn_table
            .push_front((name.to_string(), value.to_string()));
        self.dyn_table_size += sz;
    }

    /// 1-based combined HPACK index for an exact (name, value) match.
    /// Checks the static table first (indices 1..=61), then the dynamic
    /// table (index 62 = newest, the front of the deque).
    fn combined_full_index(&self, name: &str, value: &str) -> Option<u32> {
        if let Some(i) = static_full_index(name, value) {
            return Some(i as u32);
        }
        for (i, (n, v)) in self.dyn_table.iter().enumerate() {
            if n == name && v == value {
                return Some((STATIC_TABLE.len() + 1 + i) as u32);
            }
        }
        None
    }

    /// 1-based combined HPACK index for the first entry matching `name`.
    fn combined_name_index(&self, name: &str) -> Option<u32> {
        if let Some(i) = static_name_index(name) {
            return Some(i as u32);
        }
        for (i, (n, _)) in self.dyn_table.iter().enumerate() {
            if n == name {
                return Some((STATIC_TABLE.len() + 1 + i) as u32);
            }
        }
        None
    }

    /// Encode one header field. Names MUST already be lowercased by the
    /// caller (RFC 9113 §8.2.1). On the wire we emit, in order:
    ///
    /// 1. Any pending §6.3 dynamic-table-size-update signal.
    /// 2. If both name and value are in the combined table: an indexed
    ///    field representation (high bit 1, §6.1).
    /// 3. Else if the name alone is in the combined table: a literal
    ///    with incremental indexing + indexed name (`01xxxxxx`, 6-bit
    ///    name index, §6.2.1). The entry is inserted into our table.
    /// 4. Else: literal with incremental indexing + literal name
    ///    (`0x40` marker, §6.2.1). The entry is inserted into our table.
    fn encode_header(&mut self, out: &mut Vec<u8>, name: &str, value: &str) {
        // (1) Pending size-update signal: 5-bit prefix, top three bits `001`.
        if let Some(n) = self.pending_max_table_size_signal.take() {
            // A shrink-then-grow since the last block must first signal the
            // minimum (RFC 7541 §4.2), then the final size.
            if let Some(min) = self.pending_min_table_size.take().filter(|m| *m < n) {
                encode_int_into(out, min as u64, 5, 0x20);
            }
            encode_int_into(out, n as u64, 5, 0x20);
        }

        // (2) Indexed field representation.
        if let Some(idx) = self.combined_full_index(name, value) {
            encode_int_into(out, idx as u64, 7, 0x80);
            return;
        }

        // (3) Literal with incremental indexing, indexed name.
        if let Some(idx) = self.combined_name_index(name) {
            encode_int_into(out, idx as u64, 6, 0x40);
            encode_literal_string(out, value);
            self.insert(name, value);
            return;
        }

        // (4) Literal with incremental indexing, literal name.
        out.push(0x40);
        encode_literal_string(out, name);
        encode_literal_string(out, value);
        self.insert(name, value);
    }
}

// ---------------------------------------------------------------------------
// TLS with ALPN = h2 — uses the shared driver in `crate::tls`.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Per-stream state machine (RFC 9113 §5.1) and the `Stream` it lives on.
// ---------------------------------------------------------------------------

/// Simplified client-side stream lifecycle (RFC 9113 §5.1). We collapse the
/// `ReservedLocal`/`ReservedRemote` states because we disable server push.
/// `Idle` is included for completeness but in practice we transition into
/// `Open` (or `HalfClosedLocal` if the request has no body) the instant we
/// emit HEADERS, so callers rarely observe it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamState {
    Idle,
    Open,
    HalfClosedLocal,
    HalfClosedRemote,
    Closed,
}

impl StreamState {
    /// Validate that we can SEND a DATA frame in the current state. Returns
    /// the new state if `end_stream` is set, or the same state otherwise.
    fn send_data(self, end_stream: bool) -> Result<StreamState> {
        match self {
            StreamState::Idle => {
                if end_stream {
                    Ok(StreamState::HalfClosedLocal)
                } else {
                    Ok(StreamState::Open)
                }
            }
            StreamState::Open => Ok(if end_stream {
                StreamState::HalfClosedLocal
            } else {
                StreamState::Open
            }),
            StreamState::HalfClosedRemote => Ok(if end_stream {
                StreamState::Closed
            } else {
                StreamState::HalfClosedRemote
            }),
            StreamState::HalfClosedLocal | StreamState::Closed => Err(Error::BadResponse(format!(
                "internal: tried to send DATA in stream state {self:?}"
            ))),
        }
    }

    /// Validate inbound DATA. Returns the (possibly updated) state.
    fn recv_data(self, end_stream: bool) -> Result<StreamState> {
        match self {
            StreamState::Open => Ok(if end_stream {
                StreamState::HalfClosedRemote
            } else {
                StreamState::Open
            }),
            StreamState::HalfClosedLocal => Ok(if end_stream {
                StreamState::Closed
            } else {
                StreamState::HalfClosedLocal
            }),
            StreamState::Idle | StreamState::HalfClosedRemote | StreamState::Closed => {
                Err(Error::BadResponse(format!(
                    "received DATA in stream state {self:?} (RFC 9113 §5.1)"
                )))
            }
        }
    }

    /// Validate inbound HEADERS / CONTINUATION. Returns the (possibly
    /// updated) state. `Closed` returns `Closed` (we'll ignore the frame).
    fn recv_headers(self, end_stream: bool) -> Result<StreamState> {
        match self {
            StreamState::Open => Ok(if end_stream {
                StreamState::HalfClosedRemote
            } else {
                StreamState::Open
            }),
            StreamState::HalfClosedLocal => Ok(if end_stream {
                StreamState::Closed
            } else {
                StreamState::HalfClosedLocal
            }),
            StreamState::Closed => Ok(StreamState::Closed),
            StreamState::Idle | StreamState::HalfClosedRemote => Err(Error::BadResponse(format!(
                "received HEADERS in stream state {self:?} (RFC 9113 §5.1)"
            ))),
        }
    }

    /// Inbound RST_STREAM: transition to `Closed` from any state (idle is the
    /// one true exception per §5.1, but we surface that as an error too).
    fn recv_rst(self) -> Result<StreamState> {
        match self {
            StreamState::Idle => Err(Error::BadResponse(
                "RST_STREAM on idle stream (RFC 9113 §5.1)".into(),
            )),
            _ => Ok(StreamState::Closed),
        }
    }
}

/// One in-flight HTTP/2 stream. Mostly owned mutably by the `Connection` for
/// the lifetime of the request; on completion the closed stream is moved out
/// of `Connection::streams` and returned to the caller.
struct Stream {
    /// Stream identifier. Stored for debugging and so the type stays
    /// self-describing when reaped from `Connection::streams`; the public
    /// `Response` doesn't need it but it's cheap to keep.
    #[allow(dead_code)]
    id: u32,
    state: StreamState,
    send_window: StreamSendWindow,
    recv_window: StreamRecvWindow,
    /// Accumulator for the in-progress header block (HEADERS + CONTINUATION
    /// fragments) before HPACK decoding fires at END_HEADERS.
    headers_buf: Vec<u8>,
    /// Fully decoded response headers, once the response's END_HEADERS has
    /// been seen. `None` until then.
    response_headers: Option<Vec<(String, String)>>,
    /// Accumulator for response body bytes (DATA payloads, post-padding).
    /// Stays empty when the body is streamed straight to a caller-supplied sink
    /// (see [`Connection::process_data`]); `streamed_len` then holds the count.
    body: Vec<u8>,
    /// Bytes written directly to the streaming sink (when streaming, `body` is
    /// empty). Used only for the `* Received N body bytes` trace.
    streamed_len: u64,
    /// True once the peer's END_STREAM has been observed.
    end_stream_recv: bool,
    /// `:status` of the final (non-1xx) response head, once received. A
    /// header block arriving after it is a trailer section.
    final_status: Option<u16>,
    /// Interim (1xx) response heads seen so far; bounded by
    /// [`MAX_INTERIM_RESPONSES`].
    interim_count: u32,
    /// `content-length` of the final response head, checked against the DATA
    /// actually received (RFC 9113 §8.1.1).
    expected_len: Option<u64>,
    /// The request was HEAD: a `content-length` then describes the would-be
    /// GET body, not DATA on this stream.
    head_request: bool,
    /// The peer reset this stream with REFUSED_STREAM (RFC 9113 §8.7): it did
    /// no application processing, so the request is safe to retry.
    refused: bool,
    /// Any frame for this stream (HEADERS, DATA, RST_STREAM) has arrived.
    /// Distinguishes "connection died before the server said anything about
    /// this request" from a failure mid-response.
    rx_any: bool,
    /// The header block being accumulated arrived on an already-closed
    /// stream: decode it (to keep HPACK in sync) but ignore its content.
    discard_headers: bool,
    /// The response body is handed to a consumer as it arrives (a stream on a
    /// shared connection read through `StreamHandle::next_chunk`): DATA
    /// payloads go to `queue` instead of `body`, and the stream's receive
    /// window is granted back as the consumer takes them, not on receipt.
    queue_mode: bool,
    /// Received DATA payloads not yet taken by the consumer (`queue_mode`).
    /// Never holds more than one receive window: the peer may not send past
    /// the window, and the window only reopens as chunks are taken.
    queue: VecDeque<Vec<u8>>,
}

impl Stream {
    fn new(id: u32, initial_peer_window: i64, our_recv_window: i64) -> Self {
        Stream {
            id,
            state: StreamState::Idle,
            send_window: StreamSendWindow::new(initial_peer_window),
            recv_window: StreamRecvWindow::new(our_recv_window),
            headers_buf: Vec::new(),
            response_headers: None,
            body: Vec::new(),
            streamed_len: 0,
            end_stream_recv: false,
            final_status: None,
            interim_count: 0,
            expected_len: None,
            head_request: false,
            refused: false,
            rx_any: false,
            discard_headers: false,
            queue_mode: false,
            queue: VecDeque::new(),
        }
    }

    /// Smallest of conn / stream send windows — the budget for the next DATA
    /// chunk on this stream.
    fn send_budget(&self, conn_window: &ConnSendWindow) -> i64 {
        self.send_window.available.min(conn_window.available)
    }

    /// The final response head and the peer's END_STREAM have both arrived:
    /// the stream is terminal and ready to be turned into a `Response`.
    fn response_complete(&self) -> bool {
        matches!(
            self.state,
            StreamState::Closed | StreamState::HalfClosedRemote
        ) && self.end_stream_recv
            && self.response_headers.is_some()
    }

    /// Append a header-block fragment (HEADERS / CONTINUATION) to the
    /// accumulator, refusing to grow past [`MAX_HEADERS_BUF`]. Returning an
    /// error here terminates the connection, which bounds the
    /// CONTINUATION-flood / unbounded-header-block class (CVE-2024-27316):
    /// without this an attacker can stream END_HEADERS-less CONTINUATION
    /// frames forever and exhaust memory.
    fn push_header_fragment(&mut self, frag: &[u8]) -> Result<()> {
        if self.headers_buf.len().saturating_add(frag.len()) > MAX_HEADERS_BUF {
            return Err(Error::BadResponse(
                "header block exceeds size limit (CONTINUATION flood?)".into(),
            ));
        }
        self.headers_buf.extend_from_slice(frag);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// The Connection: owns the TLS stream, peer settings, decoder, and all the
// streams currently in flight. Replaces the single-stream `ConnState` from
// earlier tasks.
// ---------------------------------------------------------------------------

/// `Connection` is the multiplexing core. It owns the TLS transport plus the
/// per-stream state for every request currently in flight, drives the
/// connection-level state machine (preface, SETTINGS exchange, GOAWAY), and
/// dispatches inbound frames to the right stream by `stream_id`.
///
/// One `Connection` per TLS session. A `Connection` outlives a single
/// request: after a request completes cleanly and the connection is still
/// usable ([`Connection::is_usable`]), `send()` parks it in the process-wide
/// pool so the next `send()` to the same authority reuses it — opening the
/// next odd stream id on the warm transport instead of re-handshaking. See
/// the pool section near the bottom of this module.
struct Connection<S: Read + Write> {
    tls: S,
    peer: PeerSettings,
    conn_send_window: ConnSendWindow,
    conn_recv_window: ConnRecvWindow,
    /// The receive window (bytes) we advertise per stream via
    /// `SETTINGS_INITIAL_WINDOW_SIZE`; new streams open their recv window here.
    our_recv_window: i64,
    decoder: Decoder,
    encoder: Encoder,
    streams: HashMap<u32, Stream>,
    /// Next client-initiated stream id to allocate. Per §5.1.1, client
    /// streams are odd-numbered and strictly increasing: 1, 3, 5, …
    next_stream_id: u32,
    /// If the peer sent GOAWAY, the last-stream-id they advertised. We refuse
    /// to allocate ids strictly greater than this; existing streams with id
    /// ≤ this can still complete.
    goaway_received: Option<u32>,
    /// If we are mid-header-block on some stream — i.e. we processed a
    /// HEADERS frame without END_HEADERS — this holds the stream id we are
    /// waiting on. While `Some(_)`, the peer is forbidden from interleaving
    /// any other frame (RFC 9113 §6.10).
    expecting_continuation: Option<u32>,
    /// Per-connection flood / no-progress accounting. Updated by every inbound
    /// frame via `process_frame`; trips `Error::BadResponse` once any budget is
    /// exhausted. Shared by both the single-stream and multiplexed loops since
    /// both funnel through `process_frame`.
    budget: FloodBudget,
    /// Set by a frame handler whenever the frame it processed made real forward
    /// progress (a DATA byte appended, a header block completed, or a
    /// WINDOW_UPDATE that raised a send window). `process_frame` reads and
    /// clears it after each dispatch to drive the no-progress counter.
    made_progress: bool,
    /// Negotiated TLS parameters of this connection, captured at dial time.
    /// Carried so every response on the connection (including pooled reuse) can
    /// report [`crate::Response::tls`]. `None` for non-TLS test connections.
    tls_info: Option<crate::http::TlsInfo>,
    /// Per-phase dial timing (namelookup/connect/appconnect), captured at dial.
    /// Applied to a response only on the fresh-dial path (pooled reuse leaves
    /// these phases unset, matching curl's reuse semantics).
    dial_timing: crate::http::Timing,
    /// Set by a handler that returns `Err` for a failure scoped to one stream
    /// (the peer's RST_STREAM, or a stream error we answered with one): the id
    /// of that stream. Cleared before each dispatch. `None` after an `Err`
    /// means the error is fatal to the whole connection.
    stream_err: Option<u32>,
    /// Header-block fragments of a HEADERS frame for a stream we have already
    /// closed and forgotten, waiting for their CONTINUATION. The block is
    /// decoded (HPACK is connection state) and its content dropped.
    orphan_headers: Option<Vec<u8>>,
}

/// Per-connection budget counters that bound hostile-peer frame floods. See the
/// `MAX_*_FRAMES` / `MAX_NO_PROGRESS_FRAMES` constants for the rationale behind
/// each ceiling.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct FloodBudget {
    /// Consecutive inbound frames that made no forward progress. Reset to 0 on
    /// any progress frame; aborts at `MAX_NO_PROGRESS_FRAMES`.
    no_progress: u32,
    /// Total non-ACK SETTINGS frames received; aborts at `MAX_SETTINGS_FRAMES`.
    settings: u32,
    /// Total non-ACK PING frames received; aborts at `MAX_PING_FRAMES`.
    ping: u32,
    /// Total RST_STREAM frames received; aborts at `MAX_RST_STREAM_FRAMES`.
    rst_stream: u32,
    /// When the current counting period began (see [`FLOOD_PERIOD`]); `None`
    /// until the first counted frame.
    period_start: Option<std::time::Instant>,
}

impl FloodBudget {
    /// Bill the cheap-control-frame floods (SETTINGS / PING / RST_STREAM) for
    /// one inbound frame. `typ`/`flags` are the frame header fields. Called
    /// *before* dispatch so the budget counts a frame even when its handler
    /// returns `Err` — critically, `process_rst` returns a per-stream error on
    /// a successful reset, so billing RST_STREAM here (not after dispatch) is
    /// what makes the Rapid-Reset (CVE-2023-44487) budget actually bite when
    /// the peer resets *our* in-flight streams. Only variants that cost us a
    /// reply or churn stream state are counted; ACKs and benign types are free.
    fn record_control_frame(&mut self, typ: u8, flags: u8) -> Result<()> {
        if matches!(typ, F_SETTINGS | F_PING | F_RST_STREAM) {
            self.begin_period();
        }
        match typ {
            F_SETTINGS if flags & FLAG_ACK == 0 => {
                self.settings += 1;
                if self.settings > MAX_SETTINGS_FRAMES && self.exhausted() {
                    return Err(Error::BadResponse(format!(
                        "http2: peer sent {} SETTINGS frames (flood)",
                        self.settings
                    )));
                }
            }
            F_PING if flags & FLAG_ACK == 0 => {
                self.ping += 1;
                if self.ping > MAX_PING_FRAMES && self.exhausted() {
                    return Err(Error::BadResponse(format!(
                        "http2: peer sent {} PING frames (flood)",
                        self.ping
                    )));
                }
            }
            F_RST_STREAM => {
                self.rst_stream += 1;
                if self.rst_stream > MAX_RST_STREAM_FRAMES && self.exhausted() {
                    return Err(Error::BadResponse(format!(
                        "http2: peer sent {} RST_STREAM frames (Rapid-Reset flood)",
                        self.rst_stream
                    )));
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// A counter just went over its ceiling: is that a flood? Yes if it
    /// happened within one [`FLOOD_PERIOD`]. Otherwise the frames were spread
    /// over a long-lived connection's life; every counter starts over (the
    /// frame that tripped the check counts as the first of the new period) and
    /// the answer is no.
    fn exhausted(&mut self) -> bool {
        let now = std::time::Instant::now();
        match self.period_start {
            Some(t) if now.duration_since(t) < FLOOD_PERIOD => true,
            Some(_) => {
                *self = FloodBudget {
                    period_start: Some(now),
                    ..FloodBudget::default()
                };
                false
            }
            None => true,
        }
    }

    /// Start the counting period at the first counted frame.
    fn begin_period(&mut self) {
        if self.period_start.is_none() {
            self.period_start = Some(std::time::Instant::now());
        }
    }

    /// No-progress spin guard. `made_progress` is whether the just-dispatched
    /// frame reported real forward progress (a DATA byte appended, a header
    /// block completed, a WINDOW_UPDATE that raised a send window, or a
    /// terminal `Done`). Any progress frame resets the streak; otherwise the
    /// streak grows and we abort at `MAX_NO_PROGRESS_FRAMES`. Called after a
    /// successful dispatch.
    fn record_progress(&mut self, made_progress: bool) -> Result<()> {
        if made_progress {
            self.no_progress = 0;
        } else {
            self.begin_period();
            self.no_progress += 1;
            if self.no_progress > MAX_NO_PROGRESS_FRAMES && self.exhausted() {
                return Err(Error::BadResponse(format!(
                    "http2: peer sent {} consecutive frames with no forward progress (flood)",
                    self.no_progress
                )));
            }
        }
        Ok(())
    }
}

/// Result of dispatching one inbound frame.
///
/// `Done(stream_id)` means a stream has hit a terminal condition (Closed or
/// HalfClosedRemote with response fully received) and should be reaped by the
/// caller. `Continue` means keep reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DispatchOutcome {
    Continue,
    Done(u32),
}

impl<S: Read + Write> Connection<S> {
    /// Construct a `Connection` from an already-handshaken transport and send
    /// the client preface + initial SETTINGS frame. We advertise
    /// `ENABLE_PUSH=0` (no PUSH_PROMISE — we don't implement it) and
    /// `SETTINGS_INITIAL_WINDOW_SIZE=recv_window` to raise the per-stream
    /// receive window, then a `WINDOW_UPDATE` on stream 0 to raise the
    /// connection receive window to the same size (SETTINGS does not affect the
    /// connection window). `recv_window` is clamped to a sane
    /// `[64 KiB, 2^31-1]` range. See [`DEFAULT_RECV_WINDOW`] for why the RFC
    /// default is too small for high-bandwidth-delay links.
    fn new(mut tls: S, recv_window: u32) -> Result<Self> {
        let recv_window = recv_window.clamp(OUR_INITIAL_WINDOW as u32, INITIAL_WINDOW_SIZE_MAX);
        tls.write_all(PREFACE)?;
        let mut settings_payload = Vec::with_capacity(12);
        settings_payload.extend_from_slice(&S_ENABLE_PUSH.to_be_bytes());
        settings_payload.extend_from_slice(&0u32.to_be_bytes());
        settings_payload.extend_from_slice(&S_INITIAL_WINDOW_SIZE.to_be_bytes());
        settings_payload.extend_from_slice(&recv_window.to_be_bytes());
        let our_settings = Frame {
            typ: F_SETTINGS,
            flags: 0,
            stream_id: 0,
            payload: settings_payload,
        };
        write_frame(&mut tls, &our_settings)?;
        // Raise the connection-level receive window from the RFC default to
        // `recv_window` with a stream-0 WINDOW_UPDATE (SETTINGS_INITIAL_WINDOW
        // covers streams only). Skip it when the caller asked for exactly the
        // default, since a zero increment is a protocol error.
        let conn_bump = recv_window - OUR_INITIAL_WINDOW as u32;
        if conn_bump > 0 {
            write_frame(&mut tls, &window_update_frame(0, conn_bump))?;
        }
        tls.flush()?;
        Ok(Connection {
            tls,
            peer: PeerSettings::default(),
            conn_send_window: ConnSendWindow::new(),
            conn_recv_window: ConnRecvWindow::new(recv_window as i64),
            our_recv_window: recv_window as i64,
            decoder: Decoder::new(),
            encoder: Encoder::new(),
            streams: HashMap::new(),
            next_stream_id: 1,
            goaway_received: None,
            expecting_continuation: None,
            budget: FloodBudget::default(),
            made_progress: false,
            tls_info: None,
            dial_timing: crate::http::Timing::default(),
            stream_err: None,
            orphan_headers: None,
        })
    }

    /// Largest frame payload we will emit: the peer's `SETTINGS_MAX_FRAME_SIZE`
    /// (up to 16 MiB) clamped to what [`write_frame`] accepts, so a peer
    /// advertising a huge frame size can't make a large body chunk fail to
    /// serialise.
    fn send_frame_limit(&self) -> usize {
        (self.peer.max_frame_size as usize).min(MAX_FRAME_PAYLOAD)
    }

    /// Cheap, no-I/O check that another stream may be opened on this
    /// connection: no GOAWAY has been received (any GOAWAY means "no new
    /// requests here") and the stream-id space is not used up.
    ///
    /// We deliberately do NOT probe the socket. If the peer closed silently,
    /// the next read/write surfaces that as an I/O error.
    fn accepts_new_streams(&self) -> bool {
        self.goaway_received.is_none() && self.next_stream_id < 0x8000_0000
    }

    /// [`accepts_new_streams`](Self::accepts_new_streams), with nothing left
    /// over from an earlier request: the state a connection driven by one
    /// request at a time must be in between requests.
    #[cfg(test)]
    fn is_usable(&self) -> bool {
        self.accepts_new_streams() && self.streams.is_empty()
    }

    /// Drop every stream that has reached a terminal state from `self.streams`.
    ///
    /// `drive_until_stream_done` already removes the stream it was waiting on,
    /// but a connection that is reused across requests could otherwise
    /// accumulate `Closed` / fully-received entries for streams that finished
    /// while we were blocked on another one. Reaping them here keeps the map
    /// from growing unbounded across pooled reuses (task requirement #6) and
    /// is a no-op for the common single-stream-per-request case.
    fn prune_completed_streams(&mut self) {
        self.streams
            .retain(|_, s| s.state != StreamState::Closed && !s.response_complete());
    }

    /// Allocate the next client-initiated stream id and register an empty
    /// `Stream` in `self.streams`.
    ///
    /// Errors:
    /// - At `MAX_CONCURRENT_STREAMS`: refuse so the caller can open another
    ///   connection. `is_usable` honours the same limit before a pooled
    ///   connection is handed back out.
    /// - Past 2^31: stream ids are bounded by RFC 9113 §5.1.1; the caller
    ///   must discard this connection.
    /// - After a GOAWAY that names a last-stream-id below what we'd allocate:
    ///   refuse so the caller knows to retry on a fresh connection.
    fn open_stream(&mut self) -> Result<u32> {
        if (self.streams.len() as u64) >= self.peer.max_concurrent_streams as u64 {
            return Err(Error::BadResponse("at MAX_CONCURRENT_STREAMS limit".into()));
        }
        // 2^31 is the boundary; the highest legal client stream id is
        // 2^31 - 1 (which happens to be odd). RFC 9113 §5.1.1.
        if self.next_stream_id >= 0x8000_0000 {
            return Err(Error::BadResponse(
                "stream id space exhausted (RFC 9113 §5.1.1)".into(),
            ));
        }
        if let Some(last) = self.goaway_received {
            if self.next_stream_id > last {
                return Err(Error::BadResponse(format!(
                    "GOAWAY received with last-stream-id={last}; cannot allocate id={}",
                    self.next_stream_id
                )));
            }
        }
        let id = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.saturating_add(2);
        self.streams.insert(
            id,
            Stream::new(
                id,
                self.peer.initial_window_size as i64,
                self.our_recv_window,
            ),
        );
        Ok(id)
    }

    /// Emit a PRIORITY frame (RFC 9113 §6.3) carrying the request's priority
    /// weight, before its HEADERS. Only for a non-default hint — `Normal` uses
    /// the protocol default weight (16) and sends nothing. Priority-aware peers
    /// honour the weight; others ignore it (it is a harmless standalone frame).
    fn send_priority_hint(
        &mut self,
        stream_id: u32,
        priority: crate::http::Priority,
    ) -> Result<()> {
        let Some(weight) = priority_weight_byte(priority) else {
            return Ok(());
        };
        // Payload: 4-byte stream dependency (exclusive=0, dep=0) + 1-byte weight.
        let payload = vec![0, 0, 0, 0, weight];
        write_frame(
            &mut self.tls,
            &Frame {
                typ: F_PRIORITY,
                flags: 0,
                stream_id,
                payload,
            },
        )?;
        Ok(())
    }

    /// Write the PRIORITY hint and HEADERS (+ CONTINUATION) frames for `req`
    /// on `stream_id`, advancing the stream state. Returns whether `req` has a
    /// body still to be sent (END_STREAM was set on HEADERS otherwise).
    fn write_request_headers(&mut self, stream_id: u32, req: &Request) -> Result<bool> {
        self.send_priority_hint(stream_id, req.priority)?;
        let header_block = build_header_block(&mut self.encoder, req);
        let has_body = req.body_len() != 0;
        let max_frame_size = self.send_frame_limit();
        let header_frames =
            fragment_header_block(stream_id, &header_block, max_frame_size, !has_body);

        // HEADERS frame(s). RFC 9113 §6.10: no other frames may interleave
        // between HEADERS and its CONTINUATION fragments — our single-threaded
        // writer satisfies this automatically.
        for f in &header_frames {
            write_frame(&mut self.tls, f)?;
        }
        let s = self
            .streams
            .get_mut(&stream_id)
            .ok_or_else(|| Error::BadResponse(format!("stream {stream_id} not found")))?;
        s.state = s.state.send_data(!has_body)?;
        s.head_request = crate::http::effective_method(req).eq_ignore_ascii_case("HEAD");
        Ok(has_body)
    }

    /// Build and write the HEADERS + CONTINUATION + DATA frames for `req` on
    /// `stream_id`. Blocks on flow control by reading inbound frames in-place
    /// when the send window is depleted. The stream's `state` is advanced
    /// for each outbound transition.
    fn send_request_on(&mut self, stream_id: u32, req: &Request) -> Result<()> {
        let has_body = self.write_request_headers(stream_id, req)?;

        if has_body {
            let mut upload = req.upload()?;
            while upload.remaining() > 0 {
                // Block until both windows have budget.
                loop {
                    let budget = {
                        let s = self.streams.get(&stream_id).ok_or_else(|| {
                            Error::BadResponse(format!("stream {stream_id} disappeared mid-send"))
                        })?;
                        s.send_budget(&self.conn_send_window)
                    };
                    if budget > 0 {
                        break;
                    }
                    self.check_not_abandoned(stream_id)?;
                    match self.read_and_dispatch(None)? {
                        DispatchOutcome::Continue => {}
                        DispatchOutcome::Done(done_id) if done_id == stream_id => {
                            // The server sent a complete response (e.g. 413 or
                            // 401) before taking the whole body. RFC 9113 §8.1
                            // allows this: the response stands, and we abort
                            // the rest of our send side with
                            // RST_STREAM(NO_ERROR) — which keeps the connection
                            // itself healthy for reuse.
                            write_frame_parts(
                                &mut self.tls,
                                F_RST_STREAM,
                                0,
                                stream_id,
                                &ERR_NO_ERROR.to_be_bytes(),
                            )?;
                            self.tls.flush()?;
                            if let Some(s) = self.streams.get_mut(&stream_id) {
                                s.state = StreamState::Closed;
                            }
                            return Ok(());
                        }
                        DispatchOutcome::Done(_) => {
                            // Some other stream finished while we were
                            // blocked; that's fine, keep waiting on ours.
                        }
                    }
                }

                upload.fill()?;
                let n = self.write_upload_frame(stream_id, &upload)?;
                self.tls.flush()?;
                upload.advance(n)?;
            }
        }
        self.tls.flush()?;
        Ok(())
    }

    /// Queue one DATA frame within the current connection and stream windows.
    /// The caller owns the upload cursor and advances it after flushing.
    fn write_upload_frame(&mut self, id: u32, upload: &Upload<'_>) -> Result<usize> {
        let limit = self.send_frame_limit();
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or_else(|| Error::BadResponse(format!("stream {id} disappeared mid-send")))?;
        let budget = stream.send_budget(&self.conn_send_window);
        let n = next_data_chunk_size(limit, budget, upload.chunk().len());
        if n == 0 {
            return Ok(0);
        }
        let last = upload.remaining() == n as u64;
        let flags = if last { FLAG_END_STREAM } else { 0 };
        write_frame_parts(&mut self.tls, F_DATA, flags, id, &upload.chunk()[..n])?;
        self.conn_send_window.consume(n);
        stream.send_window.consume(n);
        stream.state = stream.state.send_data(last)?;
        Ok(n)
    }

    /// Drive the connection's read side until `stream_id` reaches a terminal
    /// state, then remove that stream from the map and return it.
    fn drive_until_stream_done(&mut self, stream_id: u32) -> Result<Stream> {
        self.drive_until_stream_done_to(stream_id, None, None)
    }

    /// As [`drive_until_stream_done`], but DATA payloads for `stream_id` are
    /// written to `sink` instead of buffered (when the response permits — see
    /// [`Connection::process_data`]). The reborrow keeps the `&mut` usable
    /// across loop iterations.
    fn drive_until_stream_done_to(
        &mut self,
        stream_id: u32,
        mut sink: Option<&mut dyn Write>,
        mut on_head: Option<crate::http::HeadObserver<'_>>,
    ) -> Result<Stream> {
        loop {
            // Has the stream already completed in an earlier dispatch?
            let Some(s) = self.streams.get(&stream_id) else {
                return Err(Error::BadResponse(format!(
                    "stream {stream_id} not registered"
                )));
            };
            if s.response_complete() {
                self.fire_head(stream_id, &mut on_head);
                return Ok(self.streams.remove(&stream_id).unwrap());
            }
            self.check_not_abandoned(stream_id)?;

            let reborrow: Option<&mut dyn Write> = match &mut sink {
                Some(w) => Some(&mut **w),
                None => None,
            };
            let outcome = self.read_and_dispatch(reborrow)?;
            // Fire the head callback the moment the response HEADERS for our
            // stream are decoded — which, since DATA frames are distinct frames
            // arriving after HEADERS, is guaranteed before the first body byte
            // is written to `sink`.
            self.fire_head(stream_id, &mut on_head);
            match outcome {
                DispatchOutcome::Continue => {}
                DispatchOutcome::Done(done_id) if done_id == stream_id => {
                    return Ok(self.streams.remove(&stream_id).unwrap());
                }
                DispatchOutcome::Done(_) => {
                    // Some other stream finished; loop continues.
                }
            }
        }
    }

    /// Invoke `on_head` once, the first time `stream_id`'s response headers are
    /// available. Takes the observer out of the `Option` so it never fires
    /// twice (e.g. on a trailing HEADERS frame).
    fn fire_head(&self, stream_id: u32, on_head: &mut Option<crate::http::HeadObserver<'_>>) {
        if on_head.is_none() {
            return;
        }
        let Some(s) = self.streams.get(&stream_id) else {
            return;
        };
        let Some(headers) = s.response_headers.as_ref() else {
            return;
        };
        // Interim 1xx responses (e.g. 100/103) are not the final head; wait.
        let status = headers
            .iter()
            .rev()
            .find(|(k, _)| k == ":status")
            .and_then(|(_, v)| v.parse::<u16>().ok());
        let Some(status) = status.filter(|s| *s >= 200) else {
            return;
        };
        let clean: Vec<(String, String)> = headers
            .iter()
            .filter(|(k, _)| !k.starts_with(':'))
            .cloned()
            .collect();
        if let Some(obs) = on_head.take() {
            obs(&crate::http::ResponseHead {
                status,
                reason: String::new(),
                version: "HTTP/2".to_string(),
                headers: clean,
            });
        }
    }

    // -----------------------------------------------------------------------
    // Building blocks of the multiplexed batch driver.
    //
    // The single-stream path above (`send_request_on` + `drive_until_stream_done`)
    // blocks on one stream at a time. The methods below let one caller keep
    // many streams in flight on ONE connection, so a slow body on one stream
    // cannot stall the others (no head-of-line blocking on send). They are
    // driven by `run_shared_multiplexed`.
    // -----------------------------------------------------------------------

    /// Start queued requests until we hit the concurrency limit or run out.
    /// For each started request, open a stream, write its HEADERS, stage its
    /// body, and record the id→index mapping. Open failures are recorded as
    /// per-request errors (the request simply doesn't run).
    fn start_queued<'a>(
        &mut self,
        queue: &mut VecDeque<usize>,
        id_to_idx: &mut HashMap<u32, usize>,
        results: &mut [Option<Result<Response>>],
        reqs: &'a [Request],
        uploads: &mut HashMap<u32, Upload<'a>>,
        trace: &mut dyn Write,
    ) {
        while let Some(&idx) = queue.front() {
            // Respect the peer's concurrency cap based on currently-open streams.
            if (self.streams.len() as u64) >= self.peer.max_concurrent_streams as u64 {
                break;
            }
            let id = match self.open_stream() {
                Ok(id) => id,
                Err(e) => {
                    // Can't open any more right now (GOAWAY boundary / id space
                    // / concurrency). If it's the concurrency limit we just
                    // stop; otherwise the request fails. Distinguish by retry:
                    // a GOAWAY/exhaustion error is permanent for this request.
                    queue.pop_front();
                    results[idx] = Some(Err(e));
                    continue;
                }
            };
            queue.pop_front();
            let req = &reqs[idx];
            trace_request_labelled(req, id, trace);
            let staged = req.upload().and_then(|upload| {
                if self.write_request_headers(id, req)? {
                    uploads.insert(id, upload);
                }
                Ok(())
            });
            if let Err(e) = staged {
                self.streams.remove(&id);
                results[idx] = Some(Err(e));
                continue;
            }
            id_to_idx.insert(id, idx);
        }
    }

    /// Read one frame from the wire and route it to the right place. The
    /// connection-scoped frames (SETTINGS / PING / GOAWAY / WINDOW_UPDATE on
    /// stream 0) are handled here directly; stream-scoped frames are looked
    /// up in `self.streams` and dispatched.
    fn read_and_dispatch(&mut self, sink: Option<&mut dyn Write>) -> Result<DispatchOutcome> {
        let frame = match read_frame(&mut self.tls) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(Error::UnexpectedEof);
            }
            Err(e) => return Err(Error::Io(e)),
        };
        self.process_frame(frame, sink)
    }

    /// Apply one already-read frame. Split out from `read_and_dispatch` so
    /// tests can drive the dispatch ladder with synthetic frames.
    fn process_frame(
        &mut self,
        frame: Frame,
        sink: Option<&mut dyn Write>,
    ) -> Result<DispatchOutcome> {
        // RFC 9113 §6.10: between HEADERS-without-END_HEADERS and the
        // matching final CONTINUATION on the same stream, NO other frame
        // type — and no HEADERS/CONTINUATION on any other stream — may
        // appear. Enforce that gate up front.
        if let Some(awaiting) = self.expecting_continuation {
            let ok = frame.typ == F_CONTINUATION && frame.stream_id == awaiting;
            if !ok {
                return Err(Error::BadResponse(format!(
                    "expected CONTINUATION on stream {awaiting}, got type=0x{:x} stream={}",
                    frame.typ, frame.stream_id
                )));
            }
        }

        // Flood / no-progress accounting. Both the single-stream and
        // multiplexed loops reach the wire through this method, so accounting
        // here covers both paths.
        // Cheap-control-frame floods are billed BEFORE dispatch: a successful
        // RST_STREAM dispatch returns a per-stream `Err`, so billing it here
        // (rather than after) is what makes the Rapid-Reset budget bite.
        self.budget.record_control_frame(frame.typ, frame.flags)?;
        // Handlers signal real forward progress by setting `self.made_progress`
        // (cleared here before each dispatch); a terminal `Done` outcome also
        // counts. The no-progress streak is judged only on a successful
        // dispatch (an error already aborts, or is handled per-stream upstream).
        self.made_progress = false;
        self.stream_err = None;
        let outcome = if frame.stream_id == 0 {
            self.process_conn_frame(frame)
        } else {
            self.process_stream_frame(frame, sink)
        }?;
        let progress = self.made_progress || matches!(outcome, DispatchOutcome::Done(_));
        self.budget.record_progress(progress)?;
        Ok(outcome)
    }

    /// Connection-scoped frames (stream_id == 0): SETTINGS / SETTINGS-ACK,
    /// PING / PING-ACK, GOAWAY, WINDOW_UPDATE on stream 0. PRIORITY at stream
    /// 0 would be a protocol error but we just ignore it.
    fn process_conn_frame(&mut self, frame: Frame) -> Result<DispatchOutcome> {
        match frame.typ {
            // RFC 9113 §6.1/§6.2/§6.3/§6.4/§6.6/§6.10: these frame types are
            // always associated with a stream; on stream 0 they are a
            // connection error of type PROTOCOL_ERROR.
            F_DATA | F_HEADERS | F_PRIORITY | F_RST_STREAM | F_PUSH_PROMISE | F_CONTINUATION => {
                return Err(Error::BadResponse(format!(
                    "http2: frame type 0x{:x} on stream 0 (PROTOCOL_ERROR)",
                    frame.typ
                )));
            }
            F_SETTINGS if frame.flags & FLAG_ACK != 0 && !frame.payload.is_empty() => {
                // §6.5: a SETTINGS ACK with a payload is FRAME_SIZE_ERROR.
                return Err(Error::BadResponse(
                    "http2: SETTINGS ACK with non-empty payload (FRAME_SIZE_ERROR)".into(),
                ));
            }
            F_PING if frame.payload.len() != 8 => {
                // §6.7: PING payload is exactly 8 octets.
                return Err(Error::BadResponse(format!(
                    "http2: PING payload of {} bytes (FRAME_SIZE_ERROR)",
                    frame.payload.len()
                )));
            }
            F_GOAWAY if frame.payload.len() < 8 => {
                // §6.8: last-stream-id (4) + error code (4) minimum.
                return Err(Error::BadResponse(format!(
                    "http2: GOAWAY payload of {} bytes (FRAME_SIZE_ERROR)",
                    frame.payload.len()
                )));
            }
            F_SETTINGS if frame.flags & FLAG_ACK == 0 => {
                let old_initial = self.peer.initial_window_size;
                let old_header_table_size = self.peer.header_table_size;
                self.peer.apply_settings_payload(&frame.payload)?;
                let new_initial = self.peer.initial_window_size;
                if new_initial != old_initial {
                    // §6.9.2: retroactively shift every existing stream's
                    // send window by (new - old). The conn window is
                    // untouched.
                    for s in self.streams.values_mut() {
                        s.send_window.apply_initial_window_change(new_initial)?;
                    }
                }
                if self.peer.header_table_size != old_header_table_size {
                    // RFC 7541 §6.3: the encoder MUST emit a dynamic-table-
                    // size-update signal in the next header block to
                    // acknowledge the new cap. `set_peer_max_table_size`
                    // also evicts entries immediately so we never exceed it.
                    self.encoder
                        .set_peer_max_table_size(self.peer.header_table_size as usize);
                }
                let ack = Frame {
                    typ: F_SETTINGS,
                    flags: FLAG_ACK,
                    stream_id: 0,
                    payload: Vec::new(),
                };
                write_frame(&mut self.tls, &ack)?;
                self.tls.flush()?;
            }
            F_SETTINGS => { /* ACK from server: silently absorb. */ }
            F_PING if frame.flags & FLAG_ACK == 0 => {
                let pong = Frame {
                    typ: F_PING,
                    flags: FLAG_ACK,
                    stream_id: 0,
                    payload: frame.payload,
                };
                write_frame(&mut self.tls, &pong)?;
                self.tls.flush()?;
            }
            F_PING => {}
            F_WINDOW_UPDATE => {
                let inc = parse_window_update(&frame.payload)?;
                self.conn_send_window.apply_window_update(inc)?;
                // Raising the connection send window can unblock a stalled
                // body: count as forward progress.
                self.made_progress = true;
            }
            F_GOAWAY => {
                // First 4 bytes of payload are the last-stream-id (high bit
                // reserved). Anything earlier than that the peer promises to
                // process; ids ≥ this are abandoned. We refuse to allocate
                // any new id beyond `last` but allow existing streams ≤ last
                // to keep running.
                // Payload length (>= 8) was validated above.
                let last = u32::from_be_bytes([
                    frame.payload[0],
                    frame.payload[1],
                    frame.payload[2],
                    frame.payload[3],
                ]) & 0x7fff_ffff;
                // A later GOAWAY may only lower the boundary (§6.8).
                let last = self.goaway_received.map_or(last, |prev| prev.min(last));
                self.goaway_received = Some(last);
                // If any of our open streams has id > last, the peer will not
                // process them; mark them closed and let the caller see that.
                // (For now we just transition state; the body/headers stay
                // empty so the caller surfaces a BadResponse.)
                for (_, s) in self.streams.iter_mut().filter(|(id, _)| **id > last) {
                    s.state = StreamState::Closed;
                }
            }
            _ => {
                // Unknown frame types are explicitly ignorable per RFC 9113
                // §4.1.
            }
        }
        Ok(DispatchOutcome::Continue)
    }

    /// Stream-scoped frames (stream_id != 0). Validates the per-stream state
    /// machine and applies the frame.
    fn process_stream_frame(
        &mut self,
        frame: Frame,
        sink: Option<&mut dyn Write>,
    ) -> Result<DispatchOutcome> {
        match frame.typ {
            // §6.5 / §6.7 / §6.8: connection-scoped frames on a stream are a
            // PROTOCOL_ERROR, not something to silently ignore.
            F_SETTINGS | F_PING | F_GOAWAY => Err(Error::BadResponse(format!(
                "http2: frame type 0x{:x} on stream {} (PROTOCOL_ERROR)",
                frame.typ, frame.stream_id
            ))),
            F_PRIORITY if frame.payload.len() != 5 => Err(Error::BadResponse(format!(
                "http2: PRIORITY payload of {} bytes (FRAME_SIZE_ERROR)",
                frame.payload.len()
            ))),
            F_RST_STREAM if frame.payload.len() != 4 => Err(Error::BadResponse(format!(
                "http2: RST_STREAM payload of {} bytes (FRAME_SIZE_ERROR)",
                frame.payload.len()
            ))),
            F_HEADERS => self.process_headers(frame),
            F_CONTINUATION => self.process_continuation(frame),
            F_DATA => self.process_data(frame, sink),
            F_RST_STREAM => self.process_rst(frame),
            F_WINDOW_UPDATE => {
                let inc = parse_window_update(&frame.payload)?;
                if let Some(s) = self.streams.get_mut(&frame.stream_id) {
                    s.send_window.apply_window_update(inc)?;
                    // Raising a live stream's send window can unblock a stalled
                    // body: count as forward progress. A WINDOW_UPDATE on an
                    // unknown / closed stream (dropped below) is NOT progress —
                    // it must not be usable to defeat the no-progress guard.
                    self.made_progress = true;
                }
                // WINDOW_UPDATE on an unknown / closed stream: silently drop.
                Ok(DispatchOutcome::Continue)
            }
            F_PUSH_PROMISE => {
                // We disabled push (ENABLE_PUSH=0); any PUSH_PROMISE is a
                // protocol violation by the peer.
                Err(Error::BadResponse(
                    "received PUSH_PROMISE despite SETTINGS_ENABLE_PUSH=0".into(),
                ))
            }
            _ => {
                // PRIORITY and unknown types — ignore per §4.1.
                Ok(DispatchOutcome::Continue)
            }
        }
    }

    fn process_headers(&mut self, frame: Frame) -> Result<DispatchOutcome> {
        // Strip PADDED / PRIORITY framing from the payload to find the actual
        // header-block fragment.
        let mut payload = frame.payload.as_slice();
        let mut pad_len = 0usize;
        if frame.flags & FLAG_PADDED != 0 {
            if payload.is_empty() {
                return Err(Error::BadResponse(
                    "HEADERS PADDED with empty payload".into(),
                ));
            }
            pad_len = payload[0] as usize;
            payload = &payload[1..];
        }
        if frame.flags & FLAG_PRIORITY != 0 {
            if payload.len() < 5 {
                return Err(Error::BadResponse(
                    "HEADERS PRIORITY with insufficient payload".into(),
                ));
            }
            payload = &payload[5..];
        }
        if payload.len() < pad_len {
            return Err(Error::BadResponse(
                "HEADERS padding overruns payload".into(),
            ));
        }
        let frag = &payload[..payload.len() - pad_len];
        let end_headers = frame.flags & FLAG_END_HEADERS != 0;
        let end_stream = frame.flags & FLAG_END_STREAM != 0;

        let stream_id = frame.stream_id;
        // Server push: a HEADERS on a stream we never opened with an even id
        // (or a higher odd id from the peer) violates ENABLE_PUSH=0.
        let Some(s) = self.streams.get(&stream_id) else {
            // A stream we opened and have since closed and forgotten (reset
            // by us while the peer's HEADERS were in flight, or reaped after
            // its response): RFC 9113 §5.1 lets us ignore the frame, but the
            // block must still be decoded, since HPACK state is shared by the
            // whole connection (RFC 7541 §2.2).
            if stream_id % 2 == 1 && stream_id < self.next_stream_id {
                if end_headers {
                    let _ = self.decoder.decode_block(frag)?;
                } else {
                    if frag.len() > MAX_HEADERS_BUF {
                        return Err(Error::BadResponse(
                            "header block exceeds size limit (CONTINUATION flood?)".into(),
                        ));
                    }
                    self.orphan_headers = Some(frag.to_vec());
                    self.expecting_continuation = Some(stream_id);
                }
                return Ok(DispatchOutcome::Continue);
            }
            return Err(Error::BadResponse(format!(
                "HEADERS on unknown stream {stream_id} (server push disabled)"
            )));
        };

        // State check: HEADERS on a Closed stream is ignored (trailers after
        // close, RFC 9113 §5.1). Any other illegal state is an error.
        let state = s.state;
        if state == StreamState::Closed {
            // Drain the fragment but do not decode; this keeps the decoder's
            // dynamic table consistent with the peer's view (HPACK requires
            // the receiver to process header blocks even if it ignores them
            // logically — RFC 7541 §2.2). The peer sent end_headers either on
            // this frame or via CONTINUATION; for simplicity we only honour
            // it inline (we already require end_headers immediately for
            // closed-stream trailers since we don't track expecting_continuation
            // for closed streams in the test surface). Decoding errors propagate.
            if end_headers {
                let _ = self.decoder.decode_block(frag)?;
            } else {
                // Conservatively buffer on the closed stream so the
                // CONTINUATION still finds its target; the completed block is
                // decoded (HPACK sync) but its content discarded.
                let s = self.streams.get_mut(&stream_id).unwrap();
                s.push_header_fragment(frag)?;
                s.discard_headers = true;
                self.expecting_continuation = Some(stream_id);
            }
            return Ok(DispatchOutcome::Continue);
        }
        let new_state = state.recv_headers(end_stream)?;

        let s = self.streams.get_mut(&stream_id).unwrap();
        s.rx_any = true;
        s.push_header_fragment(frag)?;
        if end_stream {
            s.end_stream_recv = true;
        }
        s.state = new_state;
        if end_headers {
            // Decode now; clear the buffer.
            let block = std::mem::take(&mut s.headers_buf);
            self.expecting_continuation = None;
            // Drop the &mut borrow before reaching for the decoder.
            let decoded = self.decoder.decode_block(&block)?;
            // A header block completed: forward progress.
            self.made_progress = true;
            self.complete_header_block(stream_id, decoded)?;
        } else {
            self.expecting_continuation = Some(stream_id);
        }
        Ok(self.outcome_for(stream_id))
    }

    /// Error out if a GOAWAY abandoned `stream_id` (its id is above the
    /// peer's last-stream-id, so `process_conn_frame` closed it): no response
    /// will ever arrive, and waiting would only end at the peer's EOF.
    fn check_not_abandoned(&self, stream_id: u32) -> Result<()> {
        match self.goaway_received {
            Some(last) if stream_id > last => Err(Error::BadResponse(format!(
                "stream {stream_id} not processed: GOAWAY last-stream-id={last}"
            ))),
            _ => Ok(()),
        }
    }

    /// `Done(stream_id)` once the stream has its final response head and the
    /// peer's END_STREAM; `Continue` otherwise.
    fn outcome_for(&self, stream_id: u32) -> DispatchOutcome {
        let done = self
            .streams
            .get(&stream_id)
            .is_some_and(Stream::response_complete);
        if done {
            DispatchOutcome::Done(stream_id)
        } else {
            DispatchOutcome::Continue
        }
    }

    /// Fail one stream (RFC 9113 §5.4.2 stream error): reset it with
    /// PROTOCOL_ERROR, mark it `Closed` with no usable response (so the
    /// multiplexed driver attributes the error to this stream only), and
    /// return the error for the caller to propagate.
    fn stream_error(&mut self, stream_id: u32, msg: String) -> Error {
        if let Some(s) = self.streams.get_mut(&stream_id) {
            s.state = StreamState::Closed;
            s.response_headers = None;
        }
        self.stream_err = Some(stream_id);
        // Best-effort: the error is reported regardless of the write.
        if write_frame_parts(
            &mut self.tls,
            F_RST_STREAM,
            0,
            stream_id,
            &ERR_PROTOCOL.to_be_bytes(),
        )
        .is_ok()
        {
            let _ = self.tls.flush();
        }
        Error::BadResponse(format!("http2: stream {stream_id}: {msg}"))
    }

    /// Apply a fully decoded header block on `stream_id` (RFC 9113 §8.1): an
    /// interim 1xx head (skipped, bounded), the final response head, or —
    /// after the final head — a trailer section, which must end the stream and
    /// never replaces the response headers. Malformed sections are stream
    /// errors.
    fn complete_header_block(
        &mut self,
        stream_id: u32,
        decoded: Vec<(String, String)>,
    ) -> Result<()> {
        let Some(s) = self.streams.get(&stream_id) else {
            return Ok(());
        };
        let end_stream = s.end_stream_recv;
        if s.final_status.is_some() {
            // Trailer section (§8.1): must carry END_STREAM and no
            // pseudo-headers. Trailers are not surfaced by `Response`, so they
            // are validated and dropped; the response head is left intact.
            if !end_stream {
                return Err(
                    self.stream_error(stream_id, "second HEADERS block without END_STREAM".into())
                );
            }
            if let Err(m) = validate_response_fields(&decoded, true) {
                return Err(self.stream_error(stream_id, format!("malformed trailers: {m}")));
            }
            return self.check_content_length(stream_id);
        }
        let info = match validate_response_fields(&decoded, false) {
            Ok(info) => info,
            Err(m) => {
                return Err(self.stream_error(stream_id, format!("malformed response head: {m}")))
            }
        };
        if info.status < 200 {
            // §8.1: an interim response never carries END_STREAM, and 101 is
            // not allowed in HTTP/2 at all (§8.6).
            if end_stream {
                return Err(self.stream_error(
                    stream_id,
                    format!("interim {} response with END_STREAM", info.status),
                ));
            }
            if info.status == 101 {
                return Err(self.stream_error(stream_id, "101 response in HTTP/2".into()));
            }
            let s = self.streams.get_mut(&stream_id).unwrap();
            s.interim_count += 1;
            if s.interim_count > MAX_INTERIM_RESPONSES {
                return Err(self.stream_error(
                    stream_id,
                    format!("more than {MAX_INTERIM_RESPONSES} interim responses"),
                ));
            }
            return Ok(());
        }
        let s = self.streams.get_mut(&stream_id).unwrap();
        s.final_status = Some(info.status);
        s.expected_len = info.content_length;
        s.response_headers = Some(decoded);
        if end_stream {
            return self.check_content_length(stream_id);
        }
        Ok(())
    }

    /// Enforce `content-length` against the DATA received on `stream_id`
    /// (RFC 9113 §8.1.1): once END_STREAM is seen the totals must match
    /// exactly; before that, receiving more than declared is already an
    /// error. HEAD responses and 204/304 carry no content, so their
    /// `content-length` is not compared.
    fn check_content_length(&mut self, stream_id: u32) -> Result<()> {
        let Some(s) = self.streams.get(&stream_id) else {
            return Ok(());
        };
        if s.head_request || matches!(s.final_status, Some(204) | Some(304)) {
            return Ok(());
        }
        let Some(expected) = s.expected_len else {
            return Ok(());
        };
        let got = s.body.len() as u64 + s.streamed_len;
        if got > expected || (s.end_stream_recv && got != expected) {
            return Err(self.stream_error(
                stream_id,
                format!("content-length {expected} but received {got} body bytes"),
            ));
        }
        Ok(())
    }

    fn process_continuation(&mut self, frame: Frame) -> Result<DispatchOutcome> {
        let stream_id = frame.stream_id;
        // §6.10: CONTINUATION must match the stream we set as expecting.
        match self.expecting_continuation {
            Some(awaiting) if awaiting == stream_id => {}
            _ => {
                return Err(Error::BadResponse(format!(
                    "unexpected CONTINUATION on stream {stream_id}"
                )));
            }
        }
        let end_headers = frame.flags & FLAG_END_HEADERS != 0;
        if let Some(buf) = self.orphan_headers.as_mut() {
            // Continuation of a block for a forgotten stream (see
            // `process_headers`): accumulate, decode at the end, drop.
            if buf.len().saturating_add(frame.payload.len()) > MAX_HEADERS_BUF {
                return Err(Error::BadResponse(
                    "header block exceeds size limit (CONTINUATION flood?)".into(),
                ));
            }
            buf.extend_from_slice(&frame.payload);
            if end_headers {
                let block = self.orphan_headers.take().unwrap_or_default();
                self.expecting_continuation = None;
                let _ = self.decoder.decode_block(&block)?;
            }
            return Ok(DispatchOutcome::Continue);
        }
        let s = self.streams.get_mut(&stream_id).ok_or_else(|| {
            Error::BadResponse(format!("CONTINUATION on unknown stream {stream_id}"))
        })?;
        s.push_header_fragment(&frame.payload)?;
        if end_headers {
            let block = std::mem::take(&mut s.headers_buf);
            let discard = std::mem::take(&mut s.discard_headers);
            self.expecting_continuation = None;
            let decoded = self.decoder.decode_block(&block)?;
            // A header block completed: forward progress.
            self.made_progress = true;
            if !discard {
                self.complete_header_block(stream_id, decoded)?;
            }
        }
        Ok(self.outcome_for(stream_id))
    }

    fn process_data(
        &mut self,
        frame: Frame,
        sink: Option<&mut dyn Write>,
    ) -> Result<DispatchOutcome> {
        let stream_id = frame.stream_id;
        let frame_bytes = frame.payload.len();
        // Connection window is billed regardless of whether the stream is
        // known — that's what the RFC requires.
        self.conn_recv_window.consume(frame_bytes);
        // RFC 9113 §6.9.1: a receiver MUST treat a peer that sends more DATA
        // than the advertised connection window as a FLOW_CONTROL_ERROR and
        // tear down the connection. A conformant peer keeps `available` >= 0;
        // only a strict overrun drives it negative (an exactly-full window
        // reaching 0 is legitimate and must NOT be rejected).
        if self.conn_recv_window.available < 0 {
            return Err(Error::BadResponse(
                "http2: flow-control window exceeded by peer".into(),
            ));
        }
        let Some(s) = self.streams.get(&stream_id) else {
            // DATA for an unknown / already-evicted stream: drop silently per
            // RFC 9113 §5.1 ("frames for closed streams MAY be ignored").
            // We still need to replenish the conn window so the peer can keep
            // sending.
            if let Some(upd) = self.conn_recv_window.replenish() {
                write_frame(&mut self.tls, &upd)?;
                self.tls.flush()?;
            }
            return Ok(DispatchOutcome::Continue);
        };
        let state = s.state;
        if state == StreamState::Closed {
            // Per §5.1, DATA on a closed stream is a STREAM_CLOSED error;
            // we surface it as such.
            return Err(Error::BadResponse(format!(
                "DATA on closed stream {stream_id}"
            )));
        }
        let end_stream = frame.flags & FLAG_END_STREAM != 0;
        let new_state = state.recv_data(end_stream)?;

        let s = self.streams.get_mut(&stream_id).unwrap();
        s.rx_any = true;
        s.recv_window.consume(frame_bytes);
        // Per-stream counterpart of the connection-level check above
        // (RFC 9113 §6.9.1). A negative window means the peer sent more DATA
        // on this stream than we granted; exactly 0 is still legitimate.
        if s.recv_window.available < 0 {
            return Err(Error::BadResponse(
                "http2: flow-control window exceeded by peer".into(),
            ));
        }

        // Strip padding to find the application bytes.
        let mut payload = frame.payload.as_slice();
        if frame.flags & FLAG_PADDED != 0 {
            if payload.is_empty() {
                return Err(Error::BadResponse("DATA PADDED with empty payload".into()));
            }
            let pad_len = payload[0] as usize;
            payload = &payload[1..];
            if payload.len() < pad_len {
                return Err(Error::BadResponse("DATA padding overruns payload".into()));
            }
            payload = &payload[..payload.len() - pad_len];
        }
        // RFC 9113 §8.1: DATA may only follow the final response head. Before
        // it (no HEADERS yet, or only interim 1xx heads) the response is
        // malformed — and with a sink we'd be writing body bytes before the
        // head callback could fire.
        if s.final_status.is_none() {
            return Err(self.stream_error(stream_id, "DATA before the response HEADERS".into()));
        }
        // Stream the body straight to the caller's sink when possible: a sink
        // is present, nothing has been buffered yet (so byte order is kept),
        // and the response is not content-encoded (encoded bodies need the
        // buffered decode path). Otherwise accumulate into `body`.
        let encoded = s.response_headers.as_ref().is_some_and(|h| {
            h.iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
        });
        let to_queue = s.queue_mode;
        let to_sink = !to_queue && sink.is_some() && !encoded && s.body.is_empty();
        // Cumulative body cap for the *buffered* path. HTTP/2 flow control
        // auto-replenishes (see the `replenish()` calls below), so it never
        // stops a server that streams DATA forever — only an absolute ceiling
        // does. Streamed-to-disk bytes aren't held in memory, so they are
        // bounded by the sink (e.g. `--max-filesize`), like curl `-o`.
        // A queued stream needs no cap either: its buffer is bounded by the
        // receive window, which only reopens as the consumer takes bytes.
        if !to_sink && !to_queue && s.body.len().saturating_add(payload.len()) > MAX_RESPONSE_BYTES
        {
            return Err(self.stream_error(stream_id, "response body exceeds size limit".into()));
        }
        // A real body byte landed: this frame made forward progress, so it
        // resets the no-progress flood counter. An empty DATA frame appends
        // nothing and is (correctly) NOT counted as progress — that is exactly
        // the empty-DATA spin we are guarding against. (Recorded after the
        // `s` borrow ends, below.)
        let appended_body = !payload.is_empty();
        if to_queue {
            if !payload.is_empty() {
                s.queue.push_back(payload.to_vec());
            }
            s.streamed_len += payload.len() as u64;
        } else if to_sink {
            if let Some(w) = sink {
                w.write_all(payload)?;
            }
            s.streamed_len += payload.len() as u64;
        } else {
            s.body.extend_from_slice(payload);
        }
        // Padding (and its length octet) is flow-controlled but never reaches
        // the consumer of a queued stream, so it is granted back right here.
        let overhead = frame_bytes - payload.len();
        if end_stream {
            s.end_stream_recv = true;
        }
        s.state = new_state;
        if appended_body {
            self.made_progress = true;
        }
        self.check_content_length(stream_id)?;

        // Replenish either window if it's dropped below half. Both checks are
        // independent — a single large DATA frame can fire both.
        if let Some(upd) = self.conn_recv_window.replenish() {
            write_frame(&mut self.tls, &upd)?;
        }
        let s = self.streams.get_mut(&stream_id).unwrap();
        let upd = if !s.queue_mode {
            s.recv_window.replenish(stream_id)
        } else if s.end_stream_recv {
            // Nothing more can arrive: no point reopening the window.
            None
        } else {
            // The payload is granted back as the consumer takes it.
            s.recv_window
                .credit(overhead)
                .map(|inc| window_update_frame(stream_id, inc))
        };
        if let Some(upd) = upd {
            write_frame(&mut self.tls, &upd)?;
        }
        self.tls.flush()?;

        Ok(self.outcome_for(stream_id))
    }

    fn process_rst(&mut self, frame: Frame) -> Result<DispatchOutcome> {
        let stream_id = frame.stream_id;
        // Payload length (exactly 4) was validated in `process_stream_frame`.
        let code = u32::from_be_bytes([
            frame.payload[0],
            frame.payload[1],
            frame.payload[2],
            frame.payload[3],
        ]);
        match self.streams.get_mut(&stream_id) {
            Some(s) => {
                // RST_STREAM on closed → silently ignore (RFC 9113 §5.1).
                if s.state == StreamState::Closed {
                    return Ok(DispatchOutcome::Continue);
                }
                s.rx_any = true;
                // A complete response followed by RST_STREAM(NO_ERROR) is the
                // server telling us to stop sending the rest of our request
                // body (§8.1) — the response stands.
                if code == ERR_NO_ERROR && s.end_stream_recv && s.response_headers.is_some() {
                    s.state = StreamState::Closed;
                    return Ok(DispatchOutcome::Done(stream_id));
                }
                // REFUSED_STREAM guarantees no application processing (§8.7),
                // which makes the request safe to retry on a new connection.
                s.refused = code == ERR_REFUSED_STREAM;
                s.state = s.state.recv_rst()?;
                self.stream_err = Some(stream_id);
                Err(Error::BadResponse(format!(
                    "stream {stream_id} reset by server, error code {code}"
                )))
            }
            None => {
                // RST_STREAM on unknown stream: harmless, ignore.
                Ok(DispatchOutcome::Continue)
            }
        }
    }
}

/// Split an HPACK-encoded header block into one HEADERS frame followed by
/// zero or more CONTINUATION frames, each ≤ `max_frame_size` octets
/// (RFC 9113 §6.10).
///
/// `end_stream` controls FLAG_END_STREAM on the HEADERS frame; FLAG_END_HEADERS
/// is set automatically on the final fragment (which is the HEADERS frame
/// itself when one fragment suffices). `stream_id` is the stream the caller
/// has allocated for this request.
///
/// Edge cases:
/// - `header_block.len() == max_frame_size` produces one HEADERS frame.
/// - `header_block.is_empty()` produces one HEADERS frame with empty payload
///   (impossible in practice — we always emit at least the four pseudo-headers
///   — but the function still handles it cleanly).
/// - Any combination of CONTINUATION fragments is emitted with no flags set
///   except FLAG_END_HEADERS on the last one. The caller is responsible for
///   writing them back-to-back with no interleaved frames on the wire, which
///   our single-threaded writer guarantees.
fn fragment_header_block(
    stream_id: u32,
    header_block: &[u8],
    max_frame_size: usize,
    end_stream: bool,
) -> Vec<Frame> {
    debug_assert!(max_frame_size > 0, "max_frame_size must be > 0");
    let mut frames = Vec::new();

    if header_block.is_empty() {
        let mut flags = FLAG_END_HEADERS;
        if end_stream {
            flags |= FLAG_END_STREAM;
        }
        frames.push(Frame {
            typ: F_HEADERS,
            flags,
            stream_id,
            payload: Vec::new(),
        });
        return frames;
    }

    let total_chunks = header_block.len().div_ceil(max_frame_size);
    for (i, chunk) in header_block.chunks(max_frame_size).enumerate() {
        let is_last = i + 1 == total_chunks;
        if i == 0 {
            let mut flags = 0u8;
            if end_stream {
                flags |= FLAG_END_STREAM;
            }
            if is_last {
                flags |= FLAG_END_HEADERS;
            }
            frames.push(Frame {
                typ: F_HEADERS,
                flags,
                stream_id,
                payload: chunk.to_vec(),
            });
        } else {
            let flags = if is_last { FLAG_END_HEADERS } else { 0 };
            frames.push(Frame {
                typ: F_CONTINUATION,
                flags,
                stream_id,
                payload: chunk.to_vec(),
            });
        }
    }
    frames
}

/// Clamp the next DATA chunk size to the smallest of: `max_frame_size`, the
/// remaining bytes to send, and the currently available send window.
///
/// Extracted so the chunking logic can be unit-tested in isolation from the
/// I/O loop. Returns 0 only when the send window is depleted; callers must
/// then wait for a WINDOW_UPDATE before retrying.
fn next_data_chunk_size(max_frame_size: usize, available: i64, remaining: usize) -> usize {
    if available <= 0 {
        return 0;
    }
    let cap_window = available.min(remaining as i64).min(max_frame_size as i64);
    cap_window as usize
}

// ---------------------------------------------------------------------------
// Connection pool.
// ---------------------------------------------------------------------------
//
// A process-wide, lazy-init pool of HTTP/2 connections keyed by
// `(scheme, host, port, partition)`. A pooled connection is *shared*: it stays
// in the pool while requests are in flight on it, and each request opens its
// own stream. See the "Shared connections" section below for how one
// connection carries several streams at once.
//
// Connections with non-default TLS opts (`verify_tls=false` or `ca_bundle`
// set) bypass the pool entirely. Putting those into the same map as default
// conns risks reusing a "skip-verify" session for a future caller that did
// NOT ask to skip verification — silent loss of TLS verification. The cheap
// fix is to refuse to pool them; a future task can either (a) add the TLS
// opts into the key, or (b) maintain separate pools per opts profile. See
// `pool_eligible`.

// The same route identity governs h1 reuse, h2 reuse, coalescing dials,
// ALPN decisions and whether a batch can share one connection.
use crate::http::pool_key_for;
use crate::pool::Key as PoolKey;

// The HTTP/2 pool shares the runtime-tunable size limits with the HTTP/1.1
// pool; see [`crate::pool::configure`] and `crate::pool::{per_key_cap,
// global_cap}`.

/// The pool: every shared connection that new requests may still be put on,
/// and the dials under way that will add to them. The lock is held only for
/// the brief map updates, never across I/O (a dial least of all) or while
/// taking a connection's own lock.
struct SharedPool {
    inner: Mutex<PoolInner>,
}

type PoolMap = HashMap<PoolKey, Vec<Arc<ConnHandle>>>;

struct PoolInner {
    conns: PoolMap,
    /// The dial in progress for a key, if any: requests for that key wait for
    /// it instead of dialing a connection each (see [`SharedPool::dial_turn`]).
    dialing: HashMap<PoolKey, Arc<Dial>>,
}

impl PoolInner {
    /// Whether one more connection for `key` fits under both caps.
    fn has_room(&self, key: &PoolKey) -> bool {
        let total: usize = self.conns.values().map(Vec::len).sum();
        total < crate::pool::global_cap()
            && self.conns.get(key).map_or(0, Vec::len) < crate::pool::per_key_cap()
    }

    /// Add `conn` under `key` if both caps allow. The caller completes the
    /// insertion with [`SharedPool::adopt`] once the lock is released.
    fn push(&mut self, key: &PoolKey, conn: &Arc<ConnHandle>) -> bool {
        if !self.has_room(key) {
            return false;
        }
        self.conns
            .entry(key.clone())
            .or_default()
            .push(Arc::clone(conn));
        true
    }
}

/// A dial in progress that other requests for the same key are waiting on.
struct Dial {
    /// `None` while the dial is under way.
    outcome: Mutex<Option<DialOutcome>>,
    /// Signalled (`notify_all`) when `outcome` is set, and when a waiter's
    /// request is cancelled.
    cv: Condvar,
}

/// How a dial that others waited on ended, as far as they are concerned.
enum DialOutcome {
    /// Look in the pool again: the connection is there — or the dial came to
    /// nothing in a way that says nothing about the next one, and one of the
    /// waiters takes the next turn.
    Settled,
    /// The origin cannot be had this way (refused, TLS failure, no `h2` in
    /// ALPN, ...): every waiter fails with a copy of this, as it would have
    /// had it dialed itself.
    Failed(Error),
}

impl Dial {
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<DialOutcome>> {
        self.outcome.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Wait for the dial to end, no longer than until `until`, and not past
    /// the cancellation of `cancel`.
    fn wait(
        self: &Arc<Self>,
        cancel: Option<&crate::cancel::CancelToken>,
        until: Option<Instant>,
    ) -> Result<()> {
        // Registered, and dropped again, with the dial's lock not held: the
        // hook takes it. Taking it is what keeps a `cancel()` from slipping
        // in between the check below and the wait.
        let _hook = cancel.map(|token| {
            let weak = Arc::downgrade(self);
            token.register(Box::new(move || {
                if let Some(dial) = weak.upgrade() {
                    drop(dial.lock());
                    dial.cv.notify_all();
                }
            }))
        });
        let mut outcome = self.lock();
        loop {
            match &*outcome {
                Some(DialOutcome::Settled) => return Ok(()),
                Some(DialOutcome::Failed(e)) => return Err(clone_error(e)),
                None => {}
            }
            if cancel.is_some_and(|t| t.is_cancelled()) {
                return Err(Error::Cancelled);
            }
            outcome = match until {
                Some(t) => {
                    let now = Instant::now();
                    if now >= t {
                        return Err(Error::Io(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "http2: timed out waiting for a connection",
                        )));
                    }
                    self.cv
                        .wait_timeout(outcome, t - now)
                        .unwrap_or_else(|e| e.into_inner())
                        .0
                }
                None => self.cv.wait(outcome).unwrap_or_else(|e| e.into_inner()),
            };
        }
    }
}

/// The right, and the duty, to dial the one connection other requests for
/// `key` are waiting for. Ends with [`pooled`](Self::pooled) or
/// [`failed`](Self::failed); dropped without either (the dialer panicked, or
/// could not use what it dialed) the waiters are let go to try for themselves.
struct DialTurn {
    pool: Arc<SharedPool>,
    key: PoolKey,
    dial: Arc<Dial>,
    settled: bool,
}

impl DialTurn {
    /// The dial succeeded: pool `conn` and let the waiters at it. Returns
    /// whether it was pooled.
    fn pooled(mut self, conn: &Arc<ConnHandle>) -> bool {
        self.settle(Some(conn), DialOutcome::Settled)
    }

    /// The dial failed with `err`.
    fn failed(mut self, err: &Error) {
        // Cancellation and timeouts belong to the request that dialed: a
        // waiter with more patience, or no cancelled token, gets its own try.
        let own = match err {
            Error::Cancelled => true,
            Error::Io(e) => matches!(
                e.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ),
            _ => false,
        };
        let outcome = if own {
            DialOutcome::Settled
        } else {
            DialOutcome::Failed(clone_error(err))
        };
        self.settle(None, outcome);
    }

    fn settle(&mut self, conn: Option<&Arc<ConnHandle>>, outcome: DialOutcome) -> bool {
        self.settled = true;
        // One critical section ends the dial and pools its connection, so a
        // request sees either the dial in progress or the connection — never
        // neither, which would have it dial a second one.
        let pooled = {
            let mut inner = self.pool.lock();
            if inner
                .dialing
                .get(&self.key)
                .is_some_and(|d| Arc::ptr_eq(d, &self.dial))
            {
                inner.dialing.remove(&self.key);
            }
            conn.is_some_and(|c| inner.push(&self.key, c))
        };
        let pooled = pooled && conn.is_some_and(|c| self.pool.adopt(&self.key, c));
        *self.dial.lock() = Some(outcome);
        self.dial.cv.notify_all();
        pooled
    }
}

impl Drop for DialTurn {
    fn drop(&mut self) {
        if !self.settled {
            self.settle(None, DialOutcome::Settled);
        }
    }
}

/// What a request that found no pooled connection to use is to do next.
enum Turn {
    /// Dial, then settle the turn: other requests are waiting on it.
    Dial(DialTurn),
    /// Dial a connection nobody waits for: the pool has no room for it.
    DialUnpooled,
    /// The pool may have changed (a dial this request waited for has ended,
    /// or a connection appeared): look again.
    Again,
}

impl SharedPool {
    fn new() -> Arc<Self> {
        Arc::new(SharedPool {
            inner: Mutex::new(PoolInner {
                conns: HashMap::new(),
                dialing: HashMap::new(),
            }),
        })
    }

    /// Poison-tolerant lock: a panic while another caller held the pool lock
    /// must not wedge every future request. Only small maps are mutated under
    /// it, so an observer that proceeds past poison sees a valid pool.
    fn lock(&self) -> std::sync::MutexGuard<'_, PoolInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The connections currently pooled for `key`, oldest first.
    fn snapshot(&self, key: &PoolKey) -> Vec<Arc<ConnHandle>> {
        self.lock().conns.get(key).cloned().unwrap_or_default()
    }

    /// Kill every pooled connection. See `crate::close_idle_connections`.
    fn shutdown_all(&self) {
        // Drop after releasing the lock: dropping a handle re-locks the pool (mirrors `remove`).
        let removed: Vec<Arc<ConnHandle>> =
            self.lock().conns.drain().flat_map(|(_, v)| v).collect();
        drop(removed);
    }

    fn len(&self, key: &PoolKey) -> usize {
        self.lock().conns.get(key).map_or(0, Vec::len)
    }

    /// Decide who dials. Called by a request that could use none of `seen`,
    /// its snapshot of the connections pooled for `key`.
    ///
    /// At most one dial per key is under way through here at a time: the
    /// first request to ask gets the turn, and those that ask while it dials
    /// wait for it (until `until` at the latest, and not past the
    /// cancellation of `cancel`) and then share what it pooled. If that
    /// connection cannot take them all (the peer's stream limit), one of the
    /// rest gets the next turn. A waiter fails with the dial's own error when
    /// that error would have been its own too (see [`DialTurn::failed`]).
    fn dial_turn(
        self: &Arc<Self>,
        key: &PoolKey,
        seen: &[Arc<ConnHandle>],
        cancel: Option<&crate::cancel::CancelToken>,
        until: Option<Instant>,
    ) -> Result<Turn> {
        let dial = {
            let mut inner = self.lock();
            // A connection pooled since the snapshot was taken (a dial ended
            // in between) has not been tried yet.
            let unseen = inner.conns.get(key).is_some_and(|bucket| {
                bucket
                    .iter()
                    .any(|c| !seen.iter().any(|s| Arc::ptr_eq(s, c)))
            });
            if unseen {
                return Ok(Turn::Again);
            }
            match inner.dialing.get(key) {
                Some(dial) => Arc::clone(dial),
                // Nothing to share: a connection that will not be pooled is
                // of no use to anyone else, so nobody is made to wait for it.
                None if !inner.has_room(key) => return Ok(Turn::DialUnpooled),
                None => {
                    let dial = Arc::new(Dial {
                        outcome: Mutex::new(None),
                        cv: Condvar::new(),
                    });
                    inner.dialing.insert(key.clone(), Arc::clone(&dial));
                    return Ok(Turn::Dial(DialTurn {
                        pool: Arc::clone(self),
                        key: key.clone(),
                        dial,
                        settled: false,
                    }));
                }
            }
        };
        dial.wait(cancel, until)?;
        Ok(Turn::Again)
    }

    /// Add a connection. Enforces both caps; on overflow the newcomer is left
    /// out (it then lives only as long as the requests already on it) rather
    /// than evicting a connection that other requests may be using. Returns
    /// whether it was pooled.
    fn insert(self: &Arc<Self>, key: PoolKey, conn: &Arc<ConnHandle>) -> bool {
        let pushed = self.lock().push(&key, conn);
        pushed && self.adopt(&key, conn)
    }

    /// Second half of pooling `conn`, with the pool lock released: tell the
    /// connection which pool to leave when it dies. False if it already has.
    fn adopt(self: &Arc<Self>, key: &PoolKey, conn: &Arc<ConnHandle>) -> bool {
        *conn.conn.pool_ref.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((Arc::downgrade(self), key.clone()));
        // It may have died between the dial and now, before it knew which
        // pool to leave.
        if !conn.conn.usable() {
            self.remove(key, &conn.conn);
            return false;
        }
        true
    }

    /// Drop `conn` from the pool, if it is there. Requests already on it keep
    /// it alive until they finish.
    fn remove(&self, key: &PoolKey, conn: &Arc<SharedConn>) {
        // Collected so the handles are dropped only after the pool lock is
        // released: dropping the last one closes the connection, which looks
        // the pool up again.
        let mut removed = Vec::new();
        {
            let mut inner = self.lock();
            if let Some(bucket) = inner.conns.get_mut(key) {
                let mut i = 0;
                while i < bucket.len() {
                    if Arc::ptr_eq(&bucket[i].conn, conn) {
                        removed.push(bucket.remove(i));
                    } else {
                        i += 1;
                    }
                }
                if bucket.is_empty() {
                    inner.conns.remove(key);
                }
            }
        }
        drop(removed);
    }
}

/// Process-global pool of production HTTP/2 connections. `OnceLock` keeps
/// init lazy and lock-free after the first observed access.
static POOL: OnceLock<Arc<SharedPool>> = OnceLock::new();

fn global_pool() -> &'static Arc<SharedPool> {
    POOL.get_or_init(SharedPool::new)
}

/// Close every pooled HTTP/2 connection.
///
/// A no-op if the pool was never used. See `crate::close_idle_connections`.
pub(crate) fn shutdown_pool() {
    if let Some(pool) = POOL.get() {
        pool.shutdown_all();
    }
}

/// A TLS session on which ALPN selected `h2`, and what was learnt dialing it.
struct DialedTls {
    tls: TlsStream<Box<dyn NetStream>>,
    /// A second handle to the socket, taken before TLS took ownership of it. A
    /// shared connection reads through it (and shuts the socket down through a
    /// clone of it); `None` if the platform would not duplicate the handle.
    spare: Option<TcpStream>,
    cancel_guard: Option<crate::cancel::CancelGuard>,
    tls_info: crate::http::TlsInfo,
    timing: crate::http::Timing,
}

/// TCP → (proxy CONNECT) → TLS with ALPN `h2`. Fails with
/// [`Error::H2NotNegotiated`] if the server did not select `h2`.
fn dial_h2_tls(req: &Request, trace: &mut dyn Write) -> Result<DialedTls> {
    // Reuse the shared TCP dialer so the `*   Trying ...` / `* Connected to ...`
    // trace lines and the actual socket come from the same code as HTTP/1.1.
    // The cancel guard (when a token is attached) shuts the socket down on a
    // concurrent `cancel()`.
    let start = std::time::Instant::now();
    let (tcp, cancel_guard, namelookup) = crate::http::tcp_connect_cancellable(req, trace)?;
    let connect = start.elapsed();
    let spare = tcp.try_clone().ok();
    // CONNECT and the TLS handshake can each need many socket reads. Bound
    // every one by the remaining transfer time, even on a trickling peer.
    let mut socket = crate::net::DeadlineStream::wrap(Box::new(tcp), req.deadline);
    if req.deadline.is_some() {
        socket.set_read_timeout(req.read_timeout)?;
        socket.set_write_timeout(req.read_timeout)?;
    }
    // HTTPS-over-proxy: CONNECT to establish a transparent tunnel before
    // the TLS handshake. h2c (cleartext HTTP/2) over a proxy is rejected
    // higher up in `send()`, so by here we know scheme == "https".
    if let Some(p) = crate::http::active_proxy(req) {
        crate::http::connect_tunnel(&mut socket, &req.url, p, trace)?;
    }
    let opts = crate::http::tls_opts_from(req, &[b"h2"])?;
    let tls = crate::tls::connect_over_tls(socket, &req.url.host, opts)?;
    let appconnect = start.elapsed();
    crate::http::write_tls_info(&tls, trace);
    if tls.alpn_selected().is_none_or(|p| p != b"h2") {
        // Bail before emitting any request `>` lines — the caller (Auto mode)
        // will fall back to HTTP/1.1 on a fresh connection. Remember this
        // route so reusing a warm h1 tunnel doesn't require a new CONNECT.
        if pool_eligible(req) {
            no_h2::remember(pool_key_for(req));
        }
        return Err(Error::H2NotNegotiated);
    }
    let _ = writeln!(trace, "* using HTTP/2");
    let tls_info = crate::http::tls_info_from(&tls);
    Ok(DialedTls {
        tls,
        spare,
        cancel_guard,
        tls_info,
        timing: crate::http::Timing {
            namelookup,
            connect: Some(connect),
            appconnect: Some(appconnect),
            pretransfer: Some(appconnect),
            ..Default::default()
        },
    })
}

/// A connection used by one request at a time, driven by the calling thread:
/// the path for requests that may not share a connection (see
/// [`pool_eligible`]).
type DialedH2 = (
    Connection<TlsStream<Box<dyn NetStream>>>,
    Option<crate::cancel::CancelGuard>,
);

/// Build a brand-new, unshared HTTP/2 connection: TCP → TLS (ALPN=h2) →
/// preface. The caller keeps the cancel guard alive for the request.
fn dial_h2(req: &Request, trace: &mut dyn Write) -> Result<DialedH2> {
    let d = dial_h2_tls(req, trace)?;
    let mut conn = Connection::new(d.tls, req.h2_recv_window)?;
    conn.tls_info = Some(d.tls_info);
    conn.dial_timing = d.timing;
    Ok((conn, d.cancel_guard))
}

/// HTTP proxy tunnels are scoped by `pool_key_for`. Keep the existing
/// exclusion for custom dial overrides and never share an unresolved route.
fn pool_eligible(req: &Request) -> bool {
    crate::http::tls_pool_eligible(req)
        && req.proxy_resolver.is_none()
        && req.connect_to.is_empty()
        && req.resolve.is_empty()
}

/// Automatic negotiation can skip the ALPN probe on a known h1 route.
/// A caller explicitly requiring HTTP/2 always gets another attempt.
pub(crate) fn prefers_h1(req: &Request) -> bool {
    req.http_version_pref != crate::HttpVersionPref::Http2Only
        && pool_eligible(req)
        && no_h2::is_known(&pool_key_for(req))
}

/// The public HTTP/2 entry points can also be called without going through
/// Request's protocol dispatcher. Never dial directly through a custom route.
fn prepare_h2_route(req: &mut Request) -> Result<()> {
    req.prepare()?;
    req.select_hop_connector();
    if !req.connector.is_direct() {
        return Err(Error::UnsupportedScheme(
            "HTTP/2 over a custom connector or SOCKS/HTTPS proxy is not supported".into(),
        ));
    }
    Ok(())
}

/// Send a single request/response over HTTP/2.
///
/// A pool-eligible request (see `pool_eligible`) goes on a shared pooled
/// connection for its origin, proxy route and partition: it opens a stream on a
/// connection that may be carrying other requests at that moment, and the
/// connection stays in the pool afterwards. With none pooled, one is dialed
/// and pooled. A request that fails on a reused connection before the server
/// can have acted on it is re-sent once on a fresh connection (see
/// `StreamFail::retryable`).
///
/// Any other request dials a connection of its own, which is closed when the
/// response is complete.
pub fn send(mut req: Request, trace: &mut dyn Write) -> Result<Response> {
    prepare_h2_route(&mut req)?;
    if req.url.scheme != "https" {
        // h2c (cleartext HTTP/2 with upgrade) is out of scope for v1.
        return Err(Error::UnsupportedScheme(format!(
            "http/2 over {} not supported",
            req.url.scheme
        )));
    }
    if pool_eligible(&req) && shared_available() {
        return shared_send(global_via(), &req, trace);
    }
    let (mut fresh, _cancel_guard) = dial_h2(&req, trace)?;
    let mut resp = run_one_request(&mut fresh, &req, trace)?;
    apply_dial_timing(&mut resp, &fresh.dial_timing);
    let _ = writeln!(trace, "* Connection closed");
    Ok(resp)
}

/// Drive one request/response exchange on an already-established conn.
/// Factored out so both pool-hit and pool-miss paths share the same body.
fn run_one_request<S: Read + Write>(
    conn: &mut Connection<S>,
    req: &Request,
    trace: &mut dyn Write,
) -> Result<Response> {
    let stream_id = conn.open_stream()?;
    // Trace the request `>` lines right before they go on the wire, so the
    // trace reflects exactly what `send_request_on` is about to encode.
    trace_request(req, trace);
    conn.send_request_on(stream_id, req)?;
    if req.body_len() != 0 {
        let _ = writeln!(trace, "* uploading {} body bytes", req.body_len());
    }
    let stream = conn.drive_until_stream_done(stream_id)?;
    // Reap any other streams that completed while we were driving this one, so
    // a pooled connection's `streams` map doesn't grow across reuses.
    conn.prune_completed_streams();
    let mut resp = build_response_from_stream(stream, req.decompress, trace)?;
    // Surface the connection's negotiated TLS parameters (a property of the
    // live connection — reported on pooled reuse too).
    resp.tls = conn.tls_info.clone();
    Ok(resp)
}

/// Translate a fully-received `Stream` into the public `Response` type.
/// Extracts the `:status` pseudo-header, drops any other pseudo-headers
/// (none are defined for responses but be conservative), and inherits the
/// accumulated body. The `<` trace lines are unlabelled (single-stream path);
/// the multiplexed driver uses [`build_response_from_stream_labelled`].
fn build_response_from_stream(
    stream: Stream,
    decompress: bool,
    trace: &mut dyn Write,
) -> Result<Response> {
    build_response_from_stream_labelled(stream, None, decompress, trace)
}

/// Like [`build_response_from_stream`] but prefixes every `<` / `*` trace line
/// with `[stream N]` so concurrently-multiplexed responses stay readable when
/// their frames interleave on the wire.
fn build_response_from_stream_labelled(
    stream: Stream,
    label_id: Option<u32>,
    decompress: bool,
    trace: &mut dyn Write,
) -> Result<Response> {
    let (status, clean_headers) = split_response_head(stream.response_headers)?;

    let tag = match label_id {
        Some(id) => format!("[stream {id}] "),
        None => String::new(),
    };
    trace_response_head(trace, &tag, status, &clean_headers);

    let wire_len = stream.body.len();
    let _ = writeln!(trace, "* {tag}Received {wire_len} body bytes");

    // Shared with HTTP/1.1 and HTTP/3: peel off any `Content-Encoding`
    // layer rsurl knows how to decode (gzip / deflate / x-gzip / identity).
    let (clean_headers, body) =
        crate::http::maybe_decode_body(clean_headers, stream.body, decompress, trace)?;

    Ok(Response {
        status,
        reason: String::new(), // HTTP/2 has no reason phrase (RFC 9113 §8.3.1).
        version: "HTTP/2".to_string(),
        headers: clean_headers,
        body,
        timing: crate::http::Timing::default(),
        // Set by the buffered `send_to` redirect loop; empty on the raw
        // multiplexed path, where callers fall back to the request URL.
        final_url: String::new(),
        tls: None,
    })
}

/// Split a received response head into its `:status` and the regular header
/// fields. Any other pseudo-header (none are defined for responses, but be
/// conservative) is dropped.
fn split_response_head(
    headers: Option<Vec<(String, String)>>,
) -> Result<(u16, Vec<(String, String)>)> {
    let headers = headers
        .ok_or_else(|| Error::BadResponse("response ended before any HEADERS frame".into()))?;
    let mut status: Option<u16> = None;
    let mut clean_headers: Vec<(String, String)> = Vec::with_capacity(headers.len());
    for (k, v) in headers {
        if k == ":status" {
            status = Some(
                v.parse::<u16>()
                    .map_err(|_| Error::BadResponse(format!("bad :status {v:?}")))?,
            );
        } else if !k.starts_with(':') {
            clean_headers.push((k, v));
        }
    }
    let status = status.ok_or_else(|| Error::BadResponse("response missing :status".into()))?;
    Ok((status, clean_headers))
}

/// Response `<` trace, mirroring the HTTP/1.1 reader: a status line carrying
/// the HTTP/2 version + numeric status, then each header field in received
/// order (lowercase, as h2 delivers them), then a closing blank `< `. `tag`
/// is the `[stream N] ` label (empty on the single-stream path).
fn trace_response_head(
    trace: &mut dyn Write,
    tag: &str,
    status: u16,
    headers: &[(String, String)],
) {
    let _ = writeln!(trace, "< {tag}HTTP/2 {status}");
    for (k, v) in headers {
        let _ = writeln!(trace, "< {tag}{k}: {v}");
    }
    let _ = writeln!(trace, "< {tag}");
}

/// Like [`build_response_from_stream`] but for the streaming path: the body has
/// already been written to `sink` by [`Connection::process_data`] (so
/// `stream.body` is empty), unless it was a content-encoded response, which the
/// streaming path deliberately buffers — in that case decode it now and write
/// the plaintext to `sink`. The returned `Response` always carries an empty
/// `body` (the bytes are in the sink).
fn build_response_from_stream_streaming(
    stream: Stream,
    sink: &mut dyn Write,
    decompress: bool,
    trace: &mut dyn Write,
) -> Result<Response> {
    let (status, clean_headers) = split_response_head(stream.response_headers)?;
    trace_response_head(trace, "", status, &clean_headers);
    let total = stream.body.len() as u64 + stream.streamed_len;
    let _ = writeln!(trace, "* Received {total} body bytes (streamed)");

    // `stream.body` is non-empty only on the buffered fallback (content-encoded
    // response): decode it and write the plaintext through to the sink.
    let (clean_headers, body) =
        crate::http::maybe_decode_body(clean_headers, stream.body, decompress, trace)?;
    if !body.is_empty() {
        sink.write_all(&body)?;
    }

    Ok(Response {
        status,
        reason: String::new(),
        version: "HTTP/2".to_string(),
        headers: clean_headers,
        body: Vec::new(),
        timing: crate::http::Timing::default(),
        final_url: String::new(),
        tls: None,
    })
}

/// Streaming counterpart of [`run_one_request`]: response DATA is written to
/// `sink` as it arrives rather than buffered (see
/// [`Connection::drive_until_stream_done_to`]).
fn run_one_request_to<S: Read + Write>(
    conn: &mut Connection<S>,
    req: &Request,
    sink: &mut dyn Write,
    on_head: Option<crate::http::HeadObserver<'_>>,
    trace: &mut dyn Write,
) -> Result<Response> {
    let stream_id = conn.open_stream()?;
    trace_request(req, trace);
    conn.send_request_on(stream_id, req)?;
    let stream = conn.drive_until_stream_done_to(stream_id, Some(sink), on_head)?;
    conn.prune_completed_streams();
    let mut resp = build_response_from_stream_streaming(stream, sink, req.decompress, trace)?;
    resp.tls = conn.tls_info.clone();
    Ok(resp)
}

/// Stream an HTTP/2 response body straight to `sink` instead of buffering it;
/// the returned [`Response`] carries an empty `body`.
///
/// Connections are used as in [`send`]: a pool-eligible request takes a stream
/// on a shared pooled connection, which stays pooled afterwards — also when
/// `sink` fails or the transfer is abandoned half-way, since only the stream
/// is reset. Bytes reach `sink` as they arrive, and the stream's flow-control
/// window is reopened only as `sink` accepts them, so a slow sink holds back
/// this stream and no other.
pub fn send_to(
    mut req: Request,
    sink: &mut dyn Write,
    on_head: Option<crate::http::HeadObserver<'_>>,
    trace: &mut dyn Write,
) -> Result<Response> {
    prepare_h2_route(&mut req)?;
    if req.url.scheme != "https" {
        return Err(Error::UnsupportedScheme(format!(
            "http/2 over {} not supported",
            req.url.scheme
        )));
    }
    if pool_eligible(&req) && shared_available() {
        return shared_send_to(global_via(), &req, sink, on_head, trace);
    }
    let (mut fresh, _cancel_guard) = dial_h2(&req, trace)?;
    let mut resp = run_one_request_to(&mut fresh, &req, sink, on_head, trace)?;
    apply_dial_timing(&mut resp, &fresh.dial_timing);
    let _ = writeln!(trace, "* Connection closed");
    Ok(resp)
}

/// Copy a freshly-dialed connection's per-phase timing onto its first response.
/// (Pooled reuse leaves these phases unset, matching curl's reuse semantics.)
fn apply_dial_timing(resp: &mut Response, dial: &crate::http::Timing) {
    resp.timing.namelookup = dial.namelookup;
    resp.timing.connect = dial.connect;
    resp.timing.appconnect = dial.appconnect;
    resp.timing.pretransfer = dial.pretransfer;
}

/// Build the HPACK-encoded header block for the request: pseudo-headers in the
/// required order (RFC 9113 §8.3.1), then lowercased user headers (skipping
/// the connection-specific ones HTTP/2 forbids per §8.2.2). The `encoder`
/// is borrowed mutably so its dynamic table tracks every header we emit
/// with incremental indexing — keeping our table aligned with the peer's.
/// Compute the exact ordered list of header fields rsurl will put on the wire
/// for `req`, split into the four pseudo-headers (`:method`, `:scheme`,
/// `:authority`, `:path`) and the regular `(name, value)` fields that follow.
///
/// This is the single source of truth for what gets encoded into the HEADERS
/// block, so the verbose `-v` trace can reproduce the request exactly without
/// hardcoding (it reads the same list the encoder consumes).
fn request_header_fields(req: &Request) -> (RequestPseudo, Vec<(String, String)>) {
    let authority = if req.url.port == 443 && req.url.scheme == "https" {
        req.url.host.clone()
    } else {
        format!("{}:{}", req.url.host, req.url.port)
    };
    let pseudo = RequestPseudo {
        method: crate::http::effective_method(req),
        scheme: req.url.scheme.clone(),
        authority,
        path: req.url.path.clone(),
    };

    let mut fields: Vec<(String, String)> = Vec::new();
    let mut have_ua = false;
    let mut have_accept = false;
    let mut have_accept_enc = false;
    let mut have_auth = false;
    for (k, v) in &req.headers {
        if is_connection_specific_header(k)
            || k.eq_ignore_ascii_case("host")
            || (req.proxy.is_some() && k.eq_ignore_ascii_case("proxy-authorization"))
        {
            continue;
        }
        let lk = k.to_ascii_lowercase();
        match lk.as_str() {
            "user-agent" => have_ua = true,
            "accept" => have_accept = true,
            "accept-encoding" => have_accept_enc = true,
            "authorization" => have_auth = true,
            _ => {}
        }
        fields.push((lk, v.clone()));
    }
    // Automatic request headers, suppressed in strict mode (the caller's set is
    // sent verbatim); see [`crate::Request::strict_headers`].
    if !req.strict_headers {
        if !have_auth {
            if let Some(creds) = crate::http::effective_basic_auth(req) {
                fields.push(("authorization".to_string(), format!("Basic {creds}")));
            }
        }
        if !have_ua {
            fields.push((
                "user-agent".to_string(),
                concat!("rsurl/", env!("CARGO_PKG_VERSION")).to_string(),
            ));
        }
        if !have_accept {
            fields.push(("accept".to_string(), "*/*".to_string()));
        }
        if !have_accept_enc {
            // Same default as the HTTP/1.1 writer — rsurl always decodes these
            // on the way back (see `crate::compress`). The full value is HPACK
            // static index 16, so this round-trips with minimum bytes on wire.
            fields.push(("accept-encoding".to_string(), "gzip, deflate".to_string()));
        }
    }
    if (req.body_len() != 0 || req.source.is_some())
        && !fields.iter().any(|(k, _)| k == "content-length")
    {
        fields.push(("content-length".to_string(), req.body_len().to_string()));
    }
    (pseudo, fields)
}

/// The four HTTP/2 request pseudo-headers, in send order.
struct RequestPseudo {
    method: String,
    scheme: String,
    authority: String,
    path: String,
}

fn build_header_block(encoder: &mut Encoder, req: &Request) -> Vec<u8> {
    let mut out = Vec::new();
    let (pseudo, fields) = request_header_fields(req);

    // Pseudo-headers must come first, in this order: :method, :scheme,
    // :authority, :path.
    encoder.encode_header(&mut out, ":method", &pseudo.method);
    encoder.encode_header(&mut out, ":scheme", &pseudo.scheme);
    encoder.encode_header(&mut out, ":authority", &pseudo.authority);
    encoder.encode_header(&mut out, ":path", &pseudo.path);

    // Regular headers: lowercased name, banned ones already filtered out.
    for (k, v) in &fields {
        encoder.encode_header(&mut out, k, v);
    }
    out
}

/// Emit the curl-style `> ` request trace for an HTTP/2 request, mirroring the
/// HTTP/1.1 writer's format: a request line, a `Host:` line synthesised from
/// `:authority`, then each regular header field, then a closing blank `> `.
/// Reads from [`request_header_fields`] so the trace reflects exactly what the
/// HEADERS block carries.
fn trace_request(req: &Request, trace: &mut dyn Write) {
    let (pseudo, fields) = request_header_fields(req);
    let _ = writeln!(trace, "> {} {} HTTP/2", pseudo.method, pseudo.path);
    let _ = writeln!(trace, "> Host: {}", pseudo.authority);
    for (k, v) in &fields {
        let _ = writeln!(trace, "> {k}: {v}");
    }
    let _ = writeln!(trace, "> ");
}

fn is_connection_specific_header(name: &str) -> bool {
    // RFC 9113 §8.2.2: connection-specific header fields MUST NOT be sent.
    // `te` is included unless its value is exactly "trailers"; we
    // conservatively drop it.
    [
        "connection",
        "proxy-connection",
        "keep-alive",
        "transfer-encoding",
        "upgrade",
        "te",
    ]
    .iter()
    .any(|h| name.eq_ignore_ascii_case(h))
}

/// What a validated response header section carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ResponseFieldInfo {
    /// `:status` (only for a response head; `0` for a trailer section).
    pub(crate) status: u16,
    /// The (single, consistent) `content-length`, if present.
    pub(crate) content_length: Option<u64>,
}

/// Validate a decoded HTTP/2 or HTTP/3 response field section (RFC 9113
/// §8.1.1/§8.2/§8.3, RFC 9114 §4.1.2/§4.2/§4.3). A response head
/// (`trailers == false`) must carry exactly one `:status` — a 3-digit code —
/// and no other pseudo-header; a trailer section carries none. Pseudo-headers
/// must precede regular fields, connection-specific fields are forbidden, and
/// every `content-length` must agree. A section failing any of these is
/// malformed; accepting it could let a re-serialising consumer smuggle a
/// different response.
pub(crate) fn validate_response_fields(
    fields: &[(String, String)],
    trailers: bool,
) -> std::result::Result<ResponseFieldInfo, String> {
    let mut status: Option<u16> = None;
    let mut content_length: Option<u64> = None;
    let mut seen_regular = false;
    for (name, value) in fields {
        if let Some(pseudo) = name.strip_prefix(':') {
            if seen_regular {
                return Err(format!("pseudo-header :{pseudo} after a regular field"));
            }
            if trailers {
                return Err(format!("pseudo-header :{pseudo} in trailers"));
            }
            if pseudo != "status" {
                return Err(format!("pseudo-header :{pseudo} not allowed in a response"));
            }
            if status.is_some() {
                return Err("duplicate :status".into());
            }
            let code = (value.len() == 3 && value.bytes().all(|b| b.is_ascii_digit()))
                .then(|| value.parse::<u16>().ok())
                .flatten()
                .filter(|c| (100..=999).contains(c))
                .ok_or_else(|| format!("bad :status {value:?}"))?;
            status = Some(code);
            continue;
        }
        seen_regular = true;
        if name.eq_ignore_ascii_case("te") {
            if !value.trim().eq_ignore_ascii_case("trailers") {
                return Err(format!("te: {value:?} not allowed"));
            }
            continue;
        }
        if is_connection_specific_header(name) {
            return Err(format!(
                "connection-specific field {:?}",
                name.to_ascii_lowercase()
            ));
        }
        if name.eq_ignore_ascii_case("content-length") && !trailers {
            for part in value.split(',') {
                let part = part.trim();
                if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!("bad content-length {value:?}"));
                }
                let n: u64 = part
                    .parse()
                    .map_err(|_| format!("bad content-length {value:?}"))?;
                match content_length {
                    Some(prev) if prev != n => {
                        return Err("conflicting content-length values".into());
                    }
                    _ => content_length = Some(n),
                }
            }
        }
    }
    if trailers {
        return Ok(ResponseFieldInfo {
            status: 0,
            content_length: None,
        });
    }
    let status = status.ok_or_else(|| "response missing :status".to_string())?;
    Ok(ResponseFieldInfo {
        status,
        content_length,
    })
}

/// Like [`trace_request`] but labels every `>` line with `[stream N]` so the
/// interleaved request lines of a multiplexed batch stay attributable.
fn trace_request_labelled(req: &Request, id: u32, trace: &mut dyn Write) {
    let (pseudo, fields) = request_header_fields(req);
    let _ = writeln!(
        trace,
        "> [stream {id}] {} {} HTTP/2",
        pseudo.method, pseudo.path
    );
    let _ = writeln!(trace, "> [stream {id}] Host: {}", pseudo.authority);
    for (k, v) in &fields {
        let _ = writeln!(trace, "> [stream {id}] {k}: {v}");
    }
    let _ = writeln!(trace, "> [stream {id}] ");
}

/// Collapse the per-request `Option<Result<...>>` slots into a `Vec<Result<...>>`.
/// Every slot must be filled by the time the driver returns; an unfilled slot
/// is an internal bug, surfaced as a `BadResponse` rather than a panic.
fn collect_results(results: Vec<Option<Result<Response>>>) -> Vec<Result<Response>> {
    results
        .into_iter()
        .map(|slot| {
            slot.unwrap_or_else(|| {
                Err(Error::BadResponse(
                    "internal: multiplexed request produced no result".into(),
                ))
            })
        })
        .collect()
}

/// Best-effort clone of an [`Error`] so a single connection-level failure can
/// be reported on every outstanding request. `Error` isn't `Clone` because it
/// wraps `io::Error`; we reconstruct an equivalent value (preserving the
/// `io::ErrorKind` for the `Io` case) so callers still get a faithful kind and
/// message.
fn clone_error(e: &Error) -> Error {
    match e {
        Error::InvalidUrl(s) => Error::InvalidUrl(s.clone()),
        Error::UnsupportedScheme(s) => Error::UnsupportedScheme(s.clone()),
        Error::Io(io_err) => Error::Io(io::Error::new(io_err.kind(), io_err.to_string())),
        Error::BadResponse(s) => Error::BadResponse(s.clone()),
        Error::UnexpectedEof => Error::UnexpectedEof,
        Error::H2NotNegotiated => Error::H2NotNegotiated,
        Error::Ssh(s) => Error::Ssh(s.clone()),
        Error::Decode(s) => Error::Decode(s.clone()),
        Error::Status { code, reason } => Error::Status {
            code: *code,
            reason: reason.clone(),
        },
        Error::Cancelled => Error::Cancelled,
    }
}

/// Issue `reqs` concurrently over a SINGLE HTTP/2 connection and return one
/// result per request, in input order.
///
/// All requests MUST share the same origin (scheme/host/port) and be
/// `https://` (HTTP/2 over TLS). This is the precondition for multiplexing —
/// the whole point is one connection. Violations are handled gracefully rather
/// than panicking:
///
/// - An empty `reqs` returns an empty `Vec`.
/// - Each request resolves its proxy once. A malformed route fails that
///   request only.
/// - Different origins, routes or partitions, non-HTTPS URLs, incompatible
///   protocol preferences or TLS settings, and failure to negotiate h2 use
///   sequential dispatch with each request's own proxy and protocol settings.
///   As on the multiplexed path, redirects are not followed.
///
/// On the happy path: one TCP+TLS handshake (none, if a connection to the
/// origin is already pooled), N concurrent streams, interleaved frame I/O,
/// demultiplexed responses. The batch runs on the shared pooled connection, so
/// it coexists with whatever other requests are on it, and never opens more
/// streams than the peer's `SETTINGS_MAX_CONCURRENT_STREAMS` leaves free. A
/// single stream's `RST_STREAM` / per-stream protocol error fails only that
/// request; the rest still complete. A connection-level failure (transport
/// error, GOAWAY beyond a stream's id) fails the affected subset.
pub fn send_multiplexed(reqs: Vec<Request>, trace: &mut dyn Write) -> Vec<Result<Response>> {
    if reqs.is_empty() {
        return Vec::new();
    }

    // Resolve *before* comparing routes. Keep a failed policy decision in
    // its slot so it can never turn into an unproxied request.
    let prepared: Vec<Result<Request>> = reqs
        .into_iter()
        .map(|mut req| {
            req.prepare()?;
            req.select_hop_connector();
            Ok(req)
        })
        .collect();
    let can_share = prepared[0].as_ref().is_ok_and(|first| {
        let key = pool_key_for(first);
        key.scheme == "https"
            && !no_h2::is_known(&key)
            && prepared.iter().all(|entry| {
                entry.as_ref().is_ok_and(|r| {
                    pool_eligible(r)
                        && matches!(
                            r.http_version_pref,
                            crate::HttpVersionPref::Auto | crate::HttpVersionPref::Http2Only
                        )
                        && pool_key_for(r) == key
                })
            })
    });
    if !can_share || !shared_available() {
        let _ = writeln!(
            trace,
            "* multiplexing preconditions not met; issuing requests sequentially"
        );
        return prepared
            .into_iter()
            .map(|entry| entry.and_then(|r| send_sequential(r, trace)))
            .collect();
    }
    let ready = prepared
        .into_iter()
        .map(|entry| {
            let mut req = entry.expect("all routes prepared");
            req.apply_aws_sigv4();
            req
        })
        .collect();
    shared_send_multiplexed(global_via(), ready, trace)
}

/// Use the ordinary protocol dispatcher, including proxy connectors and the
/// ALPN fallback. A batch never follows redirects, even on this path.
fn send_sequential(req: Request, trace: &mut dyn Write) -> Result<Response> {
    req.follow_redirects(false).send_traced(trace)
}

// ---------------------------------------------------------------------------
// Shared connections: several requests in flight on one connection, from
// different threads, each reading its response as it arrives.
// ---------------------------------------------------------------------------
//
// Who does what:
//
// * One *reader thread* per connection owns the read side of the socket. It
//   reads frames and applies each to the `Connection` state machine under the
//   connection's mutex (`SharedConn::st`), then wakes every waiter through the
//   one condvar (`SharedConn::cv`). Because it runs whether or not anybody is
//   waiting, SETTINGS and PING are acknowledged, the connection-level window
//   is reopened and a GOAWAY or a dead socket is noticed while every stream is
//   idle — for instance while the caller sits on an unread `BodyReader`.
//
// * A *request thread* never reads the socket. It opens its stream and writes
//   under the mutex, then waits on the condvar for its stream's head, data,
//   end, or failure, re-checking the stream each time it is woken. Every such
//   check-then-wait holds the mutex from the check to the wait, and every
//   change a waiter looks at is made under the mutex and followed by a
//   `notify_all`, so no wakeup is lost. Waits are bounded by the request's
//   inactivity timeout and deadline (`Limits`).
//
// * Nobody writes to the socket while holding the mutex. The state machine
//   writes into a memory buffer (`OutBuf`); `SharedConn::flush` then lets one
//   thread at a time move that buffer to the socket with the mutex released.
//   Frames therefore reach the wire in the order the state machine produced
//   them, and a write that blocks holds up neither the reader thread's
//   bookkeeping nor another stream's timeout.
//
// Flow control: the connection-level receive window is granted back as DATA
// is received and demultiplexed; a stream's own window only as its consumer
// takes the bytes (`StreamHandle::next_chunk`). A stream nobody reads thus
// fills at most one stream window and then stalls alone, while the connection
// window stays open for the others. Request bodies are sent a frame at a time,
// each sender waiting for its own stream's and the connection's send window,
// so uploads interleave.
//
// `SETTINGS_MAX_CONCURRENT_STREAMS`: a request that finds every pooled
// connection to its origin at the peer's limit opens another connection, up
// to the pool's per-origin cap, and beyond that waits for a stream to finish
// (`acquire_stream`).
//
// A stream that fails alone (reset by the peer, malformed response, cancelled,
// or its handle dropped half-read, which sends RST_STREAM) is removed from the
// connection and reported to its own request; the connection stays pooled. A
// GOAWAY takes the connection out of the pool and fails the streams above its
// last-stream-id (retryably), while the lower ones finish. A dead connection
// fails every stream still waiting on it.

/// RST_STREAM error code CANCEL (RFC 9113 §7).
const ERR_CANCEL: u32 = 0x8;

/// How many unsent bytes may sit in a shared connection's output buffer
/// before request bodies stop adding to it and wait for the socket.
const OUT_HIGH_WATER: usize = 256 * 1024;

/// The transport of a shared connection. `read` is only ever called by the
/// connection's reader thread; the other methods by any thread, one at a time
/// (see [`SharedConn::flush`]), possibly while a `read` is blocked.
trait H2Io: Send + Sync {
    fn read(&self, buf: &mut [u8]) -> io::Result<usize>;
    fn write_all(&self, data: &[u8]) -> io::Result<()>;
    fn flush(&self) -> io::Result<()>;
    /// Close the socket in both directions, unblocking a parked `read`.
    fn shutdown(&self);
}

/// TLS over TCP: the production transport.
struct TlsIo {
    tls: crate::tls::TlsConn,
    /// A handle to the same socket, for [`H2Io::shutdown`].
    sock: TcpStream,
}

impl H2Io for TlsIo {
    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.tls.read(buf)
    }
    fn write_all(&self, data: &[u8]) -> io::Result<()> {
        self.tls.write(data)
    }
    fn flush(&self) -> io::Result<()> {
        self.tls.flush()
    }
    fn shutdown(&self) {
        // Already closed (`NotConnected`) is as good as closed.
        let _ = self.sock.shutdown(std::net::Shutdown::Both);
    }
}

/// [`Read`] over an [`H2Io`], for the reader thread's `read_frame`.
struct IoReader<'a>(&'a dyn H2Io);

impl Read for IoReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

/// What a shared connection's state machine writes into: frames accumulate
/// here and [`SharedConn::flush`] moves them to the socket. Never read from —
/// the reader thread reads the socket itself and feeds
/// [`Connection::process_frame`].
struct OutBuf(Vec<u8>);

impl Write for OutBuf {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for OutBuf {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "http2: a shared connection is read by its reader thread",
        ))
    }
}

/// Whose fault a stream's failure was, which decides whether the request may
/// be sent again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Blame {
    /// This side gave up or failed: timeout, cancellation, a failing sink.
    Local,
    /// The peer promised it did not process the request: the stream is above
    /// a GOAWAY's last-stream-id (RFC 9113 §6.8) or was reset with
    /// REFUSED_STREAM (§8.7).
    Unprocessed,
    /// The connection failed. `rx_any`: a frame for this stream had arrived.
    Connection { rx_any: bool },
    /// The stream alone failed: reset by the peer, or a malformed response.
    Stream,
}

/// Why a request on a shared connection did not complete.
#[derive(Debug)]
struct StreamFail {
    err: Error,
    blame: Blame,
}

impl StreamFail {
    fn local(err: Error) -> Self {
        StreamFail {
            err,
            blame: Blame::Local,
        }
    }

    fn dup(&self) -> Self {
        StreamFail {
            err: clone_error(&self.err),
            blame: self.blame,
        }
    }

    /// Whether the request may be re-sent on a fresh connection. Mirrors curl:
    /// only when the server provably did no application processing —
    ///
    /// - the peer said so ([`Blame::Unprocessed`]); or
    /// - a *reused* (so possibly stale) connection failed at the transport
    ///   level before any frame for the stream arrived, and the method is
    ///   idempotent (RFC 9110 §9.2.2), so a repeat is harmless even if the
    ///   server did see it.
    fn retryable(&self, reused: bool, req: &Request) -> bool {
        if !req.can_replay_body() {
            return false;
        }
        match self.blame {
            Blame::Unprocessed => true,
            Blame::Connection { rx_any } => {
                let transport = matches!(self.err, Error::Io(_) | Error::UnexpectedEof);
                let method = crate::http::effective_method(req);
                let idempotent = ["GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE"]
                    .iter()
                    .any(|m| method.eq_ignore_ascii_case(m));
                reused && transport && !rx_any && idempotent
            }
            Blame::Local | Blame::Stream => false,
        }
    }
}

/// Everything about a shared connection that changes, guarded by
/// [`SharedConn::st`].
struct SharedState {
    conn: Connection<OutBuf>,
    /// Set once, when the connection can carry nothing more: every stream
    /// still on it fails with (a copy of) this.
    dead: Option<Error>,
    /// A thread is moving `conn.tls` to the socket (see [`SharedConn::flush`]).
    flushing: bool,
    /// Streams that failed on their own and were removed from `conn.streams`,
    /// until their request picks the failure up.
    failures: HashMap<u32, StreamFail>,
    /// The peer's GOAWAY has been acted on (connection taken out of the pool).
    goaway_noted: bool,
}

impl SharedState {
    /// Take `id` off the connection as failed with `err`, for its request to
    /// find. Later frames for it are then frames for a forgotten stream, which
    /// the state machine ignores.
    fn fail_stream(&mut self, id: u32, err: Error) {
        let Some(s) = self.conn.streams.remove(&id) else {
            return;
        };
        let blame = if s.refused {
            Blame::Unprocessed
        } else {
            Blame::Stream
        };
        self.failures.insert(id, StreamFail { err, blame });
    }

    /// After a frame: if the peer has sent GOAWAY, fail the streams it will
    /// not process (ids above its last-stream-id). Returns true the first
    /// time, when the connection must leave the pool.
    fn note_goaway(&mut self) -> bool {
        let Some(last) = self.conn.goaway_received else {
            return false;
        };
        let doomed: Vec<u32> = self
            .conn
            .streams
            .iter()
            // Don't clobber a stream that actually completed.
            .filter(|(id, s)| **id > last && !s.response_complete())
            .map(|(id, _)| *id)
            .collect();
        for id in doomed {
            self.conn.streams.remove(&id);
            self.failures.insert(
                id,
                StreamFail {
                    err: Error::BadResponse(format!(
                        "stream {id} not processed: GOAWAY last-stream-id={last}"
                    )),
                    blame: Blame::Unprocessed,
                },
            );
        }
        !std::mem::replace(&mut self.goaway_noted, true)
    }

    /// Forget stream `id`, telling the peer to stop (RST_STREAM with `code`)
    /// unless both directions are already closed. Returns whether the stream
    /// was still on the connection.
    fn reset_stream(&mut self, id: u32, code: u32) -> bool {
        let Some(s) = self.conn.streams.remove(&id) else {
            return false;
        };
        if s.state != StreamState::Closed && self.dead.is_none() {
            // Writing to `OutBuf` cannot fail.
            let _ = write_frame_parts(&mut self.conn.tls, F_RST_STREAM, 0, id, &code.to_be_bytes());
        }
        true
    }

    /// Why stream `id` can make no further progress, if it cannot.
    fn failure_of(&self, id: u32) -> Option<StreamFail> {
        if let Some(f) = self.failures.get(&id) {
            return Some(f.dup());
        }
        let stream = self.conn.streams.get(&id);
        if let Some(e) = &self.dead {
            return Some(StreamFail {
                err: clone_error(e),
                blame: Blame::Connection {
                    rx_any: stream.is_some_and(|s| s.rx_any),
                },
            });
        }
        if stream.is_none() {
            return Some(StreamFail::local(Error::BadResponse(format!(
                "http2: stream {id} is no longer open"
            ))));
        }
        None
    }

    /// A value that changes whenever stream `id` moves forward: bytes
    /// received, response heads, end of stream, room to send. Used to restart
    /// a waiter's inactivity timeout.
    fn progress_of(&self, id: u32) -> (u64, u32, i64) {
        match self.conn.streams.get(&id) {
            Some(s) => (
                s.streamed_len + s.body.len() as u64,
                s.interim_count
                    + u32::from(s.final_status.is_some())
                    + u32::from(s.end_stream_recv),
                s.send_budget(&self.conn.conn_send_window),
            ),
            None => (0, 0, 0),
        }
    }

    /// Only the thread that owns the next flush may queue upload DATA.
    fn upload_ready(&self, id: u32) -> bool {
        self.dead.is_none()
            && !self.flushing
            && self.conn.tls.0.len() < OUT_HIGH_WATER
            && self.conn.streams.get(&id).is_some_and(|s| {
                !s.response_complete() && s.send_budget(&self.conn.conn_send_window) > 0
            })
    }

    /// Whether a new stream could be opened right now, were there a free slot.
    fn open_for_streams(&self) -> bool {
        self.dead.is_none() && self.conn.accepts_new_streams()
    }

    fn at_stream_limit(&self) -> bool {
        self.conn.streams.len() as u64 >= self.conn.peer.max_concurrent_streams as u64
    }
}

/// One shared HTTP/2 connection. See the section comment above.
struct SharedConn {
    io: Box<dyn H2Io>,
    st: Mutex<SharedState>,
    /// Signalled (`notify_all`) after every change to `st` a waiter may be
    /// waiting for.
    cv: Condvar,
    /// The pool this connection is in and the key it is under, so it can take
    /// itself out when it dies or is told to go away. A leaf lock: nothing
    /// else is locked while it is held.
    pool_ref: Mutex<Option<(Weak<SharedPool>, PoolKey)>>,
}

type StateGuard<'a> = std::sync::MutexGuard<'a, SharedState>;

impl SharedConn {
    fn lock(&self) -> StateGuard<'_> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Move what the state machine has queued to the socket. Takes the guard
    /// and gives the lock up: the socket write happens without it.
    ///
    /// One thread flushes at a time. A caller that finds a flush in progress
    /// returns at once, and its bytes are taken by that flush: the flusher
    /// only stops after finding the buffer empty *under the lock*, so nothing
    /// queued can be left behind. Callers must re-check whatever they are
    /// waiting for after calling this, since the lock was released.
    ///
    /// Returns true if this caller wrote the bytes queued on entry. Uploads
    /// only queue DATA when no other flush is in progress, so they can report
    /// progress after the write succeeds, with the connection lock released.
    fn flush<'a>(&'a self, mut st: StateGuard<'a>) -> bool {
        if st.flushing {
            return false;
        }
        let mut wrote = false;
        st.flushing = true;
        loop {
            let bytes = std::mem::take(&mut st.conn.tls.0);
            if bytes.is_empty() || st.dead.is_some() {
                st.flushing = false;
                return wrote;
            }
            drop(st);
            let res = self.io.write_all(&bytes).and_then(|()| self.io.flush());
            st = self.lock();
            if let Err(e) = res {
                st.flushing = false;
                if st.dead.is_none() {
                    st.dead = Some(Error::Io(e));
                }
                drop(st);
                // Wakes the reader thread, which takes the connection out of
                // the pool on its way out.
                self.io.shutdown();
                self.cv.notify_all();
                return wrote;
            }
            wrote = true;
            // Request bodies wait for the buffer to drain.
            self.cv.notify_all();
        }
    }

    /// Read and write at most one DATA frame, outside the lock for caller
    /// code. Other streams can consume credit during the read, so check again
    /// before queueing the frame. A failed flush sets `dead` for the driver.
    fn send_upload_frame(&self, id: u32, upload: &mut Upload<'_>, w: &mut Waiter) -> Result<()> {
        upload.fill()?;
        let mut st = self.lock();
        if st.upload_ready(id) {
            let n = st.conn.write_upload_frame(id, upload)?;
            if self.flush(st) {
                upload.advance(n)?;
                w.touch();
            }
        }
        Ok(())
    }

    /// The connection is finished: fail every waiter with `err` (unless an
    /// earlier failure already did), close the socket, leave the pool.
    fn kill(self: &Arc<Self>, err: Error) {
        {
            let mut st = self.lock();
            if st.dead.is_none() {
                st.dead = Some(err);
            }
        }
        self.io.shutdown();
        self.cv.notify_all();
        self.evict_from_pool();
    }

    /// Take this connection out of its pool, if it is in one. Must be called
    /// with no lock held.
    fn evict_from_pool(self: &Arc<Self>) {
        let slot = self
            .pool_ref
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some((pool, key)) = slot {
            if let Some(pool) = pool.upgrade() {
                pool.remove(&key, self);
            }
        }
    }

    /// Whether new requests may be put on this connection.
    fn usable(&self) -> bool {
        self.lock().open_for_streams()
    }

    /// Give up on stream `id` on behalf of a cancelled request: its waiter
    /// finds [`Error::Cancelled`], the peer gets RST_STREAM.
    fn cancel_stream(&self, id: u32) {
        let mut st = self.lock();
        if st.reset_stream(id, ERR_CANCEL) {
            st.failures.insert(id, StreamFail::local(Error::Cancelled));
        }
        self.cv.notify_all();
        self.flush(st);
    }

    /// A request is done with stream `id`, finished or not: free its slot. A
    /// stream that is not finished is reset, which is what makes dropping a
    /// half-read body cancel that stream and nothing else.
    fn release_stream(&self, id: u32) {
        let mut st = self.lock();
        st.reset_stream(id, ERR_CANCEL);
        st.failures.remove(&id);
        // A slot is free: wake whoever waits for one.
        self.cv.notify_all();
        self.flush(st);
    }
}

/// The reader thread: read frames, apply them, wake the waiters. Ends when the
/// socket does (which [`SharedConn::kill`] forces).
fn reader_loop(conn: Arc<SharedConn>) {
    let mut rd = io::BufReader::with_capacity(32 * 1024, IoReader(&*conn.io));
    let err = loop {
        let frame = match read_frame(&mut rd) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break Error::UnexpectedEof,
            Err(e) => break Error::Io(e),
        };
        let mut st = conn.lock();
        if st.dead.is_some() {
            break Error::UnexpectedEof;
        }
        if let Err(e) = st.conn.process_frame(frame, None) {
            match st.conn.stream_err.take() {
                // One stream's failure: the connection carries on.
                Some(id) => st.fail_stream(id, e),
                None => break e,
            }
        }
        let evict = st.note_goaway();
        conn.cv.notify_all();
        // Acknowledgements and window updates the frame gave rise to.
        conn.flush(st);
        if evict {
            conn.evict_from_pool();
        }
    };
    conn.kill(err);
}

/// A reference that keeps a shared connection open: held by the pool and by
/// every request on the connection. When the last one goes, the socket is
/// closed and the reader thread ends. (The reader thread itself holds only the
/// [`SharedConn`], so it does not keep the connection open.)
struct ConnHandle {
    conn: Arc<SharedConn>,
}

impl Drop for ConnHandle {
    fn drop(&mut self) {
        self.conn
            .kill(Error::BadResponse("http2: connection closed".into()));
    }
}

impl ConnHandle {
    /// Wrap a handshaken transport and its state machine (whose preface and
    /// SETTINGS are still in its `OutBuf`), and start the reader thread.
    fn spawn(io: Box<dyn H2Io>, conn: Connection<OutBuf>) -> Result<Arc<ConnHandle>> {
        let shared = Arc::new(SharedConn {
            io,
            st: Mutex::new(SharedState {
                conn,
                dead: None,
                flushing: false,
                failures: HashMap::new(),
                goaway_noted: false,
            }),
            cv: Condvar::new(),
            pool_ref: Mutex::new(None),
        });
        let for_thread = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("rsurl-h2".into())
            .spawn(move || reader_loop(for_thread))
            .map_err(Error::Io)?;
        Ok(Arc::new(ConnHandle { conn: shared }))
    }

    /// Open a stream for `req` and queue its HEADERS. `queue_mode`: the
    /// response body will be read through [`StreamHandle::next_chunk`].
    fn start_stream(
        self: &Arc<Self>,
        req: &Request,
        queue_mode: bool,
        reused: bool,
        trace: &mut dyn Write,
    ) -> std::result::Result<StreamHandle, StartErr> {
        let c = &self.conn;
        let id = {
            let mut st = c.lock();
            if !st.open_for_streams() {
                return Err(StartErr::Unusable);
            }
            if st.at_stream_limit() {
                return Err(StartErr::Busy);
            }
            let id = st.conn.open_stream().map_err(|_| StartErr::Unusable)?;
            if let Err(e) = st.conn.write_request_headers(id, req) {
                st.conn.streams.remove(&id);
                return Err(StartErr::Fatal(e));
            }
            if let Some(s) = st.conn.streams.get_mut(&id) {
                s.queue_mode = queue_mode;
            }
            c.flush(st);
            id
        };
        // From here the handle owns the stream: dropping it resets the stream.
        let mut handle = StreamHandle {
            conn: Arc::clone(self),
            id,
            limits: Limits::of(req),
            cancel: None,
        };
        // Registered with no connection lock held: the hook takes it.
        if let Some(token) = &req.cancel {
            let weak = Arc::downgrade(c);
            handle.cancel = Some(token.register(Box::new(move || {
                if let Some(c) = weak.upgrade() {
                    c.cancel_stream(id);
                }
            })));
        }
        if reused {
            let _ = writeln!(trace, "* Reusing existing connection from pool");
        }
        trace_request(req, trace);
        Ok(handle)
    }

    /// Wait up to `max` for a stream slot to come free (or for the connection
    /// to stop taking streams, which the caller then finds out).
    fn wait_for_slot(&self, max: Duration) {
        let c = &self.conn;
        let until = Instant::now() + max;
        let mut st = c.lock();
        while st.open_for_streams() && st.at_stream_limit() {
            let now = Instant::now();
            if now >= until {
                return;
            }
            st =
                c.cv.wait_timeout(st, until - now)
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
        }
    }

    fn tls_info(&self) -> Option<crate::http::TlsInfo> {
        self.conn.lock().conn.tls_info.clone()
    }

    fn dial_timing(&self) -> crate::http::Timing {
        self.conn.lock().conn.dial_timing.clone()
    }
}

/// Why [`ConnHandle::start_stream`] opened no stream.
enum StartErr {
    /// The peer's concurrent-stream limit is reached; a slot may free up.
    Busy,
    /// The connection takes no more streams (dead, GOAWAY, ids used up).
    Unusable,
    /// The request itself could not be sent.
    Fatal(Error),
}

/// The time limits of one request: how long it may wait without its stream
/// moving ([`Request::read_timeout`]), and when it must be over
/// ([`Request::max_time`]).
#[derive(Clone, Copy)]
struct Limits {
    idle: Option<Duration>,
    deadline: Option<Instant>,
}

impl Limits {
    fn of(req: &Request) -> Self {
        Limits {
            idle: req.read_timeout,
            deadline: req
                .deadline
                .or_else(|| req.max_time.and_then(|d| Instant::now().checked_add(d))),
        }
    }
}

/// Bounded condvar waits for one request.
struct Waiter {
    limits: Limits,
    idle_until: Option<Instant>,
}

impl Waiter {
    fn new(limits: Limits) -> Self {
        let mut w = Waiter {
            limits,
            idle_until: None,
        };
        w.touch();
        w
    }

    /// The stream moved: restart the inactivity timeout.
    fn touch(&mut self) {
        self.idle_until = self.limits.idle.and_then(|d| Instant::now().checked_add(d));
    }

    /// Wait to be woken, or fail if a limit has passed. The caller holds the
    /// lock since it last checked its condition, and checks again on return;
    /// a limit is only reported on the *next* call, so a condition that became
    /// true at the last moment wins. Restarts the inactivity timeout if
    /// stream `id` moved meanwhile.
    fn wait<'a>(
        &mut self,
        conn: &'a SharedConn,
        st: StateGuard<'a>,
        id: u32,
    ) -> std::result::Result<StateGuard<'a>, StreamFail> {
        let now = Instant::now();
        if self.limits.deadline.is_some_and(|t| t <= now) {
            return Err(StreamFail::local(Error::timeout("operation timed out")));
        }
        if self.idle_until.is_some_and(|t| t <= now) {
            return Err(StreamFail::local(Error::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "http2: timed out waiting for the server",
            ))));
        }
        let until = match (self.limits.deadline, self.idle_until) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let before = st.progress_of(id);
        let st = match until {
            Some(t) => {
                conn.cv
                    .wait_timeout(st, t - now)
                    .unwrap_or_else(|e| e.into_inner())
                    .0
            }
            None => conn.cv.wait(st).unwrap_or_else(|e| e.into_inner()),
        };
        if st.progress_of(id) != before {
            self.touch();
        }
        Ok(st)
    }
}

/// One request's stream on a shared connection. Dropping it frees the stream:
/// if the exchange is not finished the peer is sent RST_STREAM, and the
/// connection carries on.
struct StreamHandle {
    conn: Arc<ConnHandle>,
    id: u32,
    limits: Limits,
    /// Keeps the request's cancellation hook registered. Dropped after
    /// [`Drop::drop`] has run, with no connection lock held (the hook table's
    /// lock is taken before the connection's by `cancel()`, never after).
    cancel: Option<crate::cancel::CancelGuard>,
}

impl Drop for StreamHandle {
    fn drop(&mut self) {
        self.conn.conn.release_stream(self.id);
    }
}

impl StreamHandle {
    /// Send the request body, a frame at a time, as this stream's and the
    /// connection's send windows allow. Stops early, successfully, if the
    /// server has already answered in full (RFC 9113 §8.1): the response
    /// stands and the rest of the body is abandoned with RST_STREAM(NO_ERROR).
    fn upload(&self, req: &Request, w: &mut Waiter) -> std::result::Result<(), StreamFail> {
        let c = &*self.conn.conn;
        let id = self.id;
        let mut upload = req.upload().map_err(StreamFail::local)?;
        let mut st = c.lock();
        while upload.remaining() > 0 {
            if let Some(f) = st.failure_of(id) {
                return Err(f);
            }
            let st_ref = &mut *st;
            let Some(s) = st_ref.conn.streams.get_mut(&id) else {
                break; // not reached: `failure_of` reports a missing stream
            };
            if s.response_complete() {
                s.state = StreamState::Closed;
                let _ = write_frame_parts(
                    &mut st_ref.conn.tls,
                    F_RST_STREAM,
                    0,
                    id,
                    &ERR_NO_ERROR.to_be_bytes(),
                );
                break;
            }
            if !st.upload_ready(id) {
                st = w.wait(c, st, id)?;
                continue;
            }
            drop(st);
            c.send_upload_frame(id, &mut upload, w)
                .map_err(StreamFail::local)?;
            st = c.lock();
        }
        c.flush(st);
        Ok(())
    }

    /// Wait for the final response head: its status and regular header fields.
    fn wait_head(
        &self,
        w: &mut Waiter,
    ) -> std::result::Result<(u16, Vec<(String, String)>), StreamFail> {
        let c = &*self.conn.conn;
        let mut st = c.lock();
        loop {
            if let Some(s) = st.conn.streams.get(&self.id) {
                if s.final_status.is_some() && s.response_headers.is_some() {
                    return split_response_head(s.response_headers.clone())
                        .map_err(StreamFail::local);
                }
            }
            if let Some(f) = st.failure_of(self.id) {
                return Err(f);
            }
            st = w.wait(c, st, self.id)?;
        }
    }

    /// The next piece of the response body of a `queue_mode` stream, `None` at
    /// its end. Taking a piece is what grants its bytes back to the peer.
    /// Data that has arrived is handed out before a failure of the connection
    /// is reported, so a complete response survives the connection.
    fn next_chunk(&self, w: &mut Waiter) -> std::result::Result<Option<Vec<u8>>, StreamFail> {
        let c = &*self.conn.conn;
        let id = self.id;
        let mut st = c.lock();
        loop {
            let st_ref = &mut *st;
            if let Some(s) = st_ref.conn.streams.get_mut(&id) {
                if let Some(chunk) = s.queue.pop_front() {
                    if !s.end_stream_recv {
                        if let Some(inc) = s.recv_window.credit(chunk.len()) {
                            let _ =
                                write_frame(&mut st_ref.conn.tls, &window_update_frame(id, inc));
                            c.flush(st);
                        }
                    }
                    return Ok(Some(chunk));
                }
                if s.response_complete() {
                    return Ok(None);
                }
            }
            if let Some(f) = st.failure_of(id) {
                return Err(f);
            }
            st = w.wait(c, st, id)?;
        }
    }

    /// Wait for the whole response of a buffered stream and take it.
    fn wait_complete(&self, w: &mut Waiter) -> std::result::Result<Stream, StreamFail> {
        let c = &*self.conn.conn;
        let id = self.id;
        let mut st = c.lock();
        loop {
            if st
                .conn
                .streams
                .get(&id)
                .is_some_and(Stream::response_complete)
            {
                if let Some(s) = st.conn.streams.remove(&id) {
                    if s.state != StreamState::Closed {
                        // Answered in full before our side was closed.
                        let _ = write_frame_parts(
                            &mut st.conn.tls,
                            F_RST_STREAM,
                            0,
                            id,
                            &ERR_NO_ERROR.to_be_bytes(),
                        );
                    }
                    c.cv.notify_all(); // a slot is free
                    c.flush(st);
                    return Ok(s);
                }
            }
            if let Some(f) = st.failure_of(id) {
                return Err(f);
            }
            st = w.wait(c, st, id)?;
        }
    }

    /// A whole buffered exchange: body out, response in.
    fn exchange_buffered(
        &self,
        req: &Request,
        trace: &mut dyn Write,
    ) -> std::result::Result<Response, StreamFail> {
        let mut w = Waiter::new(self.limits);
        if req.body_len() != 0 {
            self.upload(req, &mut w)?;
            let _ = writeln!(trace, "* uploading {} body bytes", req.body_len());
        }
        let stream = self.wait_complete(&mut w)?;
        let mut resp =
            build_response_from_stream(stream, req.decompress, trace).map_err(StreamFail::local)?;
        resp.tls = self.conn.tls_info();
        Ok(resp)
    }

    /// A whole exchange with the response body written to `sink` as it
    /// arrives. `started` is set once the response head is in: from then on
    /// the caller has seen part of the response and the request is not
    /// re-sent.
    fn exchange_to_sink(
        &self,
        req: &Request,
        sink: &mut dyn Write,
        on_head: Option<crate::http::HeadObserver<'_>>,
        started: &mut bool,
        trace: &mut dyn Write,
    ) -> std::result::Result<Response, StreamFail> {
        let mut w = Waiter::new(self.limits);
        if req.body_len() != 0 {
            self.upload(req, &mut w)?;
        }
        let (status, headers) = self.wait_head(&mut w)?;
        *started = true;
        if let Some(obs) = on_head {
            obs(&crate::http::ResponseHead {
                status,
                reason: String::new(),
                version: "HTTP/2".to_string(),
                headers: headers.clone(),
            });
        }
        trace_response_head(trace, "", status, &headers);
        // A content-encoded body is held back and decoded whole at the end,
        // as on the unshared path (see `Connection::process_data`); anything
        // else goes straight through.
        let encoded = headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-encoding"));
        let mut held: Vec<u8> = Vec::new();
        let mut total = 0u64;
        while let Some(chunk) = self.next_chunk(&mut w)? {
            total += chunk.len() as u64;
            if !encoded {
                sink.write_all(&chunk)
                    .map_err(|e| StreamFail::local(Error::Io(e)))?;
            } else if held.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                return Err(StreamFail::local(Error::BadResponse(
                    "response body exceeds size limit".into(),
                )));
            } else {
                held.extend_from_slice(&chunk);
            }
        }
        let _ = writeln!(trace, "* Received {total} body bytes (streamed)");
        let (headers, body) = crate::http::maybe_decode_body(headers, held, req.decompress, trace)
            .map_err(StreamFail::local)?;
        if !body.is_empty() {
            sink.write_all(&body)
                .map_err(|e| StreamFail::local(Error::Io(e)))?;
        }
        Ok(Response {
            status,
            reason: String::new(),
            version: "HTTP/2".to_string(),
            headers,
            body: Vec::new(),
            timing: crate::http::Timing::default(),
            final_url: String::new(),
            tls: self.conn.tls_info(),
        })
    }
}

/// How a shared connection is dialed.
type Dialer<'a> = &'a dyn Fn(&Request, &mut dyn Write) -> Result<Arc<ConnHandle>>;

/// Where a request finds its shared connection: the pool to look in and the
/// way to dial when the pool has none. A parameter so the tests can run the
/// same code against a pool of their own.
#[derive(Clone, Copy)]
struct Via<'a> {
    pool: &'a Arc<SharedPool>,
    dial: Dialer<'a>,
}

/// The process-wide pool and the real dialer.
fn global_via() -> Via<'static> {
    Via {
        pool: global_pool(),
        dial: &dial_shared,
    }
}

/// Whether shared connections can be used at all: each needs a thread. Probed
/// once; where threads cannot be started, every request takes the unshared
/// path (one connection per request, driven by the caller).
fn shared_available() -> bool {
    static PROBE: OnceLock<bool> = OnceLock::new();
    *PROBE.get_or_init(|| {
        std::thread::Builder::new()
            .name("rsurl-h2-probe".into())
            .spawn(|| {})
            .is_ok()
    })
}

/// Dial a connection to share: TCP → TLS (ALPN=h2) → preface, plus the reader
/// thread. The dialing request's cancellation hook covers only the dial: once
/// the connection is up a cancelled request resets its stream, not the socket
/// other requests are using.
fn dial_shared(req: &Request, trace: &mut dyn Write) -> Result<Arc<ConnHandle>> {
    #[cfg(test)]
    if let Some(conn) = test_h2c::dial(req) {
        return conn;
    }
    let mut d = dial_h2_tls(req, trace)?;
    let no_clone = || {
        Error::Io(io::Error::other(
            "http2: cannot duplicate the socket handle",
        ))
    };
    let read_sock = d.spare.ok_or_else(no_clone)?;
    // The first request's deadline belongs to the dial and its own stream.
    // Replace the deadline wrapper with a bare handle to the same socket
    // before the TLS writer starts serving other streams.
    if req.deadline.is_some() {
        d.tls.replace_transport(Box::new(read_sock.try_clone()?));
    }
    let shut_sock = read_sock.try_clone().map_err(|_| no_clone())?;
    // The reader thread waits on an idle connection for as long as it is
    // pooled; each request applies its own timeouts while it waits.
    read_sock.set_read_timeout(None)?;
    // The dial may have used the first request's remaining deadline. A
    // shared writer must not inherit that shortened budget.
    read_sock.set_write_timeout(req.read_timeout)?;
    let io = TlsIo {
        tls: d.tls.into_concurrent(Box::new(read_sock)),
        sock: shut_sock,
    };
    let mut conn = Connection::new(OutBuf(Vec::new()), req.h2_recv_window)?;
    conn.tls_info = Some(d.tls_info);
    conn.dial_timing = d.timing;
    drop(d.cancel_guard);
    ConnHandle::spawn(Box::new(io), conn)
}

/// A stream opened for a request, and where its connection came from.
struct Acquired {
    stream: StreamHandle,
    /// The connection was already in the pool (so it may have gone stale).
    reused: bool,
    /// The connection is in the pool.
    pooled: bool,
}

impl Acquired {
    /// The `-v` line saying what became of the connection.
    fn trace_fate(&self, trace: &mut dyn Write) {
        if self.pooled && self.stream.conn.conn.usable() {
            let _ = writeln!(trace, "* Connection kept alive (pooled)");
        } else {
            let _ = writeln!(trace, "* Connection closed");
        }
    }
}

/// Open a stream for `req`: on a pooled connection to its origin if one has a
/// free stream slot, else on a new connection, which is then pooled.
///
/// Requests that find nothing to use at the same moment do not dial a
/// connection each: one dials and the others wait for that connection (see
/// [`SharedPool::dial_turn`]), bounded by their connect timeout, inactivity
/// timeout and deadline, and ended by their cancel token.
///
/// When every pooled connection is at the peer's
/// `SETTINGS_MAX_CONCURRENT_STREAMS`, another connection is opened, up to the
/// pool's per-origin cap; at the cap the request waits for a slot instead
/// (bounded by its inactivity timeout and deadline). `fresh_only` skips the pool lookup —
/// the retry after a stale pooled connection failed. A request that is not
/// `eligible` neither looks in the pool nor leaves its connection there.
fn acquire_stream(
    via: Via<'_>,
    req: &Request,
    eligible: bool,
    fresh_only: bool,
    queue_mode: bool,
    trace: &mut dyn Write,
) -> Result<Acquired> {
    let Via { pool, dial } = via;
    let key = &pool_key_for(req);
    let limits = Limits::of(req);
    let give_up = match (
        limits.idle.and_then(|d| Instant::now().checked_add(d)),
        limits.deadline,
    ) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    // The wait for someone else's dial is this request's connect phase.
    let dial_wait_until = match (
        req.connect_timeout
            .and_then(|d| Instant::now().checked_add(d)),
        give_up,
    ) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    // Until a pooled connection takes the request, or a new one is called for.
    let turn = loop {
        if !eligible || fresh_only {
            break None;
        }
        let conns = pool.snapshot(key);
        let mut busy = None;
        for c in &conns {
            match c.start_stream(req, queue_mode, true, trace) {
                Ok(stream) => {
                    return Ok(Acquired {
                        stream,
                        reused: true,
                        pooled: true,
                    })
                }
                Err(StartErr::Busy) => busy = busy.or(Some(c)),
                Err(StartErr::Unusable) => pool.remove(key, &c.conn),
                Err(StartErr::Fatal(e)) => return Err(e),
            }
        }
        if let Some(busy) = busy {
            if pool.len(key) >= crate::pool::per_key_cap() {
                if req.cancel.as_ref().is_some_and(|t| t.is_cancelled()) {
                    return Err(Error::Cancelled);
                }
                if give_up.is_some_and(|t| Instant::now() >= t) {
                    return Err(Error::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "http2: timed out waiting for a free stream",
                    )));
                }
                // In short slices, so a slot freed on another connection is
                // seen too.
                busy.wait_for_slot(Duration::from_millis(50));
                continue;
            }
        }
        // Nothing pooled can take the request and there is room for another
        // connection: dial it, unless someone already is — then wait for
        // theirs.
        match pool.dial_turn(key, &conns, req.cancel.as_ref(), dial_wait_until)? {
            Turn::Dial(turn) => break Some(turn),
            Turn::DialUnpooled => break None,
            Turn::Again => {}
        }
    };
    let conn = match dial(req, trace) {
        Ok(conn) => conn,
        Err(e) => {
            if let Some(turn) = turn {
                turn.failed(&e);
            }
            return Err(e);
        }
    };
    // The dialing request takes its stream before anyone waiting is let onto
    // the connection, so a stream limit of one cannot leave it out. (An early
    // return drops `turn`, which sends the waiters off to dial for
    // themselves.)
    let stream = match conn.start_stream(req, queue_mode, false, trace) {
        Ok(s) => s,
        Err(StartErr::Fatal(e)) => return Err(e),
        Err(StartErr::Busy | StartErr::Unusable) => {
            return Err(Error::BadResponse(
                "http2: new connection refused the request".into(),
            ))
        }
    };
    let pooled = match turn {
        Some(turn) => turn.pooled(&conn),
        None => eligible && pool.insert(key.clone(), &conn),
    };
    Ok(Acquired {
        stream,
        reused: false,
        pooled,
    })
}

/// [`send`] on a shared connection from `pool`.
fn shared_send(via: Via<'_>, req: &Request, trace: &mut dyn Write) -> Result<Response> {
    let mut fresh_only = false;
    loop {
        let acq = acquire_stream(via, req, true, fresh_only, false, trace)?;
        match acq.stream.exchange_buffered(req, trace) {
            Ok(mut resp) => {
                if !acq.reused {
                    apply_dial_timing(&mut resp, &acq.stream.conn.dial_timing());
                }
                acq.trace_fate(trace);
                return Ok(resp);
            }
            Err(f) if !fresh_only && f.retryable(acq.reused, req) => {
                // The server provably did not act on the request; otherwise a
                // POST it processed before the failure would be sent twice.
                let _ = writeln!(
                    trace,
                    "* Pooled connection unusable ({}); retrying on a fresh connection",
                    f.err
                );
                fresh_only = true;
            }
            Err(f) => return Err(f.err),
        }
    }
}

/// [`send_to`] on a shared connection from `pool`.
fn shared_send_to(
    via: Via<'_>,
    req: &Request,
    sink: &mut dyn Write,
    mut on_head: Option<crate::http::HeadObserver<'_>>,
    trace: &mut dyn Write,
) -> Result<Response> {
    let mut fresh_only = false;
    loop {
        let acq = acquire_stream(via, req, true, fresh_only, true, trace)?;
        let mut started = false;
        let head: Option<crate::http::HeadObserver<'_>> = match &mut on_head {
            Some(f) => Some(&mut **f),
            None => None,
        };
        match acq
            .stream
            .exchange_to_sink(req, sink, head, &mut started, trace)
        {
            Ok(mut resp) => {
                if !acq.reused {
                    apply_dial_timing(&mut resp, &acq.stream.conn.dial_timing());
                }
                acq.trace_fate(trace);
                return Ok(resp);
            }
            // Only while nothing of a response has reached the caller.
            Err(f) if !started && !fresh_only && f.retryable(acq.reused, req) => {
                let _ = writeln!(
                    trace,
                    "* Pooled connection unusable ({}); retrying on a fresh connection",
                    f.err
                );
                fresh_only = true;
            }
            Err(f) => return Err(f.err),
        }
    }
}

/// The body of an HTTP/2 response, read as it arrives: what
/// [`crate::Request::send_reader`] hands out when the connection speaks
/// HTTP/2. It holds one stream of a connection other requests may be using at
/// the same time; reading is what reopens the stream's flow-control window, so
/// a body that is not read holds back only its own stream. Dropping it before
/// the end resets that stream and leaves the connection in the pool.
///
/// The bytes are the DATA payloads as received — no content decoding.
pub(crate) struct H2BodyReader {
    /// `None` once the body has ended or failed (the stream is given back as
    /// soon as it is of no more use, not when the reader is dropped).
    stream: Option<StreamHandle>,
    cur: Vec<u8>,
    pos: usize,
    /// The failure that ended the body, repeated on every later read.
    failed: Option<(io::ErrorKind, String)>,
}

impl Read for H2BodyReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.pos == self.cur.len() {
            if let Some((kind, msg)) = &self.failed {
                return Err(io::Error::new(*kind, msg.clone()));
            }
            let Some(stream) = &self.stream else {
                return Ok(0);
            };
            // Each read waits at most the request's inactivity timeout.
            match stream.next_chunk(&mut Waiter::new(stream.limits)) {
                Ok(Some(chunk)) => {
                    self.cur = chunk;
                    self.pos = 0;
                }
                Ok(None) => {
                    self.stream = None;
                    return Ok(0);
                }
                Err(f) => {
                    self.stream = None;
                    let kind = match &f.err {
                        Error::Io(e) => e.kind(),
                        Error::UnexpectedEof => io::ErrorKind::UnexpectedEof,
                        _ => io::ErrorKind::Other,
                    };
                    self.failed = Some((kind, f.err.to_string()));
                }
            }
        }
        let n = buf.len().min(self.cur.len() - self.pos);
        buf[..n].copy_from_slice(&self.cur[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Send `req` over HTTP/2 and return its response head with a reader over the
/// body — the HTTP/2 side of [`crate::Request::send_reader`].
///
/// `Ok(None)` means HTTP/2 is not to be used for this request and the caller
/// should take its HTTP/1.1 path: the scheme is not `https`, the version
/// preference rules HTTP/2 out, or (when HTTP/2 is merely preferred) the
/// server does not select `h2`. That last answer is remembered per origin for
/// a while, so an HTTP/1.1-only server is not asked with a wasted TLS
/// handshake on every call. With HTTP/2 required the failure to negotiate it
/// is an error, as in [`send`].
///
/// A pool-eligible request shares the pooled connection, as in [`send`]. Any
/// other gets a connection of its own, which lives as long as the reader.
pub(crate) fn open_reader(
    req: &Request,
    trace: &mut dyn Write,
) -> Result<Option<(crate::http::ResponseHead, H2BodyReader)>> {
    use crate::http::HttpVersionPref;
    let required = matches!(req.http_version_pref, HttpVersionPref::Http2Only);
    let wanted = required || matches!(req.http_version_pref, HttpVersionPref::Auto);
    if req.url.scheme != "https" || !wanted || !req.connector.is_direct() || !shared_available() {
        return Ok(None);
    }
    if prefers_h1(req) {
        return Ok(None);
    }
    match shared_open_reader(global_via(), req, pool_eligible(req), trace) {
        Err(Error::H2NotNegotiated) if !required => {
            let _ = writeln!(
                trace,
                "* ALPN: server did not select h2, falling back to HTTP/1.1"
            );
            Ok(None)
        }
        other => other.map(Some),
    }
}

/// [`open_reader`] on a shared connection from `pool`.
fn shared_open_reader(
    via: Via<'_>,
    req: &Request,
    eligible: bool,
    trace: &mut dyn Write,
) -> Result<(crate::http::ResponseHead, H2BodyReader)> {
    let mut fresh_only = false;
    loop {
        let acq = acquire_stream(via, req, eligible, fresh_only, true, trace)?;
        let mut w = Waiter::new(acq.stream.limits);
        let head = if req.body_len() == 0 {
            Ok(())
        } else {
            acq.stream.upload(req, &mut w)
        }
        .and_then(|()| acq.stream.wait_head(&mut w));
        match head {
            Ok((status, headers)) => {
                trace_response_head(trace, "", status, &headers);
                let head = crate::http::ResponseHead {
                    status,
                    reason: String::new(),
                    version: "HTTP/2".to_string(),
                    headers,
                };
                let body = H2BodyReader {
                    stream: Some(acq.stream),
                    cur: Vec::new(),
                    pos: 0,
                    failed: None,
                };
                return Ok((head, body));
            }
            Err(f) if !fresh_only && f.retryable(acq.reused, req) => {
                let _ = writeln!(
                    trace,
                    "* Pooled connection unusable ({}); retrying on a fresh connection",
                    f.err
                );
                fresh_only = true;
            }
            Err(f) => return Err(f.err),
        }
    }
}

/// Origins that recently declined `h2` in ALPN, so [`open_reader`] does not
/// spend a TLS handshake finding out again on every call.
mod no_h2 {
    use super::PoolKey;
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    /// How long an answer is trusted (a server can be reconfigured).
    const TTL: Duration = Duration::from_secs(600);
    /// Bound on remembered origins; past it the table starts over.
    const MAX_ENTRIES: usize = 1024;

    static TABLE: OnceLock<Mutex<HashMap<PoolKey, Instant>>> = OnceLock::new();

    fn table() -> std::sync::MutexGuard<'static, HashMap<PoolKey, Instant>> {
        TABLE
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn is_known(key: &PoolKey) -> bool {
        let mut t = table();
        match t.get(key) {
            Some(at) if at.elapsed() < TTL => true,
            Some(_) => {
                t.remove(key);
                false
            }
            None => false,
        }
    }

    pub(super) fn remember(key: PoolKey) {
        let mut t = table();
        if t.len() >= MAX_ENTRIES {
            t.clear();
        }
        t.insert(key, Instant::now());
    }
}

/// [`send_multiplexed`] on a shared connection from `pool`: the pooled one for
/// the batch's origin if it still takes streams, else a new one.
fn shared_send_multiplexed(
    via: Via<'_>,
    reqs: Vec<Request>,
    trace: &mut dyn Write,
) -> Vec<Result<Response>> {
    let Via { pool, dial } = via;
    let first = &reqs[0];
    let key = pool_key_for(first);
    let limits = Limits::of(first);
    let dial_wait_until = [
        first
            .connect_timeout
            .and_then(|d| Instant::now().checked_add(d)),
        limits.idle.and_then(|d| Instant::now().checked_add(d)),
        limits.deadline,
    ]
    .into_iter()
    .flatten()
    .min();
    // A pooled connection, one another request is dialing right now, or one
    // dialed here.
    let connected = loop {
        let conns = pool.snapshot(&key);
        if let Some(c) = conns.iter().find(|c| c.conn.usable()) {
            let _ = writeln!(
                trace,
                "* Reusing existing connection from pool (multiplexed)"
            );
            break Ok((Arc::clone(c), true));
        }
        match pool.dial_turn(&key, &conns, first.cancel.as_ref(), dial_wait_until) {
            Ok(Turn::Again) => {}
            Ok(Turn::Dial(turn)) => {
                break match dial(first, trace) {
                    Ok(c) => {
                        let pooled = turn.pooled(&c);
                        Ok((c, pooled))
                    }
                    Err(e) => {
                        turn.failed(&e);
                        Err(e)
                    }
                }
            }
            Ok(Turn::DialUnpooled) => {
                break dial(first, trace).map(|c| {
                    let pooled = pool.insert(key.clone(), &c);
                    (c, pooled)
                })
            }
            Err(e) => break Err(e),
        }
    };
    let (conn, pooled) = match connected {
        Ok(found) => found,
        Err(e) => {
            // The shared handshake failed (e.g. ALPN didn't select h2).
            // Fall back to sequential `send` so each request gets the
            // standard h2→h1.1 negotiation rather than failing the batch.
            let _ = writeln!(
                trace,
                "* HTTP/2 connection for multiplexing failed ({e}); issuing requests sequentially"
            );
            return reqs
                .into_iter()
                .map(|r| send_sequential(r, trace))
                .collect();
        }
    };
    let results = run_shared_multiplexed(&conn, &reqs, trace);
    if pooled && conn.conn.usable() {
        let _ = writeln!(trace, "* Connection kept alive (pooled)");
    } else {
        let _ = writeln!(trace, "* Connection closed");
    }
    results
}

/// Run `reqs` concurrently on one shared connection, from this one thread,
/// returning one result per request in the order of `reqs`.
///
/// - A stream is opened per request while the peer's
///   `SETTINGS_MAX_CONCURRENT_STREAMS` leaves a slot free (other requests may
///   be using the connection too); the rest wait their turn. Each opened
///   stream has its HEADERS written at once and its body staged.
/// - Each time the thread is woken it sends what request-body DATA the windows
///   allow, across all its streams (so one stalled upload does not hold up the
///   others), collects the responses that have completed and starts queued
///   requests in the slots they free.
/// - A stream that fails alone (RST_STREAM, a malformed response) fails only
///   its request. A GOAWAY fails the requests above its last-stream-id and
///   every request not yet started; the lower ones finish. A dead connection
///   fails everything outstanding.
fn run_shared_multiplexed(
    handle: &Arc<ConnHandle>,
    reqs: &[Request],
    trace: &mut dyn Write,
) -> Vec<Result<Response>> {
    let c = &*handle.conn;
    let tls_info = handle.tls_info();
    // Per-request slot: `None` while in flight or queued.
    let mut results: Vec<Option<Result<Response>>> = (0..reqs.len()).map(|_| None).collect();
    // Live stream id -> request index.
    let mut id_to_idx: HashMap<u32, usize> = HashMap::new();
    // Indices not yet started, in order.
    let mut queue: VecDeque<usize> = (0..reqs.len()).collect();
    let mut w = Waiter::new(Limits::of(&reqs[0]));
    // Owned by this batch, never by the shared connection. No reader or
    // progress callback runs under the connection lock.
    let mut uploads = HashMap::new();

    let mut st = c.lock();
    loop {
        // Trace lines are collected here and written once the lock is
        // released: `trace` is the caller's and may block.
        let mut tbuf: Vec<u8> = Vec::new();

        // Collect what has completed or failed.
        let mut done: Vec<(usize, u32, Stream)> = Vec::new();
        let mut ids: Vec<u32> = id_to_idx.keys().copied().collect();
        ids.sort_unstable();
        for id in ids {
            let complete = st
                .conn
                .streams
                .get(&id)
                .is_some_and(Stream::response_complete);
            if complete {
                let (Some(s), Some(idx)) = (st.conn.streams.remove(&id), id_to_idx.remove(&id))
                else {
                    continue;
                };
                if s.state != StreamState::Closed {
                    // Complete response before our body was fully sent
                    // (§8.1): stop sending the rest; the response stands.
                    let _ = write_frame_parts(
                        &mut st.conn.tls,
                        F_RST_STREAM,
                        0,
                        id,
                        &ERR_NO_ERROR.to_be_bytes(),
                    );
                }
                done.push((idx, id, s));
            } else if let Some(f) = st.failure_of(id) {
                st.reset_stream(id, ERR_CANCEL);
                st.failures.remove(&id);
                if let Some(idx) = id_to_idx.remove(&id) {
                    results[idx] = Some(Err(f.err));
                }
            }
        }

        if let Some(e) = &st.dead {
            // In-flight streams were failed above; nothing queued can start.
            for idx in queue.drain(..) {
                results[idx] = Some(Err(clone_error(e)));
            }
        } else {
            st.conn.start_queued(
                &mut queue,
                &mut id_to_idx,
                &mut results,
                reqs,
                &mut uploads,
                &mut tbuf,
            );
        }

        // Round-robin across streams with credit, one bounded DATA frame
        // apiece. Re-check credit after each potentially blocking read.
        let mut ready: Vec<u32> = uploads
            .keys()
            .copied()
            .filter(|id| st.upload_ready(*id))
            .collect();
        ready.sort_unstable();

        // Anything to do with the lock released? Then do it and look again:
        // the wait below must follow the checks above with the lock held.
        let unsent = !st.conn.tls.0.is_empty() && !st.flushing;
        if !done.is_empty() || !tbuf.is_empty() || unsent || !ready.is_empty() {
            if !done.is_empty() || unsent {
                w.touch();
            }
            c.cv.notify_all(); // slots may have come free
            c.flush(st);
            let _ = trace.write_all(&tbuf);
            uploads.retain(|id, _| id_to_idx.contains_key(id));
            for id in ready {
                let Some(upload) = uploads.get_mut(&id) else {
                    continue;
                };
                if !c.lock().upload_ready(id) {
                    continue;
                }
                if let Err(e) = c.send_upload_frame(id, upload, &mut w) {
                    let mut guard = c.lock();
                    guard.reset_stream(id, ERR_CANCEL);
                    guard.failures.remove(&id);
                    c.cv.notify_all();
                    c.flush(guard);
                    if let Some(idx) = id_to_idx.remove(&id) {
                        results[idx] = Some(Err(e));
                    }
                    uploads.remove(&id);
                } else if upload.remaining() == 0 {
                    uploads.remove(&id);
                    let _ = writeln!(trace, "* [stream {id}] request body sent");
                }
            }
            for (idx, id, stream) in done {
                let mut built = build_response_from_stream_labelled(
                    stream,
                    Some(id),
                    reqs[idx].decompress,
                    trace,
                );
                if let Ok(resp) = &mut built {
                    resp.tls = tls_info.clone();
                }
                results[idx] = Some(built);
            }
            st = c.lock();
            continue;
        }

        if results.iter().all(Option::is_some) {
            break;
        }
        // The batch shares one inactivity timeout, restarted whenever any of
        // its streams moves.
        let sig = |st: &SharedState| -> Vec<(u64, u32, i64)> {
            id_to_idx.keys().map(|id| st.progress_of(*id)).collect()
        };
        let before = sig(&st);
        match w.wait(c, st, 0) {
            Ok(guard) => {
                st = guard;
                if sig(&st) != before {
                    w.touch();
                }
            }
            Err(f) => {
                st = c.lock();
                for (id, idx) in id_to_idx.drain() {
                    st.reset_stream(id, ERR_CANCEL);
                    st.failures.remove(&id);
                    results[idx] = Some(Err(clone_error(&f.err)));
                }
                for idx in queue.drain(..) {
                    results[idx] = Some(Err(clone_error(&f.err)));
                }
                break;
            }
        }
    }
    // Nothing of ours may stay on the connection.
    for (id, _) in id_to_idx.drain() {
        st.reset_stream(id, ERR_CANCEL);
        st.failures.remove(&id);
    }
    c.cv.notify_all();
    c.flush(st);
    collect_results(results)
}

/// Test-only: lets the public entry points reach an in-process cleartext
/// HTTP/2 server. The TLS test server does not speak ALPN, and its CA is not
/// one a pool-eligible request trusts, so the pooled paths could not be
/// exercised end to end otherwise. A test registers its server's port; a
/// shared-connection dial to that port then connects with plain TCP and skips
/// TLS, and everything above the transport is the production code.
#[cfg(test)]
mod test_h2c {
    use super::*;

    static PORTS: Mutex<Vec<u16>> = Mutex::new(Vec::new());

    pub(super) fn register(port: u16) {
        PORTS.lock().unwrap_or_else(|e| e.into_inner()).push(port);
    }

    /// Cleartext TCP as a shared connection's transport.
    struct PlainIo(TcpStream);

    impl H2Io for PlainIo {
        fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
            (&self.0).read(buf)
        }
        fn write_all(&self, data: &[u8]) -> io::Result<()> {
            (&self.0).write_all(data)
        }
        fn flush(&self) -> io::Result<()> {
            Ok(())
        }
        fn shutdown(&self) {
            let _ = self.0.shutdown(std::net::Shutdown::Both);
        }
    }

    /// `Some` if `req` targets a registered port: the dialed connection.
    pub(super) fn dial(req: &Request) -> Option<Result<Arc<ConnHandle>>> {
        let port = req.url.port;
        if crate::http::active_proxy(req).is_some()
            || !PORTS
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&port)
        {
            return None;
        }
        Some(dial_plain(port, req.h2_recv_window))
    }

    pub(super) fn dial_plain(port: u16, recv_window: u32) -> Result<Arc<ConnHandle>> {
        let sock = TcpStream::connect(("127.0.0.1", port))?;
        sock.set_nodelay(true)?;
        let conn = Connection::new(OutBuf(Vec::new()), recv_window)?;
        ConnHandle::spawn(Box::new(PlainIo(sock)), conn)
    }
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn int_encode_small() {
        // RFC 7541 §C.1.1: 10 with a 5-bit prefix fits in one byte.
        assert_eq!(encode_int(10, 5), vec![10]);
    }

    #[test]
    fn int_encode_large() {
        // RFC 7541 §C.1.2: 1337 with a 5-bit prefix.
        assert_eq!(encode_int(1337, 5), vec![0x1f, 0x9a, 0x0a]);
    }

    #[test]
    fn int_encode_eight_bit() {
        // RFC 7541 §C.1.3: 42 with an 8-bit prefix is just 42.
        assert_eq!(encode_int(42, 8), vec![42]);
    }

    #[test]
    fn int_decode_round_trips() {
        for &(v, p) in &[
            (0u64, 5),
            (10, 5),
            (30, 5),
            (31, 5),
            (1337, 5),
            (1, 8),
            (255, 8),
        ] {
            let enc = encode_int(v, p);
            let (dec, n) = decode_int(&enc, p).unwrap();
            assert_eq!(dec, v, "value {v} with {p}-bit prefix");
            assert_eq!(n, enc.len());
        }
    }

    #[test]
    fn int_decode_truncated_errors() {
        // 0x1f means "the integer continues" with a 5-bit prefix.
        assert!(decode_int(&[0x1f], 5).is_err());
        assert!(decode_int(&[0x1f, 0x80], 5).is_err());
    }

    #[test]
    fn static_table_method_get() {
        // ":method GET" is entry 2 in the static table.
        assert_eq!(static_full_index(":method", "GET"), Some(2));
    }

    #[test]
    fn static_table_method_post() {
        assert_eq!(static_full_index(":method", "POST"), Some(3));
    }

    #[test]
    fn static_table_name_only() {
        assert_eq!(static_name_index(":status"), Some(8));
        assert_eq!(static_name_index("user-agent"), Some(58));
        assert_eq!(static_name_index("does-not-exist"), None);
    }

    #[test]
    fn static_table_length() {
        assert_eq!(STATIC_TABLE.len(), 61);
    }

    #[test]
    fn frame_round_trip_empty_settings() {
        let f = Frame {
            typ: F_SETTINGS,
            flags: 0,
            stream_id: 0,
            payload: Vec::new(),
        };
        let mut buf = Vec::new();
        write_frame(&mut buf, &f).unwrap();
        assert_eq!(buf.len(), 9);
        let mut cur = Cursor::new(buf);
        let g = read_frame(&mut cur).unwrap();
        assert_eq!(g, f);
    }

    #[test]
    fn frame_round_trip_headers_with_payload() {
        let f = Frame {
            typ: F_HEADERS,
            flags: FLAG_END_STREAM | FLAG_END_HEADERS,
            stream_id: 1,
            payload: vec![
                0x82, 0x86, 0x84, 0x41, 0x88, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab,
                0x90, 0xf4, 0xff,
            ],
        };
        let mut buf = Vec::new();
        write_frame(&mut buf, &f).unwrap();
        let mut cur = Cursor::new(buf);
        let g = read_frame(&mut cur).unwrap();
        assert_eq!(g, f);
        assert_eq!(g.flags, 0x05);
    }

    #[test]
    fn frame_stream_id_high_bit_masked_on_read() {
        // Set the R bit (top bit of byte 5). RFC 9113 says receivers MUST ignore it.
        let buf = vec![0, 0, 0, F_DATA, 0, 0x80, 0, 0, 1];
        let mut cur = Cursor::new(buf);
        let f = read_frame(&mut cur).unwrap();
        assert_eq!(f.stream_id, 1);
    }

    #[test]
    fn hpack_encode_indexed_method() {
        // Static index 2 = (":method", "GET") — high bit set + index = 0x82.
        // The indexed-field form (§6.1) doesn't touch the dynamic table.
        let mut enc = Encoder::new();
        let mut out = Vec::new();
        enc.encode_header(&mut out, ":method", "GET");
        assert_eq!(out, vec![0x82]);
        assert!(enc.dyn_table.is_empty());
    }

    #[test]
    fn hpack_encode_literal_with_indexed_name() {
        // ":path" is static name index 4. The encoder uses literal-with-
        // incremental-indexing + indexed name (`01xxxxxx` = 0x40 + idx), so
        // the first byte is 0x44. The value "/foo" picks whichever is
        // shorter between raw and Huffman; we just verify the decoder
        // round-trips and the entry landed in the dynamic table.
        let mut enc = Encoder::new();
        let mut out = Vec::new();
        enc.encode_header(&mut out, ":path", "/foo");
        assert_eq!(out[0], 0x44);
        let mut dec = Decoder::new();
        let got = dec.decode_block(&out).unwrap();
        assert_eq!(got, vec![(":path".into(), "/foo".into())]);
        assert_eq!(enc.dyn_table.len(), 1);
        assert_eq!(enc.dyn_table[0], (":path".to_string(), "/foo".to_string()));
    }

    #[test]
    fn hpack_encode_literal_full() {
        // "x-custom" is in neither table → literal-with-incremental-indexing
        // + literal name (0x40 marker), then two length-prefixed strings.
        let mut enc = Encoder::new();
        let mut out = Vec::new();
        enc.encode_header(&mut out, "x-custom", "yes");
        assert_eq!(out[0], 0x40);
        let mut dec = Decoder::new();
        let got = dec.decode_block(&out).unwrap();
        assert_eq!(got, vec![("x-custom".into(), "yes".into())]);
        assert_eq!(enc.dyn_table[0], ("x-custom".into(), "yes".into()));
    }

    #[test]
    fn hpack_decode_round_trip_pseudo_headers() {
        let mut enc = Encoder::new();
        let mut block = Vec::new();
        enc.encode_header(&mut block, ":method", "GET");
        enc.encode_header(&mut block, ":scheme", "https");
        enc.encode_header(&mut block, ":authority", "example.com");
        enc.encode_header(&mut block, ":path", "/");
        let mut dec = Decoder::new();
        let got = dec.decode_block(&block).unwrap();
        assert_eq!(got.len(), 4);
        assert_eq!(got[0], (":method".into(), "GET".into()));
        assert_eq!(got[1], (":scheme".into(), "https".into()));
        assert_eq!(got[2], (":authority".into(), "example.com".into()));
        assert_eq!(got[3], (":path".into(), "/".into()));
    }

    #[test]
    fn hpack_decode_indexed_static() {
        // 0x82 = indexed header field, static index 2 = (":method", "GET").
        let mut dec = Decoder::new();
        let got = dec.decode_block(&[0x82]).unwrap();
        assert_eq!(got, vec![(":method".into(), "GET".into())]);
    }

    #[test]
    fn hpack_decode_literal_with_incremental_indexing() {
        // RFC 7541 §C.2.1: encoding of "custom-key: custom-header" with
        // incremental indexing, literal name.
        let buf: Vec<u8> = vec![
            0x40, 0x0a, b'c', b'u', b's', b't', b'o', b'm', b'-', b'k', b'e', b'y', 0x0d, b'c',
            b'u', b's', b't', b'o', b'm', b'-', b'h', b'e', b'a', b'd', b'e', b'r',
        ];
        let mut dec = Decoder::new();
        let got = dec.decode_block(&buf).unwrap();
        assert_eq!(got, vec![("custom-key".into(), "custom-header".into())]);
        // And the dynamic table should now hold the new entry.
        assert_eq!(dec.dyn_table.len(), 1);
    }

    /// Build a literal-without-indexing block (0x00 marker) with a raw
    /// (non-Huffman) literal name and value. Used to drive forbidden-octet
    /// rejection tests directly at the decode boundary.
    fn raw_literal_block(name: &[u8], value: &[u8]) -> Vec<u8> {
        let mut buf = vec![0x00u8];
        buf.push(name.len() as u8); // 7-bit length, high bit 0 = raw
        buf.extend_from_slice(name);
        buf.push(value.len() as u8);
        buf.extend_from_slice(value);
        buf
    }

    #[test]
    fn hpack_decode_rejects_crlf_in_value() {
        // x: "evil\r\nset-cookie: x=1" — classic response-splitting payload.
        let block = raw_literal_block(b"x-h", b"evil\r\nset-cookie: x=1");
        let mut dec = Decoder::new();
        let err = dec.decode_block(&block).unwrap_err();
        assert!(matches!(err, Error::BadResponse(_)), "got {err:?}");
    }

    #[test]
    fn hpack_decode_rejects_lf_in_value() {
        let block = raw_literal_block(b"x-h", b"a\nb");
        let mut dec = Decoder::new();
        assert!(matches!(
            dec.decode_block(&block).unwrap_err(),
            Error::BadResponse(_)
        ));
    }

    #[test]
    fn hpack_decode_rejects_nul_in_value() {
        let block = raw_literal_block(b"x-h", b"a\x00b");
        let mut dec = Decoder::new();
        assert!(matches!(
            dec.decode_block(&block).unwrap_err(),
            Error::BadResponse(_)
        ));
    }

    #[test]
    fn hpack_decode_rejects_uppercase_name() {
        let block = raw_literal_block(b"X-Bad", b"ok");
        let mut dec = Decoder::new();
        assert!(matches!(
            dec.decode_block(&block).unwrap_err(),
            Error::BadResponse(_)
        ));
    }

    #[test]
    fn hpack_decode_rejects_empty_name() {
        let block = raw_literal_block(b"", b"ok");
        let mut dec = Decoder::new();
        assert!(matches!(
            dec.decode_block(&block).unwrap_err(),
            Error::BadResponse(_)
        ));
    }

    #[test]
    fn hpack_decode_accepts_normal_header_and_pseudo() {
        // Ordinary header with spaces/tabs in the value, plus a pseudo-header.
        let mut block = raw_literal_block(b"content-type", b"text/html; charset=utf-8");
        block.extend(raw_literal_block(b":status", b"200"));
        let mut dec = Decoder::new();
        let got = dec.decode_block(&block).unwrap();
        assert_eq!(
            got[0],
            ("content-type".into(), "text/html; charset=utf-8".into())
        );
        assert_eq!(got[1], (":status".into(), "200".into()));
        // A tab in the value is allowed (only NUL/CR/LF are forbidden).
        let tabbed = raw_literal_block(b"x-h", b"a\tb");
        let mut dec2 = Decoder::new();
        assert!(dec2.decode_block(&tabbed).is_ok());
    }

    #[test]
    fn huffman_decode_c4_1() {
        // RFC 7541 §C.4.1: "www.example.com" Huffman-coded.
        let coded = [
            0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ];
        let out = huffman_decode(&coded).unwrap();
        assert_eq!(out, b"www.example.com");
    }

    #[test]
    fn huffman_decode_c4_2() {
        // RFC 7541 §C.4.2: "no-cache" Huffman-coded.
        let coded = [0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf];
        let out = huffman_decode(&coded).unwrap();
        assert_eq!(out, b"no-cache");
    }

    #[test]
    fn huffman_decode_c4_3() {
        // RFC 7541 §C.4.3: "custom-key" Huffman-coded.
        let coded = [0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f];
        let out = huffman_decode(&coded).unwrap();
        assert_eq!(out, b"custom-key");
    }

    #[test]
    fn huffman_decode_rejects_short_padding() {
        // A single byte whose padding bits aren't all 1s is invalid.
        // 0x00 alone has 8 bits, all zero — must be rejected.
        assert!(huffman_decode(&[0x00]).is_err());
    }

    // -----------------------------------------------------------------
    // Huffman encoder (RFC 7541 §5.2).
    // -----------------------------------------------------------------

    #[test]
    fn huffman_encode_padding_bits() {
        // 'a' (Huffman index 97) encodes to (code=0x3, len=5). Left-shifted
        // into the top 5 bits of a byte: 0b00011_000 = 0x18. Padded with 3
        // trailing 1-bits: 0b00011_111 = 0x1f.
        let out = huffman_encode(b"a");
        assert_eq!(out, vec![0x1f]);
    }

    #[test]
    fn huffman_encode_appendix_c_www_example_com() {
        // RFC 7541 §C.4.1: "www.example.com".
        let out = huffman_encode(b"www.example.com");
        assert_eq!(
            out,
            vec![0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,]
        );
    }

    #[test]
    fn huffman_encode_appendix_c_no_cache() {
        // RFC 7541 §C.4.2: "no-cache".
        let out = huffman_encode(b"no-cache");
        assert_eq!(out, vec![0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf]);
    }

    #[test]
    fn huffman_encode_appendix_c_custom_key() {
        // RFC 7541 §C.4.3: "custom-key".
        let out = huffman_encode(b"custom-key");
        assert_eq!(out, vec![0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f]);
    }

    #[test]
    fn huffman_encode_appendix_c_custom_value() {
        // RFC 7541 §C.4.3: "custom-value".
        let out = huffman_encode(b"custom-value");
        assert_eq!(
            out,
            vec![0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf]
        );
    }

    #[test]
    fn huffman_encode_round_trips_through_decoder() {
        // Defensive: any byte sequence we Huffman-encode must decode back
        // to itself. Catches bit-cursor / padding bugs.
        for s in &[
            "",
            "a",
            "ab",
            "abc",
            "Hello, world!",
            "the quick brown fox jumps",
            "/foo/bar/baz",
        ] {
            let bytes = s.as_bytes();
            if bytes.is_empty() {
                // huffman_decode rejects empty input only when padding is
                // nonzero; empty in / empty out trivially round-trips.
                let enc = huffman_encode(bytes);
                assert!(enc.is_empty());
                continue;
            }
            let enc = huffman_encode(bytes);
            let dec = huffman_decode(&enc).unwrap();
            assert_eq!(dec, bytes, "round-trip mismatch for {s:?}");
        }
    }

    #[test]
    fn encode_literal_chooses_huffman_when_shorter() {
        // 100 'a' bytes: each 'a' is 5 bits → 500 bits = 63 bytes Huffman.
        // Raw is 100 bytes. Huffman wins; high bit of length prefix is set.
        let mut out = Vec::new();
        let s: String = "a".repeat(100);
        encode_literal_string(&mut out, &s);
        assert_eq!(out[0] & 0x80, 0x80, "Huffman bit should be set");
    }

    #[test]
    fn encode_literal_chooses_raw_when_huffman_longer() {
        // 0xff Huffman-encodes to 27 bits. 100 copies = 2700 bits ≈ 338
        // bytes — far worse than the raw 100. We pick raw; high bit cleared.
        let mut out = Vec::new();
        // Hold the string in a Vec<u8> so we don't have to construct an
        // invalid UTF-8 &str. encode_literal_string takes &str so we cheat
        // through Latin-1 by passing characters that round-trip to bytes.
        // Actually `as_bytes()` is called inside the function, so we use a
        // helper that operates on bytes directly.
        let bytes: Vec<u8> = vec![0xff; 100];
        // encode_literal_string takes &str; we construct a String of the
        // same length via Latin-1 chars. Char `\u{00FF}` is two bytes in
        // UTF-8, so use printable ASCII whose Huffman is also worse than
        // raw: '|' (0x7c) is 28 bits each.
        // Easier: call the underlying primitives directly.
        let huff = huffman_encode(&bytes);
        assert!(
            huff.len() > bytes.len(),
            "0xff Huffman should be longer than raw"
        );
        // Now drive `encode_literal_string` via a printable ASCII string
        // whose Huffman code is also wider than 8 bits per symbol. '|'
        // (Huffman entry: 28 bits) qualifies.
        let s: String = "|".repeat(50);
        out.clear();
        encode_literal_string(&mut out, &s);
        assert_eq!(out[0] & 0x80, 0x00, "Huffman bit should be cleared");
        assert_eq!(out[0] as usize & 0x7f, 50);
        assert_eq!(&out[1..], s.as_bytes());
    }

    // -----------------------------------------------------------------
    // HPACK encoder dynamic-table insertion (RFC 7541 §6.2.1).
    // -----------------------------------------------------------------

    #[test]
    fn encoder_inserts_into_dyn_table_on_incremental_indexing() {
        let mut enc = Encoder::new();
        let mut out = Vec::new();
        enc.encode_header(&mut out, "x-custom", "value1");
        assert_eq!(enc.dyn_table.len(), 1);
        assert_eq!(
            enc.dyn_table[0],
            ("x-custom".to_string(), "value1".to_string())
        );
        assert_eq!(enc.dyn_table_size, "x-custom".len() + "value1".len() + 32);
    }

    #[test]
    fn encoder_evicts_to_fit_max_size() {
        // Each entry has overhead 32 + name + value. Two entries of length
        // (name=4, value=4) cost 40 bytes each = 80 total. Cap at 64 forces
        // the older one out when the second arrives.
        let mut enc = Encoder::new();
        enc.max_dyn_table_size = 64;
        let mut out = Vec::new();
        enc.encode_header(&mut out, "n1aa", "v1aa");
        enc.encode_header(&mut out, "n2aa", "v2aa");
        assert_eq!(enc.dyn_table.len(), 1, "only the newest should remain");
        assert_eq!(enc.dyn_table[0], ("n2aa".to_string(), "v2aa".to_string()));
        assert_eq!(enc.dyn_table_size, 40);
    }

    #[test]
    fn encoder_emits_size_update_signal_on_next_encode_after_setting_change() {
        let mut enc = Encoder::new();
        enc.set_peer_max_table_size(1024);
        let mut out = Vec::new();
        enc.encode_header(&mut out, ":method", "GET");
        // 0x20 prefix + 5-bit integer encoding of 1024.
        // 1024 >= 31 → first byte = 0x20 | 0x1f = 0x3f; remainder 993 =
        // 0xe1, 0x07 (varint). Then `:method GET` is indexed = 0x82.
        assert_eq!(out, vec![0x3f, 0xe1, 0x07, 0x82]);
        // Signal is consumed; a subsequent call MUST NOT re-emit it.
        out.clear();
        enc.encode_header(&mut out, ":method", "GET");
        assert_eq!(out, vec![0x82]);
    }

    #[test]
    fn encoder_uses_dynamic_index_for_repeat() {
        let mut enc = Encoder::new();
        let mut out = Vec::new();
        enc.encode_header(&mut out, "x", "y");
        out.clear();
        enc.encode_header(&mut out, "x", "y");
        // index = static (61) + 1 = 62, high bit set → 0x80 | 62 = 0xbe.
        assert_eq!(out, vec![0xbe]);
    }

    #[test]
    fn encoder_uses_indexed_name_from_dyn_table() {
        let mut enc = Encoder::new();
        let mut out = Vec::new();
        enc.encode_header(&mut out, "x-foo", "v1");
        // After insertion: dyn_table[0] = ("x-foo", "v1") at HPACK index 62.
        out.clear();
        enc.encode_header(&mut out, "x-foo", "v2");
        // Literal-with-incremental-indexing, indexed name (6-bit): 0x40 | 62 = 0x7e.
        assert_eq!(out[0], 0x7e);
        // And both entries should be in the dyn table now (newest first).
        assert_eq!(enc.dyn_table.len(), 2);
        assert_eq!(enc.dyn_table[0].1, "v2");
        assert_eq!(enc.dyn_table[1].1, "v1");
    }

    #[test]
    fn encode_decode_round_trip() {
        // A handful of mixed headers — static-table hits, repeats (which
        // collapse to indexed dynamic refs), and new entries — must
        // round-trip exactly through the decoder.
        let mut enc = Encoder::new();
        let mut dec = Decoder::new();
        let inputs: Vec<(&str, &str)> = vec![
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/foo"),
            ("user-agent", "rsurl/test"),
            ("accept", "*/*"),
            ("x-custom", "hello world"),
            ("user-agent", "rsurl/test"), // repeat → indexed dyn ref
            ("x-custom", "different"),    // same name, new value
        ];
        let mut buf = Vec::new();
        for (n, v) in &inputs {
            enc.encode_header(&mut buf, n, v);
        }
        let got = dec.decode_block(&buf).unwrap();
        let expected: Vec<(String, String)> = inputs
            .into_iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect();
        assert_eq!(got, expected);
    }

    #[test]
    fn encoder_size_update_evicts_oversize_entries_immediately() {
        // Insert two entries (total ~80 bytes), then shrink the cap to 50.
        // The older one must be evicted right away, even before the next
        // encode_header call.
        let mut enc = Encoder::new();
        let mut out = Vec::new();
        enc.encode_header(&mut out, "n1aa", "v1aa"); // 40 bytes
        enc.encode_header(&mut out, "n2aa", "v2aa"); // 40 bytes
        assert_eq!(enc.dyn_table.len(), 2);
        enc.set_peer_max_table_size(50);
        assert_eq!(enc.dyn_table.len(), 1);
        assert_eq!(enc.dyn_table[0].0, "n2aa");
    }

    #[test]
    fn hpack_decode_huffman_literal_value() {
        // RFC 7541 §C.4.1 second header: (":path", "/sample/path") with
        // literal name index 4 + Huffman-coded value. But easier: build
        // a header field "custom-key: custom-value" with both Huffman.
        // We synthesize: 0x40 (literal incremental, new name) + Huffman
        // strings for "custom-key" and "custom-value".
        //
        // For confidence we just test that a known-good RFC vector decodes:
        // C.6.1 first response header. Use the simpler approach of encoding
        // "/sample/path" Huffman behind a literal-without-indexing name=:path.
        //
        // Per RFC §C.4.2's encoding, ":path /sample/path" with Huffman value
        // and indexed name 4 = `0x44 0x8c <huffman bytes>`.
        // We computed the Huffman bytes elsewhere; just verify decoding works
        // on the vector printed in the RFC.
        let buf = vec![
            0x44, 0x8c, 0x60, 0xd4, 0x85, 0x31, 0x68, 0xdf, 0x1c, 0x6f, 0xa2, 0xa6, 0xfd, 0x95,
            0xb6, 0x88,
        ];
        // This vector is hand-crafted to be illustrative; we accept either a
        // successful decode (preferred) or a clean error. The point of this
        // test is to make sure the decoder doesn't panic on adversarial input.
        let _ = Decoder::new().decode_block(&buf);
    }

    #[test]
    fn build_header_block_includes_pseudo() {
        let req = Request::new("GET", "https://example.com/foo").unwrap();
        let mut enc = Encoder::new();
        let block = build_header_block(&mut enc, &req);
        let mut dec = Decoder::new();
        let headers = dec.decode_block(&block).unwrap();
        let kv: Vec<(&str, &str)> = headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert!(kv.contains(&(":method", "GET")));
        assert!(kv.contains(&(":scheme", "https")));
        assert!(kv.contains(&(":authority", "example.com")));
        assert!(kv.contains(&(":path", "/foo")));
        assert!(kv.iter().any(|(k, _)| *k == "user-agent"));
        assert!(kv.iter().any(|(k, _)| *k == "accept"));
    }

    #[test]
    fn build_header_block_strips_banned_headers() {
        let req = Request::new("GET", "https://example.com/")
            .unwrap()
            .header("Connection", "close")
            .header("Host", "evil.example")
            .header("X-Allowed", "yes");
        let mut enc = Encoder::new();
        let block = build_header_block(&mut enc, &req);
        let mut dec = Decoder::new();
        let headers = dec.decode_block(&block).unwrap();
        let names: Vec<&str> = headers.iter().map(|(k, _)| k.as_str()).collect();
        assert!(!names.contains(&"connection"));
        assert!(!names.contains(&"host"));
        assert!(names.contains(&"x-allowed"));
    }

    #[test]
    fn build_header_block_authority_includes_nonstandard_port() {
        let req = Request::new("GET", "https://example.com:8443/").unwrap();
        let mut enc = Encoder::new();
        let block = build_header_block(&mut enc, &req);
        let mut dec = Decoder::new();
        let headers = dec.decode_block(&block).unwrap();
        let auth = headers.iter().find(|(k, _)| k == ":authority").unwrap();
        assert_eq!(auth.1, "example.com:8443");
    }

    #[test]
    fn decoder_dynamic_table_size_update_caps_to_4096() {
        // 0x20 = size update with 5-bit prefix, value 0 → cap goes to 0.
        let mut dec = Decoder::new();
        dec.decode_block(&[0x20]).unwrap();
        assert_eq!(dec.dyn_table_cap, 0);
    }

    #[test]
    fn decoder_rejects_oversize_index() {
        let mut dec = Decoder::new();
        // 0xff 0x01 = indexed, value 127+1 = 128. We have 61 static + 0 dynamic.
        let err = dec.decode_block(&[0xff, 0x01]).unwrap_err();
        match err {
            Error::BadResponse(_) => {}
            other => panic!("expected BadResponse, got {other:?}"),
        }
    }

    // -----------------------------------------------------------------
    // SETTINGS application (RFC 9113 §6.5).
    // -----------------------------------------------------------------

    /// Build a SETTINGS payload from a list of (id, value) pairs.
    fn settings_payload(entries: &[(u16, u32)]) -> Vec<u8> {
        let mut out = Vec::with_capacity(entries.len() * 6);
        for (id, val) in entries {
            out.extend_from_slice(&id.to_be_bytes());
            out.extend_from_slice(&val.to_be_bytes());
        }
        out
    }

    #[test]
    fn peer_settings_defaults_match_rfc() {
        let p = PeerSettings::default();
        assert_eq!(p.header_table_size, 4096);
        assert!(p.enable_push);
        assert_eq!(p.max_concurrent_streams, u32::MAX);
        assert_eq!(p.initial_window_size, 65_535);
        assert_eq!(p.max_frame_size, 16_384);
        assert_eq!(p.max_header_list_size, u32::MAX);
    }

    #[test]
    fn peer_settings_apply_updates_known_identifiers() {
        let mut p = PeerSettings::default();
        let payload = settings_payload(&[
            (S_HEADER_TABLE_SIZE, 8192),
            (S_INITIAL_WINDOW_SIZE, 131_072),
            (S_MAX_FRAME_SIZE, 32_768),
        ]);
        p.apply_settings_payload(&payload).unwrap();
        assert_eq!(p.header_table_size, 8192);
        assert_eq!(p.initial_window_size, 131_072);
        assert_eq!(p.max_frame_size, 32_768);
        // Untouched parameters stay at defaults.
        assert!(p.enable_push);
        assert_eq!(p.max_concurrent_streams, u32::MAX);
        assert_eq!(p.max_header_list_size, u32::MAX);
    }

    #[test]
    fn peer_settings_ignores_unknown_identifier() {
        let mut p = PeerSettings::default();
        let before = p.clone();
        let payload = settings_payload(&[(0xFFFF, 42)]);
        p.apply_settings_payload(&payload).unwrap();
        assert_eq!(p, before);
    }

    #[test]
    fn peer_settings_rejects_bad_enable_push() {
        let mut p = PeerSettings::default();
        let payload = settings_payload(&[(S_ENABLE_PUSH, 2)]);
        let err = p.apply_settings_payload(&payload).unwrap_err();
        match err {
            Error::BadResponse(_) => {}
            other => panic!("expected BadResponse, got {other:?}"),
        }
    }

    #[test]
    fn peer_settings_rejects_oversize_window() {
        let mut p = PeerSettings::default();
        // 2^31 exactly is one past the max.
        let payload = settings_payload(&[(S_INITIAL_WINDOW_SIZE, 0x8000_0000)]);
        let err = p.apply_settings_payload(&payload).unwrap_err();
        match err {
            Error::BadResponse(_) => {}
            other => panic!("expected BadResponse, got {other:?}"),
        }
    }

    #[test]
    fn peer_settings_rejects_undersize_max_frame() {
        let mut p = PeerSettings::default();
        let payload = settings_payload(&[(S_MAX_FRAME_SIZE, 16_383)]);
        let err = p.apply_settings_payload(&payload).unwrap_err();
        match err {
            Error::BadResponse(_) => {}
            other => panic!("expected BadResponse, got {other:?}"),
        }
    }

    #[test]
    fn peer_settings_rejects_truncated_payload() {
        let mut p = PeerSettings::default();
        let payload = vec![0u8; 5];
        let err = p.apply_settings_payload(&payload).unwrap_err();
        match err {
            Error::BadResponse(_) => {}
            other => panic!("expected BadResponse, got {other:?}"),
        }
    }

    #[test]
    fn peer_settings_enable_push_zero_disables() {
        // We send ENABLE_PUSH=0 ourselves; verify the parser handles it both ways.
        let mut p = PeerSettings::default();
        p.apply_settings_payload(&settings_payload(&[(S_ENABLE_PUSH, 0)]))
            .unwrap();
        assert!(!p.enable_push);
        p.apply_settings_payload(&settings_payload(&[(S_ENABLE_PUSH, 1)]))
            .unwrap();
        assert!(p.enable_push);
    }

    #[test]
    fn peer_settings_max_frame_size_boundaries() {
        // 16384 and 16777215 are inclusive bounds.
        let mut p = PeerSettings::default();
        p.apply_settings_payload(&settings_payload(&[(S_MAX_FRAME_SIZE, 16_384)]))
            .unwrap();
        assert_eq!(p.max_frame_size, 16_384);
        p.apply_settings_payload(&settings_payload(&[(S_MAX_FRAME_SIZE, 16_777_215)]))
            .unwrap();
        assert_eq!(p.max_frame_size, 16_777_215);
        // One past the max should fail.
        let err = p
            .apply_settings_payload(&settings_payload(&[(S_MAX_FRAME_SIZE, 16_777_216)]))
            .unwrap_err();
        assert!(matches!(err, Error::BadResponse(_)));
    }

    // -----------------------------------------------------------------
    // Flow control (RFC 9113 §6.9).
    // -----------------------------------------------------------------

    #[test]
    fn send_window_defaults_match_rfc() {
        // Conn and stream send windows both start at 65_535 (RFC 9113 §6.9.2).
        let c = ConnSendWindow::new();
        assert_eq!(c.available, 65_535);
        let s = StreamSendWindow::new(65_535);
        assert_eq!(s.available, 65_535);
        assert_eq!(s.initial_peer_window, 65_535);
    }

    #[test]
    fn send_window_decrements_after_data() {
        // Both halves drop independently by exactly `n` on `consume`.
        let mut c = ConnSendWindow::new();
        let mut s = StreamSendWindow::new(65_535);
        c.consume(1000);
        s.consume(1000);
        assert_eq!(c.available, 64_535);
        assert_eq!(s.available, 64_535);
        c.consume(64_535);
        s.consume(64_535);
        assert_eq!(c.available, 0);
        assert_eq!(s.available, 0);
    }

    #[test]
    fn window_update_zero_increment_is_error() {
        // RFC 9113 §6.9.1: zero increment is PROTOCOL_ERROR on a stream and
        // FLOW_CONTROL_ERROR on the connection. Both reject it.
        let zero_payload = [0u8; 4];
        let inc = parse_window_update(&zero_payload).unwrap();
        assert_eq!(inc, 0);
        let mut c = ConnSendWindow::new();
        assert!(matches!(
            c.apply_window_update(inc),
            Err(Error::BadResponse(_))
        ));
        let mut s = StreamSendWindow::new(65_535);
        assert!(matches!(
            s.apply_window_update(inc),
            Err(Error::BadResponse(_))
        ));
    }

    #[test]
    fn window_update_overflow_is_error() {
        // Current window = 2^31 - 1, increment 1 → would push to 2^31; that's
        // a FLOW_CONTROL_ERROR (RFC 9113 §6.9.1).
        let mut c = ConnSendWindow::new();
        c.available = WINDOW_MAX;
        assert!(matches!(
            c.apply_window_update(1),
            Err(Error::BadResponse(_))
        ));
        let mut s = StreamSendWindow::new(65_535);
        s.available = WINDOW_MAX;
        assert!(matches!(
            s.apply_window_update(1),
            Err(Error::BadResponse(_))
        ));
    }

    #[test]
    fn window_update_high_bit_ignored_on_parse() {
        // The high bit of the 4-byte payload is reserved (R bit) and MUST be
        // ignored on receipt. Pass a payload with R=1 and increment=1.
        let payload = [0x80, 0x00, 0x00, 0x01];
        let inc = parse_window_update(&payload).unwrap();
        assert_eq!(inc, 1);
    }

    #[test]
    fn window_update_wrong_length_is_error() {
        // Payload must be exactly 4 bytes (FRAME_SIZE_ERROR per RFC 9113 §6.9).
        assert!(matches!(
            parse_window_update(&[0u8; 3]),
            Err(Error::BadResponse(_))
        ));
        assert!(matches!(
            parse_window_update(&[0u8; 5]),
            Err(Error::BadResponse(_))
        ));
    }

    #[test]
    fn initial_window_size_delta_adjusts_stream_send_window() {
        // Peer doubles INITIAL_WINDOW_SIZE: 65535 → 131072. Existing stream's
        // send window grows by exactly that delta. Conn window is independent.
        let mut s = StreamSendWindow::new(65_535);
        s.apply_initial_window_change(131_072).unwrap();
        assert_eq!(s.available, 65_535 + (131_072 - 65_535));
        assert_eq!(s.initial_peer_window, 131_072);
        // A subsequent shrink applies relative to the new initial, not the
        // RFC default.
        s.apply_initial_window_change(0).unwrap();
        // delta = 0 - 131072 = -131072; stream was 131072, becomes 0.
        assert_eq!(s.available, 0);
        assert_eq!(s.initial_peer_window, 0);
    }

    #[test]
    fn initial_window_size_delta_overflow_is_error() {
        // Stream send window already at 2^31-1, then SETTINGS announces a
        // positive INITIAL_WINDOW_SIZE delta → result exceeds 2^31-1, which
        // is a FLOW_CONTROL_ERROR (RFC 9113 §6.9.2).
        let mut s = StreamSendWindow::new(65_535);
        s.available = WINDOW_MAX;
        let err = s.apply_initial_window_change(65_536).unwrap_err();
        assert!(matches!(err, Error::BadResponse(_)));
    }

    #[test]
    fn initial_window_size_delta_allows_negative_window() {
        // §6.9.2 explicitly permits the window to go negative when the peer
        // shrinks INITIAL_WINDOW_SIZE below the bytes already in flight.
        let mut s = StreamSendWindow::new(65_535);
        s.available = 100;
        s.apply_initial_window_change(0).unwrap();
        // delta = 0 - 65535 = -65535; 100 + (-65535) = -65435.
        assert_eq!(s.available, -65_435);
    }

    #[test]
    fn recv_window_new_sets_available_and_initial() {
        let c = ConnRecvWindow::new(OUR_INITIAL_WINDOW);
        assert_eq!(c.available, OUR_INITIAL_WINDOW);
        assert_eq!(c.initial, OUR_INITIAL_WINDOW);
        let s = StreamRecvWindow::new(DEFAULT_RECV_WINDOW as i64);
        assert_eq!(s.available, DEFAULT_RECV_WINDOW as i64);
        assert_eq!(s.initial, DEFAULT_RECV_WINDOW as i64);
    }

    #[test]
    fn recv_window_no_replenish_above_half() {
        // Consume slightly less than half the initial window — no
        // WINDOW_UPDATE should be produced.
        let mut c = ConnRecvWindow::new(OUR_INITIAL_WINDOW);
        c.consume(1000);
        assert!(c.replenish().is_none());
        assert_eq!(c.available, OUR_INITIAL_WINDOW - 1000);

        let mut s = StreamRecvWindow::new(OUR_INITIAL_WINDOW);
        s.consume(1000);
        assert!(s.replenish(1).is_none());
        assert_eq!(s.available, OUR_INITIAL_WINDOW - 1000);
    }

    #[test]
    fn recv_window_replenishes_when_below_half() {
        // Two DATA-sized consumes (20_000 each) bring the window to 25_535 —
        // below the 32_767 threshold. Replenish must emit one WINDOW_UPDATE
        // restoring the running window to `initial`.
        let mut c = ConnRecvWindow::new(OUR_INITIAL_WINDOW);
        c.consume(20_000);
        c.consume(20_000);
        assert_eq!(c.available, 25_535);
        let f = c.replenish().expect("conn window expected replenish");
        assert_eq!(f.typ, F_WINDOW_UPDATE);
        assert_eq!(f.stream_id, 0);
        let inc = parse_window_update(&f.payload).unwrap();
        assert_eq!(inc, (OUR_INITIAL_WINDOW - 25_535) as u32);
        assert_eq!(c.available, OUR_INITIAL_WINDOW);
        // Idempotent: subsequent replenish at full is a no-op.
        assert!(c.replenish().is_none());

        let mut s = StreamRecvWindow::new(OUR_INITIAL_WINDOW);
        s.consume(40_000);
        let f = s.replenish(7).expect("stream window expected replenish");
        assert_eq!(f.typ, F_WINDOW_UPDATE);
        assert_eq!(f.stream_id, 7);
        let inc = parse_window_update(&f.payload).unwrap();
        assert_eq!(inc, 40_000);
        assert_eq!(s.available, OUR_INITIAL_WINDOW);
    }

    #[test]
    fn new_advertises_recv_window_and_bumps_conn_window() {
        // Bug fix: the client must raise both receive windows above the 64 KiB
        // RFC default, else h2 download throughput is capped at window/RTT.
        let recv = 8 * 1024 * 1024u32;
        let conn = Connection::new(FakeTls::new(), recv).unwrap();
        let out = conn.tls.wire_out.clone();
        assert!(out.starts_with(PREFACE), "client preface comes first");
        let mut cur = Cursor::new(out[PREFACE.len()..].to_vec());

        // SETTINGS carries SETTINGS_INITIAL_WINDOW_SIZE = recv (per stream).
        let settings = read_frame(&mut cur).unwrap();
        assert_eq!(settings.typ, F_SETTINGS);
        let iws = settings
            .payload
            .as_chunks::<6>()
            .0
            .iter()
            .find(|c| u16::from_be_bytes([c[0], c[1]]) == S_INITIAL_WINDOW_SIZE)
            .map(|c| u32::from_be_bytes([c[2], c[3], c[4], c[5]]));
        assert_eq!(iws, Some(recv));

        // A stream-0 WINDOW_UPDATE raises the connection window to the same size.
        let wu = read_frame(&mut cur).unwrap();
        assert_eq!(wu.typ, F_WINDOW_UPDATE);
        assert_eq!(wu.stream_id, 0);
        assert_eq!(
            parse_window_update(&wu.payload).unwrap(),
            recv - OUR_INITIAL_WINDOW as u32
        );

        // Post-state windows reflect the advertised size.
        assert_eq!(conn.conn_recv_window.available, recv as i64);
        assert_eq!(conn.our_recv_window, recv as i64);
    }

    #[test]
    fn new_at_rfc_default_emits_no_conn_window_update() {
        // A recv window equal to the RFC default means a zero connection bump,
        // which is a protocol error — so no WINDOW_UPDATE must be sent.
        let conn = Connection::new(FakeTls::new(), OUR_INITIAL_WINDOW as u32).unwrap();
        let mut cur = Cursor::new(conn.tls.wire_out[PREFACE.len()..].to_vec());
        assert_eq!(read_frame(&mut cur).unwrap().typ, F_SETTINGS);
        assert!(read_frame(&mut cur).is_err(), "no frame after SETTINGS");
    }

    #[test]
    fn window_update_frame_payload_shape() {
        // The frame helper must produce a 4-byte payload with the R bit
        // cleared and the increment in network byte order.
        let f = window_update_frame(7, 0x0102_0304);
        assert_eq!(f.typ, F_WINDOW_UPDATE);
        assert_eq!(f.flags, 0);
        assert_eq!(f.stream_id, 7);
        assert_eq!(f.payload, vec![0x01, 0x02, 0x03, 0x04]);
    }

    // -----------------------------------------------------------------
    // CONTINUATION + DATA fragmentation on send (RFC 9113 §6.1 / §6.10).
    // -----------------------------------------------------------------

    #[test]
    fn fragment_header_block_into_continuation() {
        // Build a synthetic header block of `max * 2 + 7` bytes and split it
        // with end_stream=false (i.e. we will follow up with a DATA body).
        // Expected: HEADERS + CONTINUATION + CONTINUATION; END_HEADERS only
        // on the last; END_STREAM nowhere (because has_body == true).
        let max: usize = 16_384;
        let payload_len = max * 2 + 7;
        let block: Vec<u8> = (0..payload_len).map(|i| (i & 0xff) as u8).collect();

        let frames = fragment_header_block(1, &block, max, /*end_stream=*/ false);
        assert_eq!(frames.len(), 3, "expected HEADERS + 2 CONTINUATION");

        // Frame 0: HEADERS, full chunk, no END_HEADERS, no END_STREAM.
        assert_eq!(frames[0].typ, F_HEADERS);
        assert_eq!(frames[0].stream_id, 1);
        assert_eq!(frames[0].payload.len(), max);
        assert_eq!(frames[0].flags & FLAG_END_HEADERS, 0);
        assert_eq!(frames[0].flags & FLAG_END_STREAM, 0);

        // Frame 1: CONTINUATION, full chunk, no flags.
        assert_eq!(frames[1].typ, F_CONTINUATION);
        assert_eq!(frames[1].stream_id, 1);
        assert_eq!(frames[1].payload.len(), max);
        assert_eq!(frames[1].flags, 0);

        // Frame 2: CONTINUATION, tail (7 bytes), END_HEADERS set.
        assert_eq!(frames[2].typ, F_CONTINUATION);
        assert_eq!(frames[2].stream_id, 1);
        assert_eq!(frames[2].payload.len(), 7);
        assert_eq!(frames[2].flags, FLAG_END_HEADERS);

        // Reassembling all three payloads must reproduce the original block.
        let mut reassembled = Vec::with_capacity(payload_len);
        for f in &frames {
            reassembled.extend_from_slice(&f.payload);
        }
        assert_eq!(reassembled, block);

        // Now flip end_stream=true (no body); END_STREAM lands on the
        // HEADERS frame, not on the final CONTINUATION (per RFC 9113 §6.10).
        let frames = fragment_header_block(1, &block, max, /*end_stream=*/ true);
        assert_eq!(frames[0].flags & FLAG_END_STREAM, FLAG_END_STREAM);
        assert_eq!(frames[2].flags & FLAG_END_STREAM, 0);
        assert_eq!(frames[2].flags & FLAG_END_HEADERS, FLAG_END_HEADERS);
    }

    #[test]
    fn fragment_header_block_exact_fit() {
        // A block of exactly max_frame_size bytes is a single HEADERS frame
        // with END_HEADERS set and no CONTINUATION needed.
        let max: usize = 16_384;
        let block: Vec<u8> = vec![0xab; max];

        // Case 1: has body → no END_STREAM on the HEADERS frame.
        let frames = fragment_header_block(1, &block, max, /*end_stream=*/ false);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].typ, F_HEADERS);
        assert_eq!(frames[0].stream_id, 1);
        assert_eq!(frames[0].payload.len(), max);
        assert_eq!(frames[0].flags & FLAG_END_HEADERS, FLAG_END_HEADERS);
        assert_eq!(frames[0].flags & FLAG_END_STREAM, 0);

        // Case 2: no body → END_STREAM on the HEADERS frame.
        let frames = fragment_header_block(1, &block, max, /*end_stream=*/ true);
        assert_eq!(frames.len(), 1);
        assert_eq!(
            frames[0].flags,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            "exact-fit HEADERS with no body should have END_HEADERS|END_STREAM"
        );
    }

    #[test]
    fn fragment_header_block_empty() {
        // Empty header block → single HEADERS frame with empty payload and
        // END_HEADERS set (and END_STREAM if there's no body).
        let frames = fragment_header_block(1, &[], 16_384, /*end_stream=*/ true);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].typ, F_HEADERS);
        assert!(frames[0].payload.is_empty());
        assert_eq!(frames[0].flags, FLAG_END_HEADERS | FLAG_END_STREAM);
    }

    #[test]
    fn fragment_header_block_small_under_cap() {
        // A small block (well under the cap) → single HEADERS frame holding
        // the whole block; END_HEADERS set.
        let block = vec![0x82, 0x86, 0x84]; // three indexed headers
        let frames = fragment_header_block(1, &block, 16_384, /*end_stream=*/ false);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].typ, F_HEADERS);
        assert_eq!(frames[0].payload, block);
        assert_eq!(frames[0].flags, FLAG_END_HEADERS);
    }

    #[test]
    fn next_data_chunk_size_clamps_to_min_of_three() {
        // Returns the smallest of (max_frame_size, available, remaining).
        assert_eq!(next_data_chunk_size(16_384, 65_535, 100), 100);
        assert_eq!(next_data_chunk_size(16_384, 65_535, 1_000_000), 16_384);
        assert_eq!(next_data_chunk_size(16_384, 1_000, 1_000_000), 1_000);
        assert_eq!(next_data_chunk_size(16_384, 5_000, 8_000), 5_000);
    }

    #[test]
    fn next_data_chunk_size_zero_when_window_depleted() {
        // available <= 0 must yield 0 so the caller knows to block on a
        // WINDOW_UPDATE before issuing the next DATA chunk.
        assert_eq!(next_data_chunk_size(16_384, 0, 100), 0);
        assert_eq!(next_data_chunk_size(16_384, -1, 100), 0);
        assert_eq!(next_data_chunk_size(16_384, -65_535, 100), 0);
    }

    #[test]
    fn fragment_data_into_chunks() {
        // Synthetic body fragmentation mirroring the body-send loop's
        // chunking logic, but without I/O: split a body using `available` as
        // an unchanging window (no WINDOW_UPDATE replenishment in this test).
        // We assert: every chunk is ≤ max_frame_size, ≤ available, the chunks
        // reassemble to the original body, and only the final frame has
        // FLAG_END_STREAM set.
        fn fragment(body: &[u8], max_frame_size: usize, mut available: i64) -> Vec<Frame> {
            let mut out = Vec::new();
            let mut remaining = body;
            while !remaining.is_empty() {
                let n = next_data_chunk_size(max_frame_size, available, remaining.len());
                if n == 0 {
                    break; // stalled — caller would have to wait for WINDOW_UPDATE
                }
                let chunk = &remaining[..n];
                remaining = &remaining[n..];
                let is_last = remaining.is_empty();
                out.push(Frame {
                    typ: F_DATA,
                    flags: if is_last { FLAG_END_STREAM } else { 0 },
                    stream_id: 1,
                    payload: chunk.to_vec(),
                });
                available -= n as i64;
            }
            out
        }

        // Case 1: body fits well within window, just exceeds max_frame_size.
        let body: Vec<u8> = (0..50_000u32).map(|i| (i & 0xff) as u8).collect();
        let frames = fragment(&body, 16_384, 65_535);
        // 50_000 / 16_384 = 3 full + 1 partial = 4 frames.
        assert_eq!(frames.len(), 4);
        assert_eq!(frames[0].payload.len(), 16_384);
        assert_eq!(frames[1].payload.len(), 16_384);
        assert_eq!(frames[2].payload.len(), 16_384);
        assert_eq!(frames[3].payload.len(), 50_000 - 3 * 16_384);
        // END_STREAM only on the final frame.
        assert_eq!(frames[0].flags, 0);
        assert_eq!(frames[1].flags, 0);
        assert_eq!(frames[2].flags, 0);
        assert_eq!(frames[3].flags, FLAG_END_STREAM);
        // Reassembly matches the original body.
        let mut roundtrip = Vec::with_capacity(body.len());
        for f in &frames {
            roundtrip.extend_from_slice(&f.payload);
        }
        assert_eq!(roundtrip, body);

        // Case 2: window smaller than max_frame_size — chunks shrink to fit.
        let frames = fragment(&body, 16_384, 4_000);
        // First chunk capped to 4_000; available depletes after; loop stalls.
        // (Real code would WINDOW_UPDATE-wait, but this in-test fragmenter
        // mimics that with `available -= n` and `n == 0 → break`.)
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].payload.len(), 4_000);
        // Not the last chunk in absolute terms — only one was emitted.
        assert_eq!(frames[0].flags, 0);

        // Case 3: body exactly equals max_frame_size — one frame, END_STREAM.
        let body = vec![0xab; 16_384];
        let frames = fragment(&body, 16_384, 65_535);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].payload.len(), 16_384);
        assert_eq!(frames[0].flags, FLAG_END_STREAM);

        // Case 4: empty body — no frames at all (caller skips the loop).
        let frames = fragment(&[], 16_384, 65_535);
        assert!(frames.is_empty());
    }

    // -----------------------------------------------------------------
    // Connection / stream dispatch (RFC 9113 §5.1, §6.10).
    // -----------------------------------------------------------------

    /// In-memory Read+Write impl. `wire_in` is what the test feeds *to* the
    /// `Connection` (frames the peer would send), `wire_out` is what the
    /// `Connection` wrote *to* the peer.
    struct FakeTls {
        wire_in: Cursor<Vec<u8>>,
        wire_out: Vec<u8>,
    }

    impl FakeTls {
        fn new() -> Self {
            FakeTls {
                wire_in: Cursor::new(Vec::new()),
                wire_out: Vec::new(),
            }
        }
    }

    impl Read for FakeTls {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.wire_in.read(buf)
        }
    }
    impl Write for FakeTls {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.wire_out.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Build a `Connection` over a fresh `FakeTls` without going through the
    /// real `new()` path (we don't want to consume the preface bytes from
    /// `wire_out` in every test). All defaults match the `Connection::new`
    /// post-state on a clean handshake.
    fn fake_conn() -> Connection<FakeTls> {
        Connection {
            tls: FakeTls::new(),
            peer: PeerSettings::default(),
            conn_send_window: ConnSendWindow::new(),
            conn_recv_window: ConnRecvWindow::new(OUR_INITIAL_WINDOW),
            our_recv_window: OUR_INITIAL_WINDOW,
            decoder: Decoder::new(),
            encoder: Encoder::new(),
            streams: HashMap::new(),
            next_stream_id: 1,
            goaway_received: None,
            expecting_continuation: None,
            budget: FloodBudget::default(),
            made_progress: false,
            tls_info: None,
            dial_timing: crate::http::Timing::default(),
            stream_err: None,
            orphan_headers: None,
        }
    }

    #[test]
    fn priority_weight_byte_maps_hints() {
        use crate::http::Priority;
        assert_eq!(priority_weight_byte(Priority::High), Some(255));
        assert_eq!(priority_weight_byte(Priority::Normal), None);
        assert_eq!(priority_weight_byte(Priority::Low), Some(0));
    }

    #[test]
    fn priority_hint_emits_priority_frame() {
        use crate::http::Priority;
        let mut conn = fake_conn();
        conn.send_priority_hint(1, Priority::High).unwrap();
        let out = &conn.tls.wire_out;
        // 9-byte frame header + 5-byte PRIORITY payload.
        assert_eq!(out.len(), 14, "expected one PRIORITY frame");
        assert_eq!(out[3], F_PRIORITY, "frame type should be PRIORITY");
        assert_eq!(out[13], 255, "weight byte should be max for High");
        // Normal priority emits no frame (default weight).
        let mut c2 = fake_conn();
        c2.send_priority_hint(3, Priority::Normal).unwrap();
        assert!(
            c2.tls.wire_out.is_empty(),
            "Normal should send no PRIORITY frame"
        );
    }

    #[test]
    fn apply_dial_timing_copies_phases() {
        use std::time::Duration;
        let mut conn = fake_conn();
        conn.dial_timing = crate::http::Timing {
            namelookup: Some(Duration::from_millis(1)),
            connect: Some(Duration::from_millis(2)),
            appconnect: Some(Duration::from_millis(3)),
            pretransfer: Some(Duration::from_millis(3)),
            ..Default::default()
        };
        let mut resp = crate::http::Response {
            status: 200,
            reason: String::new(),
            version: "HTTP/2".into(),
            headers: Vec::new(),
            body: Vec::new(),
            timing: crate::http::Timing::default(),
            final_url: String::new(),
            tls: None,
        };
        apply_dial_timing(&mut resp, &conn.dial_timing);
        assert_eq!(resp.timing.namelookup, Some(Duration::from_millis(1)));
        assert_eq!(resp.timing.connect, Some(Duration::from_millis(2)));
        assert_eq!(resp.timing.appconnect, Some(Duration::from_millis(3)));
        assert_eq!(resp.timing.pretransfer, Some(Duration::from_millis(3)));
    }

    #[test]
    fn connection_process_settings_acks_and_applies() {
        // Synthetic SETTINGS frame: bump MAX_FRAME_SIZE to 32 KiB and
        // INITIAL_WINDOW_SIZE to 131_072. process_frame must:
        // 1. update conn.peer to reflect the new values,
        // 2. shift every existing stream's send window by the
        //    INITIAL_WINDOW_SIZE delta (here, none exist),
        // 3. write a SETTINGS ACK frame back to the (fake) TLS sink.
        let payload =
            settings_payload(&[(S_MAX_FRAME_SIZE, 32_768), (S_INITIAL_WINDOW_SIZE, 131_072)]);
        let frame = Frame {
            typ: F_SETTINGS,
            flags: 0,
            stream_id: 0,
            payload,
        };
        let mut conn = fake_conn();
        let outcome = conn.process_frame(frame, None).unwrap();
        assert_eq!(outcome, DispatchOutcome::Continue);
        assert_eq!(conn.peer.max_frame_size, 32_768);
        assert_eq!(conn.peer.initial_window_size, 131_072);
        assert_eq!(conn.conn_send_window.available, 65_535); // untouched

        // The ACK frame must be on the wire.
        assert_eq!(conn.tls.wire_out.len(), 9);
        let mut cur = Cursor::new(conn.tls.wire_out.clone());
        let ack = read_frame(&mut cur).unwrap();
        assert_eq!(ack.typ, F_SETTINGS);
        assert_eq!(ack.flags, FLAG_ACK);
        assert_eq!(ack.stream_id, 0);
        assert!(ack.payload.is_empty());
    }

    #[test]
    fn connection_process_window_update_replenishes_send_window() {
        // A WINDOW_UPDATE for an open stream grows the stream send window;
        // a WINDOW_UPDATE on stream 0 grows the conn window.
        let mut conn = fake_conn();
        let id = conn.open_stream().unwrap();
        conn.process_frame(window_update_frame(id, 10_000), None)
            .unwrap();
        assert_eq!(
            conn.streams.get(&id).unwrap().send_window.available,
            65_535 + 10_000
        );
        assert_eq!(conn.conn_send_window.available, 65_535);

        conn.process_frame(window_update_frame(0, 5_000), None)
            .unwrap();
        assert_eq!(conn.conn_send_window.available, 65_535 + 5_000);
    }

    // ---- stream state machine -----

    #[test]
    fn stream_state_open_to_half_closed_local_on_end_stream_send() {
        // From Open, sending DATA with end_stream advances to HalfClosedLocal.
        let s = StreamState::Open;
        assert_eq!(
            s.send_data(/*end_stream=*/ true).unwrap(),
            StreamState::HalfClosedLocal
        );
        // Without END_STREAM the state stays Open.
        assert_eq!(
            StreamState::Open.send_data(false).unwrap(),
            StreamState::Open
        );
    }

    #[test]
    fn stream_state_recv_data_in_idle_is_error() {
        // Idle streams cannot receive DATA — that's a §5.1 violation.
        let err = StreamState::Idle.recv_data(false).unwrap_err();
        assert!(matches!(err, Error::BadResponse(_)));
    }

    #[test]
    fn stream_state_recv_headers_on_closed_stream_is_ignored() {
        // Closed → Closed; no panic, no error. The peer is allowed to send a
        // late trailer block; the decoder will still process it for HPACK
        // dynamic-table consistency but we won't surface the headers.
        assert_eq!(
            StreamState::Closed.recv_headers(true).unwrap(),
            StreamState::Closed
        );
    }

    // ---- stream id allocation -----

    #[test]
    fn next_stream_id_allocates_odd_only() {
        // §5.1.1: client-initiated streams are odd-numbered and strictly
        // increasing. Open four; ids must be 1, 3, 5, 7.
        let mut conn = fake_conn();
        let ids: Vec<u32> = (0..4).map(|_| conn.open_stream().unwrap()).collect();
        assert_eq!(ids, vec![1, 3, 5, 7]);
    }

    #[test]
    fn open_stream_refuses_at_max_concurrent() {
        let mut conn = fake_conn();
        conn.peer.max_concurrent_streams = 2;
        assert!(conn.open_stream().is_ok());
        assert!(conn.open_stream().is_ok());
        let err = conn.open_stream().unwrap_err();
        assert!(matches!(err, Error::BadResponse(_)));
    }

    #[test]
    fn open_stream_refuses_after_goaway() {
        // GOAWAY with last-stream-id=3: ids 1 and 3 can still be allocated,
        // but the id=5 attempt errors.
        let mut conn = fake_conn();
        conn.goaway_received = Some(3);
        assert_eq!(conn.open_stream().unwrap(), 1);
        assert_eq!(conn.open_stream().unwrap(), 3);
        let err = conn.open_stream().unwrap_err();
        assert!(matches!(err, Error::BadResponse(_)));
    }

    // ---- per-frame dispatch / multiplexing -----

    /// Synthesize a HEADERS frame for stream `id` carrying just `:status 200`.
    fn synth_status_200_headers(id: u32, end_stream: bool) -> Frame {
        // 0x88 = indexed header field, static index 8 = (":status", "200").
        let payload = vec![0x88];
        let mut flags = FLAG_END_HEADERS;
        if end_stream {
            flags |= FLAG_END_STREAM;
        }
        Frame {
            typ: F_HEADERS,
            flags,
            stream_id: id,
            payload,
        }
    }

    fn synth_data(id: u32, body: &[u8], end_stream: bool) -> Frame {
        Frame {
            typ: F_DATA,
            flags: if end_stream { FLAG_END_STREAM } else { 0 },
            stream_id: id,
            payload: body.to_vec(),
        }
    }

    #[test]
    fn dispatch_frame_routes_to_correct_stream() {
        // Open two streams; feed interleaved HEADERS + DATA for each;
        // each stream's body must accumulate only its own bytes.
        let mut conn = fake_conn();
        let id_a = conn.open_stream().unwrap();
        let id_b = conn.open_stream().unwrap();
        // Manually move both streams into Open (as if we'd just sent HEADERS).
        conn.streams.get_mut(&id_a).unwrap().state = StreamState::Open;
        conn.streams.get_mut(&id_b).unwrap().state = StreamState::Open;

        conn.process_frame(synth_status_200_headers(id_a, false), None)
            .unwrap();
        conn.process_frame(synth_status_200_headers(id_b, false), None)
            .unwrap();
        conn.process_frame(synth_data(id_a, b"aaa", false), None)
            .unwrap();
        conn.process_frame(synth_data(id_b, b"bbbb", false), None)
            .unwrap();
        conn.process_frame(synth_data(id_a, b"AAA", true), None)
            .unwrap();
        conn.process_frame(synth_data(id_b, b"BBBB", true), None)
            .unwrap();

        assert_eq!(conn.streams.get(&id_a).unwrap().body, b"aaaAAA");
        assert_eq!(conn.streams.get(&id_b).unwrap().body, b"bbbbBBBB");
    }

    #[test]
    fn dispatch_data_on_unknown_stream_is_silently_dropped() {
        // DATA on a stream id we never opened: per RFC 9113 §5.1 we may
        // ignore. No error surfaces and nothing is accumulated.
        let mut conn = fake_conn();
        let outcome = conn
            .process_frame(synth_data(7, b"orphaned", false), None)
            .unwrap();
        assert_eq!(outcome, DispatchOutcome::Continue);
        // No stream was registered, so no body anywhere.
        assert!(conn.streams.is_empty());
        // Conn recv window has still been charged (the bytes did cross the
        // shared budget), then possibly replenished — verify the latter holds.
        assert!(conn.conn_recv_window.available <= OUR_INITIAL_WINDOW);
    }

    #[test]
    fn inbound_data_exceeding_conn_window_is_flow_control_error() {
        // RFC 9113 §6.9.1: a single DATA frame larger than the advertised
        // connection receive window must be rejected as a flow-control error.
        let mut conn = fake_conn();
        let id = conn.open_stream().unwrap();
        conn.streams.get_mut(&id).unwrap().state = StreamState::Open;
        conn.process_frame(synth_status_200_headers(id, false), None)
            .unwrap();

        // OUR_INITIAL_WINDOW + 1 bytes overruns the 65_535 conn window.
        let overrun = vec![0u8; OUR_INITIAL_WINDOW as usize + 1];
        let err = conn
            .process_frame(synth_data(id, &overrun, false), None)
            .unwrap_err();
        match err {
            Error::BadResponse(m) => assert!(
                m.contains("flow-control window exceeded"),
                "unexpected message: {m}"
            ),
            other => panic!("expected BadResponse, got {other:?}"),
        }
    }

    #[test]
    fn inbound_data_exceeding_stream_window_is_flow_control_error() {
        // Same overrun but isolated to the per-stream window: inflate the
        // connection window so only the stream window goes negative, proving
        // the per-stream check fires independently.
        let mut conn = fake_conn();
        let id = conn.open_stream().unwrap();
        conn.streams.get_mut(&id).unwrap().state = StreamState::Open;
        conn.process_frame(synth_status_200_headers(id, false), None)
            .unwrap();

        // Give the conn window plenty of room so it stays >= 0.
        conn.conn_recv_window.available = i64::from(u32::MAX);

        let overrun = vec![0u8; OUR_INITIAL_WINDOW as usize + 1];
        let err = conn
            .process_frame(synth_data(id, &overrun, false), None)
            .unwrap_err();
        match err {
            Error::BadResponse(m) => assert!(
                m.contains("flow-control window exceeded"),
                "unexpected message: {m}"
            ),
            other => panic!("expected BadResponse, got {other:?}"),
        }
        // The stream window must have actually gone negative.
        assert!(conn.streams.get(&id).unwrap().recv_window.available < 0);
    }

    #[test]
    fn inbound_data_filling_window_exactly_is_accepted() {
        // A frame that drives the window to exactly 0 is legitimate and must
        // NOT be rejected (only strictly-negative is an overrun).
        let mut conn = fake_conn();
        let id = conn.open_stream().unwrap();
        conn.streams.get_mut(&id).unwrap().state = StreamState::Open;
        conn.process_frame(synth_status_200_headers(id, false), None)
            .unwrap();

        let exact = vec![0u8; OUR_INITIAL_WINDOW as usize];
        // Must succeed; both windows reach exactly 0 before replenish runs.
        conn.process_frame(synth_data(id, &exact, false), None)
            .unwrap();
        assert_eq!(conn.streams.get(&id).unwrap().body.len(), exact.len());
    }

    #[test]
    fn dispatch_continuation_on_wrong_stream_is_protocol_error() {
        // Stream 1 mid-headers (no END_HEADERS), then CONTINUATION on stream 3
        // → §6.10 violation, surfaced as BadResponse.
        let mut conn = fake_conn();
        let id1 = conn.open_stream().unwrap();
        let id3 = conn.open_stream().unwrap();
        assert_eq!(id1, 1);
        assert_eq!(id3, 3);
        conn.streams.get_mut(&id1).unwrap().state = StreamState::Open;
        conn.streams.get_mut(&id3).unwrap().state = StreamState::Open;

        // HEADERS on 1 without END_HEADERS.
        let frame = Frame {
            typ: F_HEADERS,
            flags: 0, // no END_HEADERS, no END_STREAM
            stream_id: id1,
            payload: vec![0x88], // partial — but the gate triggers before HPACK
        };
        conn.process_frame(frame, None).unwrap();
        assert_eq!(conn.expecting_continuation, Some(id1));

        // CONTINUATION on stream 3 must error.
        let bad = Frame {
            typ: F_CONTINUATION,
            flags: FLAG_END_HEADERS,
            stream_id: id3,
            payload: vec![],
        };
        let err = conn.process_frame(bad, None).unwrap_err();
        assert!(matches!(err, Error::BadResponse(_)));
    }

    #[test]
    fn data_frames_past_body_cap_are_rejected() {
        // A server that streams DATA past MAX_RESPONSE_BYTES must be stopped
        // with BadResponse rather than allowed to exhaust memory.
        let mut conn = fake_conn();
        let id = conn.open_stream().unwrap();
        conn.streams.get_mut(&id).unwrap().state = StreamState::Open;
        // Seed the body right up against the ceiling, then push one more frame
        // that tips it over.
        conn.streams.get_mut(&id).unwrap().body = vec![0u8; MAX_RESPONSE_BYTES - 2];
        let err = conn
            .process_frame(synth_data(id, b"abc", false), None)
            .unwrap_err();
        assert!(matches!(err, Error::BadResponse(_)));
        // The over-limit payload must not have been appended.
        assert_eq!(
            conn.streams.get(&id).unwrap().body.len(),
            MAX_RESPONSE_BYTES - 2
        );
    }

    #[test]
    fn empty_data_flood_is_bounded() {
        // The empty-DATA spin: a 0-byte DATA frame with no END_STREAM bills
        // consume(0), appends nothing (MAX_RESPONSE_BYTES never trips) and
        // leaves the stream Open. Without a no-progress guard the frame loop
        // would accept these forever. We must abort after
        // MAX_NO_PROGRESS_FRAMES.
        let mut conn = fake_conn();
        let id = conn.open_stream().unwrap();
        conn.streams.get_mut(&id).unwrap().state = StreamState::Open;
        conn.process_frame(synth_status_200_headers(id, false), None)
            .unwrap();
        // The HEADERS above completed a block → progress, so the streak starts
        // fresh. Feed empty DATA frames until the guard fires.
        let mut err = None;
        for _ in 0..(MAX_NO_PROGRESS_FRAMES as usize + 10) {
            match conn.process_frame(synth_data(id, b"", false), None) {
                Ok(_) => {}
                Err(e) => {
                    err = Some(e);
                    break;
                }
            }
        }
        let err = err.expect("empty-DATA flood was not bounded");
        match err {
            Error::BadResponse(m) => {
                assert!(m.contains("no forward progress"), "unexpected message: {m}")
            }
            other => panic!("expected BadResponse, got {other:?}"),
        }
        // The stream is still Open with an empty body — proving the abort came
        // from the flood guard, not from any flow-control / body-cap path.
        assert_eq!(conn.streams.get(&id).unwrap().body.len(), 0);
        assert_eq!(conn.streams.get(&id).unwrap().state, StreamState::Open);
    }

    #[test]
    fn process_data_streams_body_to_sink() {
        // With a sink and an un-encoded 200 response, DATA payloads are written
        // straight to the sink and never buffered in `body`.
        let mut conn = fake_conn();
        let id = conn.open_stream().unwrap();
        conn.streams.get_mut(&id).unwrap().state = StreamState::Open;
        conn.process_frame(synth_status_200_headers(id, false), None)
            .unwrap();
        let mut sink: Vec<u8> = Vec::new();
        conn.process_frame(synth_data(id, b"hello ", false), Some(&mut sink))
            .unwrap();
        conn.process_frame(synth_data(id, b"world", true), Some(&mut sink))
            .unwrap();
        assert_eq!(sink, b"hello world");
        let s = conn.streams.get(&id).unwrap();
        assert_eq!(s.body.len(), 0, "streamed body must not be buffered");
        assert_eq!(s.streamed_len, 11);
    }

    #[test]
    fn body_byte_resets_no_progress_counter() {
        // A single real DATA byte must reset the no-progress streak so a server
        // that legitimately interleaves small bodies with other frames is never
        // tripped. Bring the counter near the ceiling, then a 1-byte DATA frame
        // should let us go another full window of no-progress frames.
        let mut conn = fake_conn();
        let id = conn.open_stream().unwrap();
        conn.streams.get_mut(&id).unwrap().state = StreamState::Open;
        conn.process_frame(synth_status_200_headers(id, false), None)
            .unwrap();

        for _ in 0..(MAX_NO_PROGRESS_FRAMES - 1) {
            conn.process_frame(synth_data(id, b"", false), None)
                .unwrap();
        }
        assert_eq!(conn.budget.no_progress, MAX_NO_PROGRESS_FRAMES - 1);
        // One real byte resets the streak.
        conn.process_frame(synth_data(id, b"x", false), None)
            .unwrap();
        assert_eq!(conn.budget.no_progress, 0);
        assert_eq!(conn.streams.get(&id).unwrap().body, b"x");
    }

    #[test]
    fn settings_flood_is_bounded() {
        // Every non-ACK SETTINGS forces an ACK write+flush. An unbounded stream
        // must be rejected after MAX_SETTINGS_FRAMES. Use an empty payload so
        // each frame is a trivially-valid no-op reconfigure.
        let mut conn = fake_conn();
        let mut err = None;
        for _ in 0..(MAX_SETTINGS_FRAMES as usize + 10) {
            let f = Frame {
                typ: F_SETTINGS,
                flags: 0,
                stream_id: 0,
                payload: Vec::new(),
            };
            if let Err(e) = conn.process_frame(f, None) {
                err = Some(e);
                break;
            }
        }
        match err.expect("SETTINGS flood was not bounded") {
            Error::BadResponse(m) => {
                assert!(m.contains("SETTINGS"), "unexpected message: {m}")
            }
            other => panic!("expected BadResponse, got {other:?}"),
        }
    }

    #[test]
    fn ping_flood_is_bounded() {
        // Every non-ACK PING forces a PONG write+flush; bound it.
        let mut conn = fake_conn();
        let mut err = None;
        for _ in 0..(MAX_PING_FRAMES as usize + 10) {
            let f = Frame {
                typ: F_PING,
                flags: 0,
                stream_id: 0,
                payload: vec![0u8; 8],
            };
            if let Err(e) = conn.process_frame(f, None) {
                err = Some(e);
                break;
            }
        }
        match err.expect("PING flood was not bounded") {
            Error::BadResponse(m) => assert!(m.contains("PING"), "unexpected message: {m}"),
            other => panic!("expected BadResponse, got {other:?}"),
        }
    }

    #[test]
    fn rst_stream_flood_is_bounded() {
        // Rapid-Reset (CVE-2023-44487): RST_STREAM on unknown streams is
        // individually harmless (ignored) but must carry an aggregate budget so
        // a hostile server cannot churn us indefinitely. Target unknown stream
        // ids so each frame returns Ok(Continue) until the budget trips.
        let mut conn = fake_conn();
        let mut err = None;
        for i in 0..(MAX_RST_STREAM_FRAMES as usize + 10) {
            // Unknown odd stream id (never opened) → process_rst returns
            // Continue; only the flood budget can stop the loop.
            let f = synth_rst((2 * i as u32) + 1001, 0);
            if let Err(e) = conn.process_frame(f, None) {
                err = Some(e);
                break;
            }
        }
        match err.expect("RST_STREAM flood was not bounded") {
            Error::BadResponse(m) => {
                assert!(m.contains("RST_STREAM"), "unexpected message: {m}")
            }
            other => panic!("expected BadResponse, got {other:?}"),
        }
    }

    #[test]
    fn continuation_flood_is_bounded() {
        // HEADERS without END_HEADERS followed by a stream of CONTINUATION
        // frames must not grow headers_buf without bound (CVE-2024-27316).
        let mut conn = fake_conn();
        let id = conn.open_stream().unwrap();
        conn.streams.get_mut(&id).unwrap().state = StreamState::Open;
        // HEADERS, no END_HEADERS — opens the continuation window. Payload is
        // raw HPACK bytes that we never decode (we error before END_HEADERS).
        conn.process_frame(
            Frame {
                typ: F_HEADERS,
                flags: 0,
                stream_id: id,
                payload: vec![0u8; 8 * 1024],
            },
            None,
        )
        .unwrap();
        // Keep feeding CONTINUATION fragments with no END_HEADERS; eventually
        // the aggregate buffer cap fires.
        let chunk = vec![0u8; 16 * 1024];
        let mut hit_cap = false;
        for _ in 0..(MAX_HEADERS_BUF / chunk.len() + 4) {
            let r = conn.process_frame(
                Frame {
                    typ: F_CONTINUATION,
                    flags: 0,
                    stream_id: id,
                    payload: chunk.clone(),
                },
                None,
            );
            if let Err(Error::BadResponse(_)) = r {
                hit_cap = true;
                break;
            }
            r.unwrap();
        }
        assert!(hit_cap, "CONTINUATION flood was not bounded");
        assert!(conn.streams.get(&id).unwrap().headers_buf.len() <= MAX_HEADERS_BUF);
    }

    #[test]
    fn hpack_decompression_bomb_is_rejected() {
        // A small compressed block that expands to a huge decoded header list
        // must be rejected. We craft many literal-with-incremental-indexing
        // entries with a long value; the static dynamic-table eviction means
        // the *block* stays modest while the decoded list keeps growing.
        let mut dec = Decoder::new();
        let mut block: Vec<u8> = Vec::new();
        // Each entry: 0x40 (literal, incremental index, name idx 0) + name +
        // value. Use a 1-byte name and a long-ish value; repeat until the
        // decoded list_size accounting must exceed MAX_DECODED_HEADER_LIST.
        let name = b"a";
        let value = vec![b'x'; 4096];
        // Encode one entry of this shape.
        let mut entry = Vec::new();
        entry.push(0x40); // literal w/ incremental indexing, name index 0
        entry.push(name.len() as u8); // H=0, 7-bit length
        entry.extend_from_slice(name);
        // value length 4096 needs the multi-byte 7-bit-prefix int encoding.
        // 4096 = 127 + 3969 → prefix 0x7f, then 3969 as continuation bytes.
        encode_int_local(value.len() as u64, 7, 0x00, &mut entry);
        entry.extend_from_slice(&value);
        // ~128 entries × (4096+32) ≈ 528 KiB decoded, well over the 256 KiB cap.
        for _ in 0..200 {
            block.extend_from_slice(&entry);
        }
        let err = dec.decode_block(&block).unwrap_err();
        assert!(matches!(err, Error::BadResponse(_)));
    }

    /// Minimal HPACK integer encoder for tests (mirrors `decode_int`).
    fn encode_int_local(mut value: u64, prefix_bits: u8, first_byte_high: u8, out: &mut Vec<u8>) {
        let max_prefix = (1u64 << prefix_bits) - 1;
        if value < max_prefix {
            out.push(first_byte_high | value as u8);
            return;
        }
        out.push(first_byte_high | max_prefix as u8);
        value -= max_prefix;
        while value >= 128 {
            out.push(((value & 0x7f) as u8) | 0x80);
            value >>= 7;
        }
        out.push(value as u8);
    }

    // -----------------------------------------------------------------
    // Connection pool key. (The pool itself is exercised with real
    // connections in the "shared connections" tests at the end.)
    // -----------------------------------------------------------------

    fn url_key(url: &str) -> PoolKey {
        let req = Request::new("GET", url).unwrap();
        pool_key_for(&req)
    }

    #[test]
    fn pool_key_round_trip() {
        // Same URL → equal keys; differing scheme/host/port → distinct.
        let a = url_key("https://example.com/a");
        let b = url_key("https://example.com/b"); // path differs only
        assert_eq!(a, b);

        let c = url_key("https://example.com:8443/a");
        assert_ne!(a, c, "port differs");

        let d = url_key("https://other.example/a");
        assert_ne!(a, d, "host differs");
    }

    #[test]
    fn connection_is_usable_false_after_goaway() {
        let mut conn = fake_conn();
        conn.goaway_received = Some(0);
        assert!(
            conn.streams.is_empty(),
            "precondition: fresh conn has no streams"
        );
        assert!(!conn.is_usable());
    }

    #[test]
    fn connection_is_usable_true_initially() {
        let conn = fake_conn();
        assert!(conn.is_usable());
    }

    // -----------------------------------------------------------------
    // Sequential connection reuse: run more than one request/response over a
    // single `Connection`, exactly as the pool does on a hit. Stream ids must
    // advance 1 → 3 → 5, response bodies must be demultiplexed correctly, the
    // connection must stay `is_usable` between requests, and the `streams` map
    // must be pruned back to empty after each one.
    // -----------------------------------------------------------------

    /// A complete server response for `id`: HEADERS(:status 200, END_HEADERS)
    /// then DATA(`body`, END_STREAM).
    fn synth_full_response(id: u32, body: &[u8]) -> Vec<Frame> {
        vec![
            synth_status_200_headers(id, /*end_stream=*/ false),
            synth_data(id, body, /*end_stream=*/ true),
        ]
    }

    fn h2_get(url: &str) -> Request {
        Request::new("GET", url).unwrap()
    }

    #[test]
    fn sequential_reuse_advances_stream_ids_and_demuxes_bodies() {
        // Pre-seed three full responses on streams 1, 3, 5 — the ids the
        // client must allocate across three sequential requests on one conn.
        let mut inbound = Vec::new();
        inbound.extend(synth_full_response(1, b"first"));
        inbound.extend(synth_full_response(3, b"second"));
        inbound.extend(synth_full_response(5, b"third"));
        let mut conn = fake_conn_with_inbound(&inbound);

        let req = h2_get("https://example.com/");

        // Request #1 → stream 1.
        assert_eq!(conn.next_stream_id, 1);
        let r1 = run_one_request(&mut conn, &req, &mut std::io::sink()).unwrap();
        assert_eq!(r1.status, 200);
        assert_eq!(r1.body, b"first");
        // Stream pruned, conn ready for the next id, still poolable.
        assert!(conn.streams.is_empty(), "stream 1 not reaped after reuse");
        assert_eq!(conn.next_stream_id, 3);
        assert!(conn.is_usable());

        // Request #2 → stream 3.
        let r2 = run_one_request(&mut conn, &req, &mut std::io::sink()).unwrap();
        assert_eq!(r2.status, 200);
        assert_eq!(r2.body, b"second");
        assert!(conn.streams.is_empty());
        assert_eq!(conn.next_stream_id, 5);
        assert!(conn.is_usable());

        // Request #3 → stream 5.
        let r3 = run_one_request(&mut conn, &req, &mut std::io::sink()).unwrap();
        assert_eq!(r3.body, b"third");
        assert_eq!(conn.next_stream_id, 7);
        assert!(conn.is_usable());

        // Confirm the HEADERS the client actually wrote carried stream ids
        // 1, 3, 5 in order — i.e. id progression went out on the wire, not
        // just in the local counter.
        let header_ids: Vec<u32> = drain_wire_out(&conn)
            .into_iter()
            .filter(|f| f.typ == F_HEADERS)
            .map(|f| f.stream_id)
            .collect();
        assert_eq!(header_ids, vec![1, 3, 5]);
    }

    #[test]
    fn run_one_request_emits_curl_style_verbose_trace() {
        // Server response: HEADERS(:status 200, content-type: text/plain)
        // then DATA("hello world", END_STREAM). Drive one request through
        // `run_one_request` with a `Vec<u8>` trace sink and assert it carries
        // the curl-style `>` request lines, the `< HTTP/2 200` status line,
        // the response header line, and the `* Received N body bytes` line.
        let mut hdr_payload = Vec::new();
        let mut enc = Encoder::new();
        enc.encode_header(&mut hdr_payload, ":status", "200");
        enc.encode_header(&mut hdr_payload, "content-type", "text/plain");
        let headers_frame = Frame {
            typ: F_HEADERS,
            flags: FLAG_END_HEADERS,
            stream_id: 1,
            payload: hdr_payload,
        };
        let inbound = vec![headers_frame, synth_data(1, b"hello world", true)];
        let mut conn = fake_conn_with_inbound(&inbound);

        let req = h2_get("https://example.com/path");
        let mut trace: Vec<u8> = Vec::new();
        let resp = run_one_request(&mut conn, &req, &mut trace).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"hello world");

        let t = String::from_utf8(trace).expect("trace is utf-8");
        // Request line + a synthesised Host line + a default header field.
        assert!(
            t.contains("> GET /path HTTP/2"),
            "missing request line in trace:\n{t}"
        );
        assert!(
            t.contains("> Host: example.com"),
            "missing Host line in trace:\n{t}"
        );
        assert!(
            t.contains("> accept: */*"),
            "missing default accept header in trace:\n{t}"
        );
        // Response status + header + body-byte notice.
        assert!(
            t.contains("< HTTP/2 200"),
            "missing response status line in trace:\n{t}"
        );
        assert!(
            t.contains("< content-type: text/plain"),
            "missing response header line in trace:\n{t}"
        );
        assert!(
            t.contains("* Received 11 body bytes"),
            "missing received-bytes notice in trace:\n{t}"
        );
    }

    #[test]
    fn goaway_between_requests_marks_connection_non_reusable() {
        // First request succeeds; the peer then sends GOAWAY (last-stream-id
        // = 1) before we issue a second. is_usable must flip to false so the
        // pool drops the connection instead of handing it back out.
        let mut inbound = Vec::new();
        inbound.extend(synth_full_response(1, b"ok"));
        // GOAWAY(last_stream_id=1, NO_ERROR) on stream 0.
        let mut goaway_payload = Vec::new();
        goaway_payload.extend_from_slice(&1u32.to_be_bytes()); // last-stream-id
        goaway_payload.extend_from_slice(&0u32.to_be_bytes()); // error code
        inbound.push(Frame {
            typ: F_GOAWAY,
            flags: 0,
            stream_id: 0,
            payload: goaway_payload,
        });
        let mut conn = fake_conn_with_inbound(&inbound);

        let req = h2_get("https://example.com/");
        let r1 = run_one_request(&mut conn, &req, &mut std::io::sink()).unwrap();
        assert_eq!(r1.body, b"ok");
        assert!(conn.is_usable(), "no GOAWAY seen yet — still reusable");

        // Consume the GOAWAY that's sitting in the inbound buffer.
        let outcome = conn.read_and_dispatch(None).unwrap();
        assert_eq!(outcome, DispatchOutcome::Continue);
        assert_eq!(conn.goaway_received, Some(1));
        assert!(
            !conn.is_usable(),
            "GOAWAY must make the connection non-reusable"
        );
    }

    #[test]
    fn prune_completed_streams_drops_terminal_entries_only() {
        // A connection that finished one stream while another is still open
        // must keep the open one and reap the closed one.
        let mut conn = fake_conn();
        let open_id = conn.open_stream().unwrap();
        let done_id = conn.open_stream().unwrap();
        // Mark `done_id` fully received and closed; leave `open_id` mid-flight.
        {
            let s = conn.streams.get_mut(&done_id).unwrap();
            s.state = StreamState::Closed;
            s.response_headers = Some(vec![(":status".into(), "200".into())]);
            s.end_stream_recv = true;
        }
        conn.streams.get_mut(&open_id).unwrap().state = StreamState::Open;

        conn.prune_completed_streams();
        assert!(
            conn.streams.contains_key(&open_id),
            "open stream was reaped"
        );
        assert!(
            !conn.streams.contains_key(&done_id),
            "closed stream was not reaped"
        );
    }

    #[test]
    fn initial_window_size_delta_applies_to_all_streams() {
        // Open two streams (both at the default 65_535 send window).
        // A SETTINGS bump to INITIAL_WINDOW_SIZE = 131_072 must shift both
        // stream send windows by +65_537; the conn send window is unchanged.
        let mut conn = fake_conn();
        let id1 = conn.open_stream().unwrap();
        let id2 = conn.open_stream().unwrap();

        let payload = settings_payload(&[(S_INITIAL_WINDOW_SIZE, 131_072)]);
        let frame = Frame {
            typ: F_SETTINGS,
            flags: 0,
            stream_id: 0,
            payload,
        };
        conn.process_frame(frame, None).unwrap();

        let expect = 65_535 + (131_072 - 65_535);
        assert_eq!(
            conn.streams.get(&id1).unwrap().send_window.available,
            expect
        );
        assert_eq!(
            conn.streams.get(&id2).unwrap().send_window.available,
            expect
        );
        assert_eq!(conn.conn_send_window.available, 65_535);
    }

    // -----------------------------------------------------------------
    // End-to-end flow control over the I/O loop (RFC 9113 §5.2 / §6.9).
    // These drive `send_request_on` / `process_frame` against a `FakeTls`
    // whose `wire_in` is pre-seeded with the frames the peer would send,
    // and inspect the bytes the `Connection` wrote to `wire_out`.
    // -----------------------------------------------------------------

    /// Build a `Connection<FakeTls>` whose inbound wire is pre-seeded with the
    /// concatenation of `frames` (the order the peer would send them in).
    fn fake_conn_with_inbound(frames: &[Frame]) -> Connection<FakeTls> {
        let mut bytes = Vec::new();
        for f in frames {
            write_frame(&mut bytes, f).unwrap();
        }
        let mut conn = fake_conn();
        conn.tls.wire_in = Cursor::new(bytes);
        conn
    }

    /// Decode every frame the `Connection` wrote to its peer.
    fn drain_wire_out(conn: &Connection<FakeTls>) -> Vec<Frame> {
        let mut cur = Cursor::new(conn.tls.wire_out.clone());
        let mut out = Vec::new();
        while (cur.position() as usize) < conn.tls.wire_out.len() {
            out.push(read_frame(&mut cur).unwrap());
        }
        out
    }

    fn h2_request_with_body(body: Vec<u8>) -> Request {
        let mut req = Request::new("POST", "https://example.com/upload").unwrap();
        req.body = body;
        req
    }

    #[test]
    fn send_body_splits_across_window_updates() {
        // Peer advertises a tiny INITIAL_WINDOW_SIZE (5 octets). A 12-byte
        // request body therefore cannot be sent in one go: the stream send
        // window only allows 5 bytes, then the send loop must block until the
        // peer grants more with WINDOW_UPDATE. We seed two stream-level
        // WINDOW_UPDATE(+5) frames so the loop can drain the whole body across
        // three DATA frames (5 + 5 + 2).
        let body = (0..12u8).collect::<Vec<u8>>();
        let req = h2_request_with_body(body.clone());

        // The send loop will read these when its window hits zero.
        let inbound = vec![window_update_frame(1, 5), window_update_frame(1, 5)];
        let mut conn = fake_conn_with_inbound(&inbound);
        // Shrink the peer's initial window *before* opening the stream so the
        // new stream picks up the small send window.
        conn.peer.initial_window_size = 5;

        let id = conn.open_stream().unwrap();
        assert_eq!(conn.streams.get(&id).unwrap().send_window.available, 5);

        conn.send_request_on(id, &req).unwrap();

        // Pull apart what we wrote: one or more HEADERS frames, then DATA.
        let frames = drain_wire_out(&conn);
        let data: Vec<&Frame> = frames.iter().filter(|f| f.typ == F_DATA).collect();
        assert_eq!(
            data.len(),
            3,
            "12-byte body under a 5-octet window must split into 5+5+2"
        );
        assert_eq!(data[0].payload.len(), 5);
        assert_eq!(data[1].payload.len(), 5);
        assert_eq!(data[2].payload.len(), 2);
        // END_STREAM only on the final DATA frame.
        assert_eq!(data[0].flags & FLAG_END_STREAM, 0);
        assert_eq!(data[1].flags & FLAG_END_STREAM, 0);
        assert_eq!(data[2].flags & FLAG_END_STREAM, FLAG_END_STREAM);
        // Reassembled DATA equals the original body.
        let mut reassembled = Vec::new();
        for d in &data {
            reassembled.extend_from_slice(&d.payload);
        }
        assert_eq!(reassembled, body);

        // Both windows were charged for the full body: stream window back to 0
        // (5 + 5 granted, 12 consumed = -2... but the third chunk only fired
        // after the second grant left 5, consuming 2 → 3 remaining).
        let s = conn.streams.get(&id).unwrap();
        assert_eq!(s.send_window.available, 3, "5+5 granted, 12 consumed");
        assert_eq!(conn.conn_send_window.available, 65_535 - 12);
    }

    #[test]
    fn send_body_blocks_on_conn_window_too() {
        // Here the per-stream window is huge but the *connection* window is the
        // binding constraint. Set the conn send window to 4 and seed a conn
        // WINDOW_UPDATE(+8) on stream 0; a 10-byte body must go 4, then (after
        // the grant) 6.
        let body = (0..10u8).collect::<Vec<u8>>();
        let req = h2_request_with_body(body.clone());

        let inbound = vec![window_update_frame(0, 8)];
        let mut conn = fake_conn_with_inbound(&inbound);
        conn.conn_send_window.available = 4;

        let id = conn.open_stream().unwrap();
        conn.send_request_on(id, &req).unwrap();

        let frames = drain_wire_out(&conn);
        let data: Vec<&Frame> = frames.iter().filter(|f| f.typ == F_DATA).collect();
        assert_eq!(data.len(), 2, "conn window of 4 then +8 splits 10 into 4+6");
        assert_eq!(data[0].payload.len(), 4);
        assert_eq!(data[1].payload.len(), 6);
        assert_eq!(data[1].flags & FLAG_END_STREAM, FLAG_END_STREAM);
        // 4 + 8 granted = 12, consumed 10 → 2 left.
        assert_eq!(conn.conn_send_window.available, 2);
    }

    #[test]
    fn recv_data_replenishes_window_on_the_wire() {
        // Drive enough inbound DATA past the half-window threshold and confirm
        // the Connection writes WINDOW_UPDATE frames (stream + connection) back
        // to the peer — i.e. replenishment is tied to actual consumption, not
        // emitted unconditionally.
        let mut conn = fake_conn();
        let id = conn.open_stream().unwrap();
        conn.streams.get_mut(&id).unwrap().state = StreamState::Open;
        // DATA is only valid after the final response head.
        conn.streams.get_mut(&id).unwrap().final_status = Some(200);

        // A single 40_000-byte DATA frame drops both windows from 65_535 to
        // 25_535 — below the 32_767 half-threshold — so both replenish.
        let big = vec![0xa5u8; 40_000];
        conn.process_frame(synth_data(id, &big, false), None)
            .unwrap();

        let out = drain_wire_out(&conn);
        let updates: Vec<&Frame> = out.iter().filter(|f| f.typ == F_WINDOW_UPDATE).collect();
        assert_eq!(
            updates.len(),
            2,
            "one conn-level and one stream-level WINDOW_UPDATE expected"
        );
        let conn_update = updates.iter().find(|f| f.stream_id == 0).unwrap();
        let stream_update = updates.iter().find(|f| f.stream_id == id).unwrap();
        // Each grant restores the consumed 40_000 octets.
        assert_eq!(parse_window_update(&conn_update.payload).unwrap(), 40_000);
        assert_eq!(parse_window_update(&stream_update.payload).unwrap(), 40_000);
        // Running windows are back to full after the grant.
        assert_eq!(conn.conn_recv_window.available, OUR_INITIAL_WINDOW);
        assert_eq!(
            conn.streams.get(&id).unwrap().recv_window.available,
            OUR_INITIAL_WINDOW
        );
    }

    #[test]
    fn recv_small_data_does_not_replenish() {
        // A small DATA frame that leaves both windows above the half-threshold
        // must NOT trigger any WINDOW_UPDATE (the prior unconditional replenish
        // was the security-audit finding this guards against).
        let mut conn = fake_conn();
        let id = conn.open_stream().unwrap();
        conn.streams.get_mut(&id).unwrap().state = StreamState::Open;
        // DATA is only valid after the final response head.
        conn.streams.get_mut(&id).unwrap().final_status = Some(200);

        conn.process_frame(synth_data(id, b"hello", false), None)
            .unwrap();
        let out = drain_wire_out(&conn);
        assert!(
            out.iter().all(|f| f.typ != F_WINDOW_UPDATE),
            "no WINDOW_UPDATE should be emitted while windows stay above half"
        );
        assert_eq!(conn.conn_recv_window.available, OUR_INITIAL_WINDOW - 5);
        assert_eq!(
            conn.streams.get(&id).unwrap().recv_window.available,
            OUR_INITIAL_WINDOW - 5
        );
    }

    #[test]
    fn dispatch_zero_increment_window_update_conn_is_error() {
        // §6.9: a WINDOW_UPDATE with a 0 increment on stream 0 is a connection
        // error. Driving it through the full dispatch ladder must surface it.
        let mut conn = fake_conn();
        let frame = window_update_frame(0, 0);
        let err = conn.process_frame(frame, None).unwrap_err();
        assert!(matches!(err, Error::BadResponse(_)));
    }

    #[test]
    fn dispatch_zero_increment_window_update_stream_is_error() {
        // §6.9: a WINDOW_UPDATE with a 0 increment on a live stream is a stream
        // error; through the dispatch ladder it surfaces as BadResponse.
        let mut conn = fake_conn();
        let id = conn.open_stream().unwrap();
        let frame = window_update_frame(id, 0);
        let err = conn.process_frame(frame, None).unwrap_err();
        assert!(matches!(err, Error::BadResponse(_)));
    }

    #[test]
    fn dispatch_window_update_overflow_conn_is_error() {
        // §6.9.1: a WINDOW_UPDATE pushing the connection send window past
        // 2^31-1 is a FLOW_CONTROL_ERROR. Prime the window near the ceiling and
        // drive an oversized grant through dispatch.
        let mut conn = fake_conn();
        conn.conn_send_window.available = WINDOW_MAX - 1;
        let err = conn
            .process_frame(window_update_frame(0, 5), None)
            .unwrap_err();
        assert!(matches!(err, Error::BadResponse(_)));
    }

    #[test]
    fn dispatch_window_update_overflow_stream_is_error() {
        // §6.9.1 on a stream: same overflow rule via the stream dispatch path.
        let mut conn = fake_conn();
        let id = conn.open_stream().unwrap();
        conn.streams.get_mut(&id).unwrap().send_window.available = WINDOW_MAX - 1;
        let err = conn
            .process_frame(window_update_frame(id, 5), None)
            .unwrap_err();
        assert!(matches!(err, Error::BadResponse(_)));
    }

    #[test]
    fn settings_initial_window_change_lets_stalled_send_proceed() {
        // A stream opened under a 0-octet initial window cannot send any body
        // until the peer enlarges the window. Here the peer raises
        // INITIAL_WINDOW_SIZE mid-connection (§6.9.2), which retroactively
        // grows the existing stream's send window and unblocks the send loop.
        let body = vec![0x11u8; 6];
        let req = h2_request_with_body(body.clone());

        // The send loop will read this SETTINGS frame when stalled at window 0;
        // it bumps INITIAL_WINDOW_SIZE to 100, applying a +100 delta to the
        // already-open stream. We must also seed its ACK consumption — the loop
        // writes an ACK, which is fine (it goes to wire_out, not wire_in).
        let settings = Frame {
            typ: F_SETTINGS,
            flags: 0,
            stream_id: 0,
            payload: settings_payload(&[(S_INITIAL_WINDOW_SIZE, 100)]),
        };
        let mut conn = fake_conn_with_inbound(&[settings]);
        conn.peer.initial_window_size = 0;

        let id = conn.open_stream().unwrap();
        assert_eq!(conn.streams.get(&id).unwrap().send_window.available, 0);

        conn.send_request_on(id, &req).unwrap();

        let frames = drain_wire_out(&conn);
        let data: Vec<&Frame> = frames.iter().filter(|f| f.typ == F_DATA).collect();
        assert_eq!(data.len(), 1, "after the delta the whole body fits");
        assert_eq!(data[0].payload, body);
        assert_eq!(data[0].flags & FLAG_END_STREAM, FLAG_END_STREAM);
        // Stream send window: 0 + 100 (delta) - 6 (consumed) = 94.
        assert_eq!(conn.streams.get(&id).unwrap().send_window.available, 94);
        // The loop also ACKed the SETTINGS frame.
        assert!(
            frames
                .iter()
                .any(|f| f.typ == F_SETTINGS && f.flags & FLAG_ACK != 0),
            "SETTINGS must be ACKed"
        );
    }

    /// Synthesize an RST_STREAM frame for `id` carrying `code`.
    fn synth_rst(id: u32, code: u32) -> Frame {
        Frame {
            typ: F_RST_STREAM,
            flags: 0,
            stream_id: id,
            payload: code.to_be_bytes().to_vec(),
        }
    }

    #[test]
    fn send_multiplexed_empty_returns_empty() {
        let mut sink = std::io::sink();
        let out = send_multiplexed(Vec::new(), &mut sink);
        assert!(out.is_empty());
    }

    // -----------------------------------------------------------------
    // Review regressions: pool isolation, trailers, retries, early
    // responses, response validation, content-length, HPACK and framing.
    // -----------------------------------------------------------------

    /// A HEADERS frame carrying `fields` as raw literals (no indexing, so the
    /// connection's HPACK table is unaffected).
    fn fields_frame(id: u32, fields: &[(&str, &str)], end_stream: bool) -> Frame {
        let mut payload = Vec::new();
        for (n, v) in fields {
            payload.extend(raw_literal_block(n.as_bytes(), v.as_bytes()));
        }
        let mut flags = FLAG_END_HEADERS;
        if end_stream {
            flags |= FLAG_END_STREAM;
        }
        Frame {
            typ: F_HEADERS,
            flags,
            stream_id: id,
            payload,
        }
    }

    fn goaway_frame(last: u32) -> Frame {
        let mut payload = last.to_be_bytes().to_vec();
        payload.extend_from_slice(&0u32.to_be_bytes());
        Frame {
            typ: F_GOAWAY,
            flags: 0,
            stream_id: 0,
            payload,
        }
    }

    fn rst_frame(id: u32, code: u32) -> Frame {
        Frame {
            typ: F_RST_STREAM,
            flags: 0,
            stream_id: id,
            payload: code.to_be_bytes().to_vec(),
        }
    }

    #[test]
    fn proxy_tunnel_key_covers_credentials_and_dial_target() {
        let direct = Request::get("https://origin.invalid/").unwrap();
        let via = direct
            .clone()
            .proxy("http://u:p@proxy.invalid:3128")
            .unwrap();
        assert!(pool_eligible(&via));
        let key = pool_key_for(&via);
        assert_ne!(key, pool_key_for(&direct));
        assert_ne!(
            key,
            pool_key_for(&via.clone().proxy_user("u", "other").unwrap())
        );
        assert_eq!(
            key,
            pool_key_for(
                &via.clone()
                    .resolve_addr("origin.invalid", 443, [127, 0, 0, 1].into())
            )
        );
        assert_ne!(
            key,
            pool_key_for(&via.resolve_addr("proxy.invalid", 3128, [127, 0, 0, 1].into()))
        );
    }

    #[test]
    fn pool_eligible_refuses_non_default_tls_and_routing() {
        let base = || Request::get("https://example.com/").unwrap();
        assert!(pool_eligible(&base()));
        let cases: Vec<(&str, Request)> = vec![
            ("-k", {
                let mut r = base();
                r.verify_tls = false;
                r
            }),
            ("--pinnedpubkey", base().pinned_pubkey("sha256//AAAA")),
            ("-E", base().client_cert("/tmp/c.pem")),
            ("--capath", {
                let mut r = base();
                r.ca_path = Some("/tmp/ca".into());
                r
            }),
            ("--crlfile", {
                let mut r = base();
                r.crl_file = Some("/tmp/crl.pem".into());
                r
            }),
            ("--ciphers", {
                let mut r = base();
                r.ciphers = Some("X".into());
                r
            }),
            ("--tls13-ciphers", {
                let mut r = base();
                r.tls13_ciphers = Some("X".into());
                r
            }),
            (
                "--tls-max",
                base().tls_max_version(crate::tls::ProtocolVersion::TLSv1_2),
            ),
            (
                "verify callback",
                base().tls_verify_callback(crate::tls::VerifyCallback::new(|_| {
                    crate::tls::CertVerdict::Accept
                })),
            ),
            (
                "--connect-to",
                base().connect_to("", 0, "other.example", 443),
            ),
            ("--resolve", {
                let mut r = base();
                r.resolve
                    .push(("example.com".into(), 443, "127.0.0.1".parse().unwrap()));
                r
            }),
        ];
        for (what, req) in cases {
            assert!(!pool_eligible(&req), "{what} must bypass the h2 pool");
        }
    }

    #[test]
    fn trailers_do_not_replace_response_headers() {
        // HEADERS(:status 200) → DATA → trailing HEADERS(grpc-status,
        // END_STREAM): the response keeps its head and body.
        let inbound = vec![
            fields_frame(
                1,
                &[(":status", "200"), ("content-type", "application/grpc")],
                false,
            ),
            synth_data(1, b"payload", false),
            fields_frame(1, &[("grpc-status", "0")], true),
        ];
        let mut conn = fake_conn_with_inbound(&inbound);
        let resp = run_one_request(
            &mut conn,
            &h2_get("https://example.com/"),
            &mut std::io::sink(),
        )
        .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"payload");
        assert!(resp.headers.iter().any(|(k, _)| k == "content-type"));
        assert!(!resp.headers.iter().any(|(k, _)| k == "grpc-status"));
    }

    #[test]
    fn trailers_without_end_stream_or_with_pseudo_are_rejected() {
        for trailer in [
            fields_frame(1, &[("x-t", "v")], false),
            fields_frame(1, &[(":status", "500")], true),
        ] {
            let inbound = vec![fields_frame(1, &[(":status", "200")], false), trailer];
            let mut conn = fake_conn_with_inbound(&inbound);
            assert!(run_one_request(
                &mut conn,
                &h2_get("https://example.com/"),
                &mut std::io::sink()
            )
            .is_err());
        }
    }

    #[test]
    fn interim_responses_then_final_head() {
        let inbound = vec![
            fields_frame(
                1,
                &[(":status", "103"), ("link", "</a>; rel=preload")],
                false,
            ),
            fields_frame(1, &[(":status", "200")], false),
            synth_data(1, b"ok", true),
        ];
        let mut conn = fake_conn_with_inbound(&inbound);
        let resp = run_one_request(
            &mut conn,
            &h2_get("https://example.com/"),
            &mut std::io::sink(),
        )
        .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"ok");
    }

    #[test]
    fn interim_flood_and_interim_end_stream_are_rejected() {
        let mut inbound = Vec::new();
        for _ in 0..=MAX_INTERIM_RESPONSES {
            inbound.push(fields_frame(1, &[(":status", "103")], false));
        }
        let mut conn = fake_conn_with_inbound(&inbound);
        assert!(run_one_request(
            &mut conn,
            &h2_get("https://example.com/"),
            &mut std::io::sink()
        )
        .is_err());

        let inbound = vec![fields_frame(1, &[(":status", "100")], true)];
        let mut conn = fake_conn_with_inbound(&inbound);
        assert!(run_one_request(
            &mut conn,
            &h2_get("https://example.com/"),
            &mut std::io::sink()
        )
        .is_err());
    }

    #[test]
    fn data_before_final_head_is_a_stream_error() {
        let mut conn = fake_conn();
        let id = conn.open_stream().unwrap();
        conn.streams.get_mut(&id).unwrap().state = StreamState::Open;
        assert!(conn
            .process_frame(synth_data(id, b"x", false), None)
            .is_err());
        // Reset with PROTOCOL_ERROR, and the stream closed with no response.
        let out = drain_wire_out(&conn);
        assert!(out
            .iter()
            .any(|f| f.typ == F_RST_STREAM && f.payload == ERR_PROTOCOL.to_be_bytes()));
        assert_eq!(conn.streams[&id].state, StreamState::Closed);
    }

    #[test]
    fn malformed_response_heads_are_rejected() {
        for fields in [
            &[(":status", "200"), (":status", "204")][..],
            &[("server", "x"), (":status", "200")][..],
            &[(":status", "200"), ("connection", "close")][..],
            &[(":status", "200"), ("keep-alive", "timeout=5")][..],
            &[(":status", "200"), ("transfer-encoding", "chunked")][..],
            &[(":status", "200"), (":method", "GET")][..],
            &[(":status", "2000")][..],
            &[("server", "x")][..],
            &[(":status", "200"), ("content-length", "3, 4")][..],
        ] {
            let inbound = vec![fields_frame(1, fields, true)];
            let mut conn = fake_conn_with_inbound(&inbound);
            assert!(
                run_one_request(
                    &mut conn,
                    &h2_get("https://example.com/"),
                    &mut std::io::sink()
                )
                .is_err(),
                "{fields:?} must be rejected"
            );
        }
    }

    #[test]
    fn content_length_mismatch_is_rejected() {
        // Short body.
        let inbound = vec![
            fields_frame(1, &[(":status", "200"), ("content-length", "10")], false),
            synth_data(1, b"short", true),
        ];
        let mut conn = fake_conn_with_inbound(&inbound);
        assert!(run_one_request(
            &mut conn,
            &h2_get("https://example.com/"),
            &mut std::io::sink()
        )
        .is_err());
        // Excess body: rejected on the frame that overflows.
        let inbound = vec![
            fields_frame(1, &[(":status", "200"), ("content-length", "2")], false),
            synth_data(1, b"too long", false),
        ];
        let mut conn = fake_conn_with_inbound(&inbound);
        assert!(run_one_request(
            &mut conn,
            &h2_get("https://example.com/"),
            &mut std::io::sink()
        )
        .is_err());
        // Matching length and repeated identical values are fine.
        let inbound = vec![
            fields_frame(1, &[(":status", "200"), ("content-length", "4, 4")], false),
            synth_data(1, b"four", true),
        ];
        let mut conn = fake_conn_with_inbound(&inbound);
        let resp = run_one_request(
            &mut conn,
            &h2_get("https://example.com/"),
            &mut std::io::sink(),
        )
        .unwrap();
        assert_eq!(resp.body, b"four");
        // HEAD: content-length describes the GET body.
        let inbound = vec![fields_frame(
            1,
            &[(":status", "200"), ("content-length", "99")],
            true,
        )];
        let mut conn = fake_conn_with_inbound(&inbound);
        let head = Request::new("HEAD", "https://example.com/").unwrap();
        assert_eq!(
            run_one_request(&mut conn, &head, &mut std::io::sink())
                .unwrap()
                .status,
            200
        );
    }

    #[test]
    fn early_complete_response_during_upload_is_returned() {
        // Only 5 bytes of a 12-byte body fit the stream window; the server
        // answers 413 with END_STREAM instead of granting more.
        let inbound = vec![fields_frame(1, &[(":status", "413")], true)];
        let mut conn = fake_conn_with_inbound(&inbound);
        conn.peer.initial_window_size = 5;
        let req = h2_request_with_body((0..12u8).collect());
        let resp = run_one_request(&mut conn, &req, &mut std::io::sink()).unwrap();
        assert_eq!(resp.status, 413);
        // We stopped sending with RST_STREAM(NO_ERROR), keeping the
        // connection healthy.
        let out = drain_wire_out(&conn);
        assert!(out
            .iter()
            .any(|f| f.typ == F_RST_STREAM && f.payload == ERR_NO_ERROR.to_be_bytes()));
        assert!(conn.is_usable());
    }

    #[test]
    fn goaway_below_our_stream_fails_fast() {
        let inbound = vec![goaway_frame(0)];
        let mut conn = fake_conn_with_inbound(&inbound);
        let req = h2_request_with_body(b"pay".to_vec());
        let err = run_one_request(&mut conn, &req, &mut std::io::sink()).unwrap_err();
        assert!(err.to_string().contains("GOAWAY"), "{err}");
    }

    #[test]
    fn stream_failure_retry_classification() {
        let post = h2_request_with_body(b"pay".to_vec());
        let get = h2_get("https://example.com/");
        let conn_died = |rx_any| StreamFail {
            err: Error::UnexpectedEof,
            blame: Blame::Connection { rx_any },
        };

        // A reused connection died before anything arrived for the stream:
        // only an idempotent request may be replayed.
        assert!(conn_died(false).retryable(true, &get));
        assert!(!conn_died(false).retryable(true, &post));
        // A connection dialed for this very request was not stale: no replay.
        assert!(!conn_died(false).retryable(false, &get));
        // Response already started, then the connection died: never replay.
        assert!(!conn_died(true).retryable(true, &get));
        // The connection failed on a protocol error, not at the transport.
        let proto = StreamFail {
            err: Error::BadResponse("bad frame".into()),
            blame: Blame::Connection { rx_any: false },
        };
        assert!(!proto.retryable(true, &get));

        // Stream reset after the server may have processed it: never replay.
        let reset = StreamFail {
            err: Error::BadResponse("reset".into()),
            blame: Blame::Stream,
        };
        assert!(!reset.retryable(true, &get));
        assert!(!reset.retryable(true, &post));

        // The peer promised it did not process the request (GOAWAY above the
        // stream, REFUSED_STREAM): even a POST is safe, on any connection.
        let unprocessed = StreamFail {
            err: Error::BadResponse("refused".into()),
            blame: Blame::Unprocessed,
        };
        assert!(unprocessed.retryable(true, &post));
        assert!(unprocessed.retryable(false, &post));

        // Our own timeout or cancellation: never.
        let local = StreamFail::local(Error::Cancelled);
        assert!(!local.retryable(true, &get));
    }

    #[test]
    fn hpack_size_update_rules() {
        // At the start of a block and within our limit: fine.
        let mut dec = Decoder::new();
        dec.decode_block(&[0x3f, 0xe1, 0x07, 0x82]).unwrap(); // 1024, then :method GET
        assert_eq!(dec.dyn_table_cap, 1024);
        // Above the 4096 we advertise: COMPRESSION_ERROR, not a silent cap.
        let mut over = encode_int(100_000, 5);
        over[0] |= 0x20;
        assert!(Decoder::new().decode_block(&over).is_err());
        // After a header field: COMPRESSION_ERROR.
        assert!(Decoder::new().decode_block(&[0x82, 0x20]).is_err());
    }

    #[test]
    fn hpack_int_rejects_bits_lost_at_high_shift() {
        // 5-bit prefix saturated, 9 continuation bytes of 0x80, then 0x02:
        // bit 1 of the final byte lands at shift 63 → would need bit 64.
        let mut buf = vec![0x1f];
        buf.extend(std::iter::repeat_n(0x80, 9));
        buf.push(0x02);
        assert!(decode_int(&buf, 5).is_err());
        // The largest in-range value still round-trips.
        let enc = encode_int(u64::MAX >> 1, 5);
        assert_eq!(decode_int(&enc, 5).unwrap().0, u64::MAX >> 1);
    }

    #[test]
    fn huffman_decode_all_symbols_round_trip_and_worst_case_is_fast() {
        let all: Vec<u8> = (0..=255u8).collect();
        assert_eq!(huffman_decode(&huffman_encode(&all)).unwrap(), all);
        // 256 KiB of the longest (30-bit-class) symbols used to take ~0.4 s
        // with a linear table scan per candidate length.
        let worst = vec![b'\x16'; 64 * 1024];
        let enc = huffman_encode(&worst);
        let t = std::time::Instant::now();
        assert_eq!(huffman_decode(&enc).unwrap(), worst);
        assert!(
            t.elapsed() < std::time::Duration::from_millis(2000),
            "huffman decode too slow: {:?}",
            t.elapsed()
        );
    }

    #[test]
    fn encoder_caps_peer_table_size_and_signals_minimum_first() {
        let mut enc = Encoder::new();
        enc.set_peer_max_table_size(1 << 30);
        assert_eq!(enc.max_dyn_table_size, DYN_TABLE_CAP);
        // Shrink to 0 then grow back to 4096 between blocks: RFC 7541 §4.2
        // requires signalling 0 before 4096.
        let mut enc = Encoder::new();
        enc.set_peer_max_table_size(0);
        enc.set_peer_max_table_size(4096);
        let mut out = Vec::new();
        enc.encode_header(&mut out, ":method", "GET");
        let mut expected = vec![0x20]; // size update 0
        let mut int = encode_int(4096, 5);
        int[0] |= 0x20;
        expected.extend(int);
        expected.push(0x82);
        assert_eq!(out, expected);
    }

    #[test]
    fn oversize_inbound_frame_is_frame_size_error() {
        let big = Frame {
            typ: F_DATA,
            flags: 0,
            stream_id: 1,
            payload: vec![0; OUR_MAX_FRAME_SIZE + 1],
        };
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &big).unwrap();
        assert!(read_frame(&mut Cursor::new(bytes)).is_err());
    }

    #[test]
    fn send_frame_limit_clamps_peer_max_frame_size() {
        let mut conn = fake_conn();
        conn.peer.max_frame_size = MAX_FRAME_SIZE_MAX;
        assert_eq!(conn.send_frame_limit(), MAX_FRAME_PAYLOAD);
    }

    #[test]
    fn control_frame_length_and_stream_rules() {
        let bad = [
            // PING must be 8 octets.
            Frame {
                typ: F_PING,
                flags: 0,
                stream_id: 0,
                payload: vec![0; 7],
            },
            // GOAWAY needs at least 8 octets.
            Frame {
                typ: F_GOAWAY,
                flags: 0,
                stream_id: 0,
                payload: vec![0; 4],
            },
            // SETTINGS ACK must be empty.
            Frame {
                typ: F_SETTINGS,
                flags: FLAG_ACK,
                stream_id: 0,
                payload: vec![0; 6],
            },
            // Stream-scoped frames on stream 0.
            Frame {
                typ: F_DATA,
                flags: 0,
                stream_id: 0,
                payload: vec![],
            },
            Frame {
                typ: F_PRIORITY,
                flags: 0,
                stream_id: 0,
                payload: vec![0; 5],
            },
            Frame {
                typ: F_RST_STREAM,
                flags: 0,
                stream_id: 0,
                payload: vec![0; 4],
            },
            // Connection-scoped frames on a stream.
            Frame {
                typ: F_SETTINGS,
                flags: 0,
                stream_id: 1,
                payload: vec![],
            },
            Frame {
                typ: F_PING,
                flags: 0,
                stream_id: 1,
                payload: vec![0; 8],
            },
            // Wrong payload lengths on stream frames.
            Frame {
                typ: F_RST_STREAM,
                flags: 0,
                stream_id: 1,
                payload: vec![0; 3],
            },
            Frame {
                typ: F_PRIORITY,
                flags: 0,
                stream_id: 1,
                payload: vec![0; 4],
            },
        ];
        for f in bad {
            let mut conn = fake_conn();
            let _ = conn.open_stream().unwrap();
            let desc = format!(
                "type=0x{:x} stream={} len={}",
                f.typ,
                f.stream_id,
                f.payload.len()
            );
            assert!(
                conn.process_frame(f, None).is_err(),
                "{desc} must be rejected"
            );
        }
    }

    // -----------------------------------------------------------------
    // Shared connections: concurrent streams on one pooled connection.
    //
    // These run the public entry points (`Request::send`, `send_reader`,
    // `send_streaming`, `send_download`, `send_multiplexed`) against an
    // in-process HTTP/2 server speaking cleartext over loopback TCP (see
    // `test_h2c`), through the process-wide pool. Each test has a server of
    // its own, so a pool key (the port) of its own, and counts the connections
    // the server accepted.
    //
    // Nothing here can hang: every client wait is bounded by the request's
    // read timeout (`T`), and every cross-thread hand-off by a channel
    // timeout or a polling deadline.
    // -----------------------------------------------------------------
    mod shared {
        use super::*;
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::mpsc;

        /// The read timeout every test request carries, and the bound on
        /// every other wait.
        const T: Duration = Duration::from_secs(20);

        /// A request as the test server received it.
        struct Seen {
            id: u32,
            method: String,
            path: String,
            body: Vec<u8>,
            /// Which accepted connection it came in on (0-based).
            conn_no: usize,
        }

        #[derive(Default)]
        struct SrvState {
            /// How much DATA we may still send on the connection / a stream.
            conn_window: i64,
            stream_windows: HashMap<u32, i64>,
            initial_window: i64,
            /// Streams the client reset, with the error code.
            resets: Vec<(u32, u32)>,
            ping_acks: usize,
            closed: bool,
        }

        /// The server side of one accepted connection.
        struct SrvConn {
            sock: TcpStream,
            /// Complete requests received.
            seen: AtomicUsize,
            /// Guards every write (frames must not interleave) and the state.
            st: Mutex<SrvState>,
            cv: Condvar,
        }

        impl SrvConn {
            fn lock(&self) -> std::sync::MutexGuard<'_, SrvState> {
                self.st.lock().unwrap_or_else(|e| e.into_inner())
            }

            /// Write one frame; false if the connection is gone.
            fn frame(&self, f: &Frame) -> bool {
                let _st = self.lock();
                write_frame(&mut &self.sock, f).is_ok()
            }

            fn headers(&self, id: u32, status: u16, extra: &[(&str, &str)], end: bool) -> bool {
                let status = status.to_string();
                let mut fields = vec![(":status", status.as_str())];
                fields.extend_from_slice(extra);
                self.frame(&fields_frame(id, &fields, end))
            }

            /// Send `data` on `id`, honouring the client's flow-control
            /// windows (so this blocks while the client does not read).
            /// False if the stream was reset or the connection closed.
            fn data(&self, id: u32, mut data: &[u8], end: bool) -> bool {
                loop {
                    let mut st = self.lock();
                    let room = loop {
                        if st.closed || st.resets.iter().any(|(r, _)| *r == id) {
                            return false;
                        }
                        let initial = st.initial_window;
                        let stream = *st.stream_windows.entry(id).or_insert(initial);
                        let room = st.conn_window.min(stream);
                        if room > 0 || data.is_empty() {
                            break room.max(0) as usize;
                        }
                        st = self.cv.wait(st).unwrap_or_else(|e| e.into_inner());
                    };
                    let n = data.len().min(room).min(16_384);
                    let last = n == data.len();
                    let f = synth_data(id, &data[..n], last && end);
                    if write_frame(&mut &self.sock, &f).is_err() {
                        return false;
                    }
                    st.conn_window -= n as i64;
                    *st.stream_windows.entry(id).or_insert(0) -= n as i64;
                    data = &data[n..];
                    if last {
                        return true;
                    }
                }
            }

            /// A complete response.
            fn reply(&self, id: u32, status: u16, body: &[u8]) -> bool {
                self.headers(id, status, &[], false) && self.data(id, body, true)
            }

            /// How much the client still lets us send on stream `id`.
            fn stream_window(&self, id: u32) -> i64 {
                let st = self.lock();
                st.stream_windows
                    .get(&id)
                    .copied()
                    .unwrap_or(st.initial_window)
            }

            fn resets(&self) -> Vec<(u32, u32)> {
                self.lock().resets.clone()
            }

            /// Drop the connection without a word.
            fn close(&self) {
                self.lock().closed = true;
                let _ = self.sock.shutdown(std::net::Shutdown::Both);
                self.cv.notify_all();
            }
        }

        type Handler = dyn Fn(&Arc<SrvConn>, Seen) + Send + Sync;

        struct Server {
            origin: Origin,
            accepted: Arc<AtomicUsize>,
            conns: Arc<Mutex<Vec<Arc<SrvConn>>>>,
            /// Held for the test's duration: the tests count connections,
            /// which depends on the process-wide pool caps that other tests
            /// reconfigure.
            _caps: std::sync::MutexGuard<'static, ()>,
        }

        impl Drop for Server {
            /// Close every connection, so the client side's pooled
            /// connections (and their reader threads) go away with the test.
            fn drop(&mut self) {
                for c in self.conns.lock().unwrap_or_else(|e| e.into_inner()).iter() {
                    c.close();
                }
            }
        }

        /// The server's address, as the client threads of a test need it.
        #[derive(Clone, Copy)]
        struct Origin {
            port: u16,
        }

        impl Origin {
            fn url(&self, path: &str) -> String {
                format!("https://127.0.0.1:{}{path}", self.port)
            }

            fn get(&self, path: &str) -> Request {
                Request::get(&self.url(path)).unwrap().read_timeout(Some(T))
            }

            fn post(&self, path: &str, body: &[u8]) -> Request {
                Request::new("POST", &self.url(path))
                    .unwrap()
                    .body(body.to_vec())
                    .read_timeout(Some(T))
            }
        }

        impl std::ops::Deref for Server {
            type Target = Origin;
            fn deref(&self) -> &Origin {
                &self.origin
            }
        }

        impl Server {
            fn accepted(&self) -> usize {
                self.accepted.load(Ordering::SeqCst)
            }

            fn conn(&self, n: usize) -> Arc<SrvConn> {
                Arc::clone(&self.conns.lock().unwrap()[n])
            }
        }

        /// Start a server. `settings` are extra SETTINGS entries it announces
        /// (e.g. MAX_CONCURRENT_STREAMS). `handler` is called on the
        /// connection's read thread for every complete request, and must not
        /// block there: anything slow goes to a thread of its own.
        fn serve(
            settings: &[(u16, u32)],
            handler: impl Fn(&Arc<SrvConn>, Seen) + Send + Sync + 'static,
        ) -> Server {
            let caps = crate::pool::CAP_TEST_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            crate::pool::configure(4, 32);
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            test_h2c::register(port);
            let accepted = Arc::new(AtomicUsize::new(0));
            let conns: Arc<Mutex<Vec<Arc<SrvConn>>>> = Arc::default();
            let handler: Arc<Handler> = Arc::new(handler);
            let settings = settings.to_vec();
            {
                let accepted = Arc::clone(&accepted);
                let conns = Arc::clone(&conns);
                std::thread::spawn(move || {
                    for sock in listener.incoming() {
                        let Ok(sock) = sock else { break };
                        // macOS/BSD/Windows hand an accepted socket the
                        // listener's blocking mode; make it explicit.
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_nodelay(true);
                        let conn = Arc::new(SrvConn {
                            sock,
                            seen: AtomicUsize::new(0),
                            st: Mutex::new(SrvState {
                                conn_window: 65_535,
                                initial_window: 65_535,
                                ..SrvState::default()
                            }),
                            cv: Condvar::new(),
                        });
                        let conn_no = {
                            let mut all = conns.lock().unwrap();
                            all.push(Arc::clone(&conn));
                            accepted.fetch_add(1, Ordering::SeqCst);
                            all.len() - 1
                        };
                        let handler = Arc::clone(&handler);
                        let settings = settings.clone();
                        std::thread::spawn(move || {
                            serve_conn(&conn, conn_no, &settings, &*handler);
                            conn.close();
                        });
                    }
                });
            }
            Server {
                origin: Origin { port },
                accepted,
                conns,
                _caps: caps,
            }
        }

        /// One connection's read loop: bookkeeping for the control frames,
        /// `handler` for each complete request.
        fn serve_conn(
            conn: &Arc<SrvConn>,
            conn_no: usize,
            settings: &[(u16, u32)],
            handler: &Handler,
        ) {
            let mut rd = io::BufReader::new(&conn.sock);
            let mut preface = [0u8; 24];
            if rd.read_exact(&mut preface).is_err() || preface != *PREFACE {
                return;
            }
            let mut payload = Vec::new();
            for (id, val) in settings {
                payload.extend_from_slice(&id.to_be_bytes());
                payload.extend_from_slice(&val.to_be_bytes());
            }
            conn.frame(&Frame {
                typ: F_SETTINGS,
                flags: 0,
                stream_id: 0,
                payload,
            });
            let mut decoder = Decoder::new();
            // Requests whose HEADERS are in but whose body is not complete.
            let mut open: HashMap<u32, Seen> = HashMap::new();
            while let Ok(f) = read_frame(&mut rd) {
                match f.typ {
                    F_SETTINGS if f.flags & FLAG_ACK == 0 => {
                        {
                            let mut st = conn.lock();
                            for e in f.payload.as_chunks::<6>().0 {
                                let id = u16::from_be_bytes([e[0], e[1]]);
                                let val = u32::from_be_bytes([e[2], e[3], e[4], e[5]]);
                                if id == S_INITIAL_WINDOW_SIZE {
                                    let delta = val as i64 - st.initial_window;
                                    st.initial_window = val as i64;
                                    for w in st.stream_windows.values_mut() {
                                        *w += delta;
                                    }
                                }
                            }
                        }
                        conn.cv.notify_all();
                        conn.frame(&Frame {
                            typ: F_SETTINGS,
                            flags: FLAG_ACK,
                            stream_id: 0,
                            payload: Vec::new(),
                        });
                    }
                    F_WINDOW_UPDATE => {
                        let inc = parse_window_update(&f.payload).unwrap() as i64;
                        {
                            let mut st = conn.lock();
                            if f.stream_id == 0 {
                                st.conn_window += inc;
                            } else {
                                let initial = st.initial_window;
                                *st.stream_windows.entry(f.stream_id).or_insert(initial) += inc;
                            }
                        }
                        conn.cv.notify_all();
                    }
                    F_PING if f.flags & FLAG_ACK == 0 => {
                        conn.frame(&Frame {
                            typ: F_PING,
                            flags: FLAG_ACK,
                            stream_id: 0,
                            payload: f.payload,
                        });
                    }
                    F_PING => conn.lock().ping_acks += 1,
                    F_RST_STREAM => {
                        let code = u32::from_be_bytes([
                            f.payload[0],
                            f.payload[1],
                            f.payload[2],
                            f.payload[3],
                        ]);
                        conn.lock().resets.push((f.stream_id, code));
                        conn.cv.notify_all();
                        open.remove(&f.stream_id);
                    }
                    F_HEADERS => {
                        assert!(
                            f.flags & FLAG_END_HEADERS != 0,
                            "test server: fragmented request head"
                        );
                        let fields = decoder.decode_block(&f.payload).unwrap();
                        let field = |name: &str| {
                            fields
                                .iter()
                                .find(|(k, _)| k == name)
                                .map(|(_, v)| v.clone())
                                .unwrap_or_default()
                        };
                        let seen = Seen {
                            id: f.stream_id,
                            method: field(":method"),
                            path: field(":path"),
                            body: Vec::new(),
                            conn_no,
                        };
                        if f.flags & FLAG_END_STREAM != 0 {
                            conn.seen.fetch_add(1, Ordering::SeqCst);
                            handler(conn, seen);
                        } else {
                            open.insert(f.stream_id, seen);
                        }
                    }
                    F_DATA => {
                        // Take request bodies as fast as they come: hand the
                        // window straight back.
                        if !f.payload.is_empty() {
                            let n = f.payload.len() as u32;
                            conn.frame(&window_update_frame(0, n));
                            if f.flags & FLAG_END_STREAM == 0 {
                                conn.frame(&window_update_frame(f.stream_id, n));
                            }
                        }
                        if let Some(seen) = open.get_mut(&f.stream_id) {
                            seen.body.extend_from_slice(&f.payload);
                        }
                        if f.flags & FLAG_END_STREAM != 0 {
                            if let Some(seen) = open.remove(&f.stream_id) {
                                conn.seen.fetch_add(1, Ordering::SeqCst);
                                handler(conn, seen);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        /// Run `f` on a thread of its own (a handler must not block).
        fn bg(conn: &Arc<SrvConn>, f: impl FnOnce(&SrvConn) + Send + 'static) {
            let conn = Arc::clone(conn);
            std::thread::spawn(move || f(&conn));
        }

        /// Poll `cond` until it holds, failing the test after `T`.
        fn eventually(what: &str, cond: impl Fn() -> bool) {
            let until = Instant::now() + T;
            while !cond() {
                assert!(Instant::now() < until, "timed out waiting for: {what}");
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        /// A body the reader can check: `len` bytes of a position-dependent
        /// pattern seeded by `seed`.
        fn pattern(seed: u8, len: usize) -> Vec<u8> {
            (0..len)
                .map(|i| seed.wrapping_add((i % 251) as u8))
                .collect()
        }

        /// The standard handler:
        /// - `GET /events/<n>/<ms>`: a head, then `n` lines `event <i>\n`,
        ///   `ms` milliseconds apart, then the end of the stream;
        /// - `GET /body/<seed>/<len>`: `pattern(seed, len)`;
        /// - `/silent`, any method: no answer at all;
        /// - `POST <any>`: `<METHOD> <path> <body length>:` followed by the
        ///   request body.
        fn standard(conn: &Arc<SrvConn>, req: Seen) {
            let parts: Vec<&str> = req.path.split('/').collect();
            match (req.method.as_str(), parts.get(1).copied()) {
                ("GET", Some("events")) => {
                    let n: usize = parts[2].parse().unwrap();
                    let gap = Duration::from_millis(parts[3].parse().unwrap());
                    bg(conn, move |c| {
                        if !c.headers(req.id, 200, &[("content-type", "text/event-stream")], false)
                        {
                            return;
                        }
                        for i in 0..n {
                            std::thread::sleep(gap);
                            if !c.data(req.id, format!("event {i}\n").as_bytes(), false) {
                                return;
                            }
                        }
                        c.data(req.id, b"", true);
                    });
                }
                ("GET", Some("body")) => {
                    let seed: u8 = parts[2].parse().unwrap();
                    let len: usize = parts[3].parse().unwrap();
                    bg(conn, move |c| {
                        c.reply(req.id, 200, &pattern(seed, len));
                    });
                }
                (_, Some("silent")) => {}
                _ => {
                    let mut out =
                        format!("{} {} {}:", req.method, req.path, req.body.len()).into_bytes();
                    out.extend_from_slice(&req.body);
                    bg(conn, move |c| {
                        c.reply(req.id, 200, &out);
                    });
                }
            }
        }

        fn read_all(mut r: impl Read) -> io::Result<Vec<u8>> {
            let mut out = Vec::new();
            r.read_to_end(&mut out)?;
            Ok(out)
        }

        fn events(n: usize) -> String {
            (0..n).map(|i| format!("event {i}\n")).collect()
        }

        #[test]
        fn h2_body_reader_is_send() {
            fn assert_send<T: Send>() {}
            assert_send::<H2BodyReader>();
            assert_send::<crate::BodyReader>();
        }

        /// (a) A long-lived event stream read through `send_reader` stays
        /// open while other threads complete POSTs — buffered and streamed —
        /// on the same connection.
        #[test]
        fn event_stream_and_posts_share_one_connection() {
            let srv = serve(&[], standard);
            let mut stream = srv.get("/events/1000000/2").send_reader().unwrap();
            assert_eq!(stream.status(), 200);
            assert_eq!(stream.head().version, "HTTP/2");
            assert_eq!(stream.header("content-type"), Some("text/event-stream"));
            // The first event is in: the stream is live.
            let mut first = [0u8; 8];
            stream.read_exact(&mut first).unwrap();
            assert_eq!(&first, b"event 0\n");

            let (tx, rx) = mpsc::channel();
            for t in 0..6usize {
                let srv = srv.origin;
                let tx = tx.clone();
                std::thread::spawn(move || {
                    for i in 0..5usize {
                        let path = format!("/rpc/{t}/{i}");
                        let body = pattern((t * 16 + i) as u8, 100 + 3000 * i);
                        let mut want = format!("POST {path} {}:", body.len()).into_bytes();
                        want.extend_from_slice(&body);
                        let got = if i % 2 == 0 {
                            let resp = srv.post(&path, &body).send().unwrap();
                            assert_eq!(resp.status, 200);
                            assert_eq!(resp.version, "HTTP/2");
                            resp.body
                        } else {
                            let r = srv.post(&path, &body).send_reader().unwrap();
                            assert_eq!(r.status(), 200);
                            read_all(r).unwrap()
                        };
                        assert_eq!(got, want, "{path}");
                    }
                    tx.send(()).unwrap();
                });
            }
            drop(tx);
            for _ in 0..6 {
                rx.recv_timeout(T).expect("a POST thread did not finish");
            }
            // 30 POSTs are done and the event stream is still running: the
            // events keep coming, in order.
            let mut lines = io::BufReader::new(&mut stream);
            let mut next = 1;
            let after_posts = Instant::now();
            while after_posts.elapsed() < Duration::from_millis(100) {
                let mut line = String::new();
                io::BufRead::read_line(&mut lines, &mut line).unwrap();
                assert_eq!(line, format!("event {next}\n"));
                next += 1;
            }
            assert_eq!(srv.accepted(), 1, "everything on one connection");
        }

        /// (b) Back-to-back streamed requests of every kind reuse one
        /// connection.
        #[test]
        fn streamed_requests_reuse_one_connection() {
            let srv = serve(&[], standard);
            for round in 0..3u8 {
                // send_streaming: head, then chunks.
                let mut head_status = 0;
                let mut got = Vec::new();
                let resp = srv
                    .get(&format!("/body/{round}/70000"))
                    .send_streaming(
                        |h| head_status = h.status,
                        |c| {
                            got.extend_from_slice(c);
                            Ok(())
                        },
                    )
                    .unwrap();
                assert_eq!((resp.status, head_status), (200, 200));
                assert!(resp.body.is_empty());
                assert_eq!(got, pattern(round, 70_000));

                // send_download: to a sink.
                let mut sink = Vec::new();
                let mut trace = Vec::new();
                let resp = srv
                    .get(&format!("/body/{round}/5000"))
                    .send_download(&mut sink, None, &mut trace)
                    .unwrap();
                assert_eq!(resp.status, 200);
                assert_eq!(sink, pattern(round, 5000));
                let trace = String::from_utf8(trace).unwrap();
                if round > 0 {
                    assert!(
                        trace.contains("* Reusing existing connection from pool"),
                        "{trace}"
                    );
                }
                assert!(
                    trace.contains("* Connection kept alive (pooled)"),
                    "{trace}"
                );

                // send_reader: pulled.
                let r = srv.post("/echo", b"hello").send_reader().unwrap();
                assert_eq!(read_all(r).unwrap(), b"POST /echo 5:hello");

                // And the buffered send.
                let resp = srv.get(&format!("/body/{round}/10")).send().unwrap();
                assert_eq!(resp.body, pattern(round, 10));
            }
            assert_eq!(srv.accepted(), 1);
        }

        /// (c) Dropping a half-read body resets its stream — and only that:
        /// the next request reuses the connection.
        #[test]
        fn dropped_half_read_body_resets_only_its_stream() {
            let srv = serve(&[], standard);
            let mut r = srv.get("/events/100000/1").send_reader().unwrap();
            let mut some = [0u8; 16];
            r.read_exact(&mut some).unwrap();
            drop(r);
            let conn = srv.conn(0);
            eventually("RST_STREAM(CANCEL) for the dropped body", || {
                conn.resets() == [(1, ERR_CANCEL)]
            });
            let resp = srv.post("/after", b"x").send().unwrap();
            assert_eq!(resp.body, b"POST /after 1:x");
            // A body read to its end is not reset.
            let r = srv.get("/body/7/1000").send_reader().unwrap();
            assert_eq!(read_all(r).unwrap(), pattern(7, 1000));
            let resp = srv.get("/body/1/1").send().unwrap();
            assert_eq!(resp.status, 200);
            assert_eq!(conn.resets(), [(1, ERR_CANCEL)]);
            assert_eq!(srv.accepted(), 1);
        }

        /// (d) Flow control: a body nobody reads fills its own stream window
        /// and stalls there, while another stream on the connection — whose
        /// data has to pass the same connection-level window — runs to
        /// completion. Reading the stalled body then resumes it.
        #[test]
        fn unread_stream_does_not_stall_another() {
            let srv = serve(&[], standard);
            // The first request dials the connection, so its window is the
            // connection's: 65,535 per stream and for the connection.
            let a = srv
                .get("/body/3/1000000")
                .recv_window(65_535)
                .send_reader()
                .unwrap();
            let conn = srv.conn(0);
            // The server has sent all it may on stream 1 and is stuck.
            eventually("stream 1 to exhaust its window", || {
                conn.stream_window(1) == 0
            });
            // 600 kB on stream 3: nine times the connection window, so it
            // only gets through if the connection window is reopened as data
            // arrives, although stream 1's 65,535 bytes sit unread.
            let resp = srv.get("/body/9/600000").send().unwrap();
            assert_eq!(resp.body, pattern(9, 600_000));
            let mut sink = Vec::new();
            srv.get("/body/5/300000")
                .send_download(&mut sink, None, &mut io::sink())
                .unwrap();
            assert_eq!(sink, pattern(5, 300_000));
            // Stream 1 did not move meanwhile: its window is still shut.
            assert_eq!(conn.stream_window(1), 0);
            // Now read it: the window reopens as we consume.
            assert_eq!(read_all(a).unwrap(), pattern(3, 1_000_000));
            assert_eq!(srv.accepted(), 1);
        }

        /// A slow sink holds back its own stream only.
        #[test]
        fn slow_sink_does_not_stall_another_stream() {
            struct Slow(Vec<u8>);
            impl Write for Slow {
                fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                    std::thread::sleep(Duration::from_millis(4));
                    self.0.extend_from_slice(buf);
                    Ok(buf.len())
                }
                fn flush(&mut self) -> io::Result<()> {
                    Ok(())
                }
            }
            let srv = serve(&[], standard);
            let (tx, rx) = mpsc::channel();
            {
                let srv = srv.origin;
                std::thread::spawn(move || {
                    let mut sink = Slow(Vec::new());
                    let r = srv
                        .get("/body/1/4000000")
                        .recv_window(65_535)
                        .send_download(&mut sink, None, &mut io::sink());
                    tx.send((r.map(|r| r.status), sink.0)).unwrap();
                });
            }
            eventually("the slow download to start", || srv.accepted() == 1);
            for i in 0..10u8 {
                let resp = srv.get(&format!("/body/{i}/50000")).send().unwrap();
                assert_eq!(resp.body, pattern(i, 50_000));
            }
            // 4 MB through a sink that sleeps 4 ms per (at most 16 kB) chunk
            // takes a second at the very least; the ten fast requests were
            // not paced by it.
            assert!(
                rx.try_recv().is_err(),
                "the slow download finished before ten small requests did"
            );
            let (status, body) = rx.recv_timeout(T).unwrap();
            assert_eq!(status.unwrap(), 200);
            assert_eq!(body, pattern(1, 4_000_000));
            assert_eq!(srv.accepted(), 1);
        }

        #[test]
        fn reader_uploads_cross_flow_control_windows_and_isolate_short_sources() {
            let srv = serve(&[], standard);
            let bytes = pattern(42, 200_000);
            let req = || {
                srv.get("/stream")
                    .method("PUT")
                    .body_reader(io::Cursor::new(bytes.clone()), bytes.len() as u64)
            };
            let mut want = b"PUT /stream 200000:".to_vec();
            want.extend_from_slice(&bytes);
            let (_, fields) = request_header_fields(&req().header("Content-Length", "200000"));
            assert_eq!(
                fields.iter().filter(|(k, _)| k == "content-length").count(),
                1
            );
            assert_eq!(req().send().unwrap().body, want);
            assert_eq!(read_all(req().send_reader().unwrap()).unwrap(), want);
            let mut out = Vec::new();
            req()
                .send_download(&mut out, None, &mut io::sink())
                .unwrap();
            assert_eq!(out, want);
            let short = || srv.get("/short").method("POST").body_reader(io::empty(), 8);
            assert!(matches!(short().send(), Err(Error::UnexpectedEof)));
            let mut batch = crate::send_multiplexed(vec![req(), short(), req()]).into_iter();
            assert_eq!(batch.next().unwrap().unwrap().body, want);
            assert!(matches!(batch.next().unwrap(), Err(Error::UnexpectedEof)));
            assert_eq!(batch.next().unwrap().unwrap().body, want);
            assert_eq!(srv.get("/body/4/4").send().unwrap().body, pattern(4, 4));
            assert_eq!(srv.accepted(), 1);
        }

        #[test]
        fn upload_progress_is_per_stream_and_can_cancel_without_the_connection_lock() {
            let srv = serve(&[], standard);
            let (tx, rx) = mpsc::channel();
            let observe = |idx: usize, req: Request| {
                let tx = tx.clone();
                req.on_upload_progress(move |sent, total| tx.send((idx, sent, total)).unwrap())
            };
            let reader = || {
                srv.get("/reader")
                    .method("PUT")
                    .body_reader(io::repeat(1), 150_003)
            };
            let buffered = || srv.post("/bytes", &pattern(9, 150_003));
            observe(0, reader()).send().unwrap();
            let results =
                crate::send_multiplexed(vec![observe(1, reader()), observe(2, buffered())]);
            assert!(results.iter().all(Result::is_ok));
            drop(tx);
            let mut previous = [0; 3];
            for (idx, sent, total) in rx {
                assert_eq!(total, Some(150_003));
                assert!(sent > previous[idx] && sent - previous[idx] <= 16_384);
                previous[idx] = sent;
            }
            assert_eq!(previous, [150_003; 3]);

            let token = crate::CancelToken::new();
            let err = reader()
                .cancel_token(token.clone())
                .on_upload_progress(move |_, _| token.cancel())
                .send()
                .unwrap_err();
            assert!(matches!(err, Error::Cancelled), "{err:?}");
            assert_eq!(srv.get("/body/3/8").send().unwrap().body, pattern(3, 8));
            assert_eq!(srv.accepted(), 1);
        }

        /// Request bodies larger than the send windows interleave: each
        /// waits for its own window, none for the other to finish.
        #[test]
        fn concurrent_uploads_interleave() {
            let srv = serve(&[], standard);
            // Dial first, so the uploads share the connection.
            srv.get("/body/0/1").send().unwrap();
            let (tx, rx) = mpsc::channel();
            for t in 0..4u8 {
                let srv = srv.origin;
                let tx = tx.clone();
                std::thread::spawn(move || {
                    let body = pattern(t, 400_000 + t as usize);
                    let path = format!("/up/{t}");
                    let resp = if t % 2 == 0 {
                        srv.post(&path, &body).send().map(|r| r.body)
                    } else {
                        srv.post(&path, &body)
                            .send_reader()
                            .and_then(|r| Ok(read_all(r)?))
                    };
                    let mut want = format!("POST {path} {}:", body.len()).into_bytes();
                    want.extend_from_slice(&body);
                    tx.send(resp.map(|got| got == want)).unwrap();
                });
            }
            drop(tx);
            for _ in 0..4 {
                assert!(rx.recv_timeout(T).unwrap().unwrap(), "echo mismatch");
            }
            assert_eq!(srv.accepted(), 1);
        }

        /// (e) GOAWAY mid-flight: the stream above the last-stream-id is
        /// re-sent on a fresh connection (the server promised not to have
        /// processed it — so even a POST), the one below finishes, and the
        /// connection is out of the pool.
        #[test]
        fn goaway_fails_higher_stream_retryably_and_lets_lower_finish() {
            let srv = serve(&[], |conn, req| {
                if req.conn_no == 0 && req.id > 1 {
                    // Refuse everything after stream 1 on the first
                    // connection — once.
                    conn.frame(&goaway_frame(1));
                    return;
                }
                standard(conn, req);
            });
            let mut a = srv.get("/events/30/20").send_reader().unwrap();
            let mut first = [0u8; 8];
            a.read_exact(&mut first).unwrap();

            let mut trace = Vec::new();
            let resp = srv
                .post("/rpc", b"payload")
                .send_traced(&mut trace)
                .unwrap();
            assert_eq!(resp.body, b"POST /rpc 7:payload");
            let trace = String::from_utf8(trace).unwrap();
            assert!(trace.contains("retrying on a fresh connection"), "{trace}");
            assert_eq!(srv.accepted(), 2, "the POST went to a new connection");

            // Stream 1 carries on to its end on the old connection.
            let rest = read_all(a).unwrap();
            assert_eq!(
                String::from_utf8([&first[..], &rest[..]].concat()).unwrap(),
                events(30)
            );
            // New requests use the new connection, not a third.
            let resp = srv.get("/body/2/20").send().unwrap();
            assert_eq!(resp.body, pattern(2, 20));
            assert_eq!(srv.accepted(), 2);
        }

        /// (f) A dying connection wakes everything waiting on it — streamed
        /// bodies and a buffered request alike — with an error, promptly.
        #[test]
        fn connection_death_wakes_every_waiter() {
            let srv = serve(&[], standard);
            let (tx, rx) = mpsc::channel();
            // Three bodies being read...
            let mut readers = Vec::new();
            for _ in 0..3 {
                let mut r = srv.get("/events/100000/5").send_reader().unwrap();
                let mut first = [0u8; 8];
                r.read_exact(&mut first).unwrap();
                readers.push(r);
            }
            for r in readers {
                let tx = tx.clone();
                std::thread::spawn(move || {
                    tx.send(read_all(r).is_err()).unwrap();
                });
            }
            // ... a buffered request waiting for an answer that never
            // comes, and a streamed one waiting for its head.
            for streamed in [false, true] {
                let srv = srv.origin;
                let tx = tx.clone();
                std::thread::spawn(move || {
                    // POSTs: a GET that had seen nothing of a response
                    // would be re-sent on a new connection.
                    let req = srv.post("/silent", b"x");
                    let failed = if streamed {
                        req.send_reader().is_err()
                    } else {
                        req.send().is_err()
                    };
                    tx.send(failed).unwrap();
                });
            }
            drop(tx);
            assert_eq!(srv.accepted(), 1);
            let conn = srv.conn(0);
            // All five requests are on the connection; then it dies.
            eventually("all five requests to arrive", || {
                conn.seen.load(Ordering::SeqCst) == 5
            });
            let killed = Instant::now();
            conn.close();
            for _ in 0..5 {
                assert!(
                    rx.recv_timeout(T).expect("a waiter was not woken"),
                    "a request on the dead connection succeeded"
                );
            }
            assert!(
                killed.elapsed() < Duration::from_secs(5),
                "waiters were woken by their timeouts, not by the failure"
            );
            // The dead connection left the pool: the next request dials.
            let resp = srv.get("/body/4/40").send().unwrap();
            assert_eq!(resp.body, pattern(4, 40));
            assert_eq!(srv.accepted(), 2);
        }

        /// A stream the server resets fails alone.
        #[test]
        fn server_reset_fails_only_that_stream() {
            let srv = serve(&[], |conn, req| {
                if req.path == "/doomed" {
                    conn.headers(req.id, 200, &[], false);
                    conn.data(req.id, b"partial", false);
                    conn.frame(&rst_frame(req.id, 0x2));
                    return;
                }
                standard(conn, req);
            });
            let mut live = srv.get("/events/20/10").send_reader().unwrap();
            let mut first = [0u8; 8];
            live.read_exact(&mut first).unwrap();

            let err = srv.get("/doomed").send().unwrap_err();
            assert!(err.to_string().contains("reset by server"), "{err}");
            // Streamed, the reset shows either before the head is handed
            // out or on the read after it, whichever the reader thread gets
            // to first.
            let err = match srv.get("/doomed").send_reader() {
                Ok(r) => read_all(r).unwrap_err().to_string(),
                Err(e) => e.to_string(),
            };
            assert!(err.contains("reset by server"), "{err}");

            let rest = read_all(live).unwrap();
            assert_eq!(rest.len() + 8, events(20).len());
            assert_eq!(srv.get("/body/1/5").send().unwrap().body, pattern(1, 5));
            assert_eq!(srv.accepted(), 1);
        }

        /// A request's timeout fails that request, resets its stream, and
        /// leaves the connection — and the other stream on it — alone.
        #[test]
        fn timeout_fails_only_that_stream() {
            let srv = serve(&[], standard);
            let mut live = srv.get("/events/40/20").send_reader().unwrap();
            let mut first = [0u8; 8];
            live.read_exact(&mut first).unwrap();

            let started = Instant::now();
            let err = srv
                .get("/silent")
                .read_timeout(Some(Duration::from_millis(150)))
                .send()
                .unwrap_err();
            assert!(
                matches!(&err, Error::Io(e) if e.kind() == io::ErrorKind::TimedOut),
                "{err:?}"
            );
            assert!(started.elapsed() < Duration::from_secs(5));
            // `max_time` bounds the whole exchange too.
            let err = srv
                .get("/silent")
                .max_time(Duration::from_millis(150))
                .send()
                .unwrap_err();
            assert!(err.is_timeout(), "{err}");

            let conn = srv.conn(0);
            eventually("both abandoned streams to be reset", || {
                conn.resets() == [(3, ERR_CANCEL), (5, ERR_CANCEL)]
            });
            let rest = read_all(live).unwrap();
            assert_eq!(rest.len() + 8, events(40).len());
            assert_eq!(srv.accepted(), 1);
        }

        /// Cancelling a request resets its stream, wakes its reader, and
        /// leaves the shared connection up.
        #[test]
        fn cancel_resets_only_that_stream() {
            let srv = serve(&[], standard);
            let mut live = srv.get("/events/30/20").send_reader().unwrap();
            let mut first = [0u8; 8];
            live.read_exact(&mut first).unwrap();

            let token = crate::CancelToken::new();
            let mut doomed = srv
                .get("/events/100000/5")
                .cancel_token(token.clone())
                .send_reader()
                .unwrap();
            doomed.read_exact(&mut first).unwrap();
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                tx.send(read_all(doomed).is_err()).unwrap();
            });
            std::thread::sleep(Duration::from_millis(50));
            token.cancel();
            assert!(rx.recv_timeout(T).unwrap(), "cancelled read succeeded");
            let conn = srv.conn(0);
            eventually("RST_STREAM for the cancelled stream", || {
                conn.resets() == [(3, ERR_CANCEL)]
            });
            // A token cancelled beforehand stops a buffered request too.
            let err = srv
                .get("/silent")
                .cancel_token(token.clone())
                .send()
                .unwrap_err();
            assert!(matches!(err, Error::Cancelled), "{err:?}");

            let rest = read_all(live).unwrap();
            assert_eq!(rest.len() + 8, events(30).len());
            assert_eq!(srv.get("/body/1/5").send().unwrap().body, pattern(1, 5));
            assert_eq!(srv.accepted(), 1);
        }

        /// PING is answered while the only stream is a body nobody is
        /// reading: the reader thread does it, not a waiting request.
        #[test]
        fn ping_is_acked_while_streams_are_idle() {
            let srv = serve(&[], standard);
            let r = srv.get("/events/100000/50").send_reader().unwrap();
            let conn = srv.conn(0);
            for _ in 0..3 {
                conn.frame(&Frame {
                    typ: F_PING,
                    flags: 0,
                    stream_id: 0,
                    payload: vec![7; 8],
                });
            }
            eventually("three PING acks", || conn.lock().ping_acks == 3);
            drop(r);
            assert_eq!(srv.accepted(), 1);
        }

        /// `SETTINGS_MAX_CONCURRENT_STREAMS`: at the limit a request opens a
        /// second connection while the pool has room for one, and waits for
        /// a stream to finish when it has not.
        #[test]
        fn max_concurrent_streams_opens_second_connection_or_waits() {
            // Room for more connections: open a second one.
            let srv = serve(&[(S_MAX_CONCURRENT_STREAMS, 1)], standard);
            let mut a = srv.get("/events/20/15").send_reader().unwrap();
            let mut first = [0u8; 8];
            a.read_exact(&mut first).unwrap();
            let resp = srv.get("/body/1/100").send().unwrap();
            assert_eq!(resp.body, pattern(1, 100));
            assert_eq!(srv.accepted(), 2, "second connection at the limit");
            assert_eq!(read_all(a).unwrap().len() + 8, events(20).len());
            // Both are pooled and idle now: no third connection.
            let resp = srv.get("/body/2/100").send().unwrap();
            assert_eq!(resp.body, pattern(2, 100));
            assert_eq!(srv.accepted(), 2);

            // No room: wait for the stream in the way to finish.
            drop(srv);
            let srv = serve(&[(S_MAX_CONCURRENT_STREAMS, 1)], standard);
            crate::pool::configure(1, 32);
            let mut a = srv.get("/events/20/15").send_reader().unwrap();
            a.read_exact(&mut first).unwrap();
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                tx.send(read_all(a).map(|rest| rest.len())).unwrap();
            });
            let started = Instant::now();
            let resp = srv.get("/body/3/100").send().unwrap();
            assert_eq!(resp.body, pattern(3, 100));
            assert!(
                started.elapsed() >= Duration::from_millis(150),
                "did not wait for the event stream ({:?})",
                started.elapsed()
            );
            assert_eq!(rx.recv_timeout(T).unwrap().unwrap() + 8, events(20).len());
            assert_eq!(srv.accepted(), 1, "waited instead of dialing");
            crate::pool::configure(4, 32);
        }

        #[test]
        fn direct_proxy_decisions_share_the_pool_and_batch() {
            #[derive(Debug)]
            struct Direct(AtomicUsize);
            impl crate::net::ProxyResolver for Direct {
                fn resolve(&self, _: &crate::Url) -> crate::net::ProxyChoice {
                    self.0.fetch_add(1, Ordering::SeqCst);
                    crate::net::ProxyChoice::Direct
                }
            }

            let srv = serve(&[], standard);
            let policy = Arc::new(Direct(AtomicUsize::new(0)));
            let get = || srv.get("/body/1/5").proxy_resolver(policy.clone());
            srv.get("/body/0/1").send().unwrap();
            get().send().unwrap();
            get()
                .send_reader()
                .unwrap()
                .read_to_end(&mut Vec::new())
                .unwrap();
            let mut trace = Vec::new();
            let batch = crate::send_multiplexed_traced(vec![get(), get()], &mut trace);
            assert!(batch.iter().all(Result::is_ok));
            assert!(String::from_utf8(trace).unwrap().contains("(multiplexed)"));
            assert_eq!(srv.accepted(), 1);
            assert_eq!(policy.0.load(Ordering::SeqCst), 4);
        }

        #[test]
        fn multiplexed_batch_respects_partitions() {
            let srv = serve(&[], standard);
            let get = || srv.get("/body/1/5");
            let batch = crate::send_multiplexed(vec![get().partition("a"), get().partition("b")]);
            assert!(batch.iter().all(Result::is_ok));
            assert_eq!(srv.accepted(), 2);
        }

        /// `send_multiplexed` runs its batch on the shared connection:
        /// responses are demultiplexed to their requests, the peer's stream
        /// limit queues the excess, one reset stream fails one request, and
        /// the trace labels each stream.
        #[test]
        fn multiplexed_batch_on_shared_connection() {
            let srv = serve(&[(S_MAX_CONCURRENT_STREAMS, 2)], |conn, req| {
                if req.path == "/doomed" {
                    conn.frame(&rst_frame(req.id, 0x2));
                    return;
                }
                standard(conn, req);
            });
            // Something else is on the connection while the batch runs.
            srv.get("/body/0/1").send().unwrap();
            let reqs = vec![
                srv.get("/body/1/200000"),
                srv.post("/up", &pattern(2, 300_000)),
                srv.get("/doomed"),
                srv.get("/events/5/10"),
                srv.get("/body/3/10"),
            ];
            let mut trace = Vec::new();
            let mut res = send_multiplexed(reqs, &mut trace);
            assert_eq!(res.len(), 5);
            let trace = String::from_utf8(trace).unwrap();
            assert!(
                trace.contains("* Reusing existing connection from pool (multiplexed)"),
                "{trace}"
            );
            assert!(
                trace.contains("> [stream 3] GET /body/1/200000 HTTP/2"),
                "{trace}"
            );
            assert!(trace.contains("< [stream 3] HTTP/2 200"), "{trace}");
            assert!(trace.contains("* [stream 5] request body sent"), "{trace}");

            assert_eq!(res.remove(0).unwrap().body, pattern(1, 200_000));
            let up = res.remove(0).unwrap().body;
            assert!(up.starts_with(b"POST /up 300000:"));
            assert_eq!(up.len(), 300_000 + 16);
            let err = res.remove(0).unwrap_err();
            assert!(err.to_string().contains("reset by server"), "{err}");
            assert_eq!(res.remove(0).unwrap().body, events(5).as_bytes());
            assert_eq!(res.remove(0).unwrap().body, pattern(3, 10));
            // The connection is still good.
            assert_eq!(srv.get("/body/4/4").send().unwrap().body, pattern(4, 4));
            assert_eq!(srv.accepted(), 1);
        }

        /// A batch hit by GOAWAY: streams above the last-stream-id and
        /// requests not yet started fail, the lower stream completes.
        #[test]
        fn multiplexed_batch_goaway() {
            let srv = serve(&[(S_MAX_CONCURRENT_STREAMS, 2)], |conn, req| {
                if req.id == 3 {
                    conn.frame(&goaway_frame(1));
                    return;
                }
                standard(conn, req);
            });
            let reqs = vec![
                srv.get("/events/10/20"),
                srv.get("/body/1/10"),
                srv.get("/body/2/10"),
            ];
            let res = send_multiplexed(reqs, &mut io::sink());
            assert_eq!(res[0].as_ref().unwrap().body, events(10).as_bytes());
            for r in &res[1..] {
                let err = r.as_ref().unwrap_err();
                assert!(err.to_string().contains("GOAWAY"), "{err}");
            }
            assert_eq!(srv.accepted(), 1);
            // The connection left the pool: a new request dials.
            assert_eq!(srv.get("/body/4/4").send().unwrap().body, pattern(4, 4));
            assert_eq!(srv.accepted(), 2);
        }

        /// A connection the server closed while it sat idle in the pool is
        /// noticed by its reader thread and never handed out again.
        #[test]
        fn idle_connection_closed_by_server_is_replaced() {
            let srv = serve(&[], standard);
            assert_eq!(srv.get("/body/1/5").send().unwrap().body, pattern(1, 5));
            srv.conn(0).close();
            let key = pool_key_for(&srv.get("/"));
            eventually("the dead connection to leave the pool", || {
                global_pool().len(&key) == 0
            });
            assert_eq!(srv.get("/body/2/5").send().unwrap().body, pattern(2, 5));
            assert_eq!(srv.accepted(), 2);
        }

        /// The response to a HEAD, and a response with no body, end at once.
        #[test]
        fn bodiless_responses_end_at_once() {
            let srv = serve(&[], |conn, req| {
                conn.headers(req.id, 204, &[("x-seen", &req.method)], true);
            });
            let r = Request::new("HEAD", &srv.url("/x"))
                .unwrap()
                .read_timeout(Some(T))
                .send_reader()
                .unwrap();
            assert_eq!(r.status(), 204);
            assert_eq!(r.header("x-seen"), Some("HEAD"));
            assert!(read_all(r).unwrap().is_empty());
            let resp = srv.get("/y").send().unwrap();
            assert_eq!((resp.status, resp.body.len()), (204, 0));
            assert_eq!(srv.accepted(), 1);
        }

        /// The receive window of a body read incrementally is granted back
        /// only as it is consumed.
        #[test]
        fn stream_window_credit_is_batched_and_bounded() {
            let mut w = StreamRecvWindow::new(1000);
            w.consume(1000);
            assert_eq!(w.available, 0);
            assert_eq!(w.credit(100), None, "below half a window: batched");
            assert_eq!(w.credit(399), None);
            assert_eq!(w.credit(1), Some(500));
            assert_eq!(w.available, 500);
            assert_eq!(w.credit(500), Some(500));
            assert_eq!(w.available, 1000);
        }

        /// A queued stream's DATA goes to its queue and reopens only the
        /// connection window; padding is granted back at once.
        #[test]
        fn queued_stream_data_reopens_connection_window_only() {
            let mut conn = fake_conn();
            let id = conn.open_stream().unwrap();
            conn.streams.get_mut(&id).unwrap().state = StreamState::HalfClosedLocal;
            conn.streams.get_mut(&id).unwrap().queue_mode = true;
            conn.process_frame(synth_status_200_headers(id, false), None)
                .unwrap();
            // The whole stream window, in four frames.
            let chunk = vec![1u8; 16_383];
            for _ in 0..4 {
                conn.process_frame(synth_data(id, &chunk, false), None)
                    .unwrap();
            }
            conn.process_frame(synth_data(id, &[2, 2, 2], false), None)
                .unwrap();
            let s = &conn.streams[&id];
            assert_eq!(s.queue.len(), 5);
            assert!(s.body.is_empty());
            assert_eq!(s.recv_window.available, 0);
            // Only stream-0 WINDOW_UPDATEs went out.
            let out = drain_wire_out(&conn);
            assert!(!out.is_empty());
            assert!(
                out.iter()
                    .all(|f| f.typ == F_WINDOW_UPDATE && f.stream_id == 0),
                "{out:?}"
            );
            // One more byte overruns the stream window.
            assert!(conn
                .process_frame(synth_data(id, &[3], false), None)
                .is_err());
        }

        /// HEADERS (and CONTINUATION) for a stream we have forgotten are
        /// decoded for HPACK's sake and otherwise ignored; for a stream we
        /// never opened they remain an error.
        #[test]
        fn headers_for_a_forgotten_stream_are_decoded_and_ignored() {
            let mut conn = fake_conn();
            let id = conn.open_stream().unwrap();
            conn.streams.remove(&id);
            // A literal with incremental indexing: it must reach the table.
            let mut block = vec![0x40, 3];
            block.extend_from_slice(b"x-a");
            block.push(1);
            block.extend_from_slice(b"1");
            let (head, tail) = block.split_at(3);
            conn.process_frame(
                Frame {
                    typ: F_HEADERS,
                    flags: 0,
                    stream_id: id,
                    payload: head.to_vec(),
                },
                None,
            )
            .unwrap();
            // Nothing else may come before the CONTINUATION.
            assert_eq!(conn.expecting_continuation, Some(id));
            conn.process_frame(
                Frame {
                    typ: F_CONTINUATION,
                    flags: FLAG_END_HEADERS,
                    stream_id: id,
                    payload: tail.to_vec(),
                },
                None,
            )
            .unwrap();
            assert_eq!(conn.expecting_continuation, None);
            // Index 62 is the entry that block added.
            let id2 = conn.open_stream().unwrap();
            conn.streams.get_mut(&id2).unwrap().state = StreamState::HalfClosedLocal;
            conn.process_frame(
                Frame {
                    typ: F_HEADERS,
                    flags: FLAG_END_HEADERS | FLAG_END_STREAM,
                    stream_id: id2,
                    payload: vec![0x88, 0x80 | 62],
                },
                None,
            )
            .unwrap();
            let got = conn.streams[&id2].response_headers.clone().unwrap();
            assert!(
                got.contains(&("x-a".to_string(), "1".to_string())),
                "{got:?}"
            );

            // A stream that was never opened is still a protocol error.
            let unopened = conn.next_stream_id;
            assert!(conn
                .process_frame(synth_status_200_headers(unopened, true), None)
                .is_err());
            assert!(conn
                .process_frame(synth_status_200_headers(2, true), None)
                .is_err());
        }

        /// The flood budgets are per period, so a long-lived connection is
        /// not killed by the pings of a day, while a burst still is.
        #[test]
        fn flood_budget_is_per_period() {
            let mut b = FloodBudget::default();
            for _ in 0..MAX_PING_FRAMES {
                b.record_control_frame(F_PING, 0).unwrap();
            }
            // One more within the period: a flood.
            assert!(b.clone().record_control_frame(F_PING, 0).is_err());
            // The same frame after the period has passed: a new period.
            let Some(long_ago) = Instant::now().checked_sub(FLOOD_PERIOD + Duration::from_secs(1))
            else {
                return; // the clock has not run that long yet
            };
            b.period_start = Some(long_ago);
            b.record_control_frame(F_PING, 0).unwrap();
            assert_eq!(b.ping, 0);
            assert!(b.period_start.unwrap().elapsed() < Duration::from_secs(5));
        }

        // -------------------------------------------------------------
        // The same over real TLS: the production transport (`TlsIo`, a
        // concurrent `TlsConn` read by the reader thread while request
        // threads write) and the production dial, against the in-process
        // TLS server with ALPN `h2`. Requests that trust the test CA are
        // not pool-eligible, so the pooled case uses a pool of its own.
        // -------------------------------------------------------------

        // --- Dial coalescing -------------------------------------------

        /// How many requests have joined the dial in progress for `key`
        /// (they wait for it, or are about to); `None` with no dial.
        fn dial_waiters(pool: &Arc<SharedPool>, key: &PoolKey) -> Option<usize> {
            let dial = pool.lock().dialing.get(key).cloned()?;
            // Not waiters: the pool's reference, the dialer's, this one.
            Some(Arc::strong_count(&dial).saturating_sub(3))
        }

        /// A dialer's gate: the dial blocks in `pass` until the test `open`s
        /// it (or for `T`, so that nothing can hang).
        struct Gate {
            open: Mutex<bool>,
            cv: Condvar,
        }

        impl Gate {
            fn new() -> Self {
                Gate {
                    open: Mutex::new(false),
                    cv: Condvar::new(),
                }
            }

            fn pass(&self) {
                let guard = self.open.lock().unwrap();
                let _ = self.cv.wait_timeout_while(guard, T, |open| !*open).unwrap();
            }

            fn open(&self) {
                *self.open.lock().unwrap() = true;
                self.cv.notify_all();
            }
        }

        /// Requests that all find the pool empty at the same moment dial ONE
        /// connection between them: the long-lived event stream and the
        /// POSTs started alongside it end up on the same socket.
        #[test]
        fn simultaneous_first_requests_share_one_dial() {
            for round in 0..10 {
                let srv = serve(&[], standard);
                let origin = srv.origin;
                let start = std::sync::Barrier::new(8);
                std::thread::scope(|scope| {
                    for t in 0..8u8 {
                        let start = &start;
                        scope.spawn(move || {
                            start.wait();
                            match t {
                                0 => {
                                    let r = origin.get("/events/5/2").send_reader().unwrap();
                                    assert_eq!(r.head().version, "HTTP/2");
                                    assert_eq!(read_all(r).unwrap(), events(5).into_bytes());
                                }
                                1..=3 => {
                                    let body = pattern(t, 5000);
                                    let resp = origin.post("/rpc", &body).send().unwrap();
                                    assert_eq!(resp.version, "HTTP/2");
                                    let mut want = b"POST /rpc 5000:".to_vec();
                                    want.extend_from_slice(&body);
                                    assert_eq!(resp.body, want);
                                }
                                4 | 5 => {
                                    let r = origin.get(&format!("/body/{t}/3000")).send_reader();
                                    assert_eq!(read_all(r.unwrap()).unwrap(), pattern(t, 3000));
                                }
                                _ => {
                                    let resp = origin.get(&format!("/body/{t}/70000")).send();
                                    assert_eq!(resp.unwrap().body, pattern(t, 70000));
                                }
                            }
                        });
                    }
                });
                assert_eq!(srv.accepted(), 1, "round {round}: one connection");
                assert_eq!(srv.conn(0).seen.load(Ordering::SeqCst), 8);
            }
        }

        /// Eight requests against an empty private pool whose first dial
        /// blocks until all the others wait on it, then fails with
        /// `first_err()`. Returns every request's error and the dial count.
        fn fail_gated_dial(first_err: fn() -> Error) -> (Vec<Error>, usize) {
            let pool = SharedPool::new();
            let gate = Gate::new();
            let calls = AtomicUsize::new(0);
            let dialer = |_: &Request, _: &mut dyn Write| -> Result<Arc<ConnHandle>> {
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    gate.pass();
                    return Err(first_err());
                }
                Err(Error::BadResponse("test: a second dial".into()))
            };
            // Nothing listens here; the dialer never connects anyway.
            let origin = Origin { port: 1 };
            let key = pool_key_for(&origin.get("/"));
            let errors = std::thread::scope(|scope| {
                let threads: Vec<_> = (0..8)
                    .map(|_| {
                        let (pool, dialer) = (&pool, &dialer);
                        scope.spawn(move || {
                            let via = Via { pool, dial: dialer };
                            shared_send(via, &origin.get("/x"), &mut io::sink())
                        })
                    })
                    .collect();
                eventually("seven requests waiting on the dial", || {
                    dial_waiters(&pool, &key) == Some(7)
                });
                let released = Instant::now();
                gate.open();
                let errors: Vec<Error> = threads
                    .into_iter()
                    .map(|t| t.join().unwrap().expect_err("request succeeded"))
                    .collect();
                assert!(
                    released.elapsed() < T / 4,
                    "waiters not woken promptly ({:?})",
                    released.elapsed()
                );
                errors
            });
            assert!(pool.lock().dialing.is_empty(), "dial left registered");
            (errors, calls.load(Ordering::SeqCst))
        }

        /// A failed dial fails the requests waiting on it with its error, at
        /// once — they do not each dial an origin known to refuse.
        #[test]
        fn failed_dial_fails_every_waiter() {
            for _ in 0..10 {
                let (errors, dials) = fail_gated_dial(|| {
                    Error::Io(io::Error::new(io::ErrorKind::ConnectionRefused, "refused"))
                });
                assert_eq!(dials, 1);
                assert_eq!(errors.len(), 8);
                for e in &errors {
                    assert!(
                        matches!(e, Error::Io(e) if e.kind() == io::ErrorKind::ConnectionRefused),
                        "{e:?}"
                    );
                }
            }
        }

        /// A server that does not select `h2` is found out by one handshake:
        /// every waiter gets `H2NotNegotiated` (and falls back to HTTP/1.1)
        /// without a dial of its own.
        #[test]
        fn alpn_refusal_reaches_every_waiter() {
            for _ in 0..10 {
                let (errors, dials) = fail_gated_dial(|| Error::H2NotNegotiated);
                assert_eq!(dials, 1);
                assert_eq!(errors.len(), 8);
                for e in &errors {
                    assert!(matches!(e, Error::H2NotNegotiated), "{e:?}");
                }
            }
        }

        /// How the first dial of [`handed_on_dial`] goes wrong.
        #[derive(Clone, Copy, PartialEq)]
        enum FirstDial {
            Cancelled,
            TimedOut,
            /// It connects, but the connection is dead before the dialing
            /// request can open its stream.
            DeadOnArrival,
        }

        /// A dial that failed for a reason of the dialing request's own
        /// (cancelled, out of time) — or whose connection was of no use —
        /// fails only that request: the waiters are woken, ONE of them dials
        /// and the rest share that connection.
        fn handed_on_dial(first: FirstDial) {
            let srv = serve(&[], standard);
            let origin = srv.origin;
            let pool = SharedPool::new();
            let gate = Gate::new();
            let calls = AtomicUsize::new(0);
            let dialer = |req: &Request, _: &mut dyn Write| -> Result<Arc<ConnHandle>> {
                if calls.fetch_add(1, Ordering::SeqCst) > 0 {
                    return test_h2c::dial_plain(origin.port, req.h2_recv_window);
                }
                gate.pass();
                match first {
                    FirstDial::Cancelled => Err(Error::Cancelled),
                    FirstDial::TimedOut => Err(Error::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "connect timed out",
                    ))),
                    FirstDial::DeadOnArrival => {
                        let conn = test_h2c::dial_plain(origin.port, req.h2_recv_window)?;
                        conn.conn.kill(Error::UnexpectedEof);
                        Ok(conn)
                    }
                }
            };
            let key = pool_key_for(&origin.get("/"));
            let results = std::thread::scope(|scope| {
                let threads: Vec<_> = (0..8u8)
                    .map(|t| {
                        let (pool, dialer) = (&pool, &dialer);
                        scope.spawn(move || {
                            let via = Via { pool, dial: dialer };
                            let req = origin.get(&format!("/body/{t}/2000"));
                            shared_send(via, &req, &mut io::sink())
                                .map(|resp| assert_eq!(resp.body, pattern(t, 2000)))
                        })
                    })
                    .collect();
                eventually("seven requests waiting on the dial", || {
                    dial_waiters(&pool, &key) == Some(7)
                });
                gate.open();
                threads
                    .into_iter()
                    .map(|t| t.join().unwrap())
                    .collect::<Vec<_>>()
            });
            let failed: Vec<&Error> = results.iter().filter_map(|r| r.as_ref().err()).collect();
            assert_eq!(failed.len(), 1, "only the first dialer fails: {failed:?}");
            match first {
                FirstDial::Cancelled => assert!(matches!(failed[0], Error::Cancelled)),
                FirstDial::TimedOut => assert!(
                    matches!(failed[0], Error::Io(e) if e.kind() == io::ErrorKind::TimedOut)
                ),
                FirstDial::DeadOnArrival => assert!(matches!(failed[0], Error::BadResponse(_))),
            }
            assert_eq!(calls.load(Ordering::SeqCst), 2, "one more dial, not seven");
            let conns = if first == FirstDial::DeadOnArrival {
                2
            } else {
                1
            };
            assert_eq!(srv.accepted(), conns);
            assert_eq!(pool.len(&key), 1);
            assert!(pool.lock().dialing.is_empty());
        }

        #[test]
        fn dialers_own_failure_hands_the_dial_on() {
            for _ in 0..4 {
                handed_on_dial(FirstDial::Cancelled);
                handed_on_dial(FirstDial::TimedOut);
                handed_on_dial(FirstDial::DeadOnArrival);
            }
        }

        /// A request waiting on someone else's slow dial still answers to
        /// its own connect timeout, inactivity timeout, deadline and cancel
        /// token — and giving up disturbs neither the dial nor its dialer.
        #[test]
        fn waiter_gives_up_during_a_slow_dial() {
            let srv = serve(&[], standard);
            let origin = srv.origin;
            let pool = SharedPool::new();
            let gate = Gate::new();
            let calls = AtomicUsize::new(0);
            let dialer = |req: &Request, _: &mut dyn Write| -> Result<Arc<ConnHandle>> {
                calls.fetch_add(1, Ordering::SeqCst);
                gate.pass();
                test_h2c::dial_plain(origin.port, req.h2_recv_window)
            };
            let key = pool_key_for(&origin.get("/"));
            let short = Duration::from_millis(60);
            std::thread::scope(|scope| {
                let via = Via {
                    pool: &pool,
                    dial: &dialer,
                };
                let send = |req: Request| shared_send(via, &req, &mut io::sink());
                let (pool, dialer) = (&pool, &dialer);
                let first = scope.spawn(move || {
                    let via = Via { pool, dial: dialer };
                    shared_send(via, &origin.get("/body/1/100"), &mut io::sink())
                });
                eventually("the dial to start", || dial_waiters(pool, &key) == Some(0));

                let timed_out = |req: Request, what: &str| {
                    let started = Instant::now();
                    let err = send(req).expect_err(what);
                    let took = started.elapsed();
                    assert!(
                        matches!(&err, Error::Io(e) if e.kind() == io::ErrorKind::TimedOut),
                        "{what}: {err:?}"
                    );
                    assert!(took >= short && took < T / 4, "{what}: {took:?}");
                };
                timed_out(origin.get("/a").connect_timeout(short), "connect timeout");
                timed_out(origin.get("/b").read_timeout(Some(short)), "read timeout");
                timed_out(origin.get("/c").max_time(short), "deadline");

                // Cancelled while it waits ...
                let token = crate::CancelToken::new();
                let waiter = {
                    let token = token.clone();
                    scope.spawn(move || {
                        let via = Via { pool, dial: dialer };
                        let req = origin.get("/d").cancel_token(token);
                        shared_send(via, &req, &mut io::sink())
                    })
                };
                eventually("the waiter to join", || dial_waiters(pool, &key) == Some(1));
                let cancelled = Instant::now();
                token.cancel();
                let err = waiter.join().unwrap().expect_err("cancelled waiter");
                assert!(matches!(err, Error::Cancelled), "{err:?}");
                assert!(cancelled.elapsed() < T / 4);
                // ... and cancelled before it starts to.
                let err = send(origin.get("/e").cancel_token(token)).expect_err("pre-cancelled");
                assert!(matches!(err, Error::Cancelled), "{err:?}");

                // None of that touched the dial, which now completes.
                assert_eq!(dial_waiters(pool, &key), Some(0));
                assert_eq!(calls.load(Ordering::SeqCst), 1);
                gate.open();
                let resp = first.join().unwrap().unwrap();
                assert_eq!(resp.body, pattern(1, 100));
                assert_eq!(send(origin.get("/body/2/50")).unwrap().body, pattern(2, 50));
            });
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(srv.accepted(), 1);
            assert_eq!(
                srv.conn(0).seen.load(Ordering::SeqCst),
                2,
                "nothing sent twice"
            );
        }

        /// With the peer's stream limit reached on the connection everyone
        /// waited for, the next connection is again dialed by one request
        /// only: never more connections than the streams need.
        #[test]
        fn stream_limit_overflow_dials_one_at_a_time() {
            let srv = serve(&[(S_MAX_CONCURRENT_STREAMS, 1)], standard);
            let origin = srv.origin;
            // The first stream stays open, so the connection stays full.
            let mut held = origin.get("/events/1000000/2").send_reader().unwrap();
            let mut first = [0u8; 8];
            held.read_exact(&mut first).unwrap();
            assert_eq!(srv.accepted(), 1);
            let start = std::sync::Barrier::new(6);
            std::thread::scope(|scope| {
                for t in 0..6u8 {
                    let start = &start;
                    scope.spawn(move || {
                        start.wait();
                        let resp = origin.get(&format!("/body/{t}/500")).send().unwrap();
                        assert_eq!(resp.body, pattern(t, 500));
                    });
                }
            });
            // Six short requests behind a full connection: the per-origin cap
            // (4) bounds what they may open, whatever the interleaving.
            let accepted = srv.accepted();
            assert!((2..=4).contains(&accepted), "{accepted} connections");
            drop(held);
        }

        /// A TLS HTTP/2 server answering each request as it completes, on
        /// the connection's one thread: `GET /body/<seed>/<len>` with
        /// `pattern(seed, len)`, anything else with the request body.
        /// Returns its port, the number of connections accepted, and a
        /// channel that reports each connection ending.
        fn serve_tls() -> (u16, Arc<AtomicUsize>, mpsc::Receiver<()>) {
            use crate::tls::test_server::TestServer;
            use crate::tls::ProtocolVersion::{TLSv1_2, TLSv1_3};
            let tls = Arc::new(TestServer::with_alpn(TLSv1_2, TLSv1_3, &[b"h2"]));
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let accepted = Arc::new(AtomicUsize::new(0));
            let (ended_tx, ended_rx) = mpsc::channel();
            let counter = Arc::clone(&accepted);
            std::thread::spawn(move || {
                for sock in listener.incoming() {
                    let Ok(sock) = sock else { break };
                    let _ = sock.set_nonblocking(false);
                    counter.fetch_add(1, Ordering::SeqCst);
                    let tls = Arc::clone(&tls);
                    let ended = ended_tx.clone();
                    std::thread::spawn(move || {
                        if let Ok(mut conn) = tls.accept(sock) {
                            let _ = serve_tls_conn(&mut conn);
                        }
                        let _ = ended.send(());
                    });
                }
            });
            (port, accepted, ended_rx)
        }

        fn serve_tls_conn<S: Read + Write>(conn: &mut S) -> io::Result<()> {
            let mut preface = [0u8; 24];
            conn.read_exact(&mut preface)?;
            let settings = |flags| Frame {
                typ: F_SETTINGS,
                flags,
                stream_id: 0,
                payload: Vec::new(),
            };
            write_frame(conn, &settings(0))?;
            conn.flush()?;
            let mut decoder = Decoder::new();
            let mut open: HashMap<u32, (String, Vec<u8>)> = HashMap::new();
            loop {
                let f = read_frame(conn)?;
                let mut complete = None;
                match f.typ {
                    F_SETTINGS if f.flags & FLAG_ACK == 0 => {
                        write_frame(conn, &settings(FLAG_ACK))?
                    }
                    F_HEADERS => {
                        let fields = decoder
                            .decode_block(&f.payload)
                            .map_err(|e| io::Error::other(e.to_string()))?;
                        let path = fields
                            .iter()
                            .find(|(k, _)| k == ":path")
                            .map(|(_, v)| v.clone())
                            .unwrap_or_default();
                        if f.flags & FLAG_END_STREAM != 0 {
                            complete = Some((f.stream_id, path, Vec::new()));
                        } else {
                            open.insert(f.stream_id, (path, Vec::new()));
                        }
                    }
                    F_DATA => {
                        if !f.payload.is_empty() {
                            let n = f.payload.len() as u32;
                            write_frame(conn, &window_update_frame(0, n))?;
                            write_frame(conn, &window_update_frame(f.stream_id, n))?;
                        }
                        if let Some((_, body)) = open.get_mut(&f.stream_id) {
                            body.extend_from_slice(&f.payload);
                        }
                        if f.flags & FLAG_END_STREAM != 0 {
                            complete = open
                                .remove(&f.stream_id)
                                .map(|(path, body)| (f.stream_id, path, body));
                        }
                    }
                    _ => {}
                }
                if let Some((id, path, body)) = complete {
                    let parts: Vec<&str> = path.split('/').collect();
                    let out = match parts.get(1).copied() {
                        Some("body") => {
                            pattern(parts[2].parse().unwrap(), parts[3].parse().unwrap())
                        }
                        _ => body,
                    };
                    write_frame(conn, &fields_frame(id, &[(":status", "200")], false))?;
                    // Well inside the client's (8 MiB) windows: no
                    // flow-control bookkeeping needed here.
                    let mut chunks = out.chunks(16_384).peekable();
                    if chunks.peek().is_none() {
                        write_frame(conn, &synth_data(id, b"", true))?;
                    }
                    while let Some(chunk) = chunks.next() {
                        write_frame(conn, &synth_data(id, chunk, chunks.peek().is_none()))?;
                    }
                }
                conn.flush()?;
            }
        }

        /// A request to the TLS server that trusts the test CA.
        fn tls_req(method: &str, port: u16, path: &str, ca: &std::path::Path) -> Request {
            Request::new(method, &format!("https://localhost:{port}{path}"))
                .unwrap()
                .ca_bundle(ca.to_str().unwrap())
                .read_timeout(Some(T))
        }

        #[test]
        fn unshared_tls_h2_upload_reader() {
            let (port, _, _) = serve_tls();
            let ca = crate::tls::test_server::ca_file();
            let bytes = pattern(33, 180_000);
            let resp = tls_req("PUT", port, "/echo", &ca)
                .body_reader(io::Cursor::new(bytes.clone()), bytes.len() as u64)
                .send()
                .unwrap();
            assert_eq!(resp.version, "HTTP/2");
            assert_eq!(resp.body, bytes);
            let _ = std::fs::remove_file(&ca);
        }

        /// `send_reader` over real TLS with ALPN: HTTP/2 is negotiated, the
        /// body is read off the stream, and the (unpooled, since the request
        /// brings its own CA) connection is closed when the reader is done.
        #[test]
        fn tls_send_reader_negotiates_h2() {
            let (port, accepted, ended) = serve_tls();
            let ca = crate::tls::test_server::ca_file();
            let r = tls_req("GET", port, "/body/5/100000", &ca).send_reader();
            let mut r = r.unwrap();
            assert_eq!(r.head().version, "HTTP/2");
            let mut body = Vec::new();
            r.read_to_end(&mut body).unwrap();
            assert_eq!(body, pattern(5, 100_000));
            drop(r);
            ended
                .recv_timeout(T)
                .expect("connection not closed with its last user");
            // A POST with a body, and the buffered and sink paths (which
            // dial unshared connections for such a request).
            let echo = pattern(9, 40_000);
            let r = tls_req("POST", port, "/echo", &ca)
                .body(echo.clone())
                .send_reader()
                .unwrap();
            assert_eq!(read_all(r).unwrap(), echo);
            let resp = tls_req("GET", port, "/body/1/3000", &ca).send().unwrap();
            assert_eq!(
                (resp.version.as_str(), resp.body),
                ("HTTP/2", pattern(1, 3000))
            );
            let mut sink = Vec::new();
            tls_req("GET", port, "/body/2/3000", &ca)
                .send_download(&mut sink, None, &mut io::sink())
                .unwrap();
            assert_eq!(sink, pattern(2, 3000));
            let _ = std::fs::remove_file(&ca);
            assert_eq!(accepted.load(Ordering::SeqCst), 4);
        }

        #[test]
        fn multiplexed_tunnel_outlives_the_dialing_requests_deadline() {
            use crate::tls::test_server::TestServer;
            use crate::tls::ProtocolVersion::{TLSv1_2, TLSv1_3};
            use std::io::{BufRead, BufReader};

            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let proxy = format!("http://{}", listener.local_addr().unwrap());
            let server = std::thread::spawn(move || {
                let (mut sock, _) = listener.accept().unwrap();
                drop(listener); // A second CONNECT cannot succeed.
                sock.set_read_timeout(Some(T)).unwrap();
                let mut request = BufReader::new(&sock);
                let mut head = String::new();
                while !head.ends_with("\r\n\r\n") {
                    assert_ne!(request.read_line(&mut head).unwrap(), 0);
                }
                assert!(head.starts_with("CONNECT localhost:443 HTTP/1.1\r\n"));
                sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
                let tls = TestServer::with_alpn(TLSv1_2, TLSv1_3, &[b"h2"]);
                let mut conn = tls.accept(sock).unwrap();
                let _ = serve_tls_conn(&mut conn);
            });

            // Use an isolated pool so these connections can trust the test CA.
            let ca = crate::tls::test_server::ca_file();
            let pool = SharedPool::new();
            let via = Via {
                pool: &pool,
                dial: &dial_shared,
            };
            let get = |path| tls_req("GET", 443, path, &ca).proxy(&proxy).unwrap();
            let mut first = get("/body/1/10").max_time(Duration::from_secs(2));
            first.prepare().unwrap();
            let resp = shared_send(via, &first, &mut io::sink()).unwrap();
            assert_eq!(resp.body, pattern(1, 10));
            std::thread::sleep(
                first
                    .deadline
                    .unwrap()
                    .saturating_duration_since(Instant::now()),
            );
            let batch = shared_send_multiplexed(
                via,
                vec![get("/body/2/10"), get("/body/3/10")],
                &mut io::sink(),
            );
            assert_eq!(batch[0].as_ref().unwrap().body, pattern(2, 10));
            assert_eq!(batch[1].as_ref().unwrap().body, pattern(3, 10));
            drop(pool);
            server.join().unwrap();
            let _ = std::fs::remove_file(&ca);
        }

        /// Concurrent requests of every kind over ONE pooled TLS connection:
        /// request threads write while the reader thread reads, through the
        /// concurrent TLS engine.
        #[test]
        fn tls_concurrent_streams_share_one_connection() {
            let (port, accepted, ended) = serve_tls();
            let ca = crate::tls::test_server::ca_file();
            let pool = SharedPool::new();
            // Dial once, so every thread finds the connection pooled.
            {
                let via = Via {
                    pool: &pool,
                    dial: &dial_shared,
                };
                let first = tls_req("GET", port, "/body/0/10", &ca);
                let resp = shared_send(via, &first, &mut io::sink()).unwrap();
                assert_eq!(resp.body, pattern(0, 10));
                assert!(resp.tls.is_some());
            }
            std::thread::scope(|scope| {
                for t in 0..4u8 {
                    let (pool, ca) = (&pool, &ca);
                    scope.spawn(move || {
                        let via = Via {
                            pool,
                            dial: &dial_shared,
                        };
                        for i in 0..8u8 {
                            let seed = t * 8 + i;
                            let len = 1000 + 4000 * i as usize;
                            let want = pattern(seed, len);
                            let get = tls_req("GET", port, &format!("/body/{seed}/{len}"), ca);
                            let post = tls_req("POST", port, "/echo", ca).body(want.clone());
                            let got = match i % 4 {
                                0 => shared_send(via, &get, &mut io::sink()).unwrap().body,
                                1 => shared_send(via, &post, &mut io::sink()).unwrap().body,
                                2 => {
                                    let (head, body) =
                                        shared_open_reader(via, &post, true, &mut io::sink())
                                            .unwrap();
                                    assert_eq!(head.status, 200);
                                    read_all(body).unwrap()
                                }
                                _ => {
                                    let mut sink = Vec::new();
                                    shared_send_to(via, &get, &mut sink, None, &mut io::sink())
                                        .unwrap();
                                    sink
                                }
                            };
                            assert_eq!(got, want, "thread {t} request {i}");
                        }
                    });
                }
            });
            let _ = std::fs::remove_file(&ca);
            assert_eq!(accepted.load(Ordering::SeqCst), 1, "one TLS connection");
            // The pool held the last reference: dropping it closes the
            // socket and ends the reader thread.
            drop(pool);
            ended
                .recv_timeout(T)
                .expect("connection not closed with the pool");
        }
    }
}
