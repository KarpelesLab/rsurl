//! rsurl — a pure-Rust implementation of curl.
//!
//! Top-level entry points:
//!   * HTTP/HTTPS — [`get`], [`request`], or [`Request`] / [`Response`] directly.
//!   * Any supported scheme — [`transfer`], which dispatches to the right
//!     protocol backend and returns the payload as raw bytes.
//!
//! # wasm32 (browser) builds
//!
//! On `wasm32-unknown-unknown` there are no sockets, no threads, and no blocking
//! — the browser owns DNS, TLS, and the HTTP/WebSocket wire. rsurl's own
//! `net`/`proto`/`tls` stack, every socket-bound protocol backend (FTP, SSH,
//! HTTP/2, HTTP/3, BitTorrent, mail, …), and the entire *blocking* API therefore
//! do not exist on that target — they are `#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]`
//! (only the backend-neutral [`tls`] vocabulary types remain, so the
//! [`aio`] TLS builders keep one signature across targets).
//!
//! What remains is the **unified async API** in [`aio`], which compiles on both
//! targets: on native it drives the sans-IO core over real sockets; on wasm it
//! routes HTTP through the Fetch API and WebSockets through the browser's native
//! `WebSocket`. Its types ([`aio::Request`], [`aio::Response`],
//! [`aio::WsMessage`]) and every method on them are identical across targets;
//! only naming the runtime differs, since natively you supply one and in the
//! browser the event loop *is* the runtime. See the [`aio`] module docs for that
//! seam and for the browser-imposed limits (forbidden headers, CORS, no custom
//! WebSocket handshake headers, …).

#![forbid(unsafe_op_in_unsafe_fn)]

pub mod aio;
mod cancel;
mod error;
mod url;

// Shared, socket-free helper: IDN/UTS-46 host normalisation is pure computation
// (no I/O), so it builds for wasm unchanged. The module compiles on every target
// and feature set — it no-ops internally when the `idn` feature is off — so it
// stays unconditional here (native backends reference `crate::idn` directly).
mod idn;

// ─── Native-only surface ────────────────────────────────────────────────────
// Everything below opens sockets, spawns threads, or exposes the blocking API,
// none of which exists on `wasm32-unknown-unknown`. Gated out wholesale there so
// the crate compiles down to just the `aio` fetch/WebSocket path.
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
mod compress;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
mod cookie;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
mod digest;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub mod download;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
mod http;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
mod io;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub mod multi;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub mod pool;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
mod proto;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub mod resume;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
mod sigv4;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
mod smtp;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
mod telnet;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub mod tmpfile;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
mod transfer;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
mod upload;
#[cfg(all(target_os = "wasi", feature = "wasi-http"))]
mod wasi_http;

#[cfg(all(test, not(all(target_arch = "wasm32", not(target_os = "wasi")))))]
mod test_support;

#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub mod net;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub mod tls;
/// Backend-neutral TLS vocabulary only. On wasm the browser owns TLS, so none of
/// the native stack exists here; these types are kept so the
/// [`aio::TlsOptions`] / [`aio::Request`] TLS builders (ignored in the browser)
/// have the same signatures on both targets.
#[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
pub mod tls {
    // `src/tls/common.rs`: plain types with no backend or I/O dependency.
    mod common;
    pub use common::{CertVerdict, CertVerify, ProtocolVersion, VerifyCallback};
}

// Protocol backends — each one owns a single URL scheme family. All socket-bound.
#[cfg(all(
    feature = "bittorrent",
    not(all(target_arch = "wasm32", not(target_os = "wasi")))
))]
pub mod bittorrent;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub mod dict;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub mod file;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub mod ftp;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub mod gopher;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub mod http2;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub mod http3;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub mod imap;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub mod ldap;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub mod mqtt;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub mod pop3;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub mod rtsp;
#[cfg(all(
    feature = "ssh",
    not(all(target_arch = "wasm32", not(target_os = "wasi")))
))]
pub mod ssh;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub mod tftp;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub mod websocket;

// C ABI — only compiled with the `ffi` feature, so pure-Rust consumers don't
// carry the `#[no_mangle] extern "C"` symbols. Build with `--features ffi` to
// produce a C-linkable library (see the feature doc in Cargo.toml). Never on wasm.
#[cfg(all(
    feature = "ffi",
    not(all(target_arch = "wasm32", not(target_os = "wasi")))
))]
pub mod ffi;

// ─── Public re-exports ──────────────────────────────────────────────────────
pub use crate::cancel::CancelToken;
pub use crate::error::{Error, Result};
pub use crate::url::Url;

#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub use crate::cookie::{Cookie, CookieJar, SameSite};
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub use crate::download::{
    download, download_to_tmp, fetch_to_file, fetch_to_tmp, DownloadOptions, DownloadOutcome,
};
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub use crate::http::{
    send_multiplexed, send_multiplexed_traced, BodyReader, HttpVersionPref, Priority, ProxyConfig,
    Request, Response, ResponseHead, Timing, TlsInfo,
};
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub use crate::multi::{EasyId, Multi};
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub use crate::net::Client;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub use crate::tmpfile::TempBlob;
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub use crate::transfer::{transfer, transfer_url};
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub use crate::websocket::{
    WebSocket, WsClose, WsEvent, WsFrame, WsMessage, WsOpcode, WsReader, WsShutdown, WsWriter,
};

/// Perform an HTTP GET against `url` and return the full response.
///
/// Native-only: the browser cannot block, so on wasm use the async
/// [`aio::get`] instead.
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub fn get<U: AsRef<str>>(url: U) -> Result<Response> {
    Request::get(url.as_ref())?.send()
}

/// Perform an arbitrary HTTP request. Convenience wrapper over [`Request`].
///
/// Native-only: on wasm use the async [`aio::request`] instead.
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub fn request<U: AsRef<str>>(method: &str, url: U) -> Result<Response> {
    Request::new(method, url.as_ref())?.send()
}

/// Close every idle pooled HTTP/1.1 and HTTP/2 connection.
///
/// Call this before `main` returns on `wasm32-wasip3`. Some hosts keep
/// guest sockets alive past that point otherwise. Native processes don't
/// need the call; the OS reclaims sockets on exit.
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
pub fn close_idle_connections() {
    crate::pool::shutdown_all();
    crate::http2::shutdown_pool();
}
