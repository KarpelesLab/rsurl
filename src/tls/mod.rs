//! TLS support, on `purecrypto::tls` — the pure-Rust stack that ships with the
//! rest of `rsurl`'s crypto. It is the only backend, compiled under the
//! `purecrypto-tls` feature (on by default, and required: there is no TLS-less
//! native build).
//!
//! The public surface (`TlsStream`, `TlsOpts`, `connect_over*`,
//! `load_*_roots`, and the methods called on `TlsStream`) names no
//! `purecrypto` type beyond the re-exported [`RootCertStore`];
//! [`ProtocolVersion`] is a crate-owned enum so callers don't link against the
//! crypto crate.
//!
//! HTTP/3 (`src/http3.rs`) uses the same TLS stack, through `purecrypto::quic`.

mod common;
pub use common::{CertVerdict, CertVerify, ProtocolVersion, VerifyCallback};

// Root-store loaders, shared by the TLS backend (which re-exports them as its
// public API) and HTTP/3's QUIC stack.
pub(crate) mod pc_roots;

// Client-auth (`-E`/`--key`/`--pass`) and public-key pinning
// (`--pinnedpubkey`) helpers.
pub(crate) mod client_auth;
pub(crate) use client_auth::{cipher_names_to_ids, parse_pinned_pubkey};

// curl-flag TLS settings (paths, pin specs) → backend `TlsOpts`, shared by
// HTTP and the non-HTTP protocols.
#[cfg(feature = "purecrypto-tls")]
mod settings;
#[cfg(feature = "purecrypto-tls")]
pub(crate) use settings::{proxy_tls_builder_methods, verify_peer_chain, TlsSettings};

// In-process purecrypto TLS server + session-resumption tests.
#[cfg(all(test, feature = "purecrypto-tls"))]
pub(crate) mod test_server;

#[cfg(feature = "purecrypto-tls")]
mod purecrypto;
#[cfg(feature = "purecrypto-tls")]
use purecrypto as backend;

#[cfg(not(feature = "purecrypto-tls"))]
compile_error!(
    "rsurl: the TLS backend is not enabled. Enable the `purecrypto-tls` \
     feature (on by default)."
);

// Gated on the backend being present so the no-backend build prints only the
// compile_error! above, not a confusing follow-on "unresolved import".
#[cfg(feature = "purecrypto-tls")]
pub use backend::{
    connect_over, connect_over_tls, connect_over_with_alpn, load_roots_from_dir,
    load_roots_from_file, RootCertStore, TlsConn, TlsOpts, TlsSessionCache, TlsStream,
};

/// The TLS reference identity for a URL host: an IPv6 literal loses its URL
/// brackets and zone ID (`[fe80::1%25en0]` → `fe80::1`) so the backend parses
/// it as an IP (matched against iPAddress SANs); DNS names pass through
/// unchanged.
pub(crate) fn server_name(host: &str) -> &str {
    let h = crate::url::unbracket(host);
    match h.find('%') {
        Some(i) if h.contains(':') => &h[..i],
        _ => h,
    }
}

/// CVE-2011-0411-class STARTTLS plaintext-injection guard, shared by the mail
/// protocols (imap/smtp/pop3). After the server's STARTTLS/STLS `OK` and
/// *before* the TLS handshake ([`connect_over`]), the client's read buffer must
/// be empty. Any bytes already buffered were pipelined by a MITM as plaintext
/// in the same flight; trusting them as server responses once TLS is up is the
/// vulnerability, and discarding them is also unsafe — so we abort. The reader
/// buffer type differs per protocol, so the caller passes its emptiness as
/// `buffer_empty`; `proto` names the scheme for the error.
pub(crate) fn reject_pipelined_plaintext(
    proto: &str,
    buffer_empty: bool,
) -> crate::error::Result<()> {
    if buffer_empty {
        Ok(())
    } else {
        Err(crate::error::Error::BadResponse(format!(
            "{proto}: server pipelined plaintext before the TLS handshake (STARTTLS injection)"
        )))
    }
}

/// Build a socket-free sans-IO TLS client engine, configured from `sni` and
/// `opts`. The blocking/async drivers drive the returned engine via
/// [`crate::proto::tls::TlsClient`]; this is the connect-construction half of
/// the sans-IO request stack, used by `http::run_https_core`. Post-handshake
/// checks (verify callback, public-key pinning) remain the driver's
/// responsibility — they need the peer chain, available only after the
/// handshake (see `http::verify_core_peer_certificates`).
#[cfg(feature = "purecrypto-tls")]
pub(crate) fn build_client_engine(
    sni: &str,
    opts: &mut TlsOpts,
) -> crate::error::Result<ClientEngine> {
    ClientEngine::new(backend::build_client_conn(sni, opts)?)
}

/// The concrete [`TlsEngine`](crate::proto::tls::TlsEngine) type
/// [`build_client_engine`] returns. Lets callers that must *name* the engine
/// (e.g. the async TLS stream behind `wss://`) avoid a generic parameter or a
/// `Box<dyn TlsEngine>`.
#[cfg(feature = "purecrypto-tls")]
pub(crate) type ClientEngine = crate::proto::tls::PurecryptoEngine;

#[cfg(test)]
mod tests {
    use super::{reject_pipelined_plaintext, server_name};
    use crate::error::Error;

    #[test]
    fn server_name_unbrackets_ipv6_and_drops_zone() {
        assert_eq!(server_name("[::1]"), "::1");
        assert_eq!(server_name("[fe80::1%25en0]"), "fe80::1");
        assert_eq!(server_name("127.0.0.1"), "127.0.0.1");
        assert_eq!(server_name("example.com"), "example.com");
    }

    /// A URL-form IPv6 host (`[::1]`) must build a client engine: left
    /// bracketed, it could never match an iPAddress SAN.
    #[test]
    fn client_engine_accepts_bracketed_ipv6_host() {
        for verify in [true, false] {
            let mut opts = super::TlsOpts::verifying();
            opts.verify = verify;
            assert!(
                super::build_client_engine("[::1]", &mut opts).is_ok(),
                "verify={verify}"
            );
        }
    }

    #[test]
    fn pipelined_guard_passes_on_empty_buffer() {
        assert!(reject_pipelined_plaintext("imap", true).is_ok());
    }

    #[test]
    fn pipelined_guard_rejects_buffered_plaintext() {
        match reject_pipelined_plaintext("pop3", false) {
            Err(Error::BadResponse(m)) => {
                assert!(m.contains("pop3"));
                assert!(m.contains("STARTTLS injection"));
            }
            other => panic!("expected BadResponse, got {other:?}"),
        }
    }
}
