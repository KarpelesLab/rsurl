use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use crate::error::{Error, Result};
use crate::net::{Connector, DeadlineStream, DirectConnector, NetStream};
use crate::proto::http1::{ClientExchange, Event as Http1Event};
use crate::url::Url;

pub(crate) const DEFAULT_USER_AGENT: &str = concat!("rsurl/", env!("CARGO_PKG_VERSION"));
pub(crate) const MAX_HEADER_BYTES: usize = 64 * 1024;
pub(crate) const MAX_BODY_BYTES: usize = 256 * 1024 * 1024;

/// Preference for which HTTP version to use over HTTPS. The HTTPS dispatcher
/// picks this up. HTTP/2 is selected via ALPN at TLS-handshake time; if the
/// server doesn't agree (Auto) we transparently fall back to HTTP/1.1.
/// HTTP/3 runs over a wholly separate QUIC/UDP path (see [`crate::http3`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum HttpVersionPref {
    /// Offer ALPN `["h2", "http/1.1"]` and let the server pick. If h2 is
    /// negotiated, dispatch to the HTTP/2 backend; otherwise speak HTTP/1.1.
    #[default]
    Auto,
    /// Speak HTTP/1.1 only; don't offer ALPN. Matches `curl --http1.1`.
    Http11Only,
    /// Require HTTP/2; abort the request if the server doesn't select it.
    /// Matches `curl --http2-prior-knowledge` semantics.
    Http2Only,
    /// Attempt HTTP/3 over QUIC first; on a transport-level failure (UDP
    /// blocked, QUIC handshake/negotiation failure, timeout) fall back to
    /// the [`Self::Auto`] path (HTTP/2, then HTTP/1.1). Matches `curl
    /// --http3`. A real HTTP response — even a 4xx/5xx — does *not* trigger
    /// fallback.
    Http3,
    /// Require HTTP/3 over QUIC; abort the request if QUIC can't be
    /// established. No fallback. Matches `curl --http3-only`.
    Http3Only,
}

/// An HTTP request being constructed.
///
/// Fields are `pub(crate)` so that protocol-variant modules (`http2`, `http3`)
/// can read them without going through `&self` accessors.
#[derive(Debug, Clone)]
pub struct Request {
    pub(crate) method: String,
    pub(crate) url: Url,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
    pub(crate) source: Option<crate::upload::Source>,
    pub(crate) upload_progress: Option<crate::upload::Progress>,
    /// AWS SigV4 signing parameters ([`Request::aws_sigv4`]), applied per hop
    /// at send time by [`Request::apply_aws_sigv4`].
    pub(crate) aws_sigv4: Option<crate::sigv4::SigV4Spec>,
    pub(crate) connect_timeout: Option<Duration>,
    pub(crate) read_timeout: Option<Duration>,
    pub(crate) http_version_pref: HttpVersionPref,
    /// Whether to follow `3xx` redirect responses. `false` by default —
    /// matches curl's behaviour without `-L`.
    pub(crate) follow_redirects: bool,
    /// Maximum number of redirects to follow when `follow_redirects` is on.
    /// 50 is curl's default.
    pub(crate) max_redirs: u32,
    /// Optional HTTP Basic auth credentials. Only sent if the caller has
    /// not already set an `Authorization:` header explicitly. Dropped when
    /// a redirect changes host.
    pub(crate) basic_auth: Option<(String, String)>,
    /// Verify the TLS chain. `false` is curl's `-k` / `--insecure`.
    pub(crate) verify_tls: bool,
    /// Path to a PEM CA bundle that overrides the system trust store
    /// (curl `--cacert`).
    pub(crate) ca_bundle: Option<String>,
    /// Wall-clock cap for the whole operation (across redirects), curl
    /// `--max-time`. `None` means no cap beyond `connect_timeout` /
    /// `read_timeout`.
    pub(crate) max_time: Option<Duration>,
    /// Started on dispatch, shared by every redirect, retry and fallback.
    pub(crate) deadline: Option<std::time::Instant>,
    /// Optional outbound HTTP proxy (the legacy absolute-form / `CONNECT`
    /// path). Set for `http://` proxies; `socks*`/`https://` proxies and
    /// caller-supplied transports go through [`Request::connector`] instead.
    pub(crate) proxy: Option<ProxyConfig>,
    /// List of host suffixes that bypass the proxy. Matches curl's
    /// `NO_PROXY` / `--noproxy`: case-insensitive suffix match against
    /// the request URL host. `*` means "everything bypasses".
    pub(crate) no_proxy: Vec<String>,
    /// A SOCKS or `https://` proxy set by [`Request::proxy`] (or a `Client`).
    /// Unlike a caller-supplied [`Connector`], it is subject to `no_proxy`
    /// on every redirect hop: `select_hop_connector` rebuilds `connector`
    /// from it (or picks a direct dial) for the hop's host.
    pub(crate) proxy_spec: Option<crate::net::connector::ProxySpec>,
    /// TLS settings for the session *to an `https://` proxy* (curl's
    /// `--proxy-*` TLS family), independent of the origin's TLS flags.
    pub(crate) proxy_tls: crate::tls::TlsSettings,
    /// Convert international (IDN) hostnames to ASCII/punycode before use.
    /// On by default (curl's behaviour); `false` is curl's `--no-idn`. A no-op
    /// when the crate is built without the `idn` feature.
    pub(crate) idn: bool,
    /// The transport used to reach the origin. Defaults to a direct TCP dial
    /// ([`DirectConnector`]). A non-direct connector (SOCKS/HTTPS proxy or a
    /// caller-supplied implementation) routes the request through it and, in
    /// this milestone, forces HTTP/1.1 with pooling disabled.
    pub(crate) connector: Arc<dyn Connector>,
    /// Force an address family (curl `-4`/`-6`). `None` = either.
    pub(crate) ip_family: Option<IpFamily>,
    /// Static DNS overrides (curl `--resolve`): `(host, port) -> IP`.
    pub(crate) resolve: Vec<(String, u16, std::net::IpAddr)>,
    /// Send `Referer:` set to the previous URL on each redirect hop
    /// (curl `-e ';auto'`).
    pub(crate) auto_referer: bool,
    /// Keep `Authorization`/`Cookie` across cross-host redirects
    /// (curl `--location-trusted`). Off by default.
    pub(crate) redirect_trusted: bool,
    /// Preserve the request method (don't rewrite POST→GET) on 301/302/303
    /// respectively (curl `--post301`/`--post302`/`--post303`).
    pub(crate) keep_post: [bool; 3],
    /// Connect-target overrides (curl `--connect-to`):
    /// `(from_host, from_port, to_host, to_port)`. An empty from-host or a
    /// from-port of 0 is a wildcard. The `Host:`/SNI stay the request's.
    pub(crate) connect_to: Vec<(String, u16, String, u16)>,
    /// TLS version floor/ceiling (curl `--tlsv1.x` / `--tls-max`).
    pub(crate) tls_min: Option<crate::tls::ProtocolVersion>,
    pub(crate) tls_max: Option<crate::tls::ProtocolVersion>,
    /// Use HTTP Digest auth with `basic_auth`'s credentials (curl `--digest`):
    /// send unauthenticated, then answer a `401 Digest` challenge.
    pub(crate) auth_digest: bool,
    /// Path to the client certificate file for mTLS (curl `-E`/`--cert`).
    pub(crate) client_cert: Option<String>,
    /// Path to the client private-key file (curl `--key`). When `None` and
    /// `client_cert` is set, the key is read from the cert file itself.
    pub(crate) client_key: Option<String>,
    /// Passphrase for an encrypted client key (curl `--pass`).
    pub(crate) client_key_pass: Option<String>,
    /// `true` if the client cert file is DER (curl `--cert-type DER`).
    pub(crate) cert_is_der: bool,
    /// `true` if the client key file is DER (curl `--key-type DER`).
    pub(crate) key_is_der: bool,
    /// `--pinnedpubkey` spec (`sha256//BASE64[;...]`). Parsed in
    /// [`tls_opts_from`] into SHA-256 SPKI pins.
    pub(crate) pinned_pubkey: Option<String>,
    /// Directory of additional CA certificates to trust (curl `--capath`),
    /// added on top of the system roots / `--cacert` bundle.
    pub(crate) ca_path: Option<String>,
    /// Path to a CRL file (curl `--crlfile`) to check the server chain against.
    pub(crate) crl_file: Option<String>,
    /// Cipher-suite restriction (curl `--ciphers`, TLS≤1.2 OpenSSL names) +
    /// (curl `--tls13-ciphers`, IANA names). Parsed to IANA IDs in
    /// [`tls_opts_from`].
    pub(crate) ciphers: Option<String>,
    pub(crate) tls13_ciphers: Option<String>,
    /// Optional cancellation handle. When set and cancelled from another thread,
    /// the transfer's socket is shut down and the result reported as
    /// [`Error::Cancelled`]. See [`crate::CancelToken`].
    pub(crate) cancel: Option<crate::CancelToken>,
    /// Suppress rsurl's automatic request headers (`User-Agent`, `Accept`,
    /// `Accept-Encoding`, `Connection`, and `Authorization` from `basic_auth`)
    /// so the caller's header set is sent verbatim. `Host` and `Content-Length`
    /// are still emitted when absent for HTTP/1.1 wire correctness. Set by
    /// [`Request::strict_headers`]; a browser owns its own header policy.
    pub(crate) strict_headers: bool,
    /// Send the method exactly as given rather than upper-casing it
    /// ([`Request::keep_method_case`]).
    pub(crate) keep_method_case: bool,
    /// Whether the cookie jar is consulted and updated on *redirect hops* (not
    /// just the first request). `true` (default) is curl's behaviour. `false`
    /// confines jar use to the initial request, so a browser following its own
    /// per-hop cookie policy isn't second-guessed. See
    /// [`Request::cookies_through_redirects`].
    pub(crate) jar_through_redirects: bool,
    /// Caller-owned TLS certificate-validation hook. When set, rsurl performs no
    /// chain validation of its own and defers the trust decision to this
    /// callback (the browser model). See [`Request::tls_verify_callback`].
    pub(crate) tls_verify_callback: Option<crate::tls::VerifyCallback>,
    /// DNS resolver for the direct dial path. Defaults to the system resolver;
    /// override for caching / split-horizon / DoH via [`Request::resolver`].
    pub(crate) resolver: Arc<dyn crate::net::Resolver>,
    /// Optional connection-pool partition key (e.g. the top-level site). Keeps
    /// connections and TLS sessions isolated per partition. See
    /// [`Request::partition`].
    pub(crate) partition_key: Option<String>,
    /// Optional per-request proxy selector, consulted once for the request URL
    /// when no explicit proxy/connector is set. See [`Request::proxy_resolver`].
    pub(crate) proxy_resolver: Option<Arc<dyn crate::net::ProxyResolver>>,
    /// Priority hint, applied as issuance order in [`send_multiplexed`].
    pub(crate) priority: Priority,
    /// Transparently decode a compressed response body (`Content-Encoding:
    /// gzip|deflate|br|zstd|...`). `true` (the default) matches curl: the body
    /// is decompressed and the now-stale `Content-Encoding`/`Content-Length`
    /// headers are stripped. `false` (curl has no exact analogue; closest is
    /// not sending `Accept-Encoding` and refusing to decode) leaves the body as
    /// the raw wire bytes and the `Content-Encoding` header intact, so a caller
    /// that wants to run its own content-coding policy sees exactly what the
    /// server sent. See [`Request::decompress`].
    pub(crate) decompress: bool,
    /// HTTP/2 receive-window size (bytes) advertised for this connection's
    /// streams and connection window. Larger windows lift the `window / RTT`
    /// throughput ceiling on high-latency links. Defaults to
    /// [`crate::http2::DEFAULT_RECV_WINDOW`]; set via [`Request::recv_window`].
    pub(crate) h2_recv_window: u32,
}

/// Address-family preference for connecting (curl `-4`/`-6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFamily {
    V4,
    V6,
}

/// A request priority hint (à la `fetch`'s `priority`). Currently applied as the
/// issuance order within [`send_multiplexed`] — higher-priority requests get
/// their HEADERS on the wire first. HTTP/2 PRIORITY-frame weights and
/// preconnect/pool-sizing controls are not yet wired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Priority {
    High,
    #[default]
    Normal,
    Low,
}

impl Priority {
    /// Sort rank: lower issues first (High = 0).
    fn rank(self) -> u8 {
        match self {
            Priority::High => 0,
            Priority::Normal => 1,
            Priority::Low => 2,
        }
    }
}

/// Where to route HTTP(S) traffic through. Parsed from a curl-style proxy
/// URL — typically `http://user:pass@host:port`. Only `http://` proxies are
/// supported in this milestone; TLS-to-proxy (`https://`) and SOCKS are
/// rejected with [`Error::UnsupportedScheme`].
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub host: String,
    pub port: u16,
    /// Credentials to send in `Proxy-Authorization: Basic`. Either parsed
    /// from `user:pass@proxy` in the proxy URL or supplied separately via
    /// [`Request::proxy_user`].
    pub auth: Option<(String, String)>,
}

impl ProxyConfig {
    /// Parse a proxy URL such as `http://proxy:8080` or
    /// `http://user:pass@proxy:3128`. A bare `host:port` (no scheme) is
    /// also accepted and treated as `http://` — curl behaves the same way
    /// for the value of `-x`.
    ///
    /// Follows curl's proxy-URL rules (and `net::connector`'s parser): the
    /// port defaults to **1080** when omitted (or empty), a trailing path such
    /// as the common `http://proxy:3128/` form is ignored, the userinfo is
    /// percent-decoded (`p%40ss` → `p@ss`), and an IPv6 literal is given in
    /// brackets (`http://[::1]:3128`) and stored without them.
    pub fn parse(s: &str) -> Result<Self> {
        const DEFAULT_PROXY_PORT: u16 = 1080;
        let bad = |what: &str| Error::InvalidUrl(format!("proxy: {what} in {s:?}"));
        let rest = match s.split_once("://") {
            Some((sch, r)) => {
                if !sch.eq_ignore_ascii_case("http") {
                    let scheme = sch.to_ascii_lowercase();
                    return Err(Error::UnsupportedScheme(format!(
                        "proxy scheme {scheme:?} not supported (only http:// at this milestone)"
                    )));
                }
                r
            }
            None => s,
        };
        // Authority ends at the first path / query / fragment delimiter.
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let (userinfo, hostport) = match authority.rfind('@') {
            Some(i) => (Some(&authority[..i]), &authority[i + 1..]),
            None => (None, authority),
        };
        let auth = userinfo.map(|info| {
            let (u, p) = info.split_once(':').unwrap_or((info, ""));
            (percent_decode_lossy(u), percent_decode_lossy(p))
        });
        let parse_port = |p: &str| -> Result<u16> {
            if p.is_empty() {
                Ok(DEFAULT_PROXY_PORT)
            } else if p.bytes().all(|b| b.is_ascii_digit()) {
                p.parse().map_err(|_| bad("bad port"))
            } else {
                Err(bad("bad port"))
            }
        };
        let (host, port) = if let Some(after) = hostport.strip_prefix('[') {
            let close = after.find(']').ok_or_else(|| bad("unterminated IPv6"))?;
            let tail = &after[close + 1..];
            let port = match tail.strip_prefix(':') {
                Some(p) => parse_port(p)?,
                None if tail.is_empty() => DEFAULT_PROXY_PORT,
                None => return Err(bad("junk after IPv6 host")),
            };
            (after[..close].to_string(), port)
        } else {
            match hostport.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), parse_port(p)?),
                None => (hostport.to_string(), DEFAULT_PROXY_PORT),
            }
        };
        if host.is_empty() {
            return Err(bad("empty host"));
        }
        Ok(ProxyConfig { host, port, auth })
    }
}

/// Decode `%XX` escapes in a URL component (a malformed escape is kept
/// literally; invalid UTF-8 is replaced).
fn percent_decode_lossy(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = |c: u8| (c as char).to_digit(16);
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl Request {
    pub fn new(method: &str, url: &str) -> Result<Self> {
        Ok(Request {
            // Stored verbatim; normalised to upper-case at wire-build time
            // unless `keep_method_case` is set (see `effective_method`).
            method: method.to_string(),
            url: Url::parse(url)?,
            headers: Vec::new(),
            body: Vec::new(),
            source: None,
            upload_progress: None,
            connect_timeout: Some(Duration::from_secs(30)),
            read_timeout: Some(Duration::from_secs(60)),
            http_version_pref: HttpVersionPref::Auto,
            follow_redirects: false,
            max_redirs: 50,
            basic_auth: None,
            verify_tls: true,
            ca_bundle: None,
            max_time: None,
            deadline: None,
            proxy: None,
            no_proxy: Vec::new(),
            proxy_spec: None,
            proxy_tls: crate::tls::TlsSettings::default(),
            idn: true,
            connector: Arc::new(DirectConnector),
            ip_family: None,
            resolve: Vec::new(),
            auto_referer: false,
            redirect_trusted: false,
            keep_post: [false; 3],
            connect_to: Vec::new(),
            tls_min: None,
            tls_max: None,
            auth_digest: false,
            client_cert: None,
            client_key: None,
            client_key_pass: None,
            cert_is_der: false,
            key_is_der: false,
            pinned_pubkey: None,
            ca_path: None,
            crl_file: None,
            ciphers: None,
            tls13_ciphers: None,
            cancel: None,
            strict_headers: false,
            keep_method_case: false,
            jar_through_redirects: true,
            tls_verify_callback: None,
            resolver: Arc::new(crate::net::StdResolver),
            partition_key: None,
            proxy_resolver: None,
            priority: Priority::Normal,
            decompress: true,
            h2_recv_window: crate::http2::DEFAULT_RECV_WINDOW,
            aws_sigv4: None,
        })
    }

    /// Set this request's [`Priority`] hint. In [`send_multiplexed`], higher
    /// priority requests are issued (HEADERS on the wire) first.
    pub fn priority(mut self, priority: Priority) -> Self {
        self.priority = priority;
        self
    }

    /// Set the HTTP/2 receive-window size (bytes) this connection advertises,
    /// both per stream (`SETTINGS_INITIAL_WINDOW_SIZE`) and for the connection
    /// window. The RFC default of 64 KiB caps download throughput at
    /// `window / RTT` — ~0.6 MB/s at 100 ms — because the server can never have
    /// more than one window in flight; the default here is a few MiB. Raise it
    /// for high-bandwidth-delay links; it costs at most `bytes` of buffering per
    /// active stream (none for a `send_streaming` sink, which drains on
    /// arrival). Clamped to `[64 KiB, 2 GiB)`. No effect on HTTP/1.1 or /3.
    pub fn recv_window(mut self, bytes: u32) -> Self {
        self.h2_recv_window = bytes;
        self
    }

    /// Select the proxy dynamically per request via a
    /// [`ProxyResolver`](crate::net::ProxyResolver) — a system/PAC/env policy.
    /// Consulted once for the request URL only when no explicit
    /// [`proxy`](Self::proxy)/[`connector`](Self::connector) is set. Use
    /// [`rsurl::net::from_env`](crate::net::from_env) for environment proxies.
    pub fn proxy_resolver(mut self, resolver: Arc<dyn crate::net::ProxyResolver>) -> Self {
        self.proxy_resolver = Some(resolver);
        self
    }

    /// Establish a single budget for the transfer and normalise the host
    /// before asking the proxy policy. Safe to repeat on protocol fallback.
    pub(crate) fn prepare(&mut self) -> Result<()> {
        if self.deadline.is_none() {
            self.deadline = self
                .max_time
                .and_then(|d| std::time::Instant::now().checked_add(d));
        }
        self.cancel_check()?;
        crate::net::op_timeout(self.deadline, None)?;
        self.validate_upload()?;
        self.url.set_idn(self.idn)?;
        self.apply_proxy_resolver()
    }

    /// Consume the policy even on a direct decision. A fallback must use the
    /// same route, and the pool needs only the resolved transport.
    fn apply_proxy_resolver(&mut self) -> Result<()> {
        let Some(resolver) = self.proxy_resolver.take() else {
            return Ok(());
        };
        if self.proxy.is_some() || self.proxy_spec.is_some() || !self.connector.is_direct() {
            return Ok(());
        }
        if let crate::net::ProxyChoice::Proxy(spec) = resolver.resolve(&self.url) {
            // Reuse the same spec-application logic as the `proxy()` builder.
            self.set_proxy_spec(crate::net::connector::ProxySpec::parse(&spec)?);
        }
        Ok(())
    }

    /// Install a parsed proxy: an `http://` proxy becomes the per-request
    /// [`ProxyConfig`]; a SOCKS/`https://` proxy is kept as `proxy_spec` and
    /// its connector installed (rebuilt per hop by `select_hop_connector`).
    pub(crate) fn set_proxy_spec(&mut self, p: crate::net::connector::ProxySpec) {
        match p.http_config() {
            Some(cfg) => {
                self.proxy = Some(cfg);
                if self.proxy_spec.take().is_some() {
                    self.connector = Arc::new(DirectConnector);
                }
            }
            None => {
                self.proxy = None;
                self.connector = p.connector(&self.proxy_tls);
                self.proxy_spec = Some(p);
            }
        }
    }

    /// Choose this hop's transport for a SOCKS/`https://` proxy: a direct dial
    /// when the current URL host is in the no-proxy list, else the proxy
    /// (built with the current `--proxy-*` TLS settings). Called for every hop,
    /// so a redirect across the no-proxy boundary switches transport — the
    /// same per-hop decision the `http://` proxy path makes via
    /// `proxy_bypassed`. A no-op without a `proxy_spec`.
    pub(crate) fn select_hop_connector(&mut self) {
        if let Some(p) = &self.proxy_spec {
            self.connector = if proxy_bypassed(self) {
                Arc::new(DirectConnector)
            } else {
                p.connector(&self.proxy_tls)
            };
        }
    }

    crate::tls::proxy_tls_builder_methods!();

    /// Override DNS resolution with a custom [`Resolver`](crate::net::Resolver)
    /// (caching, split-horizon, DoH, …). Static `--resolve` pins set via
    /// [`resolve_addr`](Self::resolve_addr) still take precedence.
    pub fn resolver(mut self, resolver: Arc<dyn crate::net::Resolver>) -> Self {
        self.resolver = resolver;
        self
    }

    /// Partition the connection pool and TLS-session cache by `key` (e.g. the
    /// top-level site), so connections are not shared across partitions —
    /// matching a browser's network-state partitioning. Requests with different
    /// keys never reuse each other's pooled sockets.
    pub fn partition(mut self, key: &str) -> Self {
        self.partition_key = Some(key.to_string());
        self
    }

    /// Install a certificate-validation hook that becomes the **sole** trust
    /// authority for HTTPS connections: rsurl performs the TLS handshake without
    /// its own chain validation and calls `cb` with the peer chain (leaf-first
    /// DER) and SNI, honouring its [`CertVerdict`](crate::tls::CertVerdict).
    /// This lets a security layer own trust decisions (custom roots, error
    /// override UX). Mutually exclusive in effect with rsurl's own verification.
    pub fn tls_verify_callback(mut self, cb: crate::tls::VerifyCallback) -> Self {
        self.tls_verify_callback = Some(cb);
        self
    }

    /// Whether the cookie jar (when one is supplied) is applied and updated on
    /// redirect hops, not just the first request. Default `true` (curl's
    /// behaviour). Set `false` so a browser can drive cookie policy per hop —
    /// combined with [`follow_redirects(false)`](Self::follow_redirects), which
    /// hands each 3xx back to the caller, this gives full per-hop control.
    pub fn cookies_through_redirects(mut self, on: bool) -> Self {
        self.jar_through_redirects = on;
        self
    }

    /// Send only the headers the caller set — suppress rsurl's automatic
    /// `User-Agent`, `Accept`, `Accept-Encoding`, `Connection`, and the
    /// `Authorization` derived from basic-auth credentials. `Host` and
    /// `Content-Length` are still added when absent (HTTP/1.1 requires them). A
    /// browser uses this to control the exact request, owning forbidden-header
    /// policy itself. rsurl never reorders or de-duplicates caller headers.
    pub fn strict_headers(mut self, on: bool) -> Self {
        self.strict_headers = on;
        self
    }

    /// Send the request method exactly as given instead of upper-casing it.
    pub fn keep_method_case(mut self, on: bool) -> Self {
        self.keep_method_case = on;
        self
    }

    /// Attach a [`crate::CancelToken`]. Cancelling it from another thread tears
    /// down this transfer's connection and makes the call return
    /// [`Error::Cancelled`]. One token may be shared across several requests
    /// (like a `fetch` `AbortSignal`).
    pub fn cancel_token(mut self, token: crate::CancelToken) -> Self {
        self.cancel = Some(token);
        self
    }

    /// `Err(Error::Cancelled)` if a cancel token is attached and cancelled.
    pub(crate) fn cancel_check(&self) -> Result<()> {
        match &self.cancel {
            Some(t) if t.is_cancelled() => Err(Error::Cancelled),
            _ => Ok(()),
        }
    }

    /// Authenticate with HTTP Digest using the `-u` credentials (curl
    /// `--digest`): the request is sent unauthenticated, then retried with a
    /// `Digest` response to the server's `401` challenge.
    pub fn digest_auth(mut self, on: bool) -> Self {
        self.auth_digest = on;
        self
    }

    /// Sign the request with AWS Signature V4 (curl `--aws-sigv4`). `spec` is
    /// curl-style `provider1[:provider2[:region[:service]]]`; `region`/`service`
    /// default to the URL host's 2nd/1st labels (else `us-east-1`/`s3`). Adds
    /// `Authorization` + `X-Amz-Date` + `X-Amz-Content-Sha256` headers.
    ///
    /// The signature is computed when the request is sent (and again for each
    /// redirect hop), so it covers the final method, body, IDN-normalised host
    /// and the exact `Host:` authority (including a non-default port) on the
    /// wire — builder calls made after this one are reflected.
    pub fn aws_sigv4(mut self, spec: &str, access: &str, secret: &str) -> Self {
        self.aws_sigv4 = Some(crate::sigv4::SigV4Spec {
            spec: spec.to_string(),
            access_key: access.to_string(),
            secret_key: secret.to_string(),
        });
        self
    }

    /// Replace this request's `Authorization`/`X-Amz-Date`/
    /// `X-Amz-Content-Sha256` headers with a fresh AWS SigV4 signature, if
    /// [`aws_sigv4`](Self::aws_sigv4) was set. Called on each outgoing hop,
    /// after IDN normalisation and redirect rewriting.
    pub(crate) fn apply_aws_sigv4(&mut self) {
        let Some(spec) = &self.aws_sigv4 else {
            return;
        };
        let (region, service) = spec.region_service(&self.url.host);
        let (path, query) = self
            .url
            .path
            .split_once('?')
            .unwrap_or((&self.url.path, ""));
        // Sign the authority exactly as the `Host:` header will carry it.
        let host = self
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| host_header_value(&self.url));
        let cfg = crate::sigv4::SigV4 {
            access_key: &spec.access_key,
            secret_key: &spec.secret_key,
            region: &region,
            service: &service,
        };
        let method = effective_method(self);
        let amz = crate::sigv4::amz_date_now();
        for (k, v) in crate::sigv4::sign(&cfg, &method, &host, path, query, &self.body, &amz) {
            self.headers.retain(|(hk, _)| !hk.eq_ignore_ascii_case(&k));
            self.headers.push((k, v));
        }
    }

    /// Minimum acceptable TLS version (curl `--tlsv1.x`).
    pub fn tls_min_version(mut self, v: crate::tls::ProtocolVersion) -> Self {
        self.tls_min = Some(v);
        self
    }

    /// Maximum acceptable TLS version (curl `--tls-max`).
    pub fn tls_max_version(mut self, v: crate::tls::ProtocolVersion) -> Self {
        self.tls_max = Some(v);
        self
    }

    /// Add a connect-target override (curl `--connect-to`): requests to
    /// `from_host:from_port` instead connect to `to_host:to_port`, keeping the
    /// original `Host:`/SNI. Empty `from_host` / zero `from_port` are wildcards.
    pub fn connect_to(
        mut self,
        from_host: &str,
        from_port: u16,
        to_host: &str,
        to_port: u16,
    ) -> Self {
        self.connect_to.push((
            from_host.to_string(),
            from_port,
            to_host.to_string(),
            to_port,
        ));
        self
    }

    /// Keep `Authorization`/`Cookie` on cross-host redirects (curl
    /// `--location-trusted`).
    pub fn redirect_trusted(mut self, on: bool) -> Self {
        self.redirect_trusted = on;
        self
    }

    /// Preserve the method (don't downgrade POST→GET) on the given 3xx status
    /// (301/302/303) — curl `--post301`/`--post302`/`--post303`.
    pub fn keep_post_on(mut self, status: u16) -> Self {
        if (301..=303).contains(&status) {
            self.keep_post[(status - 301) as usize] = true;
        }
        self
    }

    /// Send `Referer:` from the previous URL on each redirect (curl `-e ;auto`).
    pub fn auto_referer(mut self, on: bool) -> Self {
        self.auto_referer = on;
        self
    }

    /// Force IPv4 for the connection (curl `-4`).
    pub fn ipv4(mut self) -> Self {
        self.ip_family = Some(IpFamily::V4);
        self
    }

    /// Force IPv6 for the connection (curl `-6`).
    pub fn ipv6(mut self) -> Self {
        self.ip_family = Some(IpFamily::V6);
        self
    }

    /// Add a static DNS override (curl `--resolve`): connections to
    /// `host:port` use `ip` instead of resolving.
    pub fn resolve_addr(mut self, host: &str, port: u16, ip: std::net::IpAddr) -> Self {
        self.resolve.push((host.to_string(), port, ip));
        self
    }

    pub fn get(url: &str) -> Result<Self> {
        Self::new("GET", url)
    }

    /// Override the HTTP method, keeping every other setting. Curl `-X`. Useful
    /// to turn a configured request into a `HEAD` probe without rebuilding it.
    /// Upper-cased on the wire unless [`keep_method_case`](Self::keep_method_case)
    /// is set.
    pub fn method(mut self, method: &str) -> Self {
        self.method = method.to_string();
        self
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }

    pub fn body<B: Into<Vec<u8>>>(mut self, body: B) -> Self {
        self.source = None;
        self.body = body.into();
        self
    }

    pub fn url(&self) -> &Url {
        &self.url
    }

    /// Set the HTTP version preference for HTTPS requests. See
    /// [`HttpVersionPref`].
    pub fn http_version(mut self, pref: HttpVersionPref) -> Self {
        self.http_version_pref = pref;
        self
    }

    /// Force HTTP/2; the request fails if the server does not select ALPN
    /// "h2". Equivalent to `curl --http2` for an `https://` URL.
    pub fn http2_only(mut self) -> Self {
        self.http_version_pref = HttpVersionPref::Http2Only;
        self
    }

    /// Force HTTP/1.1; ALPN is not offered. Equivalent to `curl --http1.1`.
    pub fn http11_only(mut self) -> Self {
        self.http_version_pref = HttpVersionPref::Http11Only;
        self
    }

    /// Attempt HTTP/3 over QUIC, falling back to HTTP/2/HTTP/1.1 on a
    /// transport-level failure. Equivalent to `curl --http3` for an
    /// `https://` URL. Has no effect on plaintext `http://` requests.
    pub fn http3(mut self) -> Self {
        self.http_version_pref = HttpVersionPref::Http3;
        self
    }

    /// Force HTTP/3 over QUIC; the request fails if a QUIC connection can't
    /// be established. No fallback. Equivalent to `curl --http3-only`.
    pub fn http3_only(mut self) -> Self {
        self.http_version_pref = HttpVersionPref::Http3Only;
        self
    }

    /// Toggle redirect following. When on, 301/302/303/307/308 responses
    /// are transparently chased up to [`Self::max_redirs`] hops.
    pub fn follow_redirects(mut self, on: bool) -> Self {
        self.follow_redirects = on;
        self
    }

    /// Cap on redirect hops; only meaningful when
    /// [`Self::follow_redirects`] is on. Default 50.
    pub fn max_redirs(mut self, n: u32) -> Self {
        self.max_redirs = n;
        self
    }

    /// Attach HTTP Basic auth credentials. They become
    /// `Authorization: Basic <base64(user:pass)>` unless the caller already
    /// supplied an `Authorization` header. Credentials are dropped on a
    /// cross-host redirect.
    pub fn basic_auth(mut self, user: &str, pass: &str) -> Self {
        self.basic_auth = Some((user.to_string(), pass.to_string()));
        self
    }

    /// Toggle TLS chain verification. `false` matches curl `-k`.
    pub fn verify_tls(mut self, on: bool) -> Self {
        self.verify_tls = on;
        self
    }

    /// Toggle IDN (international hostname → punycode) conversion. On by
    /// default; `false` matches curl `--no-idn`. No effect when the crate is
    /// built without the `idn` feature.
    pub fn idn(mut self, on: bool) -> Self {
        self.idn = on;
        self
    }

    /// Toggle transparent decompression of the response body. On by default
    /// (curl's behaviour): a `Content-Encoding: gzip|deflate|br|zstd|...` body
    /// is decoded and the stale `Content-Encoding`/`Content-Length` headers are
    /// stripped before the [`Response`] is returned.
    ///
    /// Pass `false` to disable it: the body is returned as the raw wire bytes
    /// and the `Content-Encoding` header is left intact, so a caller can run its
    /// own content-coding handling (and, e.g., a strict RFC 9110 §8.4 reject of
    /// codings it didn't ask for). rsurl still advertises `Accept-Encoding`
    /// unless you also clear it (e.g. via [`Request::strict_headers`] or by
    /// setting your own `Accept-Encoding` header), so a server may still encode;
    /// with decompression off those bytes reach you undecoded.
    ///
    /// This applies to the buffered send path ([`send`](Self::send) and the
    /// other `send*` entry points that return a body); on the streaming
    /// download paths it likewise suppresses on-the-wire decoding so raw bytes
    /// reach the sink / reader.
    pub fn decompress(mut self, on: bool) -> Self {
        self.decompress = on;
        self
    }

    /// Use a custom CA bundle (PEM) instead of the system trust store.
    pub fn ca_bundle(mut self, path: &str) -> Self {
        self.ca_bundle = Some(path.to_string());
        self
    }

    /// Trust additional CA certificates from every file in `dir`, on top of
    /// the system roots (or a `--cacert` bundle). Curl's `--capath`.
    pub fn ca_path(mut self, dir: &str) -> Self {
        self.ca_path = Some(dir.to_string());
        self
    }

    /// Check the server certificate chain against the CRL in `path` (curl
    /// `--crlfile`).
    pub fn crl_file(mut self, path: &str) -> Self {
        self.crl_file = Some(path.to_string());
        self
    }

    /// Restrict the offered TLS≤1.2 cipher suites (curl `--ciphers`, a
    /// colon-separated OpenSSL/IANA name list). Honored by purecrypto-tls.
    pub fn ciphers(mut self, list: &str) -> Self {
        self.ciphers = Some(list.to_string());
        self
    }

    /// Restrict the offered TLS 1.3 cipher suites (curl `--tls13-ciphers`,
    /// colon-separated IANA `TLS_*` names). Honored by purecrypto-tls.
    pub fn tls13_ciphers(mut self, list: &str) -> Self {
        self.tls13_ciphers = Some(list.to_string());
        self
    }

    /// Present a client certificate for mutual TLS (curl `-E`/`--cert`).
    /// `path` is the cert file; if no separate [`Self::client_key`] is set the
    /// key is read from the same file. Default type is PEM
    /// (see [`Self::cert_type_der`]).
    pub fn client_cert(mut self, path: &str) -> Self {
        self.client_cert = Some(path.to_string());
        self
    }

    /// Path to the client private key (curl `--key`). Optional when the key is
    /// embedded in the cert file.
    pub fn client_key(mut self, path: &str) -> Self {
        self.client_key = Some(path.to_string());
        self
    }

    /// Passphrase for an encrypted client key (curl `--pass`, or the `:pass`
    /// suffix of `-E cert:pass`).
    pub fn client_key_pass(mut self, pass: &str) -> Self {
        self.client_key_pass = Some(pass.to_string());
        self
    }

    /// Treat the client certificate file as DER (curl `--cert-type DER`).
    /// Default is PEM.
    pub fn cert_type_der(mut self, der: bool) -> Self {
        self.cert_is_der = der;
        self
    }

    /// Treat the client key file as DER (curl `--key-type DER`). Default is PEM.
    pub fn key_type_der(mut self, der: bool) -> Self {
        self.key_is_der = der;
        self
    }

    /// Pin the server's public key (curl `--pinnedpubkey`). `spec` is
    /// `sha256//BASE64[;sha256//BASE64...]`; the leaf cert's SPKI SHA-256 must
    /// match one of the pins or the connection fails. The spec is parsed into
    /// SHA-256 SPKI pins when the TLS options are built for the request.
    pub fn pinned_pubkey(mut self, spec: &str) -> Self {
        self.pinned_pubkey = Some(spec.to_string());
        self
    }

    /// Cap on the whole operation's wall-clock time (curl `--max-time`).
    pub fn max_time(mut self, d: Duration) -> Self {
        self.max_time = Some(d);
        self
    }

    /// Cap on TCP connect time (curl `--connect-timeout`).
    pub fn connect_timeout(mut self, d: Duration) -> Self {
        self.connect_timeout = Some(d);
        self
    }

    /// Per-read inactivity timeout: the longest a single socket read may block
    /// waiting for data. A fully stalled peer errors after this; a slow but
    /// progressing transfer never trips it. Defaults to 60 s (see
    /// [`Request::new`]); `None` disables it (block indefinitely). This is the
    /// inactivity guard, distinct from the whole-operation cap [`max_time`].
    ///
    /// [`max_time`]: Self::max_time
    pub fn read_timeout(mut self, d: Option<Duration>) -> Self {
        self.read_timeout = d;
        self
    }

    /// Route through an outbound proxy. `spec` is curl-style:
    /// `scheme://[user:pass@]host:port`, or bare `host:port` (treated as
    /// `http://`). Recognised schemes: `http`, `https`, `socks4`, `socks4a`,
    /// `socks5`, `socks5h`.
    ///
    /// `http://` proxies use the absolute-form / `CONNECT` path. The other
    /// schemes install a [`Connector`] (see [`Request::connector`]); in this
    /// milestone they force HTTP/1.1 and disable connection pooling.
    ///
    /// Every proxy kind honours [`no_proxy`](Self::no_proxy) per redirect hop,
    /// and an `https://` proxy is verified with the `proxy_*` TLS settings
    /// (e.g. [`proxy_ca_bundle`](Self::proxy_ca_bundle)), not the origin's.
    pub fn proxy(mut self, spec: &str) -> Result<Self> {
        let is_http_proxy = match spec.split_once("://") {
            Some((scheme, _)) => scheme.eq_ignore_ascii_case("http"),
            None => true, // bare host:port == http://
        };
        if is_http_proxy {
            // Keep ProxyConfig's own parse for the http form.
            self.proxy = Some(ProxyConfig::parse(spec)?);
            if self.proxy_spec.take().is_some() {
                self.connector = Arc::new(DirectConnector);
            }
        } else {
            self.set_proxy_spec(crate::net::connector::ProxySpec::parse(spec)?);
        }
        Ok(self)
    }

    /// Use a caller-supplied transport for this request. Overrides the default
    /// direct TCP dial; a non-direct connector forces HTTP/1.1 and disables
    /// pooling in this milestone. See [`crate::net::Connector`].
    pub fn connector(mut self, connector: Arc<dyn Connector>) -> Self {
        self.connector = connector;
        self.proxy_spec = None;
        self
    }

    /// Override (or add) proxy `user:pass` credentials independently of
    /// the proxy URL. Mirrors curl `--proxy-user`.
    pub fn proxy_user(mut self, user: &str, pass: &str) -> Result<Self> {
        match self.proxy.as_mut() {
            Some(p) => {
                p.auth = Some((user.to_string(), pass.to_string()));
                Ok(self)
            }
            None => Err(Error::BadResponse(
                "proxy_user called without a proxy set".into(),
            )),
        }
    }

    /// Replace the no-proxy list (curl `NO_PROXY` / `--noproxy`). Each
    /// entry is a host suffix matched case-insensitively against the
    /// target URL's host; a single `*` means "bypass for every host".
    pub fn no_proxy<I, S>(mut self, entries: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.no_proxy = entries.into_iter().map(Into::into).collect();
        self
    }

    pub fn send(self) -> Result<Response> {
        self.send_to(&mut io::sink(), None)
    }

    /// Like [`send`](Self::send), but writes a curl-style `-v` trace to
    /// `trace` as the request progresses: `*` lines for connection / TLS
    /// events, `>` lines for every byte of the request actually placed on
    /// the wire, `<` lines for every status / header byte received. The
    /// trace is built from the same buffers used for I/O, so it cannot
    /// drift from what was sent.
    pub fn send_traced(self, trace: &mut dyn Write) -> Result<Response> {
        self.send_to(trace, None)
    }

    /// Send with cookie support. The jar is consulted before each hop to
    /// inject a `Cookie:` header matching the destination URL, and is
    /// updated with every `Set-Cookie:` line in each response — including
    /// cookies set on intermediate redirect responses. Equivalent to curl's
    /// `-b`/`-c` machinery.
    pub fn send_with_jar(self, jar: &mut crate::cookie::CookieJar) -> Result<Response> {
        self.send_to(&mut io::sink(), Some(jar))
    }

    /// Combination of [`Self::send_traced`] and [`Self::send_with_jar`].
    pub fn send_traced_with_jar(
        self,
        jar: &mut crate::cookie::CookieJar,
        trace: &mut dyn Write,
    ) -> Result<Response> {
        self.send_to(trace, Some(jar))
    }

    /// Stream the response with two callbacks: `on_head` fires once with the
    /// final response head (status + headers) *before* any body byte, then
    /// `on_chunk` is called with each body chunk as it arrives. Returning `Err`
    /// from `on_chunk` aborts the transfer and surfaces that error.
    ///
    /// Body bytes are delivered as the wire (and any `Content-Encoding`) yields
    /// them — gzip/deflate/br/zstd are decompressed incrementally where the
    /// transport allows, so a parser can consume plaintext as it streams.
    /// Backpressure is the caller's: `on_chunk` blocks the read loop until it
    /// returns. The returned [`Response`] carries the final status/headers; its
    /// `body` is empty (the bytes went to `on_chunk`).
    ///
    /// This is the browser-facing entry point for requirement #1 (incremental
    /// bodies) and #3 (head before body).
    pub fn send_streaming(
        self,
        on_head: impl FnMut(&ResponseHead),
        on_chunk: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<Response> {
        self.send_streaming_with(None, on_head, on_chunk)
    }

    /// [`send_streaming`](Self::send_streaming) with an optional cookie jar
    /// (consulted before, and updated after, like [`send_with_jar`](Self::send_with_jar)).
    pub fn send_streaming_with(
        self,
        jar: Option<&mut crate::cookie::CookieJar>,
        mut on_head: impl FnMut(&ResponseHead),
        mut on_chunk: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<Response> {
        let mut head_obs = |h: &ResponseHead| on_head(h);
        let mut sink = ChunkSink::new(&mut on_chunk);
        let r = self.send_download_observed(&mut sink, jar, &mut io::sink(), Some(&mut head_obs));
        // Surface a chunk-callback error in place of the generic I/O abort.
        sink.into_result(r)
    }

    /// Stream the response body straight to `sink` instead of buffering it,
    /// so the CLI can apply progress / rate-limit / size-cap per chunk and not
    /// hold large downloads in memory.
    ///
    /// Because the body is never held in memory, it is *not* bounded by the
    /// in-memory size cap that governs the buffered [`send`](Self::send) path:
    /// the `sink` (e.g. a file) is the only bound, so arbitrarily large files
    /// stream through without being truncated.
    ///
    /// HTTP/1.1 streams over direct and proxied connections. Supported
    /// HTTP/2 and HTTP/3 transfers also stream. Some combinations of content
    /// encoding, framing and redirects require a buffered fallback.
    /// The returned [`Response`] carries the final status/headers; its `body`
    /// is empty because the bytes went to `sink`.
    pub fn send_download(
        self,
        sink: &mut dyn Write,
        jar: Option<&mut crate::cookie::CookieJar>,
        trace: &mut dyn Write,
    ) -> Result<Response> {
        self.send_download_observed(sink, jar, trace, None)
    }

    /// Send the request and return a [`BodyReader`] — a [`std::io::Read`] over
    /// the **undecoded** response body. The head (status + headers) is available
    /// immediately; body bytes are pulled lazily as the reader is read.
    ///
    /// This is the `Read`-shaped counterpart to [`send`](Self::send) (buffered
    /// `Vec`, decoded) and [`send_download`](Self::send_download) (raw bytes to a
    /// `Write` sink): it hands back a reader of raw wire bytes, which makes a
    /// media/source driver that consumes a `Read` a drop-in.
    ///
    /// The body streams off the socket and is never buffered whole in memory, so
    /// it is *not* subject to the buffered path's in-memory size cap — the
    /// consumer bounds it. This is what lets [`download_resumable`] fetch files
    /// larger than that cap.
    ///
    /// [`download_resumable`]: Self::download_resumable
    ///
    /// Body bytes are returned exactly as the wire delivered them — any
    /// `Content-Encoding` is left in place and the header is preserved (this
    /// method does not decompress regardless of [`decompress`](Self::decompress),
    /// since its whole purpose is the raw body). Transfer framing (`chunked` /
    /// `Content-Length`) is still removed.
    ///
    /// HTTP/1.1 streams directly from the transport, including forward
    /// proxies, CONNECT tunnels, SOCKS and custom connectors. Chunked bodies
    /// are de-chunked incrementally. Forced HTTP/3 uses a buffered fallback.
    ///
    /// Over `https://`, HTTP/2 is used when the server selects it (and
    /// `--http1.1` is not forced). The body is then read off one stream of the
    /// pooled HTTP/2 connection to that origin, which other requests — from
    /// other threads, through any of the `send*` methods — use at the same
    /// time: a long-lived response can be read while further requests are made,
    /// all on one connection. Reading is what lets the server send more of this
    /// body, so an unread body holds back only itself; dropping the reader early
    /// cancels its stream and leaves the connection in the pool.
    ///
    /// Redirects are followed when
    /// [`follow_redirects`](Self::follow_redirects) is set; cookie jars and
    /// Digest auth are not applied on this low-level path.
    ///
    /// The connection comes from, and returns to, the keep-alive pool shared
    /// with [`send`](Self::send): see [`BodyReader`] for when it is given back.
    pub fn send_reader(self) -> Result<BodyReader> {
        self.send_reader_traced(&mut io::sink())
    }

    /// Like [`send_reader`](Self::send_reader) but writes a curl-style `-v`
    /// trace of the connection / request / head to `trace`.
    pub fn send_reader_traced(self, trace: &mut dyn Write) -> Result<BodyReader> {
        let mut req = self;
        req.prepare()?;
        let streamable = matches!(req.url.scheme.as_str(), "http" | "https")
            && !matches!(req.http_version_pref, HttpVersionPref::Http3Only);
        if !streamable {
            return buffered_body_reader(req, trace);
        }
        let mut hops_left = req.max_redirs;
        loop {
            req.cancel_check()?;
            req.select_hop_connector();
            req.apply_aws_sigv4();
            // HTTP/2, when the server speaks it: the body is read off a stream
            // of the pooled connection (see `http2::open_reader`).
            match crate::http2::open_reader(&req, trace)? {
                Some((head, body)) => {
                    if req.follow_redirects && is_redirect_status(head.status) {
                        if let Some(loc) = redirect_location(&head.headers) {
                            // Dropping the body resets what is left of it.
                            drop(body);
                            req = follow_redirect(req, head.status, loc, &mut hops_left, trace)?;
                            continue;
                        }
                    }
                    return Ok(BodyReader {
                        head,
                        inner: BodyInner::H2(body),
                        _cancel: None,
                    });
                }
                // HTTP/2 is required but cannot be streamed here.
                None if matches!(req.http_version_pref, HttpVersionPref::Http2Only) => {
                    req.max_redirs = hops_left;
                    return buffered_body_reader(req, trace);
                }
                // Not HTTP/2: stream over HTTP/1.1.
                None => {}
            }
            let H1Opened { head, mut body, .. } = open_h1_stream(&req, trace)?;

            // Follow a 3xx with a Location when redirects are enabled, draining
            // the (small) intermediate body first: read to its end, the
            // connection goes back to the pool for the next hop to reuse.
            if req.follow_redirects && is_redirect_status(head.status) {
                if let Some(loc) = redirect_location(&head.headers) {
                    body.read_capped()?;
                    drop(body);
                    req = follow_redirect(req, head.status, loc, &mut hops_left, trace)?;
                    continue;
                }
            }

            return Ok(BodyReader {
                head,
                inner: BodyInner::Stream(Box::new(body)),
                _cancel: None,
            });
        }
    }

    /// The engine behind [`send_download`](Self::send_download) and
    /// [`send_streaming`](Self::send_streaming). `on_head`, when present, is
    /// invoked once with the final response head before any body byte is written
    /// to `sink`.
    fn send_download_observed(
        self,
        sink: &mut dyn Write,
        mut jar: Option<&mut crate::cookie::CookieJar>,
        trace: &mut dyn Write,
        mut on_head: Option<HeadObserver>,
    ) -> Result<Response> {
        let cancel = self.cancel.clone();
        let started = std::time::Instant::now();
        // Same fallback reason as `send_once`'s: `send_download_dispatch`
        // never calls it, so a sockets-less host fails here too. No
        // streaming `wasi:http` bridge exists, so the fallback buffers the
        // whole response and writes it to `sink` in one `write_all`.
        #[cfg(all(target_os = "wasi", feature = "wasi-http"))]
        let fallback_req =
            (crate::wasi_http::applicable(&self) && self.can_replay_body()).then(|| self.clone());
        let head_reborrow: Option<HeadObserver> = match &mut on_head {
            Some(f) => Some(&mut **f),
            None => None,
        };
        // Reborrowed, not moved, so `jar` stays available for the fallback
        // below (a no-op on other targets, where clippy flags it instead).
        #[allow(clippy::needless_option_as_deref)]
        let mut r = self.send_download_dispatch(sink, jar.as_deref_mut(), trace, head_reborrow);
        #[cfg(all(target_os = "wasi", feature = "wasi-http"))]
        if let (true, Some(req)) = (
            r.as_ref().is_err_and(io_err_suggests_missing_wasi_sockets),
            fallback_req,
        ) {
            r = send_buffered_as_download(req, sink, jar, trace, on_head);
        }
        if let Ok(resp) = &mut r {
            resp.timing.total = Some(started.elapsed());
        }
        map_cancelled(&cancel, r)
    }

    fn send_download_dispatch(
        mut self,
        sink: &mut dyn Write,
        mut jar: Option<&mut crate::cookie::CookieJar>,
        trace: &mut dyn Write,
        mut on_head: Option<HeadObserver>,
    ) -> Result<Response> {
        self.prepare()?;
        self.select_hop_connector();
        // HTTP/1.1 handles forwarding and CONNECT as well as the stream
        // supplied by a SOCKS, HTTPS-proxy or custom connector.
        let tcp = self.connector.is_direct();
        let h1_streamable = match self.url.scheme.as_str() {
            "http" => self.http_version_pref != HttpVersionPref::Http3Only,
            "https" => {
                self.http_version_pref == HttpVersionPref::Http11Only
                    || (self.http_version_pref == HttpVersionPref::Auto
                        && (!tcp || crate::http2::prefers_h1(&self)))
            }
            _ => false,
        };
        if h1_streamable {
            return self.stream_h1(sink, jar, trace, on_head);
        }
        // HTTP/2 can also stream through an HTTP proxy's CONNECT tunnel.
        let h2_streamable = tcp
            && self.url.scheme == "https"
            && !self.follow_redirects
            && matches!(
                self.http_version_pref,
                HttpVersionPref::Auto | HttpVersionPref::Http2Only
            );
        if h2_streamable {
            let mut req = self;
            // Attach jar cookies to the request, then ingest Set-Cookie below.
            if let Some(j) = jar.as_deref_mut() {
                attach_jar_cookies(j, &mut req.headers, &req.url);
            }
            req.apply_aws_sigv4();
            let url = req.url.clone();
            let force_h2 = matches!(req.http_version_pref, HttpVersionPref::Http2Only);
            // Keep a copy to retry over HTTP/1.1 if the server doesn't pick h2.
            let fallback = (!force_h2).then(|| {
                let mut fb = req.clone();
                fb.http_version_pref = HttpVersionPref::Http11Only;
                fb
            });
            let head_reborrow: Option<HeadObserver> = match &mut on_head {
                Some(f) => Some(&mut **f),
                None => None,
            };
            match crate::http2::send_to(req, sink, head_reborrow, trace) {
                Ok(resp) => {
                    if let Some(j) = jar {
                        j.ingest_response(&url, &resp.headers);
                    }
                    return Ok(resp);
                }
                // Auto: server didn't select h2 — retry the same request forced
                // to HTTP/1.1, which streams via `stream_h1` (it's now https +
                // Http11Only). The jar is re-applied there. `on_head` was not
                // fired (no h2 response), so it carries through to the fallback.
                Err(Error::H2NotNegotiated) => {
                    if let Some(fb) = fallback {
                        return fb.send_download_observed(sink, jar, trace, on_head);
                    }
                    return Err(Error::H2NotNegotiated);
                }
                Err(e) => return Err(e),
            }
        }
        // HTTP/3 streaming for a direct https GET under `--http3`/`--http3-only`
        // when not following redirects. On a QUIC transport failure with
        // `--http3` (not `--http3-only`), retry the request over the Auto path.
        let h3_streamable = tcp
            && h3_route_blocker(&self).is_none()
            && self.url.scheme == "https"
            && !self.follow_redirects
            && matches!(
                self.http_version_pref,
                HttpVersionPref::Http3 | HttpVersionPref::Http3Only
            );
        if h3_streamable {
            let mut req = self;
            if let Some(j) = jar.as_deref_mut() {
                attach_jar_cookies(j, &mut req.headers, &req.url);
            }
            req.apply_aws_sigv4();
            let url = req.url.clone();
            let force_h3 = matches!(req.http_version_pref, HttpVersionPref::Http3Only);
            let fallback = (!force_h3).then(|| {
                let mut fb = req.clone();
                fb.http_version_pref = HttpVersionPref::Auto;
                fb
            });
            let head_reborrow: Option<HeadObserver> = match &mut on_head {
                Some(f) => Some(&mut **f),
                None => None,
            };
            match crate::http3::send_to(req, sink, head_reborrow, trace) {
                Ok(resp) => {
                    if let Some(j) = jar {
                        j.ingest_response(&url, &resp.headers);
                    }
                    return Ok(resp);
                }
                Err(e)
                    if fallback.as_ref().is_some_and(|fb| {
                        fb.can_replay_body() && h3_should_fall_back(&e, &fb.method)
                    }) =>
                {
                    let _ = writeln!(trace, "* HTTP/3 failed ({e}); falling back");
                    return fallback
                        .unwrap()
                        .send_download_observed(sink, jar, trace, on_head);
                }
                Err(e) => return Err(e),
            }
        }
        self.send_download_buffered(sink, jar, trace, on_head)
    }

    /// Buffered download fallback: perform the request normally (following
    /// redirects, h2/h3 negotiation, proxy, decode) and copy the materialized
    /// body to `sink`. Used when streaming isn't applicable.
    fn send_download_buffered(
        self,
        sink: &mut dyn Write,
        jar: Option<&mut crate::cookie::CookieJar>,
        trace: &mut dyn Write,
        on_head: Option<HeadObserver>,
    ) -> Result<Response> {
        let resp = self.send_to(trace, jar)?;
        // Head before body: the bytes were already received internally, but the
        // caller still sees the head before the first chunk.
        if let Some(obs) = on_head {
            obs(&resp.head());
        }
        sink.write_all(&resp.body)?;
        Ok(Response {
            body: Vec::new(),
            ..resp
        })
    }

    /// HTTP/1.1 streaming download with redirect following (the streamable
    /// branch of [`Self::send_download`]).
    fn stream_h1(
        self,
        sink: &mut dyn Write,
        mut jar: Option<&mut crate::cookie::CookieJar>,
        trace: &mut dyn Write,
        mut on_head: Option<HeadObserver>,
    ) -> Result<Response> {
        let mut req = self;
        let mut hops_left = req.max_redirs;
        let mut first_hop = true;
        loop {
            req.cancel_check()?;
            let use_jar = req.jar_through_redirects || first_hop;
            // Attach a jar-managed Cookie header to a snapshot of the request.
            let mut snapshot = req.clone();
            snapshot.select_hop_connector();
            if let Some(j) = jar.as_deref_mut().filter(|_| use_jar) {
                attach_jar_cookies(j, &mut snapshot.headers, &snapshot.url);
            }
            snapshot.apply_aws_sigv4();
            // A pooled connection when one is parked for this origin, else a
            // fresh dial; the stream holds the cancellation hook for this hop.
            let H1Opened {
                head,
                mut body,
                timing,
                tls: tls_info,
            } = open_h1_stream(&snapshot, trace)?;
            if let Some(j) = jar.as_deref_mut().filter(|_| use_jar) {
                j.ingest_response(&req.url, &head.headers);
            }

            // Follow a redirect (mirrors `send_to`'s logic, operating on the
            // head; the small redirect body is drained first).
            if req.follow_redirects && is_redirect_status(head.status) {
                if let Some(loc) = redirect_location(&head.headers) {
                    body.read_capped()?;
                    drop(body);
                    req = follow_redirect(req, head.status, loc, &mut hops_left, trace)?;
                    first_hop = false;
                    continue;
                }
                // 3xx without Location — treat as the final response.
            }

            // Final response: surface the head before any body byte reaches the
            // sink (the streaming API's head-before-body contract).
            if let Some(obs) = on_head.take() {
                obs(&head);
            }

            // Final response. A `Content-Encoding` means we must decode —
            // unless the caller turned decompression off, in which case we skip
            // the decode block entirely and stream the raw bytes through below,
            // leaving the `Content-Encoding` header intact.
            let content_encoding =
                crate::compress::content_encoding(&head.headers).filter(|_| req.decompress);
            if let Some(ce) = content_encoding {
                // Fast path: a single gzip/zstd/br layer over a Content-Length
                // body decodes straight off the wire (bounded by the decoder's
                // budget) without buffering the compressed body. deflate (zlib
                // vs raw ambiguity), multi-layer, chunked, and unknown codings
                // fall through to the buffered decode below.
                let chunked = head.headers.iter().any(|(k, v)| {
                    k.eq_ignore_ascii_case("transfer-encoding") && v.eq_ignore_ascii_case("chunked")
                });
                let has_body = !(req.method.eq_ignore_ascii_case("HEAD")
                    || (100..200).contains(&head.status)
                    || head.status == 204
                    || head.status == 304);
                if has_body && !chunked {
                    if let (Some(codec), Some(len)) = (
                        crate::compress::single_streamable_layer(&ce),
                        parse_content_length(&head.headers)?.filter(|&n| n > 0),
                    ) {
                        // Decoded straight to the sink (not buffered in memory),
                        // so the decoded size is bounded by the sink / disk, not
                        // by `MAX_BODY_BYTES`.
                        let n = crate::compress::stream_decode(
                            body.by_ref().take(len),
                            codec,
                            sink,
                            u64::MAX,
                        )?;
                        let _ = writeln!(trace, "* Stream-decoded {n} body bytes ({codec:?})");
                        body.trace_disposition(trace);
                        return Ok(Response {
                            status: head.status,
                            reason: head.reason,
                            version: head.version,
                            headers: crate::compress::strip_after_decode(head.headers),
                            body: Vec::new(),
                            timing,
                            final_url: url_to_string(&req.url),
                            tls: tls_info,
                        });
                    }
                }
                // Buffered fallback (deflate / multi-layer / chunked / unknown).
                let raw = body.read_capped()?;
                body.trace_disposition(trace);
                let (headers, body) = maybe_decode_body(head.headers, raw, req.decompress, trace)?;
                sink.write_all(&body)?;
                return Ok(Response {
                    status: head.status,
                    reason: head.reason,
                    version: head.version,
                    headers,
                    body: Vec::new(),
                    timing,
                    final_url: url_to_string(&req.url),
                    tls: tls_info,
                });
            }
            let n = body.copy_to(sink)?;
            let _ = writeln!(trace, "* Streamed {n} body bytes");
            body.trace_disposition(trace);
            return Ok(Response {
                status: head.status,
                reason: head.reason,
                version: head.version,
                headers: head.headers,
                body: Vec::new(),
                timing,
                final_url: url_to_string(&req.url),
                tls: tls_info,
            });
        }
    }

    /// Single-shot send with no redirect handling. Pure protocol dispatch.
    fn send_once(mut self, trace: &mut dyn Write) -> Result<Response> {
        self.select_hop_connector();
        self.apply_aws_sigv4();
        if !self.verify_tls && self.url.scheme == "https" {
            let _ = writeln!(trace, "* WARNING: certificate verification disabled (-k)");
        }
        // Kept only for the fallback below; a no-op otherwise. Native stays
        // primary, since it preserves header casing, reason phrase, TLS
        // info, and timing, which `wasi:http` cannot (see `src/wasi_http.rs`).
        #[cfg(all(target_os = "wasi", feature = "wasi-http"))]
        let fallback =
            (crate::wasi_http::applicable(&self) && self.can_replay_body()).then(|| self.clone());
        let result = match self.url.scheme.as_str() {
            "http" => send_plain(self, trace),
            "https" => send_https(self, trace),
            other => return Err(Error::UnsupportedScheme(other.to_string())),
        };
        #[cfg(all(target_os = "wasi", feature = "wasi-http"))]
        if let (true, Some(req)) = (
            result
                .as_ref()
                .is_err_and(io_err_suggests_missing_wasi_sockets),
            fallback,
        ) {
            // No response arrived, so no bytes reached the server: retrying
            // over `wasi:http` cannot double-submit.
            return crate::wasi_http::send_once(&req, trace);
        }
        result
    }

    /// Send the request, then walk through `3xx Location` chains if
    /// [`Self::follow_redirects`] is on. Public users go through
    /// [`Self::send`] / [`Self::send_traced`], which call this.
    ///
    /// `jar`, when present, is consulted before each hop to attach a
    /// matching `Cookie:` header and is updated from each response's
    /// `Set-Cookie:` lines — including those on the intermediate 3xx hops
    /// the redirect chain walks through.
    fn send_to(
        self,
        trace: &mut dyn Write,
        jar: Option<&mut crate::cookie::CookieJar>,
    ) -> Result<Response> {
        // Map any failure of a cancelled transfer to `Error::Cancelled`, so a
        // socket shut down by `cancel()` (which surfaces as an I/O error) is
        // reported as a cancellation rather than a connection reset.
        let cancel = self.cancel.clone();
        let started = std::time::Instant::now();
        let mut r = self.send_to_inner(trace, jar);
        if let Ok(resp) = &mut r {
            resp.timing.total = Some(started.elapsed());
        }
        map_cancelled(&cancel, r)
    }

    fn send_to_inner(
        self,
        trace: &mut dyn Write,
        mut jar: Option<&mut crate::cookie::CookieJar>,
    ) -> Result<Response> {
        let mut req = self;
        req.prepare()?;
        // For Digest auth, withhold the Basic credentials so the first request
        // goes out unauthenticated; we answer the 401 challenge below.
        let digest_creds = if req.auth_digest {
            req.basic_auth.take()
        } else {
            None
        };
        // Digest answers: the first 401, plus one retry when the server says
        // our nonce merely went stale (`stale=true`, RFC 7616 §3.3).
        let mut digest_attempts = 0u8;
        let mut hops_left = req.max_redirs;
        let mut first_hop = true;
        loop {
            req.cancel_check()?;
            // Confine jar use to the first request when the caller opted out of
            // carrying cookies across redirect hops.
            let use_jar = req.jar_through_redirects || first_hop;
            crate::net::op_timeout(req.deadline, None)?;
            let mut snapshot = req.clone();
            // Jar-managed Cookie: header. We always strip prior Cookie:
            // entries from the snapshot before re-injecting from the jar,
            // because the previous hop's cookie line is stale once the URL
            // (and thus the matching set) has changed.
            if let Some(j) = jar.as_deref_mut().filter(|_| use_jar) {
                attach_jar_cookies(j, &mut snapshot.headers, &snapshot.url);
            }
            let mut resp = snapshot.send_once(trace)?;
            if let Some(j) = jar.as_deref_mut().filter(|_| use_jar) {
                j.ingest_response(&req.url, &resp.headers);
            }
            // Digest auth: answer a 401 Digest challenge, then resend. The
            // Digest challenge may follow others (e.g. `Basic`), so look at
            // every WWW-Authenticate value, not just the first.
            if resp.status == 401 {
                let chal = crate::digest::find_challenge(
                    resp.headers
                        .iter()
                        .filter(|(k, _)| k.eq_ignore_ascii_case("www-authenticate"))
                        .map(|(_, v)| v.as_str()),
                );
                let may_answer = digest_attempts == 0
                    || (digest_attempts == 1 && chal.is_some_and(crate::digest::is_stale));
                if let (true, Some((u, p)), Some(chal)) = (may_answer, digest_creds.as_ref(), chal)
                {
                    // Hash the method actually sent on the wire (upper-cased
                    // unless `keep_method_case`), or the server's HA2 differs.
                    let method = effective_method(&req);
                    if let Some(h) =
                        crate::digest::authorization(u, p, &method, &req.url.path, &req.body, chal)
                    {
                        req.headers
                            .retain(|(k, _)| !k.eq_ignore_ascii_case("authorization"));
                        req.headers.push(("Authorization".to_string(), h));
                        digest_attempts += 1;
                        continue;
                    }
                }
            }
            if !req.follow_redirects || !is_redirect_status(resp.status) {
                resp.final_url = url_to_string(&req.url);
                return Ok(resp);
            }
            let Some(location) = redirect_location(&resp.headers) else {
                // 3xx without Location — give it back as the final response.
                resp.final_url = url_to_string(&req.url);
                return Ok(resp);
            };
            req = follow_redirect(req, resp.status, location, &mut hops_left, trace)?;
            first_hop = false;
        }
    }
}

/// Whether `e` looks like a missing `wasi:sockets` capability rather than an
/// ordinary network failure.
///
/// Only a missing capability is worth retrying over `wasi:http`: a clean
/// [`io::ErrorKind`] like `ConnectionRefused` means `wasi:sockets` works and
/// this dial just failed on its own (wrong port, firewalled, down) — retrying
/// it would fail too, and change curl's expected exit code (see
/// `write_out_reports_failures_and_final_url`). A missing capability instead
/// surfaces as a raw, unclassified error: `Other`/`Uncategorized` with no
/// `raw_os_error` under wasmtime, or `Other` with a generic `EIO` (29)
/// under wasi-libc (a real browser's JCO host).
#[cfg(all(target_os = "wasi", feature = "wasi-http"))]
fn io_err_suggests_missing_wasi_sockets(e: &Error) -> bool {
    let Error::Io(e) = e else { return false };
    !matches!(
        e.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::TimedOut
            | io::ErrorKind::AddrNotAvailable
    )
}

fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// The `wasi-http` fallback for [`Request::send_download_observed`]: runs
/// the request on the buffered engine ([`Request::send_to_inner`], which has
/// its own fallback in [`Request::send_once`]), then delivers it through the
/// streaming contract — `on_head` once, body written to `sink`, empty `body`
/// on the returned [`Response`].
#[cfg(all(target_os = "wasi", feature = "wasi-http"))]
fn send_buffered_as_download(
    req: Request,
    sink: &mut dyn Write,
    jar: Option<&mut crate::cookie::CookieJar>,
    trace: &mut dyn Write,
    mut on_head: Option<HeadObserver>,
) -> Result<Response> {
    let resp = req.send_to_inner(trace, jar)?;
    if let Some(obs) = on_head.take() {
        obs(&resp.head());
    }
    sink.write_all(&resp.body)?;
    Ok(Response {
        body: Vec::new(),
        ..resp
    })
}

/// The `Location` a 3xx asks us to follow, if any. An empty value is treated
/// as absent, as curl does: the response is then final, not a redirect.
pub(crate) fn redirect_location(headers: &[(String, String)]) -> Option<&str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("location"))
        .map(|(_, v)| v.trim())
        .filter(|v| !v.is_empty())
}

/// Spend one hop of the redirect budget and rewrite `req` for `location` (see
/// [`redirect_request`]); errors once `max_redirs` hops have been followed.
fn follow_redirect(
    req: Request,
    status: u16,
    location: &str,
    hops_left: &mut u32,
    trace: &mut dyn Write,
) -> Result<Request> {
    if *hops_left == 0 {
        return Err(Error::BadResponse(format!(
            "maximum ({}) redirects followed",
            req.max_redirs
        )));
    }
    *hops_left -= 1;
    redirect_request(req, status, location, trace)
}

/// Replace any `Cookie:` header in `headers` with the jar's matching cookies
/// for `url` (after purging expired entries). A stale `Cookie:` from a previous
/// hop is always dropped, even when the jar has nothing for this URL.
fn attach_jar_cookies(
    jar: &mut crate::cookie::CookieJar,
    headers: &mut Vec<(String, String)>,
    url: &Url,
) {
    jar.purge_expired();
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case("cookie"));
    if let Some(val) = jar.cookie_header(url) {
        headers.push(("Cookie".to_string(), val));
    }
}

/// Cap on the total decoded header-list size (sum of name+value octets) for
/// HPACK (HTTP/2) and QPACK (HTTP/3). Bounds decompression-bomb memory.
pub(crate) const MAX_DECODED_HEADER_LIST: usize = 256 * 1024;

/// Validate a decoded HPACK/QPACK header field per RFC 9113 §8.2.1 /
/// RFC 9114 §10.3 / RFC 7230 token rules. Shared by the HTTP/2 and HTTP/3
/// decoders.
///
/// Returns `false` (caller rejects with `Error::BadResponse`) when:
/// - the name is empty,
/// - the name contains an uppercase ASCII letter or any byte outside the
///   RFC 7230 token set, EXCEPT that a single leading `:` is permitted so
///   pseudo-headers like `:status` pass,
/// - the value contains `NUL` (0x00), `LF` (0x0a), or `CR` (0x0d).
///
/// Values may otherwise carry any printable byte, spaces, and tabs.
pub(crate) fn header_octets_ok(name: &[u8], value: &[u8]) -> bool {
    if name.is_empty() {
        return false;
    }
    // A leading `:` marks a pseudo-header; the remainder must still be a token.
    let name_rest = if name[0] == b':' { &name[1..] } else { name };
    if name_rest.is_empty() {
        return false;
    }
    if !name_rest.iter().all(|&c| is_token_char(c)) {
        return false;
    }
    !value.iter().any(|&c| c == 0x00 || c == 0x0a || c == 0x0d)
}

/// RFC 7230 token char: `!#$%&'*+-.^_`|~`, digits, and lowercase letters.
/// Uppercase letters are deliberately excluded (HTTP/2 and HTTP/3 field
/// names are lowercase).
fn is_token_char(c: u8) -> bool {
    c.is_ascii_digit()
        || c.is_ascii_lowercase()
        || matches!(
            c,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// If `cancel` is set and cancelled, report `r` as [`Error::Cancelled`]
/// regardless of the underlying error (a socket shut down by `cancel()` surfaces
/// as a connection reset). A successful result is left untouched even if a
/// cancel raced in after completion.
fn map_cancelled(cancel: &Option<crate::CancelToken>, r: Result<Response>) -> Result<Response> {
    match (cancel, &r) {
        (Some(t), Err(_)) if t.is_cancelled() => Err(Error::Cancelled),
        _ => r,
    }
}

fn url_to_string(u: &Url) -> String {
    let default = matches!((u.scheme.as_str(), u.port), ("http", 80) | ("https", 443));
    if default {
        format!("{}://{}{}", u.scheme, u.host, u.path)
    } else {
        format!("{}://{}:{}{}", u.scheme, u.host, u.port, u.path)
    }
}

/// Negotiated TLS parameters for an HTTPS response — what `argus-security`
/// needs for the security indicator and headless CDP `SecurityDetails`.
///
/// Populated on the direct (fresh-handshake) HTTPS paths. It is `None` for
/// plaintext `http://`, for connections served from the pool (no fresh
/// handshake), and on the HTTP/2 / HTTP/3 backends in this milestone — mirroring
/// how [`Timing`] is populated.
#[derive(Debug, Clone)]
pub struct TlsInfo {
    /// Negotiated protocol version (e.g. TLS 1.3).
    pub version: Option<crate::tls::ProtocolVersion>,
    /// Negotiated cipher suite (IANA id).
    pub cipher_suite: Option<u16>,
    /// Server-selected ALPN protocol (e.g. `b"h2"`), if any.
    pub alpn: Option<Vec<u8>>,
    /// Peer certificate chain, leaf first, each entry DER-encoded.
    pub peer_certificates: Vec<Vec<u8>>,
}

/// A complete HTTP response.
#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub reason: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Negotiated TLS parameters, on the direct HTTPS paths (see [`TlsInfo`]).
    pub tls: Option<TlsInfo>,
    /// Per-phase timings for `--write-out` `%{time_*}` variables. Populated on
    /// the direct HTTP/1.1 + HTTPS paths; left empty on reused (pooled)
    /// connections and the HTTP/2 / HTTP/3 backends (see [`Timing`]).
    pub timing: Timing,
    /// The effective URL the response came from — the last hop after any
    /// redirects (curl `CURLINFO_EFFECTIVE_URL`). Set by the buffered
    /// [`send`](Request::send) / `send_to` path; empty on the streaming and
    /// HTTP/2-multiplexed paths, where callers should fall back to the
    /// requested URL.
    pub final_url: String,
}

/// Per-phase wall-clock timings for `--write-out` (`%{time_connect}` etc.),
/// each measured from the start of the (final) request attempt.
///
/// These are filled only on the direct HTTP/1.1 and HTTPS code paths. On a
/// connection reused from the pool, and on the HTTP/2 and HTTP/3 backends, the
/// fields are `None` — those transfers report only `%{time_total}`. A `None`
/// field renders as `0.000000`, matching curl's output for an unmeasured phase.
#[derive(Debug, Clone, Default)]
pub struct Timing {
    /// Time until DNS name resolution completed (curl `%{time_namelookup}`).
    /// Populated on the direct HTTP(S) paths; `None` when the address was
    /// pre-resolved (`--resolve`) or on the pooled / h2 / h3 paths.
    pub namelookup: Option<Duration>,
    /// Time until the TCP connection to the origin was established.
    pub connect: Option<Duration>,
    /// Time until the TLS handshake completed (HTTPS only).
    pub appconnect: Option<Duration>,
    /// Time until just before the request bytes were written.
    pub pretransfer: Option<Duration>,
    /// Time until the full response head had been received (first-byte proxy).
    pub starttransfer: Option<Duration>,
    /// Total wall-clock time for the operation, across redirects (curl
    /// `%{time_total}`). Set on the public send entry points for every path.
    pub total: Option<Duration>,
}

/// The status line + headers of a response, delivered *before* the body in the
/// streaming API ([`Request::send_streaming`]). A browser uses this to apply
/// policy and choose a parser before any body byte arrives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseHead {
    pub status: u16,
    /// HTTP/1.1 reason phrase; empty for HTTP/2 and HTTP/3 (no reason phrase).
    pub reason: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
}

impl Response {
    /// The status line + headers as a [`ResponseHead`] (cloned).
    pub(crate) fn head(&self) -> ResponseHead {
        ResponseHead {
            status: self.status,
            reason: self.reason.clone(),
            version: self.version.clone(),
            headers: self.headers.clone(),
        }
    }

    /// Split into the head and the body, dropping the transport metadata.
    pub(crate) fn into_head_body(self) -> (ResponseHead, Vec<u8>) {
        let head = ResponseHead {
            status: self.status,
            reason: self.reason,
            version: self.version,
            headers: self.headers,
        };
        (head, self.body)
    }
}

impl ResponseHead {
    /// First value of a header, case-insensitive.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// A callback invoked once, with the final response head, before any body byte
/// is delivered to the chunk sink. Threaded through the streaming download path.
pub(crate) type HeadObserver<'a> = &'a mut dyn FnMut(&ResponseHead);

/// Adapts a `FnMut(&[u8]) -> Result<()>` chunk callback into an [`io::Write`] so
/// the streaming download machinery (which writes body bytes to a `&mut dyn
/// Write` sink) can drive a caller's chunk callback. A callback error is stashed
/// and surfaced by [`ChunkSink::into_result`]; meanwhile `write` returns an
/// `io::Error` so the transfer unwinds promptly.
struct ChunkSink<'a> {
    on_chunk: &'a mut dyn FnMut(&[u8]) -> Result<()>,
    err: Option<Error>,
}

impl<'a> ChunkSink<'a> {
    fn new(on_chunk: &'a mut dyn FnMut(&[u8]) -> Result<()>) -> Self {
        ChunkSink {
            on_chunk,
            err: None,
        }
    }

    /// Replace a generic "aborted" I/O error from the sink with the original
    /// callback error, if one was captured.
    fn into_result(self, r: Result<Response>) -> Result<Response> {
        match (self.err, r) {
            (Some(e), _) => Err(e),
            (None, r) => r,
        }
    }
}

impl Write for ChunkSink<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match (self.on_chunk)(buf) {
            Ok(()) => Ok(buf.len()),
            Err(e) => {
                self.err = Some(e);
                Err(io::Error::other("chunk callback aborted the transfer"))
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Response {
    /// Returns the first value of a header, case-insensitive.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// The `charset` parameter of the `Content-Type` header, lowercased and
    /// unquoted, if present (e.g. `Some("utf-8")`).
    fn charset(&self) -> Option<String> {
        let ct = self.header("content-type")?;
        for param in ct.split(';').skip(1) {
            let param = param.trim();
            let (k, v) = param.split_once('=')?;
            if k.trim().eq_ignore_ascii_case("charset") {
                return Some(v.trim().trim_matches('"').to_ascii_lowercase());
            }
        }
        None
    }

    /// Decode the response body to a `String` using the `Content-Type` charset.
    ///
    /// The body has already been transparently decompressed (gzip/deflate/br/
    /// zstd) before this point. UTF-8 (the default when no charset is declared)
    /// is decoded lossily — invalid sequences become `U+FFFD`, like
    /// `reqwest::Response::text`; ISO-8859-1 / Latin-1 is mapped directly. A
    /// declared charset rsurl can't decode returns [`Error::Decode`] (use
    /// [`Response::body`](Self::body) for the raw bytes).
    pub fn text(&self) -> Result<String> {
        match self.charset().as_deref() {
            None | Some("utf-8") | Some("utf8") | Some("us-ascii") | Some("ascii") => {
                Ok(String::from_utf8_lossy(&self.body).into_owned())
            }
            // Latin-1 code points are exactly Unicode U+00..=U+FF, so a byte→char
            // map is a faithful decode (unlike windows-1252, which differs in
            // 0x80–0x9F and is therefore rejected rather than mis-decoded).
            Some("iso-8859-1") | Some("iso8859-1") | Some("latin1") => {
                Ok(self.body.iter().map(|&b| b as char).collect())
            }
            Some(other) => Err(Error::Decode(format!(
                "unsupported Content-Type charset {other:?}; \
                 use Response::body for the raw {} bytes",
                self.body.len()
            ))),
        }
    }

    /// Deserialize the response body as JSON into `T`. Requires the `json`
    /// Cargo feature (pure-Rust `serde_json`, off by default).
    ///
    /// ```ignore
    /// let issues: Vec<Issue> = rsurl::get(url)?.error_for_status()?.json()?;
    /// ```
    #[cfg(feature = "json")]
    pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T> {
        serde_json::from_slice(&self.body).map_err(|e| Error::Decode(format!("json: {e}")))
    }

    /// Consume the response and return a reader over its body.
    ///
    /// The reader is a [`std::io::Cursor`] over the body bytes, so it is both
    /// [`Read`] and [`std::io::Seek`] — handy for handing a buffered payload to
    /// an API that wants a `Read` (e.g. a media/source driver) without copying
    /// the `Vec` again, and for seeking within it.
    ///
    /// The body has already gone through rsurl's normal post-processing: with
    /// the default transparent decompression it is the decoded plaintext; pair
    /// this with [`Request::decompress(false)`](Request::decompress) (or
    /// [`Client::decompress(false)`](crate::Client::decompress)) to get a reader
    /// over the raw, undecoded wire bytes with `Content-Encoding` left intact.
    /// For a body that streams off the socket without being buffered first, see
    /// [`Request::send_reader`].
    pub fn into_reader(self) -> io::Cursor<Vec<u8>> {
        io::Cursor::new(self.body)
    }

    /// Consume the response, returning it unchanged for a 1xx–3xx status or
    /// [`Error::Status`] for a 4xx/5xx one — the reqwest-style "turn an HTTP
    /// error status into a `Result` error" convenience.
    ///
    /// ```ignore
    /// let body = rsurl::get(url)?.error_for_status()?.text()?;
    /// ```
    pub fn error_for_status(self) -> Result<Self> {
        if self.status >= 400 {
            Err(Error::Status {
                code: self.status,
                reason: self.reason.clone(),
            })
        } else {
            Ok(self)
        }
    }
}

/// A streaming reader over an HTTP response body, returned by
/// [`Request::send_reader`]. Implements [`std::io::Read`]; the head (status +
/// headers) is available up front via [`BodyReader::head`] and the accessor
/// methods.
///
/// The bytes are the **undecoded** body: any `Content-Encoding` is left in
/// place (the matching header stays in the head), so this is the raw-wire
/// counterpart to the buffered [`Response::body`]. Transfer framing (chunked /
/// `Content-Length`) is still removed — that's hop-by-hop framing, not content
/// coding.
///
/// HTTP/1.1 streams bodies of any framing over direct and proxied transports.
/// HTTP/2 reads one stream incrementally. Forced HTTP/3 reads a buffered body.
/// See [`Request::send_reader`].
///
/// # Connection reuse
///
/// A streamed HTTP/1.1 body runs on a connection from the same keep-alive pool
/// [`Request::send`] uses. The connection goes back to the pool at the moment
/// the body has been read to the end of its framing (the `Content-Length` is
/// reached, or the last chunk and its trailers are consumed) — provided the
/// response allows keep-alive — so the next request to that origin, streamed
/// or buffered, skips the TCP and TLS handshakes. Dropping the reader before
/// the end of the body closes the connection instead, as does a body delimited
/// by the connection close, a `Connection: close` response, or any error.
pub struct BodyReader {
    head: ResponseHead,
    inner: BodyInner,
    /// A cancellation registration to keep alive for the reader's lifetime.
    /// `None` on the paths here: a buffered body has no socket left to shut
    /// down, and a streamed HTTP/1.1 body holds its own guard (it must let go
    /// of it the moment the connection returns to the pool).
    _cancel: Option<crate::cancel::CancelGuard>,
}

enum BodyInner {
    /// Whole body already in memory (a non-HTTP/1.1 transport that doesn't
    /// expose an incremental socket reader).
    Buffered(io::Cursor<Vec<u8>>),
    /// An HTTP/1.1 body streamed off its connection by the sans-IO core,
    /// whatever its framing (`Content-Length`, chunked, or connection close).
    Stream(Box<H1Stream>),
    /// An HTTP/2 response body, read off its stream as DATA arrives.
    H2(crate::http2::H2BodyReader),
}

impl BodyReader {
    /// The response head (status, reason, version, headers) — populated before
    /// any body byte is read, like the streaming callback API's head-first
    /// contract.
    pub fn head(&self) -> &ResponseHead {
        &self.head
    }

    /// The response status code.
    pub fn status(&self) -> u16 {
        self.head.status
    }

    /// First value of a response header, case-insensitive.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.head.header(name)
    }
}

impl Read for BodyReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match &mut self.inner {
            BodyInner::Buffered(c) => c.read(buf),
            BodyInner::Stream(s) => s.read(buf),
            BodyInner::H2(b) => b.read(buf),
        }
    }
}

/// What a pooled or freshly dialed HTTP/1.1 connection carries besides its
/// socket: nothing for plaintext, the live sans-IO TLS engine for `https://`
/// (exactly what [`crate::pool::core_tls`] parks).
enum H1Transport {
    Plain,
    Tls(Box<crate::pool::CoreTlsEngine>),
}

/// The sans-IO machine of one HTTP/1.1 exchange, bare or wrapped in TLS.
enum H1Machine {
    Plain(Box<ClientExchange>),
    Tls(Box<crate::proto::tls::TlsClient<crate::pool::CoreTlsEngine, ClientExchange>>),
}

impl H1Machine {
    /// The next event the machine already has queued. Performs no I/O.
    fn poll_event(&mut self) -> Option<Http1Event> {
        use crate::io::Machine;
        match self {
            H1Machine::Plain(m) => m.poll_event(),
            H1Machine::Tls(m) => m.poll_event(),
        }
    }
}

/// Only native TCP sockets can return to the pool. Both transports use
/// the same HTTP framing, TLS engine and incremental driver.
enum H1Socket {
    Tcp(TcpStream),
    Connector(Box<dyn NetStream>),
}

impl H1Socket {
    fn stream(&mut self) -> &mut dyn NetStream {
        match self {
            Self::Tcp(tcp) => tcp,
            Self::Connector(stream) => stream.as_mut(),
        }
    }
}

/// An HTTP/1.1 response body being streamed off its connection: the socket, the
/// sans-IO exchange ([`ClientExchange`], under [`TlsClient`] for `https://`) and
/// the pull-form blocking driver ([`Pump`]) that steps it on demand. This is the
/// streamed counterpart of [`run_plain_core`]/[`run_https_core`] — the same
/// machines, driven one event at a time so the caller reads the body as it
/// arrives — and it is what [`Request::send_reader`], [`Request::send_download`]
/// and [`Request::send_streaming`] read from over HTTP/1.1.
///
/// The connection is given back to the pool the moment the machine reports the
/// end of the body's framing and the response permits keep-alive (`pool_key` is
/// `Some`). Dropping the stream earlier drops the socket: a half-read body is
/// never pooled.
///
/// [`TlsClient`]: crate::proto::tls::TlsClient
/// [`Pump`]: crate::io::blocking::Pump
struct H1Stream {
    /// The live connection; `None` once it was released to the pool, closed at
    /// the end of the body, or dropped after a failure.
    conn: Option<(H1Socket, H1Machine)>,
    pump: crate::io::blocking::Pump,
    deadline: Option<std::time::Instant>,
    read_timeout: Option<Duration>,
    /// Body bytes decoded off the wire and not yet handed to the reader.
    chunk: Vec<u8>,
    pos: usize,
    /// The body ended cleanly: the end of its framing has been observed (and,
    /// for a close-delimited body over TLS, authenticated).
    done: bool,
    /// Where to park the connection at the end of the body; `None` when the
    /// request or the response rules pooling out.
    pool_key: Option<crate::pool::Key>,
    /// The body is framed by the connection close (so over TLS its end is only
    /// trusted after a `close_notify`).
    close_delimited: bool,
    /// Whether the connection went back to the pool.
    pooled: bool,
    /// Lets a `cancel()` shut the socket down mid-read. Dropped before the
    /// connection is pooled, so a later cancel can't hit its next user.
    cancel: Option<crate::cancel::CancelGuard>,
}

impl H1Stream {
    /// Pump the connection until the machine yields its next event.
    fn next_event(&mut self) -> Result<Option<Http1Event>> {
        let Some((tcp, machine)) = self.conn.as_mut() else {
            return Ok(None);
        };
        DeadlineStream::with_deadline(tcp.stream(), self.deadline, self.read_timeout, |io| {
            match machine {
                H1Machine::Plain(m) => self.pump.next_event(&mut **m, io),
                H1Machine::Tls(m) => self.pump.next_event(&mut **m, io),
            }
        })
    }

    /// Take everything the machine has already decoded, without reading the
    /// socket. The end of a `Content-Length` body is queued together with its
    /// last bytes, so this is what returns the connection to the pool for a
    /// caller that reads exactly the announced length and never asks for the
    /// trailing `Ok(0)`.
    fn absorb_ready(&mut self) {
        while let Some((_, machine)) = self.conn.as_mut() {
            match machine.poll_event() {
                Some(Http1Event::Body(more)) => self.chunk.extend_from_slice(&more),
                Some(Http1Event::End) => {
                    // A failure here leaves the stream without a connection
                    // and not `done`: `fill` reports it once the bytes still
                    // in `chunk` have been read.
                    let _ = self.finish();
                    return;
                }
                Some(_) => {}
                None => return,
            }
        }
    }

    /// The body is complete: release the connection to the pool when allowed,
    /// otherwise close it.
    fn finish(&mut self) -> Result<()> {
        // Deregister first: once pooled, the socket belongs to its next user.
        self.cancel = None;
        let Some((tcp, machine)) = self.conn.take() else {
            return Ok(());
        };
        if let H1Machine::Tls(tls) = &machine {
            if self.close_delimited && !tls.received_close_notify() {
                return Err(Error::UnexpectedEof);
            }
        }
        if let (Some(key), H1Socket::Tcp(tcp)) = (self.pool_key.take(), tcp) {
            match machine {
                H1Machine::Plain(_) => crate::pool::core_plain()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .release(key, tcp),
                H1Machine::Tls(tls) => crate::pool::core_tls()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .release(key, (tcp, tls.into_engine())),
            }
            self.pooled = true;
        }
        self.done = true;
        Ok(())
    }

    /// Make body bytes available in `chunk`, reading the socket as needed.
    /// `Ok(false)` is the end of the body.
    fn fill(&mut self) -> Result<bool> {
        loop {
            if self.pos < self.chunk.len() {
                return Ok(true);
            }
            self.chunk.clear();
            self.pos = 0;
            if self.done {
                return Ok(false);
            }
            if self.conn.is_none() {
                // The connection is gone without the body having ended cleanly
                // (a read failed, or its end could not be trusted): the error
                // is sticky.
                return Err(Error::UnexpectedEof);
            }
            match self.next_event() {
                Ok(Some(Http1Event::Body(bytes))) => {
                    self.chunk = bytes;
                    self.absorb_ready();
                }
                Ok(Some(Http1Event::End)) | Ok(None) => self.finish()?,
                // The head was consumed by `start_h1_stream`; streaming mode
                // never emits the buffered one-shot response.
                Ok(Some(Http1Event::Head(_))) | Ok(Some(Http1Event::Response { .. })) => {}
                Err(e) => {
                    // The caller's read timeout leaves the exchange intact, so
                    // the read can be retried; anything else is fatal to the
                    // connection, which must then never be pooled.
                    if !e.is_timeout() {
                        self.conn = None;
                        self.cancel = None;
                    }
                    return Err(e);
                }
            }
        }
    }

    /// Stream the rest of the body to `sink`, returning the byte count.
    fn copy_to(&mut self, sink: &mut dyn Write) -> Result<u64> {
        let mut total = 0u64;
        while self.fill()? {
            let bytes = &self.chunk[self.pos..];
            sink.write_all(bytes)?;
            total = total.saturating_add(bytes.len() as u64);
            self.pos = self.chunk.len();
        }
        Ok(total)
    }

    /// Read the rest of the body into memory, bounded by [`MAX_BODY_BYTES`] like
    /// the buffered path — for the small bodies the streamed paths still have to
    /// hold whole (a redirect's body, a body whose `Content-Encoding` can't be
    /// decoded incrementally).
    fn read_capped(&mut self) -> Result<Vec<u8>> {
        let mut body = Vec::new();
        while self.fill()? {
            let bytes = &self.chunk[self.pos..];
            if body.len() + bytes.len() > MAX_BODY_BYTES {
                return Err(Error::BadResponse("body too large".into()));
            }
            body.extend_from_slice(bytes);
            self.pos = self.chunk.len();
        }
        Ok(body)
    }

    /// Say in the `-v` trace what became of the connection.
    fn trace_disposition(&self, trace: &mut dyn Write) {
        if self.pooled {
            let _ = writeln!(trace, "* Connection kept alive (pooled)");
        } else {
            let _ = writeln!(trace, "* Connection closed");
        }
    }
}

impl Read for H1Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || !self.fill().map_err(error_to_io)? {
            return Ok(0);
        }
        let n = buf.len().min(self.chunk.len() - self.pos);
        buf[..n].copy_from_slice(&self.chunk[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// A response head with its body still on the wire — what [`open_h1_stream`]
/// hands the streamed entry points.
struct H1Opened {
    head: ResponseHead,
    body: H1Stream,
    /// Per-hop timing marks; all `None` on a reused connection (like `send`).
    timing: Timing,
    /// Negotiated TLS parameters, for `https://`.
    tls: Option<TlsInfo>,
}

/// Send `req` over HTTP/1.1 (ALPN unset) and return once the response head has
/// arrived, leaving the body to be streamed off the returned [`H1Stream`].
///
/// Connection handling is `send`'s: a pool-eligible request
/// ([`h1_pool_eligible`]) first tries a warm connection parked under
/// [`pool_key_for`]; one that turns out stale — it failed before any response
/// arrived, in a way [`stale_or_hard`] classifies as the peer having hung up —
/// is retried once on a fresh dial. Past the head nothing is ever replayed.
fn open_h1_stream(req: &Request, trace: &mut dyn Write) -> Result<H1Opened> {
    let https = req.url.scheme == "https";
    // A stale-connection retry reuses the head and opens a fresh body cursor.
    let request_bytes = request_head(req, via_plain_http_proxy(req), trace)?;

    let may_pool = h1_pool_eligible(req);
    if may_pool {
        if let Some((tcp, transport)) = h1_pool_checkout(req) {
            let _ = writeln!(trace, "* Reusing existing connection from pool");
            let cancel = register_cancel(req, &tcp);
            // Every failure of this call precedes the response head, so the
            // "no response had started" condition of the retry rule holds.
            match start_h1_stream(
                H1Socket::Tcp(tcp),
                transport,
                req,
                request_bytes.clone(),
                true,
                cancel,
                trace,
            ) {
                Ok((head, body, tls)) => {
                    return Ok(H1Opened {
                        head,
                        body,
                        timing: Timing::default(),
                        tls,
                    })
                }
                Err(e) if !req.can_replay_body() => return Err(e),
                Err(e) => match stale_or_hard(e) {
                    PooledError::Stale(why) => {
                        let _ =
                            writeln!(trace, "* Pooled connection unusable ({why}); reconnecting");
                        // fall through to a fresh dial
                    }
                    PooledError::Hard(e) => return Err(e),
                },
            }
        }
    }

    let start = std::time::Instant::now();
    let mut timing = Timing::default();
    let (mut socket, cancel) = if req.connector.is_direct() {
        let (tcp, cancel, namelookup) = tcp_connect_cancellable(req, trace)?;
        timing.namelookup = namelookup;
        (H1Socket::Tcp(tcp), cancel)
    } else {
        (H1Socket::Connector(connector_connect(req, trace)?), None)
    };
    let connect = start.elapsed();
    timing.connect = Some(connect);
    timing.pretransfer = Some(connect);
    let transport = if https {
        let engine = core_tls_handshake(socket.stream(), req, trace)?;
        let appconnect = start.elapsed();
        timing.appconnect = Some(appconnect);
        timing.pretransfer = Some(appconnect);
        H1Transport::Tls(Box::new(engine))
    } else {
        H1Transport::Plain
    };
    let (head, body, tls) = start_h1_stream(
        socket,
        transport,
        req,
        request_bytes,
        may_pool,
        cancel,
        trace,
    )?;
    timing.starttransfer = Some(start.elapsed());
    Ok(H1Opened {
        head,
        body,
        timing,
        tls,
    })
}

/// Run the request half of one streamed exchange on an established connection
/// (for TLS: handshake done, peer verified): send `request_bytes`, read up to
/// the response head. `may_pool` says whether the *request* allows the
/// connection to be parked afterwards; the response gets its say here
/// ([`head_is_reusable`]). A response without a body is complete on return, its
/// connection already back in the pool.
fn start_h1_stream(
    mut socket: H1Socket,
    mut transport: H1Transport,
    req: &Request,
    request_bytes: Vec<u8>,
    may_pool: bool,
    cancel: Option<crate::cancel::CancelGuard>,
    trace: &mut dyn Write,
) -> Result<(ResponseHead, H1Stream, Option<TlsInfo>)> {
    let method = effective_method(req);
    let engine = match &mut transport {
        H1Transport::Plain => None,
        H1Transport::Tls(engine) => Some(engine.as_mut()),
    };
    let exchange = begin_exchange(req, request_bytes, socket.stream(), engine)?;
    let (machine, tls) = match transport {
        H1Transport::Plain => (H1Machine::Plain(Box::new(exchange)), None),
        H1Transport::Tls(engine) => {
            let client = crate::proto::tls::TlsClient::new(*engine, exchange);
            let params = client.tls_params();
            let info = TlsInfo {
                version: params.version,
                cipher_suite: params.cipher_suite,
                alpn: params.alpn,
                peer_certificates: params.peer_certificates,
            };
            (H1Machine::Tls(Box::new(client)), Some(info))
        }
    };
    let mut body = H1Stream {
        conn: Some((socket, machine)),
        pump: crate::io::blocking::Pump::new(),
        deadline: req.deadline,
        read_timeout: req.read_timeout,
        chunk: Vec::new(),
        pos: 0,
        done: false,
        pool_key: None,
        close_delimited: false,
        pooled: false,
        cancel,
    };
    let head = loop {
        match body.next_event()? {
            Some(Http1Event::Head(head)) => break head,
            Some(_) => {}
            None => return Err(Error::UnexpectedEof),
        }
    };
    trace_response_head(trace, &head);
    if may_pool && head_is_reusable(&req.method, &head.version, head.status, &head.headers) {
        body.pool_key = Some(pool_key_for(req));
    }
    body.close_delimited = body_is_close_delimited(&method, head.status, &head.headers);
    // A bodiless response (HEAD, 204, 304, `Content-Length: 0`) ends with its
    // head; whatever body bytes came along with the head are taken now too.
    body.absorb_ready();
    Ok((head, body, tls))
}

/// Check a warm HTTP/1.1 connection for `req` out of the pool `send` uses.
fn h1_pool_checkout(req: &Request) -> Option<(TcpStream, H1Transport)> {
    if req.url.scheme == "https" {
        core_pool_checkout_tls(req).map(|(tcp, engine)| (tcp, H1Transport::Tls(Box::new(engine))))
    } else {
        core_pool_checkout_plain(req).map(|tcp| (tcp, H1Transport::Plain))
    }
}

/// Run the TLS handshake of a fresh connection to completion on the sans-IO
/// engine and apply the post-handshake trust policy
/// ([`verify_core_peer_certificates`]: pinning, verify callback, SAN check)
/// *before* any request byte is sent. The returned engine is ready to carry an
/// exchange in a [`TlsClient`](crate::proto::tls::TlsClient), exactly like one
/// checked out of the pool.
fn core_tls_handshake(
    tcp: &mut dyn NetStream,
    req: &Request,
    trace: &mut dyn Write,
) -> Result<crate::pool::CoreTlsEngine> {
    DeadlineStream::with_deadline(tcp, req.deadline, req.read_timeout, |io| {
        handshake_over(io, req, trace)
    })
}

fn handshake_over(
    tcp: &mut dyn NetStream,
    req: &Request,
    trace: &mut dyn Write,
) -> Result<crate::pool::CoreTlsEngine> {
    use crate::proto::tls::TlsEngine;
    if let Some(proxy) = active_proxy(req) {
        connect_tunnel(&mut *tcp, &req.url, proxy, trace)?;
    }
    let mut opts = tls_opts_from(req, &[])?;
    let pins = opts.pinned_spki_sha256.clone();
    let mut engine = crate::tls::build_client_engine(&req.url.host, &mut opts)?;
    let mut out = Vec::new();
    let mut scratch = [0u8; 16 * 1024];
    loop {
        out.clear();
        engine.drain_outgoing(&mut out);
        if !out.is_empty() {
            tcp.write_all(&out)?;
        }
        if !engine.is_handshaking() {
            break;
        }
        match tcp.read(&mut scratch) {
            Ok(0) => return Err(Error::UnexpectedEof),
            Ok(n) => engine.feed_incoming(&scratch[..n])?,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "read timed out",
                )));
            }
            Err(e) => return Err(Error::Io(e)),
        }
    }
    let params = engine.tls_params();
    write_tls_params(
        params.version,
        params.alpn.as_deref(),
        &params.peer_certificates,
        trace,
    );
    verify_core_peer_certificates(&params.peer_certificates, req, &pins)?;
    Ok(engine)
}

/// Buffered fallback for [`Request::send_reader`] on transports that don't
/// expose an incremental reader (a forced HTTP/2 or HTTP/3 preference
/// without a streaming transport): run the normal send path with decompression
/// forced off, then serve the raw body from memory. Redirects, cookies (none
/// here), and HTTP/2/3 are all handled by `send_to`.
fn buffered_body_reader(mut req: Request, trace: &mut dyn Write) -> Result<BodyReader> {
    req.decompress = false;
    let (head, body) = req.send_to(trace, None)?.into_head_body();
    Ok(BodyReader {
        head,
        inner: BodyInner::Buffered(io::Cursor::new(body)),
        _cancel: None,
    })
}

/// Transform `req` into the next-hop request for a `3xx Location` with the given
/// response `status`, applying the redirect rules shared by every HTTP path:
/// resolve + IDN-normalise the target, reject non-HTTP(S) schemes, emit the
/// `* Following redirect to` trace line, drop `Authorization`/`Cookie` (and
/// Basic creds) on a cross-host hop unless `--location-trusted`, set `Referer`
/// for `-e ;auto`, and downgrade to GET (dropping the body + framing headers) a
/// POST on 301/302 and any non-GET/HEAD method on 303, except where
/// `--post30x` opts out for a POST.
fn redirect_request(
    req: Request,
    status: u16,
    location: &str,
    trace: &mut dyn Write,
) -> Result<Request> {
    let mut next_url = crate::url::resolve(&req.url, location)?;
    if next_url.scheme != "http" && next_url.scheme != "https" {
        return Err(Error::UnsupportedScheme(next_url.scheme.clone()));
    }
    next_url.set_idn(req.idn)?;
    let _ = writeln!(
        trace,
        "* Following redirect to {}",
        url_to_string(&next_url)
    );
    let host_changed = next_url.host != req.url.host
        || next_url.port != req.url.port
        || next_url.scheme != req.url.scheme;
    let prev_url = url_to_string(&req.url);

    let mut next = req;
    next.url = next_url;
    if next.auto_referer {
        next.headers
            .retain(|(k, _)| !k.eq_ignore_ascii_case("referer"));
        next.headers.push(("Referer".to_string(), prev_url));
    }
    if host_changed && !next.redirect_trusted {
        next.headers.retain(|(k, _)| {
            !k.eq_ignore_ascii_case("authorization") && !k.eq_ignore_ascii_case("cookie")
        });
        next.basic_auth = None;
    }
    // RFC 9110 §15.4 / curl `Curl_follow`: 301 and 302 only rewrite POST to
    // GET (a PUT/DELETE/PATCH is re-sent as-is); 303 means "see other" and
    // turns every method except GET/HEAD into GET. `--post30x` preserves only
    // a POST, never another method on a 303.
    let is_post = next.method.eq_ignore_ascii_case("POST");
    let keep_post = (301..=303).contains(&status) && next.keep_post[(status - 301) as usize];
    let to_get = match status {
        301 | 302 => is_post && !keep_post,
        303 => {
            !(next.method.eq_ignore_ascii_case("GET")
                || next.method.eq_ignore_ascii_case("HEAD")
                || (is_post && keep_post))
        }
        _ => false,
    };
    if to_get {
        next.method = "GET".to_string();
        next.body = Vec::new();
        next.source = None;
        next.headers.retain(|(k, _)| {
            !k.eq_ignore_ascii_case("content-type")
                && !k.eq_ignore_ascii_case("content-length")
                && !k.eq_ignore_ascii_case("transfer-encoding")
        });
    }
    next.validate_upload()?;
    Ok(next)
}

fn send_plain(req: Request, trace: &mut dyn Write) -> Result<Response> {
    // HTTP/3 runs only over QUIC, which is encrypted by construction, so it
    // has no meaning for a plaintext `http://` URL. `--http3-only` is a hard
    // requirement and must fail; `--http3` is a preference, so we just note it
    // and proceed over HTTP/1.1.
    match req.http_version_pref {
        HttpVersionPref::Http3Only => {
            return Err(Error::UnsupportedScheme(
                "http/3 requires https://, not http://".into(),
            ));
        }
        HttpVersionPref::Http3 => {
            let _ = writeln!(
                trace,
                "* HTTP/3 requested but URL is http://; using HTTP/1.1 (h3 needs https)"
            );
        }
        _ => {}
    }
    // A custom/SOCKS/https-proxy connector handles its own dialing and is not
    // pool-compatible; route it through the boxed HTTP/1.1 path.
    if !req.connector.is_direct() {
        return send_plain_via_connector(req, trace);
    }
    // Cutover P3: the direct (and plain-proxy) HTTP/1.1 transfer now runs on the
    // sans-IO core ([`send_plain_via_core`]) — one engine shared with the async
    // `aio` frontend — instead of the legacy inline read loop. It handles the
    // core connection pool, keep-alive reuse, and stale-socket retry itself.
    send_plain_via_core(&req, trace)
}

/// The plaintext HTTP/1.1 transfer, driven by the sans-IO core
/// ([`crate::proto::http1`] + [`crate::io::blocking`]) instead of the legacy
/// inline `read_head`/`read_body`/`read_chunked` loop. The shared
/// [`request_head`] builds the request headers, [`begin_exchange`] sends
/// any upload, and [`maybe_decode_body`] still applies `Content-Encoding`
/// decoding, so only the wire read/write loop differs.
///
/// This is the live `http://` path as of cutover P3 ([`send_plain`] routes here).
/// A matching warm socket is checked out of the sans-IO core pool
/// ([`crate::pool::core_plain`]) and reused; a pooled socket that the peer has
/// since dropped retries once on a fresh dial. After a reusable response the
/// socket is parked again.
fn send_plain_via_core(req: &Request, trace: &mut dyn Write) -> Result<Response> {
    let may_pool = h1_pool_eligible(req);
    if may_pool {
        if let Some(stream) = core_pool_checkout_plain(req) {
            let _ = writeln!(trace, "* Reusing existing connection from pool");
            let mut started = false;
            match run_plain_core(stream, req, true, None, &mut started, trace) {
                Ok(resp) => return Ok(resp),
                // The server already answered on this socket: it wasn't a
                // stale keep-alive race, and the request may have been acted
                // on, so replaying it (e.g. a POST) is unsafe. Like curl, only
                // retry a reused connection when no response arrived at all.
                Err(e) if started => return Err(e),
                Err(e) if !req.can_replay_body() => return Err(e),
                Err(e) => match stale_or_hard(e) {
                    PooledError::Stale(why) => {
                        let _ =
                            writeln!(trace, "* Pooled connection unusable ({why}); reconnecting");
                        // fall through to a fresh dial
                    }
                    PooledError::Hard(e) => return Err(e),
                },
            }
        }
    }

    let start = std::time::Instant::now();
    let (stream, namelookup) = tcp_connect_inner(req, trace)?;
    let connect = start.elapsed();
    run_plain_core(
        stream,
        req,
        may_pool,
        Some((start, namelookup, connect)),
        &mut false,
        trace,
    )
}

/// Timing markers captured while driving a streaming exchange.
#[derive(Default)]
struct CoreTiming {
    /// Time to the first response byte / head (`starttransfer`).
    starttransfer: Option<Duration>,
}

/// Emit the response head to `trace` in the curl-style `< ` form, matching the
/// legacy [`read_head`] output (status line, each header, terminating blank
/// line) so `-v` traces are identical on the sans-IO path.
fn trace_response_head(trace: &mut dyn Write, head: &ResponseHead) {
    let _ = writeln!(trace, "< {} {} {}", head.version, head.status, head.reason);
    for (k, v) in &head.headers {
        let _ = writeln!(trace, "< {k}: {v}");
    }
    let _ = writeln!(trace, "< ");
}

/// Drive a streaming sans-IO HTTP/1.1 exchange `machine` over `io` to
/// completion, returning the response head, assembled body, and—when `start` is
/// `Some`—the captured [`CoreTiming`] (`starttransfer`, stamped at head
/// arrival). The response
/// head is echoed to `trace` (`< ` lines) as soon as it parses, matching the
/// legacy `-v` output. Shared by the plaintext and TLS core paths; both produce
/// a [`Http1Event`] stream. `started` is set once the response head has
/// arrived, so a caller retrying a pooled connection can tell a stale socket
/// (nothing received) from a failure mid-response (must not be replayed).
fn drive_collect<M, S>(
    machine: &mut M,
    io: &mut S,
    start: Option<std::time::Instant>,
    started: &mut bool,
    trace: &mut dyn Write,
) -> Result<(ResponseHead, Vec<u8>, CoreTiming)>
where
    M: crate::io::Machine<Event = Http1Event>,
    S: crate::net::NetStream + ?Sized,
{
    let mut head: Option<ResponseHead> = None;
    let mut body = Vec::new();
    let mut timing = CoreTiming::default();
    crate::io::blocking::drive_streaming(machine, io, |ev| {
        match ev {
            Http1Event::Head(h) => {
                *started = true;
                // First byte of the response head: time-to-first-byte.
                timing.starttransfer = start.map(|s| s.elapsed());
                trace_response_head(trace, &h);
                head = Some(h);
            }
            Http1Event::Body(chunk) => body.extend_from_slice(&chunk),
            Http1Event::End => {}
            // Streaming mode never emits the buffered one-shot Response.
            Http1Event::Response { .. } => {}
        }
        Ok(())
    })?;
    let head = head.ok_or(Error::UnexpectedEof)?;
    Ok((head, body, timing))
}

/// Run one plaintext HTTP/1.1 exchange over an already-connected `stream` using
/// the sans-IO core, then—if `may_pool` and the response permits keep-alive—park
/// the socket in the core pool for reuse. `timing` carries `(start, namelookup,
/// connect)` for a fresh dial and is `None` when reusing a pooled socket (which,
/// like the legacy pooled path, records no per-hop timing). The shared
/// [`request_head`]/[`maybe_decode_body`] still build the request and decode
/// `Content-Encoding`; only the wire read/write loop is the sans-IO core.
fn run_plain_core(
    mut stream: TcpStream,
    req: &Request,
    may_pool: bool,
    timing: Option<(std::time::Instant, Option<Duration>, Duration)>,
    started: &mut bool,
    trace: &mut dyn Write,
) -> Result<Response> {
    let request_bytes = request_head(req, via_plain_http_proxy(req), trace)?;

    let start = timing.map(|(s, _, _)| s);
    let cancel = register_cancel(req, &stream);
    let mut exchange = begin_exchange(req, request_bytes, &mut stream, None)?;
    let (head, body, core_timing) =
        DeadlineStream::with_deadline(&mut stream, req.deadline, req.read_timeout, |io| {
            drive_collect(&mut exchange, io, start, started, trace)
        })?;
    drop(cancel);

    let wire_len = body.len();
    let _ = writeln!(trace, "* Received {wire_len} body bytes");
    let (headers, body) = maybe_decode_body(head.headers, body, req.decompress, trace)?;
    let mut resp = Response {
        status: head.status,
        reason: head.reason,
        version: head.version,
        headers,
        body,
        tls: None,
        timing: Timing::default(),
        final_url: String::new(),
    };
    if let Some((_, namelookup, connect)) = timing {
        resp.timing.namelookup = namelookup;
        resp.timing.connect = Some(connect);
        resp.timing.pretransfer = Some(connect); // plaintext: no TLS gap before sending
        resp.timing.starttransfer = core_timing.starttransfer;
    }

    if may_pool && response_is_reusable(&req.method, &resp) {
        crate::pool::core_plain()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .release(pool_key_for(req), stream);
        let _ = writeln!(trace, "* Connection kept alive (pooled)");
    } else {
        let _ = writeln!(trace, "* Connection closed");
    }
    Ok(resp)
}

/// HTTPS over the sans-IO core: the HTTP/1.1 exchange is wrapped in the sans-IO
/// [`TlsClient`](crate::proto::tls::TlsClient) machine — the same one the async
/// `aio` frontend uses, so both frontends share one TLS core — and the whole
/// stack (handshake + request + response) is driven over a raw TCP socket by
/// [`crate::io::blocking`]. The engine is built from the Request's full TLS
/// options ([`tls_opts_from`] → [`crate::tls::build_client_engine`]: verify, CA,
/// client cert, ciphers, versions), the post-handshake trust policy (pinning +
/// verify callback + SAN check) is applied by [`verify_core_peer_certificates`],
/// and `TlsInfo` is taken from the negotiated parameters.
///
/// [`send_https`] uses this path for direct HTTPS and HTTP proxy tunnels.
/// A fresh connection is handshaken — and its peer checked
/// against the trust policy — by [`core_tls_handshake`] before the request is
/// written; `appconnect` and `starttransfer` are captured for timing parity.
///
/// When the request's TLS posture is pool-eligible ([`tls_pool_eligible`]) a
/// warm session is checked out of the core TLS pool ([`crate::pool::core_tls`])
/// and reused without a fresh handshake; a stale pooled socket retries once on a
/// fresh dial. After a reusable response the `(socket, engine)` pair is parked
/// again.
#[cfg(feature = "purecrypto-tls")]
fn send_https_via_core(req: &Request, trace: &mut dyn Write) -> Result<Response> {
    // An existing TLS session already has its CONNECT tunnel, if required.
    let may_pool = h1_pool_eligible(req);
    if may_pool {
        if let Some((tcp, engine)) = core_pool_checkout_tls(req) {
            let _ = writeln!(trace, "* Reusing existing TLS connection from pool");
            let mut started = false;
            match run_https_core(tcp, req, Some(engine), true, None, &mut started, trace) {
                Ok(resp) => return Ok(resp),
                // See `send_plain_via_core`: never replay once a response began.
                Err(e) if started => return Err(e),
                Err(e) if !req.can_replay_body() => return Err(e),
                Err(e) => match stale_or_hard(e) {
                    PooledError::Stale(why) => {
                        let _ = writeln!(
                            trace,
                            "* Pooled TLS connection unusable ({why}); reconnecting"
                        );
                        // fall through to a fresh handshake
                    }
                    PooledError::Hard(e) => return Err(e),
                },
            }
        }
    }

    let start = std::time::Instant::now();
    let (tcp, namelookup) = tcp_connect_inner(req, trace)?;
    let connect = start.elapsed();
    run_https_core(
        tcp,
        req,
        None,
        may_pool,
        Some((start, namelookup, connect)),
        &mut false,
        trace,
    )
}

/// Post-handshake server-certificate policy for the sans-IO HTTPS core path,
/// mirroring the legacy [`crate::tls::connect_over_tls`] and the HTTP/3 path:
///
/// 1. **Public-key pinning** (`--pinnedpubkey`) is enforced first and
///    unconditionally — a mismatch fails closed even under `-k` or with a verify
///    callback present.
/// 2. A **caller verify callback**, when set, is the sole trust authority (engine
///    verification was disabled in `build_client_engine` via the
///    `verify && callback.is_none()` rule): its verdict decides, and the SAN
///    check is skipped (the callback owns it).
/// 3. Otherwise, when verifying, a **SAN-required hostname check** (TLS-4): reject
///    a leaf with no Subject Alternative Name (the TLS backend would otherwise
///    fall back to deprecated Common-Name matching).
///
/// `chain` is the peer certificate chain (leaf first, DER) from the completed
/// handshake; `pins` are the parsed SPKI pins.
#[cfg(feature = "purecrypto-tls")]
fn verify_core_peer_certificates(
    chain: &[Vec<u8>],
    req: &Request,
    pins: &[[u8; 32]],
) -> Result<()> {
    // The policy itself is shared with the async (`aio`) https/wss paths.
    crate::tls::verify_peer_chain(
        chain,
        &req.url.host,
        req.verify_tls,
        req.tls_verify_callback.as_ref(),
        pins,
    )
}

/// Run one HTTPS HTTP/1.1 exchange over the sans-IO [`TlsClient`] stack on an
/// already-connected `tcp`. `engine_in` is `Some(..)` to resume a pooled warm
/// session (no handshake) or `None` to build and handshake a fresh engine from
/// the Request's TLS options. On a reusable response and `may_pool`, the
/// `(socket, engine)` pair is parked in the core TLS pool — the caller is
/// responsible for only setting `may_pool` when the request is pool-eligible
/// ([`tls_pool_eligible`]). `timing` carries `(start, namelookup, connect)` for a
/// fresh dial; `None` when reusing a pooled socket. A fresh dial also records
/// `appconnect` (TLS handshake complete) and `starttransfer`.
#[cfg(feature = "purecrypto-tls")]
fn run_https_core(
    mut tcp: TcpStream,
    req: &Request,
    engine_in: Option<crate::pool::CoreTlsEngine>,
    may_pool: bool,
    timing: Option<(std::time::Instant, Option<Duration>, Duration)>,
    started: &mut bool,
    trace: &mut dyn Write,
) -> Result<Response> {
    let cancel = register_cancel(req, &tcp);
    // Resume a warm session, or handshake a fresh engine. Only a fresh
    // handshake has an `appconnect` to time and a post-handshake trust policy
    // (public-key pinning + caller verify callback + SAN-required hostname
    // check) to enforce — `core_tls_handshake` applies it before the request
    // below is written, so a peer that fails it never sees the request. A
    // pooled session was already verified, and is only pooled when
    // pin/callback-free (see `tls_pool_eligible`).
    let start = timing.map(|(s, _, _)| s);
    let mut appconnect = None;
    let mut engine = match engine_in {
        Some(e) => e,
        None => {
            let engine = core_tls_handshake(&mut tcp, req, trace)?;
            appconnect = start.map(|s| s.elapsed());
            engine
        }
    };
    let request_bytes = request_head(req, false, trace)?;
    let method = effective_method(req);
    let exchange = begin_exchange(req, request_bytes, &mut tcp, Some(&mut engine))?;
    let mut tls = crate::proto::tls::TlsClient::new(engine, exchange);
    let (head, body, core_timing) =
        DeadlineStream::with_deadline(&mut tcp, req.deadline, req.read_timeout, |io| {
            drive_collect(&mut tls, io, start, started, trace)
        })?;
    drop(cancel);
    let params = tls.tls_params();
    // TLS-1 (as in the legacy `read_body`): a body framed by the connection
    // close is only complete if that close was authenticated with
    // `close_notify`; a bare TCP FIN/RST may be an attacker truncating it.
    if body_is_close_delimited(&method, head.status, &head.headers) && !tls.received_close_notify()
    {
        return Err(Error::UnexpectedEof);
    }
    let engine = tls.into_engine();

    let wire_len = body.len();
    let _ = writeln!(trace, "* Received {wire_len} body bytes");
    let (headers, body) = maybe_decode_body(head.headers, body, req.decompress, trace)?;
    let mut resp = Response {
        status: head.status,
        reason: head.reason,
        version: head.version,
        headers,
        body,
        tls: Some(TlsInfo {
            version: params.version,
            cipher_suite: params.cipher_suite,
            alpn: params.alpn,
            peer_certificates: params.peer_certificates,
        }),
        timing: Timing::default(),
        final_url: String::new(),
    };
    if let Some((_, namelookup, connect)) = timing {
        resp.timing.namelookup = namelookup;
        resp.timing.connect = Some(connect);
        resp.timing.appconnect = appconnect;
        // The request goes out right after the TLS handshake, so pretransfer is
        // appconnect (fresh) — or, on a reused session, the connect mark.
        resp.timing.pretransfer = appconnect.or(Some(connect));
        resp.timing.starttransfer = core_timing.starttransfer;
    }

    // Park the warm session for reuse. The caller sets `may_pool` only for
    // pool-eligible requests (verify on, no custom CA/cert/pins/ciphers).
    if may_pool && response_is_reusable(&req.method, &resp) {
        crate::pool::core_tls()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .release(pool_key_for(req), (tcp, engine));
        let _ = writeln!(trace, "* TLS connection kept alive (pooled)");
    } else {
        let _ = writeln!(trace, "* Connection closed");
    }
    Ok(resp)
}

/// Dial the origin through `req.connector` and return a configured boxed
/// stream. The connector establishes a transparent pipe to `host:port`
/// (via SOCKS or `CONNECT`), so the caller then speaks origin-form HTTP.
fn connector_connect(req: &Request, trace: &mut dyn Write) -> Result<Box<dyn NetStream>> {
    let _ = writeln!(
        trace,
        "*   Connecting to {}:{} via {:?}",
        req.url.host, req.url.port, req.connector
    );
    let timeout = crate::net::op_timeout(req.deadline, req.connect_timeout)?;
    let stream = req
        .connector
        .connect(&req.url.host, req.url.port, timeout)?;
    let stream = DeadlineStream::wrap(stream, req.deadline);
    stream.set_read_timeout(req.read_timeout)?;
    stream.set_write_timeout(req.read_timeout)?;
    Ok(stream)
}

/// HTTP/1.1 over a caller-supplied / proxy connector (plaintext target). No
/// pooling; the connector tunnels straight to the origin so we use origin-form.
fn send_plain_via_connector(req: Request, trace: &mut dyn Write) -> Result<Response> {
    let stream = connector_connect(&req, trace)?;
    let mut bufrd = BufReader::new(stream);
    write_request(bufrd.get_mut(), &req, false, trace)?;
    read_response(&mut bufrd, &req.method, req.decompress, trace)
}

/// HTTPS over a caller-supplied / proxy connector. The connector yields a pipe
/// to the origin; we run the origin's TLS handshake over it, then HTTP/1.1.
/// `--http2`/`--http3` "only" preferences are rejected (not yet supported on
/// this path).
fn send_https_via_connector(req: Request, trace: &mut dyn Write) -> Result<Response> {
    match req.http_version_pref {
        HttpVersionPref::Http2Only => {
            return Err(Error::UnsupportedScheme(
                "HTTP/2 (--http2) over a custom connector or SOCKS/HTTPS proxy is not supported"
                    .into(),
            ));
        }
        HttpVersionPref::Http3Only => {
            return Err(Error::UnsupportedScheme(
                "HTTP/3 (--http3-only) over a custom connector or SOCKS/HTTPS proxy is not supported"
                    .into(),
            ));
        }
        _ => {}
    }
    let stream = connector_connect(&req, trace)?;
    let opts = tls_opts_from(&req, &[])?;
    let tls = crate::tls::connect_over_tls(stream, &req.url.host, opts)?;
    write_tls_info(&tls, trace);
    let mut bufrd = BufReader::new(tls);
    write_request(bufrd.get_mut(), &req, false, trace)?;
    read_response(&mut bufrd, &req.method, req.decompress, trace)
}

/// Why a request attempt over a pooled connection failed. `Stale` means the
/// peer probably killed it under us, and the caller should silently retry on
/// a fresh socket. `Hard` is anything else (TLS verification failure, body
/// too large, malformed response, …) and propagates as-is.
enum PooledError {
    Stale(String),
    Hard(Error),
}

fn stale_or_hard(e: Error) -> PooledError {
    // The kinds of failure that mean "the server hung up on the parked
    // socket": EOF on the first read, a connection-reset, a broken pipe on
    // write. Everything else (TLS state errors, bad responses, …) is a real
    // error and the caller must not retry.
    match &e {
        Error::UnexpectedEof => PooledError::Stale("connection closed by peer".into()),
        Error::Io(io_err) => match io_err.kind() {
            io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected => PooledError::Stale(io_err.to_string()),
            _ => PooledError::Hard(e),
        },
        _ => PooledError::Hard(e),
    }
}

/// Compute the dial-target discriminator for the pool key from the
/// `--connect-to` and `--resolve` overrides that would steer this request's
/// physical dial. Returns `None` when neither override touches the URL's
/// (host,port) — the common case — so default requests pool together exactly
/// as before. Mirrors the dial logic in [`tcp_connect_inner`]:
///
/// * `--connect-to` remaps host:port — fold the remapped endpoint in.
/// * `--resolve` pins an IP for the (post-connect-to) host:port — fold the IP
///   (as a host string) in, so two requests pinning different IPs never share.
///
/// Keeping the Host/SNI as the URL's is unaffected; this only discriminates
/// *which backend* a parked socket is physically connected to.
fn effective_dial_target(
    connect_to: &[(String, u16, String, u16)],
    resolve: &[(String, u16, std::net::IpAddr)],
    host: &str,
    port: u16,
) -> Option<(String, u16)> {
    let (dial_host, dial_port) = apply_connect_to(connect_to, host, port);
    let remapped = dial_host != host || dial_port != port;
    // --resolve pins a fixed IP for the (post-connect-to) host:port.
    let pinned_ip = resolve
        .iter()
        .find(|(h, p, _)| *p == dial_port && h.eq_ignore_ascii_case(&dial_host))
        .map(|(_, _, ip)| *ip);
    match pinned_ip {
        // A pinned IP fully determines the backend; key on the literal IP so
        // two requests pinning different IPs for the same authority never
        // share a socket.
        Some(ip) => Some((ip.to_string(), dial_port)),
        None if remapped => Some((dial_host, dial_port)),
        None => None,
    }
}

pub(crate) fn pool_key_for(req: &Request) -> crate::pool::Key {
    let u = &req.url;
    let proxy = active_proxy(req);
    // Match tcp_connect_inner: --connect-to only remaps a direct dial,
    // while --resolve pins the actual next hop in either case.
    let effective_target = match proxy {
        Some(p) => effective_dial_target(&[], &req.resolve, &p.host, p.port),
        None => effective_dial_target(&req.connect_to, &req.resolve, &u.host, u.port),
    };
    crate::pool::Key {
        scheme: u.scheme.clone(),
        host: u.host.clone(),
        port: u.port,
        effective_target,
        proxy: proxy.map(Into::into),
        partition: req.partition_key.clone(),
    }
}

/// Check out a warm plaintext socket for the sans-IO core path, if one is parked.
fn core_pool_checkout_plain(req: &Request) -> Option<TcpStream> {
    let tcp = crate::pool::core_plain()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .checkout(&pool_key_for(req))?;
    adopt_pooled_socket(req, &tcp).then_some(tcp)
}

/// Give a socket checked out of the pool this request's I/O timeouts: it still
/// carries those of the request that parked it. `false` (drop the socket, dial
/// fresh) if they can't be applied.
fn adopt_pooled_socket(req: &Request, tcp: &TcpStream) -> bool {
    tcp.set_read_timeout(req.read_timeout).is_ok()
        && tcp.set_write_timeout(req.read_timeout).is_ok()
}

/// Only the built-in TCP path pools. An explicit Proxy-Authorization header
/// could name an identity other than the one in the proxy configuration.
fn h1_pool_eligible(req: &Request) -> bool {
    req.connector.is_direct()
        && !connection_close(&req.headers)
        && !req
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("proxy-authorization"))
        && (req.url.scheme != "https" || tls_pool_eligible(req))
}

/// Check out a warm TLS session (socket + engine) for the sans-IO core path.
/// Only pool-eligible requests ([`tls_pool_eligible`]) may reuse a session.
#[cfg(feature = "purecrypto-tls")]
fn core_pool_checkout_tls(req: &Request) -> Option<crate::pool::CoreTlsConn> {
    if !tls_pool_eligible(req) {
        return None;
    }
    let (tcp, engine) = crate::pool::core_tls()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .checkout(&pool_key_for(req))?;
    adopt_pooled_socket(req, &tcp).then_some((tcp, engine))
}

/// True iff this request's TLS posture matches what a pooled socket can be
/// safely shared with. A connection made with verification off (`-k`), against
/// a custom CA bundle (`--cacert`)/directory (`--capath`), with a client
/// certificate (`-E`), or with public-key pinning (`--pinnedpubkey`) must NEVER
/// be handed to a later differently-configured request to the same host:port —
/// that would silently downgrade the second request's trust decision (MITM) or
/// reuse the wrong client identity.
///
/// A caller verify callback ([`Request::tls_verify_callback`]) disables engine
/// verification in favour of the callback's verdict, and TLS version bounds
/// (`--tlsv1.x`/`--tls-max`) constrain the negotiated protocol — neither
/// holds for a session made under different settings, and a reused session
/// skips the post-handshake checks entirely, so both disqualify pooling too.
/// HTTP proxy tunnels have their own pool keys. Custom connectors cannot
/// share the built-in TCP pool.
///
/// This is the single TLS-posture gate for every pool (HTTP/1.1 here and the
/// HTTP/2 connection pool); pair it with [`pool_key_for`], which separates
/// `--connect-to`/`--resolve` dial targets and partitions.
pub(crate) fn tls_pool_eligible(req: &Request) -> bool {
    req.verify_tls
        && req.ca_bundle.is_none()
        && req.ca_path.is_none()
        && req.client_cert.is_none()
        && req.client_key.is_none()
        && req.pinned_pubkey.is_none()
        && req.crl_file.is_none()
        && req.ciphers.is_none()
        && req.tls13_ciphers.is_none()
        && req.tls_verify_callback.is_none()
        && req.tls_min.is_none()
        && req.tls_max.is_none()
        && req.connector.is_direct()
}

fn connection_close(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(k, v)| {
        (k.eq_ignore_ascii_case("connection") || k.eq_ignore_ascii_case("proxy-connection"))
            && v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
    })
}

/// Server-side keep-alive eligibility. Caller must also have read the body
/// to completion (true here by construction — `read_response` either returns
/// the whole body or returns `Err`). HTTP/1.0 servers need an explicit
/// `Connection: keep-alive`; HTTP/1.1 servers default to keep-alive and need
/// `Connection: close` to opt out. Close-delimited bodies are never reusable
/// because by definition the server has already closed the connection. The
/// request method is needed to disambiguate "no body framing because HEAD"
/// (reusable) from "no body framing because the server intends to close"
/// (not reusable).
fn response_is_reusable(method: &str, resp: &Response) -> bool {
    head_is_reusable(method, &resp.version, resp.status, &resp.headers)
}

/// [`response_is_reusable`] on the parts of a response head, for the streamed
/// paths, which decide before the body is read (and then pool only once it has
/// been read to the end of its framing).
fn head_is_reusable(
    method: &str,
    version: &str,
    status: u16,
    headers: &[(String, String)],
) -> bool {
    // Interim heads are skipped by the parser, so a 1xx here is `101 Switching
    // Protocols`: the connection now speaks another protocol and is never
    // reusable for HTTP/1.1.
    if (100..200).contains(&status) {
        return false;
    }
    if connection_close(headers) {
        return false;
    }
    let has_framing = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("content-length")
            || (k.eq_ignore_ascii_case("transfer-encoding") && v.eq_ignore_ascii_case("chunked"))
    });
    let no_body_allowed = method.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304;
    if !has_framing && !no_body_allowed {
        // Close-delimited body: server signalled end-of-message by closing.
        return false;
    }
    if version == "HTTP/1.1" {
        true
    } else {
        // HTTP/1.0 — must see explicit keep-alive.
        headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("connection")
                && v.split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("keep-alive"))
        })
    }
}

/// The HTTP proxy actually used on this hop, after the bypass decision.
pub(crate) fn active_proxy(req: &Request) -> Option<&ProxyConfig> {
    req.proxy
        .as_ref()
        .filter(|_| req.connector.is_direct() && !proxy_bypassed(req))
}

/// True iff this request is going to a plain-`http://` target via a proxy
/// and is NOT in the no-proxy bypass set. Such requests must use the
/// absolute-form request line per RFC 9112 §3.2.2 and carry an optional
/// `Proxy-Authorization:` header. HTTPS-via-proxy doesn't qualify because
/// the proxy only sees a `CONNECT` tunnel; the request inside is normal.
pub(crate) fn via_plain_http_proxy(req: &Request) -> bool {
    req.url.scheme == "http" && active_proxy(req).is_some()
}

/// True iff `req.url.host` matches any entry of `req.no_proxy`, with curl's
/// `NO_PROXY` semantics (`*`, host-suffix match, exact IP or CIDR for IP
/// hosts) — see `crate::net::no_proxy_matches`.
pub(crate) fn proxy_bypassed(req: &Request) -> bool {
    crate::net::no_proxy_matches(req.no_proxy.iter().map(String::as_str), &req.url.host)
}

/// The method to put on the wire: the caller's verbatim string when
/// [`Request::keep_method_case`] is set, else upper-cased (the default).
pub(crate) fn effective_method(req: &Request) -> String {
    if req.keep_method_case {
        req.method.clone()
    } else {
        req.method.to_ascii_uppercase()
    }
}

/// Compute the base64 token to send in `Authorization: Basic <token>`,
/// preferring the explicit credentials set via [`Request::basic_auth`] over
/// any `user:pass@` userinfo in the URL (RFC 7617). Returns `None` if
/// neither source is set or if the explicit pair is empty.
pub(crate) fn effective_basic_auth(req: &Request) -> Option<String> {
    let (user, pass) = match &req.basic_auth {
        Some((u, p)) => (u.as_str(), p.as_str()),
        None => {
            let info = req.url.userinfo.as_deref()?;
            info.split_once(':').unwrap_or((info, ""))
        }
    };
    if user.is_empty() && pass.is_empty() {
        return None;
    }
    let combined = format!("{user}:{pass}");
    Some(crate::websocket::base64_encode(combined.as_bytes()))
}

impl Request {
    /// This request's TLS flags as backend-neutral [`crate::tls::TlsSettings`].
    pub(crate) fn tls_settings(&self) -> crate::tls::TlsSettings {
        crate::tls::TlsSettings {
            verify: self.verify_tls,
            ca_bundle: self.ca_bundle.clone(),
            ca_path: self.ca_path.clone(),
            client_cert: self.client_cert.clone(),
            client_key: self.client_key.clone(),
            client_key_pass: self.client_key_pass.clone(),
            cert_is_der: self.cert_is_der,
            key_is_der: self.key_is_der,
            pinned_pubkey: self.pinned_pubkey.clone(),
            crl_file: self.crl_file.clone(),
            ciphers: self.ciphers.clone(),
            tls13_ciphers: self.tls13_ciphers.clone(),
            min_version: self.tls_min,
            max_version: self.tls_max,
            verify_callback: self.tls_verify_callback.clone(),
        }
    }

    /// Apply non-HTTP [`crate::tls::TlsSettings`] (from a `Client`) to this
    /// request, so HTTP legs of a `Client` transfer honour the same TLS flags.
    pub(crate) fn with_tls_settings(mut self, t: &crate::tls::TlsSettings) -> Self {
        self.verify_tls = t.verify;
        self.ca_bundle = t.ca_bundle.clone();
        self.ca_path = t.ca_path.clone();
        self.client_cert = t.client_cert.clone();
        self.client_key = t.client_key.clone();
        self.client_key_pass = t.client_key_pass.clone();
        self.cert_is_der = t.cert_is_der;
        self.key_is_der = t.key_is_der;
        self.pinned_pubkey = t.pinned_pubkey.clone();
        self.crl_file = t.crl_file.clone();
        self.ciphers = t.ciphers.clone();
        self.tls13_ciphers = t.tls13_ciphers.clone();
        self.tls_min = t.min_version;
        self.tls_max = t.max_version;
        if t.verify_callback.is_some() {
            self.tls_verify_callback = t.verify_callback.clone();
        }
        self
    }
}

/// Build a [`crate::tls::TlsOpts`] from a [`Request`]'s flags, loading the
/// CA bundle from disk if `--cacert` was set.
pub(crate) fn tls_opts_from(req: &Request, alpn: &[&[u8]]) -> Result<crate::tls::TlsOpts> {
    req.tls_settings().to_opts(alpn)
}

/// Decide whether an error from the HTTP/3 (QUIC) path should trigger a
/// fallback to HTTP/2/HTTP/1.1 under `--http3`.
///
/// Transport-level failures — UDP egress blocked, the QUIC handshake never
/// completing, version negotiation, timeouts, a connection torn down before a
/// response — mean HTTP/3 simply isn't usable here, so we retry over TCP.
/// Anything else (a malformed-but-real response decoded over an established
/// QUIC connection) is propagated: the server *was* reached over h3, so
/// silently re-issuing over h2 could mask a genuine protocol bug. Note that a
/// real HTTP response with a 4xx/5xx status is `Ok(Response)`, not an error,
/// and never reaches this function.
///
/// Re-sending is only safe when the server can't have acted on the request.
/// Failures that happen before any request byte leaves (configuration, client
/// build, stream open) or that the server declares unprocessed (GOAWAY, `http3:
/// peer closed`) always fall back. A transport failure that may strike after
/// the request was (partly) sent — I/O, a torn-down connection, a stream
/// read/write error — falls back only for an idempotent `method` (RFC 9110
/// §9.2.2), so a POST whose upload died mid-way is not silently replayed.
pub(crate) fn h3_should_fall_back(e: &Error, method: &str) -> bool {
    let idempotent = ["GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE"]
        .iter()
        .any(|m| method.eq_ignore_ascii_case(m));
    match e {
        // I/O = UDP socket / connect / timeout failures — possibly after the
        // request went out.
        Error::Io(_) => idempotent,
        // `http3::send` rejects non-`https://` URLs and unresolvable hosts up
        // front; those are configuration issues we can retry over TCP.
        Error::UnsupportedScheme(_) | Error::InvalidUrl(_) => true,
        // The QUIC/HTTP3 layer tags its own connection-establishment errors
        // with an `http3:` prefix. Treat the handshake/connection ones as
        // transport failures; leave mid-response decode failures to propagate.
        Error::BadResponse(m) => {
            // Nothing sent yet, or the peer said it didn't process it.
            let unsent = m.starts_with("http3: peer closed")
                || m.starts_with("http3: build client")
                || m.starts_with("http3: open_bidi")
                || m.starts_with("http3: open_uni");
            // Transport failures that may follow a (partial) send.
            let ambiguous = m.starts_with("http3: connection closed")
                // `feed` is the QUIC datagram-ingest step: a decode failure here
                // means we couldn't parse the peer's packets (version/transport
                // mismatch) — a transport failure.
                || m.starts_with("http3: feed")
                // stream read/write errors before any response bytes arrived are
                // likewise a torn-down connection, not a real HTTP response.
                || m.starts_with("http3: stream read")
                || m.starts_with("http3: stream write")
                || m.starts_with("http3: stream finish");
            unsent || (ambiguous && idempotent)
        }
        _ => false,
    }
}

/// Issue several HTTP/2 requests **concurrently over a single connection**
/// using true stream multiplexing, returning one result per request in input
/// order.
///
/// This is the library entry point for HTTP/2 concurrent multiplexing. All
/// requests must target the **same `https://` origin** (scheme/host/port);
/// the batch opens one connection and drives every request's stream together
/// in a single interleaved frame loop, so a slow body or response on one
/// stream does not stall the others. See [`crate::http2::send_multiplexed`]
/// for the full contract, including the graceful fallbacks: a mixed-origin /
/// non-https / non-pool-eligible batch (or a server that won't negotiate
/// `h2`) is issued sequentially instead, still returning correct, in-order
/// results.
///
/// Redirects and cookies are **not** applied here — this is raw protocol
/// dispatch over one connection, intended for callers that want to fan out
/// independent requests to one host. For the redirect/cookie-aware single
/// request path, use [`Request::send`] and friends.
///
/// ```no_run
/// // Fan 100 GETs to one host over a single multiplexed HTTP/2 connection.
/// let reqs: Vec<_> = (0..100)
///     .map(|i| rsurl::Request::get(&format!("https://api.example.com/items/{i}")).unwrap())
///     .collect();
/// for r in rsurl::send_multiplexed(reqs) {
///     if let Ok(resp) = r { let _ = resp.status; }
/// }
/// ```
///
/// Use [`send_multiplexed_traced`] to capture the `-v`-style protocol trace.
pub fn send_multiplexed(reqs: Vec<Request>) -> Vec<Result<Response>> {
    send_multiplexed_traced(reqs, &mut std::io::sink())
}

/// As [`send_multiplexed`], but writes the protocol trace (the `-v` `* > <`
/// lines, interleaved per stream) to `trace`. Pass `&mut std::io::sink()` for
/// no trace — or just call [`send_multiplexed`].
pub fn send_multiplexed_traced(reqs: Vec<Request>, trace: &mut dyn Write) -> Vec<Result<Response>> {
    // Apply the priority hint as issuance order: stable-sort indices by
    // priority (High first), issue in that order, then restore the caller's
    // input order in the returned results.
    let mut idx: Vec<usize> = (0..reqs.len()).collect();
    idx.sort_by_key(|&i| reqs[i].priority.rank());
    let already_in_order = idx.iter().enumerate().all(|(k, &i)| k == i);
    if already_in_order {
        return crate::http2::send_multiplexed(reqs, trace);
    }
    let mut slots: Vec<Option<Request>> = reqs.into_iter().map(Some).collect();
    let ordered: Vec<Request> = idx.iter().map(|&i| slots[i].take().unwrap()).collect();
    let results = crate::http2::send_multiplexed(ordered, trace);
    let mut out: Vec<Option<Result<Response>>> = (0..idx.len()).map(|_| None).collect();
    for (k, r) in results.into_iter().enumerate() {
        out[idx[k]] = Some(r);
    }
    out.into_iter()
        .map(|o| o.expect("each slot filled"))
        .collect()
}

fn send_https(req: Request, trace: &mut dyn Write) -> Result<Response> {
    // A custom/SOCKS/https-proxy connector dials the origin itself; HTTP/2 and
    // HTTP/3 do their own direct connect and aren't wired to it yet, so we
    // route the connector through the boxed HTTP/1.1 path.
    if !req.connector.is_direct() {
        return send_https_via_connector(req, trace);
    }
    // HTTP version routing:
    //
    // * `Http2Only`: dispatch to the HTTP/2 backend; its `Error::H2NotNegotiated`
    //   bubbles up unchanged so the caller sees the hard failure.
    // * `Auto`: try HTTP/2 first (it offers ALPN "h2"); if the server didn't
    //   select h2, [`crate::http2::send`] returns `Error::H2NotNegotiated`,
    //   which we intercept and retry over HTTP/1.1 on a fresh connection.
    //   This is the same behaviour curl gives you by default — h2 if both
    //   ends support it, http/1.1 otherwise.
    // * `Http11Only`: skip h2 entirely and do not offer ALPN.
    // * `Http3Only` / `Http3`: dispatched on the separate QUIC/UDP path
    //   (`crate::http3::send`) before any TCP work. `Http3Only` returns the
    //   result verbatim; `Http3` falls back to the `Auto` path on a
    //   transport failure.
    // HTTP/3 is attempted first when requested. `Http3Only` returns whatever
    // the QUIC path produces. `Http3` returns a success or a non-transport
    // error verbatim, but on a transport failure it falls through to the
    // `Auto` h2/http1.1 logic below.
    let h3_blocker = h3_route_blocker(&req);
    match req.http_version_pref {
        HttpVersionPref::Http3Only => {
            if let Some(why) = h3_blocker {
                return Err(Error::UnsupportedScheme(format!(
                    "HTTP/3 (--http3-only) is not supported {why}"
                )));
            }
            let _ = writeln!(trace, "* Trying HTTP/3 (QUIC), required (--http3-only)");
            return crate::http3::send(req, trace);
        }
        HttpVersionPref::Http3 if h3_blocker.is_some() => {
            let _ = writeln!(
                trace,
                "* HTTP/3 skipped ({}); using HTTP/2/1.1",
                h3_blocker.unwrap_or_default()
            );
        }
        HttpVersionPref::Http3 => {
            let _ = writeln!(trace, "* Trying HTTP/3 (QUIC)...");
            match crate::http3::send(req.clone(), trace) {
                Ok(resp) => return Ok(resp),
                Err(e) if req.can_replay_body() && h3_should_fall_back(&e, &req.method) => {
                    let _ = writeln!(trace, "* HTTP/3 failed ({e}), falling back to HTTP/2/1.1");
                    // Fall through to the Auto path (h2, then http/1.1).
                }
                Err(e) => return Err(e),
            }
        }
        _ => {}
    }

    match req.http_version_pref {
        HttpVersionPref::Http2Only => {
            let _ = writeln!(trace, "* HTTP/2 required (--http2)");
            return crate::http2::send(req, trace);
        }
        HttpVersionPref::Auto | HttpVersionPref::Http3 if crate::http2::prefers_h1(&req) => {}
        HttpVersionPref::Auto | HttpVersionPref::Http3 => {
            let _ = writeln!(trace, "* Trying HTTP/2 via ALPN (h2)");
            match crate::http2::send(req.clone(), trace) {
                Ok(resp) => return Ok(resp),
                Err(Error::H2NotNegotiated) => {
                    let _ = writeln!(
                        trace,
                        "* ALPN: server did not select h2, falling back to HTTP/1.1"
                    );
                }
                Err(e) => return Err(e),
            }
        }
        HttpVersionPref::Http11Only => {
            let _ = writeln!(trace, "* HTTP/1.1 forced (--http1.1)");
        }
        // `Http3Only` always returns from the first match above; it can never
        // reach this point.
        HttpVersionPref::Http3Only => unreachable!("Http3Only handled above"),
    }

    // HTTP/1.1 path (Auto fallback, Http3 fallback, or Http11Only). ALPN is not offered so
    // the cert-only handshake doesn't change behaviour for h2-only servers
    // (those would have been satisfied by the h2 attempt above).
    send_https_via_core(&req, trace)
}

/// Why HTTP/3 can't carry `req` as configured, or `None` when it can. The QUIC
/// path dials the origin itself over UDP, so it can't traverse an HTTP proxy —
/// using it would silently bypass the proxy. `--http3` then falls back to TCP;
/// `--http3-only` fails. (`--resolve`/`--connect-to` are fine: the QUIC dial
/// applies them, see `http3::dial_addr`. A custom/SOCKS connector never gets
/// here — [`send_https`] routes it to the connector path first.)
fn h3_route_blocker(req: &Request) -> Option<&'static str> {
    if active_proxy(req).is_some() {
        return Some("through an HTTP proxy");
    }
    None
}

/// Apply `--connect-to` remapping to a dial target. An empty from-host or a
/// zero from-port matches any. An empty to-host / zero to-port keeps the
/// original. First match wins.
pub(crate) fn apply_connect_to(
    rules: &[(String, u16, String, u16)],
    host: &str,
    port: u16,
) -> (String, u16) {
    for (fh, fp, th, tp) in rules {
        let host_ok = fh.is_empty() || fh.eq_ignore_ascii_case(host);
        let port_ok = *fp == 0 || *fp == port;
        if host_ok && port_ok {
            let new_host = if th.is_empty() { host } else { th.as_str() };
            let new_port = if *tp == 0 { port } else { *tp };
            return (new_host.to_string(), new_port);
        }
    }
    (host.to_string(), port)
}

/// Resolve `host:port`, honoring `--resolve` overrides and the `-4`/`-6`
/// address-family preference, returning the candidate addresses and — when an
/// actual DNS lookup ran — how long it took (for `Timing::namelookup`). A
/// static `--resolve` pin reports `None` (no lookup happened).
fn resolve_target(
    host: &str,
    port: u16,
    req: &Request,
) -> Result<(Vec<std::net::SocketAddr>, Option<Duration>)> {
    // --resolve: a fixed address for this host:port wins (no lookup).
    if let Some((_, _, ip)) = req
        .resolve
        .iter()
        .find(|(h, p, _)| *p == port && h.eq_ignore_ascii_case(host))
    {
        return Ok((vec![std::net::SocketAddr::new(*ip, port)], None));
    }
    // Otherwise go through the (pluggable) resolver, timing the lookup. An
    // IPv6 literal is handed over without its URL brackets.
    let started = std::time::Instant::now();
    let addrs = req.resolver.resolve(crate::url::unbracket(host), port)?;
    let dns = started.elapsed();
    // Every candidate of the wanted family, in resolver order, so the dial can
    // fall back past an unreachable address.
    let chosen: Vec<_> = match req.ip_family {
        Some(IpFamily::V4) => addrs.into_iter().filter(|a| a.is_ipv4()).collect(),
        Some(IpFamily::V6) => addrs.into_iter().filter(|a| a.is_ipv6()).collect(),
        None => addrs,
    };
    if chosen.is_empty() {
        return Err(Error::InvalidUrl(match req.ip_family {
            Some(IpFamily::V4) => format!("{host}: no IPv4 address"),
            Some(IpFamily::V6) => format!("{host}: no IPv6 address"),
            None => host.to_string(),
        }));
    }
    Ok((chosen, Some(dns)))
}

/// Dial a TCP connection for `req`. When the request carries a
/// [`crate::CancelToken`], also registers a shutdown hook on it (a cloned socket
/// handle) so a concurrent `cancel()` can unblock a thread parked in a read. The
/// returned guard deregisters the hook when dropped — keep it alive for the
/// socket's lifetime.
pub(crate) fn tcp_connect_cancellable(
    req: &Request,
    trace: &mut dyn Write,
) -> Result<(
    TcpStream,
    Option<crate::cancel::CancelGuard>,
    Option<Duration>,
)> {
    let (stream, namelookup) = tcp_connect_inner(req, trace)?;
    let guard = register_cancel(req, &stream);
    Ok((stream, guard, namelookup))
}

/// Register a hook on the request's [`crate::CancelToken`] (if any) that shuts
/// `stream` down through a cloned handle, unblocking a read parked on it. Keep
/// the guard exactly as long as this request owns the socket.
fn register_cancel(req: &Request, stream: &TcpStream) -> Option<crate::cancel::CancelGuard> {
    let token = req.cancel.as_ref()?;
    let shut = stream.try_clone().ok()?;
    Some(token.register(Box::new(move || {
        let _ = shut.shutdown(std::net::Shutdown::Both);
    })))
}

/// Open a TCP socket pointed at whatever the next-hop endpoint actually
/// is — either the request URL's authority or, when [`Request::proxy`] is
/// in play and the host isn't in the no-proxy list, the proxy itself.
/// Returns the connected socket and, when a DNS lookup ran, its duration.
///
/// For HTTPS-via-proxy requests, the caller is expected to invoke
/// [`connect_tunnel`] on the returned socket before any TLS handshake.
/// This function intentionally stops at "TCP connected" so that the
/// HTTP/1.1 and HTTP/2 paths can share the same tunnel logic.
fn tcp_connect_inner(
    req: &Request,
    trace: &mut dyn Write,
) -> Result<(TcpStream, Option<Duration>)> {
    let proxy = active_proxy(req);
    let (target_host, target_port, via_proxy_label) = match proxy {
        Some(p) => (p.host.as_str(), p.port, true),
        None => (req.url.host.as_str(), req.url.port, false),
    };
    // --connect-to remaps the dial target (not the Host/SNI). Only for the
    // direct (non-proxy) path.
    let (target_host, target_port) = if via_proxy_label {
        (target_host.to_string(), target_port)
    } else {
        apply_connect_to(&req.connect_to, target_host, target_port)
    };
    let (addrs, namelookup) = resolve_target(&target_host, target_port, req)?;
    let _ = writeln!(trace, "*   Trying {}...", addrs[0]);
    let timeout = crate::net::op_timeout(req.deadline, req.connect_timeout)?;
    let stream = crate::net::connect_any(&addrs, timeout)?;
    let peer = stream.peer_addr().unwrap_or(addrs[0]);
    if via_proxy_label {
        let _ = writeln!(
            trace,
            "* Connected to proxy {} ({}) port {}",
            target_host,
            peer.ip(),
            peer.port()
        );
    } else {
        let _ = writeln!(
            trace,
            "* Connected to {} ({}) port {}",
            req.url.host,
            peer.ip(),
            peer.port()
        );
    }
    let idle = crate::net::op_timeout(req.deadline, req.read_timeout)?;
    stream.set_read_timeout(idle)?;
    stream.set_write_timeout(idle)?;
    Ok((stream, namelookup))
}

/// Issue an HTTP/1.1 `CONNECT <host>:<port>` over an already-open TCP
/// socket, parse the response line and headers, and return cleanly if the
/// proxy returned `2xx` — the socket is then a transparent byte pipe to
/// `target`, ready to be wrapped in TLS. A non-2xx response (407 Proxy
/// Authentication Required is the common one) surfaces as
/// [`Error::BadResponse`] so the caller can report it.
///
/// CONNECT responses are headers-only; there's no body. We read the wire
/// byte-by-byte rather than through a [`BufReader`] because any data the
/// server sends after the CRLF/CRLF terminator (typically the first
/// `ClientHello` byte) belongs to the *next* layer, not us — losing it
/// to a BufReader's prefetch would corrupt the TLS handshake.
pub(crate) fn connect_tunnel<S: Read + Write>(
    mut stream: S,
    target: &Url,
    proxy: &ProxyConfig,
    trace: &mut dyn Write,
) -> Result<()> {
    let host_port = format!("{}:{}", uri_host(&target.host), target.port);
    let mut buf = Vec::with_capacity(256);
    write!(&mut buf, "CONNECT {host_port} HTTP/1.1\r\n")?;
    write!(&mut buf, "Host: {host_port}\r\n")?;
    write!(&mut buf, "User-Agent: {DEFAULT_USER_AGENT}\r\n")?;
    write!(&mut buf, "Proxy-Connection: Keep-Alive\r\n")?;
    if let Some((user, pass)) = &proxy.auth {
        let combined = format!("{user}:{pass}");
        let creds = crate::websocket::base64_encode(combined.as_bytes());
        write!(&mut buf, "Proxy-Authorization: Basic {creds}\r\n")?;
    }
    write!(&mut buf, "\r\n")?;

    // Mirror the CONNECT we put on the wire into the trace so `-v` shows
    // it before the TLS handshake noise.
    let head = String::from_utf8_lossy(&buf);
    let head_no_final_crlf = head.strip_suffix("\r\n").unwrap_or(&head);
    for line in head_no_final_crlf.split("\r\n") {
        let _ = writeln!(trace, "> {line}");
    }
    stream.write_all(&buf)?;
    stream.flush()?;

    // Read the response one byte at a time until we see the terminator.
    // Bounded by MAX_HEADER_BYTES so a misbehaving proxy can't blow memory.
    let mut line_buf: Vec<u8> = Vec::with_capacity(128);
    let mut byte = [0u8; 1];
    let mut status_line: Option<String> = None;
    let mut total = 0usize;
    loop {
        if total > MAX_HEADER_BYTES {
            return Err(Error::BadResponse(
                "CONNECT response headers exceed 64 KiB".into(),
            ));
        }
        let n = stream.read(&mut byte)?;
        if n == 0 {
            return Err(Error::UnexpectedEof);
        }
        total += 1;
        line_buf.push(byte[0]);
        if byte[0] == b'\n' {
            let line = line_buf.strip_suffix(b"\n").unwrap_or(&line_buf);
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let trimmed = String::from_utf8_lossy(line);
            let _ = writeln!(trace, "< {trimmed}");
            let blank = trimmed.is_empty();
            if status_line.is_none() {
                status_line = Some(trimmed.into_owned());
            }
            if blank {
                break;
            }
            line_buf.clear();
        }
    }

    let status = status_line.ok_or_else(|| Error::BadResponse("CONNECT: no status line".into()))?;
    let parts: Vec<&str> = status.splitn(3, ' ').collect();
    if parts.len() < 2 {
        return Err(Error::BadResponse(format!(
            "CONNECT: malformed status line {status:?}"
        )));
    }
    let code: u16 = parts[1]
        .parse()
        .map_err(|_| Error::BadResponse(format!("CONNECT: bad status {:?}", parts[1])))?;
    if !(200..300).contains(&code) {
        return Err(Error::BadResponse(format!(
            "CONNECT to {host_port} failed: {status}"
        )));
    }
    let _ = writeln!(trace, "* CONNECT tunnel established to {host_port}");
    Ok(())
}

/// Snapshot the negotiated TLS parameters of a freshly handshaked stream for
/// [`Response::tls`].
pub(crate) fn tls_info_from<S: Read + Write>(tls: &crate::tls::TlsStream<S>) -> TlsInfo {
    TlsInfo {
        version: tls.negotiated_version(),
        cipher_suite: tls.negotiated_cipher_suite(),
        alpn: tls.alpn_selected().map(|p| p.to_vec()),
        peer_certificates: tls.peer_certificates().to_vec(),
    }
}

pub(crate) fn write_tls_info<S: Read + Write>(
    tls: &crate::tls::TlsStream<S>,
    trace: &mut dyn Write,
) {
    write_tls_params(
        tls.negotiated_version(),
        tls.alpn_selected(),
        tls.peer_certificates(),
        trace,
    );
}

/// [`write_tls_info`] on the bare negotiated parameters, for the sans-IO core
/// paths, which hold an engine rather than a [`crate::tls::TlsStream`].
fn write_tls_params(
    version: Option<crate::tls::ProtocolVersion>,
    alpn: Option<&[u8]>,
    certs: &[Vec<u8>],
    trace: &mut dyn Write,
) {
    if let Some(v) = version {
        let _ = writeln!(trace, "* SSL connection using {v:?}");
    }
    match alpn {
        Some(p) => {
            let _ = writeln!(
                trace,
                "* ALPN: server accepted {}",
                String::from_utf8_lossy(p)
            );
        }
        None => {
            let _ = writeln!(trace, "* ALPN: no protocol negotiated");
        }
    }
    let _ = writeln!(trace, "* Server certificate chain: {} cert(s)", certs.len());
    for (i, der) in certs.iter().enumerate() {
        match purecrypto::x509::Certificate::from_der(der.clone()) {
            Ok(cert) => {
                let subject = cert
                    .subject()
                    .ok()
                    .and_then(|d| d.common_name)
                    .unwrap_or_else(|| "?".into());
                let issuer = cert
                    .issuer()
                    .ok()
                    .and_then(|d| d.common_name)
                    .unwrap_or_else(|| "?".into());
                let _ = writeln!(trace, "*  [{i}] subject CN: {subject}");
                let _ = writeln!(trace, "*      issuer  CN: {issuer}");
                if let Ok(v) = cert.validity() {
                    let _ = writeln!(
                        trace,
                        "*      valid: {}  ->  {}",
                        v.not_before.as_str(),
                        v.not_after.as_str()
                    );
                }
            }
            Err(_) => {
                let _ = writeln!(trace, "*  [{i}] (DER unparseable, {} bytes)", der.len());
            }
        }
    }
}

/// True if `name` is a valid HTTP field-name per RFC 7230 `token`: one or more
/// of the `tchar` set (no separators, no controls, no whitespace).
fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// True if `value` carries a byte that would forge a header boundary or NUL.
/// CR and LF anywhere in a value let an attacker splice extra header lines.
fn header_value_has_forbidden(value: &str) -> bool {
    value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

/// Reject a `(name, value)` pair that could not be safely serialised onto the
/// wire — a name outside the RFC 7230 token set, or a name/value carrying
/// CR, LF, or NUL.
pub(crate) fn validate_header(name: &str, value: &str) -> Result<()> {
    if !is_valid_header_name(name) {
        return Err(Error::BadResponse(format!("invalid header name: {name:?}")));
    }
    if header_value_has_forbidden(value) {
        return Err(Error::BadResponse(format!(
            "invalid header value for {name:?}"
        )));
    }
    Ok(())
}

/// The `Host:` header value for `url`: the host, plus `:port` unless it's the
/// scheme's default (RFC 9110 §7.2). An IPv6 literal is bracketed and loses
/// any zone id (`fe80::1%25eth0` → `[fe80::1]`): the zone is meaningful only
/// to the local stack and must not reach the server (RFC 6874 §4, as curl).
pub(crate) fn host_header_value(url: &Url) -> String {
    let host = uri_host(&url.host);
    if (url.scheme == "http" && url.port == 80) || (url.scheme == "https" && url.port == 443) {
        host
    } else {
        format!("{host}:{}", url.port)
    }
}

/// `host` in URI-authority form: IPv6 literals bracketed with the zone id
/// removed; names and IPv4 unchanged. Accepts the host with or without
/// brackets.
fn uri_host(host: &str) -> String {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if !bare.contains(':') {
        return host.to_string();
    }
    let no_zone = bare.split('%').next().unwrap_or(bare);
    format!("[{no_zone}]")
}

/// Reject a request method that carries CR, LF, a space, or any control char —
/// any of which would corrupt the request line / forge an extra line.
pub(crate) fn validate_method(method: &str) -> Result<()> {
    if method.is_empty() || method.bytes().any(|b| b < 0x20 || b == 0x7f || b == b' ') {
        return Err(Error::BadResponse(format!("invalid method: {method:?}")));
    }
    Ok(())
}

/// With a body, send the head and bounded chunks over the established
/// transport before handing the same connection to the response machine.
/// A failed upload drops the socket and cannot leave it in the pool.
fn begin_exchange(
    req: &Request,
    head: Vec<u8>,
    socket: &mut dyn NetStream,
    mut tls: Option<&mut crate::pool::CoreTlsEngine>,
) -> Result<ClientExchange> {
    let method = effective_method(req);
    if req.body_len() == 0 {
        return Ok(ClientExchange::new_streaming(&method, head));
    }
    let upload = req.upload()?;
    DeadlineStream::with_deadline(socket, req.deadline, req.read_timeout, |io| {
        let mut write = |chunk: &[u8]| -> Result<()> {
            if let Some(engine) = tls.as_deref_mut() {
                engine.write_chunk(chunk, io)?;
            } else {
                io.write_all(chunk)?;
            }
            io.flush()?;
            Ok(())
        };
        write(&head)?;
        upload.send_all(write)
    })?;
    Ok(ClientExchange::new_streaming(&method, Vec::new()))
}

/// Connectors that expose the plaintext side of the stream directly.
fn write_request<W: Write>(
    mut w: W,
    req: &Request,
    absolute_form: bool,
    trace: &mut dyn Write,
) -> Result<()> {
    let head = request_head(req, absolute_form, trace)?;
    let upload = req.upload()?;
    w.write_all(&head)?;
    w.flush()?;
    upload.send_all(|bytes| {
        w.write_all(bytes)?;
        w.flush()?;
        Ok(())
    })
}

fn request_head(req: &Request, absolute_form: bool, trace: &mut dyn Write) -> Result<Vec<u8>> {
    // Validate everything that lands on the request line / header block before
    // emitting a single byte, so nothing carrying CR/LF can reach the socket.
    let method = effective_method(req);
    validate_method(&method)?;
    for (k, v) in &req.headers {
        validate_header(k, v)?;
    }

    let host_header = host_header_value(&req.url);
    // In strict mode, only emit the URL-derived Host when the caller didn't set
    // their own — the browser owns the exact header set.
    let caller_set_host = req
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("host"));

    let mut buf = Vec::with_capacity(256);
    // Absolute-form per RFC 9112 §3.2.2: required when sending to a proxy
    // on a plain HTTP connection. Origin-form (`/path`) for everything
    // else (direct connections, and HTTPS-via-proxy because we tunnel).
    if absolute_form {
        // Re-serialise the target as `scheme://host[:port]<path>` so the
        // proxy can route it. Userinfo is omitted — we move it into
        // `Authorization:`/`Proxy-Authorization:` elsewhere.
        let target = format!("{}://{host_header}{}", req.url.scheme, req.url.path);
        write!(&mut buf, "{method} {target} HTTP/1.1\r\n")?;
    } else {
        write!(&mut buf, "{method} {} HTTP/1.1\r\n", req.url.path)?;
    }
    if !(req.strict_headers && caller_set_host) {
        write!(&mut buf, "Host: {host_header}\r\n")?;
    }
    // Proxy-Authorization: Basic ... rides with every request to a plain
    // HTTP proxy. (For HTTPS the credentials went on the CONNECT, not
    // here — origin servers must not see them.)
    if absolute_form {
        if let Some(p) = &req.proxy {
            if let Some((user, pass)) = &p.auth {
                let combined = format!("{user}:{pass}");
                let creds = crate::websocket::base64_encode(combined.as_bytes());
                write!(&mut buf, "Proxy-Authorization: Basic {creds}\r\n")?;
            }
        }
    }

    let mut have_ua = false;
    let mut have_accept = false;
    let mut have_accept_enc = false;
    let mut have_clen = false;
    let mut have_auth = false;
    let mut have_te = false;
    for (k, v) in &req.headers {
        // A bypassed proxy or an established CONNECT tunnel must not send
        // proxy credentials on the request to the origin.
        if !absolute_form && req.proxy.is_some() && k.eq_ignore_ascii_case("proxy-authorization") {
            continue;
        }
        if k.eq_ignore_ascii_case("transfer-encoding") {
            have_te = true;
        }
        if k.eq_ignore_ascii_case("user-agent") {
            have_ua = true;
        }
        if k.eq_ignore_ascii_case("accept") {
            have_accept = true;
        }
        if k.eq_ignore_ascii_case("accept-encoding") {
            have_accept_enc = true;
        }
        if k.eq_ignore_ascii_case("content-length") {
            have_clen = true;
        }
        if k.eq_ignore_ascii_case("authorization") {
            have_auth = true;
        }
        write!(&mut buf, "{k}: {v}\r\n")?;
    }
    // Automatic headers — suppressed in strict mode so the caller's set is sent
    // verbatim. `Content-Length` below is always emitted (wire correctness).
    if !req.strict_headers {
        if !have_auth {
            if let Some(creds) = effective_basic_auth(req) {
                write!(&mut buf, "Authorization: Basic {creds}\r\n")?;
            }
        }
        if !have_ua {
            write!(&mut buf, "User-Agent: {DEFAULT_USER_AGENT}\r\n")?;
        }
        if !have_accept {
            write!(&mut buf, "Accept: */*\r\n")?;
        }
        if !have_accept_enc {
            // Default-on equivalent of curl's `--compressed`: we always know
            // how to decode these on the way back (see `crate::compress`).
            write!(&mut buf, "Accept-Encoding: gzip, deflate\r\n")?;
        }
    }
    // RFC 9110 §8.6: send Content-Length whenever the method gives enclosed
    // content a meaning — including an empty POST/PUT/PATCH (`-d ""`), which
    // curl sends as `Content-Length: 0`. Many servers answer 411 without it.
    let method_takes_body = ["POST", "PUT", "PATCH"]
        .iter()
        .any(|m| method.eq_ignore_ascii_case(m));
    if !have_clen && !have_te && (req.body_len() != 0 || req.source.is_some() || method_takes_body)
    {
        write!(&mut buf, "Content-Length: {}\r\n", req.body_len())?;
    }
    // No explicit `Connection:` header: HTTP/1.1's default is keep-alive,
    // which is what we want for the connection pool. Servers that don't
    // want to keep alive announce it back via `Connection: close` on the
    // response, and we'll honour that in the reuse decision.
    write!(&mut buf, "\r\n")?;

    // Trace what we're about to put on the wire — read straight from `buf`
    // so the trace can't lie about what was sent. Stripping just one trailing
    // `\r\n` leaves the header terminator's blank line, which becomes the
    // closing `> ` line on the trace.
    let head = String::from_utf8_lossy(&buf);
    let head_no_final_crlf = head.strip_suffix("\r\n").unwrap_or(&head);
    for line in head_no_final_crlf.split("\r\n") {
        let _ = writeln!(trace, "> {line}");
    }

    if req.body_len() != 0 {
        let _ = writeln!(trace, "* uploading {} body bytes", req.body_len());
    }
    Ok(buf)
}

/// Read one line (through and including the terminating `\n`) into `buf`,
/// appending to whatever is already there, but refusing to grow the read past
/// `max` bytes without seeing a `\n`. Returns the number of bytes read.
///
/// Unlike [`BufRead::read_line`], which grows its `String` until `\n` or EOF
/// with no in-flight cap, this errors out as soon as `max` bytes have been
/// consumed without a newline. That prevents a malicious or MITM server from
/// streaming an endless newline-free line to exhaust memory (DoS).
///
/// A return of `0` means EOF was hit before any byte was read (same contract as
/// `read_line`). The bytes are appended UTF-8-lossily, matching `read_line`'s
/// behaviour for the well-formed ASCII protocol lines we parse here.
fn read_line_capped<R: BufRead>(r: &mut R, buf: &mut String, max: usize) -> Result<usize> {
    let mut raw: Vec<u8> = Vec::new();
    loop {
        // Cap the amount read in this call by what's left of the budget, plus
        // one byte so a line of exactly `max` data bytes + `\n` still fits.
        let remaining = max.saturating_sub(raw.len());
        let n = r
            .by_ref()
            .take(remaining as u64 + 1)
            .read_until(b'\n', &mut raw)?;
        if n == 0 {
            // EOF.
            break;
        }
        if raw.last() == Some(&b'\n') {
            // Found the line terminator.
            break;
        }
        if raw.len() > max {
            return Err(Error::BadResponse("response line exceeds 64 KiB".into()));
        }
        // Otherwise `take` capped us mid-line but we're still under budget;
        // loop to read more.
    }
    if raw.is_empty() {
        return Ok(0);
    }
    let read = raw.len();
    buf.push_str(&String::from_utf8_lossy(&raw));
    Ok(read)
}

/// Read the final response's status line and header block (up to the blank
/// line), skipping any interim `1xx` heads (`100 Continue`, `103 Early Hints`)
/// as RFC 9110 §15.2 requires. The reader is left positioned at the first body
/// byte.
fn read_head<R: Read>(r: &mut BufReader<R>, trace: &mut dyn Write) -> Result<ResponseHead> {
    for _ in 0..=crate::proto::http1::MAX_INTERIM_RESPONSES {
        let head = read_one_head(r, trace)?;
        if !crate::proto::http1::is_interim_status(head.status) {
            return Ok(head);
        }
    }
    Err(Error::BadResponse(
        "too many interim (1xx) responses".into(),
    ))
}

/// Read a single status line + header block, interim or final.
fn read_one_head<R: Read>(r: &mut BufReader<R>, trace: &mut dyn Write) -> Result<ResponseHead> {
    let mut status_line = String::new();
    let n = read_line_capped(r, &mut status_line, MAX_HEADER_BYTES)?;
    if n == 0 {
        return Err(Error::UnexpectedEof);
    }
    let trimmed_status = status_line.trim_end_matches(['\r', '\n']);
    let _ = writeln!(trace, "< {trimmed_status}");
    let (version, status, reason) = parse_status_line(trimmed_status)?;

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut header_bytes = 0usize;
    loop {
        let mut line = String::new();
        let n = read_line_capped(r, &mut line, MAX_HEADER_BYTES)?;
        if n == 0 {
            return Err(Error::UnexpectedEof);
        }
        header_bytes += n;
        if header_bytes > MAX_HEADER_BYTES {
            return Err(Error::BadResponse("headers exceed 64 KiB".into()));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let _ = writeln!(trace, "< {trimmed}");
        if trimmed.is_empty() {
            break;
        }
        push_header_line(&mut headers, trimmed)?;
    }
    Ok(ResponseHead {
        version,
        status,
        reason,
        headers,
    })
}

/// Parse one response header line (EOL already stripped) onto `headers`.
///
/// A line starting with SP/HTAB is an obsolete line fold (`obs-fold`): RFC 9112
/// §5.2 says a user agent must replace it (and the preceding CRLF) with a
/// single space, joining it to the previous field's value — curl does the same.
/// A fold with no preceding field, or a line without a colon, is malformed.
pub(crate) fn push_header_line(headers: &mut Vec<(String, String)>, line: &str) -> Result<()> {
    if line.starts_with([' ', '\t']) {
        let Some((_, prev)) = headers.last_mut() else {
            return Err(Error::BadResponse(format!(
                "folded header line with no field to continue: {line:?}"
            )));
        };
        let cont = line.trim();
        if !cont.is_empty() {
            if !prev.is_empty() {
                prev.push(' ');
            }
            prev.push_str(cont);
        }
        return Ok(());
    }
    let (k, v) = line
        .split_once(':')
        .ok_or_else(|| Error::BadResponse(format!("malformed header line: {line:?}")))?;
    headers.push((k.trim().to_string(), v.trim().to_string()));
    Ok(())
}

/// Read one HTTP/1.1 response from a buffered stream. The buffer is held by
/// the caller (rather than created inline) because connection-reuse hands
/// the same `BufReader` to back-to-back requests, and the buffer's leftover
/// bytes — even if empty in practice — must travel with the connection.
fn read_response<R: Read>(
    r: &mut BufReader<R>,
    method: &str,
    decompress: bool,
    trace: &mut dyn Write,
) -> Result<Response>
where
    BufReader<R>: TruncationAware,
{
    read_response_timed(r, method, decompress, None, trace)
}

/// As [`read_response`], but stamps `Response::timing.starttransfer` from
/// `start` (the start of the request attempt) once the head has arrived.
fn read_response_timed<R: Read>(
    r: &mut BufReader<R>,
    method: &str,
    decompress: bool,
    start: Option<std::time::Instant>,
    trace: &mut dyn Write,
) -> Result<Response>
where
    BufReader<R>: TruncationAware,
{
    let ResponseHead {
        version,
        status,
        reason,
        headers,
    } = read_head(r, trace)?;
    let starttransfer = start.map(|s| s.elapsed());

    let body = read_body(r, &headers, &version, status, method)?;
    let wire_len = body.len();
    let _ = writeln!(trace, "* Received {wire_len} body bytes");
    let (headers, body) = maybe_decode_body(headers, body, decompress, trace)?;

    Ok(Response {
        status,
        reason,
        version,
        headers,
        body,
        timing: Timing {
            starttransfer,
            ..Default::default()
        },
        // The redirect-following `send_to` overwrites this with the effective
        // URL; this low-level path has no URL of its own.
        final_url: String::new(),
        // Filled in by the HTTPS dial path (which has the TlsStream) after this
        // low-level reader returns.
        tls: None,
    })
}

/// Headers + body pair, the shape every HTTP-version backend assembles
/// before publishing a [`Response`]. Used by [`maybe_decode_body`] so the
/// signature doesn't trip `clippy::type_complexity`.
pub(crate) type HeadersAndBody = (Vec<(String, String)>, Vec<u8>);

/// If the response carries a `Content-Encoding` we can decode (gzip, deflate,
/// br, zstd, compress, identity — see [`crate::compress`]), decode the body and
/// strip the now-stale `Content-Encoding` and `Content-Length` headers.
/// Returns the (possibly-modified) headers + body. Unknown encodings are left
/// intact so a caller that knows how to handle them can still try.
///
/// Shared by HTTP/1.1, HTTP/2, and HTTP/3 — they all assemble a `(headers,
/// body)` pair and need identical post-processing.
///
/// When `decompress` is `false` (the caller set [`Request::decompress(false)`]),
/// this is a no-op: the headers and body are returned untouched, so the
/// `Content-Encoding` header stays intact and the body is the raw wire bytes.
pub(crate) fn maybe_decode_body(
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    decompress: bool,
    trace: &mut dyn Write,
) -> Result<HeadersAndBody> {
    // An empty body (HEAD, 204, 304, or a zero-length 200) has nothing to
    // decode; its Content-Encoding describes the representation, not these
    // (absent) bytes, so leave the headers alone rather than fail to inflate.
    if !decompress || body.is_empty() {
        return Ok((headers, body));
    }
    let Some(enc) = crate::compress::content_encoding(&headers) else {
        return Ok((headers, body));
    };
    let wire_len = body.len();
    let out = crate::compress::decode_body(body, &enc)?;
    if out.decoded {
        let _ = writeln!(
            trace,
            "* Decompressed body: {} -> {} bytes ({})",
            wire_len,
            out.body.len(),
            enc
        );
        let headers = crate::compress::headers_after_decode(headers, &out);
        Ok((headers, out.body))
    } else {
        Ok((headers, out.body))
    }
}

pub(crate) fn parse_status_line(line: &str) -> Result<(String, u16, String)> {
    let mut parts = line.splitn(3, ' ');
    let version = parts
        .next()
        .ok_or_else(|| Error::BadResponse(format!("missing version: {line:?}")))?;
    if !version.starts_with("HTTP/") {
        return Err(Error::BadResponse(format!("not HTTP: {version}")));
    }
    let version = version.to_string();
    let status: u16 = parts
        .next()
        .ok_or_else(|| Error::BadResponse(format!("missing status: {line:?}")))?
        .parse()
        .map_err(|_| Error::BadResponse(format!("bad status: {line:?}")))?;
    let reason = parts.next().unwrap_or("").to_string();
    Ok((version, status, reason))
}

/// Resolve the effective `Content-Length` from the header set, rejecting
/// smuggling-friendly ambiguity per RFC 9112 §6.3. Multiple `Content-Length`
/// header lines — or a single line that is itself a comma list — are only
/// acceptable if every value parses and they all agree; any disagreement (or
/// an unparseable value) is a hard error. Returns `None` when no
/// `Content-Length` is present.
pub(crate) fn parse_content_length(headers: &[(String, String)]) -> Result<Option<u64>> {
    let mut seen: Option<u64> = None;
    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("content-length") {
            continue;
        }
        // A value may be a comma list (`5, 5`); split and validate each part.
        for part in v.split(',') {
            // RFC 9112 §6.3: Content-Length is `1*DIGIT`. Reject a leading
            // sign or any non-digit content; only surrounding whitespace
            // (which `trim` removes) is tolerated.
            let t = part.trim();
            if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::BadResponse(format!("bad Content-Length: {v:?}")));
            }
            let n: u64 = t
                .parse()
                .map_err(|_| Error::BadResponse(format!("bad Content-Length: {v:?}")))?;
            match seen {
                Some(prev) if prev != n => {
                    return Err(Error::BadResponse(
                        "conflicting Content-Length values".into(),
                    ));
                }
                _ => seen = Some(n),
            }
        }
    }
    Ok(seen)
}

/// Whether a response's body is framed by the connection close (RFC 9112 §6.3
/// rule 8): it may carry a body, yet has neither `Transfer-Encoding` nor
/// `Content-Length`.
pub(crate) fn body_is_close_delimited(
    method: &str,
    status: u16,
    headers: &[(String, String)],
) -> bool {
    let bodyless = method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || status == 204
        || status == 304;
    !bodyless
        && !headers.iter().any(|(k, _)| {
            k.eq_ignore_ascii_case("transfer-encoding") || k.eq_ignore_ascii_case("content-length")
        })
}

fn read_body<R: BufRead + TruncationAware>(
    r: &mut R,
    headers: &[(String, String)],
    _version: &str,
    status: u16,
    method: &str,
) -> Result<Vec<u8>> {
    // RFC 9110: HEAD responses never have a body, nor do these statuses.
    if method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || status == 204
        || status == 304
    {
        return Ok(Vec::new());
    }

    // RFC 9112 §6.1: `Transfer-Encoding` present means the message is framed by
    // the transfer coding, and a `Content-Length` alongside it is a smuggling
    // vector (the two framings can disagree). Reject the message rather than
    // pick a side. We only know how to decode `chunked`, so any other coding is
    // its own error below.
    let has_te = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"));
    let has_cl = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
    if has_te && has_cl {
        return Err(Error::BadResponse(
            "both Transfer-Encoding and Content-Length present".into(),
        ));
    }

    let chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.eq_ignore_ascii_case("chunked")
    });
    if chunked {
        return read_chunked(r);
    }

    let content_length = parse_content_length(headers)?;

    let mut body = Vec::new();
    match content_length {
        Some(len) => {
            // Compare against the cap as `u64` *before* any `as usize` cast, so
            // a value that wraps to a small `usize` on a 32-bit target can't
            // slip past the guard.
            if len > MAX_BODY_BYTES as u64 {
                return Err(Error::BadResponse(format!("body too large: {len}")));
            }
            // Reserve only a modest amount up front and let the Vec grow as
            // bytes actually arrive: a peer can claim Content-Length up to
            // MAX_BODY_BYTES (256 MiB) without sending anything, so reserving
            // the full claim would let it force a large allocation for free.
            body.reserve(len.min(64 * 1024) as usize);
            r.take(len).read_to_end(&mut body)?;
            if (body.len() as u64) < len {
                return Err(Error::UnexpectedEof);
            }
        }
        None => {
            // No content-length, no chunked — read until EOF (Connection: close).
            r.take(MAX_BODY_BYTES as u64).read_to_end(&mut body)?;
            // TLS-1: an EOF-delimited body is framed *by the connection close*.
            // If the TLS transport closed without a `close_notify`, the body
            // may have been truncated by an attacker (TCP FIN/RST injection),
            // so reject it rather than return a silently-short body.
            if r.response_truncated() {
                return Err(Error::UnexpectedEof);
            }
        }
    }
    Ok(body)
}

/// Read one chunk-size line and return the size. RFC 9112 §7.1: chunk-size is
/// `1*HEXDIG` with optional `;ext` chunk extensions (ignored). A leading sign,
/// internal junk, or a size overflowing `u64` is rejected.
fn read_chunk_size<R: BufRead>(r: &mut R) -> Result<u64> {
    let mut size_line = String::new();
    let n = read_line_capped(r, &mut size_line, MAX_HEADER_BYTES)?;
    if n == 0 {
        return Err(Error::UnexpectedEof);
    }
    let size_str = size_line
        .trim_end_matches(['\r', '\n'])
        .split(';')
        .next()
        .unwrap_or("");
    let s = size_str.trim();
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::BadResponse(format!("bad chunk size: {size_str:?}")));
    }
    u64::from_str_radix(s, 16)
        .map_err(|_| Error::BadResponse(format!("bad chunk size: {size_str:?}")))
}

/// Consume the trailer section after the last chunk, up to its blank line.
/// Each line is capped, and so is the whole block — otherwise a server could
/// stream non-empty trailer lines forever and pin the thread.
fn drain_chunk_trailers<R: BufRead>(r: &mut R) -> Result<()> {
    let mut trailer_bytes: usize = 0;
    loop {
        let mut t = String::new();
        let n = read_line_capped(r, &mut t, MAX_HEADER_BYTES)?;
        if n == 0 || t.trim_end_matches(['\r', '\n']).is_empty() {
            return Ok(());
        }
        trailer_bytes = trailer_bytes.saturating_add(n);
        if trailer_bytes > MAX_HEADER_BYTES {
            return Err(Error::BadResponse("trailer block too large".into()));
        }
    }
}

/// Consume the CRLF that terminates a chunk's data.
fn read_chunk_crlf<R: BufRead>(r: &mut R) -> Result<()> {
    let mut crlf = [0u8; 2];
    r.read_exact(&mut crlf)?;
    if &crlf != b"\r\n" {
        return Err(Error::BadResponse("missing CRLF after chunk".into()));
    }
    Ok(())
}

fn read_chunked<R: BufRead>(r: &mut R) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let size = read_chunk_size(r)?;
        if (body.len() as u64).saturating_add(size) > MAX_BODY_BYTES as u64 {
            return Err(Error::BadResponse("body too large".into()));
        }
        if size == 0 {
            drain_chunk_trailers(r)?;
            break;
        }
        // Grow as bytes actually arrive (like the Content-Length path) rather
        // than pre-allocating the claimed size: a single size line must not be
        // able to force a large allocation for free.
        let got = r.by_ref().take(size).read_to_end(&mut body)?;
        if (got as u64) < size {
            return Err(Error::UnexpectedEof);
        }
        read_chunk_crlf(r)?;
    }
    Ok(body)
}

/// Map a transfer error to the `io::Error` a [`Read`] has to report.
fn error_to_io(e: Error) -> io::Error {
    match e {
        Error::Io(e) => e,
        Error::UnexpectedEof => {
            io::Error::new(io::ErrorKind::UnexpectedEof, "response body truncated")
        }
        other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
    }
}

/// TLS-1: whether a reader hit transport EOF *without* a TLS `close_notify`,
/// i.e. an EOF-delimited (`Connection: close`) response body may have been
/// truncated by an active attacker injecting a TCP FIN/RST. Non-TLS readers
/// and the purecrypto backend (pending KarpelesLab/purecrypto#30) report
/// `false` — they cannot distinguish a clean shutdown from a truncation.
///
/// Consulted *only* in the EOF-delimited branch of [`read_body`]/[`stream_body`];
/// length-delimited, chunked, and HTTP/2 paths never call it, so they keep
/// tolerating a missing `close_notify` exactly as before.
pub(crate) trait TruncationAware {
    fn response_truncated(&self) -> bool;
}

impl TruncationAware for TcpStream {
    fn response_truncated(&self) -> bool {
        false
    }
}

impl TruncationAware for crate::tls::TlsStream<TcpStream> {
    fn response_truncated(&self) -> bool {
        self.was_truncated()
    }
}

// The connector (SOCKS / HTTPS-proxy / caller-supplied transport) path reads
// through a `Box<dyn NetStream>` directly, optionally wrapped in TLS.
impl TruncationAware for Box<dyn NetStream> {
    fn response_truncated(&self) -> bool {
        false
    }
}

impl TruncationAware for crate::tls::TlsStream<Box<dyn NetStream>> {
    fn response_truncated(&self) -> bool {
        self.was_truncated()
    }
}

impl<R: TruncationAware + ?Sized> TruncationAware for BufReader<R> {
    fn response_truncated(&self) -> bool {
        self.get_ref().response_truncated()
    }
}

#[cfg(test)]
impl TruncationAware for std::io::Cursor<Vec<u8>> {
    fn response_truncated(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_status_line_ok() {
        let (v, s, r) = parse_status_line("HTTP/1.1 200 OK").unwrap();
        assert_eq!(v, "HTTP/1.1");
        assert_eq!(s, 200);
        assert_eq!(r, "OK");
    }

    #[test]
    fn method_override_uppercases() {
        // The method is stored verbatim but upper-cased on the wire by default.
        let req = Request::get("http://example.com/").unwrap().method("head");
        assert_eq!(effective_method(&req), "HEAD");
        // keep_method_case sends it exactly as given.
        let raw = Request::get("http://example.com/")
            .unwrap()
            .method("head")
            .keep_method_case(true);
        assert_eq!(effective_method(&raw), "head");
    }

    #[test]
    fn parses_status_line_no_reason() {
        let (_, s, r) = parse_status_line("HTTP/1.0 204").unwrap();
        assert_eq!(s, 204);
        assert_eq!(r, "");
    }

    #[test]
    fn rejects_non_http() {
        assert!(parse_status_line("RTSP/1.0 200 OK").is_err());
    }

    #[test]
    fn header_name_token_validation() {
        assert!(is_valid_header_name("X-Custom-Header"));
        assert!(is_valid_header_name("Content-Type"));
        assert!(!is_valid_header_name(""));
        assert!(!is_valid_header_name("Bad Name")); // space
        assert!(!is_valid_header_name("Bad:Name")); // colon is a separator
        assert!(!is_valid_header_name("Bad\r\nName"));
    }

    #[test]
    fn validate_header_rejects_crlf_in_value() {
        assert!(validate_header("X", "ok").is_ok());
        assert!(validate_header("X", "evil\r\nInjected: 1").is_err());
        assert!(validate_header("X", "evil\rstuff").is_err());
        assert!(validate_header("X", "evil\nstuff").is_err());
        assert!(validate_header("X", "evil\0stuff").is_err());
    }

    #[test]
    fn validate_method_rejects_control_and_space() {
        assert!(validate_method("GET").is_ok());
        assert!(validate_method("PROPFIND").is_ok());
        assert!(validate_method("").is_err());
        assert!(validate_method("GET HTTP/1.1\r\nEvil:").is_err());
        assert!(validate_method("BAD\r\n").is_err());
        assert!(validate_method("BAD METHOD").is_err());
    }

    #[test]
    fn write_request_refuses_injected_header() {
        // Nothing carrying CR/LF must ever reach the socket: write_request
        // returns an error before emitting a byte.
        let mut req = Request::get("http://example.com/").unwrap();
        req.headers
            .push(("X-Evil".into(), "a\r\nInjected: 1".into()));
        let mut sink = Vec::new();
        let mut trace = Vec::new();
        let err = write_request(&mut sink, &req, false, &mut trace).unwrap_err();
        assert!(matches!(err, Error::BadResponse(_)));
        assert!(sink.is_empty(), "nothing should have been written");
    }

    #[test]
    fn write_request_refuses_injected_method() {
        let mut req = Request::get("http://example.com/").unwrap();
        req.method = "GET\r\nEvil: 1".into();
        let mut sink = Vec::new();
        let mut trace = Vec::new();
        assert!(write_request(&mut sink, &req, false, &mut trace).is_err());
        assert!(sink.is_empty());
    }

    #[test]
    fn http3_builder_methods_set_pref() {
        let r = Request::get("https://example.com/").unwrap().http3();
        assert_eq!(r.http_version_pref, HttpVersionPref::Http3);
        let r = Request::get("https://example.com/").unwrap().http3_only();
        assert_eq!(r.http_version_pref, HttpVersionPref::Http3Only);
        // http_version(pref) covers the new variants too.
        let r = Request::get("https://example.com/")
            .unwrap()
            .http_version(HttpVersionPref::Http3);
        assert_eq!(r.http_version_pref, HttpVersionPref::Http3);
    }

    #[test]
    fn h3_fallback_classification() {
        use std::io;
        let io_err = || Error::Io(io::Error::new(io::ErrorKind::TimedOut, "x"));
        let bad = |m: &str| Error::BadResponse(m.into());
        // Transport failures fall back under --http3 for an idempotent request.
        assert!(h3_should_fall_back(&io_err(), "GET"));
        assert!(h3_should_fall_back(&bad("http3: feed: Decode"), "GET"));
        assert!(h3_should_fall_back(
            &bad("http3: connection closed mid-handshake"),
            "GET"
        ));
        assert!(h3_should_fall_back(&bad("http3: stream write: x"), "PUT"));
        // Failures that may follow a (partial) send must not replay a POST...
        assert!(!h3_should_fall_back(&io_err(), "POST"));
        assert!(!h3_should_fall_back(&bad("http3: stream write: x"), "POST"));
        assert!(!h3_should_fall_back(&bad("http3: stream read: x"), "PATCH"));
        // ...but nothing-sent / server-declared-unprocessed failures may.
        assert!(h3_should_fall_back(
            &bad("http3: peer closed connection"),
            "POST"
        ));
        assert!(h3_should_fall_back(&bad("http3: open_bidi: x"), "POST"));
        assert!(h3_should_fall_back(&Error::InvalidUrl("x".into()), "POST"));
        // A mid-response protocol/decode error over an established QUIC
        // connection is propagated, not silently retried over TCP.
        assert!(!h3_should_fall_back(
            &bad("qpack: dynamic index out of range"),
            "GET"
        ));
        assert!(!h3_should_fall_back(&Error::H2NotNegotiated, "GET"));
    }

    #[test]
    fn http3_only_over_plaintext_http_errors() {
        // --http3-only on an http:// URL must fail clearly (h3 needs TLS/QUIC).
        let req = Request::get("http://example.com/").unwrap().http3_only();
        let mut trace = Vec::new();
        let err = send_plain(req, &mut trace).unwrap_err();
        assert!(matches!(err, Error::UnsupportedScheme(_)));
    }

    #[test]
    fn tls_pool_eligible_only_for_default_posture() {
        let mut req = Request::get("https://example.com/").unwrap();
        assert!(tls_pool_eligible(&req)); // verify on, no custom CA
        req.verify_tls = false;
        assert!(!tls_pool_eligible(&req)); // -k
        req.verify_tls = true;
        req.ca_bundle = Some("/tmp/ca.pem".into());
        assert!(!tls_pool_eligible(&req)); // --cacert
        req.ca_bundle = None;
        req.ca_path = Some("/tmp/cadir".into());
        assert!(!tls_pool_eligible(&req)); // --capath
        req.ca_path = None;
        req.client_cert = Some("/tmp/client.pem".into());
        assert!(!tls_pool_eligible(&req)); // -E (client identity)
        req.client_cert = None;
        req.pinned_pubkey = Some("sha256//AAAA".into());
        assert!(!tls_pool_eligible(&req)); // --pinnedpubkey
        req.pinned_pubkey = None;
        req.crl_file = Some("/tmp/crl.pem".into());
        assert!(!tls_pool_eligible(&req)); // --crlfile
    }

    #[test]
    fn pool_key_no_overrides_pools_together() {
        // Two plain requests to the same authority with no --connect-to /
        // --resolve must produce identical keys (so they share a pooled
        // socket) — the common case, unchanged by this fix.
        let a = Request::get("http://example.com/a").unwrap();
        let b = Request::get("http://example.com/b").unwrap();
        let ka = pool_key_for(&a);
        let kb = pool_key_for(&b);
        assert_eq!(ka, kb);
        assert_eq!(ka.effective_target, None);
    }

    #[test]
    fn pool_key_connect_to_distinguishes_dial_target() {
        // Same URL authority, but --connect-to remaps the dial target. The
        // keys must differ so a socket dialed to one backend isn't reused for
        // a request that would dial elsewhere (connection confusion).
        let plain = Request::get("http://example.com/").unwrap();
        let remapped = Request::get("http://example.com/").unwrap().connect_to(
            "example.com",
            80,
            "10.0.0.1",
            8080,
        );
        let kp = pool_key_for(&plain);
        let kr = pool_key_for(&remapped);
        assert_ne!(kp, kr);
        // SNI/Host (host,port) are unchanged — only the discriminator moves.
        assert_eq!(kr.host, "example.com");
        assert_eq!(kr.port, 80);
        assert_eq!(kr.effective_target, Some(("10.0.0.1".to_string(), 8080)));
        assert_eq!(kp.effective_target, None);
    }

    #[test]
    fn pool_key_resolve_distinguishes_pinned_ip() {
        // Same URL authority, but --resolve pins different IPs. Each must get
        // a distinct key, and neither must equal the no-override key.
        let plain = Request::get("http://example.com/").unwrap();
        let to_a = Request::get("http://example.com/").unwrap().resolve_addr(
            "example.com",
            80,
            "10.0.0.1".parse().unwrap(),
        );
        let to_b = Request::get("http://example.com/").unwrap().resolve_addr(
            "example.com",
            80,
            "10.0.0.2".parse().unwrap(),
        );
        let kp = pool_key_for(&plain);
        let ka = pool_key_for(&to_a);
        let kb = pool_key_for(&to_b);
        assert_ne!(ka, kb);
        assert_ne!(ka, kp);
        assert_ne!(kb, kp);
        assert_eq!(ka.effective_target, Some(("10.0.0.1".to_string(), 80)));
        assert_eq!(kb.effective_target, Some(("10.0.0.2".to_string(), 80)));
    }

    #[test]
    fn pool_key_non_matching_override_is_transparent() {
        // A --connect-to / --resolve rule that doesn't match this (host,port)
        // must leave the discriminator None so pooling is unaffected.
        let req = Request::get("http://example.com/")
            .unwrap()
            .connect_to("other.example", 80, "10.0.0.1", 9000)
            .resolve_addr("other.example", 80, "10.0.0.2".parse().unwrap());
        assert_eq!(pool_key_for(&req).effective_target, None);
        // And it equals the bare request's key.
        let bare = Request::get("http://example.com/").unwrap();
        assert_eq!(pool_key_for(&req), pool_key_for(&bare));
    }

    #[test]
    fn effective_dial_target_resolve_follows_connect_to() {
        // --connect-to remaps to backend:8080, then --resolve pins that
        // remapped host:port to an IP. The discriminator should reflect the
        // pinned IP at the remapped port — matching tcp_connect's order.
        let connect_to = vec![(
            "example.com".to_string(),
            80,
            "backend".to_string(),
            8080u16,
        )];
        let resolve = vec![("backend".to_string(), 8080u16, "10.0.0.5".parse().unwrap())];
        let t = effective_dial_target(&connect_to, &resolve, "example.com", 80);
        assert_eq!(t, Some(("10.0.0.5".to_string(), 8080)));
    }

    #[test]
    fn tls_opts_from_wires_client_cert_and_pins() {
        use std::io::Write;
        // Generate a self-signed Ed25519 cert + key, write them to temp files,
        // and confirm tls_opts_from reads them and parses the --pinnedpubkey.
        let (leaf_der, key_pem) = crate::tls::client_auth::tests_support_ed25519_leaf();
        let cert_pem = purecrypto::x509::Certificate::from_der(leaf_der.clone())
            .unwrap()
            .to_pem();
        let dir = std::env::temp_dir();
        let cert_path = dir.join(format!("rsurl_test_cert_{}.pem", std::process::id()));
        let key_path = dir.join(format!("rsurl_test_key_{}.pem", std::process::id()));
        std::fs::File::create(&cert_path)
            .unwrap()
            .write_all(cert_pem.as_bytes())
            .unwrap();
        std::fs::File::create(&key_path)
            .unwrap()
            .write_all(key_pem.as_bytes())
            .unwrap();

        let pin = crate::tls::client_auth::leaf_spki_sha256(&leaf_der).unwrap();
        let b64 = pin_to_sha256_spec(&pin);

        let req = Request::get("https://example.com/")
            .unwrap()
            .client_cert(cert_path.to_str().unwrap())
            .client_key(key_path.to_str().unwrap())
            .pinned_pubkey(&b64);
        let opts = tls_opts_from(&req, &[]).expect("build TlsOpts");
        assert!(opts.client_cert.is_some());
        assert!(opts.client_key.is_some());
        assert_eq!(opts.pinned_spki_sha256, vec![pin]);

        let _ = std::fs::remove_file(&cert_path);
        let _ = std::fs::remove_file(&key_path);
    }

    #[test]
    fn partition_key_distinguishes_pool_keys() {
        let a = Request::get("http://example.com/")
            .unwrap()
            .partition("siteA");
        let b = Request::get("http://example.com/")
            .unwrap()
            .partition("siteB");
        let bare = Request::get("http://example.com/").unwrap();
        assert_ne!(pool_key_for(&a), pool_key_for(&b));
        assert_ne!(pool_key_for(&a), pool_key_for(&bare));
        // Same partition → same key (still pools together).
        let a2 = Request::get("http://example.com/")
            .unwrap()
            .partition("siteA");
        assert_eq!(pool_key_for(&a), pool_key_for(&a2));
    }

    #[test]
    fn tls_opts_from_carries_verify_callback() {
        use crate::tls::{CertVerdict, VerifyCallback};
        let req = Request::get("https://example.com/")
            .unwrap()
            .tls_verify_callback(VerifyCallback::new(|_| CertVerdict::Accept));
        let opts = tls_opts_from(&req, &[]).expect("build TlsOpts");
        assert!(
            opts.verify_callback.is_some(),
            "verify callback should reach TlsOpts"
        );
    }

    /// Base64-encode a 32-byte hash into curl's `sha256//BASE64` pin form.
    fn pin_to_sha256_spec(hash: &[u8; 32]) -> String {
        format!("sha256//{}", crate::websocket::base64_encode(hash))
    }

    #[test]
    fn tls_opts_from_reads_crl_file() {
        use std::io::Write;
        // tls_opts_from only reads the file into `crl_pem`; the backend parses
        // it at connect time, so any bytes round-trip here.
        let dir = std::env::temp_dir();
        let path = dir.join(format!("rsurl_test_crl_{}.pem", std::process::id()));
        let body = b"-----BEGIN X509 CRL-----\nMIIB\n-----END X509 CRL-----\n";
        std::fs::File::create(&path)
            .unwrap()
            .write_all(body)
            .unwrap();
        let req = Request::get("https://example.com/")
            .unwrap()
            .crl_file(path.to_str().unwrap());
        assert!(!tls_pool_eligible(&req)); // a CRL'd request must not reuse a pool socket
        let opts = tls_opts_from(&req, &[]).expect("build TlsOpts");
        assert_eq!(opts.crl_pem.as_deref(), Some(body.as_slice()));
        let _ = std::fs::remove_file(&path);
    }

    /// Build a bare `Response` for the body-ergonomics tests.
    fn resp_with(content_type: Option<&str>, status: u16, body: &[u8]) -> Response {
        let mut headers = Vec::new();
        if let Some(ct) = content_type {
            headers.push(("Content-Type".to_string(), ct.to_string()));
        }
        Response {
            status,
            reason: if status == 404 {
                "Not Found".into()
            } else {
                "OK".into()
            },
            version: "HTTP/1.1".into(),
            headers,
            body: body.to_vec(),
            timing: Timing::default(),
            final_url: String::new(),
            tls: None,
        }
    }

    #[test]
    fn response_text_decodes_charsets() {
        // Default (no charset) → UTF-8.
        assert_eq!(
            resp_with(None, 200, "héllo".as_bytes()).text().unwrap(),
            "héllo"
        );
        // Explicit, quoted, mixed-case charset param is honored.
        assert_eq!(
            resp_with(Some("text/plain; Charset=\"UTF-8\""), 200, b"hi")
                .text()
                .unwrap(),
            "hi"
        );
        // Invalid UTF-8 decodes lossily (U+FFFD), never errors.
        let lossy = resp_with(None, 200, b"a\xffb").text().unwrap();
        assert_eq!(lossy, "a\u{fffd}b");
        // Latin-1: byte 0xE9 is 'é'.
        assert_eq!(
            resp_with(Some("text/plain; charset=iso-8859-1"), 200, &[b'c', 0xE9])
                .text()
                .unwrap(),
            "cé"
        );
        // An unsupported declared charset errors rather than mis-decoding.
        let err = resp_with(Some("text/plain; charset=shift_jis"), 200, b"x").text();
        assert!(matches!(err, Err(Error::Decode(_))), "got {err:?}");
    }

    #[test]
    fn response_error_for_status() {
        assert!(resp_with(None, 200, b"ok").error_for_status().is_ok());
        assert!(resp_with(None, 302, b"").error_for_status().is_ok());
        match resp_with(None, 404, b"nope").error_for_status() {
            Err(Error::Status { code, reason }) => {
                assert_eq!(code, 404);
                assert_eq!(reason, "Not Found");
            }
            other => panic!("expected Status error, got {other:?}"),
        }
        assert!(matches!(
            resp_with(None, 500, b"").error_for_status(),
            Err(Error::Status { code: 500, .. })
        ));
    }

    #[cfg(feature = "json")]
    #[test]
    fn response_json_deserializes() {
        let r = resp_with(Some("application/json"), 200, br#"{"a":1,"b":["x","y"]}"#);
        let v: serde_json::Value = r.json().expect("parse json");
        assert_eq!(v["a"], 1);
        assert_eq!(v["b"][1], "y");
        // Malformed JSON surfaces as Error::Decode, not a panic.
        let bad = resp_with(Some("application/json"), 200, b"{not json");
        assert!(matches!(
            bad.json::<serde_json::Value>(),
            Err(Error::Decode(_))
        ));
    }

    #[test]
    fn content_length_single_ok() {
        let h = vec![("Content-Length".to_string(), "42".to_string())];
        assert_eq!(parse_content_length(&h).unwrap(), Some(42));
    }

    #[test]
    fn content_length_absent_is_none() {
        let h = vec![("X".to_string(), "y".to_string())];
        assert_eq!(parse_content_length(&h).unwrap(), None);
    }

    #[test]
    fn content_length_duplicate_agreeing_ok() {
        let h = vec![
            ("Content-Length".to_string(), "5".to_string()),
            ("content-length".to_string(), "5".to_string()),
        ];
        assert_eq!(parse_content_length(&h).unwrap(), Some(5));
    }

    #[test]
    fn content_length_conflicting_rejected() {
        let h = vec![
            ("Content-Length".to_string(), "5".to_string()),
            ("Content-Length".to_string(), "6".to_string()),
        ];
        assert!(parse_content_length(&h).is_err());
    }

    #[test]
    fn content_length_comma_list_conflicting_rejected() {
        let h = vec![("Content-Length".to_string(), "5, 6".to_string())];
        assert!(parse_content_length(&h).is_err());
    }

    #[test]
    fn content_length_comma_list_agreeing_ok() {
        let h = vec![("Content-Length".to_string(), "5, 5".to_string())];
        assert_eq!(parse_content_length(&h).unwrap(), Some(5));
    }

    #[test]
    fn content_length_unparseable_rejected() {
        let h = vec![("Content-Length".to_string(), "not-a-number".to_string())];
        assert!(parse_content_length(&h).is_err());
    }

    #[test]
    fn content_length_signed_rejected() {
        // RFC 9112 §6.3: a leading '+' is not `1*DIGIT`. Accepting it creates a
        // framing differential vs strict upstreams (CL desync primitive).
        let h = vec![("Content-Length".to_string(), "+5".to_string())];
        assert!(parse_content_length(&h).is_err());
    }

    #[test]
    fn content_length_plain_digits_ok() {
        let h = vec![("Content-Length".to_string(), "5".to_string())];
        assert_eq!(parse_content_length(&h).unwrap(), Some(5));
    }

    #[test]
    fn read_body_rejects_te_and_cl_together() {
        use std::io::Cursor;
        // A response advertising both chunked TE and a Content-Length is a
        // smuggling vector and must be rejected outright.
        let headers = vec![
            ("Transfer-Encoding".to_string(), "chunked".to_string()),
            ("Content-Length".to_string(), "5".to_string()),
        ];
        let mut r = BufReader::new(Cursor::new(b"0\r\n\r\n".to_vec()));
        let err = read_body(&mut r, &headers, "HTTP/1.1", 200, "GET").unwrap_err();
        assert!(matches!(err, Error::BadResponse(_)));
    }

    #[test]
    fn read_body_rejects_conflicting_content_length() {
        use std::io::Cursor;
        let headers = vec![
            ("Content-Length".to_string(), "3".to_string()),
            ("Content-Length".to_string(), "4".to_string()),
        ];
        let mut r = BufReader::new(Cursor::new(b"abcd".to_vec()));
        assert!(read_body(&mut r, &headers, "HTTP/1.1", 200, "GET").is_err());
    }

    /// A `BufRead` whose [`TruncationAware`] verdict is configurable, to drive
    /// the TLS-1 EOF-delimited truncation checks in `read_body`/`stream_body`.
    struct TruncReader {
        inner: std::io::Cursor<Vec<u8>>,
        truncated: bool,
    }
    impl Read for TruncReader {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            self.inner.read(b)
        }
    }
    impl BufRead for TruncReader {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            self.inner.fill_buf()
        }
        fn consume(&mut self, n: usize) {
            self.inner.consume(n)
        }
    }
    impl TruncationAware for TruncReader {
        fn response_truncated(&self) -> bool {
            self.truncated
        }
    }

    #[test]
    fn read_body_rejects_truncated_eof_delimited() {
        // No Content-Length and no chunked → EOF-delimited. A TLS close
        // without close_notify (truncated == true) must be rejected (TLS-1).
        let headers: Vec<(String, String)> = vec![];
        let mut r = TruncReader {
            inner: std::io::Cursor::new(b"partial body".to_vec()),
            truncated: true,
        };
        let err = read_body(&mut r, &headers, "HTTP/1.1", 200, "GET").unwrap_err();
        assert!(matches!(err, Error::UnexpectedEof));
    }

    #[test]
    fn read_body_accepts_clean_eof_delimited() {
        // Same EOF-delimited body, but a clean close_notify (truncated ==
        // false) yields the full body.
        let headers: Vec<(String, String)> = vec![];
        let mut r = TruncReader {
            inner: std::io::Cursor::new(b"complete body".to_vec()),
            truncated: false,
        };
        let body = read_body(&mut r, &headers, "HTTP/1.1", 200, "GET").unwrap();
        assert_eq!(body, b"complete body");
    }

    #[test]
    fn read_body_ignores_truncation_for_content_length() {
        // A length-delimited body is framed by Content-Length, not the close,
        // so a missing close_notify is irrelevant and must NOT error.
        let headers = vec![("Content-Length".to_string(), "5".to_string())];
        let mut r = TruncReader {
            inner: std::io::Cursor::new(b"hello".to_vec()),
            truncated: true,
        };
        let body = read_body(&mut r, &headers, "HTTP/1.1", 200, "GET").unwrap();
        assert_eq!(body, b"hello");
    }

    #[test]
    fn read_line_capped_errors_on_overlong_line() {
        use std::io::Cursor;
        // A line with no '\n' that exceeds the cap must error, not grow forever.
        let huge = vec![b'a'; MAX_HEADER_BYTES + 4096];
        let mut r = BufReader::new(Cursor::new(huge));
        let mut buf = String::new();
        let err = read_line_capped(&mut r, &mut buf, MAX_HEADER_BYTES).unwrap_err();
        assert!(matches!(err, Error::BadResponse(_)), "got {err:?}");
    }

    #[test]
    fn read_line_capped_reads_normal_line_and_eof() {
        use std::io::Cursor;
        let mut r = BufReader::new(Cursor::new(b"hello\r\nworld".to_vec()));
        let mut a = String::new();
        let n = read_line_capped(&mut r, &mut a, MAX_HEADER_BYTES).unwrap();
        assert_eq!(n, 7);
        assert_eq!(a, "hello\r\n");
        // Second line has no terminator; we return it on EOF like read_line.
        let mut b = String::new();
        let n = read_line_capped(&mut r, &mut b, MAX_HEADER_BYTES).unwrap();
        assert_eq!(n, 5);
        assert_eq!(b, "world");
        // Now truly EOF -> 0.
        let mut c = String::new();
        let n = read_line_capped(&mut r, &mut c, MAX_HEADER_BYTES).unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn read_response_rejects_overlong_status_line() {
        use std::io::Cursor;
        // A status line that never contains '\n' and blows past the cap must
        // yield an Err rather than hang or exhaust memory.
        let huge = vec![b'X'; MAX_HEADER_BYTES + 4096];
        let mut r = BufReader::new(Cursor::new(huge));
        let mut trace = Vec::new();
        let err = read_response(&mut r, "GET", true, &mut trace).unwrap_err();
        assert!(matches!(err, Error::BadResponse(_)), "got {err:?}");
    }

    #[test]
    fn read_response_rejects_overlong_header_line() {
        use std::io::Cursor;
        // Valid status line, then a single header line that never terminates.
        let mut bytes = b"HTTP/1.1 200 OK\r\n".to_vec();
        bytes.extend(std::iter::repeat_n(b'a', MAX_HEADER_BYTES + 4096));
        let mut r = BufReader::new(Cursor::new(bytes));
        let mut trace = Vec::new();
        let err = read_response(&mut r, "GET", true, &mut trace).unwrap_err();
        assert!(matches!(err, Error::BadResponse(_)), "got {err:?}");
    }

    #[test]
    fn read_chunked_rejects_overlong_size_line() {
        use std::io::Cursor;
        // A chunk-size line that never terminates must error, not OOM.
        let huge = vec![b'f'; MAX_HEADER_BYTES + 4096];
        let mut r = BufReader::new(Cursor::new(huge));
        let err = read_chunked(&mut r).unwrap_err();
        assert!(matches!(err, Error::BadResponse(_)), "got {err:?}");
    }

    #[test]
    fn read_chunked_rejects_signed_chunk_size() {
        use std::io::Cursor;
        // RFC 9112 §7.1: chunk-size is `1*HEXDIG`; a leading '+' must be
        // rejected (chunked desync primitive vs strict upstreams).
        let mut r = BufReader::new(Cursor::new(b"+a\r\n".to_vec()));
        let err = read_chunked(&mut r).unwrap_err();
        assert!(matches!(err, Error::BadResponse(_)), "got {err:?}");
    }

    #[test]
    fn read_chunked_rejects_internal_junk_chunk_size() {
        use std::io::Cursor;
        // Internal whitespace/junk ("a b") survives `trim` and is not
        // `1*HEXDIG`, so it must be rejected — `trim` only removes the
        // surrounding CR/LF the reader leaves, never embedded junk.
        let mut r = BufReader::new(Cursor::new(b"a b\r\n".to_vec()));
        let err = read_chunked(&mut r).unwrap_err();
        assert!(matches!(err, Error::BadResponse(_)), "got {err:?}");
    }

    #[test]
    fn read_chunked_accepts_plain_hex_chunk_size() {
        use std::io::Cursor;
        // "a" (10) and "1f" (31) are valid hex chunk sizes. Feed two chunks
        // and the terminating zero chunk; the body should concatenate cleanly.
        let mut payload = Vec::new();
        payload.extend_from_slice(b"a\r\n"); // size 10
        payload.extend_from_slice(b"0123456789\r\n");
        payload.extend_from_slice(b"1f\r\n"); // size 31
        payload.extend_from_slice(&[b'x'; 31]);
        payload.extend_from_slice(b"\r\n");
        payload.extend_from_slice(b"0\r\n\r\n");
        let mut r = BufReader::new(Cursor::new(payload));
        let body = read_chunked(&mut r).unwrap();
        assert_eq!(body.len(), 10 + 31);
        assert_eq!(&body[..10], b"0123456789");
        assert!(body[10..].iter().all(|&b| b == b'x'));
    }

    #[test]
    fn read_chunked_rejects_oversized_trailer_block() {
        use std::io::Cursor;
        // After the terminating zero chunk, a server streams non-empty trailer
        // lines without ever sending the closing empty line. Each line is short
        // enough to pass the per-line cap, so only a cumulative bound stops it.
        let mut payload = Vec::new();
        payload.extend_from_slice(b"0\r\n");
        let line = b"X-Trailer: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n";
        // Enough lines to exceed MAX_HEADER_BYTES in aggregate.
        let reps = (MAX_HEADER_BYTES / line.len()) + 16;
        for _ in 0..reps {
            payload.extend_from_slice(line);
        }
        let mut r = BufReader::new(Cursor::new(payload));
        let err = read_chunked(&mut r).unwrap_err();
        assert!(matches!(err, Error::BadResponse(_)), "got {err:?}");
    }

    #[test]
    fn digest_scheme_detection_is_char_boundary_safe() {
        // Mirrors the WWW-Authenticate scheme check in `send_to`. A value whose
        // byte offset 6 lands inside a multibyte UTF-8 char must not panic and
        // must be treated as non-Digest. `"Digé…"` is 4 ASCII + a 2-byte 'é',
        // so offset 6 is mid-char.
        fn is_digest(chal: &str) -> bool {
            let scheme = chal.trim_start();
            scheme
                .as_bytes()
                .get(..6)
                .is_some_and(|b| b.eq_ignore_ascii_case(b"digest"))
        }
        // No panic on a non-char-boundary at offset 6, and not treated as Digest.
        assert!(!is_digest("Digé realm=\"x\""));
        // Multibyte right at the front also must not panic.
        assert!(!is_digest("é"));
        assert!(!is_digest("\u{1f600}abcdef"));
        // Genuine schemes still match / not, by ASCII prefix.
        assert!(is_digest("Digest realm=\"x\""));
        assert!(is_digest("  digest realm=\"x\""));
        assert!(!is_digest("Basic realm=\"x\""));
        assert!(!is_digest("Dig"));
    }

    #[test]
    fn proxy_parse_basic() {
        let p = ProxyConfig::parse("http://proxy.example:3128").unwrap();
        assert_eq!(p.host, "proxy.example");
        assert_eq!(p.port, 3128);
        assert!(p.auth.is_none());
    }

    #[test]
    fn proxy_parse_with_creds() {
        let p = ProxyConfig::parse("http://alice:hunter2@proxy:8080").unwrap();
        assert_eq!(p.host, "proxy");
        assert_eq!(p.port, 8080);
        assert_eq!(p.auth.as_ref().unwrap().0, "alice");
        assert_eq!(p.auth.as_ref().unwrap().1, "hunter2");
    }

    #[test]
    fn proxy_parse_bare_hostport_is_http() {
        // Curl accepts `proxy:8080`; we normalise to http://.
        let p = ProxyConfig::parse("proxy.local:8080").unwrap();
        assert_eq!(p.host, "proxy.local");
        assert_eq!(p.port, 8080);
    }

    #[test]
    fn proxy_parse_follows_curl_rules() {
        // No port → curl's proxy default, 1080 (not the scheme's 80).
        let p = ProxyConfig::parse("http://proxy.example").unwrap();
        assert_eq!((p.host.as_str(), p.port), ("proxy.example", 1080));
        let p = ProxyConfig::parse("proxy.example:").unwrap();
        assert_eq!(p.port, 1080);
        // The ubiquitous `http_proxy=http://proxy:3128/` form.
        let p = ProxyConfig::parse("http://proxy:3128/").unwrap();
        assert_eq!((p.host.as_str(), p.port), ("proxy", 3128));
        // Percent-encoded credentials are decoded.
        let p = ProxyConfig::parse("http://al%40ice:p%3Ass@proxy:8080").unwrap();
        assert_eq!(p.auth, Some(("al@ice".to_string(), "p:ss".to_string())));
        // An '@' in the (unencoded) password still splits at the last '@'.
        let p = ProxyConfig::parse("http://u:p@ss@proxy:1").unwrap();
        assert_eq!(p.auth.unwrap().1, "p@ss");
        // IPv6 literal, stored bare.
        let p = ProxyConfig::parse("http://[::1]:3128").unwrap();
        assert_eq!((p.host.as_str(), p.port), ("::1", 3128));
        assert_eq!(ProxyConfig::parse("HTTP://[::1]").unwrap().port, 1080);
        // Malformed ports and empty hosts are rejected.
        assert!(ProxyConfig::parse("http://proxy:+80").is_err());
        assert!(ProxyConfig::parse("http://proxy:99999").is_err());
        assert!(ProxyConfig::parse("http://:8080").is_err());
    }

    #[test]
    fn host_header_strips_ipv6_zone_id() {
        let mut u = Url::parse("http://example.com:8080/").unwrap();
        assert_eq!(host_header_value(&u), "example.com:8080");
        for raw in ["[fe80::1%25eth0]", "fe80::1%eth0", "[fe80::1]", "fe80::1"] {
            u.host = raw.to_string();
            u.port = 80;
            assert_eq!(host_header_value(&u), "[fe80::1]", "from {raw}");
            u.port = 8080;
            assert_eq!(host_header_value(&u), "[fe80::1]:8080", "from {raw}");
        }
    }

    #[test]
    fn proxy_parse_rejects_https() {
        let err = ProxyConfig::parse("https://proxy:443").unwrap_err();
        matches!(err, Error::UnsupportedScheme(_));
    }

    #[test]
    fn proxy_bypass_matches_suffix() {
        let mut req = Request::get("http://api.example.com/x").unwrap();
        req.proxy = Some(ProxyConfig::parse("http://proxy:8080").unwrap());
        req.no_proxy = vec!["example.com".into()];
        assert!(proxy_bypassed(&req));
        // sibling host not under example.com
        req.url = Url::parse("http://other.org/x").unwrap();
        assert!(!proxy_bypassed(&req));
    }

    #[test]
    fn proxy_bypass_wildcard() {
        let mut req = Request::get("http://anywhere/").unwrap();
        req.proxy = Some(ProxyConfig::parse("http://p:1").unwrap());
        req.no_proxy = vec!["*".into()];
        assert!(proxy_bypassed(&req));
    }

    #[test]
    fn connect_tunnel_happy_path() {
        // A tiny mock stream: serves the canned `HTTP/1.1 200 OK\r\n\r\n`
        // response and records everything written to it. Confirms that the
        // CONNECT line and Host: target are correctly framed and that the
        // tunnel completes without consuming any byte past the terminator.
        use std::io::{self, Cursor};
        struct Mock {
            written: Vec<u8>,
            reply: Cursor<Vec<u8>>,
            trailing: Vec<u8>, // bytes the reader would deliver AFTER the response
        }
        impl Read for Mock {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = self.reply.read(buf)?;
                if n == 0 && !self.trailing.is_empty() {
                    let take = buf.len().min(self.trailing.len());
                    buf[..take].copy_from_slice(&self.trailing[..take]);
                    self.trailing.drain(..take);
                    return Ok(take);
                }
                Ok(n)
            }
        }
        impl Write for Mock {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.written.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mut mock = Mock {
            written: Vec::new(),
            reply: Cursor::new(b"HTTP/1.1 200 Connection established\r\n\r\n".to_vec()),
            // Pretend the server pre-sent the first byte of a TLS
            // ClientHello immediately after the terminator. The tunnel
            // function must NOT have eaten it.
            trailing: vec![0x16],
        };
        let target = Url::parse("https://origin.example:443/").unwrap();
        let proxy = ProxyConfig {
            host: "proxy".into(),
            port: 3128,
            auth: Some(("u".into(), "p".into())),
        };
        connect_tunnel(&mut mock, &target, &proxy, &mut io::sink()).unwrap();

        let written = String::from_utf8(mock.written.clone()).unwrap();
        assert!(
            written.starts_with("CONNECT origin.example:443 HTTP/1.1\r\n"),
            "request line missing: {written:?}",
        );
        assert!(
            written.contains("Host: origin.example:443\r\n"),
            "Host header missing: {written:?}",
        );
        assert!(
            written.contains("Proxy-Authorization: Basic dTpw\r\n"),
            "auth header missing or wrong: {written:?}",
        );
        // The trailing 0x16 must still be readable through the same stream —
        // any BufReader-style prefetch would have stolen it.
        let mut byte = [0u8; 1];
        assert_eq!(mock.read(&mut byte).unwrap(), 1);
        assert_eq!(byte[0], 0x16, "next-layer byte was consumed by the tunnel");
    }

    #[test]
    fn connect_tunnel_reports_407() {
        use std::io::{self, Cursor};
        let payload =
            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n";
        let mut mock = std::io::Cursor::new(Vec::new());
        // We need a Read+Write; chain Cursor over a buffer that has the
        // canned reply followed by writes appended; the simplest is to use
        // two structs but for one test just inline a tiny helper.
        struct RW<'a> {
            inner: Cursor<&'a [u8]>,
            sink: &'a mut Vec<u8>,
        }
        impl<'a> Read for RW<'a> {
            fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
                self.inner.read(b)
            }
        }
        impl<'a> Write for RW<'a> {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                self.sink.extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut sink = Vec::new();
        let mut rw = RW {
            inner: Cursor::new(payload),
            sink: &mut sink,
        };
        let target = Url::parse("https://origin/").unwrap();
        let proxy = ProxyConfig {
            host: "p".into(),
            port: 1,
            auth: None,
        };
        let err = connect_tunnel(&mut rw, &target, &proxy, &mut io::sink()).unwrap_err();
        match err {
            Error::BadResponse(msg) => assert!(msg.contains("407"), "got {msg:?}"),
            other => panic!("unexpected: {other:?}"),
        }
        // unused so clippy doesn't complain about `mock`
        let _ = mock.write(&[]);
    }

    // --- Cutover P0: parity of `send_plain_via_core` with the legacy engine ---

    /// Reply `response` verbatim to the next `n` sequential connections, after
    /// draining each request head. Returns the bound port.
    fn serve_n(n: usize, response: Vec<u8>) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut served = 0;
            for conn in listener.incoming() {
                let Ok(mut sock) = conn else { continue };
                let mut buf = Vec::new();
                let mut byte = [0u8; 1];
                while sock.read(&mut byte).map(|r| r == 1).unwrap_or(false) {
                    buf.push(byte[0]);
                    if buf.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                let _ = sock.write_all(&response);
                crate::test_support::graceful_close(&mut sock);
                served += 1;
                if served >= n {
                    break;
                }
            }
        });
        port
    }

    #[test]
    fn send_reader_is_not_bounded_by_the_in_memory_cap() {
        // Advertise a Content-Length beyond MAX_BODY_BYTES but send only a few
        // real bytes. The streaming reader must still be constructed — the old
        // in-memory cap rejected this up front as "body too large". This is the
        // path `download_resumable` relies on for files larger than the cap.
        let big = MAX_BODY_BYTES as u64 + 4096;
        let mut resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {big}\r\n\r\n").into_bytes();
        resp.extend_from_slice(b"hello");
        let port = serve_n(1, resp);

        let mut reader = Request::get(&format!("http://127.0.0.1:{port}/"))
            .unwrap()
            .http11_only()
            .send_reader()
            .expect("send_reader must not reject a large Content-Length");
        assert_eq!(reader.status(), 200);
        let mut buf = [0u8; 5];
        let n = reader.read(&mut buf).unwrap();
        assert!(n > 0 && buf[..n] == b"hello"[..n]);
    }

    #[test]
    fn send_download_streams_past_the_in_memory_cap() {
        // A Content-Length beyond the cap must stream to the sink rather than be
        // rejected up front; the bytes actually delivered are written, and the
        // (unmet) promised length surfaces as a truncation, not "body too large".
        let big = MAX_BODY_BYTES as u64 + 4096;
        let mut resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {big}\r\n\r\n").into_bytes();
        resp.extend_from_slice(&vec![b'x'; 4096]);
        let port = serve_n(1, resp);

        let mut sink = Vec::new();
        let err = Request::get(&format!("http://127.0.0.1:{port}/"))
            .unwrap()
            .http11_only()
            .send_download(&mut sink, None, &mut io::sink())
            .unwrap_err();
        assert!(matches!(err, Error::UnexpectedEof), "got {err:?}");
        assert_eq!(sink.len(), 4096, "streamed bytes were written to the sink");
    }

    #[test]
    fn core_plain_get_parses_status_headers_body() {
        // The sans-IO plaintext path decodes status line, headers and a
        // Content-Length body into the public `Response` shape.
        let response =
            b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello world"
                .to_vec();
        let port = serve_n(1, response);
        let url = format!("http://127.0.0.1:{port}/");

        let core = send_plain_via_core(&Request::get(&url).unwrap(), &mut io::sink()).unwrap();
        assert_eq!(core.status, 200);
        assert_eq!(core.version, "HTTP/1.1");
        assert_eq!(core.reason, "OK");
        assert_eq!(core.body, b"hello world");
        assert!(core
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("content-length") && v == "11"));
    }

    #[test]
    fn p0_core_decodes_chunked_body() {
        let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".to_vec();
        let port = serve_n(1, response);
        let url = format!("http://127.0.0.1:{port}/");
        let core = send_plain_via_core(&Request::get(&url).unwrap(), &mut io::sink()).unwrap();
        assert_eq!(core.status, 200);
        assert_eq!(core.body, b"hello world");
    }

    #[test]
    fn p0_core_decompresses_gzip_body() {
        let plain = b"gzip body over the sans-IO core";
        let gz = compcol::vec::compress_to_vec::<compcol::gzip::Gzip>(plain).unwrap();
        let mut response =
            format!("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", gz.len())
                .into_bytes();
        response.extend_from_slice(&gz);
        let port = serve_n(1, response);
        let url = format!("http://127.0.0.1:{port}/");
        let core = send_plain_via_core(&Request::get(&url).unwrap(), &mut io::sink()).unwrap();
        assert_eq!(core.status, 200);
        assert_eq!(core.body, plain);
        // Decoding strips the now-stale Content-Encoding header (parity with legacy).
        assert!(!core
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-encoding")));
    }

    /// Serve one HTTPS request over a real socket as the test `localhost`
    /// server (a certificate the default trust store does not vouch for),
    /// replying `response` after draining the request head.
    fn serve_https_once(response: &'static [u8]) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            // A client that fails its trust policy aborts the handshake.
            if let Some(mut tls) = crate::tls::test_server::accept_trusted(&sock) {
                let mut buf = Vec::new();
                let mut byte = [0u8; 1];
                while tls.read(&mut byte).map(|n| n == 1).unwrap_or(false) {
                    buf.push(byte[0]);
                    if buf.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                let _ = tls.write_all(response);
                let _ = tls.flush();
            }
            // Close the TCP socket gracefully so Windows/macOS don't RST the
            // client mid-read.
            crate::test_support::graceful_close(&mut sock);
        });
        port
    }

    #[test]
    fn p1_https_core_get_over_real_socket() {
        // The sans-IO TLS path (TlsClient + io::blocking::drive) carries a real
        // HTTP/1.1 GET over a real TLS handshake, and surfaces TlsInfo.
        let port = serve_https_once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        );
        // Self-signed test cert → connect with verification off.
        let req = Request::get(&format!("https://127.0.0.1:{port}/"))
            .unwrap()
            .verify_tls(false);
        let resp = send_https_via_core(&req, &mut io::sink()).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"hello");
        let info = resp.tls.expect("TlsInfo populated from the handshake");
        assert!(info.version.is_some(), "negotiated TLS version present");
        assert!(
            !info.peer_certificates.is_empty(),
            "peer certificate chain present"
        );
    }

    // --- Cutover P2: connection pooling on the sans-IO core path ---

    /// Accept exactly ONE connection, then drop the listener so any later dial is
    /// refused, and serve `requests` sequential keep-alive request/response
    /// cycles on that single socket. A second request that succeeds therefore
    /// *proves* the socket was reused from the pool (a fresh dial would be
    /// refused). Returns the bound port.
    fn serve_keepalive(requests: usize, response: Vec<u8>) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            drop(listener); // refuse any subsequent (fresh-dial) connection
            for _ in 0..requests {
                let mut buf = Vec::new();
                let mut byte = [0u8; 1];
                while sock.read(&mut byte).map(|r| r == 1).unwrap_or(false) {
                    buf.push(byte[0]);
                    if buf.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                if buf.is_empty() {
                    break; // client hung up
                }
                let _ = sock.write_all(&response);
            }
            crate::test_support::graceful_close(&mut sock);
        });
        port
    }

    #[test]
    fn p2_core_plain_reuses_pooled_connection() {
        // Keep-alive response (Content-Length framed, no Connection: close).
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi".to_vec();
        let port = serve_keepalive(2, response);
        let url = format!("http://127.0.0.1:{port}/");

        // First request dials fresh and parks the warm socket.
        let r1 = send_plain_via_core(&Request::get(&url).unwrap(), &mut io::sink()).unwrap();
        assert_eq!(r1.body, b"hi");
        // Second request MUST reuse the parked socket — a fresh dial would be
        // refused (the server dropped its listener after one accept).
        let r2 = send_plain_via_core(&Request::get(&url).unwrap(), &mut io::sink()).unwrap();
        assert_eq!(r2.body, b"hi");
    }

    #[test]
    fn p2_core_plain_close_response_is_not_pooled() {
        let response =
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi".to_vec();
        let port = serve_n(1, response);
        let url = format!("http://127.0.0.1:{port}/");
        let r1 = send_plain_via_core(&Request::get(&url).unwrap(), &mut io::sink()).unwrap();
        assert_eq!(r1.body, b"hi");
        assert!(
            core_pool_checkout_plain(&Request::get(&url).unwrap()).is_none(),
            "a Connection: close response must not be pooled"
        );
    }

    /// TLS keep-alive server: accept one connection, then serve `requests`
    /// sequential cycles over a single TLS session (proving session reuse).
    fn serve_https_keepalive(requests: usize, response: &'static [u8]) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            drop(listener);
            if let Some(mut tls) = crate::tls::test_server::accept_trusted(&sock) {
                for _ in 0..requests {
                    let mut buf = Vec::new();
                    let mut byte = [0u8; 1];
                    while tls.read(&mut byte).map(|n| n == 1).unwrap_or(false) {
                        buf.push(byte[0]);
                        if buf.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                    if buf.is_empty() {
                        break;
                    }
                    let _ = tls.write_all(response);
                    let _ = tls.flush();
                }
            }
            // Close the TCP socket gracefully so Windows/macOS don't RST the
            // client mid-read.
            crate::test_support::graceful_close(&mut sock);
        });
        port
    }

    #[test]
    fn p2_core_tls_reuses_pooled_session() {
        // The test server uses a self-signed cert, so the request must run with
        // verification off — which makes it pool-*ineligible* through the public
        // `send_https_via_core` gate. So drive `run_https_core` directly with
        // `may_pool` forced on, and check out the parked session straight from
        // the pool, to exercise the reuse plumbing end to end.
        let port = serve_https_keepalive(2, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
        let req = Request::get(&format!("https://127.0.0.1:{port}/"))
            .unwrap()
            .verify_tls(false);
        let key = pool_key_for(&req);

        // Leg 1: fresh handshake; park the warm (socket, engine).
        let (tcp, _g, nl) = tcp_connect_cancellable(&req, &mut io::sink()).unwrap();
        let r1 = run_https_core(
            tcp,
            &req,
            None,
            true,
            Some((std::time::Instant::now(), nl, Duration::ZERO)),
            &mut false,
            &mut io::sink(),
        )
        .unwrap();
        assert_eq!(r1.body, b"hi");

        // The session must now be parked.
        let parked = crate::pool::core_tls()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .checkout(&key);
        let (tcp2, engine) = parked.expect("warm TLS session should be parked after leg 1");

        // Leg 2: resume the pooled session — no fresh dial, no new handshake (the
        // server dropped its listener and serves one TLS session).
        let r2 = run_https_core(
            tcp2,
            &req,
            Some(engine),
            false,
            None,
            &mut false,
            &mut io::sink(),
        )
        .unwrap();
        assert_eq!(r2.body, b"hi");
    }

    // --- Cutover P3: post-handshake trust policy on the sans-IO HTTPS path ---

    #[test]
    fn p3_core_tls_pin_mismatch_fails_closed() {
        // Pinning is enforced after the handshake even with verification off, so
        // a wrong pin must fail closed (no body returned).
        let port = serve_https_once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
        );
        // 32 zero bytes, base64 — guaranteed not to match the real cert's SPKI.
        let wrong_pin = "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let req = Request::get(&format!("https://127.0.0.1:{port}/"))
            .unwrap()
            .verify_tls(false)
            .pinned_pubkey(wrong_pin);
        let err = send_https_via_core(&req, &mut io::sink());
        assert!(err.is_err(), "a pin mismatch must fail closed: {err:?}");
    }

    #[test]
    fn p3_core_tls_verify_callback_reject_fails() {
        let port = serve_https_once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
        );
        let req = Request::get(&format!("https://127.0.0.1:{port}/"))
            .unwrap()
            .verify_tls(false)
            .tls_verify_callback(crate::tls::VerifyCallback::new(|_| {
                crate::tls::CertVerdict::Reject
            }));
        let err = send_https_via_core(&req, &mut io::sink());
        assert!(err.is_err(), "callback Reject must fail: {err:?}");
    }

    #[test]
    fn p3_core_tls_verify_callback_accept_succeeds() {
        let port = serve_https_once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
        );
        let req = Request::get(&format!("https://127.0.0.1:{port}/"))
            .unwrap()
            .verify_tls(false)
            .tls_verify_callback(crate::tls::VerifyCallback::new(|_| {
                crate::tls::CertVerdict::Accept
            }));
        let resp = send_https_via_core(&req, &mut io::sink()).expect("callback Accept succeeds");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"hi");
    }

    // `redirect_request` is the single transform shared by every HTTP redirect
    // path (buffered `send_to_inner`, streaming `stream_h1`, and reader
    // `send_reader`). These lock in its security-critical rules directly.

    /// Case-insensitive lookup into a `Request`'s header list.
    fn req_header<'a>(r: &'a Request, name: &str) -> Option<&'a str> {
        r.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    #[test]
    fn redirect_location_ignores_empty_values() {
        let hdrs = |v: &str| vec![("Location".to_string(), v.to_string())];
        assert_eq!(redirect_location(&hdrs("/next")), Some("/next"));
        assert_eq!(redirect_location(&hdrs(" /next ")), Some("/next"));
        assert_eq!(redirect_location(&hdrs("")), None);
        assert_eq!(redirect_location(&hdrs("   ")), None);
        assert_eq!(redirect_location(&[]), None);
    }

    #[test]
    fn redirect_cross_host_302_drops_creds_and_downgrades_post_to_get() {
        let req = Request::new("POST", "https://a.example/one")
            .unwrap()
            .header("Authorization", "Bearer secret")
            .header("Cookie", "sid=1")
            .header("Content-Type", "text/plain")
            .body(b"payload".to_vec());
        let next = redirect_request(req, 302, "https://b.example/two", &mut io::sink()).unwrap();
        assert_eq!(next.method, "GET");
        assert!(next.body.is_empty());
        assert!(req_header(&next, "authorization").is_none());
        assert!(req_header(&next, "cookie").is_none());
        assert!(req_header(&next, "content-type").is_none());
        assert_eq!(next.url.host, "b.example");
    }

    #[test]
    fn redirect_same_host_307_preserves_method_body_and_creds() {
        let req = Request::new("POST", "https://a.example/one")
            .unwrap()
            .header("Authorization", "Bearer secret")
            .body(b"payload".to_vec());
        let next = redirect_request(req, 307, "https://a.example/two", &mut io::sink()).unwrap();
        assert_eq!(next.method, "POST");
        assert_eq!(next.body, b"payload");
        assert_eq!(req_header(&next, "authorization"), Some("Bearer secret"));
    }

    #[test]
    fn redirect_same_host_302_keeps_creds_but_still_downgrades_post() {
        let req = Request::new("POST", "https://a.example/one")
            .unwrap()
            .header("Authorization", "Bearer secret")
            .body(b"payload".to_vec());
        let next = redirect_request(req, 302, "https://a.example/two", &mut io::sink()).unwrap();
        assert_eq!(next.method, "GET");
        assert!(next.body.is_empty());
        // Same host, so credentials survive.
        assert_eq!(req_header(&next, "authorization"), Some("Bearer secret"));
    }

    #[test]
    fn redirect_trusted_keeps_creds_cross_host() {
        let req = Request::get("https://a.example/one")
            .unwrap()
            .redirect_trusted(true)
            .header("Authorization", "Bearer secret");
        let next = redirect_request(req, 302, "https://b.example/two", &mut io::sink()).unwrap();
        assert_eq!(req_header(&next, "authorization"), Some("Bearer secret"));
    }

    #[test]
    fn redirect_to_non_http_scheme_is_rejected() {
        let req = Request::get("https://a.example/one").unwrap();
        let err = redirect_request(req, 302, "ftp://a.example/two", &mut io::sink());
        assert!(matches!(err, Err(Error::UnsupportedScheme(_))));
    }

    #[test]
    fn redirect_emits_trace_line() {
        let req = Request::get("https://a.example/one").unwrap();
        let mut trace = Vec::new();
        let _ = redirect_request(req, 302, "https://b.example/two", &mut trace).unwrap();
        let s = String::from_utf8(trace).unwrap();
        assert!(s.contains("Following redirect to"));
        assert!(s.contains("b.example"));
    }

    // --- Review fixes: 1xx, pooling, redirects, framing, auth, signing ---

    /// Read one request (head + Content-Length body) off `sock`; `None` on EOF.
    fn read_request(sock: &mut impl Read) -> Option<String> {
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            match sock.read(&mut byte) {
                Ok(1) => buf.push(byte[0]),
                _ => return None,
            }
        }
        let head = String::from_utf8_lossy(&buf).to_string();
        let len = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())?
            })
            .unwrap_or(0);
        let mut body = vec![0u8; len];
        sock.read_exact(&mut body).ok()?;
        Some(head)
    }

    #[test]
    fn interim_103_does_not_poison_pooled_connection() {
        // Request A gets a 103 first and its real 200 in a *later* packet. The
        // 103 must not be taken as A's response — otherwise A's 200 stays on the
        // pooled socket and request B would read A's body.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            read_request(&mut sock).unwrap();
            sock.write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n")
                .unwrap();
            std::thread::sleep(Duration::from_millis(100));
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nsecret-for-A")
                .unwrap();
            if read_request(&mut sock).is_some() {
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfor-B");
            }
            crate::test_support::graceful_close(&mut sock);
        });
        let url = format!("http://127.0.0.1:{port}/");
        let a = Request::get(&url).unwrap().send().unwrap();
        assert_eq!((a.status, a.body.as_slice()), (200, &b"secret-for-A"[..]));
        let b = Request::get(&url).unwrap().send().unwrap();
        assert_eq!((b.status, b.body.as_slice()), (200, &b"for-B"[..]));
    }

    #[test]
    fn legacy_reader_skips_interim_heads() {
        // The streaming (legacy `read_head`) path skips 100/103 too.
        let port = serve_n(
            1,
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody"
                .to_vec(),
        );
        let mut sink = Vec::new();
        let resp = Request::get(&format!("http://127.0.0.1:{port}/"))
            .unwrap()
            .send_download(&mut sink, None, &mut io::sink())
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(sink, b"body");
    }

    #[test]
    fn switching_protocols_response_is_never_pooled() {
        let resp = Response {
            status: 101,
            reason: "Switching Protocols".into(),
            version: "HTTP/1.1".into(),
            headers: vec![("Content-Length".into(), "0".into())],
            body: Vec::new(),
            timing: Timing::default(),
            final_url: String::new(),
            tls: None,
        };
        assert!(!response_is_reusable("GET", &resp));
    }

    #[test]
    fn head_and_304_with_content_encoding_do_not_fail_decode() {
        // An empty body carrying `Content-Encoding: gzip` has nothing to decode.
        let port = serve_n(
            1,
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 20\r\nConnection: close\r\n\r\n"
                .to_vec(),
        );
        let resp = Request::new("HEAD", &format!("http://127.0.0.1:{port}/"))
            .unwrap()
            .send()
            .unwrap();
        assert_eq!(resp.status, 200);
        assert!(resp.body.is_empty());
        // The representation's encoding stays advertised for a HEAD.
        assert_eq!(resp.header("content-encoding"), Some("gzip"));

        let port = serve_n(
            1,
            b"HTTP/1.1 304 Not Modified\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\n"
                .to_vec(),
        );
        let resp = Request::get(&format!("http://127.0.0.1:{port}/"))
            .unwrap()
            .send()
            .unwrap();
        assert_eq!(resp.status, 304);
    }

    #[test]
    fn repeated_content_encoding_lines_are_combined() {
        // `identity` on one line, `gzip` on another: the body is gzip. Using
        // only the first line would hand back the compressed bytes.
        let gz = compcol::vec::compress_to_vec::<compcol::gzip::Gzip>(b"combined").unwrap();
        let headers = vec![
            ("Content-Encoding".to_string(), "identity".to_string()),
            ("Content-Encoding".to_string(), "gzip".to_string()),
        ];
        let (h, body) = maybe_decode_body(headers, gz, true, &mut io::sink()).unwrap();
        assert_eq!(body, b"combined");
        assert!(!h
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-encoding")));
    }

    #[test]
    fn pooled_post_is_not_replayed_after_a_partial_response() {
        // Leg 1 parks a keep-alive socket. Leg 2 (a POST) reuses it; the server
        // starts answering, then dies mid-body. The POST was delivered and
        // possibly acted on, so it must fail — not be silently re-sent.
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let posts = Arc::new(AtomicUsize::new(0));
        let seen = posts.clone();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut sock) = conn else { continue };
                while let Some(head) = read_request(&mut sock) {
                    if head.starts_with("POST") {
                        seen.fetch_add(1, Ordering::SeqCst);
                        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc");
                        break; // die mid-body
                    }
                    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                }
                crate::test_support::graceful_close(&mut sock);
            }
        });
        let url = format!("http://127.0.0.1:{port}/pay");
        let r1 = Request::get(&url).unwrap().send().unwrap();
        assert_eq!(r1.body, b"ok");
        let err = Request::new("POST", &url)
            .unwrap()
            .body(b"amount=1".to_vec())
            .send()
            .unwrap_err();
        assert!(matches!(err, Error::UnexpectedEof), "got {err:?}");
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(posts.load(Ordering::SeqCst), 1, "POST must not be replayed");
    }

    #[test]
    fn stale_pooled_socket_still_retries() {
        // The complementary case: the server closed the idle pooled socket
        // before answering anything, so a fresh dial retry is correct.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            // Conn 1: answer once (keep-alive), then close while idle.
            let (mut s1, _) = listener.accept().unwrap();
            read_request(&mut s1).unwrap();
            s1.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n1")
                .unwrap();
            crate::test_support::graceful_close(&mut s1);
            // Conn 2: the retried request.
            let (mut s2, _) = listener.accept().unwrap();
            read_request(&mut s2).unwrap();
            s2.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n2")
                .unwrap();
            crate::test_support::graceful_close(&mut s2);
        });
        let url = format!("http://127.0.0.1:{port}/");
        assert_eq!(Request::get(&url).unwrap().send().unwrap().body, b"1");
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(Request::get(&url).unwrap().send().unwrap().body, b"2");
    }

    fn serve_https_close_delimited(close_notify: bool) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            if let Some(mut tls) = crate::tls::test_server::accept_trusted(&sock) {
                let mut buf = Vec::new();
                let mut byte = [0u8; 1];
                while tls.read(&mut byte).map(|n| n == 1).unwrap_or(false) {
                    buf.push(byte[0]);
                    if buf.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                // No Content-Length / chunked: the body ends at the close.
                let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\npartial");
                let _ = tls.flush();
                if close_notify {
                    let _ = tls.close();
                }
            }
            crate::test_support::graceful_close(&mut sock);
        });
        port
    }

    #[test]
    fn close_delimited_https_body_requires_close_notify() {
        // TLS-1 on the sans-IO HTTPS path: without close_notify the transport
        // EOF may be an attacker truncating the body.
        let port = serve_https_close_delimited(false);
        let req = Request::get(&format!("https://127.0.0.1:{port}/"))
            .unwrap()
            .verify_tls(false);
        let err = send_https_via_core(&req, &mut io::sink()).unwrap_err();
        assert!(matches!(err, Error::UnexpectedEof), "got {err:?}");

        let port = serve_https_close_delimited(true);
        let req = Request::get(&format!("https://127.0.0.1:{port}/"))
            .unwrap()
            .verify_tls(false);
        let resp = send_https_via_core(&req, &mut io::sink()).unwrap();
        assert_eq!(resp.body, b"partial");
    }

    fn redirect_method(method: &str, status: u16, keep_post: bool) -> (String, bool) {
        let mut req = Request::new(method, "https://a.example/one")
            .unwrap()
            .header("Content-Type", "text/plain")
            .body(b"payload".to_vec());
        if keep_post {
            req = req.keep_post_on(status);
        }
        let next = redirect_request(req, status, "/two", &mut io::sink()).unwrap();
        (next.method, next.body.is_empty())
    }

    #[test]
    fn redirect_method_rewrite_follows_rfc9110_and_curl() {
        // 301/302 rewrite only POST.
        assert_eq!(redirect_method("POST", 301, false), ("GET".into(), true));
        assert_eq!(redirect_method("POST", 302, false), ("GET".into(), true));
        for m in ["PUT", "DELETE", "PATCH"] {
            for st in [301, 302] {
                assert_eq!(
                    redirect_method(m, st, false),
                    (m.to_string(), false),
                    "{m} on {st}"
                );
            }
        }
        // 303 turns everything but GET/HEAD into GET.
        assert_eq!(redirect_method("PUT", 303, false), ("GET".into(), true));
        assert_eq!(redirect_method("POST", 303, false), ("GET".into(), true));
        assert_eq!(redirect_method("HEAD", 303, false).0, "HEAD");
        // --post30x keeps a POST, but never another method on a 303.
        assert_eq!(redirect_method("POST", 302, true), ("POST".into(), false));
        assert_eq!(redirect_method("POST", 303, true), ("POST".into(), false));
        assert_eq!(redirect_method("PUT", 303, true), ("GET".into(), true));
        // 307/308 never rewrite.
        assert_eq!(redirect_method("POST", 307, false), ("POST".into(), false));
        assert_eq!(redirect_method("PUT", 308, false), ("PUT".into(), false));
    }

    #[test]
    fn legacy_reader_joins_obs_fold() {
        let mut r = io::BufReader::new(io::Cursor::new(
            b"HTTP/1.1 200 OK\r\nX-A: one\r\n two\r\nContent-Length: 0\r\n\r\n".to_vec(),
        ));
        let resp = read_response(&mut r, "GET", true, &mut io::sink()).unwrap();
        assert_eq!(resp.header("x-a"), Some("one two"));
    }

    #[test]
    fn read_chunked_does_not_preallocate_the_claimed_size() {
        // A ~256 MiB chunk-size with 3 real bytes: fails as truncated without
        // first reserving the claimed size.
        let mut r = io::Cursor::new(b"FFFFFF0\r\nabc".to_vec());
        assert!(matches!(read_chunked(&mut r), Err(Error::UnexpectedEof)));
        // Overflowing hex sizes are rejected, not wrapped.
        let mut r = io::Cursor::new(b"1FFFFFFFFFFFFFFFF\r\n".to_vec());
        assert!(matches!(read_chunked(&mut r), Err(Error::BadResponse(_))));
    }

    #[test]
    fn upload_progress_excludes_failed_writes_and_uses_u64_totals() {
        struct FailAfterFirstChunk(usize);
        impl Write for FailAfterFirstChunk {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.0 += 1;
                // First the head, then a successfully written body chunk.
                if self.0 <= 2 {
                    Ok(data.len())
                } else {
                    Err(io::ErrorKind::BrokenPipe.into())
                }
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let req = Request::new("PUT", "http://example.com/")
            .unwrap()
            .body_reader(io::repeat(0), 1u64 << 33)
            .on_upload_progress(move |sent, total| tx.send((sent, total)).unwrap());
        let err = write_request(FailAfterFirstChunk(0), &req, false, &mut io::sink()).unwrap_err();
        assert!(matches!(err, Error::Io(e) if e.kind() == io::ErrorKind::BrokenPipe));
        assert_eq!(
            rx.try_iter().collect::<Vec<_>>(),
            [(16_384, Some(1u64 << 33))]
        );
    }

    #[test]
    fn upload_reader_keeps_u64_length_and_stops_on_early_eof() {
        let req = Request::new("PUT", "http://example.com/")
            .unwrap()
            .body_reader(io::Cursor::new(b"few"), 1u64 << 32);
        let mut wire = Vec::new();
        let err = write_request(&mut wire, &req, false, &mut io::sink()).unwrap_err();
        assert!(matches!(err, Error::UnexpectedEof));
        assert!(String::from_utf8(wire)
            .unwrap()
            .contains("Content-Length: 4294967296\r\n"));
    }

    #[test]
    fn upload_reader_over_connect_and_tls() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = format!("http://{}", listener.local_addr().unwrap());
        let timeout = Duration::from_secs(10);
        let server = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            tcp.set_read_timeout(Some(timeout)).unwrap();
            let connect = read_request(&mut tcp).unwrap();
            assert!(connect.starts_with("CONNECT localhost:443 "));
            tcp.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
            let mut tls = crate::tls::test_server::accept_trusted(&tcp).unwrap();
            let mut input = BufReader::new(&mut tls);
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                assert_ne!(input.read_line(&mut head).unwrap(), 0);
            }
            assert!(head.starts_with("PUT /file HTTP/1.1\r\n"));
            assert!(head.contains("Content-Length: 100000\r\n"));
            let mut body = vec![0; 100_000];
            input.read_exact(&mut body).unwrap();
            assert!(body.iter().all(|b| *b == 42));
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
            tls.flush().unwrap();
            drop(tls);
            crate::test_support::graceful_close(&mut tcp);
        });
        let ca = crate::tls::test_server::ca_file();
        let mut response = Request::new("PUT", "https://localhost/file")
            .unwrap()
            .proxy(&proxy)
            .unwrap()
            .http11_only()
            .ca_bundle(ca.to_str().unwrap())
            .read_timeout(Some(timeout))
            .body_reader(io::repeat(42), 100_000)
            .send_reader()
            .unwrap();
        let mut body = String::new();
        response.read_to_string(&mut body).unwrap();
        assert_eq!(body, "ok");
        server.join().unwrap();
        let _ = std::fs::remove_file(ca);
    }

    // The proxy withholds the end of the body until the caller has actually
    // read the first chunk. A buffered reader would deadlock until timeout.
    fn check_proxy_reader(https: bool) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = format!("http://u:p@{}", listener.local_addr().unwrap());
        let (resume, wait) = std::sync::mpsc::channel();
        let timeout = Duration::from_secs(10);
        let server = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            tcp.set_read_timeout(Some(timeout)).unwrap();
            let request = read_request(&mut tcp).unwrap();
            assert!(request.contains("Proxy-Authorization: Basic dTpw\r\n"));
            let mut stream: Box<dyn Write> = if https {
                assert!(request.starts_with("CONNECT localhost:443 HTTP/1.1\r\n"));
                tcp.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .unwrap();
                let mut tls = crate::tls::test_server::accept_trusted(&tcp).unwrap();
                let inner = read_request(&mut tls).unwrap();
                assert!(inner.starts_with("GET /stream HTTP/1.1\r\n"));
                assert!(!inner.to_ascii_lowercase().contains("proxy-authorization"));
                Box::new(tls)
            } else {
                assert!(request.starts_with("GET http://localhost/stream HTTP/1.1\r\n"));
                Box::new(&mut tcp)
            };
            stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\none\r\n").unwrap();
            stream.flush().unwrap();
            wait.recv_timeout(timeout)
                .expect("client buffered the response");
            stream.write_all(b"3\r\ntwo\r\n0\r\n\r\n").unwrap();
            stream.flush().unwrap();
            drop(stream);
            crate::test_support::graceful_close(&mut tcp);
        });
        let scheme = if https { "https" } else { "http" };
        let mut req = Request::get(&format!("{scheme}://localhost/stream"))
            .unwrap()
            .proxy(&proxy)
            .unwrap()
            .http11_only()
            .read_timeout(Some(timeout));
        let ca = crate::tls::test_server::ca_file();
        if https {
            req = req.ca_bundle(ca.to_str().unwrap());
        }
        let mut reader = req.send_reader().unwrap();
        let _ = std::fs::remove_file(ca);
        assert_eq!(reader.status(), 200);
        let mut first = [0; 3];
        reader.read_exact(&mut first).unwrap();
        assert_eq!(&first, b"one");
        resume.send(()).unwrap();
        assert_eq!(read_all(reader), b"two");
        server.join().unwrap();
    }

    #[test]
    fn send_reader_streams_through_forward_proxy() {
        check_proxy_reader(false);
    }

    #[test]
    fn send_reader_streams_through_connect_tunnel() {
        check_proxy_reader(true);
    }

    #[test]
    fn send_reader_streams_chunked_bodies() {
        // A chunked body is de-chunked incrementally (not buffered), with
        // extensions and trailers handled like the buffered decoder.
        let port = serve_n(
            1,
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
              5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: t\r\n\r\n"
                .to_vec(),
        );
        let mut reader = Request::get(&format!("http://127.0.0.1:{port}/"))
            .unwrap()
            .send_reader()
            .unwrap();
        assert!(matches!(reader.inner, BodyInner::Stream(_)));
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"hello world");

        // A chunked body cut off mid-chunk surfaces as an error, not a short read.
        let port = serve_n(
            1,
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\na\r\nabc".to_vec(),
        );
        let mut reader = Request::get(&format!("http://127.0.0.1:{port}/"))
            .unwrap()
            .send_reader()
            .unwrap();
        let err = reader.read_to_end(&mut Vec::new()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    // --- Streamed HTTP/1.1 responses on pooled connections (issue #40) ---

    /// Keep-alive server that answers every request on every connection with
    /// `response` and counts the connections it accepted — the proof of reuse.
    /// Returns the origin URL and the counter.
    fn serve_counted(response: &'static [u8]) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let counter = accepts.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut sock) = conn else { continue };
                counter.fetch_add(1, Ordering::SeqCst);
                std::thread::spawn(move || {
                    while read_request(&mut sock).is_some() {
                        if sock.write_all(response).is_err() {
                            break;
                        }
                    }
                    crate::test_support::graceful_close(&mut sock);
                });
            }
        });
        (format!("http://127.0.0.1:{port}/"), accepts)
    }

    /// Hold the pool caps steady for a reuse test (another test reconfigures
    /// them), and on drop take back whatever the test left parked so the
    /// process-wide pool doesn't fill up with this test's dead sockets.
    struct PoolScope {
        url: String,
        _caps: std::sync::MutexGuard<'static, ()>,
    }

    impl PoolScope {
        fn new(url: &str) -> PoolScope {
            PoolScope {
                url: url.to_string(),
                _caps: crate::pool::CAP_TEST_LOCK
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()),
            }
        }

        /// Number of plaintext connections parked for the origin (drains them).
        fn drain(&self) -> usize {
            let req = Request::get(&self.url).unwrap();
            let mut n = 0;
            while core_pool_checkout_plain(&req).is_some() {
                n += 1;
            }
            n
        }
    }

    impl Drop for PoolScope {
        fn drop(&mut self) {
            self.drain();
        }
    }

    fn accepted(counter: &Arc<std::sync::atomic::AtomicUsize>) -> usize {
        counter.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn read_all(mut reader: BodyReader) -> Vec<u8> {
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        out
    }

    #[test]
    fn send_reader_reuses_connection_for_content_length_bodies() {
        let (url, accepts) = serve_counted(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        let pool = PoolScope::new(&url);
        for _ in 0..2 {
            let reader = Request::get(&url).unwrap().send_reader().unwrap();
            assert_eq!(read_all(reader), b"hello");
        }
        // A reader that takes exactly the announced length and never asks for
        // the trailing `Ok(0)` has still read the body to its end.
        let mut reader = Request::get(&url).unwrap().send_reader().unwrap();
        let mut exact = [0u8; 5];
        reader.read_exact(&mut exact).unwrap();
        assert_eq!(&exact, b"hello");
        assert_eq!(
            pool.drain(),
            1,
            "connection is back before the reader drops"
        );
        drop(reader);
        assert_eq!(accepted(&accepts), 1, "three requests, one connection");
    }

    #[test]
    fn send_reader_reuses_connection_for_chunked_bodies() {
        let (url, accepts) = serve_counted(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
              5\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: t\r\n\r\n",
        );
        let _pool = PoolScope::new(&url);
        for _ in 0..3 {
            let reader = Request::get(&url).unwrap().send_reader().unwrap();
            assert_eq!(read_all(reader), b"hello world");
        }
        assert_eq!(accepted(&accepts), 1);
    }

    #[test]
    fn send_reader_returns_bodiless_responses_to_the_pool() {
        // 204 (and HEAD, 304, `Content-Length: 0`) end with their head: the
        // connection is reusable without a single body read.
        let (url, accepts) = serve_counted(b"HTTP/1.1 204 No Content\r\n\r\n");
        let pool = PoolScope::new(&url);
        let r1 = Request::get(&url).unwrap().send_reader().unwrap();
        assert_eq!(r1.status(), 204);
        let r2 = Request::new("HEAD", &url).unwrap().send_reader().unwrap();
        assert_eq!(read_all(r2), b"");
        drop(r1);
        assert_eq!(accepted(&accepts), 1);
        assert_eq!(pool.drain(), 1);

        let (url, accepts) = serve_counted(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        drop(pool);
        let _pool = PoolScope::new(&url);
        for _ in 0..2 {
            let _unread = Request::get(&url).unwrap().send_reader().unwrap();
        }
        assert_eq!(accepted(&accepts), 1);
    }

    #[test]
    fn send_streaming_and_send_download_reuse_connections() {
        let (url, accepts) = serve_counted(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        let _pool = PoolScope::new(&url);
        for _ in 0..2 {
            let mut got = Vec::new();
            let mut status = 0;
            let resp = Request::get(&url)
                .unwrap()
                .send_streaming(
                    |head| status = head.status,
                    |chunk| {
                        got.extend_from_slice(chunk);
                        Ok(())
                    },
                )
                .unwrap();
            assert_eq!((status, resp.status), (200, 200));
            assert_eq!(got, b"hello");
        }
        for _ in 0..2 {
            let mut sink = Vec::new();
            let mut trace = Vec::new();
            Request::get(&url)
                .unwrap()
                .send_download(&mut sink, None, &mut trace)
                .unwrap();
            assert_eq!(sink, b"hello");
            let trace = String::from_utf8_lossy(&trace);
            assert!(trace.contains("* Reusing existing connection from pool"));
            assert!(trace.contains("* Connection kept alive (pooled)"));
        }
        assert_eq!(accepted(&accepts), 1, "four streamed requests, one dial");
    }

    #[test]
    fn send_download_reuses_connection_for_chunked_bodies() {
        let (url, accepts) = serve_counted(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        );
        let _pool = PoolScope::new(&url);
        for _ in 0..2 {
            let mut sink = Vec::new();
            Request::get(&url)
                .unwrap()
                .send_download(&mut sink, None, &mut io::sink())
                .unwrap();
            assert_eq!(sink, b"abc");
        }
        assert_eq!(accepted(&accepts), 1);
    }

    #[test]
    fn send_reader_and_send_share_one_pool() {
        let (url, accepts) = serve_counted(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        let _pool = PoolScope::new(&url);
        // buffered -> streamed -> buffered -> streamed (callback) -> buffered.
        assert_eq!(Request::get(&url).unwrap().send().unwrap().body, b"ok");
        assert_eq!(
            read_all(Request::get(&url).unwrap().send_reader().unwrap()),
            b"ok"
        );
        assert_eq!(Request::get(&url).unwrap().send().unwrap().body, b"ok");
        Request::get(&url)
            .unwrap()
            .send_streaming(|_| {}, |_| Ok(()))
            .unwrap();
        assert_eq!(Request::get(&url).unwrap().send().unwrap().body, b"ok");
        assert_eq!(accepted(&accepts), 1);
    }

    #[test]
    fn half_read_streamed_body_is_not_pooled() {
        static BIG: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        let response = BIG.get_or_init(|| {
            let mut r = b"HTTP/1.1 200 OK\r\nContent-Length: 200000\r\n\r\n".to_vec();
            r.resize(r.len() + 200_000, b'x');
            r
        });
        let (url, accepts) = serve_counted(response);
        let pool = PoolScope::new(&url);
        let mut reader = Request::get(&url).unwrap().send_reader().unwrap();
        let mut some = [0u8; 10];
        reader.read_exact(&mut some).unwrap();
        drop(reader);
        assert_eq!(
            pool.drain(),
            0,
            "a body dropped before its end must not pool"
        );
        // The next request dials afresh rather than reading the leftover body.
        let reader = Request::get(&url).unwrap().send_reader().unwrap();
        assert_eq!(read_all(reader).len(), 200_000);
        assert_eq!(accepted(&accepts), 2);
    }

    #[test]
    fn streamed_connection_close_response_is_not_pooled() {
        let (url, accepts) =
            serve_counted(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi");
        let pool = PoolScope::new(&url);
        let reader = Request::get(&url).unwrap().send_reader().unwrap();
        assert_eq!(read_all(reader), b"hi");
        assert_eq!(pool.drain(), 0, "Connection: close must not pool");
        let mut sink = Vec::new();
        Request::get(&url)
            .unwrap()
            .send_download(&mut sink, None, &mut io::sink())
            .unwrap();
        assert_eq!(sink, b"hi");
        assert_eq!(pool.drain(), 0);
        assert_eq!(accepted(&accepts), 2);

        // HTTP/1.0 without `Connection: keep-alive` closes too.
        let (url, _) = serve_counted(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nhi");
        drop(pool);
        let pool = PoolScope::new(&url);
        assert_eq!(
            read_all(Request::get(&url).unwrap().send_reader().unwrap()),
            b"hi"
        );
        assert_eq!(pool.drain(), 0);
    }

    #[test]
    fn close_delimited_streamed_body_is_not_pooled() {
        // No framing: the body runs to the connection close, so there is no
        // connection left to give back.
        let port = serve_n(1, b"HTTP/1.1 200 OK\r\n\r\nuntil close".to_vec());
        let url = format!("http://127.0.0.1:{port}/");
        let pool = PoolScope::new(&url);
        let reader = Request::get(&url).unwrap().send_reader().unwrap();
        assert_eq!(read_all(reader), b"until close");
        assert_eq!(pool.drain(), 0);
    }

    #[test]
    fn stale_pooled_connection_is_retried_by_streamed_requests() {
        // Each connection answers exactly one request, then closes while idle —
        // although the response promised keep-alive. Every later request finds
        // a dead pooled socket and must transparently redial.
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let counter = accepts.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut sock) = conn else { continue };
                let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
                if read_request(&mut sock).is_some() {
                    let _ = sock.write_all(
                        format!("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{n}").as_bytes(),
                    );
                }
                crate::test_support::graceful_close(&mut sock);
            }
        });
        let url = format!("http://127.0.0.1:{port}/");
        let _pool = PoolScope::new(&url);
        assert_eq!(
            read_all(Request::get(&url).unwrap().send_reader().unwrap()),
            b"1"
        );
        std::thread::sleep(Duration::from_millis(100));
        // A non-idempotent request is retried too: nothing of a response had
        // arrived on the stale socket (the rule `send` applies).
        let reader = Request::new("POST", &url)
            .unwrap()
            .body(b"x=1".to_vec())
            .send_reader()
            .unwrap();
        assert_eq!(read_all(reader), b"2");
        std::thread::sleep(Duration::from_millis(100));
        let mut sink = Vec::new();
        let mut trace = Vec::new();
        Request::get(&url)
            .unwrap()
            .send_download(&mut sink, None, &mut trace)
            .unwrap();
        assert_eq!(sink, b"3");
        assert!(String::from_utf8_lossy(&trace).contains("* Pooled connection unusable"));
        assert_eq!(accepted(&accepts), 3);
    }

    #[test]
    fn streamed_post_is_not_replayed_once_a_response_started() {
        // The pooled socket answers the POST's head, then dies mid-body: the
        // request was delivered, so the failure surfaces in the body read and
        // nothing is re-sent.
        use std::sync::atomic::{AtomicUsize, Ordering};
        let posts = Arc::new(AtomicUsize::new(0));
        let seen = posts.clone();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut sock) = conn else { continue };
                while let Some(head) = read_request(&mut sock) {
                    if head.starts_with("POST") {
                        seen.fetch_add(1, Ordering::SeqCst);
                        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc");
                        break; // die mid-body
                    }
                    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                }
                crate::test_support::graceful_close(&mut sock);
            }
        });
        let url = format!("http://127.0.0.1:{port}/pay");
        let pool = PoolScope::new(&url);
        assert_eq!(
            read_all(Request::get(&url).unwrap().send_reader().unwrap()),
            b"ok"
        );
        let mut reader = Request::new("POST", &url)
            .unwrap()
            .body(b"amount=1".to_vec())
            .send_reader()
            .unwrap();
        let err = reader.read_to_end(&mut Vec::new()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        // The error is sticky and the broken connection is gone for good.
        assert!(reader.read(&mut [0u8; 8]).is_err());
        drop(reader);
        assert_eq!(pool.drain(), 0);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(posts.load(Ordering::SeqCst), 1, "POST must not be replayed");
    }

    #[test]
    fn streamed_read_timeout_can_be_retried() {
        // A read timeout mid-body is the caller's to handle: the exchange is
        // intact, a later read picks the body up, and the connection still
        // returns to the pool at its end.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            read_request(&mut sock).unwrap();
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nabc");
            std::thread::sleep(Duration::from_millis(400));
            let _ = sock.write_all(b"def");
            let _ = read_request(&mut sock);
            crate::test_support::graceful_close(&mut sock);
        });
        let url = format!("http://127.0.0.1:{port}/");
        let pool = PoolScope::new(&url);
        let mut reader = Request::get(&url)
            .unwrap()
            .read_timeout(Some(Duration::from_millis(100)))
            .send_reader()
            .unwrap();
        let mut out = Vec::new();
        let mut timeouts = 0;
        let mut buf = [0u8; 16];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                    timeouts += 1;
                    assert!(timeouts < 50, "body never completed");
                }
                Err(e) => panic!("unexpected error: {e:?}"),
            }
        }
        assert_eq!(out, b"abcdef");
        assert!(
            timeouts > 0,
            "the stalled body should have timed a read out"
        );
        assert_eq!(pool.drain(), 1);
    }

    #[test]
    fn send_reader_pools_the_redirect_hop() {
        // The 302's body is drained to its end, so the connection is back in
        // the pool before the follow-up request to the same origin goes out.
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let counter = accepts.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut sock) = conn else { continue };
                counter.fetch_add(1, Ordering::SeqCst);
                while let Some(head) = read_request(&mut sock) {
                    let _ = if head.starts_with("GET /start") {
                        sock.write_all(
                            b"HTTP/1.1 302 Found\r\nLocation: /end\r\nContent-Length: 4\r\n\r\nmove",
                        )
                    } else {
                        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone")
                    };
                }
                crate::test_support::graceful_close(&mut sock);
            }
        });
        let url = format!("http://127.0.0.1:{port}/start");
        let _pool = PoolScope::new(&url);
        let reader = Request::get(&url)
            .unwrap()
            .follow_redirects(true)
            .send_reader()
            .unwrap();
        assert_eq!(read_all(reader), b"done");
        let mut sink = Vec::new();
        Request::get(&url)
            .unwrap()
            .follow_redirects(true)
            .send_download(&mut sink, None, &mut io::sink())
            .unwrap();
        assert_eq!(sink, b"done");
        assert_eq!(accepted(&accepts), 1, "four exchanges, one connection");
    }

    #[test]
    fn streamed_https_body_parks_and_resumes_the_tls_session() {
        // The test server's certificate is self-signed, so the request runs with
        // verification off — pool-*ineligible* through the public gate (as in
        // `p2_core_tls_reuses_pooled_session`). Drive the streamed exchange with
        // `may_pool` forced on and take the parked session straight from the
        // pool: streamed -> buffered -> streamed on ONE TLS session (the server
        // drops its listener after the first accept).
        let port = serve_https_keepalive(
            3,
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n",
        );
        let req = Request::get(&format!("https://127.0.0.1:{port}/"))
            .unwrap()
            .verify_tls(false);
        let key = pool_key_for(&req);
        let _caps = crate::pool::CAP_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let parked = || {
            crate::pool::core_tls()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .checkout(&key)
        };
        let request = |req: &Request| {
            let mut bytes = Vec::new();
            write_request(&mut bytes, req, false, &mut io::sink()).unwrap();
            bytes
        };

        // Leg 1 (streamed): fresh handshake; the session parks at the end of
        // the body, not before.
        let (mut tcp, _g, _) = tcp_connect_cancellable(&req, &mut io::sink()).unwrap();
        let engine = core_tls_handshake(&mut tcp, &req, &mut io::sink()).unwrap();
        let (head, mut body, tls) = start_h1_stream(
            H1Socket::Tcp(tcp),
            H1Transport::Tls(Box::new(engine)),
            &req,
            request(&req),
            true,
            None,
            &mut io::sink(),
        )
        .unwrap();
        assert_eq!(head.status, 200);
        assert!(tls.is_some_and(|t| !t.peer_certificates.is_empty()));
        let mut out = Vec::new();
        body.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"hi");
        assert!(body.pooled);
        let (tcp, engine) = parked().expect("TLS session parked at the end of the body");

        // Leg 2 (buffered `send` core) resumes it and parks it again.
        let r2 = run_https_core(
            tcp,
            &req,
            Some(engine),
            true,
            None,
            &mut false,
            &mut io::sink(),
        )
        .unwrap();
        assert_eq!(r2.body, b"hi");
        let (tcp, engine) = parked().expect("TLS session parked by the buffered path");

        // Leg 3 (streamed) resumes what the buffered path parked.
        let (_, body, _) = start_h1_stream(
            H1Socket::Tcp(tcp),
            H1Transport::Tls(Box::new(engine)),
            &req,
            request(&req),
            true,
            None,
            &mut io::sink(),
        )
        .unwrap();
        assert_eq!(read_all_stream(body), b"hi");
        // Take the session back out so it doesn't linger in the global pool.
        assert!(parked().is_some());
    }

    fn read_all_stream(mut body: H1Stream) -> Vec<u8> {
        let mut out = Vec::new();
        body.read_to_end(&mut out).unwrap();
        out
    }

    #[test]
    fn streamed_https_reuses_the_session() {
        // The same streamed -> buffered -> streamed relay as above; here over
        // the public `send_reader` shape of a `Content-Length` body read to
        // exactly its length.
        use crate::tls::test_server::TestServer;
        use crate::tls::ProtocolVersion;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            drop(listener); // a second dial would be refused
            let tls = TestServer::new(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3, false);
            let mut conn = tls.accept(sock).unwrap();
            let mut served = 0;
            loop {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match conn.read(&mut byte) {
                        Ok(1) => head.push(byte[0]),
                        _ => return served,
                    }
                }
                if conn
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                    .and_then(|()| conn.flush())
                    .is_err()
                {
                    return served;
                }
                served += 1;
            }
        });
        let req = Request::get(&format!("https://127.0.0.1:{port}/"))
            .unwrap()
            .verify_tls(false);
        let key = pool_key_for(&req);
        let _caps = crate::pool::CAP_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let parked = || {
            crate::pool::core_tls()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .checkout(&key)
        };
        let streamed = |tcp: TcpStream, engine: crate::pool::CoreTlsEngine| {
            let mut bytes = Vec::new();
            write_request(&mut bytes, &req, false, &mut io::sink()).unwrap();
            let (head, mut body, _) = start_h1_stream(
                H1Socket::Tcp(tcp),
                H1Transport::Tls(Box::new(engine)),
                &req,
                bytes,
                true,
                None,
                &mut io::sink(),
            )
            .unwrap();
            assert_eq!(head.status, 200);
            let mut exact = [0u8; 5];
            body.read_exact(&mut exact).unwrap();
            assert_eq!(&exact, b"hello");
            assert!(body.pooled, "parked once the announced length was read");
        };

        let (mut tcp, _g, _) = tcp_connect_cancellable(&req, &mut io::sink()).unwrap();
        let engine = core_tls_handshake(&mut tcp, &req, &mut io::sink()).unwrap();
        streamed(tcp, engine);
        let (tcp, engine) = parked().expect("parked by the streamed path");
        let r2 = run_https_core(
            tcp,
            &req,
            Some(engine),
            true,
            None,
            &mut false,
            &mut io::sink(),
        )
        .unwrap();
        assert_eq!(r2.body, b"hello");
        let (tcp, engine) = parked().expect("parked by the buffered path");
        streamed(tcp, engine);
        // Closing the session ends the server loop: three requests, one session.
        drop(parked().expect("parked again"));
        assert_eq!(server.join().unwrap(), 3);
    }

    #[test]
    fn streamed_https_enforces_trust_policy_before_the_request() {
        // A pin mismatch must fail the streamed path closed — and before the
        // request (which may carry credentials) is written.
        let port = serve_https_once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
        );
        let pin = pin_to_sha256_spec(&[0u8; 32]);
        let err = Request::get(&format!("https://127.0.0.1:{port}/"))
            .unwrap()
            .verify_tls(false)
            .pinned_pubkey(&pin)
            .http11_only()
            .send_reader();
        assert!(err.is_err(), "a pin mismatch must fail the streamed path");

        // With verification off and no pin, the streamed https path works end
        // to end over the sans-IO TLS core (and is not pooled: `-k`).
        let port = serve_https_once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
        );
        let reader = Request::get(&format!("https://127.0.0.1:{port}/"))
            .unwrap()
            .verify_tls(false)
            .http11_only()
            .send_reader()
            .unwrap();
        assert_eq!(read_all(reader), b"hi");
    }

    #[test]
    fn tls_trust_policy_failure_sends_no_request() {
        // The pin / verify-callback verdict is only known after the handshake.
        // A peer that fails it must never be sent the request — it may carry
        // credentials — on the buffered or the streamed path.
        use std::sync::atomic::{AtomicBool, Ordering};
        let serve = || {
            let got_request = Arc::new(AtomicBool::new(false));
            let flag = got_request.clone();
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let done = std::thread::spawn(move || {
                let Ok((mut sock, _)) = listener.accept() else {
                    return;
                };
                if let Some(mut tls) = crate::tls::test_server::accept_trusted(&sock) {
                    let mut byte = [0u8; 1];
                    if tls.read(&mut byte).map(|n| n == 1).unwrap_or(false) {
                        flag.store(true, Ordering::SeqCst);
                        let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                    }
                }
                crate::test_support::graceful_close(&mut sock);
            });
            (port, got_request, done)
        };
        let pin = pin_to_sha256_spec(&[0u8; 32]);
        let request = |port: u16| {
            Request::get(&format!("https://127.0.0.1:{port}/"))
                .unwrap()
                .header("Authorization", "Bearer secret")
                .verify_tls(false)
                .pinned_pubkey(&pin)
                .http11_only()
        };

        let (port, got_request, done) = serve();
        assert!(request(port).send().is_err());
        done.join().unwrap();
        assert!(
            !got_request.load(Ordering::SeqCst),
            "send leaked the request"
        );

        let (port, got_request, done) = serve();
        assert!(request(port).send_reader().is_err());
        done.join().unwrap();
        assert!(
            !got_request.load(Ordering::SeqCst),
            "send_reader leaked the request"
        );
    }

    #[test]
    fn streamed_close_delimited_https_body_requires_close_notify() {
        // TLS-1 on the streamed path: a close-delimited body is complete only
        // if the close was authenticated.
        for (close_notify, ok) in [(false, false), (true, true)] {
            let port = serve_https_close_delimited(close_notify);
            let mut reader = Request::get(&format!("https://127.0.0.1:{port}/"))
                .unwrap()
                .verify_tls(false)
                .http11_only()
                .send_reader()
                .unwrap();
            let mut out = Vec::new();
            let r = reader.read_to_end(&mut out);
            assert_eq!(r.is_ok(), ok, "close_notify={close_notify}: {r:?}");
            assert_eq!(out, b"partial");
            // A truncated body stays an error; it never turns into a clean EOF.
            assert_eq!(reader.read(&mut [0u8; 8]).is_ok(), ok);
        }
    }

    #[test]
    fn empty_body_post_sends_content_length_zero() {
        let render = |method: &str| {
            let req = Request::new(method, "http://h.example/").unwrap();
            let mut out = Vec::new();
            write_request(&mut out, &req, false, &mut io::sink()).unwrap();
            String::from_utf8(out).unwrap()
        };
        for m in ["POST", "PUT", "PATCH"] {
            assert!(render(m).contains("\r\nContent-Length: 0\r\n"), "{m}");
        }
        for m in ["GET", "HEAD", "DELETE"] {
            assert!(!render(m).contains("Content-Length"), "{m}");
        }
    }

    #[test]
    fn tls_pool_eligibility_covers_callback_versions_and_routing() {
        let base = || Request::get("https://example.com/").unwrap();
        assert!(tls_pool_eligible(&base()));
        let cb = crate::tls::VerifyCallback::new(|_| crate::tls::CertVerdict::Accept);
        assert!(!tls_pool_eligible(&base().tls_verify_callback(cb)));
        assert!(!tls_pool_eligible(
            &base().tls_min_version(crate::tls::ProtocolVersion::TLSv1_3)
        ));
        assert!(!tls_pool_eligible(
            &base().tls_max_version(crate::tls::ProtocolVersion::TLSv1_2)
        ));
        assert!(!tls_pool_eligible(&base().client_key("/tmp/k.pem")));
        let proxied = base().proxy("http://127.0.0.1:3128").unwrap();
        assert!(tls_pool_eligible(&proxied));
        assert_ne!(pool_key_for(&base()), pool_key_for(&proxied));
        assert_eq!(
            pool_key_for(&base()),
            pool_key_for(&proxied.no_proxy(["example.com"]))
        );
        // A proxy the host bypasses is effectively direct.
        assert!(tls_pool_eligible(
            &base()
                .proxy("http://127.0.0.1:3128")
                .unwrap()
                .no_proxy(["example.com"])
        ));
    }

    #[test]
    fn http3_is_not_used_through_a_proxy_but_allows_dial_overrides() {
        let base = || Request::get("https://example.com/").unwrap();
        assert!(h3_route_blocker(&base()).is_none());
        assert!(h3_route_blocker(&base().proxy("http://127.0.0.1:1").unwrap()).is_some());
        // The QUIC dial applies --resolve / --connect-to itself
        // (`http3::dial_addr`), so they no longer force a TCP fallback.
        assert!(h3_route_blocker(&base().resolve_addr(
            "example.com",
            443,
            std::net::IpAddr::from([127, 0, 0, 1])
        ))
        .is_none());
        assert!(h3_route_blocker(&base().connect_to("example.com", 443, "other", 8443)).is_none());
        // --http3-only through a proxy fails up front instead of bypassing it.
        let err = base()
            .proxy("http://127.0.0.1:1")
            .unwrap()
            .http3_only()
            .send()
            .unwrap_err();
        assert!(matches!(err, Error::UnsupportedScheme(_)), "got {err:?}");
    }

    #[test]
    fn sigv4_signs_at_send_time_with_port_and_final_method() {
        let mut req = Request::new("GET", "http://127.0.0.1:9000/bucket/key?uploads")
            .unwrap()
            .aws_sigv4("aws:amz:us-east-1:s3", "AKID", "SECRET")
            .method("put")
            .body(b"data".to_vec());
        // Nothing is signed at build time.
        assert!(req_header(&req, "authorization").is_none());
        req.apply_aws_sigv4();
        let date = req_header(&req, "x-amz-date").unwrap().to_string();
        let cfg = crate::sigv4::SigV4 {
            access_key: "AKID",
            secret_key: "SECRET",
            region: "us-east-1",
            service: "s3",
        };
        // The signed host includes the non-default port (as the `Host:` header
        // does), and the method is the final, upper-cased one.
        let want = crate::sigv4::sign(
            &cfg,
            "PUT",
            "127.0.0.1:9000",
            "/bucket/key",
            "uploads",
            b"data",
            &date,
        );
        let auth = want.iter().find(|(k, _)| k == "Authorization").unwrap();
        assert_eq!(req_header(&req, "authorization"), Some(auth.1.as_str()));
        // Re-signing replaces rather than duplicates the headers.
        req.apply_aws_sigv4();
        let n = req
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .count();
        assert_eq!(n, 1);
        // The secret never shows up in Debug output.
        assert!(!format!("{req:?}").contains("SECRET"));
    }

    #[test]
    fn digest_answers_second_challenge_with_wire_method() {
        // The server offers Basic first and Digest second; the request method
        // is given in lower case but sent (and so must be hashed) as `GET`.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut s1, _) = listener.accept().unwrap();
            read_request(&mut s1).unwrap();
            s1.write_all(
                b"HTTP/1.1 401 Unauthorized\r\n\
                  WWW-Authenticate: Basic realm=\"b\"\r\n\
                  WWW-Authenticate: Digest realm=\"r\", nonce=\"n1\", qop=\"auth\"\r\n\
                  Content-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            crate::test_support::graceful_close(&mut s1);
            let (mut s2, _) = listener.accept().unwrap();
            let head = read_request(&mut s2).unwrap();
            s2.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
            crate::test_support::graceful_close(&mut s2);
            head
        });
        let resp = Request::new("get", &format!("http://127.0.0.1:{port}/p"))
            .unwrap()
            .basic_auth("u", "pw")
            .digest_auth(true)
            .send()
            .unwrap();
        assert_eq!(resp.status, 200);
        let head = handle.join().unwrap();
        let auth = head
            .lines()
            .find_map(|l| l.strip_prefix("Authorization: "))
            .expect("digest Authorization sent");
        assert!(auth.starts_with("Digest "), "got {auth}");
        let field = |name: &str| {
            let at = auth.find(&format!("{name}=")).unwrap() + name.len() + 1;
            let rest = auth[at..].trim_start_matches('"');
            rest.split(['"', ',']).next().unwrap().to_string()
        };
        let md5 = |s: &str| crate::digest::hex(&purecrypto::hash::md5(s.as_bytes()));
        let ha1 = md5("u:r:pw");
        let ha2 = md5("GET:/p");
        let want = md5(&format!(
            "{ha1}:n1:{}:{}:auth:{ha2}",
            field("nc"),
            field("cnonce")
        ));
        assert_eq!(field("response"), want);
    }

    #[test]
    fn digest_retries_once_on_stale_nonce() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let replies: [&[u8]; 3] = [
                b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"r\", nonce=\"n1\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"r\", nonce=\"n2\", stale=true\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            ];
            for reply in replies {
                let (mut s, _) = listener.accept().unwrap();
                read_request(&mut s).unwrap();
                s.write_all(reply).unwrap();
                crate::test_support::graceful_close(&mut s);
            }
        });
        let resp = Request::get(&format!("http://127.0.0.1:{port}/"))
            .unwrap()
            .basic_auth("u", "pw")
            .digest_auth(true)
            .send()
            .unwrap();
        assert_eq!(resp.status, 200);
    }
}

#[cfg(test)]
mod send_bounds {
    /// A streaming body is handed to readers on other threads (media
    /// sources, download workers), so it must stay `Send`.
    #[test]
    fn body_reader_is_send() {
        fn assert_send<T: Send>() {}
        assert_send::<super::BodyReader>();
    }
}
