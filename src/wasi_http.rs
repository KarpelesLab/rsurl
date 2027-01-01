//! HTTP(S) over `wasi:http/client` (via [`wstd`]) for the blocking CLI engine
//! ([`crate::http`]) on `wasm32-wasip3`, behind the `wasi-http` feature
//! (default on that target).
//!
//! `wstd::runtime::block_on` drives a `wasi:http` future from plain sync
//! code, so this needs no async `wasi:cli/run` export — it just replaces
//! [`crate::http`]'s single-hop dial (see [`send_once`]).
//!
//! [`applicable`] restricts this to direct requests: no proxy, no custom
//! connector, no `--resolve`/`--connect-to`, no streaming upload.
//! Redirects, cookies, Digest, and `--max-time` still work, since those
//! wrap `send_once` unchanged. `wasi:http` does not decode
//! `Content-Encoding` itself, so [`send_once`] decodes it here, with
//! [`crate::compress`].
//!
//! Not supported: TLS options (host owns TLS, same as [`crate::aio::wasm`])
//! and [`Timing`] (host gives no per-phase timings; only `total` is set).
//! HTTP/2, HTTP/3, streaming, and resumable downloads still need the native
//! socket engine, and so still need `wasi:sockets`.

use std::io::Write;

use wstd::http::{Client, Method as WasiMethod, Request as WasiRequest};

use crate::error::{Error, Result};
use crate::http::{effective_basic_auth, effective_method, validate_header, validate_method};
use crate::http::{Request, Response, Timing, DEFAULT_USER_AGENT};

/// Whether `req` qualifies for `wasi:http` instead of a raw socket. See the
/// module doc for exclusions.
pub(crate) fn applicable(req: &Request) -> bool {
    matches!(req.url.scheme.as_str(), "http" | "https")
        && req.source.is_none()
        && req.connector.is_direct()
        && req.proxy.is_none()
        && req.proxy_spec.is_none()
        && req.resolve.is_empty()
        && req.connect_to.is_empty()
}

/// The `wasi:http` counterpart of [`crate::http::Request::send_once`]: one
/// request, one response, no redirect or Digest handling — the caller,
/// [`crate::http::Request::send_to_inner`], provides both.
pub(crate) fn send_once(req: &Request, trace: &mut dyn Write) -> Result<Response> {
    let method = effective_method(req);
    validate_method(&method)?;
    for (k, v) in &req.headers {
        validate_header(k, v)?;
    }

    let authority = authority(req);
    let uri = format!("{}://{authority}{}", req.url.scheme, req.url.path);
    let mut builder = WasiRequest::builder()
        .method(WasiMethod::from_bytes(method.as_bytes()).map_err(|e| {
            Error::BadResponse(format!("wasi-http: invalid method {method:?}: {e}"))
        })?)
        .uri(&uri);

    let has = |name: &str| {
        req.headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(name))
    };
    if !req.strict_headers {
        if !has("authorization") {
            if let Some(creds) = effective_basic_auth(req) {
                builder = builder.header("Authorization", format!("Basic {creds}"));
            }
        }
        if !has("user-agent") {
            builder = builder.header("User-Agent", DEFAULT_USER_AGENT);
        }
        if !has("accept") {
            builder = builder.header("Accept", "*/*");
        }
        if !has("accept-encoding") {
            builder = builder.header("Accept-Encoding", "gzip, deflate");
        }
    }
    for (k, v) in &req.headers {
        builder = builder.header(k, v);
    }

    let wasi_req = builder
        .body(wstd::http::body::Body::from(req.body.clone()))
        .map_err(|e| Error::BadResponse(format!("wasi-http: bad request: {e}")))?;

    if req.body_len() > 0 {
        let _ = writeln!(trace, "* uploading {} body bytes", req.body_len());
    }
    let _ = writeln!(trace, "* wasi:http {method} {uri}");

    let resp = wstd::runtime::block_on(Client::new().send(wasi_req))
        .map_err(|e| Error::BadResponse(format!("wasi-http: {e}")))?;

    let status = resp.status().as_u16();
    let version = http_version_str(resp.version());
    let headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();

    let mut body = resp.into_body();
    let body = wstd::runtime::block_on(body.bytes_contents())
        .map_err(|e| Error::BadResponse(format!("wasi-http: reading body: {e}")))?
        .to_vec();

    let _ = writeln!(trace, "< {status}");

    // `wasi:http` does not decode `Content-Encoding`, unlike `fetch`. This
    // path skips `send_plain`/`send_https`, so it decodes below itself.
    let (headers, body) = match req
        .decompress
        .then(|| crate::compress::content_encoding(&headers))
        .flatten()
    {
        Some(encoding) => {
            let decoded = crate::compress::decode_body(body, &encoding)?;
            let headers = if decoded.decoded {
                crate::compress::headers_after_decode(headers, &decoded)
            } else {
                headers
            };
            (headers, decoded.body)
        }
        None => (headers, body),
    };

    Ok(Response {
        status,
        reason: String::new(),
        version,
        headers,
        body,
        tls: None,
        timing: Timing::default(),
        final_url: String::new(),
    })
}

/// `host[:port]` for the request's URI authority: IPv6 literals keep their
/// brackets, port omitted on the scheme's default.
fn authority(req: &Request) -> String {
    let u = &req.url;
    let default = if u.scheme == "https" { 443 } else { 80 };
    if u.port == default {
        u.host.clone()
    } else {
        format!("{}:{}", u.host, u.port)
    }
}

fn http_version_str(v: http::Version) -> String {
    match v {
        http::Version::HTTP_09 => "HTTP/0.9",
        http::Version::HTTP_10 => "HTTP/1.0",
        http::Version::HTTP_2 => "HTTP/2",
        http::Version::HTTP_3 => "HTTP/3",
        _ => "HTTP/1.1",
    }
    .to_string()
}
