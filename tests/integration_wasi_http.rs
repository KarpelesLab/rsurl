//! Exercises the `wasi-http` dial path (`src/wasi_http.rs`): runs the WASI
//! binary with no `wasi:sockets` grant, only `wasi:http` — the case that
//! motivated this backend.
//!
//! On native, [`rsurl_cmd_http_only`]'s extra `-S` flags are a no-op, so
//! these tests would just duplicate the others. The whole file compiles to
//! nothing unless `rsurl_wasi_runner` is set (the wasip3 CI job).
#![cfg(rsurl_wasi_runner)]

mod common;

use std::process::Stdio;

use common::{rsurl_cmd_http_only, Request as SReq, Response as SResp, TestServer};

/// A direct GET succeeds with no `wasi:sockets` TCP/DNS grant, over plain
/// HTTP — the common case `applicable()` (`src/wasi_http.rs`) accepts.
#[test]
fn get_without_sockets_grant_succeeds() {
    let server = TestServer::start(|_req: SReq| SResp::ok("hello from wasi-http"));
    let out = rsurl_cmd_http_only()
        .args(["-s", &server.url("/")])
        .stdin(Stdio::null())
        .output()
        .expect("spawn rsurl");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(out.stdout, b"hello from wasi-http");
}

/// `-i` forces the buffered send path (`send_once`); status line and
/// headers come back correctly.
#[test]
fn include_headers_shows_status_and_headers() {
    let server = TestServer::start(|_req: SReq| SResp::ok("ok").header("X-Test", "1"));
    let out = rsurl_cmd_http_only()
        .args(["-si", &server.url("/")])
        .stdin(Stdio::null())
        .output()
        .expect("spawn rsurl");
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(text.to_ascii_lowercase().contains("x-test: 1"), "{text}");
    assert!(text.ends_with("ok"), "{text}");
}

/// A POST body round-trips: the server sees the exact bytes sent.
#[test]
fn post_body_round_trips() {
    let server = TestServer::start(|req: SReq| SResp::ok(req.body));
    let out = rsurl_cmd_http_only()
        .args(["-s", "-X", "POST", "-d", "hello=world", &server.url("/")])
        .stdin(Stdio::null())
        .output()
        .expect("spawn rsurl");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(out.stdout, b"hello=world");
}

/// A `3xx` redirect is followed across two hops on this backend too.
#[test]
fn follows_redirect() {
    let server = TestServer::start(|req: SReq| {
        if req.path == "/start" {
            SResp::status(302).header("Location", "/end")
        } else {
            SResp::ok("redirected")
        }
    });
    let out = rsurl_cmd_http_only()
        .args(["-sL", &server.url("/start")])
        .stdin(Stdio::null())
        .output()
        .expect("spawn rsurl");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(out.stdout, b"redirected");
}

/// The originally reported bug: a bare `curl URL`, output piped to a
/// non-terminal, which takes the streaming download path
/// (`send_download_observed`) instead of `-i`/`-s`'s buffered one. Also
/// covers `Content-Encoding` decompression, which `wasi:http` doesn't do
/// itself.
#[test]
fn bare_get_through_the_streaming_path_decompresses() {
    let plain = b"hello compressed world, streamed with no sockets at all".to_vec();
    let gz = compcol::vec::compress_to_vec::<compcol::gzip::Gzip>(&plain).unwrap();
    let server = TestServer::start(move |_req: SReq| {
        SResp::ok(gz.clone()).header("Content-Encoding", "gzip")
    });
    let out = rsurl_cmd_http_only()
        .args([&server.url("/")])
        .stdin(Stdio::null())
        .output()
        .expect("spawn rsurl");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(out.stdout, plain);
}
