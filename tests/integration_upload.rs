//! Blocking uploads over loopback. The gated reader proves the sender cannot
//! consume the entire source before writing to the network.
mod common;

use common::{Response, TestServer};
use rsurl::{Error, Request, TempBlob};
use std::io::{self, BufRead, BufReader, Cursor, Read, Seek, SeekFrom, Write};
use std::net::TcpListener;
use std::sync::{atomic::Ordering, mpsc};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(10);

struct GatedReader {
    received: mpsc::Receiver<()>,
    step: u8,
}

impl Read for GatedReader {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        self.step += 1;
        match self.step {
            1 => return Err(io::ErrorKind::Interrupted.into()),
            2 => dst[..3].copy_from_slice(b"one"),
            3 => {
                self.received
                    .recv_timeout(TIMEOUT)
                    .expect("first chunk not sent");
                dst[..3].copy_from_slice(b"two");
            }
            _ => panic!("read beyond declared length"),
        }
        Ok(3)
    }
}

#[test]
fn reader_streams_through_a_forward_proxy_before_the_second_read() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = mpsc::channel();
    let server = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        sock.set_read_timeout(Some(TIMEOUT)).unwrap();
        let mut input = BufReader::new(&sock);
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(input.read_line(&mut head).unwrap(), 0);
        }
        assert!(head.starts_with("PUT http://origin.invalid/upload HTTP/1.1"));
        assert_eq!(
            head.to_ascii_lowercase()
                .matches("content-length: 6\r\n")
                .count(),
            1
        );
        let mut part = [0; 3];
        input.read_exact(&mut part).unwrap();
        assert_eq!(&part, b"one");
        tx.send(()).unwrap();
        input.read_exact(&mut part).unwrap();
        assert_eq!(&part, b"two");
        sock.write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .unwrap();
    });
    let resp = Request::new("PUT", "http://origin.invalid/upload")
        .unwrap()
        .proxy(&proxy)
        .unwrap()
        .body_reader(
            GatedReader {
                received: rx,
                step: 0,
            },
            6,
        )
        .read_timeout(Some(TIMEOUT))
        .send()
        .unwrap();
    assert_eq!(resp.status, 201);
    server.join().unwrap();
}

#[test]
fn known_length_and_pool_reuse_across_response_modes() {
    let server = TestServer::start_keepalive(|req| {
        assert_eq!(
            req.header("content-length")
                .unwrap()
                .parse::<usize>()
                .unwrap(),
            req.body.len()
        );
        assert!(req.header("transfer-encoding").is_none());
        Response::ok(req.body)
    });
    let put = || Request::new("PUT", &server.url("/")).unwrap();
    let payload = vec![0x5a; 150_000];
    let get = || put().body_reader(Cursor::new(payload.clone()), 100_000);
    assert_eq!(get().send().unwrap().body, &payload[..100_000]);
    let mut out = Vec::new();
    get().send_reader().unwrap().read_to_end(&mut out).unwrap();
    assert_eq!(out, &payload[..100_000]);
    out.clear();
    get()
        .send_download(&mut out, None, &mut io::sink())
        .unwrap();
    assert_eq!(out, &payload[..100_000]);
    assert!(put()
        .body("old")
        .body_reader(io::repeat(1), 0)
        .send()
        .unwrap()
        .body
        .is_empty());
    assert_eq!(get().body("new").send().unwrap().body, b"new");
    assert_eq!(server.accept_count.load(Ordering::SeqCst), 1);
}

#[test]
fn short_reader_on_a_pooled_socket_fails_once_and_discards_the_connection() {
    let server = TestServer::start_keepalive(|_| Response::ok("ok"));
    let put = || Request::new("PUT", &server.url("/")).unwrap();
    put().send().unwrap();
    let req = put().body_reader(Cursor::new(b"short"), 12);
    let retry = req.clone();
    assert!(matches!(req.send(), Err(Error::UnexpectedEof)));
    let err = retry.send().unwrap_err();
    assert!(err.to_string().contains("cannot replay"), "{err}");
    assert_eq!(server.accept_count.load(Ordering::SeqCst), 1);
    put().send().unwrap();
    assert_eq!(server.accept_count.load(Ordering::SeqCst), 2);
}

#[test]
fn one_shot_redirect_fails_unless_it_drops_the_body() {
    let server = TestServer::start_keepalive(|req| match req.path.as_str() {
        "/get" => {
            assert_eq!(req.method, "GET");
            assert!(req.header("content-length").is_none());
            assert!(req.body.is_empty());
            Response::ok("done")
        }
        path => {
            assert_eq!(req.body, b"payload");
            Response::status(path[1..].parse().unwrap()).header("Location", "/get")
        }
    });
    let post = |path| {
        Request::new("POST", &server.url(path))
            .unwrap()
            .body_reader(Cursor::new(b"payload"), 7)
            .follow_redirects(true)
    };
    for path in ["/307", "/308"] {
        let err = post(path).send().unwrap_err();
        assert!(err.to_string().contains("cannot replay"), "{err}");
    }
    assert_eq!(post("/303").send().unwrap().body, b"done");
}

#[test]
fn spilled_blob_replays_from_byte_zero_on_redirect_and_clone() {
    let server = TestServer::start_keepalive(|req| {
        assert_eq!(req.method, "PUT");
        assert_eq!(req.header("content-length"), Some("70000"));
        assert_eq!(req.body, vec![5; 70_000]);
        match req.path.as_str() {
            "/one" => Response::status(307).header("Location", "/two"),
            "/two" => Response::ok("ok"),
            _ => unreachable!(),
        }
    });
    let mut blob = TempBlob::with_threshold(0);
    blob.write_all(&vec![5; 70_000]).unwrap();
    blob.seek(SeekFrom::End(0)).unwrap();
    let req = Request::new("PUT", &server.url("/one"))
        .unwrap()
        .body_blob(blob)
        .follow_redirects(true);
    assert_eq!(req.clone().send().unwrap().body, b"ok");
    assert_eq!(req.send().unwrap().body, b"ok");
    assert_eq!(server.accept_count.load(Ordering::SeqCst), 1);
}

#[test]
fn rejects_conflicting_upload_framing_before_dialing() {
    let server = TestServer::start(|_| Response::ok("unexpected"));
    let req = || {
        Request::new("PUT", &server.url("/"))
            .unwrap()
            .body_reader(io::repeat(0), 6)
    };
    for bad in [
        req().header("Content-Length", "7"),
        req()
            .header("Content-Length", "6")
            .header("content-length", "6"),
        req().header("Transfer-Encoding", "chunked"),
    ] {
        assert!(matches!(bad.send(), Err(Error::Io(e)) if e.kind() == io::ErrorKind::InvalidInput));
    }
    assert_eq!(server.accept_count.load(Ordering::SeqCst), 0);
}

#[test]
fn upload_progress_counts_body_bytes_per_attempt() {
    let server = TestServer::start_keepalive(|req| {
        if req.path == "/start" {
            Response::status(308).header("Location", "/last")
        } else {
            Response::ok("done")
        }
    });
    const LEN: u64 = 170_005;
    let mut blob = TempBlob::with_threshold(0);
    blob.write_all(&vec![3; LEN as usize]).unwrap();
    for req in [
        Request::new("PUT", &server.url("/start"))
            .unwrap()
            .body(vec![3; LEN as usize]),
        Request::new("PUT", &server.url("/start"))
            .unwrap()
            .body_blob(blob),
    ] {
        let (tx, rx) = mpsc::channel();
        req.follow_redirects(true)
            .on_upload_progress(move |sent, total| tx.send((sent, total)).unwrap())
            .send()
            .unwrap();
        let mut attempts = 0;
        let mut previous = 0;
        for (sent, total) in rx {
            assert_eq!(total, Some(LEN));
            assert!(sent > previous && sent <= LEN);
            assert!(sent - previous <= 16 * 1024);
            previous = sent;
            if sent == LEN {
                attempts += 1;
                previous = 0;
            }
        }
        assert_eq!(attempts, 2);
        assert_eq!(previous, 0);
    }
}

#[test]
fn upload_progress_stops_at_short_read_or_cancellation() {
    let server = TestServer::start(|_| Response::ok("unexpected"));
    let req = || Request::new("PUT", &server.url("/")).unwrap();
    let (tx, rx) = mpsc::channel();
    let err = req()
        .body_reader(Cursor::new(b"short"), 99)
        .on_upload_progress(move |sent, total| tx.send((sent, total)).unwrap())
        .send()
        .unwrap_err();
    assert!(matches!(err, Error::UnexpectedEof));
    assert_eq!(rx.into_iter().collect::<Vec<_>>(), [(5, Some(99))]);

    let (tx, rx) = mpsc::channel();
    let token = rsurl::CancelToken::new();
    let err = req()
        .body_reader(io::repeat(0), 1_000_000)
        .cancel_token(token.clone())
        .on_upload_progress(move |sent, total| {
            tx.send((sent, total)).unwrap();
            token.cancel();
        })
        .send()
        .unwrap_err();
    assert!(matches!(err, Error::Cancelled));
    let counts: Vec<_> = rx.into_iter().collect();
    assert_eq!(counts.len(), 1);
    assert_eq!(counts[0].1, Some(1_000_000));
    assert!(counts[0].0 <= 16 * 1024);
}
