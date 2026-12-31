//! Process-wide idle-connection pool for the sans-IO HTTP/1.1 core path.
//!
//! HTTP/2 shares the route key and runtime caps but has its own pool of
//! shared, multiplexed connections (see `src/http2.rs`).
//!
//! HTTP/1.1 doesn't need sharing: a connection carries one request at a time.
//! What it *does* need is parking — after a response is fully read, the warm
//! TCP/TLS state is parked here, and the next matching request reuses the socket
//! instead of doing a fresh TCP+TLS handshake. This is what curl calls
//! "connection cache" and is the single biggest steady-state win.
//!
//! The pool is `CorePool`, driven by the sans-IO request path (`proto::http1`
//! over `io::blocking`). Buffered (`Request::send`) and streamed
//! (`send_reader`, `send_streaming`, `send_download`) HTTP/1.1 requests share
//! it: a streamed response gives its connection back when its body has been
//! read to the end of its framing. Design points:
//!
//! * Keyed on `(scheme, host, port)` plus a dial-target/partition discriminator
//!   (`Key`) — exact-match, no virtual-host trickery.
//! * Connections are stored **bare** (no `BufReader`): the sans-IO exchange
//!   buffers received bytes internally and the driver reads exactly the framed
//!   response, so there are never prefetched bytes to carry. Plain entries park
//!   the raw `TcpStream`; TLS entries park the socket plus the live sans-IO
//!   engine, so the next request resumes the negotiated session.
//! * **LIFO checkout** — most-recently-used first (most likely still alive).
//! * **Two caps**: per-key and global, defaulting to 4 and 32 and tunable at
//!   runtime via [`configure`] (shared with the `http2.rs` pool). A return past
//!   a cap closes the *oldest* idle connection it competes with and keeps the
//!   fresh one, which is the likelier of the two to still be alive.
//! * **Idle eviction without a thread**: every entry records when it was
//!   parked, and both checkout and release close whatever has sat idle longer
//!   than `MAX_IDLE` — so sockets the server has long since closed neither
//!   get handed out nor keep counting against the global cap. A connection
//!   that died *within* that age is still detected by the caller at checkout
//!   time — it retries on a fresh socket once if the pooled one was killed.

use std::collections::HashMap;
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Default per-authority cap.
const DEFAULT_PER_KEY_CAP: usize = 4;
/// Default total live pooled conns across all keys.
const DEFAULT_GLOBAL_CAP: usize = 32;

/// Runtime-tunable caps, shared by the HTTP/1.1 pool here and the HTTP/2 pool in
/// `http2.rs`. Adjust with [`configure`].
static PER_KEY_CAP: AtomicUsize = AtomicUsize::new(DEFAULT_PER_KEY_CAP);
static GLOBAL_CAP: AtomicUsize = AtomicUsize::new(DEFAULT_GLOBAL_CAP);

/// How long a parked connection may sit idle before it is closed instead of
/// reused. Servers and middleboxes drop idle keep-alive connections after a
/// while (commonly 60–120 s), and writing a request to one of those costs a
/// failed attempt; curl draws the same line at 118 s.
const MAX_IDLE: Duration = Duration::from_secs(118);

/// Set the connection-pool size limits at runtime (applies to both the HTTP/1.1
/// and HTTP/2 pools): at most `per_key` idle connections per origin and `total`
/// idle connections overall. Each is clamped to a minimum of 1. Takes effect on
/// subsequent connection releases; connections already pooled stay until then.
pub fn configure(per_key: usize, total: usize) {
    PER_KEY_CAP.store(per_key.max(1), Ordering::Relaxed);
    GLOBAL_CAP.store(total.max(1), Ordering::Relaxed);
}

/// Current per-authority cap.
pub(crate) fn per_key_cap() -> usize {
    PER_KEY_CAP.load(Ordering::Relaxed)
}

/// Current global cap.
pub(crate) fn global_cap() -> usize {
    GLOBAL_CAP.load(Ordering::Relaxed)
}

/// Serializes tests that read or mutate the process-global pool caps (here and
/// in `http2.rs`), so a concurrent [`configure`] can't perturb their counts.
#[cfg(test)]
pub(crate) static CAP_TEST_LOCK: Mutex<()> = Mutex::new(());

/// Identity of a connection's destination authority.
///
/// `scheme`/`host`/`port` are the request URL's authority (and stay the
/// Host/SNI). `effective_target` is the dial-target discriminator: the
/// post-`--connect-to`/`--resolve` endpoint a request would physically dial.
/// It is `None` in the overwhelmingly common case (no overrides), so default
/// requests pool together exactly as before. When `--connect-to` remaps the
/// host:port, or `--resolve` pins an IP for this (host,port), the discriminator
/// is `Some(..)` — so a pooled socket is only reused by a request that would
/// dial the *same* backend. Without this, two requests sharing a URL authority
/// but with different `--connect-to`/`--resolve` settings could reuse a socket
/// physically connected to a different backend (connection confusion). See
/// `pool_key_for` in `src/http.rs` for how the discriminator is computed.
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub(crate) struct Key {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    /// Effective dial target after `--connect-to`/`--resolve`. `None` when no
    /// override applies to this (host,port).
    pub effective_target: Option<(String, u16)>,
    /// A forward proxy or CONNECT tunnel is specific to both the origin
    /// above and this proxy endpoint and identity. Bypasses use None.
    pub proxy: Option<ProxyKey>,
    /// Caller-supplied connection-pool partition key (e.g. the top-level site),
    /// from [`crate::Request::partition`]. `None` for unpartitioned requests, so
    /// default pooling is unchanged. Two requests with different partition keys
    /// never share a pooled socket or TLS session.
    pub partition: Option<String>,
}

/// Avoid retaining plaintext proxy credentials in either global pool.
#[derive(Clone, Hash, PartialEq, Eq)]
pub(crate) struct ProxyKey {
    host: String,
    port: u16,
    auth: Option<[u8; 32]>,
}

impl From<&crate::ProxyConfig> for ProxyKey {
    fn from(proxy: &crate::ProxyConfig) -> Self {
        Self {
            host: proxy.host.clone(),
            port: proxy.port,
            auth: proxy
                .auth
                .as_ref()
                .map(|(user, pass)| purecrypto::hash::sha256(format!("{user}:{pass}").as_bytes())),
        }
    }
}

impl std::fmt::Debug for ProxyKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyKey")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("authenticated", &self.auth.is_some())
            .finish()
    }
}

/// Idle-connection pool for the **sans-IO core** request path
/// ([`crate::proto::http1`] driven over a [`NetStream`](crate::net::NetStream)).
///
/// Unlike [`Pool`], it stores the connection bare — no `BufReader`. The sans-IO
/// exchange buffers received bytes internally, and the driver reads exactly the
/// framed response and stops, so there are never prefetched bytes to carry
/// alongside the socket. Plain connections park the raw `TcpStream`; TLS
/// connections park the socket together with the live sans-IO TLS engine, so the
/// next request resumes the negotiated session instead of re-handshaking.
///
/// Keying (`Key`) and the per-key/global caps are shared with [`Pool`] via
/// [`configure`], so the two pools obey one configured budget shape.
pub(crate) struct CorePool<C> {
    /// Per key, oldest first: releases push at the back, checkout pops there.
    entries: HashMap<Key, Vec<Idle<C>>>,
}

/// A parked connection and when it was parked.
struct Idle<C> {
    conn: C,
    since: Instant,
}

impl<C> CorePool<C> {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    /// Pop one parked conn for `key`, LIFO (most-recently-used first).
    /// Connections idle for longer than [`MAX_IDLE`] are closed, not returned.
    pub(crate) fn checkout(&mut self, key: &Key) -> Option<C> {
        self.checkout_at(key, Instant::now())
    }

    /// Park `conn` for reuse under `key`. Both caps hold afterwards: where
    /// `conn` would exceed one, the longest-idle connection in its way is
    /// closed to make room.
    pub(crate) fn release(&mut self, key: Key, conn: C) {
        self.release_at(key, conn, Instant::now());
    }

    /// [`checkout`](Self::checkout) at the given time.
    fn checkout_at(&mut self, key: &Key, now: Instant) -> Option<C> {
        self.evict_expired(now);
        let bucket = self.entries.get_mut(key)?;
        let idle = bucket.pop();
        if bucket.is_empty() {
            self.entries.remove(key);
        }
        idle.map(|i| i.conn)
    }

    /// [`release`](Self::release) at the given time.
    fn release_at(&mut self, key: Key, conn: C, now: Instant) {
        self.evict_expired(now);
        // Per-key cap: the oldest for this key makes way.
        let per_key = per_key_cap();
        if let Some(bucket) = self.entries.get_mut(&key) {
            if bucket.len() >= per_key {
                bucket.drain(..=bucket.len() - per_key);
            }
        }
        // Global cap: the oldest anywhere makes way.
        let global = global_cap();
        while self.len() >= global && self.evict_oldest() {}
        self.entries
            .entry(key)
            .or_default()
            .push(Idle { conn, since: now });
    }

    /// Close every connection parked for longer than [`MAX_IDLE`] as of `now`.
    fn evict_expired(&mut self, now: Instant) {
        self.entries.retain(|_, bucket| {
            // `saturating_`: an entry parked "after" `now` is simply not old.
            bucket.retain(|i| now.saturating_duration_since(i.since) <= MAX_IDLE);
            !bucket.is_empty()
        });
    }

    /// Close the connection that has been parked the longest, if there is one.
    fn evict_oldest(&mut self) -> bool {
        // A bucket is oldest-first, so only the heads compete.
        let oldest = self
            .entries
            .iter()
            .filter_map(|(key, bucket)| bucket.first().map(|i| (i.since, key)))
            .min_by_key(|(since, _)| *since)
            .map(|(_, key)| key.clone());
        let Some(key) = oldest else {
            return false;
        };
        if let Some(bucket) = self.entries.get_mut(&key) {
            bucket.remove(0);
            if bucket.is_empty() {
                self.entries.remove(&key);
            }
        }
        true
    }

    /// Parked connections, all keys together.
    fn len(&self) -> usize {
        self.entries.values().map(Vec::len).sum()
    }

    /// Drop every parked connection, closing its socket.
    fn shutdown_all(&mut self) {
        self.entries.clear();
    }
}

/// Plain-HTTP idle conns for the sans-IO core path.
static POOL_CORE_PLAIN: OnceLock<Mutex<CorePool<TcpStream>>> = OnceLock::new();

pub(crate) fn core_plain() -> &'static Mutex<CorePool<TcpStream>> {
    POOL_CORE_PLAIN.get_or_init(|| Mutex::new(CorePool::new()))
}

/// The concrete sans-IO TLS engine type. Parked alongside its socket for
/// session reuse.
#[cfg(feature = "purecrypto-tls")]
pub(crate) type CoreTlsEngine = crate::proto::tls::PurecryptoEngine;

/// A warm TLS session parked in the core pool: the socket plus its live engine.
#[cfg(feature = "purecrypto-tls")]
pub(crate) type CoreTlsConn = (TcpStream, CoreTlsEngine);

#[cfg(feature = "purecrypto-tls")]
static POOL_CORE_TLS: OnceLock<Mutex<CorePool<CoreTlsConn>>> = OnceLock::new();

#[cfg(feature = "purecrypto-tls")]
pub(crate) fn core_tls() -> &'static Mutex<CorePool<CoreTlsConn>> {
    POOL_CORE_TLS.get_or_init(|| Mutex::new(CorePool::new()))
}

/// Close every idle HTTP/1.1 connection parked here.
///
/// A no-op if the pool was never used. See `crate::close_idle_connections`.
pub(crate) fn shutdown_all() {
    if let Some(p) = POOL_CORE_PLAIN.get() {
        p.lock().unwrap_or_else(|e| e.into_inner()).shutdown_all();
    }
    #[cfg(feature = "purecrypto-tls")]
    if let Some(p) = POOL_CORE_TLS.get() {
        p.lock().unwrap_or_else(|e| e.into_inner()).shutdown_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(host: &str, port: u16) -> Key {
        Key {
            scheme: "http".into(),
            host: host.into(),
            port,
            effective_target: None,
            proxy: None,
            partition: None,
        }
    }

    use super::CAP_TEST_LOCK as CAP_LOCK;

    #[test]
    fn global_cap_enforced_across_keys() {
        let _g = CAP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        configure(DEFAULT_PER_KEY_CAP, DEFAULT_GLOBAL_CAP);
        let cap = global_cap();
        // Integers stand in for parked connections (CorePool stores them bare).
        let mut p: CorePool<u32> = CorePool::new();
        for i in 0..(cap as u32 + 5) {
            // Each key has at most per_key_cap entries — so spread releases
            // across many keys to actually exercise the global cap.
            p.release(k("h", i as u16), i);
        }
        assert_eq!(p.len(), cap);
    }

    #[test]
    fn core_pool_lifo_and_caps() {
        let _g = CAP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        configure(DEFAULT_PER_KEY_CAP, DEFAULT_GLOBAL_CAP);
        // CorePool stores connections bare (here, plain integers as stand-ins).
        let mut p: CorePool<u32> = CorePool::new();
        p.release(k("h", 80), 1);
        p.release(k("h", 80), 2);
        // LIFO: most-recently-released comes out first.
        assert_eq!(p.checkout(&k("h", 80)), Some(2));
        assert_eq!(p.checkout(&k("h", 80)), Some(1));
        assert_eq!(p.checkout(&k("h", 80)), None);
        assert_eq!(p.len(), 0);

        // Per-key cap is enforced; the oldest make way for the newest.
        let cap = per_key_cap();
        for i in 0..(cap as u32 + 3) {
            p.release(k("h", 80), i);
        }
        assert_eq!(p.len(), cap);
        assert_eq!(p.checkout(&k("h", 80)), Some(cap as u32 + 2));
        let mut rest = Vec::new();
        while let Some(c) = p.checkout(&k("h", 80)) {
            rest.push(c);
        }
        assert_eq!(rest, [5, 4, 3], "the three oldest were evicted");
    }

    #[test]
    fn idle_entries_expire_on_checkout() {
        let _g = CAP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        configure(DEFAULT_PER_KEY_CAP, DEFAULT_GLOBAL_CAP);
        let t0 = Instant::now();
        let secs = Duration::from_secs;
        let mut p: CorePool<u32> = CorePool::new();
        p.release_at(k("h", 80), 1, t0);
        p.release_at(k("h", 80), 2, t0 + secs(60));
        p.release_at(k("other", 80), 3, t0);
        // Exactly at the limit is still good.
        assert_eq!(
            p.checkout_at(&k("h", 80), t0 + secs(60) + MAX_IDLE),
            Some(2)
        );
        assert_eq!(p.len(), 0, "the two parked at t0 had expired by then");
        assert_eq!(p.checkout_at(&k("h", 80), t0 + secs(60) + MAX_IDLE), None);

        // A checkout for one key sweeps the others too, and never hands out
        // an expired connection even when it is the only one.
        p.release_at(k("h", 80), 4, t0);
        p.release_at(k("other", 80), 5, t0);
        p.release_at(k("other", 80), 6, t0 + secs(10));
        let later = t0 + MAX_IDLE + secs(1);
        assert_eq!(p.checkout_at(&k("h", 80), later), None);
        assert_eq!(p.len(), 1);
        assert_eq!(p.checkout_at(&k("other", 80), later), Some(6));
        assert!(p.entries.is_empty(), "no empty buckets left behind");

        // A clock reading older than the park time is not "expired".
        p.release_at(k("h", 80), 7, t0 + secs(5));
        assert_eq!(p.checkout_at(&k("h", 80), t0), Some(7));
    }

    #[test]
    fn idle_entries_expire_on_release() {
        let _g = CAP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        configure(DEFAULT_PER_KEY_CAP, DEFAULT_GLOBAL_CAP);
        let t0 = Instant::now();
        let mut p: CorePool<u32> = CorePool::new();
        for i in 0..5u16 {
            p.release_at(k("stale", i), u32::from(i), t0);
        }
        assert_eq!(p.len(), 5);
        // Parking anything, under any key, closes what has gone stale.
        p.release_at(k("h", 80), 99, t0 + MAX_IDLE + Duration::from_millis(1));
        assert_eq!(p.len(), 1);
        assert_eq!(p.entries.len(), 1);
        assert_eq!(p.checkout(&k("h", 80)), Some(99));
    }

    #[test]
    fn release_at_global_cap_evicts_the_oldest() {
        let _g = CAP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        configure(2, 3);
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut p: CorePool<u32> = CorePool::new();
        p.release_at(k("b", 80), 10, at(1));
        p.release_at(k("a", 80), 20, at(0)); // the oldest, though parked later
        p.release_at(k("b", 80), 11, at(2));
        assert_eq!(p.len(), 3);
        // At the global cap: the fresh connection is kept, the oldest goes.
        p.release_at(k("c", 80), 30, at(3));
        assert_eq!(p.len(), 3);
        assert_eq!(p.checkout_at(&k("a", 80), at(3)), None);
        assert!(!p.entries.contains_key(&k("a", 80)));
        // Again, now from a bucket that keeps another entry.
        p.release_at(k("d", 80), 40, at(4));
        assert_eq!(p.len(), 3);
        assert_eq!(p.checkout_at(&k("b", 80), at(4)), Some(11));
        assert_eq!(p.checkout_at(&k("b", 80), at(4)), None);
        assert_eq!(p.checkout_at(&k("c", 80), at(4)), Some(30));
        assert_eq!(p.checkout_at(&k("d", 80), at(4)), Some(40));

        // Per-key cap first: a key at its cap gives up its own oldest and
        // leaves the other keys alone.
        p.release_at(k("x", 80), 1, at(5));
        p.release_at(k("y", 80), 2, at(6));
        p.release_at(k("y", 80), 3, at(7));
        p.release_at(k("y", 80), 4, at(8));
        assert_eq!(p.checkout_at(&k("x", 80), at(8)), Some(1));
        assert_eq!(p.checkout_at(&k("y", 80), at(8)), Some(4));
        assert_eq!(p.checkout_at(&k("y", 80), at(8)), Some(3));
        assert_eq!(p.checkout_at(&k("y", 80), at(8)), None);

        // Caps lowered while connections are parked: the next release
        // brings the pool back under them.
        configure(4, 8);
        for i in 0..4u32 {
            p.release_at(k("z", 80), i, at(9 + u64::from(i)));
        }
        configure(1, 1);
        p.release_at(k("z", 80), 9, at(20));
        assert_eq!(p.len(), 1);
        assert_eq!(p.checkout_at(&k("z", 80), at(20)), Some(9));
        configure(DEFAULT_PER_KEY_CAP, DEFAULT_GLOBAL_CAP);
    }

    #[test]
    fn configure_sets_and_clamps_caps() {
        let _g = CAP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        configure(2, 5);
        assert_eq!(per_key_cap(), 2);
        assert_eq!(global_cap(), 5);
        // Clamped to a minimum of 1.
        configure(0, 0);
        assert_eq!(per_key_cap(), 1);
        assert_eq!(global_cap(), 1);
        // Restore defaults for any later-running test.
        configure(DEFAULT_PER_KEY_CAP, DEFAULT_GLOBAL_CAP);
    }
}
