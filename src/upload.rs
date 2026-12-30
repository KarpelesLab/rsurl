//! Blocking upload sources and the bounded cursor for a single attempt.
//! Cloning a Request must neither duplicate a reader nor permit a second
//! attempt to silently start from the middle of one.

use crate::{Error, Request, Result, TempBlob};
use std::fmt;
use std::io::{self, Read};
use std::sync::{Arc, Mutex};

const CHUNK: usize = 16 * 1024;
type Reader = Box<dyn Read + Send>;

#[derive(Clone)]
pub(crate) struct Progress(Arc<dyn Fn(u64, Option<u64>) + Send + Sync>);

impl fmt::Debug for Progress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UploadProgress")
    }
}

#[derive(Clone)]
pub(crate) enum Source {
    Once {
        reader: Arc<Mutex<Option<Reader>>>,
        len: u64,
    },
    Blob(Arc<TempBlob>),
}

impl fmt::Debug for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Once { len, .. } => f.debug_struct("Reader").field("len", len).finish(),
            Self::Blob(blob) => blob.fmt(f),
        }
    }
}

fn consumed() -> Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "cannot replay a consumed request body reader; supply a new reader or use body_blob",
    )
    .into()
}

impl Request {
    /// Report upload progress on the sending thread after each body chunk
    /// is written to the transport. Counts exclude headers and framing, and
    /// do not imply that the server has acknowledged the data.
    ///
    /// The arguments are the bytes sent so far in this attempt and the total
    /// length (`Some(len)` for all currently supported sources). Counts restart
    /// from zero on every retry or redirect that resends the body. Empty bodies
    /// produce no callbacks. Clones share the callback and count independently.
    ///
    /// To stop the transfer, cancel the [`crate::CancelToken`] attached to
    /// the request from inside the callback.
    pub fn on_upload_progress(
        mut self,
        callback: impl Fn(u64, Option<u64>) + Send + Sync + 'static,
    ) -> Self {
        self.upload_progress = Some(Progress(Arc::new(callback)));
        self
    }

    /// Stream exactly `len` bytes from the reader's current position with a
    /// `Content-Length` header. Premature EOF returns [`Error::UnexpectedEof`].
    /// Bytes beyond `len` are never read.
    ///
    /// A nonempty reader is single-use, including across request clones.
    /// Redirects that preserve the body cannot replay it. Supply a fresh
    /// reader for each retry or use [`Self::body_blob`] for automatic replay.
    /// A blocking read runs on the sending thread and must return before
    /// cancellation or a deadline can interrupt the upload. Streamed sources
    /// cannot be combined with Digest or AWS SigV4 signing.
    ///
    /// ```no_run
    /// let file = std::fs::File::open("upload.bin")?;
    /// let len = file.metadata()?.len();
    /// let response = rsurl::Request::new("PUT", "https://example.org/file")?
    ///     .body_reader(file, len)
    ///     .send()?;
    /// # Ok::<(), rsurl::Error>(())
    /// ```
    pub fn body_reader(mut self, reader: impl Read + Send + 'static, len: u64) -> Self {
        self.body = Vec::new();
        self.source = Some(Source::Once {
            reader: Arc::new(Mutex::new(Some(Box::new(reader)))),
            len,
        });
        self
    }

    /// Upload the entire blob from byte zero, regardless of its current seek
    /// position. Clones, retries and redirects use independent cursors over
    /// the same backing, even when the blob has spilled to disk. The signing
    /// restrictions of [`Self::body_reader`] also apply here.
    pub fn body_blob(mut self, blob: TempBlob) -> Self {
        self.body = Vec::new();
        self.source = Some(Source::Blob(Arc::new(blob)));
        self
    }

    pub(crate) fn body_len(&self) -> u64 {
        match &self.source {
            None => self.body.len() as u64,
            Some(Source::Once { len, .. }) => *len,
            Some(Source::Blob(blob)) => blob.len(),
        }
    }

    pub(crate) fn can_replay_body(&self) -> bool {
        match &self.source {
            Some(Source::Once { reader, len: 1.. }) => {
                reader.lock().unwrap_or_else(|e| e.into_inner()).is_some()
            }
            _ => true,
        }
    }

    pub(crate) fn validate_upload(&self) -> Result<()> {
        if self.source.is_none() {
            return Ok(());
        }
        if !self.can_replay_body() {
            return Err(consumed());
        }
        // Both signing implementations take the payload as a byte slice.
        // Never sign an empty placeholder for a streamed payload.
        if self.aws_sigv4.is_some() || self.auth_digest {
            return Err(Error::UnsupportedScheme(
                "streamed request bodies with AWS SigV4 or Digest authentication".into(),
            ));
        }
        let mut length = false;
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case("content-length") {
                let v = v.trim();
                if length
                    || !v.bytes().all(|b| b.is_ascii_digit())
                    || v.parse() != Ok(self.body_len())
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Content-Length must match the streamed body length exactly once",
                    )
                    .into());
                }
                length = true;
            } else if k.eq_ignore_ascii_case("transfer-encoding") {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Transfer-Encoding conflicts with a known-length request body",
                )
                .into());
            }
        }
        Ok(())
    }

    /// Claim a reader only when the selected transport is about to send the
    /// body. ALPN negotiation and pool lookup must leave it untouched.
    pub(crate) fn upload(&self) -> Result<Upload<'_>> {
        let reader: Option<Box<dyn Read + '_>> = match &self.source {
            None | Some(Source::Once { len: 0, .. }) => None,
            Some(Source::Once { reader, .. }) => Some(
                reader
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                    .ok_or_else(consumed)?,
            ),
            Some(Source::Blob(blob)) => Some(Box::new(blob.reader())),
        };
        Ok(Upload {
            req: self,
            reader,
            buf: Vec::new(),
            pos: 0,
            sent: 0,
        })
    }
}

/// A per-attempt cursor. Reading ahead and committing bytes to the transport
/// are separate operations because HTTP/2 flow-control credit may change
/// while the connection lock is released for a caller's Read implementation.
pub(crate) struct Upload<'a> {
    req: &'a Request,
    reader: Option<Box<dyn Read + 'a>>,
    buf: Vec<u8>,
    pos: usize,
    sent: u64,
}

impl Upload<'_> {
    pub(crate) fn remaining(&self) -> u64 {
        self.req.body_len() - self.sent
    }

    pub(crate) fn fill(&mut self) -> Result<()> {
        let cap = self.remaining().min(CHUNK as u64) as usize;
        self.req.cancel_check()?;
        crate::net::op_timeout(self.req.deadline, None)?;
        if let Some(reader) = &mut self.reader {
            if self.pos == self.buf.len() && cap != 0 {
                self.buf.resize(cap, 0);
                self.pos = 0;
                loop {
                    match reader.read(&mut self.buf) {
                        Ok(0) => return Err(Error::UnexpectedEof),
                        Ok(n) if n <= cap => {
                            self.buf.truncate(n);
                            break;
                        }
                        Ok(_) => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "upload reader returned an invalid byte count",
                            )
                            .into())
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) => return Err(e.into()),
                    }
                    self.req.cancel_check()?;
                    crate::net::op_timeout(self.req.deadline, None)?;
                }
                self.req.cancel_check()?;
                crate::net::op_timeout(self.req.deadline, None)?;
            }
        }
        Ok(())
    }

    pub(crate) fn chunk(&self) -> &[u8] {
        if self.reader.is_some() {
            &self.buf[self.pos..]
        } else {
            let bytes = &self.req.body[self.sent as usize..];
            &bytes[..bytes.len().min(CHUNK)]
        }
    }

    pub(crate) fn advance(&mut self, n: usize) -> Result<()> {
        self.sent += n as u64;
        if self.reader.is_some() {
            self.pos += n;
        }
        if let Some(progress) = &self.req.upload_progress {
            (progress.0)(self.sent, Some(self.req.body_len()));
            self.req.cancel_check()?;
            crate::net::op_timeout(self.req.deadline, None)?;
        }
        Ok(())
    }

    pub(crate) fn send_all(mut self, mut send: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
        while self.remaining() > 0 {
            self.fill()?;
            let bytes = self.chunk();
            send(bytes)?;
            self.advance(bytes.len())?;
        }
        Ok(())
    }
}
