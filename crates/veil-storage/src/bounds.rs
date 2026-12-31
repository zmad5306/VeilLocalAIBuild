//! Shared response bounds for every storage driver: header count/size caps,
//! a `Content-Length` pre-check, and a streaming `take(limit + 1)` body cap
//! that fails closed with [`StorageError::BoundsExceeded`] without buffering
//! oversized payloads into memory.

use std::io::{self, Read};

use crate::error::{BoundsKind, StorageError};
use crate::Result;

/// Default maximum number of headers accepted from a remote response.
pub const DEFAULT_MAX_HEADERS: usize = 64;
/// Default maximum size of a single header value (bytes).
pub const DEFAULT_MAX_HEADER_SIZE: usize = 8 * 1024;
/// Default maximum total response body size (bytes, 64 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Enforced response bounds: header count cap, per-header size cap,
/// `Content-Length` pre-check, and a streaming body cap.
///
/// Every driver that consumes a remote response MUST route it through this
/// type so the cap is applied identically across backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseBounds {
    max_headers: usize,
    max_header_size: usize,
    max_body_bytes: usize,
}

impl ResponseBounds {
    /// Construct explicit bounds; every cap must be non-zero.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::BoundsExceeded`] with the offending
    /// [`BoundsKind`] when any cap is zero.
    pub fn new(max_headers: usize, max_header_size: usize, max_body_bytes: usize) -> Result<Self> {
        if max_headers == 0 {
            return Err(StorageError::BoundsExceeded {
                kind: BoundsKind::HeaderCount,
                limit: 0,
            });
        }
        if max_header_size == 0 {
            return Err(StorageError::BoundsExceeded {
                kind: BoundsKind::HeaderSize,
                limit: 0,
            });
        }
        if max_body_bytes == 0 {
            return Err(StorageError::BoundsExceeded {
                kind: BoundsKind::BodyLength,
                limit: 0,
            });
        }
        Ok(Self {
            max_headers,
            max_header_size,
            max_body_bytes,
        })
    }

    /// Conservative default bounds.
    #[must_use]
    pub fn default_bounds() -> Self {
        Self {
            max_headers: DEFAULT_MAX_HEADERS,
            max_header_size: DEFAULT_MAX_HEADER_SIZE,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }

    /// Maximum accepted header count.
    #[must_use]
    pub fn max_headers(&self) -> usize {
        self.max_headers
    }

    /// Maximum accepted single-header size (bytes).
    #[must_use]
    pub fn max_header_size(&self) -> usize {
        self.max_header_size
    }

    /// Maximum accepted total body size (bytes).
    #[must_use]
    pub fn max_body_bytes(&self) -> usize {
        self.max_body_bytes
    }

    /// Validate a header pair against the count and per-header size caps.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::BoundsExceeded`] with
    /// [`BoundsKind::HeaderCount`] when the running header count exceeds the
    /// cap, or [`BoundsKind::HeaderSize`] when `value` exceeds the per-header
    /// size cap.
    pub fn validate_headers(&self, header_count: usize, value: &[u8]) -> Result<()> {
        if header_count >= self.max_headers {
            return Err(StorageError::BoundsExceeded {
                kind: BoundsKind::HeaderCount,
                limit: self.max_headers,
            });
        }
        if value.len() > self.max_header_size {
            return Err(StorageError::BoundsExceeded {
                kind: BoundsKind::HeaderSize,
                limit: self.max_header_size,
            });
        }
        Ok(())
    }

    /// Pre-check a declared `Content-Length` against the body cap.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::BoundsExceeded`] with
    /// [`BoundsKind::ContentLength`] when `content_length` exceeds the cap.
    pub fn check_content_length(&self, content_length: u64) -> Result<()> {
        let Ok(limit) = usize::try_from(content_length) else {
            return Err(StorageError::BoundsExceeded {
                kind: BoundsKind::ContentLength,
                limit: self.max_body_bytes,
            });
        };
        if limit > self.max_body_bytes {
            return Err(StorageError::BoundsExceeded {
                kind: BoundsKind::ContentLength,
                limit: self.max_body_bytes,
            });
        }
        Ok(())
    }

    /// Wrap a reader with the streaming `take(limit + 1)` body cap.
    ///
    /// The wrapper reads at most `max_body_bytes + 1` bytes: reading past the
    /// cap yields exactly one extra byte so the caller's read of
    /// `max_body_bytes + 1` bytes fails closed with
    /// [`StorageError::BoundsExceeded`] without buffering the oversized
    /// payload into memory.
    #[must_use]
    pub fn take_body<R: Read>(&self, reader: R) -> BoundedReader<R> {
        BoundedReader {
            inner: reader,
            remaining: self.max_body_bytes,
            exceeded: false,
        }
    }

    /// Enforce the body cap on an already-read byte count.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::BoundsExceeded`] with
    /// [`BoundsKind::BodyLength`] when `total` exceeds the cap.
    pub fn check_total(&self, total: usize) -> Result<()> {
        if total > self.max_body_bytes {
            return Err(StorageError::BoundsExceeded {
                kind: BoundsKind::BodyLength,
                limit: self.max_body_bytes,
            });
        }
        Ok(())
    }
}

/// Streaming body reader enforcing the `take(limit + 1)` cap.
///
/// Reads up to `max_body_bytes` bytes normally; the first read that would
/// exceed the cap fails closed with [`StorageError::BoundsExceeded`] and the
/// underlying source is not drained further.
#[derive(Debug)]
pub struct BoundedReader<R> {
    inner: R,
    remaining: usize,
    exceeded: bool,
}

impl<R: Read> BoundedReader<R> {
    /// Bytes still allowed before the cap trips.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.remaining
    }

    /// Whether the cap has already been exceeded.
    #[must_use]
    pub fn exceeded(&self) -> bool {
        self.exceeded
    }

    /// Convert an I/O error produced while reading through this wrapper into
    /// the typed [`StorageError`].
    ///
    /// Only errors raised by the wrapper's own cap logic (while `exceeded()`
    /// is `true`) map to [`StorageError::BoundsExceeded`]; genuine underlying
    /// I/O errors (e.g. permission failures, transport errors) are preserved
    /// as [`StorageError::Io`] so callers never misclassify real failures.
    pub fn map_io_error<T>(self, err: io::Error, limit: usize) -> Result<T> {
        if self.exceeded {
            Err(StorageError::BoundsExceeded {
                kind: BoundsKind::BodyLength,
                limit,
            })
        } else {
            Err(StorageError::Io(err))
        }
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.exceeded {
            return Err(bound_exceeded_error());
        }
        if buf.is_empty() {
            return Ok(0);
        }
        // `take(limit + 1)`: allow reading one byte past the cap so an
        // oversized source is detected, but never buffer more than the cap.
        // Saturating arithmetic keeps this overflow-free even when
        // `max_body_bytes` is `usize::MAX`.
        let cap = buf.len().min(self.remaining.saturating_add(1));
        let read = self.inner.by_ref().take(cap as u64).read(buf)?;
        if read == 0 {
            // Source exhausted.
            return Ok(0);
        }
        if read > self.remaining {
            // The source produced more than the allowed body: fail closed
            // without buffering the oversized payload.
            self.exceeded = true;
            self.remaining = 0;
            return Err(bound_exceeded_error());
        }
        self.remaining -= read;
        Ok(read)
    }
}

fn bound_exceeded_error() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "response bounds exceeded")
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::error::StorageError;

    /// Test-local failure signal (the workspace lint policy denies `panic!`).
    fn contract_fail(msg: &str) -> StorageError {
        StorageError::Io(std::io::Error::other(msg))
    }

    fn bounds(max_body: usize) -> ResponseBounds {
        match ResponseBounds::new(4, 16, max_body) {
            Ok(b) => b,
            Err(_) => unreachable!("non-zero caps are always accepted"),
        }
    }

    #[test]
    fn zero_caps_are_rejected() {
        assert!(ResponseBounds::new(0, 16, 1024).is_err());
        assert!(ResponseBounds::new(4, 0, 1024).is_err());
        assert!(ResponseBounds::new(4, 16, 0).is_err());
    }

    #[test]
    fn header_count_cap_is_enforced() {
        let b = bounds(1024);
        assert!(b.validate_headers(0, b"x").is_ok());
        assert!(b.validate_headers(3, b"x").is_ok());
        assert_eq!(
            b.validate_headers(4, b"x"),
            Err(StorageError::BoundsExceeded {
                kind: BoundsKind::HeaderCount,
                limit: 4
            })
        );
    }

    #[test]
    fn header_size_cap_is_enforced() {
        let b = bounds(1024);
        assert!(b.validate_headers(0, &[0u8; 16]).is_ok());
        assert_eq!(
            b.validate_headers(0, &[0u8; 17]),
            Err(StorageError::BoundsExceeded {
                kind: BoundsKind::HeaderSize,
                limit: 16
            })
        );
    }

    #[test]
    fn content_length_precheck_is_enforced() {
        let b = bounds(16);
        assert!(b.check_content_length(16).is_ok());
        assert_eq!(
            b.check_content_length(17),
            Err(StorageError::BoundsExceeded {
                kind: BoundsKind::ContentLength,
                limit: 16
            })
        );
    }

    #[test]
    fn streaming_body_cap_accepts_exact_limit() -> Result<()> {
        let limit = 8;
        let b = bounds(limit);
        let mut reader = b.take_body(Cursor::new(vec![0u8; limit]));
        // Read exactly `limit` bytes in small chunks: every read within the
        // cap succeeds and the source then reports EOF cleanly (no error).
        let mut out = Vec::new();
        let mut chunk = [0u8; 3];
        let mut terminated_via_eof = false;
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => {
                    terminated_via_eof = true;
                    break;
                }
                Ok(n) => out.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
        // The boundary case must be verified, not tolerated: the loop ends via
        // a clean EOF (Ok(0)), never via a spurious mid-stream error, and the
        // cap is not flagged as exceeded.
        assert!(
            terminated_via_eof,
            "exact-limit stream must end via Ok(0) EOF"
        );
        assert_eq!(out.len(), limit);
        assert!(
            !reader.exceeded(),
            "exact-limit stream must not trip the cap"
        );
        Ok(())
    }

    #[test]
    fn streaming_body_cap_fails_closed_on_limit_plus_one() {
        let limit = 8;
        let b = bounds(limit);
        let mut reader = b.take_body(Cursor::new(vec![0u8; limit + 1]));
        let mut out = Vec::new();
        let err = match reader.read_to_end(&mut out) {
            Ok(_) => unreachable!("stream must fail closed past the body cap"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        // Only limit bytes (at most) were buffered before the cap tripped.
        assert!(out.len() <= limit);
        // After the cap trips, further reads keep failing closed.
        assert!(reader.read(&mut [0u8; 4]).is_err());
    }

    #[test]
    fn check_total_enforces_body_cap() {
        let b = bounds(16);
        assert!(b.check_total(16).is_ok());
        assert_eq!(
            b.check_total(17),
            Err(StorageError::BoundsExceeded {
                kind: BoundsKind::BodyLength,
                limit: 16
            })
        );
    }

    #[test]
    fn default_bounds_are_sane() {
        let b = ResponseBounds::default_bounds();
        assert_eq!(b.max_headers(), DEFAULT_MAX_HEADERS);
        assert_eq!(b.max_header_size(), DEFAULT_MAX_HEADER_SIZE);
        assert_eq!(b.max_body_bytes(), DEFAULT_MAX_BODY_BYTES);
        assert!(b
            .check_content_length(DEFAULT_MAX_BODY_BYTES as u64)
            .is_ok());
        assert!(b
            .check_content_length(DEFAULT_MAX_BODY_BYTES as u64 + 1)
            .is_err());
    }

    /// A body cap of `usize::MAX` must not overflow the `remaining + 1`
    /// accounting in `BoundedReader::read`, and must never emit a premature
    /// EOF or spurious bounds error.
    #[test]
    fn max_body_cap_does_not_overflow() -> Result<()> {
        let b = match ResponseBounds::new(4, 16, usize::MAX) {
            Ok(b) => b,
            Err(_) => unreachable!("non-zero caps are always accepted"),
        };
        let mut reader = b.take_body(Cursor::new(vec![7u8; 64]));
        let mut out = Vec::new();
        reader.read_to_end(&mut out)?;
        if out.len() != 64 {
            return Err(contract_fail("usize::MAX cap must read the full stream"));
        }
        if reader.exceeded() {
            return Err(contract_fail("usize::MAX cap must never trip"));
        }
        Ok(())
    }

    /// A genuine underlying I/O error surfaced through a bounded reader must be
    /// preserved as [`StorageError::Io`] — never misclassified as
    /// [`StorageError::BoundsExceeded`] — and must not panic.
    #[test]
    fn genuine_io_error_is_preserved_not_misclassified() -> Result<()> {
        struct FailingReader;
        impl Read for FailingReader {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "denied",
                ))
            }
        }
        let b = bounds(16);
        let mut reader = b.take_body(FailingReader);
        let err = match reader.read(&mut [0u8; 4]) {
            Ok(_) => return Err(contract_fail("failing reader must error")),
            Err(e) => e,
        };
        // Map through the reader's own error classifier: a genuine I/O failure
        // must stay `StorageError::Io`, never become `BoundsExceeded`.
        let mapped: Result<()> = reader.map_io_error(err, b.max_body_bytes());
        match mapped {
            Err(StorageError::Io(_)) => Ok(()),
            Err(_) => Err(contract_fail("genuine io error was misclassified")),
            Ok(()) => Err(contract_fail("bounded read must fail")),
        }
    }
}
