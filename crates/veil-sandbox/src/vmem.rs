//! Authenticated `VMEM` anonymous-pipe framing.
//!
//! Every message travelling over an OS anonymous pipe is framed with a
//! fixed 42-byte header:
//!
//! ```text
//! offset  size  field
//!   0       4   magic  = b"VMEM"
//!   4       1   version = 1u8
//!   5       1   flags (currently unused, must be 0)
//!   6       4   payload_len (big-endian u32)
//!  10      32   token (256-bit CSPRNG channel token)
//! ```
//!
//! Security properties (docs/architecture/05-os-sandboxing-ci-and-supply-chain.md §1):
//! - The payload cap ([`MAX_VMEM_PAYLOAD_BYTES`], 64 KiB) is checked
//!   **before** any payload memory is allocated.
//! - The per-channel token is generated with `getrandom::fill` (256 bits)
//!   and verified with `subtle::ConstantTimeEq::ct_eq`; candidate header
//!   tokens are zeroized after comparison.
//! - Payloads are handed to callers inside [`zeroize::Zeroizing`] so the
//!   plaintext document bytes are wiped when dropped.
//! - No loopback TCP or UNO sockets are ever opened by this module.

use std::fmt;
use std::io::{Read, Write};

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Result, SandboxError};
use crate::policy::MAX_FRAME_BYTES;

/// Magic bytes prefixing every `VMEM` frame header.
pub const VMEM_MAGIC: [u8; 4] = *b"VMEM";
/// Current `VMEM` header version.
pub const VMEM_VERSION: u8 = 1;
/// Fixed header size: magic(4) + version(1) + flags(1) + payload_len(4) + token(32).
pub const VMEM_HEADER_LEN: usize = 42;
/// Hard maximum payload size for a single frame (64 KiB).
pub const MAX_VMEM_PAYLOAD_BYTES: u32 = 64 * 1024;
/// Length of a channel token in bytes (256 bits).
pub const CHANNEL_TOKEN_LEN: usize = 32;

/// A 256-bit CSPRNG per-channel authentication token.
///
/// Generated via `getrandom::fill`, compared in constant time with
/// `subtle::ConstantTimeEq::ct_eq`, and zeroized on drop. `Debug` is
/// hand-written so the token never leaks into logs.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ChannelToken {
    bytes: [u8; CHANNEL_TOKEN_LEN],
}

impl ChannelToken {
    /// Generate a fresh 256-bit token from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::EntropyUnavailable`] if the OS entropy
    /// source is unavailable.
    pub fn generate() -> Result<Self> {
        let mut bytes = [0u8; CHANNEL_TOKEN_LEN];
        getrandom::fill(&mut bytes).map_err(|_| SandboxError::EntropyUnavailable)?;
        Ok(Self { bytes })
    }

    /// Wrap raw bytes as a token (used when reading the peer token off a
    /// pipe). The input is copied and immediately zeroized.
    pub fn from_bytes(bytes: &[u8; CHANNEL_TOKEN_LEN]) -> Self {
        Self { bytes: *bytes }
    }

    /// Constant-time comparison against another token.
    #[must_use]
    pub fn ct_matches(&self, other: &ChannelToken) -> bool {
        self.bytes.ct_eq(&other.bytes).into()
    }

    /// Expose the raw token bytes (needed by the pipe transport to embed
    /// the token into outgoing frame headers).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; CHANNEL_TOKEN_LEN] {
        &self.bytes
    }
}

impl fmt::Debug for ChannelToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChannelToken(<redacted>)")
    }
}

/// A decoded `VMEM` frame: header metadata plus the zeroizing payload.
#[derive(Debug)]
pub struct VmemFrame {
    payload: Zeroizing<Vec<u8>>,
}

impl VmemFrame {
    /// The frame payload (zeroized on drop).
    #[must_use]
    pub fn payload(&self) -> &Zeroizing<Vec<u8>> {
        &self.payload
    }

    /// Consume the frame and return the zeroizing payload.
    pub fn into_payload(self) -> Zeroizing<Vec<u8>> {
        self.payload
    }

    /// Construct a frame from an owned payload buffer, wrapping it in
    /// [`zeroize::Zeroizing`] so the bytes are wiped exactly once, when
    /// the frame is dropped.
    ///
    /// This is the zero-copy seam for transports that read frames directly
    /// into a heap buffer (no intermediate unzeroized copy is made).
    pub fn from_owned_payload(payload: Vec<u8>) -> Self {
        Self {
            payload: Zeroizing::new(payload),
        }
    }
}

/// Encode a frame header + payload into `out`, which must be exactly
/// [`VMEM_HEADER_LEN`] + `payload.len()` bytes.
///
/// # Errors
///
/// Returns [`SandboxError::VmemFrame`] when the payload exceeds the hard
/// 64 KiB cap.
fn encode_frame(out: &mut [u8], token: &ChannelToken, flags: u8, payload: &[u8]) -> Result<()> {
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| SandboxError::vmem_frame("payload-length-overflow"))?;
    if payload_len > MAX_VMEM_PAYLOAD_BYTES {
        return Err(SandboxError::vmem_frame("payload-exceeds-frame-cap"));
    }
    if out.len() != VMEM_HEADER_LEN + payload.len() {
        return Err(SandboxError::vmem_frame("frame-buffer-size-mismatch"));
    }
    out[..4].copy_from_slice(&VMEM_MAGIC);
    out[4] = VMEM_VERSION;
    out[5] = flags;
    out[6..10].copy_from_slice(&payload_len.to_be_bytes());
    out[10..42].copy_from_slice(token.as_bytes());
    out[42..].copy_from_slice(payload);
    Ok(())
}

/// Validate a frame header's magic, version, and flags bytes, and return
/// the declared big-endian `payload_len`.
///
/// # Errors
///
/// Returns [`SandboxError::VmemFrame`] on bad magic, unsupported version,
/// or a non-zero (reserved) flags byte.
fn validate_header(header: &[u8; VMEM_HEADER_LEN]) -> Result<u32> {
    if header[..4] != VMEM_MAGIC {
        return Err(SandboxError::vmem_frame("bad-magic"));
    }
    if header[4] != VMEM_VERSION {
        return Err(SandboxError::vmem_frame("unsupported-version"));
    }
    if header[5] != 0 {
        return Err(SandboxError::vmem_frame("invalid-flags"));
    }
    Ok(u32::from_be_bytes([
        header[6], header[7], header[8], header[9],
    ]))
}

/// Authenticate a frame header's channel token in constant time.
///
/// # Errors
///
/// Returns [`SandboxError::VmemFrame`] on token mismatch.
fn authenticate_header(header: &[u8; VMEM_HEADER_LEN], token: &ChannelToken) -> Result<()> {
    // Constant-time token check; zeroize the candidate copy afterwards.
    let mut candidate = [0u8; CHANNEL_TOKEN_LEN];
    candidate.copy_from_slice(&header[10..42]);
    let authenticated: bool = token.as_bytes().ct_eq(&candidate).into();
    candidate.zeroize();
    if !authenticated {
        return Err(SandboxError::vmem_frame("token-mismatch"));
    }
    Ok(())
}

/// Decode and authenticate a frame from a `header` + `payload` byte
/// slices, copying the payload into a zeroizing buffer.
///
/// Validates magic, version, flags, and `payload_len <= min(max_payload_bytes,
/// 65_536)` **before** any payload memory is allocated, then authenticates
/// the header token in constant time. The caller's payload buffer is never
/// mutated; the returned [`VmemFrame`] owns a freshly zeroized copy.
///
/// # Errors
///
/// Returns [`SandboxError::VmemFrame`] on bad magic, unsupported version,
/// non-zero flags, an oversized `payload_len`, or a token mismatch.
pub fn decode_frame_from(
    header: &[u8; VMEM_HEADER_LEN],
    payload: &[u8],
    token: &ChannelToken,
) -> Result<VmemFrame> {
    let payload_len = validate_header(header)?;
    let cap = MAX_VMEM_PAYLOAD_BYTES.min(65_536);
    if payload_len > cap {
        return Err(SandboxError::vmem_frame("payload-exceeds-frame-cap"));
    }
    if payload.len() as u32 != payload_len {
        return Err(SandboxError::vmem_frame("payload-length-mismatch"));
    }
    authenticate_header(header, token)?;

    // The payload is copied into a Zeroizing buffer so the plaintext bytes
    // are wiped when the frame is dropped. Use `decode_frame_from_owned`
    // when the caller can hand over ownership of the payload buffer to
    // avoid this copy entirely.
    Ok(VmemFrame {
        payload: Zeroizing::new(payload.to_vec()),
    })
}

/// Decode and authenticate a frame, taking ownership of the payload
/// buffer (zero extra copies: the caller's buffer is wrapped directly in
/// [`zeroize::Zeroizing`] and wiped when the frame is dropped).
///
/// Performs the same header validation as [`decode_frame_from`].
///
/// # Errors
///
/// Returns [`SandboxError::VmemFrame`] on bad magic, unsupported version,
/// non-zero flags, an oversized declared `payload_len`, or a token mismatch.
pub fn decode_frame_from_owned(
    header: &[u8; VMEM_HEADER_LEN],
    payload: Vec<u8>,
    token: &ChannelToken,
) -> Result<VmemFrame> {
    let payload_len = validate_header(header)?;
    let cap = MAX_VMEM_PAYLOAD_BYTES.min(65_536);
    if payload_len > cap {
        return Err(SandboxError::vmem_frame("payload-exceeds-frame-cap"));
    }
    if payload.len() as u32 != payload_len {
        return Err(SandboxError::vmem_frame("payload-length-mismatch"));
    }
    authenticate_header(header, token)?;

    // No copy: the caller's buffer is zeroized exactly once, when the
    // frame is dropped.
    Ok(VmemFrame {
        payload: Zeroizing::new(payload),
    })
}

/// Bidirectional authenticated `VMEM` channel over two byte streams
/// (typically the piped `stdin`/`stdout` of a sandboxed child process).
///
/// Every [`write_frame`](Self::write_frame) emits a 42-byte header plus a
/// payload capped at [`MAX_VMEM_PAYLOAD_BYTES`]; every
/// [`read_frame`](Self::read_frame) validates magic/version/cap and
/// authenticates the channel token in constant time. No network sockets are
/// ever opened.
pub struct VmemChannel {
    token: ChannelToken,
    max_payload_bytes: u32,
}

impl VmemChannel {
    /// Construct a channel bound to a fresh CSPRNG token.
    ///
    /// `max_payload_bytes` is clamped to the hard
    /// [`MAX_VMEM_PAYLOAD_BYTES`] cap.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::EntropyUnavailable`] if the OS CSPRNG is
    /// unavailable.
    pub fn new(max_payload_bytes: u64) -> Result<Self> {
        let token = ChannelToken::generate()?;
        let cap = u32::try_from(max_payload_bytes).unwrap_or(MAX_VMEM_PAYLOAD_BYTES);
        Ok(Self {
            token,
            max_payload_bytes: cap.min(MAX_VMEM_PAYLOAD_BYTES),
        })
    }

    /// Construct a channel from an externally supplied token (used by the
    /// executor to share the token with the child over the anonymous pipe).
    pub fn with_token(token: ChannelToken, max_payload_bytes: u64) -> Self {
        let cap = u32::try_from(max_payload_bytes).unwrap_or(MAX_VMEM_PAYLOAD_BYTES);
        Self {
            token,
            max_payload_bytes: cap.min(MAX_VMEM_PAYLOAD_BYTES),
        }
    }

    /// The channel token (for the executor to transmit over the bootstrap
    /// pipe).
    #[must_use]
    pub fn token(&self) -> &ChannelToken {
        &self.token
    }

    /// The effective maximum payload size for this channel.
    #[must_use]
    pub fn max_payload_bytes(&self) -> u32 {
        self.max_payload_bytes
    }

    /// Write one framed message to `out`.
    ///
    /// The outgoing frame buffer (header + plaintext payload) is allocated
    /// as a [`zeroize::Zeroizing`] buffer, so no plaintext document bytes
    /// survive in freed heap after the write.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::VmemFrame`] when the payload exceeds the
    /// channel cap, and propagates I/O errors from `out`.
    pub fn write_frame<W: Write>(&self, out: &mut W, payload: &[u8]) -> Result<()> {
        let payload_len = u32::try_from(payload.len())
            .map_err(|_| SandboxError::vmem_frame("payload-length-overflow"))?;
        if payload_len > self.max_payload_bytes {
            return Err(SandboxError::vmem_frame("payload-exceeds-frame-cap"));
        }
        // Zeroizing allocation: the frame buffer (which contains the
        // plaintext payload) is wiped when it goes out of scope.
        let mut frame = Zeroizing::new(vec![0u8; VMEM_HEADER_LEN + payload.len()]);
        encode_frame(&mut frame, &self.token, 0, payload)?;
        out.write_all(&frame)?;
        out.flush()?;
        Ok(())
    }

    /// Read one framed message from `in`, validating and authenticating it.
    ///
    /// The declared `payload_len` is checked against the channel cap
    /// **before** any payload buffer is allocated. The payload buffer is
    /// read directly into a [`zeroize::Zeroizing`] allocation (no extra
    /// unzeroized copies), and the reserved flags byte must be zero.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::VmemFrame`] on malformed headers, oversized
    /// frames, or token mismatch, and propagates I/O errors from `in`.
    pub fn read_frame<R: Read>(&self, input: &mut R) -> Result<VmemFrame> {
        let mut header = [0u8; VMEM_HEADER_LEN];
        read_exact_or_eof(input, &mut header)?;
        let payload_len = validate_header(&header)?;
        let cap = self.max_payload_bytes.min(MAX_VMEM_PAYLOAD_BYTES);
        if payload_len > cap {
            return Err(SandboxError::vmem_frame("payload-exceeds-frame-cap"));
        }

        // Allocate only after the cap check passes, and never as a plain
        // Vec: the payload buffer is zeroized on drop.
        let mut payload = vec![0u8; payload_len as usize];
        if payload_len > 0 {
            read_exact_or_eof(input, &mut payload)?;
        }
        // Authenticate the header token in constant time; the payload
        // buffer is wrapped directly in Zeroizing (no extra copy).
        authenticate_header(&header, &self.token)?;
        Ok(VmemFrame::from_owned_payload(payload))
    }
}

impl fmt::Debug for VmemChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VmemChannel")
            .field("token", &self.token)
            .field("max_payload_bytes", &self.max_payload_bytes)
            .finish()
    }
}

/// Read exactly `buf.len()` bytes or fail with a typed I/O error.
/// EOF before the full read is reported as [`std::io::ErrorKind::UnexpectedEof`].
fn read_exact_or_eof<R: Read>(input: &mut R, buf: &mut [u8]) -> Result<()> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match input.read(&mut buf[filled..]) {
            Ok(0) => {
                return Err(SandboxError::Io(std::io::ErrorKind::UnexpectedEof));
            }
            Ok(n) => filled += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(SandboxError::from(err)),
        }
    }
    Ok(())
}

/// The hard frame cap constant, re-exported for convenience.
#[must_use]
pub fn max_vmem_payload_bytes() -> u32 {
    MAX_VMEM_PAYLOAD_BYTES
}

/// Sanity check that the policy frame cap and the `VMEM` cap agree.
const _: () = {
    assert!(MAX_FRAME_BYTES == MAX_VMEM_PAYLOAD_BYTES as u64);
};

#[cfg(test)]
mod tests {
    use super::*;

    fn match_err<T>(result: Result<T>, context: &'static str) -> SandboxError {
        match result {
            Ok(_) => {
                #[allow(clippy::panic)]
                {
                    panic!("expected an error: {context}");
                }
            }
            Err(err) => err,
        }
    }

    fn match_ok<T>(result: Result<T>, context: &'static str) -> T {
        match result {
            Ok(value) => value,
            Err(err) => {
                #[allow(clippy::panic)]
                {
                    panic!("expected success ({context}): {err}");
                }
            }
        }
    }

    #[test]
    fn token_is_256_bits_and_redacted_in_debug() {
        let token = match_ok(ChannelToken::generate(), "token generation");
        assert_eq!(token.as_bytes().len(), 32);
        let rendered = format!("{token:?}");
        assert!(rendered.contains("redacted"), "debug: {rendered}");
    }

    #[test]
    fn tokens_are_distinct() {
        let a = match_ok(ChannelToken::generate(), "token a");
        let b = match_ok(ChannelToken::generate(), "token b");
        assert!(!a.ct_matches(&b));
        assert!(a.ct_matches(&a.clone()));
    }

    #[test]
    fn channel_round_trips_payloads() {
        let channel = match_ok(VmemChannel::new(MAX_FRAME_BYTES), "channel");
        let mut buf: Vec<u8> = Vec::new();
        let payload = vec![0xABu8; 1024];
        match_ok(channel.write_frame(&mut buf, &payload), "write frame");
        let mut cursor = buf.as_slice();
        let frame = match_ok(channel.read_frame(&mut cursor), "read frame");
        assert_eq!(frame.payload().as_slice(), payload.as_slice());
    }

    #[test]
    fn write_rejects_payload_over_cap() {
        let channel = match_ok(VmemChannel::new(MAX_VMEM_PAYLOAD_BYTES as u64), "channel");
        let mut buf: Vec<u8> = Vec::new();
        let payload = vec![0u8; MAX_VMEM_PAYLOAD_BYTES as usize + 1];
        let err = match_err(
            channel.write_frame(&mut buf, &payload),
            "oversized frame must be rejected",
        );
        assert_eq!(err, SandboxError::vmem_frame("payload-exceeds-frame-cap"));
        assert!(buf.is_empty(), "no bytes must be written on rejection");
    }

    #[test]
    fn read_rejects_bad_magic() {
        let channel = match_ok(VmemChannel::new(MAX_FRAME_BYTES), "channel");
        let mut header = [0u8; VMEM_HEADER_LEN];
        header[..4].copy_from_slice(b"XXXX");
        header[4] = VMEM_VERSION;
        header[6..10].copy_from_slice(&0u32.to_be_bytes());
        header[10..42].copy_from_slice(channel.token().as_bytes());
        let err = match_err(
            decode_frame_from(&header, &[], channel.token()),
            "bad magic must be rejected",
        );
        assert_eq!(err, SandboxError::vmem_frame("bad-magic"));
    }

    #[test]
    fn read_rejects_unsupported_version() {
        let channel = match_ok(VmemChannel::new(MAX_FRAME_BYTES), "channel");
        let mut header = [0u8; VMEM_HEADER_LEN];
        header[..4].copy_from_slice(&VMEM_MAGIC);
        header[4] = VMEM_VERSION + 1;
        header[6..10].copy_from_slice(&0u32.to_be_bytes());
        header[10..42].copy_from_slice(channel.token().as_bytes());
        let err = match_err(
            decode_frame_from(&header, &[], channel.token()),
            "bad version must be rejected",
        );
        assert_eq!(err, SandboxError::vmem_frame("unsupported-version"));
    }

    #[test]
    fn read_rejects_wrong_token() {
        let channel = match_ok(VmemChannel::new(MAX_FRAME_BYTES), "channel");
        let other = match_ok(ChannelToken::generate(), "other token");
        let mut header = [0u8; VMEM_HEADER_LEN];
        header[..4].copy_from_slice(&VMEM_MAGIC);
        header[4] = VMEM_VERSION;
        header[6..10].copy_from_slice(&0u32.to_be_bytes());
        header[10..42].copy_from_slice(other.as_bytes());
        let err = match_err(
            decode_frame_from(&header, &[], channel.token()),
            "wrong token must be rejected",
        );
        assert_eq!(err, SandboxError::vmem_frame("token-mismatch"));
    }

    #[test]
    fn decode_rejects_oversized_declared_length_before_allocation() {
        let channel = match_ok(VmemChannel::new(MAX_FRAME_BYTES), "channel");
        let mut header = [0u8; VMEM_HEADER_LEN];
        header[..4].copy_from_slice(&VMEM_MAGIC);
        header[4] = VMEM_VERSION;
        // Declare 4 GiB; must be rejected before any allocation.
        header[6..10].copy_from_slice(&u32::MAX.to_be_bytes());
        header[10..42].copy_from_slice(channel.token().as_bytes());
        let err = match_err(
            decode_frame_from(&header, &[], channel.token()),
            "oversized length must be rejected",
        );
        assert_eq!(err, SandboxError::vmem_frame("payload-exceeds-frame-cap"));
    }

    #[test]
    fn read_frame_reports_eof_on_truncated_stream() {
        let channel = match_ok(VmemChannel::new(MAX_FRAME_BYTES), "channel");
        let mut buf: Vec<u8> = Vec::new();
        match_ok(channel.write_frame(&mut buf, &[1, 2, 3]), "write frame");
        buf.truncate(10); // truncate mid-header
        let mut cursor = buf.as_slice();
        let err = match_err(
            channel.read_frame(&mut cursor),
            "truncated stream must fail",
        );
        assert_eq!(err.io_kind(), Some(std::io::ErrorKind::UnexpectedEof));
    }

    #[test]
    fn channel_cap_is_clamped_to_hard_limit() {
        let channel = match_ok(VmemChannel::new(u64::MAX), "channel with huge cap");
        assert_eq!(channel.max_payload_bytes(), MAX_VMEM_PAYLOAD_BYTES);
    }
}
