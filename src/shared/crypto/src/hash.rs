//! `BLAKE3` streaming file integrity hashing utilities.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::Read;

use crate::error::CryptoError;

const STREAM_BUF_SIZE: usize = 64 * 1024;

/// Strongly typed 32-byte `BLAKE3` digest with constant-time equality.
#[derive(Clone, Copy, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Blake3Digest([u8; 32]);

impl Blake3Digest {
    /// Creates a `Blake3Digest` from raw 32 bytes.
    #[inline]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrows the raw 32-byte digest.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Formats the digest as a lowercase 64-character hexadecimal string.
    pub fn to_hex(&self) -> String {
        blake3::Hash::from_bytes(self.0).to_hex().to_string()
    }

    /// Parses a 64-character hexadecimal string into a `Blake3Digest`.
    pub fn from_hex(hex: &str) -> Result<Self, CryptoError> {
        let hash = blake3::Hash::from_hex(hex).map_err(|_| CryptoError::InvalidHexDigest)?;
        Ok(Self(*hash.as_bytes()))
    }
}

impl PartialEq for Blake3Digest {
    /// Performs constant-time digest comparison via `blake3::Hash`.
    fn eq(&self, other: &Self) -> bool {
        blake3::Hash::from_bytes(self.0) == blake3::Hash::from_bytes(other.0)
    }
}

impl From<[u8; 32]> for Blake3Digest {
    #[inline]
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl From<Blake3Digest> for [u8; 32] {
    #[inline]
    fn from(digest: Blake3Digest) -> Self {
        digest.0
    }
}

impl fmt::Debug for Blake3Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Blake3Digest({})", self.to_hex())
    }
}

impl fmt::Display for Blake3Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Incremental streaming `BLAKE3` hasher for chunked file transfers.
#[derive(Clone, Default)]
pub struct StreamingHasher {
    inner: blake3::Hasher,
    bytes_hashed: u64,
}

impl StreamingHasher {
    /// Creates a new empty `StreamingHasher`.
    pub fn new() -> Self {
        Self {
            inner: blake3::Hasher::new(),
            bytes_hashed: 0,
        }
    }

    /// Feeds a chunk of bytes into the streaming hasher.
    pub fn update(&mut self, chunk: &[u8]) {
        self.inner.update(chunk);
        self.bytes_hashed = self.bytes_hashed.saturating_add(chunk.len() as u64);
    }

    /// Streams all bytes from a [`Read`] source into the hasher and returns bytes read.
    pub fn update_reader<R: Read>(&mut self, reader: &mut R) -> Result<u64, CryptoError> {
        let mut buf = [0u8; STREAM_BUF_SIZE];
        let mut read_total: u64 = 0;

        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            self.update(&buf[..n]);
            read_total = read_total.saturating_add(n as u64);
        }

        Ok(read_total)
    }

    /// Returns total number of bytes fed into the hasher so far.
    #[inline]
    pub const fn bytes_hashed(&self) -> u64 {
        self.bytes_hashed
    }

    /// Computes the current [`Blake3Digest`] without resetting internal state.
    pub fn finalize(&self) -> Blake3Digest {
        Blake3Digest::new(*self.inner.finalize().as_bytes())
    }

    /// Verifies in constant time whether the current digest matches `expected`.
    pub fn verify(&self, expected: &Blake3Digest) -> bool {
        self.finalize() == *expected
    }
}

/// One-shot convenience helper returning the `BLAKE3` digest of `data`.
pub fn hash_bytes(data: &[u8]) -> Blake3Digest {
    Blake3Digest::new(*blake3::hash(data).as_bytes())
}
