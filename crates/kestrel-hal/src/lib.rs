// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Hardware abstraction traits enforcing RFC-0005 fail-closed invariants.

#![no_std]
#![forbid(unsafe_code)]

/// Platform cryptographic entropy error (hardware TRNG fault or unready).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RngError;

/// Fail-closed hardware TRNG / OS CSPRNG trait (RFC-0005 §1.1).
pub trait CryptoRng {
    /// Fill `dest` with cryptographically secure random bytes.
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError>;
}

/// Monotonic millisecond clock (never wraps backwards within a delta window).
pub trait MonotonicClock {
    /// Current monotonic uptime in milliseconds.
    fn now_ms(&self) -> u64;
}

/// Storage error for persisted epochs, peer keys, and replay state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageError {
    /// Requested key/record does not exist.
    NotFound,
    /// Authentication tag or integrity check failed (must fail closed).
    Corrupt,
    /// Persistent medium I/O or capacity error.
    Io,
}

/// Authenticated persistent key-value store trait (RFC-0005 §4).
pub trait SecureStorage {
    /// Read and authenticate record `key` into `out`, returning bytes written.
    fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError>;
    /// Atomically authenticate and persist `value` under `key`.
    fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError>;
}
