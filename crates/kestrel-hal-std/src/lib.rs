// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Reference Linux/POSIX & simulator HAL implementing `kestrel-hal` traits:
//! - `OsCryptoRng`: fail-closed CSPRNG reading `/dev/urandom`
//! - `StdMonotonicClock`: `std::time::Instant` monotonic millisecond clock
//! - `KencFileStorage`: `RFC-0005 §4` `KENC` v1 encrypted storage (`0600` files)

#![forbid(unsafe_code)]

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use kestrel_core::storage::{kenc_open, kenc_seal, KENC_OVERHEAD};
use kestrel_hal::{CryptoRng, MonotonicClock, RngError, SecureStorage, StorageError};
use zeroize::Zeroize;

/// Fail-closed OS CSPRNG (`RFC-0005 §1.1`).
#[derive(Debug, Default)]
pub struct OsCryptoRng;

impl CryptoRng for OsCryptoRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        let mut f = File::open("/dev/urandom").map_err(|_| RngError)?;
        f.read_exact(dest).map_err(|_| RngError)
    }
}

/// Monotonic millisecond clock anchored at creation.
#[derive(Debug)]
pub struct StdMonotonicClock {
    start: Instant,
}

impl Default for StdMonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl StdMonotonicClock {
    /// Construct a monotonic clock starting at `0 ms`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl MonotonicClock for StdMonotonicClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// `KENC` v1 encrypted directory-backed `SecureStorage` (`RFC-0005 §4`, `0600` file perms on Unix).
pub struct KencFileStorage {
    dir: PathBuf,
    dek: [u8; 32],
}

impl KencFileStorage {
    /// Open or create an encrypted storage directory under `dir` using `dek`.
    pub fn open(dir: &Path, dek: [u8; 32]) -> Result<Self, StorageError> {
        fs::create_dir_all(dir).map_err(|_| StorageError::Io)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            dek,
        })
    }

    fn safe_path(&self, key: &str) -> Result<PathBuf, StorageError> {
        if key.is_empty()
            || key.len() > 64
            || key.contains("..")
            || key.contains('/')
            || key.contains('\\')
            || key.contains('\0')
        {
            return Err(StorageError::Corrupt);
        }
        Ok(self.dir.join(key))
    }
}

impl SecureStorage for KencFileStorage {
    fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError> {
        let path = self.safe_path(key)?;
        let raw = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(StorageError::NotFound)
            }
            Err(_) => return Err(StorageError::Io),
        };
        kenc_open(&self.dek, key, &raw, out).map_err(|_| StorageError::Corrupt)
    }

    fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError> {
        let path = self.safe_path(key)?;
        let mut nonce = [0u8; 12];
        OsCryptoRng
            .fill_bytes(&mut nonce)
            .map_err(|_| StorageError::Io)?;
        let mut env = vec![0u8; value.len() + KENC_OVERHEAD];
        let n = kenc_seal(&self.dek, key, &nonce, value, &mut env)
            .map_err(|_| StorageError::Corrupt)?;

        let tmp = self.dir.join(format!(".{key}.tmp"));
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(|_| StorageError::Io)?;
        let slice = env.get(..n).ok_or(StorageError::Io)?;
        f.write_all(slice).map_err(|_| StorageError::Io)?;
        f.sync_all().map_err(|_| StorageError::Io)?;
        drop(f);
        fs::rename(&tmp, &path).map_err(|_| StorageError::Io)?;
        // Durability (KST-23): fsync parent directory so atomic rename survives power loss.
        if let Ok(dir_f) = File::open(&self.dir) {
            let _ = dir_f.sync_all();
        }
        Ok(())
    }
}

impl Drop for KencFileStorage {
    fn drop(&mut self) {
        self.dek.zeroize();
    }
}
