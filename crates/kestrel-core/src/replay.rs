// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC-0004 §1.1 persisted `(epoch, seq)` sliding-window anti-replay tracker.
//!
//! Callers MUST call `check()` before authentication and `commit()` ONLY after
//! cryptographic verification (AEAD tag or Ed25519 signature) succeeds.

/// 64-packet per-peer sliding replay window anchored to a monotonic epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReplayWindow {
    max_epoch: u16,
    max_seq: u32,
    bitmap: u64,
}

/// Replay check outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayVerdict {
    /// Candidate `(epoch, seq)` is fresh and may proceed to cryptographic verification.
    AcceptCandidate,
    /// Candidate is an invalid zero counter, stale epoch, duplicate, or too old (>63 behind).
    RejectReplay,
}

impl ReplayWindow {
    /// Create a fresh empty replay window.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_epoch: 0,
            max_seq: 0,
            bitmap: 0,
        }
    }

    /// Restore a persisted replay window from `(max_epoch, max_seq, bitmap)` stored in `KENC` v1.
    #[must_use]
    pub const fn from_raw(max_epoch: u16, max_seq: u32, bitmap: u64) -> Self {
        Self {
            max_epoch,
            max_seq,
            bitmap,
        }
    }

    /// Export `(max_epoch, max_seq, bitmap)` for crash-safe persistence inside `KENC` v1 storage.
    #[must_use]
    pub const fn raw_parts(&self) -> (u16, u32, u64) {
        (self.max_epoch, self.max_seq, self.bitmap)
    }

    /// Returns `true` iff `(epoch, seq)` is valid (non-zero) and strictly greater than the
    /// highest committed `(max_epoch, max_seq)` in this window (or the window is empty).
    ///
    /// Used by `KestrelNode` (`KC-98`) so replaying an older missed signed `GROUP_DATA` frame
    /// at or behind the peer's committed watermark never triggers sender-key recovery traffic.
    #[must_use]
    pub const fn is_strictly_above_max(&self, epoch: u16, seq: u32) -> bool {
        if epoch == 0 || seq == 0 {
            return false;
        }
        if self.max_epoch == 0 {
            return true;
        }
        epoch > self.max_epoch || (epoch == self.max_epoch && seq > self.max_seq)
    }

    /// Read-only check prior to AEAD/signature verification (never mutates state).
    #[must_use]
    pub const fn check(&self, epoch: u16, seq: u32) -> ReplayVerdict {
        if epoch == 0 || seq == 0 {
            return ReplayVerdict::RejectReplay;
        }
        if self.max_epoch == 0 {
            return ReplayVerdict::AcceptCandidate;
        }
        if epoch < self.max_epoch {
            return ReplayVerdict::RejectReplay;
        }
        if epoch > self.max_epoch {
            return ReplayVerdict::AcceptCandidate;
        }
        if seq > self.max_seq {
            return ReplayVerdict::AcceptCandidate;
        }
        let diff = self.max_seq - seq;
        if diff >= 64 {
            return ReplayVerdict::RejectReplay;
        }
        if ((self.bitmap >> diff) & 1) != 0 {
            ReplayVerdict::RejectReplay
        } else {
            ReplayVerdict::AcceptCandidate
        }
    }

    /// Commit `(epoch, seq)` ONLY after cryptographic verification succeeds.
    /// Returns `true` if newly accepted, `false` if rejected as duplicate/stale.
    pub fn commit(&mut self, epoch: u16, seq: u32) -> bool {
        if self.check(epoch, seq) != ReplayVerdict::AcceptCandidate {
            return false;
        }
        if self.max_epoch == 0 || epoch > self.max_epoch {
            self.max_epoch = epoch;
            self.max_seq = seq;
            self.bitmap = 1;
            return true;
        }
        if seq > self.max_seq {
            let delta = seq - self.max_seq;
            self.bitmap = if delta >= 64 {
                1
            } else {
                (self.bitmap << delta) | 1
            };
            self.max_seq = seq;
            return true;
        }
        let diff = self.max_seq - seq;
        self.bitmap |= 1u64 << diff;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sliding_window_and_epoch_advance() {
        let mut w = ReplayWindow::new();
        assert_eq!(w.check(0, 1), ReplayVerdict::RejectReplay);
        assert_eq!(w.check(1, 0), ReplayVerdict::RejectReplay);
        assert!(w.commit(1, 10));
        assert!(!w.commit(1, 10)); // duplicate
        assert!(w.commit(1, 5)); // in-window out-of-order
        assert!(!w.commit(1, 5)); // duplicate out-of-order
        assert!(w.commit(1, 100)); // advance > 64 clears old window
        assert!(!w.commit(1, 36)); // 64 behind -> rejected
        assert!(w.commit(1, 37)); // 63 behind -> accepted
        assert!(w.commit(2, 1)); // new epoch after sender reboot
        assert!(!w.commit(1, 200)); // old epoch rejected permanently
    }

    #[test]
    fn strictly_above_max_tracks_high_watermark() {
        let mut w = ReplayWindow::new();
        assert!(!w.is_strictly_above_max(0, 1));
        assert!(!w.is_strictly_above_max(1, 0));
        assert!(w.is_strictly_above_max(1, 1));
        assert!(w.commit(1, 10));
        assert!(!w.is_strictly_above_max(1, 5)); // missed in-window frame behind max
        assert!(!w.is_strictly_above_max(1, 10)); // equal to max
        assert!(w.is_strictly_above_max(1, 11)); // strictly above max
        assert!(w.is_strictly_above_max(2, 1)); // strictly higher epoch
        assert!(w.commit(2, 1));
        assert!(!w.is_strictly_above_max(1, 999)); // older epoch
        assert!(!w.is_strictly_above_max(2, 1));
        assert!(w.is_strictly_above_max(2, 2));
    }
}
