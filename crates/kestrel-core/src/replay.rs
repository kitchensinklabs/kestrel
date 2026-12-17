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

    /// Compute the 16-bit selective acknowledgment (`SACK`) bitmap anchored immediately below
    /// `(acked_epoch, acked_seq)` (`RFC-0003 §4`).
    ///
    /// Bit `i` (`0..16`, mask `1u16 << i`) is `1` iff `(acked_epoch, acked_seq - 1 - i)` has been
    /// cryptographically verified and committed in this replay window within the **same epoch**
    /// (`self.max_epoch == acked_epoch`). Sequence `0` and frames from earlier epochs are never
    /// set, so an epoch advance yields `0` for `(new_epoch, 1)` and never leaks prior-epoch state.
    #[must_use]
    pub const fn sack_bitmap_16(&self, acked_epoch: u16, acked_seq: u32) -> u16 {
        if self.max_epoch == 0
            || acked_epoch == 0
            || self.max_epoch != acked_epoch
            || acked_seq <= 1
        {
            return 0;
        }
        let mut out = 0u16;
        let mut i = 0u32;
        while i < 16 {
            let offset = i + 1;
            if acked_seq > offset {
                let target_seq = acked_seq - offset;
                if target_seq <= self.max_seq {
                    let diff = self.max_seq - target_seq;
                    if diff < 64 && ((self.bitmap >> diff) & 1) != 0 {
                        out |= 1u16 << i;
                    }
                }
            }
            i += 1;
        }
        out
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

        // Forward-shift 63-entry boundary: delta == 63 must preserve bit 0 at bit 63
        // (kills `delta >= 64` -> `>= 63`, which would wipe the window and allow replay of seq 1).
        let mut w_shift63 = ReplayWindow::new();
        assert!(w_shift63.commit(1, 1));
        assert!(w_shift63.commit(1, 64));
        assert_eq!(w_shift63.check(1, 1), ReplayVerdict::RejectReplay);
        assert!(!w_shift63.commit(1, 1));
        assert_eq!(w_shift63.raw_parts(), (1, 64, (1u64 << 63) | 1));

        // Forward-shift 64-entry boundary: delta == 64 must clear prior bits without shifting u64
        // by 64 (kills `delta >= 64` -> `>= 65` in both debug overflow-check and release wrap).
        let mut w_shift64 = ReplayWindow::new();
        assert!(w_shift64.commit(1, 1));
        assert!(w_shift64.commit(1, 2));
        assert!(w_shift64.commit(1, 66)); // delta == 64 from max_seq == 2
        assert_eq!(w_shift64.raw_parts(), (1, 66, 1));
        assert_eq!(w_shift64.check(1, 65), ReplayVerdict::AcceptCandidate);
        assert_eq!(w_shift64.check(1, 2), ReplayVerdict::RejectReplay);
    }

    #[test]
    fn sack_bitmap_16_semantics_and_boundaries() {
        let mut w = ReplayWindow::new();
        // Empty window or invalid counters -> 0.
        assert_eq!(w.sack_bitmap_16(0, 5), 0);
        assert_eq!(w.sack_bitmap_16(1, 0), 0);
        assert_eq!(w.sack_bitmap_16(1, 1), 0);
        assert_eq!(w.sack_bitmap_16(1, 5), 0);

        // Single committed frame at seq 1 -> underflow guard returns 0 (never claims seq 0).
        assert!(w.commit(1, 1));
        assert_eq!(w.sack_bitmap_16(1, 1), 0);

        // Consecutive frames 1, 2, 3 -> acking 3 sets bits 0 (seq 2) and 1 (seq 1) = 0x0003.
        assert!(w.commit(1, 2));
        assert!(w.commit(1, 3));
        assert_eq!(w.sack_bitmap_16(1, 3), 0x0003);

        // Gap at seq 4, commit 5 and 6 -> acking 6 sets bit 0 (5), bit 1=0 (4 missing),
        // bit 2 (3), bit 3 (2), bit 4 (1) = 0b1_1101 = 0x001D.
        assert!(w.commit(1, 5));
        assert!(w.commit(1, 6));
        assert_eq!(w.sack_bitmap_16(1, 6), 0b0001_1101);

        // Out-of-order late arrival of seq 4 -> acking 4 acknowledges 3, 2, 1 (0x0007),
        // never claiming 5 or 6 above acked_seq.
        assert!(w.commit(1, 4));
        assert_eq!(w.sack_bitmap_16(1, 4), 0x0007);
        assert_eq!(w.sack_bitmap_16(1, 6), 0x001F);

        // Full 16-bit saturation: commit 7..=20 -> acking 20 covers 4..=19 (all 16 bits set).
        for s in 7..=20 {
            assert!(w.commit(1, s));
        }
        assert_eq!(w.sack_bitmap_16(1, 20), 0xFFFF);

        // Old window boundary (63 behind max_seq): jump to 100, commit 37 & 38.
        assert!(w.commit(1, 100));
        assert!(w.commit(1, 37));
        assert!(w.commit(1, 38));
        assert_eq!(w.sack_bitmap_16(1, 37), 0); // seq 36 is 64 behind -> outside 64-bit window
        assert_eq!(w.sack_bitmap_16(1, 38), 0x0001); // seq 37 is 63 behind -> bit 0 set

        // Epoch advance zeroes prior-epoch visibility strictly.
        assert!(w.commit(2, 1));
        assert_eq!(w.sack_bitmap_16(1, 100), 0); // stale epoch -> 0
        assert_eq!(w.sack_bitmap_16(2, 1), 0); // first frame in epoch 2 -> 0
        assert!(w.commit(2, 2));
        assert_eq!(w.sack_bitmap_16(2, 2), 0x0001); // only epoch 2 seq 1

        // Non-vacuous same-epoch guard (kills mutant S1 deleting `self.max_epoch != acked_epoch`):
        // Commit (1, 1..=10), then advance to (2, 1..=8), and query stale epoch `(1, 9)` where
        // `acked_seq > 1` AND `acked_seq - 1 <= max_seq` (without the epoch check this would
        // erroneously read epoch 2's bits as `0x00FF` instead of `0`).
        let mut w_ep = ReplayWindow::new();
        for s in 1..=10 {
            assert!(w_ep.commit(1, s));
        }
        for s in 1..=8 {
            assert!(w_ep.commit(2, s));
        }
        assert_eq!(w_ep.sack_bitmap_16(1, 9), 0);
        assert_eq!(w_ep.sack_bitmap_16(2, 8), 0x007F);

        // Same-epoch SACK anchored above max_seq must still include max_seq itself
        // (kills `target_seq <= self.max_seq` -> `< self.max_seq`).
        let mut w_above = ReplayWindow::new();
        assert!(w_above.commit(1, 1));
        assert!(w_above.commit(1, 3));
        assert_eq!(w_above.sack_bitmap_16(1, 4), 0b0000_0101);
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
