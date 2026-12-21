// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Retained `.uninit` RAM fault record (`PanicInfo` `file:line:col`, `HardFault`, `DefaultHandler`),
//! synchronous USB-CDC `SET_CONTROL_LINE_STATE` DTR edge tracking, and hold-until-first-open
//! boot-diagnostic readout gate for nRF52840 firmware (`KC-121`).
//!
//! Pure `#![no_std]`, zero-alloc, zero-panic, `#![forbid(unsafe_code)]` logic so every invariant
//! (path sanitization, left-truncation, checksum/magic/bounds/pad validation, DTR vs RTS edge
//! filtering, and sub-poll `open() -> TIOCMBIC` resilience) is unit-tested and mutant-killed on
//! the host.

use crate::ByteRing;

/// Retained `.uninit` RAM magic word (`"KSF2"`, bumped from legacy `"KSFR"` so old pre-location
/// RAM records are never misread as the new layout).
pub const FAULT_RECORD_MAGIC: u32 = 0x4B53_4632;

/// Fault kind: Cortex-M `HardFault` exception.
pub const FAULT_KIND_HARDFAULT: u32 = 1;
/// Fault kind: unhandled Cortex-M `DefaultHandler` IRQ.
pub const FAULT_KIND_DEFAULT_IRQ: u32 = 2;
/// Fault kind: Rust `#[panic_handler]` invocation.
pub const FAULT_KIND_PANIC: u32 = 3;

/// Maximum sanitized ASCII file-path length stored inline in [`FaultRecord`].
///
/// Sized at `64` bytes so full dependency crate paths (e.g.
/// `trouble-host-0.8.0/src/connection_manager.rs`, 44 B) survive intact without storing raw
/// flash pointers that become dangling garbage after a reflash.
pub const PANIC_FILE_MAX_LEN: usize = 64;

/// USB CDC ACM `SET_CONTROL_LINE_STATE` class request code (`PSTN 1.2 §6.3.12`).
pub const CDC_REQ_SET_CONTROL_LINE_STATE: u8 = 0x22;

/// Fixed-size `.uninit` RAM fault record retained across soft/pin `RESET` (`KC-121`).
///
/// Stores sanitized inline ASCII path bytes (never raw flash pointers) covered by an FNV-1a
/// 32-bit checksum over all fields.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FaultRecord {
    pub magic: u32,
    pub kind: u32,
    pub irqn: i32,
    pub line: u32,
    pub col: u32,
    pub file_len: u8,
    pub _pad: [u8; 3],
    pub file: [u8; PANIC_FILE_MAX_LEN],
    pub checksum: u32,
}

impl FaultRecord {
    /// Deterministic FNV-1a 32-bit integrity checksum over every non-checksum field.
    #[must_use]
    pub fn expected_checksum(&self) -> u32 {
        const FNV_OFFSET: u32 = 0x811C_9DC5;
        const FNV_PRIME: u32 = 0x0100_0193;

        #[inline]
        fn mix_u32(mut h: u32, v: u32) -> u32 {
            for b in v.to_le_bytes() {
                h ^= u32::from(b);
                h = h.wrapping_mul(FNV_PRIME);
            }
            h
        }

        let mut h = FNV_OFFSET;
        h = mix_u32(h, self.magic);
        h = mix_u32(h, self.kind);
        h = mix_u32(h, self.irqn as u32);
        h = mix_u32(h, self.line);
        h = mix_u32(h, self.col);
        h ^= u32::from(self.file_len);
        h = h.wrapping_mul(FNV_PRIME);
        for &p in &self._pad {
            h ^= u32::from(p);
            h = h.wrapping_mul(FNV_PRIME);
        }
        for &b in &self.file {
            h ^= u32::from(b);
            h = h.wrapping_mul(FNV_PRIME);
        }
        h
    }

    /// Construct a `HardFault` or `DefaultHandler` record (preserves existing non-panic fields).
    #[must_use]
    pub fn new_non_panic(kind: u32, irqn: i32) -> Self {
        let mut rec = Self {
            magic: FAULT_RECORD_MAGIC,
            kind,
            irqn,
            line: 0,
            col: 0,
            file_len: 0,
            _pad: [0u8; 3],
            file: [0u8; PANIC_FILE_MAX_LEN],
            checksum: 0,
        };
        rec.checksum = rec.expected_checksum();
        rec
    }

    /// Construct a `PanicInfo` record with zero allocation and zero formatting.
    ///
    /// When `file` is `None`, records `line = 0, col = 0, file_len = 0`.
    #[must_use]
    pub fn panic(file: Option<&str>, line: u32, col: u32) -> Self {
        let mut file_buf = [0u8; PANIC_FILE_MAX_LEN];
        let (file_len, rec_line, rec_col) = match file {
            Some(raw) => (sanitize_panic_file(raw, &mut file_buf), line, col),
            None => (0, 0, 0),
        };
        let mut rec = Self {
            magic: FAULT_RECORD_MAGIC,
            kind: FAULT_KIND_PANIC,
            irqn: 0,
            line: rec_line,
            col: rec_col,
            file_len,
            _pad: [0u8; 3],
            file: file_buf,
            checksum: 0,
        };
        rec.checksum = rec.expected_checksum();
        rec
    }

    /// Construct an explicitly invalidated zeroed record.
    #[must_use]
    pub const fn cleared() -> Self {
        Self {
            magic: 0,
            kind: 0,
            irqn: 0,
            line: 0,
            col: 0,
            file_len: 0,
            _pad: [0; 3],
            file: [0; PANIC_FILE_MAX_LEN],
            checksum: 0,
        }
    }

    /// Validate magic, kind, inline length/ASCII bounds, zero padding, and full checksum.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        if self.magic != FAULT_RECORD_MAGIC {
            return false;
        }
        if !matches!(
            self.kind,
            FAULT_KIND_HARDFAULT | FAULT_KIND_DEFAULT_IRQ | FAULT_KIND_PANIC
        ) {
            return false;
        }
        let len = usize::from(self.file_len);
        if len > PANIC_FILE_MAX_LEN {
            return false;
        }
        if self._pad != [0, 0, 0] {
            return false;
        }
        for (idx, &b) in self.file.iter().enumerate() {
            if idx < len {
                if !(b'!'..=b'~').contains(&b) {
                    return false;
                }
            } else if b != 0 {
                return false;
            }
        }
        self.checksum == self.expected_checksum()
    }

    /// Return the validated inline sanitized panic file string, if present and valid.
    #[must_use]
    pub fn file_str(&self) -> Option<&str> {
        if !self.is_valid() || self.file_len == 0 {
            return None;
        }
        let slice = self.file.get(..usize::from(self.file_len))?;
        core::str::from_utf8(slice).ok()
    }
}

#[inline]
const fn is_sep(b: u8) -> bool {
    b == b'/' || b == b'\\'
}

/// Returns `true` if `seg` is a host home-directory root (`home`, `Users`, `root`).
fn is_home_root_segment(seg: &[u8]) -> bool {
    seg.eq_ignore_ascii_case(b"home")
        || seg.eq_ignore_ascii_case(b"users")
        || seg.eq_ignore_ascii_case(b"root")
}

/// Return the segment immediately preceding `sep_idx` (excluding separators).
fn prev_segment(bytes: &[u8], sep_idx: usize) -> (usize, usize) {
    let mut end = sep_idx;
    while end > 0 && bytes.get(end - 1).copied().is_some_and(is_sep) {
        end -= 1;
    }
    let mut start = end;
    while start > 0 && bytes.get(start - 1).copied().is_some_and(|b| !is_sep(b)) {
        start -= 1;
    }
    (start, end)
}

/// Sanitize a Rust `Location::file()` path into a compact, build-host-free ASCII suffix
/// (`<= PANIC_FILE_MAX_LEN` bytes), truncating from the **left** so the trailing filename always
/// survives and no `/home/<user>`, `/Users/<user>`, `/root`, or Cargo registry prefix leaks.
pub fn sanitize_panic_file(raw: &str, out: &mut [u8; PANIC_FILE_MAX_LEN]) -> u8 {
    *out = [0u8; PANIC_FILE_MAX_LEN];
    let bytes = raw.as_bytes();
    if bytes.is_empty() {
        return 0;
    }

    // 1. Look for the last `/src/` (or `\src\`) marker.
    let mut last_src_sep: Option<usize> = None;
    if bytes.len() >= 5 {
        let mut i = 0usize;
        while i + 4 < bytes.len() {
            let b0 = bytes.get(i).copied().unwrap_or(0);
            let b1 = bytes.get(i + 1).copied().unwrap_or(0);
            let b2 = bytes.get(i + 2).copied().unwrap_or(0);
            let b3 = bytes.get(i + 3).copied().unwrap_or(0);
            let b4 = bytes.get(i + 4).copied().unwrap_or(0);
            if is_sep(b0) && b1 == b's' && b2 == b'r' && b3 == b'c' && is_sep(b4) {
                last_src_sep = Some(i);
            }
            i += 1;
        }
    }

    let mut slice_start = 0usize;
    if let Some(src_sep) = last_src_sep {
        let (crate_start, crate_end) = prev_segment(bytes, src_sep);
        let crate_seg = bytes.get(crate_start..crate_end).unwrap_or(&[]);
        let crate_is_username = if crate_start > 0 {
            let (gp_start, gp_end) = prev_segment(bytes, crate_start);
            let gp_seg = bytes.get(gp_start..gp_end).unwrap_or(&[]);
            is_home_root_segment(gp_seg)
        } else {
            false
        };
        let crate_bad = crate_seg.is_empty()
            || crate_seg == b"."
            || crate_seg == b".."
            || is_home_root_segment(crate_seg)
            || crate_seg.contains(&b':')
            || crate_is_username;
        slice_start = if crate_bad { src_sep + 1 } else { crate_start };
    } else {
        let mut last_sep: Option<usize> = None;
        for (idx, &b) in bytes.iter().enumerate() {
            if is_sep(b) {
                last_sep = Some(idx);
            }
        }
        if let Some(ls) = last_sep {
            let (parent_start, parent_end) = prev_segment(bytes, ls);
            let parent_seg = bytes.get(parent_start..parent_end).unwrap_or(&[]);
            let parent_is_username = if parent_start > 0 {
                let (gp_start, gp_end) = prev_segment(bytes, parent_start);
                let gp_seg = bytes.get(gp_start..gp_end).unwrap_or(&[]);
                is_home_root_segment(gp_seg)
            } else {
                false
            };
            let parent_bad = parent_seg.is_empty()
                || parent_seg == b"."
                || parent_seg == b".."
                || is_home_root_segment(parent_seg)
                || parent_seg.contains(&b':')
                || parent_is_username;
            slice_start = if parent_bad { ls + 1 } else { parent_start };
        }
    }

    while bytes.get(slice_start).copied().is_some_and(is_sep) {
        slice_start += 1;
    }

    let rel = bytes.get(slice_start..).unwrap_or(&[]);
    if rel.is_empty() {
        return 0;
    }

    // 2. Left-truncate when longer than PANIC_FILE_MAX_LEN so the trailing filename survives.
    let mut written = 0usize;
    let src = if rel.len() > PANIC_FILE_MAX_LEN {
        if let Some(slot) = out.get_mut(0) {
            *slot = b'~';
            written = 1;
        }
        let keep = PANIC_FILE_MAX_LEN - 1;
        rel.get(rel.len().saturating_sub(keep)..).unwrap_or(&[])
    } else {
        rel
    };

    for &raw_b in src {
        let clean_b = if raw_b == b'\\' {
            b'/'
        } else if (b'!'..=b'~').contains(&raw_b) {
            raw_b
        } else {
            b'_'
        };
        if let Some(slot) = out.get_mut(written) {
            *slot = clean_b;
            written += 1;
        } else {
            break;
        }
    }

    written as u8
}

/// Synchronous USB-CDC `SET_CONTROL_LINE_STATE` DTR rising-edge tracker.
///
/// Invoked inside the USB control-request handler (`KestrelUsbHandler::control_out`) so even a
/// sub-millisecond `open() -> TIOCMBIC` DTR pulse is captured deterministically, while RTS-only
/// toggles (`bit 1`) with DTR already high (`bit 0 == 1`) are ignored.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct DtrEdgeTracker {
    prev_dtr: bool,
}

impl DtrEdgeTracker {
    /// Construct a fresh tracker (`prev_dtr = false`).
    #[must_use]
    pub const fn new() -> Self {
        Self { prev_dtr: false }
    }

    /// Reset tracked DTR line state on USB bus reset or deconfiguration.
    pub fn on_usb_reset(&mut self) {
        self.prev_dtr = false;
    }

    /// Process a CDC `SET_CONTROL_LINE_STATE` `wValue` bitmask (bit 0 = DTR, bit 1 = RTS).
    ///
    /// Returns `true` strictly on a `false -> true` DTR rising edge.
    pub fn on_control_line_state(&mut self, w_value: u16) -> bool {
        let new_dtr = (w_value & 0x0001) != 0;
        let rising = new_dtr && !self.prev_dtr;
        self.prev_dtr = new_dtr;
        rising
    }
}

/// Pure hold-until-first-open USB-CDC TX gate driven by caught DTR rising-edge counts.
///
/// - Before the first DTR rising edge (or RX byte) after boot/reconnect, `next_tx_chunk` returns
///   `(0, false)` so early boot lines stay buffered rather than draining into an unopened port.
///   (`ByteRing` is bounded and drops on overflow, so boot and `console_log` never stall.)
/// - On every caught DTR rising edge (`dtr_rising_edges != seen_edges`), latches
///   `tx_released = true` permanently for this USB connection and arms a complete stream of the
///   dedicated `diag` buffer (`[KESTREL NRF_BOOT]`) before draining `ring`.
/// - Even if the host immediately clears DTR (`kestrel-cli` `TIOCMBIC` within `< 1 ms` of open),
///   `tx_released` stays `true`, `diag` finishes streaming intact, and `ring` replies are **never**
///   withheld.
/// - `on_usb_disconnect()` resets `tx_released` and `diag_active`/`diag_offset` ONLY — it never
///   advances `seen_edges`, so a fast host asserting DTR immediately after `SET_CONFIGURATION`
///   (before the I/O task schedules) is never missed.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct DtrBootDiagGate {
    seen_edges: u32,
    tx_released: bool,
    diag_offset: usize,
    diag_active: bool,
}

impl DtrBootDiagGate {
    /// Construct a fresh gate (`seen_edges = 0`, TX held until first open or RX byte).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            seen_edges: 0,
            tx_released: false,
            diag_offset: 0,
            diag_active: false,
        }
    }

    /// Reset active stream state on USB disconnect/reset without advancing `seen_edges`.
    pub fn on_usb_disconnect(&mut self) {
        self.tx_released = false;
        self.diag_offset = 0;
        self.diag_active = false;
    }

    /// Latch TX release on any received USB-CDC byte so DTR-less hosts always receive replies.
    pub fn on_rx_activity(&mut self) {
        self.tx_released = true;
    }

    /// Select the next `<= dst.len()` USB-CDC TX chunk.
    ///
    /// Returns `(bytes_written_to_dst, more_pending)`.
    pub fn next_tx_chunk<const N: usize>(
        &mut self,
        dtr_rising_edges: u32,
        diag: &[u8],
        ring: &mut ByteRing<N>,
        dst: &mut [u8],
    ) -> (usize, bool) {
        if dtr_rising_edges != self.seen_edges {
            self.seen_edges = dtr_rising_edges;
            self.tx_released = true;
            self.diag_offset = 0;
            self.diag_active = !diag.is_empty();
        }

        if !self.tx_released {
            return (0, false);
        }

        if self.diag_active {
            let rem = diag.get(self.diag_offset..).unwrap_or(&[]);
            let n = rem.len().min(dst.len());
            if let (Some(src_chunk), Some(dst_chunk)) = (rem.get(..n), dst.get_mut(..n)) {
                dst_chunk.copy_from_slice(src_chunk);
            }
            self.diag_offset = self.diag_offset.saturating_add(n);
            if self.diag_offset >= diag.len() {
                self.diag_active = false;
            }
            let more = self.diag_active || !ring.is_empty();
            return (n, more);
        }

        let n = ring.pop_chunk(dst);
        let more = !ring.is_empty();
        (n, more)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    #[test]
    fn fault_record_panic_round_trip_and_non_panic_preserved() {
        let rec = FaultRecord::panic(
            Some("/home/ubuntu/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/trouble-host-0.8.0/src/connection_manager.rs"),
            412,
            19,
        );
        assert!(rec.is_valid());
        assert_eq!(rec.kind, FAULT_KIND_PANIC);
        assert_eq!(rec.line, 412);
        assert_eq!(rec.col, 19);
        assert_eq!(
            rec.file_str(),
            Some("trouble-host-0.8.0/src/connection_manager.rs")
        );

        let none_rec = FaultRecord::panic(None, 99, 7);
        assert!(none_rec.is_valid());
        assert_eq!(none_rec.kind, FAULT_KIND_PANIC);
        assert_eq!(none_rec.line, 0);
        assert_eq!(none_rec.col, 0);
        assert_eq!(none_rec.file_len, 0);
        assert_eq!(none_rec.file_str(), None);

        let hf = FaultRecord::new_non_panic(FAULT_KIND_HARDFAULT, -13);
        assert!(hf.is_valid());
        assert_eq!(hf.kind, FAULT_KIND_HARDFAULT);
        assert_eq!(hf.irqn, -13);
        assert_eq!(hf.file_str(), None);

        let dirq = FaultRecord::new_non_panic(FAULT_KIND_DEFAULT_IRQ, 42);
        assert!(dirq.is_valid());
        assert_eq!(dirq.kind, FAULT_KIND_DEFAULT_IRQ);
        assert_eq!(dirq.irqn, 42);
    }

    #[test]
    fn fault_record_rejects_unwritten_legacy_magic_bad_checksum_pad_and_oob_len() {
        // Mutant kill: record not written (zeroed or arbitrary RAM) must not validate.
        let cleared = FaultRecord::cleared();
        assert!(!cleared.is_valid());
        assert_eq!(cleared.file_str(), None);

        // Mutant kill: legacy KSFR magic must be rejected (with old or recomputed checksum).
        let mut legacy = FaultRecord::panic(Some("nrf52840/src/main.rs"), 10, 2);
        legacy.magic = 0x4B53_4652;
        assert!(!legacy.is_valid());
        legacy.checksum = legacy.expected_checksum();
        assert!(!legacy.is_valid());
        assert_eq!(legacy.file_str(), None);

        // Mutant kill: checksum not checked — flipping any field invalidates record.
        let base = FaultRecord::panic(Some("nrf52840/src/main.rs"), 10, 2);
        let mut bad_line = base;
        bad_line.line ^= 1;
        assert!(!bad_line.is_valid());

        let mut bad_col = base;
        bad_col.col ^= 1;
        assert!(!bad_col.is_valid());

        let mut bad_irqn = FaultRecord::new_non_panic(FAULT_KIND_DEFAULT_IRQ, 42);
        bad_irqn.irqn ^= 1;
        assert!(!bad_irqn.is_valid());

        let mut bad_byte = base;
        bad_byte.file[0] ^= 0x01;
        assert!(!bad_byte.is_valid());

        // Mutant kills M8 & M9: `expected_checksum()` MUST depend on `file_len` and every `_pad` byte.
        let base_cs = base.expected_checksum();
        let mut diff_len = base;
        diff_len.file_len = base.file_len.wrapping_add(1);
        assert_ne!(diff_len.expected_checksum(), base_cs);
        for idx in 0..3 {
            let mut diff_pad = base;
            diff_pad._pad[idx] = 1;
            assert_ne!(diff_pad.expected_checksum(), base_cs);
        }

        // Mutant kill M4: non-zero `_pad` rejected EVEN WITH valid recomputed checksum.
        for idx in 0..3 {
            let mut bad_pad = base;
            bad_pad._pad[idx] = 1;
            bad_pad.checksum = bad_pad.expected_checksum();
            assert!(!bad_pad.is_valid(), "pad[{idx}] must be rejected");
        }

        // Mutant kill: invalid kind or non-zero trailing byte rejected even with matching checksum.
        let mut bad_kind = base;
        bad_kind.kind = 99;
        bad_kind.checksum = bad_kind.expected_checksum();
        assert!(!bad_kind.is_valid());

        let mut bad_tail = base;
        bad_tail.file[PANIC_FILE_MAX_LEN - 1] = b'x';
        bad_tail.checksum = bad_tail.expected_checksum();
        assert!(!bad_tail.is_valid());

        // Mutant kill M3: fill ALL 64 bytes with valid printable ASCII so ONLY `len > PANIC_FILE_MAX_LEN`
        // can reject `file_len = 65` (with valid recomputed checksum).
        let mut oob = base;
        oob.file = [b'a'; PANIC_FILE_MAX_LEN];
        oob.file_len = (PANIC_FILE_MAX_LEN as u8) + 1;
        oob.checksum = oob.expected_checksum();
        assert!(!oob.is_valid());
        assert_eq!(oob.file_str(), None);

        // Mutant kill: non-printable byte (newline injection) rejected even with valid checksum.
        let mut bad_ascii = base;
        bad_ascii.file[0] = b'\n';
        bad_ascii.checksum = bad_ascii.expected_checksum();
        assert!(!bad_ascii.is_valid());
        assert_eq!(bad_ascii.file_str(), None);
    }

    #[test]
    fn sanitize_strips_build_machine_home_and_registry_prefixes_and_left_truncates() {
        let cases = [
            (
                "/home/ubuntu/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/trouble-host-0.8.0/src/connection_manager.rs",
                "trouble-host-0.8.0/src/connection_manager.rs",
            ),
            (
                "/c/trouble-host-0.8.0/src/connection_manager.rs",
                "trouble-host-0.8.0/src/connection_manager.rs",
            ),
            (
                "/k/firmware/nrf52840/src/ble_piconet.rs",
                "nrf52840/src/ble_piconet.rs",
            ),
            (
                "/home/ubuntu/projects/antigravity-scratch/kestrel/firmware/nrf52840/src/ble_piconet.rs",
                "nrf52840/src/ble_piconet.rs",
            ),
            (
                "/rustc/4d91de4e48198da2e33413efdcd9cd2cc0c46688/library/core/src/slice/index.rs",
                "core/src/slice/index.rs",
            ),
            ("/home/ubuntu/src/local_file.rs", "src/local_file.rs"),
            ("/Users/john/secret.rs", "secret.rs"),
            (r"C:\Users\john\kestrel\src\main.rs", "kestrel/src/main.rs"),
            (r"C:\foo.rs", "foo.rs"),
        ];

        for (raw, expected) in cases {
            let mut buf = [0u8; PANIC_FILE_MAX_LEN];
            let len = sanitize_panic_file(raw, &mut buf);
            let got = core::str::from_utf8(&buf[..usize::from(len)]).unwrap();
            assert_eq!(got, expected, "raw={raw}");
            assert!(!got.contains("ubuntu"), "leaked username: {got}");
            assert!(!got.contains("john"), "leaked username: {got}");
            assert!(!got.contains("home"), "leaked home: {got}");
            assert!(!got.contains("Users"), "leaked Users: {got}");
            assert!(!got.contains("registry"), "leaked registry: {got}");
        }

        // Left-truncation check (> 64 B): filename tail MUST survive!
        let long_raw =
            "/c/very-long-crate-name-1.2.3/src/deeply/nested/submod/connection_manager.rs";
        let mut buf = [0u8; PANIC_FILE_MAX_LEN];
        let len = sanitize_panic_file(long_raw, &mut buf);
        assert_eq!(usize::from(len), PANIC_FILE_MAX_LEN);
        let got = core::str::from_utf8(&buf[..usize::from(len)]).unwrap();
        assert!(
            got.starts_with('~'),
            "expected left-truncation marker: {got}"
        );
        assert!(
            got.ends_with("/submod/connection_manager.rs"),
            "filename tail truncated: {got}"
        );
    }

    #[test]
    fn dtr_edge_tracker_filters_rts_toggles_and_resets_cleanly() {
        let mut tracker = DtrEdgeTracker::new();
        // RTS-only toggle while DTR=0: NOT a rising edge.
        assert!(!tracker.on_control_line_state(0x0002));
        assert!(!tracker.on_control_line_state(0x0000));
        // Host open: DTR=1, RTS=1 -> rising edge!
        assert!(tracker.on_control_line_state(0x0003));
        // RTS toggled off/on while DTR stays high -> NO false rising edge!
        assert!(!tracker.on_control_line_state(0x0001));
        assert!(!tracker.on_control_line_state(0x0003));
        // TIOCMBIC clears DTR + RTS -> falling edge, not rising.
        assert!(!tracker.on_control_line_state(0x0000));
        // Next open -> rising edge!
        assert!(tracker.on_control_line_state(0x0001));
        // USB reset while DTR was high -> next DTR=1 counts as rising edge.
        tracker.on_usb_reset();
        assert!(tracker.on_control_line_state(0x0001));
    }

    #[test]
    fn dtr_gate_catches_sub_poll_open_tiocmbic_pulse_and_never_withholds_cli_replies() {
        let diag = b"[KESTREL NRF_BOOT] prev_panic=1 fault_ram=panic loc=trouble-host-0.8.0/src/connection_manager.rs:412:19\r\n";
        let mut ring: ByteRing<256> = ByteRing::new();
        ring.push_bytes(b"[KESTREL BOOT] ok\r\n");

        let mut tracker = DtrEdgeTracker::new();
        let mut edges = 0u32;
        let mut gate = DtrBootDiagGate::new();
        let mut dst = [0u8; 64];

        // Mutant kill: before first open (`edges == 0`), boot lines are held and ring is untouched.
        for _ in 0..3 {
            let (n, more) = gate.next_tx_chunk(edges, diag, &mut ring, &mut dst);
            assert_eq!((n, more), (0, false));
        }
        assert_eq!(ring.len(), b"[KESTREL BOOT] ok\r\n".len());

        // Model `kestrel-cli`: open() raises DTR=1, then TIOCMBIC clears DTR=0 BEFORE next poll!
        if tracker.on_control_line_state(0x0003) {
            edges += 1;
        }
        if tracker.on_control_line_state(0x0000) {
            edges += 1;
        }
        assert_eq!(edges, 1);

        // First poll after the <1ms pulse MUST still deliver full `diag` AND `[KESTREL BOOT]`!
        let mut captured = Vec::new();
        loop {
            let (n, more) = gate.next_tx_chunk(edges, diag, &mut ring, &mut dst);
            if n == 0 {
                break;
            }
            captured.extend_from_slice(&dst[..n]);
            if !more {
                break;
            }
        }
        let mut expected = Vec::new();
        expected.extend_from_slice(diag);
        expected.extend_from_slice(b"[KESTREL BOOT] ok\r\n");
        assert_eq!(captured, expected);

        // Now DTR is STILL LOW (`0x0000`) while `kestrel-cli` writes `@KS XX1V2` and expects a reply!
        ring.push_bytes(b"@KS XX2V2 deadbeef\r\n");
        let (n, more) = gate.next_tx_chunk(edges, diag, &mut ring, &mut dst);
        assert_eq!(&dst[..n], b"@KS XX2V2 deadbeef\r\n");
        assert!(!more);

        // Late reopen after ring overflow -> DTR rises again (`edges` becomes 2) -> full diag re-emitted!
        for _ in 0..12 {
            ring.push_bytes(b"0123456789abcdef0123456789abcdef");
        }
        if tracker.on_control_line_state(0x0001) {
            edges += 1;
        }
        // RTS toggle while DTR stays high does NOT bump `edges`.
        if tracker.on_control_line_state(0x0003) {
            edges += 1;
        }
        assert_eq!(edges, 2);

        let mut late = Vec::new();
        while late.len() < diag.len() {
            let (n, _) = gate.next_tx_chunk(edges, diag, &mut ring, &mut dst);
            assert!(n > 0);
            late.extend_from_slice(&dst[..n]);
        }
        assert_eq!(&late[..diag.len()], diag);
    }

    #[test]
    fn dtr_gate_fast_host_after_disconnect_not_swallowed_and_rx_releases_tx() {
        let diag = b"[KESTREL NRF_BOOT] ok\r\n";
        let mut ring: ByteRing<128> = ByteRing::new();
        let mut gate = DtrBootDiagGate::new();
        let mut dst = [0u8; 64];

        // Edge 1 arrives BEFORE `on_usb_disconnect()` runs after `wait_connection()`.
        gate.on_usb_disconnect();
        let (n, _) = gate.next_tx_chunk(1, diag, &mut ring, &mut dst);
        assert_eq!(&dst[..n], diag);

        // Disconnect + fast reconnect where edge 2 arrives before `on_usb_disconnect()`.
        gate.on_usb_disconnect();
        let (n2, _) = gate.next_tx_chunk(2, diag, &mut ring, &mut dst);
        assert_eq!(&dst[..n2], diag);

        // DTR-less host sending RX bytes releases TX immediately without waiting for a DTR edge.
        let mut gate2 = DtrBootDiagGate::new();
        ring.push_bytes(b"@KS ERR test\r\n");
        assert_eq!(
            gate2.next_tx_chunk(0, diag, &mut ring, &mut dst),
            (0, false)
        );
        gate2.on_rx_activity();
        let (n3, more3) = gate2.next_tx_chunk(0, diag, &mut ring, &mut dst);
        assert_eq!(&dst[..n3], b"@KS ERR test\r\n");
        assert!(!more3);
    }
}
