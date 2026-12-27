// SPDX-License-Identifier: Apache-2.0 OR MIT

//! PR 3 firmware Open / SOS integration helpers (`RFC-0001 SG-9`, `RFC-0004 §4.0a`,
//! Draft 5 §8–§11):
//! - Hold-to-arm + 10 s cancelable countdown (`SosArmState`)
//! - Fail-closed `§4.0a` evidence cascade & GNSS regulatory geo-mapping (`region_from_lat_lon`)
//! - Unicode bidi override + control sanitization (`strip_bidi_controls`)
//! - Never-sticks Open compose mode (`OpenComposeMode`)
//! - Isolated amber Open/SOS inbox ring (`OpenInboxRing`) with strict `triggers_distress_alarm`
//! - ESP32-S3 DIO1 light-sleep eligibility policy (`dio1_light_sleep_window_ms`)

use kestrel_core::open::{OpenPosition, OPEN_KIND_DISTRESS_CANCEL, OPEN_KIND_DISTRESS_TEST};
use kestrel_core::routing::{HwBand, RegionId, SosRendezvousPreset};
use kestrel_node::open_sos::{triggers_distress_alarm, AssumedRegionSource};

/// Mandatory cancelable countdown duration after hold-to-arm (`10 s`, Draft 5 §11).
pub const SOS_ARM_COUNTDOWN_MS: u64 = 10_000;
/// Region evidence cascade outer bound when GNSS or verified piconet peers are present (`60 s`).
pub const CASCADE_OUTER_WITH_EVIDENCE_MS: u64 = 60_000;
/// Region evidence cascade outer bound when neither GNSS nor peers are present (`15 s`).
pub const CASCADE_OUTER_NO_EVIDENCE_MS: u64 = 15_000;
/// Minimum idle window before entering ESP32-S3 DIO1 light sleep (`500 ms`).
pub const DIO1_LIGHT_SLEEP_MIN_MS: u64 = 500;
/// Maximum single ESP32-S3 DIO1 light-sleep timer interval (`5,000 ms`) so watchdog/UI ticks stay bounded.
pub const DIO1_LIGHT_SLEEP_MAX_MS: u64 = 5_000;

/// Hold-to-arm + 10 s cancelable countdown state machine for local SOS activation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SosArmState {
    /// No local SOS countdown or active incident.
    Idle,
    /// User completed hold-to-arm; counting down `10 s` before emitting any RF frame.
    Countdown {
        /// Monotonic start timestamp (ms).
        started_ms: u64,
        /// Monotonic firing deadline (`started_ms + 10_000`).
        deadline_ms: u64,
        /// Whether this arm is a `DISTRESS_TEST` drill.
        is_test: bool,
    },
    /// Incident is live in `OpenSosEngine`.
    Active,
}

impl SosArmState {
    /// Begin the 10-second cancelable countdown (no-op if already counting down or active).
    pub fn arm(&mut self, now_ms: u64, is_test: bool) -> bool {
        if !matches!(self, Self::Idle) {
            return false;
        }
        *self = Self::Countdown {
            started_ms: now_ms,
            deadline_ms: now_ms.saturating_add(SOS_ARM_COUNTDOWN_MS),
            is_test,
        };
        true
    }

    /// Abort a pending countdown (returns `true` if aborted cleanly with zero RF emitted).
    pub fn abort_countdown(&mut self) -> bool {
        if matches!(self, Self::Countdown { .. }) {
            *self = Self::Idle;
            true
        } else {
            false
        }
    }

    /// Poll whether the 10 s countdown has expired; transitions to `Active` and returns `Some(is_test)`.
    pub fn poll_fire(&mut self, now_ms: u64) -> Option<bool> {
        if let Self::Countdown {
            deadline_ms,
            is_test,
            ..
        } = *self
        {
            if now_ms >= deadline_ms {
                *self = Self::Active;
                return Some(is_test);
            }
        }
        None
    }

    /// Remaining whole seconds (`1..=10`) during countdown, or `None` when not counting down.
    #[must_use]
    pub const fn countdown_remaining_s(&self, now_ms: u64) -> Option<u8> {
        match *self {
            Self::Countdown { deadline_ms, .. } => {
                let rem_ms = deadline_ms.saturating_sub(now_ms);
                let secs = rem_ms.div_ceil(1_000);
                if secs > 10 {
                    Some(10)
                } else {
                    Some(secs as u8)
                }
            }
            Self::Idle | Self::Active => None,
        }
    }
}

/// Never-sticks Open compose destination (`Draft 5 §11`): resets to `Private` after every send.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OpenComposeMode {
    /// Normal private (DM / Group) compose destination.
    #[default]
    Private,
    /// One-shot Open compose — automatically reverts to `Private` on send or screen exit.
    OpenOnce,
}

impl OpenComposeMode {
    /// Arm one-shot Open compose.
    pub fn arm_once(&mut self) {
        *self = Self::OpenOnce;
    }

    /// Consume the compose destination for a send, always reverting back to `Private`.
    pub fn take_for_send(&mut self) -> Self {
        let prev = *self;
        *self = Self::Private;
        prev
    }

    /// Reset to `Private` (e.g., on page navigation or cancel).
    pub fn reset(&mut self) {
        *self = Self::Private;
    }
}

/// Coarse regulatory region lookup result from a 3D GNSS fix (`RFC-0004 §4.0a` Step 2).
/// Uses a `~0.2°` (~22 km) conservative border margin so near-border fixes return `Ambiguous`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegionGeoResult {
    /// Unambiguously inside a supported Kestrel regulatory region.
    Resolved(RegionId),
    /// Near a regulatory border (~20 km buffer) or outside mapped primary polygons.
    Ambiguous,
}

/// Map a fresh 3D GNSS fix (`lat_e5`, `lon_e5` in `1e-5` degrees) to a conservative regulatory
/// region (`RFC-0004 §4.0a` Step 2). Returns `Ambiguous` within `~0.2°` of regulatory borders.
#[must_use]
pub const fn region_from_lat_lon_e5(lat_e5: i32, lon_e5: i32) -> RegionGeoResult {
    // Continental US + Alaska + Hawaii (915 MHz FCC Part 15.247 DTS), conservative interior boxes
    // inset ~0.2 deg (~22 km) from international borders where applicable.
    let in_conus =
        lat_e5 >= 2_470_000 && lat_e5 <= 4_880_000 && lon_e5 >= -12_450_000 && lon_e5 <= -6_720_000;
    let in_alaska = lat_e5 >= 5_450_000
        && lat_e5 <= 7_100_000
        && lon_e5 >= -16_800_000
        && lon_e5 <= -14_120_000;
    let in_hawaii = lat_e5 >= 1_880_000
        && lat_e5 <= 2_230_000
        && lon_e5 >= -16_050_000
        && lon_e5 <= -15_470_000;
    if in_conus || in_alaska || in_hawaii {
        return RegionGeoResult::Resolved(RegionId::Us915Wide500k);
    }

    // Australia (915 MHz ACMA LIPD), conservative mainland + Tasmania box.
    let in_au = lat_e5 >= -4_360_000
        && lat_e5 <= -1_070_000
        && lon_e5 >= 11_320_000
        && lon_e5 <= 15_370_000;
    if in_au {
        return RegionGeoResult::Resolved(RegionId::Au915Wide500k);
    }

    // Core ETSI EU868 (Western/Central/Northern Europe interior box, rendezvous on G3 869.525 MHz).
    let in_eu =
        lat_e5 >= 3_620_000 && lat_e5 <= 6_900_000 && lon_e5 >= -930_000 && lon_e5 <= 2_400_000;
    if in_eu {
        return RegionGeoResult::Resolved(RegionId::Eu868SubG3);
    }

    RegionGeoResult::Ambiguous
}

/// Resolution output of the `RFC-0004 §4.0a` DISTRESS region cascade.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DistressRfResolution {
    /// Still gathering evidence (or generic DIY build with `sku_default == None`): BLE-only (`NO REGION: BLE ONLY`).
    BleOnly,
    /// Transmit `DISTRESS` on the resolved region's immutable rendezvous (`open_sos.bin` assumed_region).
    RegionRendezvous {
        /// Resolved regulatory region.
        region: RegionId,
        /// Evidence provenance (`Companion`, `PiconetQuorum`, `Gnss`, or `SkuDefault`).
        source: AssumedRegionSource,
        /// Immutable rendezvous RF preset.
        preset: SosRendezvousPreset,
    },
    /// Cross-family hardware mismatch (`No Policy-Gated Silence`): transmit on board's native band
    /// rendezvous + BLE in parallel with honest on-screen cross-band notice.
    CrossBandNativeFallback {
        /// Board hardware band.
        hw_band: HwBand,
        /// Native rendezvous preset for `hw_band`.
        preset: SosRendezvousPreset,
    },
}

/// Inputs to the `RFC-0004 §4.0a` DISTRESS region cascade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DistressCascadeInput {
    /// Board RF front-end band capability.
    pub hw_band: HwBand,
    /// Whether an explicit user-persisted `region.bin` is already set.
    pub user_region: Option<RegionId>,
    /// Currently persisted incident-scoped `assumed_region` (if any).
    pub current_assumed: Option<(RegionId, AssumedRegionSource)>,
    /// Authenticated companion phone region claim (Step 1a).
    pub companion_region: Option<RegionId>,
    /// Strict-majority quorum of KSLA v2-verified piconet peers carrying a **user-set** region (Step 1b).
    pub piconet_quorum_region: Option<RegionId>,
    /// Fresh 3D GNSS fix `(lat_e5, lon_e5)` if available (Step 2 / Late Evidence).
    pub fresh_gnss_e5: Option<(i32, i32)>,
    /// Immutable per-SKU market default (`None` on generic/DIY builds, Step 4).
    pub sku_default_region: Option<RegionId>,
    /// Whether GNSS hardware or verified piconet peers are present (selects 60 s vs 15 s outer bound).
    pub has_gnss_or_peers: bool,
    /// Milliseconds elapsed since incident activation.
    pub elapsed_since_activate_ms: u64,
}

/// Evaluate the strictly ordered `RFC-0004 §4.0a` DISTRESS RF resolution cascade.
///
/// Key invariants:
/// - `HwBand::BleOnly` always resolves to `BleOnly`.
/// - Late 3D GNSS evidence outranks assumed/stored regions for `DISTRESS` on capable front-end hardware
///   (`No Policy-Gated Silence`).
/// - Cross-family hardware mismatch (`SubGhz433` in 868/915 territory) falls back to native `434.475 MHz`
///   rendezvous + BLE rather than going silent.
/// - Step 4 (`sku_default_region`) fires ONLY after the outer bound (`60 s` or `15 s`) with nothing resolved.
#[must_use]
pub const fn evaluate_distress_cascade(input: DistressCascadeInput) -> DistressRfResolution {
    if matches!(input.hw_band, HwBand::BleOnly) {
        return DistressRfResolution::BleOnly;
    }

    // Late 3D GNSS evidence (Step 2 / Late Evidence) outranks stored & assumed regions for DISTRESS!
    if let Some((lat, lon)) = input.fresh_gnss_e5 {
        if let RegionGeoResult::Resolved(gnss_reg) = region_from_lat_lon_e5(lat, lon) {
            return match_region_to_hw_band(input.hw_band, gnss_reg, AssumedRegionSource::Gnss);
        }
    }

    // Explicit user-persisted `region.bin` (already set or Step 3 manual pick).
    if let Some(reg) = input.user_region {
        return match_region_to_hw_band(input.hw_band, reg, AssumedRegionSource::None);
    }

    // Step 1a: Authenticated companion phone region claim.
    if let Some(reg) = input.companion_region {
        return match_region_to_hw_band(input.hw_band, reg, AssumedRegionSource::Companion);
    }

    // Step 1b: Strict-majority quorum of KSLA v2-verified piconet peers carrying persisted user regions.
    if let Some(reg) = input.piconet_quorum_region {
        return match_region_to_hw_band(input.hw_band, reg, AssumedRegionSource::PiconetQuorum);
    }

    // Previously resolved incident-scoped assumed region (persisted in `open_sos.bin` across reboot).
    if let Some((reg, src)) = input.current_assumed {
        return match_region_to_hw_band(input.hw_band, reg, src);
    }

    // Step 4: Outer-bound expiry fallback to immutable per-SKU default (never for generic/DIY `None`).
    let outer_bound_ms = if input.has_gnss_or_peers {
        CASCADE_OUTER_WITH_EVIDENCE_MS
    } else {
        CASCADE_OUTER_NO_EVIDENCE_MS
    };
    if input.elapsed_since_activate_ms >= outer_bound_ms {
        if let Some(reg) = input.sku_default_region {
            return match_region_to_hw_band(input.hw_band, reg, AssumedRegionSource::SkuDefault);
        }
    }

    DistressRfResolution::BleOnly
}

const fn match_region_to_hw_band(
    hw_band: HwBand,
    region: RegionId,
    source: AssumedRegionSource,
) -> DistressRfResolution {
    let preset = kestrel_core::routing::RegionProfile::for_region(region).sos_rendezvous();
    let band_matches = matches!(
        (hw_band, preset.hw_band),
        (HwBand::SubGhz868_915, HwBand::SubGhz868_915)
            | (HwBand::SubGhz433, HwBand::SubGhz433)
            | (HwBand::SubGhz470, HwBand::SubGhz470)
    );
    if band_matches {
        DistressRfResolution::RegionRendezvous {
            region,
            source,
            preset,
        }
    } else if matches!(hw_band, HwBand::SubGhz433) {
        DistressRfResolution::CrossBandNativeFallback {
            hw_band: HwBand::SubGhz433,
            preset: SosRendezvousPreset::for_433_native(),
        }
    } else {
        DistressRfResolution::BleOnly
    }
}

/// Sanitize untrusted Open/SOS text for on-device displays, console logs, and SPA output (`Draft 5 §11`):
/// - Strips ALL Unicode bidirectional override/isolate/mark characters (`U+202A..=U+202E`,
///   `U+2066..=U+2069`, `U+200E`, `U+200F`, `U+061C`).
/// - Replaces CR/LF/TAB with a single ASCII space and strips all other C0/DEL/C1 control chars.
/// - Guarantees valid UTF-8 output strictly within `out.len()`.
#[must_use]
pub fn strip_bidi_controls(input: &str, out: &mut [u8]) -> usize {
    let mut len = 0usize;
    let mut char_buf = [0u8; 4];
    for ch in input.chars() {
        let cp = ch as u32;
        let is_bidi = matches!(
            cp,
            0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069
        );
        if is_bidi {
            continue;
        }
        let mapped = if ch == '\n' || ch == '\r' || ch == '\t' {
            ' '
        } else if ch.is_control() {
            continue;
        } else {
            ch
        };
        let enc = mapped.encode_utf8(&mut char_buf).as_bytes();
        if len.saturating_add(enc.len()) > out.len() {
            break;
        }
        if let Some(dst) = out.get_mut(len..len + enc.len()) {
            dst.copy_from_slice(enc);
            len += enc.len();
        } else {
            break;
        }
    }
    len
}

/// Compact verified Open/SOS inbox entry (strictly isolated from private `ChatMessage` ring).
#[derive(Clone, Copy)]
pub struct OpenInboxEntry {
    /// Whether this ring slot holds an entry.
    pub used: bool,
    /// Verified Open frame kind byte.
    pub kind: u8,
    /// Verified sender 64-bit open `src_id`.
    pub src_id: [u8; 8],
    /// Secondary 64-bit BLAKE2s tag of the sender's 32-byte `open_pub` (`kestrel-v1-open-pub`),
    /// paired with `src_id` (64-bit `open_src_id`) for full 128-bit key binding on `CANCEL`
    /// alarm clearing (`R1`, preventing precomputed `2^64` `src_id` cancel spoofing).
    pub_key_tag: [u8; 8],
    /// Whether `pub_key_tag` was computed from a verified 32-byte `open_pub` (fail-closed `false`
    /// never matches any cancel).
    has_pub_tag: bool,
    /// Incident ID (`[0; 8]` for `TEXT`/`URGENT`).
    pub incident_id: [u8; 8],
    /// Verified sender key-ground PoW bits.
    pub pow_bits: u8,
    /// Signed elapsed seconds since activation (`0` for `TEXT`/`URGENT`).
    pub secs_since_activation: u32,
    /// Reported battery percentage (`0..=100` or `0xFF`).
    pub batt_pct: u8,
    /// Optional verified position fix.
    pub position: Option<OpenPosition>,
    /// Monotonic RX timestamp (ms).
    pub rx_ms: u64,
    /// Whether this entry currently asserts a loud SOS alarm (`true` ONLY for genuine `DISTRESS`).
    pub alarm_active: bool,
    /// Whether a verified `DISTRESS_CANCEL` matching `(src_id, incident_id)` was received.
    pub cancelled: bool,
    /// Sanitized UTF-8 text length.
    text_len: u8,
    /// Sanitized UTF-8 text bytes (bidi & control stripped).
    text_buf: [u8; 64],
}

impl OpenInboxEntry {
    /// Empty unused inbox slot.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            used: false,
            kind: 0,
            src_id: [0u8; 8],
            pub_key_tag: [0u8; 8],
            has_pub_tag: false,
            incident_id: [0u8; 8],
            pow_bits: 0,
            secs_since_activation: 0,
            batt_pct: 0xFF,
            position: None,
            rx_ms: 0,
            alarm_active: false,
            cancelled: false,
            text_len: 0,
            text_buf: [0u8; 64],
        }
    }

    /// Clamped display battery percentage (`A2` ruling): `0xFF` -> `None` (unknown), `101..=254`
    /// -> `Some(100)`, while `self.batt_pct` preserves the raw wire value.
    #[must_use]
    pub const fn display_batt_pct(&self) -> Option<u8> {
        if self.batt_pct == 0xFF {
            None
        } else if self.batt_pct > 100 {
            Some(100)
        } else {
            Some(self.batt_pct)
        }
    }

    /// Borrow sanitized display text.
    #[must_use]
    pub fn text(&self) -> &str {
        self.text_buf
            .get(..usize::from(self.text_len))
            .and_then(|b| core::str::from_utf8(b).ok())
            .unwrap_or("")
    }

    /// Returns `true` iff this entry is a `DISTRESS_TEST` drill frame (silent banner, never alarm).
    #[must_use]
    pub const fn is_drill(&self) -> bool {
        self.kind == OPEN_KIND_DISTRESS_TEST
    }
}

/// Fixed-capacity amber Open/SOS inbox ring (strictly separate from private chat).
pub struct OpenInboxRing<const N: usize> {
    slots: [OpenInboxEntry; N],
    cursor: usize,
    total_rx: u32,
}

impl<const N: usize> OpenInboxRing<N> {
    /// Construct an empty Open/SOS inbox ring.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [OpenInboxEntry::empty(); N],
            cursor: 0,
            total_rx: 0,
        }
    }

    /// Record a verified Open/SOS frame, stripping bidi/control characters and enforcing
    /// `triggers_distress_alarm(kind)` (standalone `DISTRESS_KEY` and `DISTRESS_TEST` never fire alarms).
    /// Returns `true` iff this frame raised an active loud SOS alarm.
    ///
    /// `open_pub` binds verified `DISTRESS_CANCEL` alarm clearing to a full 128-bit key digest
    /// (`src_id` + `pub_key_tag`, `R1`), failing closed if `open_pub` is absent.
    #[allow(clippy::too_many_arguments)]
    pub fn push_verified(
        &mut self,
        kind: u8,
        src_id: [u8; 8],
        open_pub: Option<&[u8; 32]>,
        incident_id: [u8; 8],
        pow_bits: u8,
        secs_since_activation: u32,
        batt_pct: u8,
        position: Option<OpenPosition>,
        raw_text: &str,
        rx_ms: u64,
    ) -> bool {
        self.total_rx = self.total_rx.saturating_add(1);
        let (has_pub_tag, pub_key_tag) = match open_pub {
            Some(pk) => (true, compute_inbox_pub_tag(pk)),
            None => (false, [0u8; 8]),
        };

        // R1: Verified DISTRESS_CANCEL clears alarm state ONLY when the full 128-bit sender key
        // digest (`src_id` + `pub_key_tag`) AND `incident_id` match the active entry.
        if kind == OPEN_KIND_DISTRESS_CANCEL && has_pub_tag && incident_id != [0u8; 8] {
            for slot in &mut self.slots {
                if slot.used
                    && slot.has_pub_tag
                    && slot.src_id == src_id
                    && slot.pub_key_tag == pub_key_tag
                    && slot.incident_id == incident_id
                {
                    slot.cancelled = true;
                    slot.alarm_active = false;
                }
            }
        }

        let mut text_buf = [0u8; 64];
        let text_len = strip_bidi_controls(raw_text, &mut text_buf) as u8;
        let alarm_active = triggers_distress_alarm(kind);

        let entry = OpenInboxEntry {
            used: true,
            kind,
            src_id,
            pub_key_tag,
            has_pub_tag,
            incident_id,
            pow_bits,
            secs_since_activation,
            batt_pct,
            position,
            rx_ms,
            alarm_active,
            cancelled: kind == OPEN_KIND_DISTRESS_CANCEL,
            text_len,
            text_buf,
        };

        if N > 0 {
            let mut idx = self.cursor % N;
            // N-03: Never let non-alarm verified Open frames evict an un-silenced, non-cancelled
            // active `DISTRESS` alarm entry if any non-alarm slot is available.
            if !alarm_active {
                let cursor_protected = self
                    .slots
                    .get(idx)
                    .is_some_and(|s| s.used && s.alarm_active && !s.cancelled);
                if cursor_protected {
                    for offset in 1..N {
                        let cand = (idx + offset) % N;
                        let protected = self
                            .slots
                            .get(cand)
                            .is_some_and(|s| s.used && s.alarm_active && !s.cancelled);
                        if !protected {
                            idx = cand;
                            break;
                        }
                    }
                }
            }
            if let Some(slot) = self.slots.get_mut(idx) {
                *slot = entry;
            }
            self.cursor = (idx + 1) % N;
        }
        alarm_active
    }

    /// Acknowledge/silence all currently sounding inbound SOS alarms (does NOT erase entries).
    pub fn silence_alarms(&mut self) {
        for slot in &mut self.slots {
            slot.alarm_active = false;
        }
    }

    /// Returns `true` iff at least one un-acknowledged, non-cancelled `DISTRESS` alarm is active.
    #[must_use]
    pub fn has_active_alarm(&self) -> bool {
        self.slots
            .iter()
            .any(|s| s.used && s.alarm_active && !s.cancelled)
    }

    /// Total verified Open/SOS frames received since boot.
    #[must_use]
    pub const fn total_rx(&self) -> u32 {
        self.total_rx
    }

    /// Iterate over all populated inbox entries (oldest-to-newest order is caller-sortable by `rx_ms`).
    pub fn iter(&self) -> impl Iterator<Item = &OpenInboxEntry> {
        self.slots.iter().filter(|s| s.used)
    }

    /// Clear all entries (called on factory reset / wipe).
    pub fn clear(&mut self) {
        for slot in &mut self.slots {
            *slot = OpenInboxEntry::empty();
        }
        self.cursor = 0;
    }
}

impl<const N: usize> Default for OpenInboxRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Compute whether an ESP32-S3 board should enter DIO1 + timer light sleep (`Some(sleep_ms)`)
/// or stay awake (`None`) on this poll iteration (`Draft 5` active-SOS battery endurance).
///
/// Refuses light sleep whenever USB host CDC/JTAG is active, BLE companion/piconet is connected,
/// the TX queue has pending frames, the display is mid-refresh, or the next scheduled wakeup
/// (beacon / cancel / retry) is sooner than `DIO1_LIGHT_SLEEP_MIN_MS`.
#[must_use]
pub const fn dio1_light_sleep_window_ms(
    usb_active: bool,
    ble_connected: bool,
    tx_queue_pending: bool,
    display_busy: bool,
    next_deadline_ms: Option<u64>,
    now_ms: u64,
) -> Option<u64> {
    if usb_active || ble_connected || tx_queue_pending || display_busy {
        return None;
    }
    let rem = match next_deadline_ms {
        Some(dl) => dl.saturating_sub(now_ms),
        None => DIO1_LIGHT_SLEEP_MAX_MS,
    };
    if rem < DIO1_LIGHT_SLEEP_MIN_MS {
        return None;
    }
    if rem > DIO1_LIGHT_SLEEP_MAX_MS {
        Some(DIO1_LIGHT_SLEEP_MAX_MS)
    } else {
        Some(rem)
    }
}

fn compute_inbox_pub_tag(open_pub: &[u8; 32]) -> [u8; 8] {
    let full = kestrel_core::crypto::blake2s_256_parts(&[b"kestrel-v1-open-pub", open_pub]);
    [
        full[0], full[1], full[2], full[3], full[4], full[5], full[6], full[7],
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use kestrel_core::open::{OPEN_KIND_DISTRESS, OPEN_KIND_DISTRESS_KEY, OPEN_KIND_TEXT};

    #[test]
    fn hold_to_arm_countdown_abort_and_fire() {
        let mut arm = SosArmState::Idle;
        assert!(arm.arm(1_000, false));
        assert!(!arm.arm(1_500, false)); // already counting down
        assert_eq!(arm.countdown_remaining_s(1_000), Some(10));
        assert_eq!(arm.countdown_remaining_s(5_500), Some(6));
        assert_eq!(arm.countdown_remaining_s(6_000), Some(5));
        assert_eq!(arm.poll_fire(10_999), None);
        assert!(arm.abort_countdown());
        assert_eq!(arm, SosArmState::Idle);
        assert!(!arm.abort_countdown());

        // Arm drill and let countdown expire cleanly.
        assert!(arm.arm(20_000, true));
        assert_eq!(arm.poll_fire(29_999), None);
        assert_eq!(arm.poll_fire(30_000), Some(true));
        assert_eq!(arm, SosArmState::Active);
    }

    #[test]
    fn bidi_override_and_control_chars_are_stripped() {
        let hostile = "HELP\u{202E}ELAS\u{2066}\u{200F}\n\r\t\x07OK";
        let mut out = [0u8; 64];
        let n = strip_bidi_controls(hostile, &mut out);
        let cleaned = core::str::from_utf8(out.get(..n).unwrap_or(&[])).unwrap_or("");
        assert_eq!(cleaned, "HELPELAS   OK");
    }

    #[test]
    fn never_sticks_open_compose_resets_after_send() {
        let mut mode = OpenComposeMode::Private;
        assert_eq!(mode.take_for_send(), OpenComposeMode::Private);
        mode.arm_once();
        assert_eq!(mode.take_for_send(), OpenComposeMode::OpenOnce);
        assert_eq!(mode, OpenComposeMode::Private);
        assert_eq!(mode.take_for_send(), OpenComposeMode::Private);
    }

    #[test]
    fn rfc0004_4_0a_distress_cascade_ordering_late_gnss_and_cross_band() {
        // Step 0: unset region before outer bound -> BLE-only.
        let base = DistressCascadeInput {
            hw_band: HwBand::SubGhz868_915,
            user_region: None,
            current_assumed: None,
            companion_region: None,
            piconet_quorum_region: None,
            fresh_gnss_e5: None,
            sku_default_region: Some(RegionId::Us915Wide500k),
            has_gnss_or_peers: true,
            elapsed_since_activate_ms: 10_000,
        };
        assert_eq!(
            evaluate_distress_cascade(base),
            DistressRfResolution::BleOnly
        );

        // Step 4: after 60 s outer bound with SKU default -> SkuDefault assumed region.
        let step4 = DistressCascadeInput {
            elapsed_since_activate_ms: 60_000,
            ..base
        };
        assert!(matches!(
            evaluate_distress_cascade(step4),
            DistressRfResolution::RegionRendezvous {
                region: RegionId::Us915Wide500k,
                source: AssumedRegionSource::SkuDefault,
                ..
            }
        ));

        // DIY / generic build (`sku_default_region: None`) stays BLE-only even past 60 s.
        let diy = DistressCascadeInput {
            sku_default_region: None,
            elapsed_since_activate_ms: 120_000,
            ..base
        };
        assert_eq!(
            evaluate_distress_cascade(diy),
            DistressRfResolution::BleOnly
        );

        // Late 3D GNSS fix in Europe overrides stored US915 region (`No Policy-Gated Silence`).
        let late_eu = DistressCascadeInput {
            user_region: Some(RegionId::Us915Wide500k),
            fresh_gnss_e5: Some((4_885_660, 235_220)), // Paris
            ..base
        };
        assert!(matches!(
            evaluate_distress_cascade(late_eu),
            DistressRfResolution::RegionRendezvous {
                region: RegionId::Eu868SubG3,
                source: AssumedRegionSource::Gnss,
                ..
            }
        ));

        // R-04: Generic DIY 433 board (no SKU default, no evidence) MUST stay BleOnly even past
        // the 30 s outer bound (cross-band fallback fires only when a region IS resolved).
        let diy_433 = DistressCascadeInput {
            hw_band: HwBand::SubGhz433,
            elapsed_since_activate_ms: 40_000,
            ..base
        };
        assert_eq!(
            evaluate_distress_cascade(diy_433),
            DistressRfResolution::BleOnly
        );

        // Cross-family mismatch: SubGhz433 hardware in US -> native 434.475 MHz fallback (never silent).
        let xband = DistressCascadeInput {
            hw_band: HwBand::SubGhz433,
            fresh_gnss_e5: Some((3_777_490, -12_241_940)), // San Francisco
            ..base
        };
        assert!(matches!(
            evaluate_distress_cascade(xband),
            DistressRfResolution::CrossBandNativeFallback {
                hw_band: HwBand::SubGhz433,
                ..
            }
        ));
    }

    #[test]
    fn inbox_ring_alarm_guard_and_cancel_clearing() {
        let mut inbox: OpenInboxRing<8> = OpenInboxRing::new();
        let src = [0x42; 8];
        let victim_pub = [0x42; 32];
        let spoof_pub = [0x43; 32];
        let inc = [0x99; 8];

        // Standalone DISTRESS_KEY, DISTRESS_TEST, and TEXT MUST NOT fire loud alarm.
        assert!(!inbox.push_verified(
            OPEN_KIND_DISTRESS_KEY,
            src,
            Some(&victim_pub),
            inc,
            0,
            0,
            80,
            None,
            "",
            1_000
        ));
        assert!(!inbox.push_verified(
            OPEN_KIND_DISTRESS_TEST,
            src,
            Some(&victim_pub),
            inc,
            0,
            0,
            80,
            None,
            "DRILL",
            2_000
        ));
        assert!(!inbox.push_verified(
            OPEN_KIND_TEXT,
            src,
            Some(&victim_pub),
            [0; 8],
            12,
            0,
            80,
            None,
            "HI",
            3_000
        ));
        assert!(!inbox.has_active_alarm());

        // Real DISTRESS fires alarm; R1: spoofed CANCEL with matching 64-bit `src_id` +
        // `incident_id` but DIFFERENT `open_pub` (or `None`) MUST NOT clear the alarm!
        assert!(inbox.push_verified(
            OPEN_KIND_DISTRESS,
            src,
            Some(&victim_pub),
            inc,
            0,
            10,
            75,
            None,
            "SOS",
            4_000
        ));
        assert!(inbox.has_active_alarm());
        assert!(!inbox.push_verified(
            OPEN_KIND_DISTRESS_CANCEL,
            src,
            Some(&spoof_pub),
            inc,
            0,
            110,
            74,
            None,
            "SPOOF",
            4_500
        ));
        assert!(
            inbox.has_active_alarm(),
            "R1: spoofed CANCEL matching only 64-bit src_id must NOT clear victim's SOS alarm"
        );
        assert!(!inbox.push_verified(
            OPEN_KIND_DISTRESS_CANCEL,
            src,
            None,
            inc,
            0,
            115,
            74,
            None,
            "NO_PUB",
            4_700
        ));
        assert!(
            inbox.has_active_alarm(),
            "R1: CANCEL without verified open_pub must fail closed and NOT clear victim's SOS alarm"
        );
        // Genuine DISTRESS_CANCEL with matching full `open_pub` clears it cleanly.
        assert!(!inbox.push_verified(
            OPEN_KIND_DISTRESS_CANCEL,
            src,
            Some(&victim_pub),
            inc,
            0,
            120,
            74,
            None,
            "OK",
            5_000
        ));
        assert!(!inbox.has_active_alarm());

        // N-03: Four non-alarm verified Open frames MUST NOT evict an active un-silenced
        // DISTRESS alarm entry in `OpenInboxRing<4>`.
        let mut ring4: OpenInboxRing<4> = OpenInboxRing::new();
        assert!(ring4.push_verified(
            OPEN_KIND_DISTRESS,
            src,
            Some(&victim_pub),
            inc,
            0,
            10,
            75,
            None,
            "SOS",
            1_000
        ));
        for i in 0..6u64 {
            let pk = [0x10 + i as u8; 32];
            assert!(!ring4.push_verified(
                OPEN_KIND_TEXT,
                [0x10 + i as u8; 8],
                Some(&pk),
                [0; 8],
                12,
                0,
                90,
                None,
                "chatter",
                2_000 + i * 1_000
            ));
        }
        assert!(
            ring4.has_active_alarm(),
            "non-alarm verified Open frames must never evict an active un-silenced DISTRESS alarm"
        );
    }

    #[test]
    fn dio1_light_sleep_policy_guards_active_links() {
        assert_eq!(
            dio1_light_sleep_window_ms(true, false, false, false, None, 1_000),
            None
        );
        assert_eq!(
            dio1_light_sleep_window_ms(false, true, false, false, None, 1_000),
            None
        );
        assert_eq!(
            dio1_light_sleep_window_ms(false, false, true, false, None, 1_000),
            None
        );
        assert_eq!(
            dio1_light_sleep_window_ms(false, false, false, true, None, 1_000),
            None
        );
        assert_eq!(
            dio1_light_sleep_window_ms(false, false, false, false, Some(1_400), 1_000),
            None
        );
        assert_eq!(
            dio1_light_sleep_window_ms(false, false, false, false, Some(3_000), 1_000),
            Some(2_000)
        );
        assert_eq!(
            dio1_light_sleep_window_ms(false, false, false, false, Some(100_000), 1_000),
            Some(DIO1_LIGHT_SLEEP_MAX_MS)
        );
    }
}
