// SPDX-License-Identifier: Apache-2.0 OR MIT

//! PR 3 firmware Open / SOS integration helpers (`RFC-0001 SG-9`, `RFC-0004 §4.0a`,
//! Draft 5 §8–§11):
//! - Hold-to-arm + 10 s cancelable countdown (`SosArmState`)
//! - Fail-closed `§4.0a` evidence cascade & GNSS regulatory geo-mapping (`region_from_lat_lon`)
//! - Unicode bidi override + control sanitization (`strip_bidi_controls`)
//! - Never-sticks Open compose mode (`OpenComposeMode`)
//! - Isolated amber Open/SOS inbox ring (`OpenInboxRing`) with strict `triggers_distress_alarm`
//! - ESP32-S3 DIO1 light-sleep eligibility policy (`dio1_light_sleep_window_ms`)

use kestrel_core::crypto::is_low_order_x25519;
use kestrel_core::open::{
    OpenPosition, OPEN_KIND_DISTRESS, OPEN_KIND_DISTRESS_CANCEL, OPEN_KIND_DISTRESS_KEY,
    OPEN_KIND_DISTRESS_TEST,
};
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
/// DE-01 v1.5 §2.1: Open inbox rescue entry expiry (`30 min` after last heard `DISTRESS`).
pub const RESCUE_INBOX_EXPIRY_MS: u64 = 1_800_000;
/// DE-01 v1.5 §2.2: Signed `secs_since_activation` tolerance vs receive-time gap on 2nd+ direct
/// rendezvous receptions (`10 s`, covering one LoRa airtime + CAD queue margin while rejecting
/// stale re-aired copies with restored `hop_limit`).
pub const DIRECT_RX_TIME_TOLERANCE_S: u32 = 10;
/// Minimum interval (`300 s` = 5 min) between order-exempt restart resets on the same inbox slot.
pub const OPEN_RESTART_RESET_COOLDOWN_S: u32 = 300;
/// Number of distinct recent `(epoch, max_seq)` restarts tracked per inbox slot (`4 × 6 B = 24 B/slot`
/// stored as parallel `[u32; 4]` + `[u16; 4]` arrays with zero struct padding). Defeats recorded-boot
/// rotation up to 4 boots while allowing any genuine live boot to immediately reclaim or advance on
/// its next higher sequence number (`inc_seq > max_seq`).
pub const OPEN_RECENT_EPOCHS_CAP: usize = 4;

/// DE-01 v1.5 §2.2 rescuer-side state machine for each cached `DISTRESS` inbox entry (`1 B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RescueState {
    /// Heard; no DH key yet, not directly heard on rendezvous, or region prevents TX.
    Idle = 0,
    /// `open_x25519` held, directly heard on rendezvous, and region allows TX on rendezvous.
    Offerable = 1,
    /// Operator confirmed; Msg1 scheduled after direct reception (with `[0.5 s, 5 s]` jitter).
    Armed = 2,
    /// Msg1 sent; waiting for Msg2 inside `pending_rescue_hs`.
    Pending = 3,
    /// Verified Msg2 installed `OpenRescueInitiator`; first reliable `DM_DATA` in flight under
    /// DE-01 v1.6's 90 s floor (victim commits on its first authenticated `DM_DATA`).
    ConnectedUnconfirmed = 4,
    /// First `DM_DATA` ACKed by victim; active rescue link (amber `SOS?` until SAS confirmed).
    Live = 5,
    /// Five Msg1 attempts with no Msg2, or first `DM_DATA` unACKed past 90 s floor (cooldown active).
    Lost = 6,
    /// Operator left, victim CANCEL / group stand-down heard, window closed, 2 failed DMs in Live,
    /// or reboot.
    Left = 7,
}

impl RescueState {
    /// `true` while the entry MUST NOT be evicted from the Open inbox (`DE-01 v1.5 §2.1`, `a6-3`).
    #[must_use]
    pub const fn is_protected(self) -> bool {
        matches!(
            self,
            Self::Armed | Self::Pending | Self::ConnectedUnconfirmed | Self::Live
        )
    }

    /// `true` while the rescuer holds rendezvous RF posture for this incident (`DE-01 v1.5 §2.3`).
    #[must_use]
    pub const fn is_active_rf(self) -> bool {
        matches!(
            self,
            Self::Armed | Self::Pending | Self::ConnectedUnconfirmed | Self::Live
        )
    }

    /// Compact ASCII status label for `@KS` / UI surfaces.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Offerable => "offerable",
            Self::Armed => "armed",
            Self::Pending => "pending",
            Self::ConnectedUnconfirmed => "connected_unconfirmed",
            Self::Live => "live",
            Self::Lost => "lost",
            Self::Left => "left",
        }
    }
}

/// Outcome report returned by [`OpenInboxRing::push_verified_de01`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InboxPushReport {
    /// `true` iff this frame raised an active loud SOS alarm.
    pub alarm_active: bool,
    /// `true` iff all inbox slots were rescue-protected so a new incident was refused (`"INBOX FULL"`).
    pub inbox_full: bool,
    /// Set to `Some(src_id)` when a new `incident_id` under an existing `(src_id, open_ed_pub)`
    /// superseded an active rescue entry (caller MUST tear down the old incident's session first).
    pub superseded_rescue_peer: Option<[u8; 8]>,
    /// Set to `Some(src_id)` when a verified `DISTRESS_CANCEL` matched a cached rescue entry
    /// (caller MUST free `pending_rescue_hs` / tear down with no cooldown).
    pub cancelled_rescue_peer: Option<[u8; 8]>,
    /// `true` when an incoming `DISTRESS` frame for a different `incident_id` carried an older or
    /// equal `(open_epoch, open_seq)` than an existing inbox slot for the same `(src_id, open_ed_pub)`
    /// and was ignored so stale replays can never supersede a newer incident.
    pub stale_ignored: bool,
}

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

    // Deep review a5-1: GNSS evidence from earlier in THIS incident (kept as the incident-scoped
    // assumed region) still outranks the stored region during a fix gap, so a traveller's beacons
    // and cancel never fall back to the home region's rendezvous when the fix drops.
    if let Some((reg, AssumedRegionSource::Gnss)) = input.current_assumed {
        return match_region_to_hw_band(input.hw_band, reg, AssumedRegionSource::Gnss);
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

/// `(epoch, seq)` as big-endian bytes, so byte order is frame order.
/// claude 1798783385815 hole 1: may a DISTRESS supersede a stored cancel? Only an ordinary counter
/// strictly newer than the cancel does. A beacon-only seq (at or above `0x8000_0000`) passes, as
/// double-fault v3's per-activation incident id rules; a random `K_rec` epoch (at or above `0x8000`)
/// or an unknown order never does.
fn supersedes_cancel(order: Option<(u16, u32)>, cancel_order: [u8; 6]) -> bool {
    match order {
        Some((_, seq)) if seq >= 0x8000_0000 => true,
        Some((epoch, seq)) if epoch < 0x8000 && (epoch, seq) != (0, 0) => {
            cancel_order != [0; 6] && frame_order(epoch, seq) > cancel_order
        }
        _ => false,
    }
}

fn frame_order(epoch: u16, seq: u32) -> [u8; 6] {
    let e = epoch.to_be_bytes();
    let q = seq.to_be_bytes();
    [e[0], e[1], q[0], q[1], q[2], q[3]]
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
/// Extended per DE-01 v1.5 §2.1 to cache `open_ed_pub`, optional `open_x25519`, direct-reception
/// timing anchor, and `RescueState` without a separate victim-key table.
#[derive(Clone, Copy)]
pub struct OpenInboxEntry {
    /// Monotonic RX timestamp (ms) of the most recent verified copy (`last_slot_rx_ms`).
    pub rx_ms: u64,
    /// Monotonic RX timestamp (ms) of the most recent **directly heard** rendezvous `DISTRESS`
    /// (`0` if never heard directly on rendezvous; anchors DE-01 Msg1 send windows).
    pub last_direct_rx_ms: u64,
    /// Signed elapsed seconds since activation (`0` for `TEXT`/`URGENT`).
    pub secs_since_activation: u32,
    /// Signed `secs_since_activation` recorded on the most recent accepted direct reception
    /// (verified on 2nd+ direct receptions against receive-time gap, DE-01 v1.5 §2.2).
    pub last_direct_secs: u32,
    /// Monotonic cooldown expiry in seconds (`0` = no cooldown; 300 s after `Lost`).
    pub cooldown_until_s: u32,
    /// Highest verified sender `(open_epoch, open_seq)` observed for this incident (`(0, 0)` when
    /// unspecified by legacy callers). Prevents older replayed incidents from superseding a newer
    /// incident under the same `(src_id, open_ed_pub)` after eviction and dedup flush.
    pub open_seq: u32,
    /// Highest verified sender `open_epoch` paired with `open_seq`.
    pub open_epoch: u16,
    /// Monotonic local uptime seconds of the most recent order-exempt restart reset on this slot
    /// (valid iff `has_restart_reset == true`).
    last_restart_reset_s: u32,
    /// Per-entry highest verified `open_seq` observed for each epoch in `recent_epochs` (`16 B/slot`).
    recent_max_seqs: [u32; OPEN_RECENT_EPOCHS_CAP],
    /// Exact ring of the last `OPEN_RECENT_EPOCHS_CAP` distinct sender `open_epoch` values heard
    /// on this slot (`8 B/slot`). Already-seen epochs never evict another entry, and the restart
    /// currently displayed on screen (`open_epoch`) is never evicted.
    recent_epochs: [u16; OPEN_RECENT_EPOCHS_CAP],
    /// Optional verified position fix.
    pub position: Option<OpenPosition>,
    /// Verified sender 64-bit open `src_id`.
    pub src_id: [u8; 8],
    /// Incident ID (`[0; 8]` for `TEXT`/`URGENT`).
    pub incident_id: [u8; 8],
    /// Full 32-byte verified Ed25519 `open_pub` (replaces 8 B `pub_key_tag`; provides full
    /// 256-bit key binding for `DISTRESS_KEY` pairing, `CANCEL`, and `Noise_IK` rescue handshake).
    pub open_ed_pub: [u8; 32],
    /// Cached 32-byte `open_x25519` DH public key (valid iff `has_x25519 == true`; low-order keys
    /// rejected at fill time per DE-01 v1.5 §2.1).
    open_x25519: [u8; 32],
    /// Whether this ring slot holds an entry.
    pub used: bool,
    /// Verified Open frame kind byte.
    pub kind: u8,
    /// Whether `open_ed_pub` was populated from a verified 32-byte `open_pub`.
    pub has_pub_key: bool,
    /// Whether `open_x25519` holds a validated non-low-order DH public key.
    pub has_x25519: bool,
    /// Verified sender key-ground PoW bits.
    pub pow_bits: u8,
    /// Reported battery percentage (`0..=100` or `0xFF`).
    pub batt_pct: u8,
    /// Whether this entry currently asserts a loud SOS alarm (`true` ONLY for genuine `DISTRESS`).
    pub alarm_active: bool,
    /// Whether a verified `DISTRESS_CANCEL` matching `(src_id, open_ed_pub, incident_id)` was received.
    pub cancelled: bool,
    /// Duet 1798778663342: the verified cancel's `(epoch, seq)`, big-endian; zero when unknown.
    /// A strictly newer ordinary DISTRESS lifts `cancelled` even after the cancel mark is gone.
    pub cancel_order: [u8; 6],
    /// DE-01 v1.5 §2.2 rescuer-side state machine for this incident.
    pub rescue_state: RescueState,
    /// Count of Msg1 attempts sent in this rescue attempt (`0..=5`).
    pub rescue_attempts: u8,
    /// Count of accepted first-hand direct rendezvous `DISTRESS` receptions (`0` = never heard directly).
    pub direct_rx_count: u8,
    /// Whether `last_restart_reset_s` holds a prior restart-reset timestamp.
    has_restart_reset: bool,
    /// Number of populated entries in `recent_epochs` (`0..=OPEN_RECENT_EPOCHS_CAP`).
    recent_epochs_len: u8,
    /// Next write cursor into `recent_epochs` (`0..OPEN_RECENT_EPOCHS_CAP`).
    recent_epochs_cursor: u8,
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
            rx_ms: 0,
            last_direct_rx_ms: 0,
            secs_since_activation: 0,
            last_direct_secs: 0,
            cooldown_until_s: 0,
            open_seq: 0,
            open_epoch: 0,
            last_restart_reset_s: 0,
            recent_max_seqs: [0u32; OPEN_RECENT_EPOCHS_CAP],
            recent_epochs: [0u16; OPEN_RECENT_EPOCHS_CAP],
            position: None,
            src_id: [0u8; 8],
            incident_id: [0u8; 8],
            open_ed_pub: [0u8; 32],
            open_x25519: [0u8; 32],
            used: false,
            kind: 0,
            has_pub_key: false,
            has_x25519: false,
            pow_bits: 0,
            batt_pct: 0xFF,
            alarm_active: false,
            cancelled: false,
            cancel_order: [0; 6],
            rescue_state: RescueState::Idle,
            rescue_attempts: 0,
            direct_rx_count: 0,
            has_restart_reset: false,
            recent_epochs_len: 0,
            recent_epochs_cursor: 0,
            text_len: 0,
            text_buf: [0u8; 64],
        }
    }

    fn find_seen_epoch(&self, epoch: u16) -> Option<usize> {
        let n = usize::from(self.recent_epochs_len).min(OPEN_RECENT_EPOCHS_CAP);
        self.recent_epochs
            .get(..n)
            .and_then(|s| s.iter().position(|&e| e == epoch))
    }

    /// Record `(epoch, seq)` in the per-slot ring.
    /// - If `epoch` is already present, raises its `max_seq` high-water mark in place without
    ///   evicting any entry and returns `false`.
    /// - If `epoch` is unseen, inserts `(epoch, seq)` without ever evicting `protect_epoch`
    ///   (the restart currently displayed on screen) and returns `true`.
    fn record_seen_epoch(&mut self, epoch: u16, seq: u32, protect_epoch: Option<u16>) -> bool {
        if let Some(i) = self.find_seen_epoch(epoch) {
            if let Some(m) = self.recent_max_seqs.get_mut(i) {
                *m = (*m).max(seq);
            }
            return false;
        }
        let len = usize::from(self.recent_epochs_len).min(OPEN_RECENT_EPOCHS_CAP);
        let idx = if len < OPEN_RECENT_EPOCHS_CAP {
            self.recent_epochs_len = (len + 1) as u8;
            self.recent_epochs_cursor = ((len + 1) % OPEN_RECENT_EPOCHS_CAP) as u8;
            len
        } else {
            let mut cand = usize::from(self.recent_epochs_cursor) % OPEN_RECENT_EPOCHS_CAP;
            if let Some(prot) = protect_epoch {
                if self.recent_epochs.get(cand).copied() == Some(prot) {
                    cand = (cand + 1) % OPEN_RECENT_EPOCHS_CAP;
                }
            }
            self.recent_epochs_cursor = ((cand + 1) % OPEN_RECENT_EPOCHS_CAP) as u8;
            cand
        };
        if let Some(dst_e) = self.recent_epochs.get_mut(idx) {
            *dst_e = epoch;
        }
        if let Some(dst_s) = self.recent_max_seqs.get_mut(idx) {
            *dst_s = seq;
        }
        true
    }

    fn is_restart_reset_on_cooldown(&self, now_ms: u64) -> bool {
        if !self.has_restart_reset {
            return false;
        }
        let now_s = (now_ms / 1_000).min(u64::from(u32::MAX)) as u32;
        now_s.saturating_sub(self.last_restart_reset_s) < OPEN_RESTART_RESET_COOLDOWN_S
    }

    /// Return the validated `open_x25519` public key if paired (`None` if beacon-only or refused).
    #[must_use]
    pub const fn open_x25519(&self) -> Option<[u8; 32]> {
        if self.has_x25519 {
            Some(self.open_x25519)
        } else {
            None
        }
    }

    /// Returns `true` iff this entry is currently blocked by the `300 s` `Lost` cooldown at `now_ms`.
    #[must_use]
    pub const fn is_on_cooldown(&self, now_ms: u64) -> bool {
        if self.cooldown_until_s == 0 {
            return false;
        }
        let now_s = now_ms / 1_000;
        now_s < (self.cooldown_until_s as u64)
    }

    /// Returns `true` iff this entry has expired (`>= 30 min` since last heard `rx_ms`).
    #[must_use]
    pub const fn is_expired(&self, now_ms: u64) -> bool {
        self.used && self.rx_ms > 0 && now_ms.saturating_sub(self.rx_ms) >= RESCUE_INBOX_EXPIRY_MS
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

    /// Record a verified Open/SOS frame using legacy parameters (no `open_x25519` / non-direct).
    /// Returns `true` iff this frame raised an active loud SOS alarm.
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
        self.push_verified_de01(
            kind,
            src_id,
            open_pub,
            None,
            incident_id,
            pow_bits,
            secs_since_activation,
            batt_pct,
            position,
            raw_text,
            rx_ms,
            false,
            false,
        )
        .alarm_active
    }

    /// Duet 1798778663342: remember a verified cancel's `(epoch, seq)` on its exact incident.
    pub fn note_cancel_order(
        &mut self,
        src_id: [u8; 8],
        ed_pub: &[u8; 32],
        incident_id: [u8; 8],
        epoch: u16,
        seq: u32,
    ) {
        let order = frame_order(epoch, seq);
        for slot in &mut self.slots {
            if slot.used
                && slot.cancelled
                && slot.has_pub_key
                && slot.src_id == src_id
                && slot.open_ed_pub == *ed_pub
                && slot.incident_id == incident_id
                && order > slot.cancel_order
            {
                slot.cancel_order = order;
            }
        }
    }

    /// Duet 1798778663342: lift `cancelled` on the exact incident when an ordinary DISTRESS is
    /// strictly newer than the stored cancel (a resume or new SOS after a reboot). A late copy
    /// from before the cancel stays cancelled. Random counter spaces (a beacon-only seq at or
    /// above `0x8000_0000`, or a `K_rec` epoch at or above `0x8000`) cannot be ordered and are
    /// left as they are here.
    pub fn lift_if_newer_than_cancel(
        &mut self,
        src_id: [u8; 8],
        ed_pub: &[u8; 32],
        incident_id: [u8; 8],
        epoch: u16,
        seq: u32,
    ) {
        if seq >= 0x8000_0000 || epoch >= 0x8000 {
            return;
        }
        let order = frame_order(epoch, seq);
        for slot in &mut self.slots {
            if slot.used
                && slot.cancelled
                && slot.has_pub_key
                && slot.src_id == src_id
                && slot.open_ed_pub == *ed_pub
                && slot.incident_id == incident_id
                && slot.cancel_order != [0; 6]
                && order > slot.cancel_order
            {
                slot.cancelled = false;
            }
        }
    }

    /// Record a verified Open/SOS frame with full DE-01 v1.5 §2.1 & §2.2 victim-key caching,
    /// `(src_id, open_ed_pub, incident_id)` keying, `DISTRESS_KEY` pairing, low-order X25519
    /// rejection, direct-reception signed-time verification, and protected-slot eviction guards.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn push_verified_de01(
        &mut self,
        kind: u8,
        src_id: [u8; 8],
        open_pub: Option<&[u8; 32]>,
        open_x25519: Option<[u8; 32]>,
        incident_id: [u8; 8],
        pow_bits: u8,
        secs_since_activation: u32,
        batt_pct: u8,
        position: Option<OpenPosition>,
        raw_text: &str,
        rx_ms: u64,
        direct_on_rendezvous: bool,
        region_allows_tx: bool,
    ) -> InboxPushReport {
        self.push_verified_de01_ordered(
            kind,
            src_id,
            open_pub,
            open_x25519,
            incident_id,
            pow_bits,
            secs_since_activation,
            batt_pct,
            position,
            raw_text,
            rx_ms,
            direct_on_rendezvous,
            region_allows_tx,
            None,
        )
    }

    /// Like [`Self::push_verified_de01`], also enforcing strict `(open_epoch, open_seq)` ordering
    /// per `(src_id, open_ed_pub)` so a replayed older incident can never supersede a newer one
    /// (even when the old entry was evicted without a cancel mark and Open dedup was flushed).
    #[inline(never)]
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn push_verified_de01_ordered(
        &mut self,
        kind: u8,
        src_id: [u8; 8],
        open_pub: Option<&[u8; 32]>,
        open_x25519: Option<[u8; 32]>,
        incident_id: [u8; 8],
        pow_bits: u8,
        secs_since_activation: u32,
        batt_pct: u8,
        position: Option<OpenPosition>,
        raw_text: &str,
        rx_ms: u64,
        direct_on_rendezvous: bool,
        region_allows_tx: bool,
        frame_order: Option<(u16, u32)>,
    ) -> InboxPushReport {
        let (inc_epoch, inc_seq) = frame_order.unwrap_or((0, 0));
        let has_inc_order = (inc_epoch, inc_seq) != (0, 0);
        self.total_rx = self.total_rx.saturating_add(1);
        let mut report = InboxPushReport::default();
        let (has_pub_key, ed_pub) = match open_pub {
            Some(pk) => (true, *pk),
            None => (false, [0u8; 32]),
        };
        // claude 1798783385815 hole 1: a cancel heard before (or without) its DISTRESS leaves a
        // CANCEL-kind slot that the DISTRESS upserts below never match. A late copy from before
        // the cancel is ignored here, so it can't raise a fresh alarm once the engine's mark is
        // gone; a DISTRESS that supersedes the cancel frees that slot and is handled as usual.
        if kind == OPEN_KIND_DISTRESS && has_pub_key && incident_id != [0u8; 8] {
            if let Some(i) = self.slots.iter().position(|s| {
                s.used
                    && s.kind == OPEN_KIND_DISTRESS_CANCEL
                    && s.cancelled
                    && s.has_pub_key
                    && s.src_id == src_id
                    && s.open_ed_pub == ed_pub
                    && s.incident_id == incident_id
            }) {
                let cancel_order = self.slots.get(i).map_or([0; 6], |s| s.cancel_order);
                if !supersedes_cancel(frame_order, cancel_order) {
                    report.stale_ignored = true;
                    return report;
                }
                if let Some(s) = self.slots.get_mut(i) {
                    *s = OpenInboxEntry::empty();
                }
            }
        }
        // DE-01 v1.5 §2.1: Reject low-order `open_x25519` at fill time so no prompt is ever shown.
        let valid_x25519 = open_x25519.filter(|k| !is_low_order_x25519(k));

        // 1. Verified `DISTRESS_CANCEL`: match full `(src_id, open_ed_pub, incident_id)`.
        //    Clears alarm state, clears cooldown, and moves any matching rescue entry to `Left`
        //    (`DE-01 v1.5 §2.2` & `R1`).
        if kind == OPEN_KIND_DISTRESS_CANCEL && has_pub_key && incident_id != [0u8; 8] {
            for slot in &mut self.slots {
                if slot.used
                    && slot.has_pub_key
                    && slot.src_id == src_id
                    && slot.open_ed_pub == ed_pub
                    && slot.incident_id == incident_id
                {
                    slot.cancelled = true;
                    slot.alarm_active = false;
                    slot.cooldown_until_s = 0;
                    if slot.rescue_state != RescueState::Idle
                        && slot.rescue_state != RescueState::Left
                    {
                        slot.rescue_state = RescueState::Left;
                        report.cancelled_rescue_peer = Some(src_id);
                    }
                }
            }
        }

        // 2. `DISTRESS_KEY`: pairing ONLY into an existing `DISTRESS` entry matching the full
        //    `(src_id, open_ed_pub, incident_id)` key (`DE-01 v1.5 §2.1`). Never creates a new
        //    entry by itself and never triggers an alarm.
        if kind == OPEN_KIND_DISTRESS_KEY {
            if has_pub_key && incident_id != [0u8; 8] {
                if let Some(xpk) = valid_x25519 {
                    for slot in &mut self.slots {
                        if slot.used
                            && slot.kind == OPEN_KIND_DISTRESS
                            && !slot.cancelled
                            && slot.has_pub_key
                            && slot.src_id == src_id
                            && slot.open_ed_pub == ed_pub
                            && slot.incident_id == incident_id
                        {
                            slot.open_x25519 = xpk;
                            slot.has_x25519 = true;
                            slot.rx_ms = rx_ms;
                            if slot.rescue_state == RescueState::Idle
                                && slot.direct_rx_count > 0
                                && region_allows_tx
                            {
                                slot.rescue_state = RescueState::Offerable;
                            }
                            break;
                        }
                    }
                }
            }
            return report;
        }

        // Helper: update direct-reception anchor on `DISTRESS` with DE-01 v1.5 §2.2 signed-time
        // replay check on 2nd+ direct receptions.
        let apply_direct_rx = |slot: &mut OpenInboxEntry| {
            if !direct_on_rendezvous || kind != OPEN_KIND_DISTRESS {
                return;
            }
            if slot.direct_rx_count == 0 {
                slot.last_direct_rx_ms = rx_ms;
                slot.last_direct_secs = secs_since_activation;
                slot.direct_rx_count = 1;
            } else {
                let rx_gap_s = (rx_ms.saturating_sub(slot.last_direct_rx_ms) / 1_000)
                    .min(u64::from(u32::MAX)) as u32;
                let signed_ok = secs_since_activation >= slot.last_direct_secs
                    && secs_since_activation
                        .saturating_sub(slot.last_direct_secs)
                        .abs_diff(rx_gap_s)
                        <= DIRECT_RX_TIME_TOLERANCE_S;
                if signed_ok {
                    slot.last_direct_rx_ms = rx_ms;
                    slot.last_direct_secs = secs_since_activation;
                    slot.direct_rx_count = slot.direct_rx_count.saturating_add(1);
                }
            }
        };

        let mut text_buf = [0u8; 64];
        let text_len = strip_bidi_controls(raw_text, &mut text_buf) as u8;
        let alarm_active = triggers_distress_alarm(kind);
        report.alarm_active = alarm_active;

        let mut unordered_reuse_idx: Option<usize> = None;
        // 3. `DISTRESS` upsert by full `(src_id, open_ed_pub, incident_id)` key:
        //    - Exact match updates existing slot in place (preserving `RescueState` & `open_x25519`).
        //    - Same `(src_id, open_ed_pub)` with a NEW `incident_id` marks any old incident's
        //      rescue state `Left` and reports `superseded_rescue_peer` so caller tears down old
        //      session before opening the fresh entry (`DE-01 v1.5 §2.2`).
        if kind == OPEN_KIND_DISTRESS && has_pub_key {
            for slot in &mut self.slots {
                if slot.used
                    && slot.kind == OPEN_KIND_DISTRESS
                    && slot.has_pub_key
                    && slot.src_id == src_id
                    && slot.open_ed_pub == ed_pub
                    && slot.incident_id == incident_id
                {
                    // a6 v4 + v5 + restart-reset hardening (`@duet` 1798789747090, `@claude`
                    // 1798789725122):
                    // - Within an uncancelled beacon-only incident (`seq >= 0x8000_0000`, non-random
                    //   epoch), DF v3 gives every activation a distinct `incident_id`, so plain
                    //   `(open_epoch, open_seq)` ordering applies (dropping `inc_seq < slot.open_seq`).
                    // - For uncancelled random-epoch `K_rec` entries (`epoch >= 0x8000` on either
                    //   side), any change of `open_epoch` (`inc_epoch != slot.open_epoch`) consults
                    //   the per-slot 4-entry `(epoch, max_seq)` ring and 5-min reset cooldown:
                    //   1. Known epoch with `inc_seq > max_seq`: genuine live boot advancing past
                    //      all previously heard frames — accepted immediately (recovers both from
                    //      in-cooldown restart and from unheard-boot replay hijack in one message).
                    //   2. Known epoch with `inc_seq <= max_seq`: replay — refused without resetting
                    //      state, refreshing `rx_ms`, or evicting another ring entry.
                    //   3. Unseen epoch inside 5-min cooldown (without new DH key): refreshes `rx_ms`
                    //      and records `(inc_epoch, inc_seq)` (protecting the on-screen `open_epoch`)
                    //      so per-message restarts never expire while holding off state churn.
                    //   4. Unseen epoch outside cooldown (or with new `open_x25519` DH key): full
                    //      reset, recording `(inc_epoch, inc_seq)` while protecting `open_epoch`.
                    let beacon_only_exempt =
                        has_inc_order && kestrel_node::open_sos::is_beacon_only_seq(inc_seq);
                    let krec_epoch_exempt = has_inc_order
                        && ((inc_epoch & 0x8000) != 0
                            || ((slot.open_epoch, slot.open_seq) != (0, 0)
                                && (slot.open_epoch & 0x8000) != 0));
                    let exempt_epoch_restart =
                        !slot.cancelled && krec_epoch_exempt && inc_epoch != slot.open_epoch;
                    let beacon_only_cancel_lift = beacon_only_exempt && slot.cancelled;
                    let has_new_dh_key =
                        valid_x25519.is_some_and(|xpk| slot.open_x25519() != Some(xpk));
                    let protect_epoch =
                        ((slot.open_epoch, slot.open_seq) != (0, 0)).then_some(slot.open_epoch);
                    let is_restart_reset = exempt_epoch_restart || beacon_only_cancel_lift;
                    let mut refresh_rx_ms = true;
                    if is_restart_reset {
                        let seen_idx = slot.find_seen_epoch(inc_epoch);
                        let seen_advanced = seen_idx.is_some_and(|i| {
                            slot.recent_max_seqs
                                .get(i)
                                .is_some_and(|&max_s| inc_seq > max_s)
                        });
                        let on_cooldown = slot.is_restart_reset_on_cooldown(rx_ms);
                        if exempt_epoch_restart && seen_idx.is_some() {
                            if !seen_advanced {
                                if let Some(xpk) = valid_x25519 {
                                    if has_new_dh_key {
                                        slot.open_x25519 = xpk;
                                        slot.has_x25519 = true;
                                    }
                                }
                                report.alarm_active = false;
                                return report;
                            }
                            // Known epoch advancing strictly above its recorded `max_seq`:
                            // genuine live boot taking over immediately in one message.
                            slot.record_seen_epoch(inc_epoch, inc_seq, protect_epoch);
                        } else if on_cooldown && !has_new_dh_key {
                            if exempt_epoch_restart {
                                slot.record_seen_epoch(inc_epoch, inc_seq, protect_epoch);
                                slot.rx_ms = rx_ms;
                            }
                            report.alarm_active = false;
                            return report;
                        } else {
                            slot.has_restart_reset = true;
                            slot.last_restart_reset_s =
                                (rx_ms / 1_000).min(u64::from(u32::MAX)) as u32;
                            let newly_recorded =
                                slot.record_seen_epoch(inc_epoch, inc_seq, protect_epoch);
                            if !newly_recorded {
                                refresh_rx_ms = false;
                            }
                        }
                    } else {
                        let seq_advanced = !has_inc_order
                            || (slot.open_epoch, slot.open_seq) == (0, 0)
                            || (inc_epoch, inc_seq) > (slot.open_epoch, slot.open_seq);
                        if !seq_advanced {
                            report.alarm_active = false;
                            return report;
                        }
                        if has_inc_order {
                            slot.record_seen_epoch(inc_epoch, inc_seq, protect_epoch);
                        }
                    }
                    if has_inc_order {
                        slot.open_epoch = inc_epoch;
                        slot.open_seq = inc_seq;
                    }
                    slot.pow_bits = slot.pow_bits.max(pow_bits);
                    slot.secs_since_activation = secs_since_activation;
                    slot.batt_pct = batt_pct;
                    if position.is_some() {
                        slot.position = position;
                    }
                    if text_len > 0 {
                        slot.text_len = text_len;
                        slot.text_buf = text_buf;
                    }
                    if refresh_rx_ms {
                        slot.rx_ms = rx_ms;
                    }
                    if beacon_only_exempt {
                        // Fix (b): double-fault beacon-only DISTRESS (`seq >= 0x8000_0000`,
                        // no DH key / no rescue session) is exempt from cancel suppression so a
                        // new double-fault boot reusing the same key + fallback incident_id
                        // always surfaces live and raises alarm.
                        slot.cancelled = false;
                        slot.alarm_active = slot.alarm_active || alarm_active;
                        if !slot.has_x25519 && slot.rescue_state == RescueState::Left {
                            slot.rescue_state = RescueState::Idle;
                        }
                    } else if !slot.cancelled {
                        slot.alarm_active = slot.alarm_active || alarm_active;
                    }
                    if let Some(xpk) = valid_x25519 {
                        slot.open_x25519 = xpk;
                        slot.has_x25519 = true;
                    }
                    apply_direct_rx(slot);
                    if slot.rescue_state == RescueState::Idle
                        && slot.has_x25519
                        && slot.direct_rx_count > 0
                        && region_allows_tx
                        && !slot.cancelled
                    {
                        slot.rescue_state = RescueState::Offerable;
                    }
                    return report;
                }
            }
            // Ordering guard (`a6 v2` + `v3` random-counter exemption, `@claude` 1798771723447,
            // `@duet` 1798771741961):
            // - Ordered spaces (neither side exempt): an older/equal `(open_epoch, open_seq)` is
            //   refused (`stale_ignored`), while a strictly newer incident supersedes older slots.
            // - Unorderable random/beacon-only spaces (`K_rec` `epoch >= 0x8000` or beacon-only
            //   `seq >= 0x8000_0000` on EITHER side): do NEITHER refusal NOR supersede — show both
            //   and keep any live rescue running, capped at 1 extra unprotected slot per
            //   `(src_id, open_ed_pub)` while preserving whichever call is actively beaconing.
            let inc_exempt =
                has_inc_order && kestrel_node::open_sos::is_order_exempt(inc_epoch, inc_seq);
            if has_inc_order
                && !inc_exempt
                && self.slots.iter().any(|slot| {
                    slot.used
                        && slot.kind == OPEN_KIND_DISTRESS
                        && slot.has_pub_key
                        && slot.src_id == src_id
                        && slot.open_ed_pub == ed_pub
                        && slot.incident_id != incident_id
                        && (slot.open_epoch, slot.open_seq) != (0, 0)
                        && !kestrel_node::open_sos::is_order_exempt(slot.open_epoch, slot.open_seq)
                        && (inc_epoch, inc_seq) <= (slot.open_epoch, slot.open_seq)
                })
            {
                report.alarm_active = false;
                report.stale_ignored = true;
                return report;
            }
            let mut same_peer_has_unordered = inc_exempt;
            let mut same_peer_has_protected = false;
            let mut same_peer_unprot_count = 0usize;
            for slot in &mut self.slots {
                if slot.used
                    && slot.kind == OPEN_KIND_DISTRESS
                    && slot.has_pub_key
                    && slot.src_id == src_id
                    && slot.open_ed_pub == ed_pub
                    && slot.incident_id != incident_id
                {
                    let slot_exempt = (slot.open_epoch, slot.open_seq) != (0, 0)
                        && kestrel_node::open_sos::is_order_exempt(slot.open_epoch, slot.open_seq);
                    if inc_exempt || slot_exempt {
                        same_peer_has_unordered = true;
                        if slot.rescue_state.is_protected() {
                            same_peer_has_protected = true;
                        } else {
                            same_peer_unprot_count += 1;
                        }
                    } else {
                        if slot.rescue_state.is_active_rf() {
                            report.superseded_rescue_peer = Some(src_id);
                        }
                        slot.rescue_state = RescueState::Left;
                        slot.alarm_active = false;
                    }
                }
            }
            if same_peer_has_unordered && same_peer_unprot_count > 0 {
                let cancelled_reuse = self.slots.iter().position(|slot| {
                    slot.used
                        && slot.kind == OPEN_KIND_DISTRESS
                        && slot.has_pub_key
                        && slot.src_id == src_id
                        && slot.open_ed_pub == ed_pub
                        && slot.incident_id != incident_id
                        && !slot.rescue_state.is_protected()
                        && (slot.cancelled || slot.rescue_state == RescueState::Left)
                });
                if let Some(idx) = cancelled_reuse {
                    unordered_reuse_idx = Some(idx);
                } else if same_peer_has_protected || same_peer_unprot_count >= 2 {
                    // a6 v4 (`@duet` 1798772807522 & 1798772894022, `@duet-two` 1798772875648):
                    // Replace the unprotected slot that has not moved forward for longest (smallest
                    // `rx_ms`, which only advances on strictly higher `(open_epoch, open_seq)`),
                    // treating direct and relayed calls equally.
                    let mut best: Option<(usize, u64)> = None;
                    for (idx, slot) in self.slots.iter().enumerate() {
                        if slot.used
                            && slot.kind == OPEN_KIND_DISTRESS
                            && slot.has_pub_key
                            && slot.src_id == src_id
                            && slot.open_ed_pub == ed_pub
                            && slot.incident_id != incident_id
                            && !slot.rescue_state.is_protected()
                            && best.is_none_or(|(_, rx)| slot.rx_ms < rx)
                        {
                            best = Some((idx, slot.rx_ms));
                        }
                    }
                    unordered_reuse_idx = best.map(|(idx, _)| idx);
                }
            }
        }

        let mut entry = OpenInboxEntry {
            rx_ms,
            last_direct_rx_ms: 0,
            secs_since_activation,
            last_direct_secs: 0,
            cooldown_until_s: 0,
            open_seq: inc_seq,
            open_epoch: inc_epoch,
            last_restart_reset_s: 0,
            recent_max_seqs: [0u32; OPEN_RECENT_EPOCHS_CAP],
            recent_epochs: [0u16; OPEN_RECENT_EPOCHS_CAP],
            position,
            src_id,
            incident_id,
            open_ed_pub: ed_pub,
            open_x25519: valid_x25519.unwrap_or([0u8; 32]),
            used: true,
            kind,
            has_pub_key,
            has_x25519: valid_x25519.is_some(),
            pow_bits,
            batt_pct,
            alarm_active,
            cancelled: kind == OPEN_KIND_DISTRESS_CANCEL,
            cancel_order: [0; 6],
            rescue_state: if kind == OPEN_KIND_DISTRESS_CANCEL {
                RescueState::Left
            } else {
                RescueState::Idle
            },
            rescue_attempts: 0,
            direct_rx_count: 0,
            has_restart_reset: false,
            recent_epochs_len: 0,
            recent_epochs_cursor: 0,
            text_len,
            text_buf,
        };
        if has_inc_order {
            entry.record_seen_epoch(inc_epoch, inc_seq, None);
        }
        apply_direct_rx(&mut entry);
        if kind == OPEN_KIND_DISTRESS
            && entry.has_x25519
            && entry.direct_rx_count > 0
            && region_allows_tx
            && !entry.cancelled
        {
            entry.rescue_state = RescueState::Offerable;
        }

        if N > 0 {
            if let Some(idx) = unordered_reuse_idx {
                if let Some(slot) = self.slots.get_mut(idx) {
                    *slot = entry;
                }
            } else {
                // DE-01 v1.5 §2.1: Never evict a rescue-protected slot (`Pending`,
                // `ConnectedUnconfirmed`, `Live`). Prefer unused/expired slots first, then non-alarm
                // non-protected slots (preserving N-03 active alarm protection), then any non-protected
                // slot. If all `N` slots are rescue-protected, refuse with `inbox_full = true`.
                let start = self.cursor % N;
                let mut best_free: Option<usize> = None;
                let mut best_non_alarm: Option<usize> = None;
                let mut best_any: Option<usize> = None;
                for offset in 0..N {
                    let cand = (start + offset) % N;
                    let Some(s) = self.slots.get(cand) else {
                        continue;
                    };
                    if !s.used || (!s.rescue_state.is_protected() && s.is_expired(rx_ms)) {
                        best_free = Some(cand);
                        break;
                    }
                    if !s.rescue_state.is_protected() {
                        if best_any.is_none() {
                            best_any = Some(cand);
                        }
                        let alarm_prot = !alarm_active && s.alarm_active && !s.cancelled;
                        if !alarm_prot && best_non_alarm.is_none() {
                            best_non_alarm = Some(cand);
                        }
                    }
                }
                if let Some(idx) = best_free.or(best_non_alarm).or(best_any) {
                    if let Some(slot) = self.slots.get_mut(idx) {
                        *slot = entry;
                    }
                    self.cursor = (idx + 1) % N;
                } else {
                    report.inbox_full = true;
                    report.alarm_active = false;
                }
            }
        }
        report
    }

    /// Re-evaluate `Idle -> Offerable` for cached `DISTRESS` entries (e.g. after region is configured).
    pub fn recheck_offerable(&mut self, region_allows_tx: bool) {
        if !region_allows_tx {
            return;
        }
        for slot in &mut self.slots {
            if slot.used
                && slot.kind == OPEN_KIND_DISTRESS
                && !slot.cancelled
                && slot.rescue_state == RescueState::Idle
                && slot.has_x25519
                && slot.direct_rx_count > 0
            {
                slot.rescue_state = RescueState::Offerable;
            }
        }
    }

    fn find_distress_slot_idx(&self, src_id: &[u8; 8]) -> Option<usize> {
        let mut best: Option<(u8, u64, usize)> = None;
        for (i, s) in self.slots.iter().enumerate() {
            if !s.used || s.kind != OPEN_KIND_DISTRESS || &s.src_id != src_id {
                continue;
            }
            // Batch 3 a6-2: rank live incidents strictly ahead of stale cancelled/superseded
            // (`Left`) slots sharing the same `src_id` so a victim's re-raised SOS is always
            // selected by `confirm_rescue_contact` and rescuer polling.
            let rank = if !s.cancelled && s.rescue_state.is_active_rf() {
                3
            } else if !s.cancelled && s.rescue_state == RescueState::Offerable {
                2
            } else if !s.cancelled && s.rescue_state != RescueState::Left {
                1
            } else {
                0
            };
            let cand = (rank, s.rx_ms, i);
            if best.is_none_or(|b| cand > b) {
                best = Some(cand);
            }
        }
        best.map(|(_, _, idx)| idx)
    }

    /// Look up the most relevant cached `DISTRESS` entry for `src_id` (preferring an active rescue
    /// slot, then live `Offerable` / non-cancelled incidents ahead of stale cancelled/`Left` slots).
    #[must_use]
    pub fn find_distress_by_src_id(&self, src_id: &[u8; 8]) -> Option<&OpenInboxEntry> {
        let idx = self.find_distress_slot_idx(src_id)?;
        self.slots.get(idx)
    }

    /// Mutably look up the most relevant cached `DISTRESS` entry for `src_id`.
    pub fn find_distress_by_src_id_mut(&mut self, src_id: &[u8; 8]) -> Option<&mut OpenInboxEntry> {
        let idx = self.find_distress_slot_idx(src_id)?;
        self.slots.get_mut(idx)
    }

    /// Return the newest `Offerable` `DISTRESS` entry (if any).
    #[must_use]
    pub fn latest_offerable(&self) -> Option<&OpenInboxEntry> {
        let mut best: Option<&OpenInboxEntry> = None;
        for s in &self.slots {
            if s.used
                && s.kind == OPEN_KIND_DISTRESS
                && !s.cancelled
                && s.rescue_state == RescueState::Offerable
                && best.is_none_or(|b| s.rx_ms >= b.rx_ms)
            {
                best = Some(s);
            }
        }
        best
    }

    /// Returns `true` iff `peer_id` has a cached `DISTRESS` entry in an active rescuer RF state
    /// (`Armed`, `Pending`, `ConnectedUnconfirmed`, or `Live`, `DE-01 v1.5 §2.3`).
    #[must_use]
    pub fn has_active_rescue_rf_for_peer(&self, peer_id: &[u8; 8]) -> bool {
        self.slots.iter().any(|s| {
            s.used
                && s.kind == OPEN_KIND_DISTRESS
                && !s.cancelled
                && &s.src_id == peer_id
                && s.rescue_state.is_active_rf()
        })
    }

    /// Clear matching rescue entry via a verified group-scoped stand-down (`DE-01 v1.6 §2 #2`),
    /// moving it to `Left` without cooldown. Returns `true` if an active rescue entry matched.
    pub fn apply_group_standdown(
        &mut self,
        src_id: &[u8; 8],
        open_ed_pub: &[u8; 32],
        incident_id: &[u8; 8],
    ) -> bool {
        let mut matched = false;
        for slot in &mut self.slots {
            if slot.used
                && slot.kind == OPEN_KIND_DISTRESS
                && slot.has_pub_key
                && &slot.src_id == src_id
                && &slot.open_ed_pub == open_ed_pub
                && &slot.incident_id == incident_id
            {
                slot.cancelled = true;
                slot.alarm_active = false;
                slot.cooldown_until_s = 0;
                if slot.rescue_state != RescueState::Idle && slot.rescue_state != RescueState::Left
                {
                    slot.rescue_state = RescueState::Left;
                    matched = true;
                }
            }
        }
        matched
    }

    /// Mutable access to all slots for periodic expiry sweeps in `BenchApp`.
    pub fn slots_mut(&mut self) -> &mut [OpenInboxEntry; N] {
        &mut self.slots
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

    /// Deep review a5-1: a board configured for one region but in another keeps the
    /// GNSS-derived rendezvous for the incident through a fix gap (on main it fell back to the
    /// stored home region's rendezvous for gap beacons and a gap-time cancel).
    #[test]
    fn deep_review_a5_1_gnss_region_survives_a_fix_gap() {
        let input = DistressCascadeInput {
            hw_band: HwBand::SubGhz868_915,
            user_region: Some(RegionId::Eu868SubG1),
            current_assumed: Some((RegionId::Us915Wide500k, AssumedRegionSource::Gnss)),
            companion_region: None,
            piconet_quorum_region: None,
            fresh_gnss_e5: None,
            sku_default_region: None,
            has_gnss_or_peers: true,
            elapsed_since_activate_ms: 600_000,
        };
        assert!(
            matches!(
                evaluate_distress_cascade(input),
                DistressRfResolution::RegionRendezvous {
                    region: RegionId::Us915Wide500k,
                    ..
                }
            ),
            "a5-1: the incident's GNSS region MUST hold through a fix gap"
        );
        // A non-GNSS assumed region still ranks below the stored region (unchanged).
        let companion_only = DistressCascadeInput {
            current_assumed: Some((RegionId::Us915Wide500k, AssumedRegionSource::Companion)),
            ..input
        };
        assert!(matches!(
            evaluate_distress_cascade(companion_only),
            DistressRfResolution::RegionRendezvous {
                region: RegionId::Eu868SubG1,
                ..
            }
        ));
    }

    /// claude 1798783385815 hole 1: a cancel heard first leaves a CANCEL-kind slot. A late copy of
    /// the DISTRESS from before the cancel must not raise an alarm; a strictly newer one must.
    #[test]
    fn cancel_first_slot_hides_an_older_distress_and_yields_to_a_newer_one() {
        let mut inbox: OpenInboxRing<8> = OpenInboxRing::new();
        let (src, pk, inc) = ([0x51; 8], [0x52; 32], [0x53; 8]);
        let push = |inbox: &mut OpenInboxRing<8>, kind: u8, order: (u16, u32), t: u64| {
            inbox.push_verified_de01_ordered(
                kind,
                src,
                Some(&pk),
                None,
                inc,
                0,
                5,
                80,
                None,
                "",
                t,
                false,
                true,
                Some(order),
            )
        };
        let _ = push(
            &mut inbox,
            kestrel_core::open::OPEN_KIND_DISTRESS_CANCEL,
            (1, 20),
            1_000,
        );
        inbox.note_cancel_order(src, &pk, inc, 1, 20);
        let rep = push(&mut inbox, OPEN_KIND_DISTRESS, (1, 10), 2_000);
        assert!(rep.stale_ignored, "hole 1: the older DISTRESS is ignored");
        assert!(
            !inbox.has_active_alarm(),
            "hole 1: a DISTRESS from before the cancel MUST NOT raise the alarm"
        );
        let _ = push(&mut inbox, OPEN_KIND_DISTRESS, (2, 1), 3_000);
        assert!(
            inbox.has_active_alarm(),
            "a strictly newer DISTRESS is shown"
        );
    }

    /// claude 1798783653448 (mutant M3): a DISTRESS at exactly the cancel's own `(epoch, seq)` is
    /// a replay of the copy the cancel covered and MUST NOT lift the cancel.
    #[test]
    fn an_equal_order_distress_does_not_lift_the_cancel() {
        let mut inbox: OpenInboxRing<8> = OpenInboxRing::new();
        let (src, pk, inc) = ([0x61; 8], [0x62; 32], [0x63; 8]);
        let push = |inbox: &mut OpenInboxRing<8>, kind: u8, order: (u16, u32), t: u64| {
            inbox.push_verified_de01_ordered(
                kind,
                src,
                Some(&pk),
                None,
                inc,
                0,
                5,
                80,
                None,
                "",
                t,
                false,
                true,
                Some(order),
            )
        };
        let _ = push(&mut inbox, OPEN_KIND_DISTRESS, (1, 10), 1_000);
        let _ = push(
            &mut inbox,
            kestrel_core::open::OPEN_KIND_DISTRESS_CANCEL,
            (1, 20),
            2_000,
        );
        inbox.note_cancel_order(src, &pk, inc, 1, 20);
        let cancelled = |inbox: &OpenInboxRing<8>| {
            inbox.slots.iter().any(|s| {
                s.used && s.kind == OPEN_KIND_DISTRESS && s.incident_id == inc && s.cancelled
            })
        };
        assert!(cancelled(&inbox), "the cancel is held");
        inbox.lift_if_newer_than_cancel(src, &pk, inc, 1, 20);
        assert!(
            cancelled(&inbox),
            "M3: an equal order MUST NOT lift the cancel"
        );
        inbox.lift_if_newer_than_cancel(src, &pk, inc, 1, 21);
        assert!(!cancelled(&inbox), "a strictly newer order lifts it");
    }
}
